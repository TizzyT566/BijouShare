using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using BijouShare.Shared;

namespace BijouShare.Server;

public static class PerformanceBenchmarks
{
    public static async Task<int> RunAsync(string output)
    {
        const int totalBytes = 64 * 1024 * 1024;
        const int directoryFiles = 2048;
        var root = Path.GetFullPath(Path.Combine("artifacts", "benchmarks", Guid.NewGuid().ToString("N")));
        using var identityKem = HybridKem.Generate();
        var clock = new CryptoTestClock();
        var fixture = ServerSelfTests.CreateFixture(root, identityKem, clock);
        var (store, options, device, privateKey, publicKey) = fixture;
        // The existing eight-way handshake measurement intentionally uses one loopback source.
        const int parallelHandshakes = 8;
        options.MaxPendingHandshakesPerAddress = parallelHandshakes;
        var export = Path.Combine(root, "share");
        var directory = Path.Combine(export, "many-files");
        Directory.CreateDirectory(directory);
        for (var index = 0; index < directoryFiles; index++)
            File.WriteAllText(Path.Combine(directory, $"item-{index:D5}.txt"), "benchmark");
        var payload = GC.AllocateUninitializedArray<byte>(totalBytes);
        RandomNumberGenerator.Fill(payload);
        File.WriteAllBytes(Path.Combine(export, "source.bin"), payload);
        var expectedHash = SHA3_256.HashData(payload);
        var results = new List<object>();
        using var audit = new AuditLog(store, NullLogger<AuditLog>.Instance);
        using var files = new FileService(store, audit);
        using var server = new FileServer(options, store, files, audit, NullLogger<FileServer>.Instance);
        await server.StartAsync(CancellationToken.None);
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(5));
        async Task<(TcpClient Socket, RpcClientSession Session)> Connect()
        {
            var socket = new TcpClient();
            try
            {
                var transport = await AuthenticatedClient.ConnectAsync(socket, "127.0.0.1", options.Port,
                    device.PublicIdentity!, privateKey, identityKem, store.ServerId, timeout.Token);
                return (socket, new RpcClientSession(transport));
            }
            catch { socket.Dispose(); throw; }
        }
        try
        {
            using var process = Process.GetCurrentProcess();
            var first = Stopwatch.StartNew();
            var (socket, session) = await Connect();
            results.Add(new { name = "first-handshake", milliseconds = first.Elapsed.TotalMilliseconds });
            using (socket)
            using (session)
            {
                Task<RpcResponse> Call(RpcRequest request) => session.CallAsync(request, timeout.Token);
                await Call(new()
                {
                    Operation = "Ping"
                });
                async Task Measure(string name, long bytes, int operations, Func<Task> operation)
                {
                    var cpu = process.TotalProcessorTime;
                    var allocated = GC.GetTotalAllocatedBytes(false);
                    var stopwatch = Stopwatch.StartNew();
                    await operation();
                    stopwatch.Stop();
                    var result = new
                    {
                        name,
                        milliseconds = stopwatch.Elapsed.TotalMilliseconds,
                        mibPerSecond = bytes == 0 ? (double?)null : bytes / 1048576d / stopwatch.Elapsed.TotalSeconds,
                        operationsPerSecond = operations / stopwatch.Elapsed.TotalSeconds,
                        cpuMs = (process.TotalProcessorTime - cpu).TotalMilliseconds,
                        workingSetMiB = Environment.WorkingSet / 1048576d,
                        allocatedMiB = (GC.GetTotalAllocatedBytes(false) - allocated) / 1048576d
                    };
                    results.Add(result);
                    Console.WriteLine(System.Text.Encoding.UTF8.GetString(Wire.Encode(result)));
                }
                var writeHandle = (await Call(new()
                {
                    Operation = "Open",
                    Path = "/Team/target.bin",
                    Mode = FileMode.CreateNew,
                    Access = AccessMask.GenericRead | AccessMask.GenericWrite,
                    Share = FileShare.ReadWrite | FileShare.Delete
                })).Handle;
                await Measure("sequential-write-64MiB", totalBytes, totalBytes / Wire.MaxChunk, async () =>
                {
                    for (var offset = 0; offset < totalBytes; offset += Wire.MaxChunk)
                        await Call(new()
                        {
                            Operation = "Write",
                            Handle = writeHandle,
                            Offset = offset,
                            Data = payload,
                            DataOffset = offset,
                            BorrowedCount = Math.Min(Wire.MaxChunk, totalBytes - offset)
                        });
                });
                await Call(new()
                {
                    Operation = "Close",
                    Handle = writeHandle
                });
                if (!KeyAgreement.Equals(expectedHash, SHA3_256.HashData(File.ReadAllBytes(Path.Combine(export, "target.bin")))))
                    throw new InvalidDataException("Benchmark write corruption.");
                var readHandle = (await Call(new()
                {
                    Operation = "Open",
                    Path = "/Team/source.bin",
                    Access = AccessMask.GenericRead,
                    Share = FileShare.ReadWrite | FileShare.Delete
                })).Handle;
                var received = GC.AllocateUninitializedArray<byte>(totalBytes);
                await Measure("sequential-read-64MiB", totalBytes, totalBytes / Wire.MaxChunk, async () =>
                {
                    for (var offset = 0; offset < totalBytes; offset += Wire.MaxChunk)
                    {
                        var response = await Call(new()
                        {
                            Operation = "Read",
                            Handle = readHandle,
                            Offset = offset,
                            Count = Wire.MaxChunk,
                            ReadDestination = received.AsMemory(offset, Wire.MaxChunk)
                        });
                        if (response.DirectReadCount != Wire.MaxChunk) throw new IOException("Short benchmark read.");
                    }
                });
                if (!KeyAgreement.Equals(expectedHash, SHA3_256.HashData(received)))
                    throw new InvalidDataException("Benchmark read corruption.");
                Array.Clear(received);
                await Measure("parallel-read-64MiB-16-outstanding", totalBytes, totalBytes / Wire.MaxChunk, async () =>
                {
                    await Parallel.ForEachAsync(Enumerable.Range(0, totalBytes / Wire.MaxChunk),
                        new ParallelOptions { MaxDegreeOfParallelism = 16, CancellationToken = timeout.Token }, async (index, _) =>
                        {
                            var offset = index * Wire.MaxChunk;
                            var response = await Call(new()
                            {
                                Operation = "Read",
                                Handle = readHandle,
                                Offset = offset,
                                Count = Wire.MaxChunk,
                                ReadDestination = received.AsMemory(offset, Wire.MaxChunk)
                            });
                            if (response.DirectReadCount != Wire.MaxChunk) throw new IOException("Short parallel read.");
                        });
                });
                if (!KeyAgreement.Equals(expectedHash, SHA3_256.HashData(received)))
                    throw new InvalidDataException("Concurrent benchmark read corruption.");
                await Measure("random-read-4KiB", 1000L * 4096, 1000, async () =>
                {
                    for (var index = 0; index < 1000; index++)
                    {
                        var offset = (index * 7919L % (totalBytes / 4096)) * 4096;
                        var reply = await Call(new()
                        {
                            Operation = "Read",
                            Handle = readHandle,
                            Offset = offset,
                            Count = 4096, ReadDestination = received.AsMemory(0, 4096)
                        });
                        if (reply.DirectReadCount != 4096 || !received.AsSpan(0, 4096).SequenceEqual(payload.AsSpan((int)offset, 4096)))
                            throw new IOException("Random benchmark read corruption.");
                    }
                });
                async Task MeasureListing(string label, int pageCount, string? pattern, int addedLatencyMs, int expected)
                {
                    var pages = 0;
                    await Measure(label, 0, expected, async () =>
                    {
                        long offset = 0;
                        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        while (true)
                        {
                            if (addedLatencyMs > 0) await Task.Delay(addedLatencyMs, timeout.Token);
                            var response = await Call(new()
                            {
                                Operation = "List", Path = "/Team/many-files", Offset = offset,
                                Count = pageCount, SearchPattern = pattern
                            });
                            pages++;
                            foreach (var entry in response.Entries!)
                                if (!names.Add(entry.Name)) throw new InvalidDataException("Duplicate directory entry.");
                            if (!response.More) break;
                            if (response.Length <= offset) throw new InvalidDataException("Directory cursor did not advance.");
                            offset = response.Length;
                        }
                        if (names.Count != expected) throw new InvalidDataException("Incomplete benchmark listing.");
                    });
                    Console.WriteLine($"{label}: {pages} listing request(s)");
                }
                await MeasureListing("directory-list-2048", 0, "*", 0, directoryFiles);
                await MeasureListing("directory-legacy-60ms", 256, null, 60, directoryFiles);
                await MeasureListing("directory-current-60ms", 0, "*", 60, directoryFiles);
                await MeasureListing("directory-filtered-60ms", 0, "item-000??.txt", 60, 100);
                var listing = new RpcRequest { Operation = "List", Path = "/Team/many-files", SearchPattern = "*" };
                var full = await Call(listing);
                var basic = await Call(listing with { BasicDirectoryInfo = true });
                if (full.More || basic.More || basic.Entries is not null || basic.Data is not null ||
                    full.Entries?.Count != directoryFiles || basic.Items?.Count != directoryFiles ||
                    !full.Entries.Select(DirectoryItem.FromEntry).OrderBy(e => e.Name, StringComparer.Ordinal)
                        .SequenceEqual(basic.Items.OrderBy(e => e.Name, StringComparer.Ordinal)))
                    throw new InvalidDataException("Compact listing changed the directory contents.");
                Console.WriteLine($"Directory listing JSON ({directoryFiles} entries): full {Wire.Encode(full).Length:N0} bytes, Explorer {Wire.Encode(basic).Length:N0} bytes.");
                await Call(new()
                {
                    Operation = "Close",
                    Handle = readHandle
                });
                // Keep this separate from the first-write timing. Use a real lease,
                // unique mutation IDs and verified overwrites on one open handle.
                var (writeSocket, writer) = await Connect();
                using (writeSocket)
                using (writer)
                {
                    var lease = await writer.CallAsync(new() { Operation = "ResumeSession" }, timeout.Token);
                    if (lease.Handle == Guid.Empty) throw new IOException("Missing write benchmark lease.");
                    long outcome = 0;
                    var opened = await writer.CallAsync(new()
                    {
                        Operation = "Open", Path = "/Team/repeated.bin", Mode = FileMode.CreateNew,
                        Access = AccessMask.GenericRead | AccessMask.GenericWrite, Share = FileShare.ReadWrite | FileShare.Delete,
                        OutcomeId = ++outcome
                    }, timeout.Token);
                    for (int round = 0; round < 10; round++)
                    {
                        int chunk = round == 9 ? 65536 : Wire.MaxChunk;
                        string label = round switch
                        {
                            0 => "write-warmup",
                            9 => "write-64KiB-chunks",
                            _ => $"write-steady-{round}"
                        };
                        for (int offset = 0; offset < totalBytes; offset += chunk) payload[offset] ^= (byte)(round + 1);
                        await Measure(label, totalBytes, totalBytes / chunk, async () =>
                        {
                            for (int offset = 0; offset < totalBytes; offset += chunk)
                            {
                                var ack = await writer.CallAsync(new()
                                {
                                    Operation = "Write", Path = "/Team/repeated.bin", Handle = opened.Handle, Offset = offset,
                                    Data = payload, DataOffset = offset, BorrowedCount = chunk, OutcomeId = ++outcome
                                }, timeout.Token);
                                if (ack.Length != chunk) throw new IOException("Short benchmark write.");
                            }
                        });
                        using var verify = new FileStream(Path.Combine(export, "repeated.bin"), FileMode.Open,
                            FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                        verify.ReadExactly(received);
                        if (!received.AsSpan().SequenceEqual(payload) || verify.Length != totalBytes)
                            throw new IOException("Benchmark overwrite corruption.");
                        // The source file is also used by the later renewal test.
                        for (int offset = 0; offset < totalBytes; offset += chunk) payload[offset] ^= (byte)(round + 1);
                    }
                    await writer.CallAsync(new() { Operation = "Close", Handle = opened.Handle, OutcomeId = ++outcome }, timeout.Token);
                    await writer.CallAsync(new() { Operation = "EndSession" }, timeout.Token);
                }
                await Measure($"parallel-{parallelHandshakes}-handshakes-and-pings", 0, parallelHandshakes, () => Task.WhenAll(Enumerable.Range(0, parallelHandshakes).Select(async _ =>
                {
                    var (client, rpc) = await Connect();
                    using (client)
                    using (rpc)
                        await rpc.CallAsync(new() { Operation = "Ping" }, timeout.Token);
                })));
                await Measure("relay-tcp-128MiB", 128L << 20, 2048, () =>
                    RelayAsync(store, options, device, privateKey, identityKem, timeout.Token));
                await VpnRouterSelfTests.GameTrafficAsync(options, store, server, (pass, label) =>
                {
                    if (!pass) throw new InvalidOperationException(label);
                }, results, timeout.Token);
                await RenewalAsync(store, options, device, privateKey, identityKem, clock, results, timeout.Token);
                options.Crypto = new() { MaxBytes = 16 << 20 };
                await Measure("continuous-read-256MiB-16MiB-budget", 4L * totalBytes, 256, () =>
                    ReadAcrossRenewalsAsync(store, options, device, privateKey, identityKem, payload, timeout.Token));
            }
        }
        finally { await server.StopAsync(CancellationToken.None); CryptographicOperations.ZeroMemory(privateKey); }
        var destination = Path.GetFullPath(output);
        Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        File.WriteAllBytes(destination, Wire.Encode(new
        {
            environment = "same-machine encrypted TCP; warm OS file cache; isolated generated data",
            options.MaxPendingHandshakesPerAddress,
            chunkBytes = Wire.MaxChunk,
            fixture = root,
            results
        }));
        Console.WriteLine($"Benchmark report: {destination}");
        return 0;
    }

    private static async Task RelayAsync(StateStore store, ServerOptions options, Device device, byte[] key, HybridKem kem, CancellationToken token)
    {
        using var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        var share = new NetworkServiceShare(Guid.NewGuid(), "Benchmark", "127.0.0.1",
            ((System.Net.IPEndPoint)listener.LocalEndpoint).Port, NetworkServiceProtocol.Tcp, true);
        store.Update(s =>
        {
            s.NetworkServices.Add(share);
            s.Rules.Add(new(Guid.NewGuid(), device.GroupIds[0], share.Id, "", 0, 0, false) { NetworkAllow = NetworkServiceAccess.Both });
            return true;
        });
        using var socket = new TcpClient();
        using var transport = await AuthenticatedClient.ConnectAsync(socket, "127.0.0.1", options.Port,
            device.PublicIdentity, key, kem, store.ServerId, token);
        await transport.SendAsync(new RpcRequest { Operation = "OpenNetworkService", RequestId = 1,
            Handle = share.Id, NetworkProtocol = NetworkServiceProtocol.Tcp }, token);
        if ((await transport.ReceiveAsync<RpcResponse>(token)).Error is not null) throw new IOException("Relay rejected.");
        using var target = await listener.AcceptTcpClientAsync(token);
        var data = RandomNumberGenerator.GetBytes(65536);
        async Task Drain()
        {
            var buffer = new byte[data.Length];
            for (int i = 0; i < 2048; i++)
            {
                await target.GetStream().ReadExactlyAsync(buffer, token);
                if (!data.AsSpan().SequenceEqual(buffer)) throw new IOException("Relay corruption.");
            }
            if (await target.GetStream().ReadAsync(buffer, token) != 0) throw new IOException("Unexpected relay tail.");
            target.Client.Shutdown(SocketShutdown.Send);
        }
        var draining = Drain();
        for (int i = 0; i < 2048; i++)
        {
            await transport.SendAsync(new RelayFrame(data), token);
            if (draining.IsFaulted) await draining;
        }
        await transport.SendAsync(new RelayFrame([], true), token);
        await draining;
        if (!(await transport.ReceiveAsync<RelayFrame>(token)).End) throw new IOException("Missing relay EOF.");
    }

    private static async Task ReadAcrossRenewalsAsync(StateStore store, ServerOptions options, Device device, byte[] key,
        HybridKem kem, byte[] expected, CancellationToken token)
    {
        var destination = new byte[Wire.MaxChunk];
        Guid ticket = default, handle = default;
        int offset = 0, transports = 0;
        while (offset < expected.Length * 4)
        {
            using var socket = new TcpClient();
            using var transport = await AuthenticatedClient.ConnectDeviceAsync(socket, "127.0.0.1", options.Port,
                device.PublicIdentity, device.Name, key, kem, token, store.ServerId);
            using var rpc = new RpcClientSession(transport);
            var resumed = await rpc.CallAsync(new() { Operation = "ResumeSession", Handle = ticket }, token);
            if (resumed.Handle == Guid.Empty || ticket != Guid.Empty && ticket != resumed.Handle) throw new IOException("Lease lost.");
            ticket = resumed.Handle;
            if (handle == Guid.Empty)
                handle = (await rpc.CallAsync(new() { Operation = "Open", Path = "/Team/source.bin", Mode = FileMode.Open,
                    Access = AccessMask.GenericRead, Share = FileShare.Read }, token)).Handle;
            var start = offset;
            while (offset < expected.Length * 4 && !transport.RenewalDue)
            {
                var position = offset % expected.Length;
                var reply = await rpc.CallAsync(new() { Operation = "Read", Handle = handle,
                    Offset = position, Count = Wire.MaxChunk, ReadDestination = destination }, token);
                if (reply.DirectReadCount != destination.Length || !expected.AsSpan(position, Wire.MaxChunk).SequenceEqual(destination))
                    throw new IOException("Renewal read corruption.");
                offset += Wire.MaxChunk;
            }
            if (start == offset) throw new IOException("Renewal did not make progress.");
            transports++;
        }
        if (transports < 2) throw new IOException("Budget did not force renewal.");
        Console.WriteLine($"Verified {offset >> 20} MiB on one handle across {transports} authenticated transports.");
    }

    private static async Task RenewalAsync(StateStore store, ServerOptions options, Device device, byte[] key, HybridKem kem,
        CryptoTestClock clock, List<object> results, CancellationToken token)
    {
        Guid ticket = default;
        RpcClientSession? previous = null;
        TcpClient? oldSocket = null;
        try
        {
            // Advance only the isolated server clock. All handshakes, sockets, proofs and RPCs are real.
            foreach (int percent in new[] { 50, 70, 90 })
            {
                options.Crypto = options.Crypto with { RenewalPercent = percent };
                double handshake = 0, interruption = 0;
                const int samples = 12;
                for (int i = 0; i < samples; i++)
                {
                    clock.Advance(60 * percent / 100);
                    var timer = Stopwatch.StartNew();
                    var socket = new TcpClient();
                    SecureTransport transport;
                    try
                    {
                        transport = await AuthenticatedClient.ConnectDeviceAsync(socket, "127.0.0.1", options.Port,
                            device.PublicIdentity, device.Name, key, kem, token, store.ServerId);
                    }
                    catch { socket.Dispose(); throw; }
                    handshake += timer.Elapsed.TotalMilliseconds;
                    previous?.Dispose();
                    oldSocket?.Dispose();
                    oldSocket = socket;
                    previous = new RpcClientSession(transport);
                    if (transport.Offer.Intent != GenerationIntent.Replace) throw new IOException("Expected replacement.");
                    var resumed = await previous.CallAsync(new() { Operation = "ResumeSession", Handle = ticket }, token);
                    if (resumed.Handle == Guid.Empty || ticket != Guid.Empty && ticket != resumed.Handle) throw new IOException("Lease lost.");
                    ticket = resumed.Handle;
                    await previous.CallAsync(new() { Operation = "Ping" }, token);
                    interruption += timer.Elapsed.TotalMilliseconds;
                    if (i == samples - 1)
                    {
                        // Isolate server-side admission with a real bound fence, outside the RPC timer.
                        var registry = new CryptoSessionRegistry(clock);
                        using var scratch = new HandshakeSecrets();
                        using var bound = new SecureTransport(Stream.Null, scratch.Keep(RandomNumberGenerator.GetBytes(72)), true,
                            offer: registry.Propose(device, true, options.Crypto), deviceIdentity: device.PublicIdentity, timeProvider: clock);
                        using var registration = registry.Commit(device, bound);
                        var admission = Stopwatch.StartNew();
                        for (int n = 0; n < 1000000; n++) bound.DemandActive();
                        results.Add(new { name = "bound-admission", percent, nsPerCall = admission.Elapsed.TotalNanoseconds / 1000000 });
                        admission.Restart();
                        for (int n = 0; n < 100000; n++) registry.Propose(device, false, options.Crypto);
                        results.Add(new { name = "registry-offer", percent, nsPerCall = admission.Elapsed.TotalNanoseconds / 100000 });
                    }
                }
                results.Add(new { name = "renewal", percent, samples, handshakeMs = handshake / samples, throughPingMs = interruption / samples });
            }
        }
        finally { previous?.Dispose(); oldSocket?.Dispose(); }
    }
}
