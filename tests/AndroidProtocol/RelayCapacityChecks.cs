using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BijouShare.Client;
using BijouShare.Shared;

internal sealed partial class PeerChecks
{
    // dotnet AndroidProtocol.dll <path-to-BijouShare.Server.exe> --relay-capacity=128
    // Use the server's shipped limits. Each remote stream needs a consumer
    // connection and an authenticated attachment to the publishing device.
    internal async Task CheckRelayCapacityAsync(DirectoryClient phone, Guid id, DirectoryClient peer, WadUri server,
        int count, bool renew, Action<bool, string> check, CancellationToken stop)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stop);
        var token = lifetime.Token;
        var drive = Guid.NewGuid();
        peer.SaveDrive(drive, "Publishing drive");
        var other = peer.Connect(drive, server);
        using var target = new TcpListener(IPAddress.Loopback, 0);
        target.Start();
        var local = AvailableEndpoint(serverListener.Port, ((IPEndPoint)target.LocalEndpoint).Port);
        var echoTasks = new ConcurrentBag<Task>();
        var clients = new TcpClient[count];
        int opened = 0;

        async Task EchoAsync(TcpClient connection)
        {
            using var socket = connection;
            var stream = socket.GetStream();
            var buffer = new byte[65536];
            int size;
            while ((size = await stream.ReadAsync(buffer, token)) != 0)
                await stream.WriteAsync(buffer.AsMemory(0, size), token);
            socket.Client.Shutdown(SocketShutdown.Send);
        }

        async Task<Socket> ConnectTarget(Guid source, NetworkServiceProtocol protocol, CancellationToken cancel)
        {
            if (source != network.Id || protocol != NetworkServiceProtocol.Tcp)
                throw new IOException("Unexpected network attachment.");
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(target.LocalEndpoint, cancel);
                echoTasks.Add(EchoAsync(await target.AcceptTcpClientAsync(cancel)));
                return socket;
            }
            catch { socket.Dispose(); throw; }
        }

        async Task ProbeAsync(int index, CancellationToken cancel)
        {
            var stream = clients[index].GetStream();
            var sample = RandomNumberGenerator.GetBytes(128);
            var reply = new byte[sample.Length];
            await stream.WriteAsync(sample, cancel);
            await stream.ReadExactlyAsync(reply, cancel);
            if (!sample.AsSpan().SequenceEqual(reply)) throw new IOException($"Incorrect echo on stream {index + 1}.");
        }

        // The target writes a reply before reading more data. A relay that
        // waits for the target to read before processing ACKs deadlocks here.
        async Task PauseReaderAsync(int index)
        {
            const int blocks = 48;
            var stream = clients[index].GetStream();
            var block = RandomNumberGenerator.GetBytes(65536);
            var reply = new byte[block.Length];
            async Task SendAsync()
            {
                for (int n = 0; n < blocks; n++)
                {
                    BinaryPrimitives.WriteInt32LittleEndian(block, n);
                    await stream.WriteAsync(block, token);
                }
            }
            var send = SendAsync();
            try
            {
                await Task.Delay(500, token);
                for (int n = 0; n < blocks; n++)
                {
                    await stream.ReadExactlyAsync(reply, token);
                    if (BinaryPrimitives.ReadInt32LittleEndian(reply) != n || !reply.AsSpan(4).SequenceEqual(block.AsSpan(4)))
                        throw new IOException($"Unexpected reply on stream {index + 1}, block {n}.");
                }
                await send;
            }
            catch
            {
                await lifetime.CancelAsync();
                await send.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                throw;
            }
        }

        async ValueTask OpenAsync(int index, CancellationToken cancel)
        {
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            attempt.CancelAfter(TimeSpan.FromSeconds(15));
            var client = clients[index] = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
            try
            {
                await client.ConnectAsync(local.Address, local.Port, attempt.Token);
                await ProbeAsync(index, attempt.Token);
            }
            catch (Exception ex)
            {
                throw new IOException($"Stream {index + 1} failed after {opened} successful opens, {echoTasks.Count} reached the target.", ex);
            }
            var completed = Interlocked.Increment(ref opened);
            if (completed <= count && (completed % 16 == 0 || completed == count))
                Console.WriteLine($"TCP relays established: {completed}/{count}");
        }

        async Task CloseAsync(int index)
        {
            var client = clients[index];
            var stream = client.GetStream();
            client.Client.Shutdown(SocketShutdown.Send);
            if (await stream.ReadAsync(new byte[1], token) != 0) throw new IOException($"Trailing data on stream {index + 1}.");
            client.Dispose();
        }

        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var source = peer.For(other);
        await source.Rpc.CallAsync(new() { Operation = "Ping" }, token: token);
        int publications = 0;
        var publisher = PeerClient.PublishAsync(source.AuxiliaryAsync, [network],
            (_, _, _) => throw new IOException("Unexpected file request."), token, ConnectTarget,
            ready: () => { Interlocked.Increment(ref publications); ready.TrySetResult(); });
        try
        {
            var first = await Task.WhenAny(ready.Task, publisher).WaitAsync(token);
            await first;
            await phone.RefreshAsync(id, token);
            check(phone.Catalogs[id].Services.Any(s => s.Id == networkId), "The client sees the device's published TCP service");
            using var relay = new PortRelay(phone, new(id, networkId, network.Name, NetworkServiceProtocol.Tcp, local.Port),
                status => { if (status != local.ToString()) Console.WriteLine($"TCP relay: {status}"); });
            relay.Start();
            // Exercise sustained capacity separately from pending handshake admission.
            var indices = Enumerable.Range(0, count);
            await Parallel.ForEachAsync(indices, new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = token }, OpenAsync);
            await Task.WhenAll(indices.Select(i => ProbeAsync(i, token)));
            check(echoTasks.Count == count, $"All {count} simultaneous streams echoed independently through the publisher");
            await Task.WhenAll(indices.Select(PauseReaderAsync));
            check(echoTasks.Count == count, $"All {count} paused readers resumed with {3 * count} MiB verified each way");

            if (renew)
            {
                var before = Volatile.Read(ref publications);
                do
                {
                    if (publisher.IsCompleted) await publisher;
                    await Task.Delay(250, token);
                    await source.Rpc.CallAsync(new() { Operation = "Ping" }, token: token);
                    await phone.For(id).Rpc.CallAsync(new() { Operation = "Ping" }, token: token);
                } while (Volatile.Read(ref publications) == before);
                await Task.WhenAll(indices.Select(i => ProbeAsync(i, token)));
                check(echoTasks.Count == count, $"All {count} streams survived renewal without reopening their targets");
            }

            await CloseAsync(0);
            // Allow final FIN acknowledgements to cross the relay, well inside
            // the 12-second grace reserved for genuinely interrupted streams.
            await Task.Delay(250, token);
            await OpenAsync(0, token);
            await Task.WhenAll(indices.Select(i => ProbeAsync(i, token)));
            check(echoTasks.Count == count + 1, "A replacement stream works while all other streams stay connected");
            await Task.WhenAll(indices.Select(CloseAsync));
            await Task.WhenAll(echoTasks);
            check(!publisher.IsCompleted, "All streams closed cleanly without stopping the publisher");
        }
        finally
        {
            await lifetime.CancelAsync();
            foreach (var client in clients) client?.Dispose();
            await publisher.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            await Task.WhenAll(echoTasks).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            peer.Disconnect(other);
            phone.Disconnect(id);
        }
    }
}
