using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BijouShare.Shared;
using Microsoft.Extensions.Logging.Abstractions;

namespace BijouShare.Server;

internal sealed class CryptoTestClock : TimeProvider
{
    private long offset;
    public override long GetTimestamp() => base.GetTimestamp() + Interlocked.Read(ref offset);
    internal void Advance(int seconds) => Interlocked.Add(ref offset, seconds * TimestampFrequency);
}

internal static class CryptoSessionSelfTests
{
    private static void Check(bool value, string label)
    {
        if (!value) throw new InvalidOperationException("FAIL: " + label);
        Console.WriteLine("PASS: " + label);
    }

    internal static async Task RunAsync()
    {
        using var kem = HybridKem.Generate();
        var clock = new CryptoTestClock();
        var root = Path.GetFullPath(Path.Combine("artifacts", "generation-tests", Guid.NewGuid().ToString("N")));
        var (store, options, device, key, _) = ServerSelfTests.CreateFixture(root, kem, clock);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        using var audit = new AuditLog(store, NullLogger<AuditLog>.Instance);
        using var files = new FileService(store, audit);
        using var server = new FileServer(options, store, files, audit, NullLogger<FileServer>.Instance);
        await server.StartAsync(token);
        try
        {
            await RaceAsync(device, files, token);
            Task<SecureTransport> Primary(TcpClient socket) => AuthenticatedClient.ConnectDeviceAsync(socket,
                "127.0.0.1", options.Port, device.PublicIdentity, device.Name, key, kem, token, store.ServerId);
            using var socket = new TcpClient();
            using var transport = await Primary(socket);
            using var rpc = new RpcClientSession(transport);
            var ticket = (await rpc.CallAsync(new() { Operation = "ResumeSession" }, token)).Handle;
            var handle = (await rpc.CallAsync(new()
            {
                Operation = "Open", Path = "/Team/rotate.bin", Mode = FileMode.CreateNew,
                Access = AccessMask.GenericRead | AccessMask.GenericWrite, Share = FileShare.ReadWrite
            }, token)).Handle;
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var service = new NetworkServiceShare(Guid.NewGuid(), "Test service", "127.0.0.1",
                ((IPEndPoint)listener.LocalEndpoint).Port, NetworkServiceProtocol.Tcp, true);
            store.Update(s =>
            {
                s.NetworkServices.Add(service);
                s.Rules.Add(new(Guid.NewGuid(), device.GroupIds[0], service.Id, "", 0, 0, false) { NetworkAllow = NetworkServiceAccess.Both });
                return true;
            });
            var append = new RpcRequest { Operation = "Write", Append = true, Handle = handle, Data = [4, 5], OutcomeId = 1 };
            await rpc.CallAsync(append, token);
            clock.Advance(45);

            // A real replacement challenge with no possession proof must leave the lease usable.
            using (var attacker = new TcpClient())
            using (var ephemeral = KeyAgreement.NewKey())
            using (var challenge = HybridKem.Generate())
            {
                await attacker.ConnectAsync(IPAddress.Loopback, options.Port, token);
                var stream = attacker.GetStream();
                await SecureTransport.WritePlainAsync(stream, new ClientHello(Wire.Version, device.PublicIdentity,
                    RandomNumberGenerator.GetBytes(32), ephemeral.ExportSubjectPublicKeyInfo())
                {
                    DeviceName = device.Name, AllowGenerationRenewal = true, CryptoSuite = Wire.CryptoSuite,
                    ClientPublicKey = device.ClientPublicKey, IdentityMlKemPublicKey = kem.ExportPublicKey(),
                    MlKemPublicKey = challenge.ExportPublicKey()
                }, token);
                var hello = await SecureTransport.ReadPlainAsync<ServerHello>(stream, token);
                Check(hello.Generation?.Intent == GenerationIntent.Replace, "The server proposes replacement only inside the renewal window");
                var (ciphertext, secret) = HybridKem.Encapsulate(hello.ServerMlKemPublicKey!);
                CryptographicOperations.ZeroMemory(secret);
                await SecureTransport.WritePlainAsync(stream, new ClientKeyExchange(ciphertext), token);
                await SecureTransport.ReadPlainAsync<ServerProof>(stream, token);
                await SecureTransport.WritePlainAsync(stream, new ClientProof(Convert.FromHexString(transport.Fingerprint)), token);
                Check(await stream.ReadAsync(new byte[1], token) == 0, "A diagnostic fingerprint cannot prove possession of the persistent keys");
            }
            await rpc.CallAsync(new() { Operation = "Ping" }, token);
            using var subordinate = new TcpClient();
            using var attached = await AuthenticatedClient.ConnectAsync(subordinate, "127.0.0.1", options.Port,
                device.PublicIdentity, key, kem, store.ServerId, token);
            Check(attached.Offer.Id == transport.Offer.Id && attached.Offer.Intent == GenerationIntent.Attach &&
                attached.Offer.RemainingMs <= 15000 && attached.Fingerprint != transport.Fingerprint,
                "Independent attachments cannot renew generation age or invalidate a primary after a failed proof");
            using var relaySocket = new TcpClient();
            using var relay = await AuthenticatedClient.ConnectAsync(relaySocket, "127.0.0.1", options.Port,
                device.PublicIdentity, key, kem, store.ServerId, token);
            await relay.SendAsync(new RpcRequest { Operation = "OpenNetworkService", Handle = service.Id,
                NetworkProtocol = NetworkServiceProtocol.Tcp, RequestId = 1 }, token);
            if ((await relay.ReceiveAsync<RpcResponse>(token)).Error is not null) throw new IOException("Test relay failed.");
            using var target = await listener.AcceptTcpClientAsync(token);
            using var freshSocket = new TcpClient();
            using var replacement = await Primary(freshSocket);
            using var resumed = new RpcClientSession(replacement);
            Check(replacement.Offer.Previous == transport.Offer.Id && replacement.Offer.Id != transport.Offer.Id &&
                replacement.Fingerprint != transport.Fingerprint && (await resumed.CallAsync(new()
                { Operation = "ResumeSession", Handle = ticket }, token)).Handle == ticket,
                "A fresh hybrid generation resumes the logical ticket with an independent session fingerprint");
            await resumed.CallAsync(append with { RecoveryAttempt = true }, token);
            var read = await resumed.CallAsync(new() { Operation = "Read", Handle = handle, Count = 8 }, token);
            Check(read.Data is [4, 5], "A handle survives replacement and a recovered append executes exactly once");
            try { await attached.ReceiveAsync<RpcResponse>(token); throw new InvalidOperationException("Old attachment survived"); }
            catch (IOException) { Check(true, "Replacement closes idle subordinate transports"); }
            try { await relay.ReceiveAsync<RelayFrame>(token); throw new InvalidOperationException("Old relay survived"); }
            catch (IOException) { Check(!listener.Pending(), "Replacement closes the active TCP relay without reconnecting its target"); }
            clock.Advance(60);
            try { await resumed.CallAsync(new() { Operation = "Ping" }, token); throw new InvalidOperationException("Expired lease admitted a ping"); }
            catch (Exception e) when (!token.IsCancellationRequested && e is IOException or OperationCanceledException)
            { Check(store.Sessions.Snapshot().Length == 0, "Server age limits apply independently of the client clock"); }
        }
        finally { CryptographicOperations.ZeroMemory(key); await server.StopAsync(CancellationToken.None); }
    }

    private static async Task RaceAsync(Device device, FileService files, CancellationToken token)
    {
        var clock = new CryptoTestClock();
        var registry = new CryptoSessionRegistry(clock);
        var policy = new CryptoSessionPolicy();
        using var secrets = new HandshakeSecrets();
        SecureTransport Candidate(bool primary) => new(Stream.Null, secrets.Keep(RandomNumberGenerator.GetBytes(72)), true,
            offer: registry.Propose(device, primary, policy), deviceIdentity: device.PublicIdentity, timeProvider: clock);
        using (var transient = Candidate(true))
        using (registry.Commit(device, transient))
            Check(registry.ConnectedDeviceIds().SequenceEqual([device.Id]), "A connected device appears in Overview");
        Check(registry.ConnectedDeviceIds().Length == 0 && registry.Snapshot().Length == 1,
            "A reusable generation without live connections is offline in Overview");
        using var initial = Candidate(true);
        using var old = registry.Commit(device, initial);
        using (var secondChannel = Candidate(false))
        using (registry.Commit(device, secondChannel))
            Check(registry.ConnectedDeviceIds().SequenceEqual([device.Id]),
                "Overview counts a device once across multiple active connections");
        Check(registry.ConnectedDeviceIds().SequenceEqual([device.Id]),
            "Closing a secondary channel keeps the device online");
        clock.Advance(45);
        using var stale = Candidate(false);
        using var left = Candidate(true);
        using var right = Candidate(true);
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task<IDisposable?> Commit(SecureTransport transport)
        {
            await start.Task;
            try { return registry.Commit(device, transport); }
            catch (RemoteException ex) when (ex.Code == "GenerationChanged") { return null; }
        }
        var a = Commit(left);
        var b = Commit(right);
        var queued = Task.Run(async () =>
        {
            await Task.Delay(Timeout.Infinite, initial.Retired).WaitAsync(token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            token.ThrowIfCancellationRequested();
            try
            {
                files.Execute(Guid.NewGuid(), device.Id, new() { Operation = "Open", Mode = FileMode.CreateNew,
                    Access = AccessMask.GenericWrite, Path = "/Team/stale.bin" }, device, null, transport: initial);
                return false;
            }
            catch (SessionExpiredException) { return true; }
        }, token);
        start.SetResult();
        using var first = await a;
        using var second = await b;
        Check((first is null) != (second is null) && await queued, "One concurrent replacement wins and a queued mutation cannot pass its old fence");
        Check(await Commit(stale) is null, "An in-flight attachment cannot join a different generation");
        old.Dispose();
        var winner = first is null ? right : left;
        winner.DemandActive();
        Check(registry.Snapshot().Length == 1, "Stale cleanup cannot remove the winning generation");
        using var pending = Candidate(false);
        registry.Reconcile([]);
        Check(await Commit(pending) is null && registry.Snapshot().Length == 0, "Removal prevents a stale attachment from recreating its generation");
        try { winner.DemandActive(); throw new InvalidOperationException("Admitted removed device"); }
        catch (SessionExpiredException) { Check(true, "Revocation is synchronous before socket teardown"); }
        registry.Shutdown();
        using var restart = Candidate(true);
        try { registry.Commit(device, restart); throw new InvalidOperationException("Registered after shutdown"); }
        catch (UnauthorizedAccessException) { Check(true, "Shutdown rejects late commits"); }
        Check(new CryptoSessionRegistry(clock).Propose(device, true, policy).Id != winner.Offer.Id,
            "A restarted registry cannot reuse the prior generation identifier");
    }
}
