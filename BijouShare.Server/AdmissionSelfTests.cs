using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BijouShare.Shared;
using Microsoft.Extensions.Logging.Abstractions;

namespace BijouShare.Server;

internal static class AdmissionSelfTests
{
    private static void Check(bool ok, string label)
    {
        if (!ok) throw new InvalidOperationException("FAIL: " + label);
        Console.WriteLine("PASS: " + label);
    }

    internal static async Task RunAsync()
    {
        ServerConnectionDefaultsTests.Run(Check);
        foreach (var (option, max) in new[]
        {
            (nameof(ServerOptions.MaxConnections), 4096),
            (nameof(ServerOptions.MaxPendingHandshakes), 1024),
            (nameof(ServerOptions.MaxPendingHandshakesPerAddress), 1024),
            (nameof(ServerOptions.MaxConcurrentHandshakes), 128),
            (nameof(ServerOptions.MaxDeviceRelays), 256)
        })
        {
            foreach (var invalid in new[] { 0, max + 1 })
            {
                var options = new ServerOptions();
                typeof(ServerOptions).GetProperty(option)!.SetValue(options, invalid);
                try { _ = new ConnectionAdmission(options); throw new InvalidOperationException("Accepted invalid " + option); }
                catch (ArgumentException e) when (e.Message.Contains(option, StringComparison.Ordinal)) { }
            }
        }
        Check(true, "Admission startup validation identifies each invalid option");
        CheckDefaultCapacity();

        var pool = new ConnectionAdmission(new()
        {
            MaxPendingHandshakes = 2, MaxPendingHandshakesPerAddress = 1,
            MaxConcurrentHandshakes = 1, MaxConnections = 2, MaxDeviceRelays = 1
        });
        ConnectionAdmission.Ticket? Accept(string ip) => pool.TryAccept(SourceAddress.Key(IPAddress.Parse(ip)), out _);
        using var a = Accept("192.0.2.1")!;
        using var b = Accept("2001:db8:1::1")!;
        Check(a is not null && b is not null && Accept("192.0.2.2") is null && pool.Counts == (2, 2, 0, 0),
            "Distinct sources cannot exceed the pre-authentication pool");
        var device = Guid.NewGuid();
        Check(a!.TryPromote(false) && a.TryStartRelay(device) && Accept("2001:db8:1::2") is null,
            "Promotion releases only the admitted source and IPv6 peers share a /64 limit");
        using var c = Accept("::ffff:192.0.2.1")!;
        Check(b!.TryPromote(false) && !b.TryStartRelay(device) && b.TryStartRelay(Guid.NewGuid()) &&
            Accept("192.0.2.1") is null && !c.TryPromote(false) && pool.Counts == (1, 1, 2, 2),
            "Mapped IPv4 shares a quota, relay limits are device-specific and failed promotions retain pending slots");
        a.Dispose();
        a.Dispose();
        Check(c.TryPromote(false) && c.TryStartRelay(device), "A closed transport releases its device budget exactly once");
        b.Dispose();
        c.Dispose();
        Check(pool.Counts == (0, 0, 0, 0), "No stale address or device counters remain after disconnects");

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        using (await pool.AcquireCryptoAsync(token))
        using (var cancel = new CancellationTokenSource())
        {
            var queued = pool.AcquireCryptoAsync(cancel.Token);
            Check(!queued.IsCompleted, "A saturated proof worker pool queues work within the pending socket budget");
            cancel.Cancel();
            try { using var unexpected = await queued; throw new InvalidOperationException("Cancelled worker admitted"); }
            catch (OperationCanceledException) { }
        }
        using (await pool.AcquireCryptoAsync(token)) { }
        await CheckServerAsync(token);
    }

    private static void CheckDefaultCapacity()
    {
        var pool = new ConnectionAdmission(new());
        var tickets = new List<ConnectionAdmission.Ticket>();
        ConnectionAdmission.Ticket Connect()
        {
            var item = pool.TryAccept("127.0.0.1", out _) ?? throw new InvalidOperationException("Pending limit reached");
            tickets.Add(item);
            if (!item.TryPromote(false)) throw new InvalidOperationException("Connection limit reached");
            return item;
        }
        var device = Guid.NewGuid();
        try
        {
            for (int i = 0; i < 128; i++)
                if (!Connect().TryStartRelay(device)) throw new InvalidOperationException($"Relay {i + 1} rejected");
            var next = Connect();
            using (var detached = tickets[0].TransferRelaySlot())
            {
                tickets[0].Dispose();
                Check(!next.TryStartRelay(device) && Connect().TryStartRelay(Guid.NewGuid()),
                    "A detached relay counts toward the 128 relays per device without blocking another device");
            }
            Check(next.TryStartRelay(device), "Closing a detached relay makes its slot available immediately");
            while (pool.Counts.Established < 512) Connect();
            using var excess = pool.TryAccept("127.0.0.1", out _)!;
            Check(!excess.TryPromote(false) && pool.Counts.Established == 512,
                "The server default admits 512 authenticated transports and rejects excess connections");
        }
        finally { foreach (var ticket in tickets) ticket.Dispose(); }
        Check(pool.Counts == (0, 0, 0, 0), "A full connection pool drains without leaking device or address quota");
    }

    private static async Task CheckServerAsync(CancellationToken token)
    {
        using var kem = HybridKem.Generate();
        var clock = new CryptoTestClock();
        var root = Path.GetFullPath(Path.Combine("artifacts", "admission-tests", Guid.NewGuid().ToString("N")));
        var (store, options, device, key, _) = ServerSelfTests.CreateFixture(root, kem, clock);
        options.MaxPendingHandshakes = 3;
        options.MaxPendingHandshakesPerAddress = 2;
        options.MaxConnections = 1;
        using var audit = new AuditLog(store, NullLogger<AuditLog>.Instance);
        using var files = new FileService(store, audit);
        using var server = new FileServer(options, store, files, audit, NullLogger<FileServer>.Instance);
        await server.StartAsync(token);
        Task<SecureTransport> Connect(TcpClient socket) => AuthenticatedClient.ConnectDeviceAsync(socket, "127.0.0.1",
            options.Port, device.PublicIdentity, device.Name, key, kem, token, store.ServerId);
        async Task WaitPending(int count)
        {
            while (server.Admission.Counts.Pending != count) await Task.Delay(10, token);
        }
        static async Task Closed(TcpClient socket, CancellationToken deadline)
        {
            try
            {
                if (await socket.GetStream().ReadAsync(new byte[1], deadline) != 0)
                    throw new InvalidOperationException("Expected a closed socket");
            }
            catch (IOException) when (!deadline.IsCancellationRequested) { }
        }
        using var shutdownProbe = new TcpClient();
        using var replacementSocket = new TcpClient();
        try
        {
            // Simulate a second address without relying on extra local addresses being installed.
            using var flood = server.Admission.TryAccept("192.0.2.5", out _)!;
            using var flood2 = server.Admission.TryAccept("192.0.2.5", out _)!;
            using var valid = new TcpClient();
            using var primary = await Connect(valid);
            using var session = new RpcClientSession(primary);
            Check(server.Admission.Counts == (2, 1, 1, 0), "An enrolled client connects during another source's idle flood");
            flood.Dispose();
            flood2.Dispose();
            using var idle = new TcpClient();
            using var partial = new TcpClient();
            await idle.ConnectAsync(IPAddress.Loopback, options.Port, token);
            await partial.ConnectAsync(IPAddress.Loopback, options.Port, token);
            await partial.GetStream().WriteAsync(new byte[] { 0, 0 }, token);
            await WaitPending(2);
            using var excess = new TcpClient();
            await excess.ConnectAsync(IPAddress.Loopback, options.Port, token);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(4.5));
            await Closed(excess, deadline.Token);
            await session.CallAsync(new() { Operation = "Ping" }, token);
            await Task.Delay(1700, token);
            await partial.GetStream().WriteAsync(new byte[] { 0, 64, 123 }, token);
            await Task.WhenAll(Closed(idle, deadline.Token), Closed(partial, deadline.Token));
            await WaitPending(0);
            Check(audit.Recent().Any(e => e.Action == "ConnectionRejected" && e.Result == "AddressLimit"),
                "Single-source overload is audited and partial reads cannot extend the three-second deadline");

            clock.Advance(45);
            using var overlap = server.Admission.TryAccept("192.0.2.5", out _)!;
            if (!overlap.TryPromote(true)) throw new InvalidOperationException("Expected reserved overlap");
            using var excessRenewal = new TcpClient();
            try { using var unexpected = await Connect(excessRenewal); throw new InvalidOperationException("Unbounded overlap"); }
            catch (RemoteException e) when (e.Code == "ServerBusy") { }
            await session.CallAsync(new() { Operation = "Ping" }, token);
            overlap.Dispose();
            using var replacement = await Connect(replacementSocket);
            Check(replacement.Offer.Intent == GenerationIntent.Replace && replacement.Offer.Previous == primary.Offer.Id,
                "A failed renewal preserves the old generation and a proven replacement can hand over at capacity");
            await shutdownProbe.ConnectAsync(IPAddress.Loopback, options.Port, token);
            await WaitPending(1);
            await server.StopAsync(token);
            Check(server.Admission.Counts == (0, 0, 0, 0), "Shutdown drains accepted and authenticated sockets");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            await server.StopAsync(CancellationToken.None);
        }
    }
}
