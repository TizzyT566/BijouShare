using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using BijouShare.Shared;
using Microsoft.Extensions.Logging.Abstractions;

namespace BijouShare.Client;

internal static class NetworkListenerSelfTests
{
    private static UdpClient OccupyUdpOnly()
    {
        // A UDP-assigned ephemeral port may already be occupied or excluded
        // for TCP. Establish that TCP can bind before testing its rollback.
        for (int attempt = 0; attempt < 32; attempt++)
        {
            using var tcp = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
            tcp.Start();
            try { return new UdpClient((IPEndPoint)tcp.LocalEndpoint); }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied) { }
        }
        throw new IOException("No shared TCP/UDP loopback test port is available.");
    }

    internal static void Run(Action<bool, string> check)
    {
        CheckRelayRecovery(check);
        string directory = Path.Combine(Path.GetTempPath(), "BijouShare-network-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string path = Path.Combine(directory, "client.json");
            var settings = ClientSettings.Create("Network listener tests");
            settings.AttachPath(path);
            var id = new string('a', 64);
            var endpoint = settings.AddServer("127.0.0.1", 1, null, trustedServerId: id);
            var service = new NetworkServiceDescriptor(Guid.NewGuid(), "Test service", NetworkServiceProtocol.Both, 9, NetworkServiceAccess.Both);
            using var routes = new DriveConnections(settings, NullLoggerFactory.Instance);
            bool allow = false;
            int reservations = 0;
            IDisposable Guard(int port, NetworkServiceProtocol protocol)
            {
                if (!allow) throw new IOException("Windows could not protect this test listener.");
                reservations++;
                return new CancellationTokenSource();
            }
            using var manager = new NetworkServices(settings, routes, NullLoggerFactory.Instance, Guard);
            manager.ApplyCatalog(endpoint, [service], null);
            var alias = new ServerEndpoint { TrustedServerId = id, Host = "localhost", Port = 1 };
            var candidates = new[] { alias, endpoint }.GroupBy(e => e.TrustedServerId!).Single();
            check(manager.SelectEndpoint(candidates) == endpoint, "A healthy service catalog stays on the same endpoint across file drive changes");
            bool Reject(int port, string message)
            {
                try { manager.SetEnabledAsync(id, service.Id, true, port).GetAwaiter().GetResult(); return false; }
                catch (ArgumentException ex) { return ex.Message.Contains(message, StringComparison.OrdinalIgnoreCase); }
            }
            check(Reject(0, "65535") && Reject(65536, "65535"), "Network listeners reject local ports outside the TCP/UDP range");
            using var occupied = OccupyUdpOnly();
            int port = ((IPEndPoint)occupied.Client.LocalEndPoint!).Port;
            check(Reject(port, "protect"), "Local listeners fail closed when per-user protection is unavailable");
            allow = true;
            check(Reject(port, port.ToString()) && settings.NetworkListenerSnapshot().Length == 0,
                "A conflicting UDP port rolls back a dual-protocol listener without saving its selection");
            using (var reusable = new TcpListener(IPAddress.Loopback, port)) reusable.Start();
            occupied.Close();
            manager.SetEnabledAsync(id, service.Id, true, port).GetAwaiter().GetResult();
            try
            {
                var saved = ClientSettings.Load(path);
                check(saved.NetworkListenerSnapshot().Single().LocalPort == port,
                    "A listener's fingerprint, share and port persist in its Windows profile");
                int before = reservations;
                manager.ApplyCatalog(endpoint, [service with { Port = 18080 }], null);
                var updated = JsonSerializer.SerializeToElement(manager.Snapshot(), Wire.Json).GetProperty("services")[0];
                check(updated.GetProperty("suggestedPort").GetInt32() == 18080 && updated.GetProperty("localPort").GetInt32() == port &&
                    updated.GetProperty("listening").GetBoolean() && reservations == before,
                    "A new suggested port is visible without rebinding the active listener");
                manager.ApplyCatalog(endpoint, [], "Offline");
                bool Listening(NetworkServices source) => JsonSerializer.SerializeToElement(source.Snapshot(), Wire.Json)
                    .GetProperty("services")[0].GetProperty("listening").GetBoolean();
                check(Listening(manager) && settings.NetworkListenerSnapshot().Length == 1,
                    "A transient catalog failure preserves a listening service and its selection");
                manager.ApplyCatalog(endpoint, [], null);
                check(!Listening(manager), "Authoritative removal of a network service closes the listener");
                using var afterRestart = new NetworkServices(saved, routes, NullLoggerFactory.Instance, Guard);
                afterRestart.ApplyCatalog(saved.ServerSnapshot().Single(), [], "Waiting");
                using (var probe = new TcpListener(IPAddress.Loopback, port))
                {
                    bool reserved = false;
                    try { probe.Start(); }
                    catch (SocketException ex) when (ex.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied)
                    { reserved = true; }
                    check(reserved && !Listening(afterRestart),
                        "An offline restart reserves the protected port without advertising an unconfirmed listener as ready");
                }
                afterRestart.ApplyCatalog(saved.ServerSnapshot().Single(), [service], null);
                try { check(Listening(afterRestart), "An enabled listener binds its chosen port again when the server returns"); }
                finally { afterRestart.SetEnabledAsync(id, service.Id, false, null).GetAwaiter().GetResult(); }
                check(ClientSettings.Load(path).NetworkListenerSnapshot().Length == 0, "Disabling a listener persists across restarts");
            }
            finally { manager.SetEnabledAsync(id, service.Id, false, null).GetAwaiter().GetResult(); }
        }
        finally { Directory.Delete(directory, true); }
    }

    private static void CheckRelayRecovery(Action<bool, string> check)
    {
        var ticket = Guid.NewGuid();
        var ack = new RpcResponse { RequestId = 1, NetworkAccess = NetworkServiceAccess.Both, RelayVersion = RelayChannel.Version, RelayTicket = ticket };
        var legacy = ack with { RelayVersion = 0, RelayTicket = default };
        NetworkServiceListener.ValidateOpenReply(legacy, 0, default);
        NetworkServiceListener.ValidateOpenReply(ack, RelayChannel.Version, default);
        NetworkServiceListener.ValidateOpenReply(ack with { RelayReceived = 3 }, RelayChannel.Version, ticket);
        bool Reject(RpcResponse reply, Guid expected)
        {
            try { NetworkServiceListener.ValidateOpenReply(reply, RelayChannel.Version, expected); return false; }
            catch (InvalidDataException) { return true; }
        }
        check(Reject(legacy, default) && Reject(ack, Guid.NewGuid()) && Reject(ack with { RelayReceived = 1 }, default) &&
            Reject(ack with { RelayReceived = -1 }, ticket) && Reject(ack with { NetworkAccess = NetworkServiceAccess.None }, ticket),
            "Resumable relays reject protocol downgrades, substituted tickets, invalid watermarks and empty grants");
        check(NetworkServiceListener.IsTransient(new RemoteException("GenerationChanged")) &&
            NetworkServiceListener.IsTransient(new RemoteException("NetworkServiceBusy")) &&
            !NetworkServiceListener.IsTransient(new RemoteException("NetworkServiceExpired")) &&
            !NetworkServiceListener.IsTransient(new RemoteException("AccessDenied")) &&
            !NetworkServiceListener.IsTransient(new InvalidDataException()),
            "Relay recovery retries generation races and busy servers but stops on expired tickets, denials and malformed records");

        check(!RelayChannel.WindowFull(1023, 1023 * 2048, 0, true) && RelayChannel.WindowFull(1024, 1024 * 2048, 0, true) &&
            !RelayChannel.WindowFull(63, 63 * 65536, 0, false) && RelayChannel.WindowFull(64, 4 << 20, 0, false) &&
            !RelayChannel.WindowFull(64, 4 << 20, 0, true) && RelayChannel.WindowFull(256, 16 << 20, 0, true) &&
            RelayChannel.WindowFull(64, 4 << 20, 64 << 20, true),
            "Only confirmed TCP streams can grow beyond 4 MiB, within record, per-stream and shared limits");
        check(!RelayChannel.WindowFull(7, 7 * 65536, long.MaxValue, true) && RelayChannel.WindowFull(8, 8 * 65536, long.MaxValue, true) &&
            !RelayChannel.WindowFull(8, 8 * 4096, long.MaxValue, true) && RelayChannel.WindowFull(64, 64 * 32, long.MaxValue, true),
            "TCP senders retain a full acknowledgement interval when aggregate replay buffers are busy");
        using var queue = new RelayDatagramQueue();
        bool ordered = true;
        for (var i = 0; i < RelayDatagramQueue.MaxPackets; i++)
            ordered &= queue.TryWrite(BitConverter.GetBytes(i));
        check(ordered && !queue.TryWrite([]), "The per-peer UDP burst queue is packet bounded even for empty datagrams");
        for (var i = 0; i < RelayDatagramQueue.MaxPackets; i++)
        {
            using var packet = queue.ReadAsync(default).GetAwaiter().GetResult();
            ordered &= BitConverter.ToInt32(packet.Data.Span) == i;
        }
        var payload = new byte[32 * 1024];
        for (var i = 0; i < RelayDatagramQueue.MaxBytes / payload.Length; i++)
            ordered &= queue.TryWrite(payload);
        var full = !queue.TryWrite([0]);
        using var next = queue.ReadAsync(default).GetAwaiter().GetResult();
        check(ordered && full && next.Data.Length == payload.Length &&
            queue.TryWrite(payload), "UDP buffering preserves order, enforces a byte cap and reclaims space on delivery");
    }
}
