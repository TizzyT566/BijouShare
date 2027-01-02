using System.Net;
using System.Net.Sockets;
using BijouShare.Shared;
using Microsoft.Extensions.Logging.Abstractions;

namespace BijouShare.Server;

internal static class PublishedServiceListenerTests
{
    private sealed class ReadyHost : IHostApplicationLifetime
    {
        public CancellationToken ApplicationStarted => new(true);
        public CancellationToken ApplicationStopping => default;
        public CancellationToken ApplicationStopped => default;
        public void StopApplication() { }
    }

    private static Socket Reserve(ProtocolType type, int port)
    {
        var socket = new Socket(AddressFamily.InterNetwork,
            type == ProtocolType.Tcp ? SocketType.Stream : SocketType.Dgram, type) { ExclusiveAddressUse = true };
        try { socket.Bind(new IPEndPoint(IPAddress.Loopback, port)); return socket; }
        catch { socket.Dispose(); throw; }
    }

    private static bool Free(ProtocolType type, int port)
    {
        try { using var socket = Reserve(type, port); return true; }
        catch (SocketException e) when (e.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied)
        { return false; }
    }

    private static int Available(int excluded)
    {
        // Sequential UDP allocations can all fall inside a Windows TCP reservation.
        for (var i = 0; i < 32; i++)
        {
            var port = Random.Shared.Next(16000, 49152);
            if (port != excluded && Free(ProtocolType.Tcp, port) && Free(ProtocolType.Udp, port)) return port;
        }
        throw new IOException("Could not find a free TCP and UDP test port.");
    }

    internal static async Task RunAsync(string root, Action<bool, string> check)
    {
        check(RelaySockets.IsClientAbort(SocketError.ConnectionAborted) &&
            RelaySockets.IsClientAbort(SocketError.ConnectionReset) &&
            !RelaySockets.IsClientAbort(SocketError.NotSocket),
            "Aborted TCP accepts are isolated from listener failures");
        const long twoHours = 7_200_000;
        const long twoMinutes = 120_000;
        check(NetworkRelayServer.IdleRemaining(NetworkServiceProtocol.Tcp, 0, twoHours - 1) == 1 &&
            NetworkRelayServer.IdleRemaining(NetworkServiceProtocol.Tcp, 0, twoHours) == 0 &&
            NetworkRelayServer.IdleRemaining(NetworkServiceProtocol.Tcp, twoHours - 1, twoHours) == twoHours - 1 &&
            NetworkRelayServer.IdleRemaining(NetworkServiceProtocol.Tcp, 3 * twoHours, 3 * twoHours + 10) == twoHours - 10 &&
            NetworkRelayServer.IdleRemaining(NetworkServiceProtocol.Udp, 0, twoMinutes) == 0 &&
            NetworkRelayServer.IdleRemaining(NetworkServiceProtocol.Udp, twoMinutes - 1, twoMinutes) == twoMinutes - 1,
            "Direct and published services expire after two idle hours for TCP and two idle minutes for UDP");
        var (store, options, owner, _, _) = ServerSelfTests.CreateFixture(Path.Combine(root, "local-listeners"));
        var original = Available(options.Port);
        var source = new PublishedShare(Guid.NewGuid(), "Service", "Network")
            { Protocol = NetworkServiceProtocol.Both, Port = original };
        var share = new PeerShare(Guid.NewGuid(), "Echo", true, owner.Id, owner.EnrollmentId, source);
        static bool BothFree(int port) => Free(ProtocolType.Tcp, port) && Free(ProtocolType.Udp, port);
        static bool BothBound(int port) => !Free(ProtocolType.Tcp, port) && !Free(ProtocolType.Udp, port);
        static void Reject(Action operation)
        {
            try { operation(); }
            catch (ArgumentException) { return; }
            throw new InvalidOperationException("Invalid server listener was accepted.");
        }

        PublishedServiceListeners Manager() => new(store, options, new ReadyHost(),
            NullLogger<PublishedServiceListeners>.Instance);
        using var manager = Manager();
        void Save(PeerShare item) => manager.Save(item.Id, state =>
        {
            state.PeerShares.RemoveAll(x => x.Id == item.Id);
            state.PeerShares.Add(item);
            return item;
        });
        string? Status(PublishedServiceListeners service) => store.Read(s => service.Status(s, s.PeerShares.Single()));
        await manager.StartAsync(default);
        var custom = 0;
        try
        {
            Save(share);
            check(Status(manager) == null && BothFree(original), "Published services have no server listener by default");
            foreach (var invalid in new[] { -1, 0, 65536, options.Port }) Reject(() => Save(share with { ListenerPort = invalid }));
            Reject(() => Save(share with { ListenerPort = original, Source = null }));
            Reject(() => Save(share with { ListenerPort = original, Source = new(Guid.NewGuid(), "Docs", "File") }));
            check(BothFree(original), "Invalid ports and non-network shares cannot create a listener");

            var enabled = share with { ListenerPort = original };
            Save(enabled);
            check(BothBound(original) && Status(manager) == "Waiting" &&
                !store.CanUseLocalListener(enabled, NetworkServiceProtocol.Tcp),
                "Both protocols stay reserved without admitting connections to an offline publisher");
            Save(enabled with { Name = "Renamed echo" });
            check(BothBound(original), "Renaming a service keeps the original listener");
            custom = Available(options.Port);
            using (Reserve(ProtocolType.Udp, custom))
            {
                Reject(() => Save(enabled with { ListenerPort = custom }));
                check(Free(ProtocolType.Tcp, custom) && BothBound(original) &&
                    store.Read(s => s.PeerShares.Single().ListenerPort) == original,
                    "A busy UDP port releases the provisional TCP socket and preserves the previous listener and settings");
            }
            Reject(() => Save(enabled with { Name = "", ListenerPort = custom }));
            check(BothFree(custom) && BothBound(original), "A rejected configuration releases both provisional sockets");
            Save(enabled with { ListenerPort = custom });
            check(BothFree(original) && BothBound(custom), "Changing the port releases only the old endpoints");
            Save(enabled with { ListenerPort = custom, Enabled = false });
            check(BothFree(custom) && Status(manager) == "Disabled", "Disabling a share closes both listeners");
            Save(enabled with { Source = source with { Protocol = NetworkServiceProtocol.Tcp } });
            check(!Free(ProtocolType.Tcp, original) && Free(ProtocolType.Udp, original), "TCP-only listener leaves UDP free");
            Save(share);
            check(BothFree(original), "Turning off the listener leaves the device share enabled and releases its port");
            Save(enabled with { Source = source with { Protocol = NetworkServiceProtocol.Udp }, ListenerPort = custom });
            check(Free(ProtocolType.Tcp, custom) && !Free(ProtocolType.Udp, custom), "UDP-only listener leaves TCP free");
        }
        finally { await manager.StopAsync(default); }

        store = new StateStore(options);
        check(BothFree(custom) && store.Read(s => s.PeerShares.Single().ListenerPort) == custom,
            "Shutdown closes sockets and the configured listener survives a state reload");
        using var restarted = Manager();
        using var occupied = Reserve(ProtocolType.Udp, custom);
        await restarted.StartAsync(default);
        try
        {
            restarted.Reconcile();
            check(Status(restarted) == "PortInUse", "A busy saved port is reported without stopping the service");
            occupied.Dispose();
            restarted.Reconcile();
            check(Status(restarted) == "Waiting" && !Free(ProtocolType.Udp, custom),
                "An available saved port can be restored without editing the share");
            restarted.Save(share.Id, s => { s.PeerShares.Clear(); return null; });
            check(BothFree(custom), "Deleting a share releases its listener immediately");
        }
        finally { await restarted.StopAsync(default); }
    }
}
