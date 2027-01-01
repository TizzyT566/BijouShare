using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Server;

internal sealed class PublishedServiceListener
{
    private readonly StateStore store;
    private readonly PeerShare share;
    private readonly SemaphoreSlim slots;
    private readonly ILogger logger;
    private readonly Socket? tcp, udp;
    private readonly CancellationTokenSource lifetime = new();
    private readonly CancellationToken stop;
    private readonly Lock gate = new();
    private readonly HashSet<Task> connections = [];
    private readonly Dictionary<IPEndPoint, DatagramPeer> peers = [];
    private int stopped;
    private bool started;
    internal Task Completion { get; private set; } = Task.CompletedTask;

    internal PublishedServiceListener(StateStore store, PeerShare share, SemaphoreSlim slots, ILogger logger)
    {
        this.store = store;
        this.share = share;
        this.slots = slots;
        this.logger = logger;
        stop = lifetime.Token;
        var protocol = share.Source!.Protocol;
        try
        {
            if (protocol.HasFlag(NetworkServiceProtocol.Tcp)) tcp = Bind(ProtocolType.Tcp);
            if (protocol.HasFlag(NetworkServiceProtocol.Udp)) udp = Bind(ProtocolType.Udp);
            tcp?.Listen(32);
        }
        catch { Stop(); throw; }

        Socket Bind(ProtocolType type)
        {
            var socket = new Socket(AddressFamily.InterNetwork,
                type == ProtocolType.Tcp ? SocketType.Stream : SocketType.Dgram, type);
            try
            {
                socket.ExclusiveAddressUse = true;
                if (type == ProtocolType.Udp) socket.ReceiveBufferSize = RelayDatagramQueue.MaxBytes;
                socket.Bind(new IPEndPoint(IPAddress.Loopback, share.ListenerPort!.Value));
                return socket;
            }
            catch { socket.Dispose(); throw; }
        }
    }

    internal bool Matches(PeerShare current) => !stop.IsCancellationRequested && current.SameListener(share);

    internal void Start()
    {
        started = true;
        Completion = RunAsync();
    }

    internal void Stop()
    {
        if (Interlocked.Exchange(ref stopped, 1) != 0) return;
        lifetime.Cancel();
        tcp?.Dispose();
        udp?.Dispose();
        if (!started) lifetime.Dispose();
    }

    private async Task RunAsync()
    {
        async Task Listen(Func<Task> accept)
        {
            try { await accept(); }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException or ObjectDisposedException)
            {
                if (!stop.IsCancellationRequested)
                    logger.LogWarning("Server listener at 127.0.0.1:{Port} stopped ({Reason})", share.ListenerPort, ex.Message);
            }
            finally { Stop(); }
        }
        try
        {
            await Task.WhenAll(tcp == null ? Task.CompletedTask : Listen(AcceptTcpAsync),
                udp == null ? Task.CompletedTask : Listen(AcceptUdpAsync));
        }
        finally
        {
            Stop();
            Task[] pending;
            lock (gate) pending = connections.ToArray();
            try { await Task.WhenAll(pending); }
            finally { lifetime.Dispose(); }
        }
    }

    private void Demand(NetworkServiceProtocol protocol)
    {
        stop.ThrowIfCancellationRequested();
        if (!store.CanUseLocalListener(share, protocol)) throw new UnauthorizedAccessException();
    }

    // Each accepted socket or UDP source owns one bounded slot, including
    // during handover. The authenticated publisher also has a device quota.
    private void Track(Func<Task> serve)
    {
        var task = Task.Run(async () =>
        {
            try { await serve(); }
            catch (Exception ex) when (ex is SocketException or IOException or OperationCanceledException or
                ObjectDisposedException or UnauthorizedAccessException or CryptographicException or InvalidDataException)
            {
                if (!stop.IsCancellationRequested)
                    logger.LogDebug("Local relay on port {Port} ended ({Reason})", share.ListenerPort, ex.GetType().Name);
            }
            finally { slots.Release(); }
        });
        lock (gate) connections.Add(task);
        _ = task.ContinueWith(t => { lock (gate) connections.Remove(t); }, CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    internal static bool IsClientAbort(SocketError error) =>
        error is SocketError.ConnectionAborted or SocketError.ConnectionReset;

    // Match the two-hour idle limit on ordinary network service TCP leases.
    // The channel clock survives key renewal and advances on data in either direction.
    internal static long TcpIdleRemaining(long lastActive, long now) =>
        Math.Max(0, 7_200_000 - (now - lastActive));

    private async Task AcceptTcpAsync()
    {
        while (!stop.IsCancellationRequested)
        {
            Socket? socket = null;
            try
            {
                socket = await tcp!.AcceptAsync(stop);
                if (socket.RemoteEndPoint is not IPEndPoint remote || !IPAddress.IsLoopback(remote.Address) ||
                    !store.CanUseLocalListener(share, NetworkServiceProtocol.Tcp) || !slots.Wait(0))
                {
                    socket.Dispose();
                    continue;
                }
            }
            catch (SocketException ex) when (IsClientAbort(ex.SocketErrorCode) ||
                socket != null && ex.SocketErrorCode == SocketError.NotConnected)
            {
                // A client may disconnect before AcceptAsync or the endpoint
                // query completes. Keep all other connections and UDP peers.
                socket?.Dispose();
                continue;
            }
            Track(() => ServeTcpAsync(socket));
        }
    }

    private async Task ServeTcpAsync(Socket socket)
    {
        using (socket)
        {
            socket.NoDelay = true;
            using var channel = new RelayChannel(socket, NetworkServiceProtocol.Tcp, NetworkServiceAccess.Both,
                server: false, () => Demand(NetworkServiceProtocol.Tcp));
            using var connection = CancellationTokenSource.CreateLinkedTokenSource(stop);
            var relay = store.Publishers.ServeLocalAsync(store, share, NetworkServiceProtocol.Tcp, channel, connection.Token);
            try
            {
                // Recheck only when the previous deadline arrives. Active streams
                // need no periodic polling or per-packet timer updates.
                while (!relay.IsCompleted)
                {
                    var remaining = TcpIdleRemaining(channel.LastActive, Environment.TickCount64);
                    if (remaining == 0)
                    {
                        await connection.CancelAsync();
                        break;
                    }
                    try { await relay.WaitAsync(TimeSpan.FromMilliseconds(remaining)); }
                    catch (TimeoutException) { /* Reread LastActive before canceling. */ }
                }
                await relay;
            }
            catch
            {
                // A truncated stream must not look like a clean end of file.
                try { socket.LingerState = new LingerOption(true, 0); }
                catch (SocketException) { /* The peer has already closed the socket. */ }
                throw;
            }
        }
    }

    private sealed class DatagramPeer : IDisposable
    {
        internal readonly RelayDatagramQueue Queue = new();
        internal readonly CancellationTokenSource Idle = new();
        internal void Touch() => Idle.CancelAfter(TimeSpan.FromMinutes(2));
        public void Dispose() { Queue.Dispose(); Idle.Dispose(); }
    }

    private async Task AcceptUdpAsync()
    {
        var buffer = new byte[RelayFrame.MaxDatagramPayload];
        var any = new IPEndPoint(IPAddress.Loopback, 0);
        try
        {
            while (!stop.IsCancellationRequested)
            {
                SocketReceiveFromResult packet;
                try { packet = await udp!.ReceiveFromAsync(buffer.AsMemory(), SocketFlags.None, any, stop); }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionReset) { continue; }
                if (packet.RemoteEndPoint is not IPEndPoint source || !IPAddress.IsLoopback(source.Address) ||
                    !store.CanUseLocalListener(share, NetworkServiceProtocol.Udp)) continue;
                lock (gate)
                {
                    if (!peers.TryGetValue(source, out var peer))
                    {
                        if (!slots.Wait(0)) continue;
                        peers[source] = peer = new();
                        Track(() => ServeUdpAsync(source, peer));
                    }
                    peer.Touch();
                    peer.Queue.TryWrite(buffer.AsSpan(0, packet.ReceivedBytes));
                }
            }
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    private async Task ServeUdpAsync(IPEndPoint source, DatagramPeer peer)
    {
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(stop, peer.Idle.Token);
            async ValueTask Deliver(ReadOnlyMemory<byte> packet, CancellationToken token)
            {
                if (await udp!.SendToAsync(packet, SocketFlags.None, source, token) != packet.Length)
                    throw new IOException("Incomplete loopback datagram.");
                peer.Touch();
            }
            using var channel = new RelayChannel(peer.Queue.ReadAsync, Deliver, NetworkServiceAccess.Both,
                () => Demand(NetworkServiceProtocol.Udp));
            await store.Publishers.ServeLocalAsync(store, share, NetworkServiceProtocol.Udp, channel, linked.Token);
        }
        finally
        {
            lock (gate) peers.Remove(source);
            peer.Dispose();
        }
    }
}
