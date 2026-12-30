using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using BijouShare.Shared;

namespace BijouShare.Client;

// Explicitly opt-in device-local listener. Loopback does not provide app authentication.
internal sealed class PortRelay : IDisposable
{
    private readonly ClientSettings client;
    private readonly CancellationTokenSource lifetime;
    private readonly Socket? tcp, udp;
    private readonly SemaphoreSlim slots = new(24, 24);
    private readonly ConcurrentDictionary<IPEndPoint, Channel<RelayRecord>> peers = new();
    internal readonly RelaySetting Setting;
    internal bool Stopped => stop.IsCancellationRequested;
    private readonly Action<string> report;
    private readonly CancellationToken stop;
    private readonly Func<CancellationToken>? currentNetwork;
    private int disposed;

    public PortRelay(DirectoryClient directory, RelaySetting setting, Action<string> status,
        Func<CancellationToken>? currentNetwork = null)
    {
        if (setting.Port is < 1024 or > 65535 || !Enum.IsDefined(setting.Protocol))
            throw new ArgumentException("Choose a local port between 1024 and 65535.");
        client = directory.For(setting.Site);
        lifetime = CancellationTokenSource.CreateLinkedTokenSource(client.VerificationToken);
        stop = lifetime.Token;
        Setting = setting;
        report = status;
        this.currentNetwork = currentNetwork;
        var endpoint = new IPEndPoint(IPAddress.Loopback, setting.Port);
        try
        {
            if (setting.Protocol.HasFlag(NetworkServiceProtocol.Tcp))
            {
                tcp = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                tcp.Bind(endpoint);
                tcp.Listen(16);
            }
            if (setting.Protocol.HasFlag(NetworkServiceProtocol.Udp))
            {
                udp = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                udp.Bind(endpoint);
            }
        }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied)
        {
            Dispose();
            throw new ArgumentException($"Port {setting.Port} is reserved or already in use. Choose another port.", ex);
        }
        catch { Dispose(); throw; }
    }

    public void Start()
    {
        report($"127.0.0.1:{Setting.Port}");
        if (tcp != null) _ = Task.Run(AcceptTcp);
        if (udp != null) _ = Task.Run(AcceptUdp);
    }

    private async Task AcceptTcp()
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                Socket local;
                try { local = await tcp!.AcceptAsync(stop); }
                catch (SocketException e) when (e.SocketErrorCode is SocketError.ConnectionAborted or SocketError.ConnectionReset)
                { continue; }
                if (local.RemoteEndPoint is not IPEndPoint remote || !IPAddress.IsLoopback(remote.Address) ||
                    !slots.Wait(0)) { local.Dispose(); continue; }
                _ = Task.Run(() => ServeTcp(local));
            }
        }
        catch (Exception ex) { Failed(ex); Dispose(); }
    }

    private async Task ServeTcp(Socket local)
    {
        try
        {
            local.NoDelay = true;
            await Relay(NetworkServiceProtocol.Tcp, rights => new(local, NetworkServiceProtocol.Tcp, rights, false), stop);
        }
        catch (Exception ex)
        {
            // Don't let the local app mistake an interrupted transfer for EOF.
            try { local.LingerState = new LingerOption(true, 0); } catch (SocketException) { }
            Failed(ex);
        }
        finally { local.Dispose(); slots.Release(); }
    }

    private async Task AcceptUdp()
    {
        var buffer = new byte[RelayFrame.MaxDatagramPayload];
        var any = new IPEndPoint(IPAddress.Any, 0);
        try
        {
            while (!stop.IsCancellationRequested)
            {
                SocketReceiveFromResult received;
                try { received = await udp!.ReceiveFromAsync(buffer, SocketFlags.None, any, stop); }
                catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionReset) { continue; }
                var peer = (IPEndPoint)received.RemoteEndPoint;
                if (!IPAddress.IsLoopback(peer.Address)) continue;
                if (!peers.TryGetValue(peer, out var packets))
                {
                    if (!slots.Wait(0)) continue;
                    packets = Channel.CreateBounded<RelayRecord>(new BoundedChannelOptions(32)
                        { SingleReader = true, FullMode = BoundedChannelFullMode.DropOldest }, static dropped => dropped.Dispose());
                    peers[peer] = packets;
                    _ = Task.Run(() => ServeUdp(peer, packets));
                }
                // Copy once into the encryption-ready rental, including for zero-length datagrams.
                var packet = RelayRecord.CopyDatagram(buffer.AsSpan(0, received.ReceivedBytes));
                if (!packets.Writer.TryWrite(packet)) packet.Dispose();
            }
        }
        catch (Exception ex) { Failed(ex); Dispose(); }
    }

    private async Task ServeUdp(IPEndPoint peer, Channel<RelayRecord> packets)
    {
        using var idle = CancellationTokenSource.CreateLinkedTokenSource(stop);
        idle.CancelAfter(TimeSpan.FromMinutes(2));
        async ValueTask<RelayRecord> Read(CancellationToken token)
        {
            var packet = await packets.Reader.ReadAsync(token);
            idle.CancelAfter(TimeSpan.FromMinutes(2));
            return packet;
        }
        async ValueTask Write(ReadOnlyMemory<byte> data, CancellationToken token)
        {
            if (await udp!.SendToAsync(data, SocketFlags.None, peer, token) != data.Length)
                throw new IOException("Incomplete UDP datagram.");
            idle.CancelAfter(TimeSpan.FromMinutes(2));
        }
        try { await Relay(NetworkServiceProtocol.Udp, rights => new(Read, Write, rights), idle.Token); }
        catch (Exception ex) { if (!idle.IsCancellationRequested) Failed(ex); }
        finally
        {
            packets.Writer.TryComplete();
            peers.TryRemove(peer, out _);
            while (packets.Reader.TryRead(out var packet)) packet.Dispose();
            slots.Release();
        }
    }

    private async Task Relay(NetworkServiceProtocol protocol, Func<NetworkServiceAccess, RelayChannel> create,
        CancellationToken token)
    {
        RelayChannel? pump = null;
        Guid ticket = default;
        NetworkServiceAccess rights = default;
        try
        {
            while (true)
            {
                token.ThrowIfCancellationRequested();
                var link = await OpenAsync(protocol, ticket, pump?.Received ?? 0, token);
                using var socket = link.Socket;
                using var secure = link.Secure;
                var reply = link.Reply;
                if (pump == null)
                {
                    rights = reply.NetworkAccess;
                    ticket = reply.RelayTicket;
                    pump = create(rights);
                }
                else
                {
                    if (reply.NetworkAccess != rights) throw new UnauthorizedAccessException();
                    pump.Acknowledge(reply.RelayReceived);
                }
                using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token, link.Network);
                token.ThrowIfCancellationRequested();
                report($"127.0.0.1:{Setting.Port}");
                // Only a clean detach is resumable. A partial local delivery must fail closed.
                if (await pump.PumpAsync(secure, lifetime.Token)) return;
            }
        }
        finally { pump?.Dispose(); }
    }

    private async Task<(TcpClient Socket, SecureTransport Secure, RpcResponse Reply, CancellationToken Network)>
        OpenAsync(NetworkServiceProtocol protocol, Guid ticket, long received, CancellationToken token)
    {
        // Leave room inside the server's 12-second detach grace for a handover.
        bool resume = ticket != Guid.Empty;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(resume ? 9 : client.RequestTimeoutSeconds));
        int delay = 75;
        for (int retries = 0; ; retries++)
        {
            var network = currentNetwork?.Invoke() ?? default;
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token, network);
            if (resume) attempt.CancelAfter(TimeSpan.FromSeconds(3));
            bool requested = false;
            try
            {
                var cancel = attempt.Token;
                cancel.ThrowIfCancellationRequested();
                var (socket, secure) = await client.AuxiliaryAsync(cancel);
                try
                {
                    if (!secure.SupportsRelayResume) throw new RemoteException("Update server to enable relaying");
                    requested = true;
                    await secure.SendAsync(new RpcRequest { RequestId = 1, Operation = "OpenNetworkService", Handle = Setting.Id,
                        AcceptCompression = secure.SupportsCompression, NetworkProtocol = protocol,
                        RelayVersion = RelayChannel.Version, RelayTicket = ticket, RelayReceived = received }, cancel);
                    var reply = await secure.ReceiveAsync<RpcResponse>(cancel);
                    if (reply.Error != null) throw new RemoteException(reply.Error);
                    if (reply.RequestId != 1 || reply.RelayVersion != RelayChannel.Version || reply.RelayTicket == Guid.Empty ||
                        (resume ? reply.RelayTicket != ticket : reply.RelayReceived != 0) ||
                        reply.NetworkAccess == NetworkServiceAccess.None || !Enum.IsDefined(reply.NetworkAccess))
                        throw new InvalidDataException("Invalid relay acknowledgement.");
                    secure.CompressRelay = secure.SupportsCompression && reply.Compression;
                    return (socket, secure, reply, network);
                }
                catch { secure.Dispose(); socket.Dispose(); throw; }
            }
            catch (Exception ex) when (!deadline.IsCancellationRequested && Transient(ex) &&
                (resume || !requested && retries < 2))
            {
                // Never repeat an initial open once the target may have been contacted.
                await Task.Delay(Random.Shared.Next(delay, delay * 2), deadline.Token);
                delay = Math.Min(delay * 2, 1000);
            }
        }
    }

    private static bool Transient(Exception error) => error switch
    {
        RemoteException remote => remote.Code is "Disconnected" or "Timeout" or "GenerationChanged" or "ServerBusy" or
            "NetworkServiceBusy" or "RelayUnavailable",
        InvalidDataException => false,
        IOException or SocketException or OperationCanceledException or ObjectDisposedException => true,
        _ => false
    };

    private void Failed(Exception ex)
    {
        if (!stop.IsCancellationRequested) report(DirectoryClient.Describe(ex));
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        lifetime.Cancel();
        tcp?.Dispose();
        udp?.Dispose();
        lifetime.Dispose();
    }
}
