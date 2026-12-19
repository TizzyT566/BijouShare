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
    private readonly ConcurrentDictionary<IPEndPoint, Channel<byte[]>> peers = new();
    internal readonly RelaySetting Setting;
    internal bool Stopped => stop.IsCancellationRequested;
    private readonly Action<string> report;
    private readonly CancellationToken stop;

    public PortRelay(DirectoryClient directory, RelaySetting setting, Action<string> status)
    {
        if (setting.Port is < 1024 or > 65535 || !Enum.IsDefined(setting.Protocol))
            throw new ArgumentException("Choose a local port between 1024 and 65535.");
        client = directory.For(setting.Site);
        lifetime = CancellationTokenSource.CreateLinkedTokenSource(client.VerificationToken);
        stop = lifetime.Token;
        Setting = setting;
        report = status;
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
                var local = await tcp!.AcceptAsync(stop);
                if (!slots.Wait(0)) { local.Dispose(); continue; }
                _ = ServeTcp(local);
            }
        }
        catch (Exception ex) { Failed(ex); }
    }

    private async Task ServeTcp(Socket local)
    {
        try
        {
            local.NoDelay = true;
            await Relay(NetworkServiceProtocol.Tcp, rights => new(local, NetworkServiceProtocol.Tcp, rights, false), stop);
        }
        catch (Exception ex) { Failed(ex); }
        finally { local.Dispose(); slots.Release(); }
    }

    private async Task AcceptUdp()
    {
        var buffer = new byte[RelayFrame.MaxDatagramPayload];
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var received = await udp!.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), stop);
                var peer = (IPEndPoint)received.RemoteEndPoint;
                if (!peers.TryGetValue(peer, out var packets))
                {
                    if (!slots.Wait(0)) continue;
                    packets = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(32) { SingleReader = true, FullMode = BoundedChannelFullMode.DropOldest });
                    peers[peer] = packets;
                    _ = ServeUdp(peer, packets);
                }
                packets.Writer.TryWrite(buffer[..received.ReceivedBytes]);
            }
        }
        catch (Exception ex) { Failed(ex); }
    }

    private async Task ServeUdp(IPEndPoint peer, Channel<byte[]> packets)
    {
        using var idle = CancellationTokenSource.CreateLinkedTokenSource(stop);
        idle.CancelAfter(TimeSpan.FromMinutes(2));
        async ValueTask<RelayRecord> Read(CancellationToken token)
        {
            var bytes = await packets.Reader.ReadAsync(token);
            idle.CancelAfter(TimeSpan.FromMinutes(2));
            return RelayRecord.CopyDatagram(bytes);
        }
        async ValueTask Write(ReadOnlyMemory<byte> data, CancellationToken token)
        {
            await udp!.SendToAsync(data, SocketFlags.None, peer, token);
            idle.CancelAfter(TimeSpan.FromMinutes(2));
        }
        try { await Relay(NetworkServiceProtocol.Udp, rights => new(Read, Write, rights), idle.Token); }
        catch (Exception ex) { if (!idle.IsCancellationRequested) Failed(ex); }
        finally { peers.TryRemove(peer, out _); slots.Release(); }
    }

    private async Task Relay(NetworkServiceProtocol protocol, Func<NetworkServiceAccess, RelayChannel> create,
        CancellationToken token)
    {
        RelayChannel? pump = null;
        Guid ticket = default;
        NetworkServiceAccess rights = default;
        int retries = 0;
        try
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                    timeout.CancelAfter(TimeSpan.FromSeconds(10));
                    var link = await client.AuxiliaryAsync(timeout.Token);
                    using var socket = link.Socket;
                    using var secure = link.Transport;
                    if (!secure.SupportsRelayResume) throw new RemoteException("Update server to enable relaying");
                    await secure.SendAsync(new RpcRequest { RequestId = 1, Operation = "OpenNetworkService", Handle = Setting.Id,
                        NetworkProtocol = protocol, RelayVersion = RelayChannel.Version, RelayTicket = ticket,
                        RelayReceived = pump?.Received ?? 0 }, timeout.Token);
                    var reply = await secure.ReceiveAsync<RpcResponse>(timeout.Token);
                    if (reply.Error != null) throw new RemoteException(reply.Error);
                    if (reply.RequestId != 1 || reply.RelayVersion != RelayChannel.Version || reply.RelayTicket == Guid.Empty ||
                        reply.NetworkAccess == NetworkServiceAccess.None || !Enum.IsDefined(reply.NetworkAccess))
                        throw new InvalidDataException("Invalid relay acknowledgement.");
                    if (pump == null)
                    {
                        if (reply.RelayReceived != 0) throw new InvalidDataException();
                        rights = reply.NetworkAccess;
                        ticket = reply.RelayTicket;
                        pump = create(rights);
                    }
                    else
                    {
                        if (reply.NetworkAccess != rights || reply.RelayTicket != ticket) throw new UnauthorizedAccessException();
                        pump.Acknowledge(reply.RelayReceived);
                    }
                    retries = 0;
                    report($"127.0.0.1:{Setting.Port}");
                    if (await pump.PumpAsync(secure, token)) return;
                }
                catch (Exception ex) when (pump != null && retries++ < 3 && !token.IsCancellationRequested &&
                    ex is SocketException or EndOfStreamException or OperationCanceledException or SessionExpiredException)
                {
                    await Task.Delay(250 * retries, token);
                }
            }
        }
        finally { pump?.Dispose(); }
    }

    private void Failed(Exception ex)
    {
        if (!stop.IsCancellationRequested) report(DirectoryClient.Describe(ex));
    }

    public void Dispose()
    {
        lifetime.Cancel();
        tcp?.Dispose();
        udp?.Dispose();
        lifetime.Dispose();
    }
}
