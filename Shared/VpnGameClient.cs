using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace BijouShare.Shared;

// The UDP destination always comes from the connected, pinned TCP socket.
// The remote server cannot name an arbitrary IP or port for this client.
internal sealed class VpnGameClient : IDisposable
{
    private readonly Socket socket;
    private readonly VpnGamePath path;
    private readonly IPEndPoint endpoint;
    private readonly VpnSubnet subnet;
    private readonly uint address;
    internal bool Active => path.Active;

    private VpnGameClient(Socket socket, IPEndPoint endpoint, SecureTransport transport, Guid share, Guid id,
        VpnSubnet subnet, uint address)
    {
        this.socket = socket;
        this.endpoint = endpoint;
        this.subnet = subnet;
        this.address = address;
        path = new(transport, share, id, socket, endpoint.Address, server: false);
    }

    internal static VpnGameClient? Open(IPEndPoint endpoint, SecureTransport transport, Guid share, Guid id,
        VpnSubnet subnet, uint address)
    {
        if (id == Guid.Empty) return null;
        if (endpoint.Address.IsIPv4MappedToIPv6) endpoint = new(endpoint.Address.MapToIPv4(), endpoint.Port);
        Socket? socket = null;
        try
        {
            socket = new(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            socket.Connect(endpoint);
            socket.Blocking = false;
            return new(socket, endpoint, transport, share, id, subnet, address);
        }
        catch (SocketException) { socket?.Dispose(); return null; }
        catch { socket?.Dispose(); throw; }
    }

    // The adapter validates the packet before calling this method.
    internal bool TrySend(ReadOnlySpan<byte> bytes) =>
        VpnGamePath.Eligible(bytes, subnet) && path.TrySend(bytes);

    internal async Task RunAsync(Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> deliver, CancellationToken token,
        Func<CancellationToken, Task>? waitForTraffic = null)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        var receive = ReceiveAsync();
        var probes = ProbesAsync();
        await Task.WhenAny(receive, probes);
        await stop.CancelAsync();
        try { await Task.WhenAll(receive, probes); }
        catch (SocketException) when (!token.IsCancellationRequested)
        {
            // Keep the ordered tunnel alive even when the local UDP socket fails.
            path.Dispose();
            await Task.Delay(Timeout.Infinite, token);
        }

        async Task ProbesAsync()
        {
            while (true)
            {
                stop.Token.ThrowIfCancellationRequested();
                if (waitForTraffic != null) await waitForTraffic(stop.Token);
                path.Probe();
                await Task.Delay(Active ? 250 : 750, stop.Token);
            }
        }

        async Task ReceiveAsync()
        {
            var wire = new byte[VpnDatagramCipher.WireSize + 1];
            var plain = new byte[VpnDatagramCipher.Maximum];
            try
            {
                while (true)
                {
                    int size;
                    try { size = await socket.ReceiveAsync(wire.AsMemory(), SocketFlags.None, stop.Token); }
                    catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.MessageSize)
                    { continue; }
                    if (size is < VpnDatagramCipher.Overhead + 28 or > VpnDatagramCipher.WireSize) continue;
                    var length = path.ReceivePacket(endpoint, wire.AsSpan(0, size), plain);
                    var packet = plain.AsMemory(0, length);
                    if (VpnGamePath.Eligible(packet.Span, subnet) &&
                        VpnPacket.AllowedAtAdapter(packet.Span, subnet, address, inbound: true))
                        await deliver(packet, stop.Token);
                }
            }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
    }

    public void Dispose()
    {
        path.Dispose();
        socket.Dispose();
    }
}
