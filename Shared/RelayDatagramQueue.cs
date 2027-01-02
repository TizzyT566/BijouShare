using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;

namespace BijouShare.Shared;

// One association per local UDP endpoint. The listener holds its map lock
// while dispatching and removing peers, including during a key change.
internal sealed class RelayDatagramPeer : IDisposable
{
    internal readonly RelayDatagramQueue Queue = new();
    private readonly CancellationTokenSource idle = new();
    internal CancellationToken Idle => idle.Token;
    internal void Touch() => idle.CancelAfter(TimeSpan.FromMinutes(2));

    // A late ICMP response or one oversized packet belongs to one sender.
    // It must not close the UDP listener or a TCP listener sharing its port.
    internal static bool IsPacketError(SocketException error) =>
        error.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionRefused or SocketError.MessageSize;

    internal void RemoveFrom(Dictionary<IPEndPoint, RelayDatagramPeer> peers, IPEndPoint source)
    {
        // A new packet can replace an expired association before its old
        // worker has finished releasing the transport.
        if (peers.GetValueOrDefault(source) == this) peers.Remove(source);
    }

    public void Dispose() { Queue.Dispose(); idle.Dispose(); }
}

internal sealed class RelayDatagramQueue : IDisposable
{
    // Buffer ordinary media bursts during authentication or rekeying. Both
    // caps matter: a datagram may be empty or nearly 64 KiB.
    internal const int MaxPackets = 512, MaxBytes = 1 << 20;
    private readonly Channel<RelayRecord> channel = Channel.CreateBounded<RelayRecord>(new BoundedChannelOptions(MaxPackets)
    { SingleReader = true, SingleWriter = true, FullMode = BoundedChannelFullMode.Wait });
    private int bytes;

    // Exactly one writer. Never stall every local sender behind a slow peer.
    internal bool TryWrite(ReadOnlySpan<byte> data)
    {
        if (data.Length > MaxBytes - Volatile.Read(ref bytes) || channel.Reader.Count >= MaxPackets) return false;
        var frame = RelayRecord.CopyDatagram(data);
        Interlocked.Add(ref bytes, data.Length);
        if (channel.Writer.TryWrite(frame)) return true;
        frame.Dispose();
        Interlocked.Add(ref bytes, -data.Length);
        return false;
    }

    internal async ValueTask<RelayRecord> ReadAsync(CancellationToken cancellation)
    {
        var packet = await channel.Reader.ReadAsync(cancellation);
        Interlocked.Add(ref bytes, -packet.Data.Length);
        return packet;
    }

    public void Dispose()
    {
        channel.Writer.TryComplete();
        while (channel.Reader.TryRead(out var packet)) packet.Dispose();
    }
}
