using System.Threading.Channels;

namespace BijouShare.Shared;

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
