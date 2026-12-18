using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Principal;
using BijouShare.Shared;

namespace BijouShare.Client;

// The service accepts one immutable lease per connection. No path, command,
// existing adapter or route can be supplied by a client.
internal static class VpnBroker
{
    internal const byte Ready = 2, Denied = 3, Unregistered = 7;
    private const byte Conflict = 4, Driver = 5, Setup = 6;

    internal static byte ErrorCode(Exception e) => e switch
    {
        VpnConflictException => Conflict,
        FileNotFoundException or InvalidDataException or EntryPointNotFoundException or DllNotFoundException or BadImageFormatException => Driver,
        _ => Setup
    };

    internal static IOException Failure(byte status) => status switch
    {
        Denied => new VpnRestoreDeniedException(),
        Unregistered => new IOException("Exit the standalone client, then open the VPN page from the BijouShare Client service tray icon."),
        Conflict => new VpnConflictException("This VPN overlaps an existing network or another VPN on this PC."),
        Driver => new IOException("Wintun is missing or could not be verified. Repair the BijouShare Client installation."),
        _ => new IOException("Windows could not configure the Wintun adapter. Check the client service and available network addresses.")
    };

    internal static async Task PumpAsync(Stream pipe, VpnAdapterNative adapter, VpnAdapterRequest request,
        SecurityIdentifier owner, CancellationToken shutdown, Process worker)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
        var token = stop.Token;
        // Wintun waits on a native event. Keep this blocking operation off the
        // shared worker pool and never free the borrowed event until it returns.
        var outgoing = Task.Factory.StartNew(() =>
        {
            var frame = new byte[VpnPacket.Mtu + 2];
            var waits = adapter.ReadWaits(token);
            try
            {
                while (true)
                {
                    var count = adapter.Read(frame, waits, token);
                    var write = WritePacketAsync(pipe, frame, count, token);
                    if (!write.IsCompletedSuccessfully) write.AsTask().GetAwaiter().GetResult();
                    else write.GetAwaiter().GetResult();
                }
            }
            finally { Array.Clear(frame); }
        }, token, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        var incoming = DeliverAsync();
        var watcher = WatchAsync();
        await Task.WhenAny(outgoing, incoming, watcher);
        await stop.CancelAsync();
        await Task.WhenAll(outgoing, incoming, watcher);

        async Task DeliverAsync()
        {
            var reader = new PacketReader();
            while (true)
            {
                token.ThrowIfCancellationRequested();
                adapter.Write(await reader.ReadAsync(pipe, token));
            }
        }

        async Task WatchAsync()
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
            while (await timer.WaitForNextTickAsync(token))
            {
                if (worker.HasExited || !VpnConsent.IsApproved(owner, request)) return;
                VpnAdapterNetwork.CheckConflict(request.Subnet, request.Server, adapter.Luid);
            }
        }
    }

    // Byte-mode pipes can split a frame or return several complete frames.
    // Read whatever is available now, never wait to form a batch. The slice
    // remains valid until the sole consumer requests the next packet.
    internal sealed class PacketReader
    {
        private readonly byte[] buffer = new byte[4096];
        private int start, end;

        internal async ValueTask<ArraySegment<byte>> ReadAsync(Stream pipe, CancellationToken token)
        {
            while (true)
            {
                token.ThrowIfCancellationRequested();
                if (end - start >= 2)
                {
                    int count = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(start));
                    if (count is < 28 or > VpnPacket.Mtu) throw new InvalidDataException("Invalid Wintun packet length.");
                    if (end - start >= count + 2)
                    {
                        start += count + 2;
                        return new(buffer, start - count, count);
                    }
                }
                if (start > 0)
                {
                    buffer.AsSpan(start, end - start).CopyTo(buffer);
                    end -= start;
                    start = 0;
                }
                var read = await pipe.ReadAsync(buffer.AsMemory(end), token);
                if (read == 0) throw new EndOfStreamException();
                end += read;
            }
        }
    }

    internal static ValueTask WritePacketAsync(Stream pipe, byte[] frame, int count, CancellationToken token)
    {
        if (count is < 28 or > VpnPacket.Mtu) throw new InvalidDataException("Invalid Wintun packet length.");
        BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)count);
        return pipe.WriteAsync(frame.AsMemory(0, count + 2), token);
    }
}
