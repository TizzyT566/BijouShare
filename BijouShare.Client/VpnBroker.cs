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
            while (true)
            {
                var packet = adapter.Read(token);
                WritePacketAsync(pipe, packet, token).GetAwaiter().GetResult();
            }
        }, token, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        var incoming = DeliverAsync();
        var watcher = WatchAsync();
        await Task.WhenAny(outgoing, incoming, watcher);
        await stop.CancelAsync();
        await Task.WhenAll(outgoing, incoming, watcher);

        async Task DeliverAsync()
        {
            while (true)
            {
                token.ThrowIfCancellationRequested();
                adapter.Write(await ReadPacketAsync(pipe, token));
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

    internal static async Task<byte[]> ReadPacketAsync(Stream pipe, CancellationToken token)
    {
        var header = new byte[2];
        await pipe.ReadExactlyAsync(header, token);
        int count = BinaryPrimitives.ReadUInt16BigEndian(header);
        if (count is < 28 or > VpnPacket.Mtu) throw new InvalidDataException("Invalid Wintun packet length.");
        var packet = new byte[count];
        await pipe.ReadExactlyAsync(packet, token);
        return packet;
    }

    internal static Task WritePacketAsync(Stream pipe, byte[] packet, CancellationToken token)
    {
        if (packet.Length is < 28 or > VpnPacket.Mtu) throw new InvalidDataException("Invalid Wintun packet length.");
        var frame = new byte[packet.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)packet.Length);
        packet.CopyTo(frame, 2);
        return pipe.WriteAsync(frame, token).AsTask();
    }
}
