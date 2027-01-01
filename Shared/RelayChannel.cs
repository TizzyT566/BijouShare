using System.Buffers;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;

namespace BijouShare.Shared;

// One logical application socket, one pump at a time, successive authenticated
// transports. Only the sender owns the replay queue. The receiver publishes
// cumulative acknowledgements after complete socket writes (including FIN).
internal sealed class RelayChannel : IDisposable
{
    internal const int Version = 1;
    private const int Window = 64;
    private const int AckInterval = 8;
    // Keep header, length and authentication tag in the same 64 KiB pool bucket.
    private const int Chunk = 65536 - 32;
    private readonly Queue<RelayRecord> pending = new();
    private readonly SemaphoreSlim advanced = new(0, 1);
    private readonly Socket? socket;
    private readonly Func<CancellationToken, ValueTask<RelayRecord>>? readDatagram;
    private readonly Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask>? writeDatagram;
    private readonly Action? checkPolicy;
    private readonly bool tcp, server, canRead, canWrite;
    private long issued, acknowledged, received, sentEnd, bytesSent, bytesReceived;
    private long lastActive = Environment.TickCount64;
    private bool receivedEnd;
    private int readSize = Chunk;
    internal long Received => Interlocked.Read(ref received);
    internal long BytesSent => Interlocked.Read(ref bytesSent);
    internal long BytesReceived => Interlocked.Read(ref bytesReceived);
    internal long LastActive => Interlocked.Read(ref lastActive);

    internal RelayChannel(Socket socket, NetworkServiceProtocol protocol, NetworkServiceAccess access, bool server, Action? checkPolicy = null)
    {
        this.socket = socket;
        this.server = server;
        this.checkPolicy = checkPolicy;
        tcp = protocol == NetworkServiceProtocol.Tcp;
        canRead = access.HasFlag(server ? NetworkServiceAccess.Receive : NetworkServiceAccess.Send);
        canWrite = access.HasFlag(server ? NetworkServiceAccess.Send : NetworkServiceAccess.Receive);
    }

    internal RelayChannel(Func<CancellationToken, ValueTask<RelayRecord>> read, Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask> write,
        NetworkServiceAccess access, Action? checkPolicy = null)
    {
        this.checkPolicy = checkPolicy;
        readDatagram = read;
        writeDatagram = write;
        canRead = access.HasFlag(NetworkServiceAccess.Send);
        canWrite = access.HasFlag(NetworkServiceAccess.Receive);
    }

    internal void Acknowledge(long number)
    {
        if (number < acknowledged || number > Volatile.Read(ref issued))
            throw new InvalidDataException("Invalid relay delivery acknowledgement.");
        if (number == acknowledged) return;
        Volatile.Write(ref acknowledged, number);
        if (advanced.CurrentCount == 0) advanced.Release();
    }

    private void ReleaseDelivered()
    {
        var through = Volatile.Read(ref acknowledged);
        while (pending.TryPeek(out var frame) && frame.Number <= through)
            pending.Dequeue().Dispose();
    }

    private sealed class Disconnected : Exception;
    private static bool LostTransport(Exception e) => e is IOException or SocketException or
        OperationCanceledException or ObjectDisposedException;

    internal async Task<bool> PumpAsync(SecureTransport transport, CancellationToken token)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token, transport.Retired);
        var stop = lifetime.Token;
        // Finish a write already in progress at key retirement. If the application
        // stalls, fail this channel rather than replaying a partially written frame.
        using var delivery = new CancellationTokenSource();
        using var wake = stop.Register(() => delivery.CancelAfter(TimeSpan.FromSeconds(2)));
        var outgoing = tcp ? SendStreamAsync() : SendDatagramsAsync();
        var incoming = ReceiveAsync();
        var both = Task.WhenAll(outgoing, incoming);
        await Task.WhenAny(outgoing, incoming);
        if (outgoing.IsFaulted || incoming.IsFaulted || outgoing.IsCanceled || incoming.IsCanceled)
            await lifetime.CancelAsync();
        try { await both; return true; }
        catch
        {
            // A transport cancellation on one leg must never mask a terminal
            // error on the other, especially an application socket failure.
            var fatal = both.Exception?.InnerExceptions.FirstOrDefault(e => e is not Disconnected);
            if (fatal != null) ExceptionDispatchInfo.Throw(fatal);
            if (delivery.IsCancellationRequested) throw new IOException("The relay destination stalled during renewal.");
            return false;
        }

        async Task SendAsync(RelayRecord record)
        {
            checkPolicy?.Invoke();
            try { await transport.SendAsync(record, stop); }
            catch (Exception ex) when (LostTransport(ex)) { throw new Disconnected(); }
        }

        async Task SendStreamAsync()
        {
            ReleaseDelivered();
            foreach (var frame in pending) await SendAsync(frame);
            while (Volatile.Read(ref sentEnd) == 0)
            {
                stop.ThrowIfCancellationRequested();
                ReleaseDelivered();
                if (pending.Count == Window) { await advanced.WaitAsync(stop); continue; }
                // Close the return direction for send-only shares. Still observe
                // local EOF on the client when only receiving is permitted.
                byte[]? block = null;
                try
                {
                    int count = 0;
                    if (canRead || !server)
                    {
                        block = ArrayPool<byte>.Shared.Rent(readSize + RelayRecord.Header);
                        count = await socket!.ReceiveAsync(block.AsMemory(RelayRecord.Header, readSize), SocketFlags.None, stop);
                        if (count > 0 && !canRead) throw new UnauthorizedAccessException();
                        // Avoid retaining 64 KiB for every small media packet. A full
                        // read returns to bulk mode immediately, without batching.
                        readSize = count == readSize ? Chunk : count switch
                        {
                            <= 2048 => 4096 - RelayRecord.Header,
                            <= 8192 => 16384 - RelayRecord.Header,
                            _ => Chunk
                        };
                    }
                    var number = checked(issued + 1);
                    var record = count == 0 ? new RelayRecord(RelayKind.Fin, number, default) :
                        new RelayRecord(RelayKind.Data, number, block!.AsMemory(RelayRecord.Header, count), block);
                    if (count != 0) block = null; // Retained until acknowledged.
                    pending.Enqueue(record);
                    Volatile.Write(ref issued, number);
                    if (count == 0) Volatile.Write(ref sentEnd, number);
                    Interlocked.Add(ref bytesSent, count);
                    Interlocked.Exchange(ref lastActive, Environment.TickCount64);
                    await SendAsync(record);
                }
                finally { if (block != null) ArrayPool<byte>.Shared.Return(block, clearArray: true); }
            }
        }

        async Task SendDatagramsAsync()
        {
            if (!canRead) { await Task.Delay(Timeout.Infinite, stop); return; }
            using var buffer = socket != null ? new RelayRecord.DatagramBuffer() : null;
            while (true)
            {
                stop.ThrowIfCancellationRequested();
                // Client packets are owned by the queue. The server borrows its
                // receive buffer until SendAsync has finished encrypting it.
                using var queued = buffer == null ? await readDatagram!(stop) : null;
                var datagram = buffer == null ? queued! :
                    buffer.Slice(await socket!.ReceiveAsync(buffer.Payload, SocketFlags.None, stop));
                if (datagram.Data.Length > RelayFrame.MaxDatagramPayload) throw new InvalidDataException("Oversized relay datagram.");
                Interlocked.Exchange(ref lastActive, Environment.TickCount64);
                await SendAsync(datagram);
                Interlocked.Add(ref bytesSent, datagram.Data.Length);
            }
        }

        async Task ReceiveAsync()
        {
            while (!receivedEnd || Volatile.Read(ref sentEnd) == 0 || acknowledged < Volatile.Read(ref sentEnd))
            {
                RelayRecord incoming;
                try { incoming = await transport.ReceiveAsync<RelayRecord>(stop); }
                catch (Exception ex) when (LostTransport(ex)) { throw new Disconnected(); }
                using var frame = incoming;
                checkPolicy?.Invoke();
                if (frame.Kind == RelayKind.Ack)
                {
                    if (!tcp) throw new InvalidDataException("Unexpected UDP acknowledgement.");
                    Acknowledge(frame.Number);
                    continue;
                }
                if (tcp ? receivedEnd || frame.Number != checked(received + 1) :
                    frame.Kind != RelayKind.Data || frame.Number != 0 || frame.Data.Length > RelayFrame.MaxDatagramPayload)
                    throw new InvalidDataException("Invalid relay record sequence.");
                if (frame.Kind == RelayKind.Fin)
                {
                    socket!.Shutdown(SocketShutdown.Send);
                    receivedEnd = true;
                }
                else
                {
                    if (!canWrite) throw new UnauthorizedAccessException();
                    await DeliverAsync(frame.Data, delivery.Token);
                    Interlocked.Add(ref bytesReceived, frame.Data.Length);
                }
                Interlocked.Exchange(ref lastActive, Environment.TickCount64);
                if (tcp)
                {
                    Volatile.Write(ref received, frame.Number);
                    if (receivedEnd || received % AckInterval == 0)
                        await SendAsync(new RelayRecord(RelayKind.Ack, received, default));
                }
            }
        }
    }

    private async ValueTask DeliverAsync(ReadOnlyMemory<byte> data, CancellationToken token)
    {
        if (tcp)
        {
            if (data.IsEmpty) throw new InvalidDataException("Empty TCP relay record.");
            while (!data.IsEmpty)
            {
                checkPolicy?.Invoke();
                var n = await socket!.SendAsync(data, SocketFlags.None, token);
                if (n == 0) throw new EndOfStreamException();
                data = data[n..];
            }
        }
        else if (socket != null)
        {
            if (await socket.SendAsync(data, SocketFlags.None, token) != data.Length)
                throw new IOException("Incomplete UDP datagram.");
        }
        else await writeDatagram!(data, token);
    }

    public void Dispose()
    {
        while (pending.TryDequeue(out var frame)) frame.Dispose();
        advanced.Dispose();
    }
}
