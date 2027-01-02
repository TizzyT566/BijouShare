using System.Buffers;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Threading.Channels;

namespace BijouShare.Shared;

// One logical application socket, one pump at a time, successive authenticated
// transports. Only the sender adds to the replay queue. The receiver publishes
// cumulative acknowledgements after complete socket writes (including FIN).
internal sealed class RelayChannel : IDisposable
{
    internal const int Version = 1;
    private const int MaxRecords = 1024;
    private const int MaxRental = 65536;
    private const int InitialWindow = 4 << 20;
    private const int MaxPeerWindow = 16 << 20;
    private static readonly int BulkWindow = OperatingSystem.IsAndroid() ? 8 << 20 : MaxPeerWindow;
    private const int AckInterval = 8;
    // Under aggregate pressure each sender still needs to reach the next ACK.
    // Never discard an undelivered record or stall an independent stream.
    private static readonly long ReplayThreshold = (OperatingSystem.IsAndroid() ? 32L : 128L) << 20;
    private static long replayBytes;
    internal static bool WindowFull(int count, int retained, long buffered, bool confirmed)
    {
        // On a long path the first 4 MiB can fill before an ACK returns.
        // Grow only as needed after confirmed delivery. Under contention
        // stop growing and let existing records drain without evicting them.
        var limit = confirmed && buffered < ReplayThreshold / 2 ? BulkWindow : InitialWindow;
        return count >= MaxRecords || retained > limit - MaxRental ||
            buffered >= ReplayThreshold && count >= AckInterval && (retained >= MaxRental || count >= 64);
    }
    // Keep header, length and authentication tag in the same 64 KiB pool bucket.
    private const int Chunk = MaxRental - 32;
    private readonly Queue<RelayRecord> pending = new();
    private readonly Lock replayGate = new();
    private long releasable;
    private int retainedBytes;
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
    internal int RetainedBytes { get { lock (replayGate) return retainedBytes; } }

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
        lock (replayGate)
        {
            if (number < acknowledged || number > issued)
                throw new InvalidDataException("Invalid relay delivery acknowledgement.");
            if (number == acknowledged) return;
            Volatile.Write(ref acknowledged, number);
            // Don't retain a whole burst while waiting for the next local
            // read. Never return a buffer in use by encryption or replay.
            if (releasable != 0) ReleaseThrough(Math.Min(number, releasable));
        }
        if (advanced.CurrentCount == 0) advanced.Release();
    }

    private void ReleaseThrough(long through)
    {
        int released = 0;
        while (pending.TryPeek(out var frame) && frame.Number <= through)
        {
            released += frame.BufferCapacity;
            pending.Dequeue().Dispose();
        }
        if (released == 0) return;
        retainedBytes -= released;
        Interlocked.Add(ref replayBytes, -released);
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
        // Never wait for space on the outgoing transport in the receive loop.
        // Both peers can have full send buffers at once. ACKs are cumulative,
        // so only the newest delivery count needs to wait behind an active write.
        var acks = tcp ? Channel.CreateBounded<long>(new BoundedChannelOptions(1)
        {
            SingleReader = true, SingleWriter = true, FullMode = BoundedChannelFullMode.DropOldest,
            AllowSynchronousContinuations = true
        }) : null;
        // A reply's ACK can follow more requests on the same wire. Continue
        // processing ACKs even when the application won't read more requests
        // until it has finished writing the reply.
        var writes = tcp ? Channel.CreateBounded<RelayRecord>(new BoundedChannelOptions(MaxRecords)
        {
            SingleReader = true, SingleWriter = true, AllowSynchronousContinuations = true
        }) : null;
        var outgoing = GuardAsync(tcp ? SendStreamAsync() : SendDatagramsAsync());
        var acknowledge = tcp ? GuardAsync(SendAcknowledgementsAsync()) : Task.CompletedTask;
        var writer = tcp ? GuardAsync(DeliverStreamAsync()) : Task.CompletedTask;
        var incoming = GuardAsync(ReceiveAsync());
        var both = Task.WhenAll(outgoing, incoming, acknowledge, writer);
        try { await both; return true; }
        catch
        {
            // A transport cancellation on one leg must never mask a terminal
            // error on the other, especially an application socket failure.
            var fatal = both.Exception?.InnerExceptions.FirstOrDefault(e => e is not Disconnected);
            if (fatal != null) ExceptionDispatchInfo.Throw(fatal);
            return false;
        }
        finally
        {
            // The sender retains uncommitted records for reattachment.
            if (writes != null)
                while (writes.Reader.TryRead(out var abandoned)) abandoned.Dispose();
        }

        async Task GuardAsync(Task task)
        {
            try { await task; }
            catch
            {
                // A successful half-close leaves the other direction running.
                // A failed pump must wake all remaining waiters, even after FIN.
                await lifetime.CancelAsync();
                throw;
            }
        }

        async Task SendAcknowledgementsAsync()
        {
            await foreach (var number in acks!.Reader.ReadAllAsync(stop))
                await SendAsync(new RelayRecord(RelayKind.Ack, number, default));
        }

        async Task SendAsync(RelayRecord record)
        {
            checkPolicy?.Invoke();
            try { await transport.SendAsync(record, stop); }
            catch (Exception ex) when (LostTransport(ex)) { throw new Disconnected(); }
        }

        async Task SendStreamAsync()
        {
            lock (replayGate)
            {
                releasable = 0;
                ReleaseThrough(acknowledged);
            }
            foreach (var frame in pending) await SendAsync(frame);
            while (true)
            {
                bool full;
                lock (replayGate)
                {
                    releasable = issued;
                    ReleaseThrough(acknowledged);
                    if (sentEnd != 0) return;
                    full = WindowFull(pending.Count, retainedBytes, Volatile.Read(ref replayBytes), acknowledged != 0);
                }
                stop.ThrowIfCancellationRequested();
                if (full)
                {
                    await advanced.WaitAsync(stop);
                    continue;
                }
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
                            <= 1500 => 2048 - RelayRecord.Header,
                            <= 2048 => 4096 - RelayRecord.Header,
                            <= 8192 => 16384 - RelayRecord.Header,
                            _ => Chunk
                        };
                    }
                    var number = checked(issued + 1);
                    var record = count == 0 ? new RelayRecord(RelayKind.Fin, number, default) :
                        new RelayRecord(RelayKind.Data, number, block!.AsMemory(RelayRecord.Header, count), block);
                    if (count != 0) block = null; // Retained until acknowledged.
                    lock (replayGate)
                    {
                        pending.Enqueue(record);
                        retainedBytes += record.BufferCapacity;
                        Interlocked.Add(ref replayBytes, record.BufferCapacity);
                        issued = number;
                    }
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
            var queued = Received;
            var end = receivedEnd;
            var acceptedBytes = BytesReceived;
            while (!end || Volatile.Read(ref sentEnd) == 0 || acknowledged < Volatile.Read(ref sentEnd))
            {
                RelayRecord frame;
                try { frame = await transport.ReceiveAsync<RelayRecord>(stop); }
                catch (Exception ex) when (LostTransport(ex)) { throw new Disconnected(); }
                var handedOff = false;
                try
                {
                    checkPolicy?.Invoke();
                    if (frame.Kind == RelayKind.Ack)
                    {
                        if (!tcp) throw new InvalidDataException("Unexpected UDP acknowledgement.");
                        Acknowledge(frame.Number);
                        continue;
                    }
                    if (frame.Kind == RelayKind.Data && !canWrite) throw new UnauthorizedAccessException();
                    if (tcp)
                    {
                        if (end || frame.Number != checked(queued + 1))
                            throw new InvalidDataException("Invalid relay record sequence.");
                        queued = frame.Number;
                        end = frame.Kind == RelayKind.Fin;
                        acceptedBytes = checked(acceptedBytes + frame.Data.Length);
                        if (acceptedBytes - BytesReceived > MaxPeerWindow || !writes!.Writer.TryWrite(frame))
                            throw new InvalidDataException("TCP relay exceeded the delivery window.");
                        handedOff = true;
                    }
                    else
                    {
                        if (frame.Kind != RelayKind.Data || frame.Number != 0 || frame.Data.Length > RelayFrame.MaxDatagramPayload)
                            throw new InvalidDataException("Invalid relay datagram.");
                        await DeliverFrameAsync(frame);
                    }
                }
                finally { if (!handedOff) frame.Dispose(); }
            }
            writes?.Writer.TryComplete();
        }

        async Task DeliverStreamAsync()
        {
            await foreach (var frame in writes!.Reader.ReadAllAsync(stop))
            using (frame)
            {
                stop.ThrowIfCancellationRequested();
                checkPolicy?.Invoke();
                if (frame.Kind == RelayKind.Fin)
                {
                    socket!.Shutdown(SocketShutdown.Send);
                    receivedEnd = true;
                    Interlocked.Exchange(ref lastActive, Environment.TickCount64);
                }
                else await DeliverFrameAsync(frame);
                Volatile.Write(ref received, frame.Number);
                if (receivedEnd || received % AckInterval == 0)
                    acks!.Writer.TryWrite(received);
            }
            acks!.Writer.TryComplete();
        }

        async ValueTask DeliverFrameAsync(RelayRecord frame)
        {
            try { await DeliverAsync(frame.Data, delivery.Token); }
            catch (OperationCanceledException ex) when (delivery.IsCancellationRequested)
            {
                throw new IOException("The relay destination stalled during renewal.", ex);
            }
            Interlocked.Add(ref bytesReceived, frame.Data.Length);
            Interlocked.Exchange(ref lastActive, Environment.TickCount64);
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
        ReleaseThrough(long.MaxValue);
        advanced.Dispose();
    }
}
