using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace BijouShare.Shared;

public sealed class SecureTransport : IDisposable
{
    private readonly Stream stream;
    private readonly AesGcm sender;
    private readonly AesGcm receiver;
    private readonly byte[] sendPrefix;
    private readonly byte[] receivePrefix;
    private long sendSequence, receiveSequence, sent, received, sentDatagrams, receivedDatagrams;
    private byte[]? vpnRoot;
    internal bool SupportsVpnDatagrams { get; set; }
    internal string? ClientUpdateVersion { get; set; }
    internal string? Win10ClientUpdateVersion { get; set; }
    internal int? AndroidUpdateBuild { get; set; }
    private readonly TimeProvider clock;
    private readonly long started;
    private readonly TimeSpan duration;
    private readonly ITimer timer;
    private readonly CancellationTokenSource retirement = new();
    private GenerationFence? fence;
    private string? reason;
    internal CancellationToken Retired => retirement.Token;
    internal GenerationOffer Offer { get; }
    internal string Fingerprint { get; }
    internal string DeviceIdentity { get; }
    internal string Kind { get; set; } = "File";
    internal TimeSpan Age => clock.GetElapsedTime(started);
    internal TimeSpan Remaining => duration - Age;
    internal long BytesEncrypted => Interlocked.Read(ref sent);
    internal long BytesDecrypted => Interlocked.Read(ref received);
    internal long FramesEncrypted => Interlocked.Read(ref sendSequence) + Interlocked.Read(ref sentDatagrams);
    internal long FramesDecrypted => Interlocked.Read(ref receiveSequence) + Interlocked.Read(ref receivedDatagrams);
    internal string? RetirementReason => Volatile.Read(ref reason);
    internal bool RenewalDue => Remaining.TotalMilliseconds <= Offer.Policy.RenewalWindowMs ||
        Math.Max(BytesEncrypted, BytesDecrypted) >= Math.Min(Offer.Policy.MaxBytes * 4 / 5, Offer.Policy.MaxBytes - Wire.MaxFrame) ||
        Math.Max(FramesEncrypted, FramesDecrypted) >= Math.Min(Offer.Policy.MaxFrames * 4 / 5, Offer.Policy.MaxFrames - 16);

    internal void Bind(GenerationFence generation)
    {
        if (generation.Id != Offer.Id || Interlocked.CompareExchange(ref fence, generation, null) is not null)
            throw new InvalidOperationException("Generation mismatch.");
        ScheduleExpiry();
        DemandActive();
    }

    private TimeSpan TimeLeft()
    {
        var remaining = Remaining;
        if (fence is null) return remaining;
        var limit = fence.Remaining;
        return limit < remaining ? limit : remaining;
    }

    private void ScheduleExpiry()
    {
        var left = TimeLeft();
        if (left <= TimeSpan.Zero)
            Revoke("Expired");
        else if (RetirementReason is null)
            timer.Change(TimeSpan.FromMilliseconds(Math.Ceiling(left.TotalMilliseconds)), Timeout.InfiniteTimeSpan);
    }

    // Admission requires all monotonic checks to pass. Socket cancellation only wakes waiters.
    internal void DemandActive()
    {
        if (TimeLeft() <= TimeSpan.Zero || RetirementReason is not null || Volatile.Read(ref exhausted) != 0 || fence?.Revoked == true)
            throw new SessionExpiredException();
    }

    private void CheckBudget(long sequence, long bytes, int length)
    {
        DemandActive();
        if (sequence >= Offer.Policy.MaxFrames || length > Offer.Policy.MaxBytes - bytes)
            throw new SessionExpiredException();
    }

    private void SealIfFinal(long sequence, long bytes)
    {
        if (sequence == Offer.Policy.MaxFrames || bytes == Offer.Policy.MaxBytes)
            Volatile.Write(ref exhausted, 1);
    }

    internal VpnDatagramCipher OpenDatagrams(Guid share, Guid id, bool server)
    {
        DemandActive();
        var root = Interlocked.Exchange(ref vpnRoot, null) ?? throw new InvalidOperationException("VPN keys are unavailable.");
        try { return new(this, share, id, root, server); }
        finally { CryptographicOperations.ZeroMemory(root); }
    }

    // The two paths have independent nonce spaces and a single policy budget.
    // Count only authenticated input. Reject over-budget packets before forwarding.
    internal void ChargeDatagram(bool sending, int length)
    {
        try
        {
            lock (sending ? sender : receiver)
            {
                if (sending)
                {
                    CheckBudget(FramesEncrypted, sent, length);
                    sent += length;
                    sentDatagrams++;
                    SealIfFinal(FramesEncrypted, sent);
                }
                else
                {
                    CheckBudget(FramesDecrypted, received, length);
                    received += length;
                    receivedDatagrams++;
                    SealIfFinal(FramesDecrypted, received);
                }
            }
        }
        catch (SessionExpiredException) { Revoke("Expired"); throw; }
        if (Volatile.Read(ref exhausted) != 0) Revoke("Expired");
    }

    private readonly SemaphoreSlim sendGate = new(1, 1);
    private readonly SemaphoreSlim receiveGate = new(1, 1);
    private readonly byte[] receiveHeader = new byte[4];
    private int disposed, exhausted;
    public bool BinaryPayloads
    {
        get;
    }
    public bool SupportsSessionResume { get; internal set; }
    internal bool SupportsCompression { get; set; }
    internal bool SupportsReadOptions { get; set; }
    internal bool SupportsExtendedReadHash { get; set; }
    internal bool SupportsFileRoots { get; set; }
    internal bool CompressRelay { get; set; }
    public bool SupportsNetworkServices { get; internal set; }
    public bool SupportsRelayResume { get; internal set; }
    public string? RemoteUserName
    {
        get; internal set;
    }
    public string? RemoteDeviceName
    {
        get; internal set;
    }
    public byte[]? RemoteIdentityPublicKey
    {
        get; internal set;
    }
    public string? RemoteServerId
    {
        get; internal set;
    }
    public string? RemoteServerName
    {
        get; internal set;
    }
    public byte[]? RemoteServerIdentityPublicKey
    {
        get; internal set;
    }
    public byte[]? RemoteServerMlKemPublicKey { get; internal set; }
    public SecureTransport(Stream stream, byte[] material, bool server, bool binaryPayloads = false,
        GenerationOffer? offer = null, string fingerprint = "", string deviceIdentity = "", TimeProvider? timeProvider = null,
        long? startTimestamp = null, byte[]? vpnRoot = null)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(material);
        if (material.Length != 72)
            throw new ArgumentException("Expected 72 bytes of session material.", nameof(material));
        Offer = offer ?? GenerationOffer.Create(new());
        Offer.Validate(true);
        Fingerprint = fingerprint;
        DeviceIdentity = deviceIdentity;
        clock = timeProvider ?? TimeProvider.System;
        started = startTimestamp ?? clock.GetTimestamp();
        duration = TimeSpan.FromMilliseconds(Offer.RemainingMs);
        this.stream = stream;
        this.vpnRoot = vpnRoot;
        BinaryPayloads = binaryPayloads;
        sender = new AesGcm(material.AsSpan(server ? 32 : 0, 32), 16);
        try
        {
            receiver = new AesGcm(material.AsSpan(server ? 0 : 32, 32), 16);
            timer = clock.CreateTimer(static state => ((SecureTransport)state!).ScheduleExpiry(), this,
                Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        }
        catch { sender.Dispose(); receiver?.Dispose(); throw; }
        sendPrefix = material.AsSpan(server ? 68 : 64, 4).ToArray();
        receivePrefix = material.AsSpan(server ? 64 : 68, 4).ToArray();
        ScheduleExpiry();
    }
    public async Task SendAsync<T>(T message, CancellationToken token)
    {
        await sendGate.WaitAsync(token);
        byte[]? output = null;
        byte[]? plaintext = null;
        int clearLength = 0;
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
            DemandActive();
            var borrowed = BinaryPayloads && message is RelayRecord record ? record.PreparePlaintext() : default;
            if (!borrowed.IsEmpty) clearLength = borrowed.Length;
            else
            {
                (plaintext, clearLength) = RpcEncoding.Encode(message, BinaryPayloads, reserveFrame: BinaryPayloads);
                if (BinaryPayloads) output = plaintext;
            }
            if (clearLength > Wire.MaxFrame - 16)
                throw new InvalidDataException("Message too large.");
            if (CompressRelay && clearLength >= 512 && message is RelayRecord or RelayFrame)
            {
                var packed = ArrayPool<byte>.Shared.Rent(clearLength + 20);
                var length = FilePayload.Pack(borrowed.IsEmpty ? plaintext.AsSpan(4, clearLength) : borrowed.Span,
                    packed.AsSpan(4, clearLength));
                if (length == 0) ArrayPool<byte>.Shared.Return(packed, clearArray: true);
                else
                {
                    if (plaintext != null) ArrayPool<byte>.Shared.Return(plaintext, clearArray: true);
                    output = plaintext = packed;
                    borrowed = default;
                    clearLength = length;
                }
            }
            var frameLength = clearLength + 16;
            output ??= ArrayPool<byte>.Shared.Rent(frameLength + 4);
            BinaryPrimitives.WriteInt32BigEndian(output, frameLength);
            lock (sender)
            {
                CheckBudget(FramesEncrypted, sent, clearLength);
                Span<byte> nonce = stackalloc byte[12];
                Nonce(sendPrefix, (ulong)sendSequence++, nonce);
                sent += clearLength;
                SealIfFinal(FramesEncrypted, sent);
                // On Windows AES-GCM permits identical input/output spans. Only the
                // private encoding buffer is overwritten, never caller-owned file data.
                sender.Encrypt(nonce, borrowed.IsEmpty ? plaintext.AsSpan(BinaryPayloads ? 4 : 0, clearLength) : borrowed.Span,
                    output.AsSpan(4, clearLength), output.AsSpan(4 + clearLength, 16), nonce);
                if (BinaryPayloads) plaintext = null; // Completely replaced by ciphertext.
            }
            await stream.WriteAsync(output.AsMemory(0, frameLength + 4), token);
            if (Volatile.Read(ref exhausted) != 0) Retire("Expired");
        }
        catch (SessionExpiredException) { Retire("Expired"); throw; }
        catch { Dispose(); throw; }
        finally
        {
            if (plaintext is not null)
                CryptographicOperations.ZeroMemory(plaintext.AsSpan(BinaryPayloads ? 4 : 0, clearLength));
            if (output is not null)
                ArrayPool<byte>.Shared.Return(output);
            sendGate.Release();
        }
    }
    public Task<T> ReceiveAsync<T>(CancellationToken token) => ReceiveAsync<T>(token, borrowResponse: false);

    internal async Task<T> ReceiveAsync<T>(CancellationToken token, bool borrowResponse)
    {
        await receiveGate.WaitAsync(token);
        byte[]? clear = null;
        int clearLength = 0;
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
            DemandActive();
            await stream.ReadExactlyAsync(receiveHeader, token);
            var frameLength = BinaryPrimitives.ReadInt32BigEndian(receiveHeader);
            var maximum = typeof(T) == typeof(RelayFrame) ? RelayFrame.MaxStreamPayload + 2 + 16 :
                typeof(T) == typeof(RelayRecord) ? RelayFrame.MaxStreamPayload + RelayRecord.Header + 16 : Wire.MaxFrame;
            if (frameLength < 16 || frameLength > maximum)
                throw new InvalidDataException("Invalid frame.");
            CheckBudget(FramesDecrypted, BytesDecrypted, frameLength - 16);
            clearLength = frameLength - 16;
            clear = ArrayPool<byte>.Shared.Rent(frameLength);
            await stream.ReadExactlyAsync(clear.AsMemory(0, frameLength), token);
            lock (receiver)
            {
                CheckBudget(FramesDecrypted, received, clearLength);
                Span<byte> nonce = stackalloc byte[12];
                Nonce(receivePrefix, (ulong)receiveSequence++, nonce);
                received += clearLength;
                var body = clear.AsSpan(0, clearLength);
                receiver.Decrypt(nonce, body, clear.AsSpan(clearLength, 16), body, nonce);
            }
            DemandActive();
            SealIfFinal(FramesDecrypted, BytesDecrypted);
            if (Volatile.Read(ref exhausted) != 0) Retire("Expired");
            if (CompressRelay && clearLength > 0 && clear[0] == FilePayload.Marker &&
                (typeof(T) == typeof(RelayFrame) || typeof(T) == typeof(RelayRecord)))
            {
                var packed = clear;
                var rawLength = FilePayload.UnpackedLength(packed.AsSpan(0, clearLength), maximum - 16);
                clear = ArrayPool<byte>.Shared.Rent(rawLength);
                try { clearLength = FilePayload.Unpack(packed.AsSpan(0, clearLength), clear.AsSpan(0, rawLength)); }
                finally { ArrayPool<byte>.Shared.Return(packed, clearArray: true); }
            }
            var result = RpcEncoding.Decode<T>(clear, clearLength, BinaryPayloads, borrowResponse);
            if (result is RpcRequest { OwnsFrame: true } or RpcResponse { ReceivedPayload.Array: not null } or RelayRecord)
                clear = null; // The consumer releases the authenticated payload after execution.
            return result;
        }
        catch (SessionExpiredException) { Retire("Expired"); throw; }
        catch { Dispose(); throw; }
        finally
        {
            if (clear is not null)
            {
                CryptographicOperations.ZeroMemory(clear.AsSpan(0, clearLength));
                ArrayPool<byte>.Shared.Return(clear);
            }
            receiveGate.Release();
        }
    }

    private static void Nonce(byte[] prefix, ulong sequence, Span<byte> nonce)
    {
        prefix.CopyTo(nonce);
        BinaryPrimitives.WriteUInt64BigEndian(nonce[4..], sequence);
    }
    public static async Task WritePlainAsync<T>(Stream stream, T value, CancellationToken token)
    {
        var bytes = Wire.Encode(value);
        if (bytes.Length > Wire.MaxHandshakeFrame)
            throw new InvalidDataException("Handshake message too large.");
        await WriteFrameAsync(stream, bytes, token);
    }
    public static async Task<T> ReadPlainAsync<T>(Stream stream, CancellationToken token) =>
        Wire.Decode<T>(await ReadFrameAsync(stream, Wire.MaxHandshakeFrame, token));
    private static async Task WriteFrameAsync(Stream stream, byte[] bytes, CancellationToken token)
    {
        // Send each handshake message in one write, including on TCP_NODELAY sockets.
        var frame = ArrayPool<byte>.Shared.Rent(4 + bytes.Length);
        try
        {
            BinaryPrimitives.WriteInt32BigEndian(frame, bytes.Length);
            bytes.CopyTo(frame, 4);
            await stream.WriteAsync(frame.AsMemory(0, 4 + bytes.Length), token);
            await stream.FlushAsync(token);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(frame.AsSpan(0, 4 + bytes.Length));
            ArrayPool<byte>.Shared.Return(frame);
        }
    }
    private static async Task<byte[]> ReadFrameAsync(Stream stream, int limit, CancellationToken token)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, token);
        var size = BinaryPrimitives.ReadInt32BigEndian(header);
        if (size < 2 || size > limit)
            throw new InvalidDataException("Invalid frame length.");
        var bytes = new byte[size];
        await stream.ReadExactlyAsync(bytes, token);
        return bytes;
    }
    internal void Revoke(string cause)
    {
        if (Interlocked.CompareExchange(ref reason, cause, null) is null)
            ThreadPool.QueueUserWorkItem(_ => Close());
    }

    public void Dispose() => Retire("Closed");

    internal void Retire(string cause)
    {
        Interlocked.CompareExchange(ref reason, cause, null);
        Close();
    }

    private void Close()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0) return;
        timer.Dispose();
        if (Interlocked.Exchange(ref vpnRoot, null) is { } root) CryptographicOperations.ZeroMemory(root);
        _ = retirement.CancelAsync();
        lock (sender) sender.Dispose();
        lock (receiver) receiver.Dispose();
        stream.Dispose();
    }
}
