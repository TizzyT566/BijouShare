using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace BijouShare.Shared;

// One key pair per authenticated VPN attachment. Datagram loss and reordering
// must never change the nonce sequence of the ordered control connection.
internal sealed class VpnDatagramCipher : IDisposable
{
    internal const int Maximum = 1280, Header = 24, Overhead = Header + 16, WireSize = Maximum + Overhead;
    private readonly SecureTransport owner;
    private readonly Guid route;
    private readonly AesGcm outbound, inbound;
    private ulong next, highest;
    private UInt128 seen;
    private int failedTags;
    private bool disposed;

    internal VpnDatagramCipher(SecureTransport owner, Guid share, Guid route, byte[] root, bool server)
    {
        if (share == Guid.Empty || route == Guid.Empty) throw new InvalidDataException("Invalid VPN datagram binding.");
        this.owner = owner;
        this.route = route;
        var binding = new byte[32];
        share.TryWriteBytes(binding);
        route.TryWriteBytes(binding.AsSpan(16));
        AesGcm Create(bool direction)
        {
            var key = KeyAgreement.VpnKey(root, binding, direction);
            try { return new AesGcm(key, 16); }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        outbound = Create(server);
        try { inbound = Create(!server); }
        catch { outbound.Dispose(); throw; }
    }

    internal void Seal(ReadOnlySpan<byte> packet, Span<byte> wire)
    {
        if (packet.Length is < 1 or > Maximum || wire.Length != packet.Length + Overhead)
            throw new InvalidDataException("Invalid VPN datagram length.");
        lock (outbound)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            owner.ChargeDatagram(true, packet.Length);
            route.TryWriteBytes(wire);
            BinaryPrimitives.WriteUInt64BigEndian(wire[16..], checked(++next));
            Span<byte> nonce = stackalloc byte[12];
            nonce[..4].Clear();
            wire[16..Header].CopyTo(nonce[4..]);
            outbound.Encrypt(nonce, packet, wire[Header..^16], wire[^16..], wire[..Header]);
        }
    }

    internal bool Open(ReadOnlySpan<byte> wire, Span<byte> packet)
    {
        if (wire.Length is <= Overhead or > WireSize || packet.Length != wire.Length - Overhead ||
            new Guid(wire[..16]) != route) return false;
        ulong sequence = BinaryPrimitives.ReadUInt64BigEndian(wire[16..]);
        lock (inbound)
        {
            // Bound failed verifications per UDP key. A bad datagram cannot
            // retire the authenticated TCP session or move the replay window.
            if (disposed || failedTags >= 32 || sequence == 0 || sequence > (ulong)owner.Offer.Policy.MaxFrames) return false;
            if (sequence <= highest && (highest - sequence >= 128 ||
                (seen & (UInt128.One << (int)(highest - sequence))) != 0)) return false;
            owner.DemandActive();
            if (packet.Length > owner.Offer.Policy.MaxBytes - owner.BytesDecrypted) return false;
            Span<byte> nonce = stackalloc byte[12];
            nonce[..4].Clear();
            wire[16..Header].CopyTo(nonce[4..]);
            try { inbound.Decrypt(nonce, wire[Header..^16], wire[^16..], packet, wire[..Header]); }
            catch (AuthenticationTagMismatchException) { failedTags++; return false; }
            owner.ChargeDatagram(false, packet.Length);
            // Only a verified tag can advance or fill a slot in the replay window.
            if (sequence > highest)
            {
                seen = sequence - highest >= 128 ? 0 : seen << (int)(sequence - highest);
                highest = sequence;
            }
            seen |= UInt128.One << (int)(highest - sequence);
            return true;
        }
    }

    public void Dispose()
    {
        lock (outbound)
        lock (inbound)
        {
            if (disposed) return;
            disposed = true;
            inbound.Dispose();
            outbound.Dispose();
        }
    }
}

// A failed path probe never blocks DHCP, adapter startup, or the TCP fallback.
// Both directions prove reachability before any game traffic uses this socket.
internal sealed class VpnGamePath : IDisposable
{
    private readonly VpnDatagramCipher cipher;
    private readonly Socket socket;
    private readonly IPAddress expected;
    private readonly bool server;
    private readonly bool compression;
    private readonly Lock gate = new();
    private readonly byte[] cookie = new byte[16], challenge = new byte[16];
    private IPEndPoint? endpoint;
    private long lastProof, lastProbe;
    private bool closed;
    internal const int ProbeSize = 33;
    internal bool Active => Fresh(Volatile.Read(ref lastProof));
    private static bool Fresh(long timestamp) => timestamp != 0 && Stopwatch.GetElapsedTime(timestamp).TotalMilliseconds < 1250;

    internal VpnGamePath(SecureTransport transport, Guid share, Guid id, Socket socket, IPAddress expected, bool server)
    {
        this.socket = socket;
        this.server = server;
        compression = transport.CompressRelay;
        this.expected = expected;
        if (server) RandomNumberGenerator.Fill(cookie);
        cipher = transport.OpenDatagrams(share, id, server);
    }

    internal static bool Eligible(ReadOnlySpan<byte> packet, VpnSubnet subnet) =>
        packet.Length is >= 28 and <= VpnDatagramCipher.Maximum && packet[9] == 17 &&
        subnet.IsHost(BinaryPrimitives.ReadUInt32BigEndian(packet[16..]));

    internal bool TrySend(ReadOnlySpan<byte> packet)
    {
        lock (gate)
        {
            if (closed || !Active) return false;
            if (compression && packet.Length is >= 512 and <= VpnDatagramCipher.Maximum)
            {
                Span<byte> packed = stackalloc byte[packet.Length];
                int length = FilePayload.Pack(packet, packed);
                if (length >= 28) return Send(packed[..length]);
            }
            return Send(packet);
        }
    }

    private bool Send(ReadOnlySpan<byte> packet)
    {
        Span<byte> wire = stackalloc byte[packet.Length + VpnDatagramCipher.Overhead];
        cipher.Seal(packet, wire);
        try
        {
            var sent = server ? socket.SendTo(wire, SocketFlags.None, endpoint!) : socket.Send(wire, SocketFlags.None);
            if (sent == wire.Length) return true;
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException) { }
        Volatile.Write(ref lastProof, 0);
        return false;
    }

    internal void Probe()
    {
        lock (gate)
            if (!closed && !server) SendProbe();
    }

    private void SendProbe()
    {
        // Use a full-sized probe when establishing the path, including after a timeout.
        Span<byte> request = stackalloc byte[Active ? ProbeSize : VpnDatagramCipher.Maximum];
        request.Clear();
        RandomNumberGenerator.Fill(challenge);
        challenge.CopyTo(request[1..]);
        cookie.CopyTo(request[17..]);
        lastProbe = Stopwatch.GetTimestamp();
        Send(request);
    }

    // Only unicast IP packets are returned. Challenge traffic stays on this hop.
    internal int ReceivePacket(IPEndPoint source, ReadOnlySpan<byte> wire, Span<byte> buffer)
    {
        var size = wire.Length - VpnDatagramCipher.Overhead;
        if (size < 28 || size > buffer.Length || !Receive(source, wire, buffer[..size])) return 0;
        if (buffer[0] == 0x45) return size;
        Span<byte> packed = stackalloc byte[VpnDatagramCipher.Maximum];
        buffer[..size].CopyTo(packed);
        try
        {
            var length = FilePayload.Unpack(packed[..size], buffer);
            return buffer[0] == 0x45 ? length : 0;
        }
        catch (InvalidDataException) { return 0; }
    }

    private bool Receive(IPEndPoint source, ReadOnlySpan<byte> wire, Span<byte> plain)
    {
        if (!expected.Equals(source.Address) || plain.Length < 28) return false;
        lock (gate)
        {
            if (closed || server && endpoint != null && !endpoint.Equals(source) ||
                !cipher.Open(wire, plain)) return false;
            if (plain[0] == 0x45 || compression && plain[0] == FilePayload.Marker) return Active;
            if (plain.Length is not (ProbeSize or VpnDatagramCipher.Maximum) ||
                plain[ProbeSize..].ContainsAnyExcept((byte)0)) return false;
            if (server)
            {
                if (plain[0] != 0 || endpoint == null && plain.Length != VpnDatagramCipher.Maximum) return false;
                endpoint ??= source;
                bool confirmed = Fresh(lastProbe) && CryptographicOperations.FixedTimeEquals(cookie, plain.Slice(17, 16));
                if (confirmed) Volatile.Write(ref lastProof, Stopwatch.GetTimestamp());
                RandomNumberGenerator.Fill(cookie);
                lastProbe = Stopwatch.GetTimestamp();
                plain[0] = confirmed ? (byte)2 : (byte)1;
                cookie.CopyTo(plain[17..]);
                Send(plain);
            }
            else if (plain[0] is 1 or 2 && Fresh(lastProbe) &&
                CryptographicOperations.FixedTimeEquals(challenge, plain.Slice(1, 16)))
            {
                lastProbe = 0;
                plain.Slice(17, 16).CopyTo(cookie);
                if (plain[0] == 2) Volatile.Write(ref lastProof, Stopwatch.GetTimestamp());
                else SendProbe();
            }
            return false;
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            closed = true;
            Volatile.Write(ref lastProof, 0);
            cipher.Dispose();
            CryptographicOperations.ZeroMemory(cookie);
            CryptographicOperations.ZeroMemory(challenge);
        }
    }
}
