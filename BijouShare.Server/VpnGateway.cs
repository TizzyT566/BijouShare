using System.Security.Cryptography;
using System.Text;
using BijouShare.Shared;
using static System.Buffers.Binary.BinaryPrimitives;

namespace BijouShare.Server;

// A private endpoint per authenticated lease. No host listeners, Windows
// routing changes, or paths to the administration web application.
internal sealed class VpnGateway(VpnSubnet subnet, uint address, Func<long, byte[]?> render,
    Func<byte[], long, bool> send)
{
    private const byte Fin = 1, Syn = 2, Rst = 4, Push = 8, Ack = 16;
    private const int MaxRequest = 8192, MaxPayload = VpnPacket.Mtu - 40;
    private readonly Lock gate = new();
    private readonly Dictionary<ushort, Connection> connections = [];
    private long resetAt;
    private int opens, requests;

    // One HTTP request per connection. Sequence offsets include the final FIN.
    // The outer tunnel already provides ordering, but adapter queues can drop packets.
    private sealed class Connection(ushort port, uint next, int mss, long revision, long now)
    {
        internal readonly ushort Port = port;
        internal readonly long Revision = revision;
        internal readonly int Mss = mss;
        internal readonly uint First = ReadUInt32BigEndian(RandomNumberGenerator.GetBytes(4));
        internal uint Next = next;
        internal int Window, Sent, Confirmed;
        internal long Progress = now, RetryAt;
        internal bool Closed;
        internal readonly byte[] Request = new byte[MaxRequest];
        internal int Length;
        internal byte[]? Response;
    }

    internal void Tick(long revision)
    {
        lock (gate)
        {
            var now = Environment.TickCount64;
            foreach (var c in connections.Values)
            {
                if (c.Revision != revision || now - c.Progress >= 15_000)
                    connections.Remove(c.Port);
                else if (c.Response is { } response && c.Confirmed <= response.Length && now >= c.RetryAt)
                {
                    // Retry only the oldest outstanding segment on a stalled window.
                    Transmit(c, c.Confirmed, retry: true);
                    c.RetryAt = now + 1500;
                }
            }
        }
    }

    // Called only after IP, transport checksum, lease, destination and membership checks.
    internal void Receive(ReadOnlySpan<byte> bytes, long revision)
    {
        if (bytes[9] == 1)
        {
            var reply = Datagram(bytes.Length, 1);
            bytes[24..].CopyTo(reply.AsSpan(24));
            WriteUInt16BigEndian(reply.AsSpan(22), VpnPacket.Checksum(reply.AsSpan(20)));
            send(reply, revision);
            return;
        }
        lock (gate)
        {
            var now = Environment.TickCount64;
            if (now >= resetAt)
            {
                resetAt = now + 1000;
                opens = requests = 0;
            }
            var tcp = bytes[20..];
            var port = ReadUInt16BigEndian(tcp);
            var sequence = ReadUInt32BigEndian(tcp[4..]);
            var flags = tcp[13];
            var header = (tcp[12] >> 4) * 4;
            var payload = tcp[header..];
            connections.TryGetValue(port, out var c);
            if ((flags & Rst) != 0)
            {
                if (c?.Next == sequence) connections.Remove(port);
                return;
            }
            if ((flags & Syn) != 0)
            {
                if ((flags & (Fin | Ack)) != 0 || !payload.IsEmpty || ++opens > 24) return;
                if (c is null || c.Next != sequence + 1 || c.Revision != revision)
                {
                    var mss = ReadMss(tcp[20..header]);
                    if (mss == 0 || c is null && connections.Count >= 12) return;
                    connections[port] = c = new(port, sequence + 1, mss, revision, now);
                }
                Segment(c, c.First - 1, Syn | Ack);
                return;
            }
            if (c is null || c.Revision != revision || (flags & Ack) == 0) return;
            var confirmed = ReadUInt32BigEndian(tcp[8..]) - c.First;
            if (confirmed > c.Sent || confirmed < c.Confirmed) return;
            if (sequence != c.Next)
            {
                Segment(c, c.First + (uint)c.Sent, Ack);
                return;
            }
            c.Window = ReadUInt16BigEndian(tcp[14..]);
            if (confirmed > c.Confirmed)
            {
                c.Confirmed = (int)confirmed;
                c.Progress = now;
            }
            // Only one request is accepted. Ignore pipelined bytes and never
            // acknowledge data that was not consumed as part of this request.
            if (!payload.IsEmpty && c.Response is not null)
            {
                Segment(c, c.First + (uint)c.Sent, Ack);
                return;
            }
            if (!payload.IsEmpty)
            {
                if (payload.Length > MaxRequest - c.Length)
                {
                    Segment(c, c.First, Rst | Ack);
                    connections.Remove(port);
                    return;
                }
                payload.CopyTo(c.Request.AsSpan(c.Length));
                c.Length += payload.Length;
                c.Next += (uint)payload.Length;
                c.Progress = now;
                var request = c.Request.AsSpan(0, c.Length);
                if (request.IndexOf("\r\n\r\n"u8) >= 0)
                    c.Response = ++requests > 6 ? Http("429 Too Many Requests") : Respond(request, revision);
            }
            if ((flags & Fin) != 0 && !c.Closed)
            {
                c.Next++;
                c.Closed = true;
                c.Response ??= [];
            }
            var sent = c.Sent;
            if (c.Response is { } response)
            {
                while (c.Sent <= response.Length && Transmit(c, c.Sent, retry: false)) { }
                if (c.Closed && c.Confirmed > response.Length) connections.Remove(port);
            }
            if (c.Sent == sent && (!payload.IsEmpty || (flags & Fin) != 0))
                Segment(c, c.First + (uint)c.Sent, Ack);
        }
    }

    private bool Transmit(Connection c, int offset, bool retry)
    {
        var data = c.Response!;
        var available = Math.Min(c.Window, 12 * c.Mss) - (offset - c.Confirmed);
        if (available <= 0) return false;
        int count = Math.Min(Math.Min(available, c.Mss), data.Length - offset);
        var fin = count < available && offset + count == data.Length;
        var flags = (byte)(Ack | (count > 0 ? Push : 0) | (fin ? Fin : 0));
        if (!Segment(c, c.First + (uint)offset, flags, data.AsSpan(offset, count))) return false;
        if (c.Sent == c.Confirmed || retry) c.RetryAt = Environment.TickCount64 + 1500;
        c.Sent = Math.Max(c.Sent, offset + count + (fin ? 1 : 0));
        return true;
    }

    private static int ReadMss(ReadOnlySpan<byte> options)
    {
        while (!options.IsEmpty && options[0] != 0)
        {
            if (options[0] == 1) { options = options[1..]; continue; }
            if (options.Length < 2 || options[1] < 2 || options[1] > options.Length) return 0;
            if (options[0] == 2)
            {
                if (options[1] != 4) return 0;
                int mss = ReadUInt16BigEndian(options[2..]);
                return mss < 64 ? 0 : Math.Min(MaxPayload, mss);
            }
            options = options[options[1]..];
        }
        return 536;
    }

    private byte[] Datagram(int length, byte protocol)
    {
        var bytes = new byte[length];
        bytes[0] = 0x45;
        WriteUInt16BigEndian(bytes.AsSpan(2), (ushort)length);
        bytes[6] = 0x40;
        bytes[8] = 64;
        bytes[9] = protocol;
        WriteUInt32BigEndian(bytes.AsSpan(12), subnet.Gateway);
        WriteUInt32BigEndian(bytes.AsSpan(16), address);
        WriteUInt16BigEndian(bytes.AsSpan(10), VpnPacket.Checksum(bytes.AsSpan(0, 20)));
        return bytes;
    }

    private bool Segment(Connection c, uint sequence, byte flags, ReadOnlySpan<byte> payload = default)
    {
        var header = (flags & Syn) != 0 ? 24 : 20;
        var bytes = Datagram(20 + header + payload.Length, 6);
        var tcp = bytes.AsSpan(20);
        WriteUInt16BigEndian(tcp, 80);
        WriteUInt16BigEndian(tcp[2..], c.Port);
        WriteUInt32BigEndian(tcp[4..], sequence);
        WriteUInt32BigEndian(tcp[8..], c.Next);
        tcp[12] = (byte)(header << 2);
        tcp[13] = flags;
        WriteUInt16BigEndian(tcp[14..], MaxRequest);
        if (header == 24)
        {
            tcp[20] = 2;
            tcp[21] = 4;
            WriteUInt16BigEndian(tcp[22..], MaxPayload);
        }
        payload.CopyTo(tcp[header..]);
        WriteUInt16BigEndian(tcp[16..], VpnPacket.SegmentChecksum(bytes));
        return send(bytes, c.Revision);
    }

    private byte[] Respond(ReadOnlySpan<byte> request, long revision)
    {
        if (request.IndexOf("\r\n\r\n"u8) != request.Length - 4) return Http("400 Bad Request");
        var lines = Encoding.ASCII.GetString(request[..^4]).Split("\r\n");
        var host = VpnSubnet.Format(subnet.Gateway);
        var validHost = false;
        foreach (var line in lines.AsSpan(1))
        {
            var colon = line.IndexOf(':');
            if (colon <= 0 || line.Any(char.IsControl) || line.AsSpan(0, colon).Contains(' '))
                return Http("400 Bad Request");
            var name = line[..colon];
            var value = line[(colon + 1)..].Trim();
            if (name.Equals("Host", StringComparison.OrdinalIgnoreCase))
            {
                if (validHost || value != host && value != host + ":80") return Http("403 Forbidden");
                validHost = true;
            }
            if (name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) && value != "0")
                return Http("400 Bad Request");
        }
        if (!validHost) return Http("400 Bad Request");
        var parts = lines[0].Split(' ');
        if (parts.Length != 3 || parts[2] is not ("HTTP/1.0" or "HTTP/1.1")) return Http("400 Bad Request");
        if (parts[0] is not ("GET" or "HEAD")) return Http("405 Method Not Allowed");
        if (parts[1] != "/") return Http("404 Not Found");
        return render(revision) is { } page ? Http("200 OK", page, parts[0] == "HEAD") : Http("403 Forbidden");
    }

    private static byte[] Http(string status, byte[]? body = null, bool head = false)
    {
        var header = Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\nConnection: close\r\n" +
            $"Content-Type: text/html; charset=utf-8\r\nContent-Length: {body?.Length ?? 0}\r\n" +
            "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n" +
            "Cross-Origin-Resource-Policy: same-origin\r\nX-Frame-Options: DENY\r\n" +
            "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\r\n");
        return head || body is null ? header : [.. header, .. body];
    }
}
