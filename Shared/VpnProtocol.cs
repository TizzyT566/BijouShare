using System.Buffers.Binary;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;

namespace BijouShare.Shared;

public sealed record VpnDescriptor(Guid Id, string Name, string Subnet)
{
    public bool GatewayStatus { get; init; }
}

// All IPv4 numbers are in network significance order, independent of host byte order.
internal readonly record struct VpnSubnet
{
    private VpnSubnet(uint network, int prefix) => (Network, Prefix) = (network, prefix);
    internal uint Network { get; }
    internal int Prefix { get; }
    internal uint Mask => uint.MaxValue << (32 - Prefix);
    internal uint Gateway => Network + 1;
    internal uint Broadcast => Network | ~Mask;
    internal bool Contains(uint address) => (address & Mask) == Network;
    internal bool IsHost(uint address) => address > Gateway && address < Broadcast;
    internal bool IsBroadcast(uint address) => address == Broadcast || address == uint.MaxValue;
    internal bool Overlaps(VpnSubnet other) => Contains(other.Network) || other.Contains(Network);
    internal static string Format(uint address) => FormattableString.Invariant($"{address >> 24}.{address >> 16 & 255}.{address >> 8 & 255}.{address & 255}");
    public override string ToString() => FormattableString.Invariant($"{Format(Network)}/{Prefix}");

    internal static VpnSubnet Parse(string text)
    {
        const string error = "Enter a private IPv4 network address with a /16 to /30 prefix, such as 10.42.0.0/24.";
        if (string.IsNullOrEmpty(text) || text.Length > 18) throw new ArgumentException(error);
        var parts = text.Split('.', '/');
        if (parts.Length != 5 || !int.TryParse(parts[4], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix) ||
            prefix is < 16 or > 30) throw new ArgumentException(error);
        uint network = 0;
        for (var i = 0; i < 4; i++)
        {
            if (!byte.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out var octet))
                throw new ArgumentException(error);
            network = (network << 8) | octet;
        }
        var subnet = new VpnSubnet(network, prefix);
        if ((network >> 24 != 10 && network >> 20 != 0xAC1 && network >> 16 != 0xC0A8) ||
            (network & ~subnet.Mask) != 0 || subnet.ToString() != text)
            throw new ArgumentException(error);
        return subnet;
    }
}

internal readonly record struct VpnPacket(uint Source, uint Destination, int SourcePort, int DestinationPort, bool Udp)
{
    internal const int Mtu = 1400;

    // The gateway is never a general peer. Only its HTTP service and ICMP echo
    // may cross the user-mode and elevated adapter boundaries.
    internal static bool AllowedAtAdapter(ReadOnlySpan<byte> bytes, VpnSubnet subnet, uint address,
        bool inbound, bool gatewayStatus = true)
    {
        if (bytes.Length > 9 && bytes[9] == 1)
        {
            if (!gatewayStatus || !TryEcho(bytes, out var source, out var destination) ||
                (inbound ? destination : source) != address) return false;
            var remote = inbound ? source : destination;
            if (remote == subnet.Gateway) return bytes[20] == (inbound ? 0 : 8);
            return remote != address && subnet.IsHost(remote);
        }
        if (!TryParse(bytes, out var packet)) return false;
        if (packet.Udp && subnet.IsBroadcast(packet.Destination))
            return inbound ? subnet.IsHost(packet.Source) && packet.Source != address : packet.Source == address;
        if ((inbound ? packet.Destination : packet.Source) != address) return false;
        var peer = inbound ? packet.Source : packet.Destination;
        if (peer == subnet.Gateway)
            return gatewayStatus && !packet.Udp && (inbound ? packet.SourcePort : packet.DestinationPort) == 80;
        return peer != address && subnet.IsHost(peer);
    }

    internal static bool TryEcho(ReadOnlySpan<byte> bytes, out uint source, out uint destination)
    {
        source = destination = 0;
        if (!ValidHeader(bytes) || bytes[9] != 1 || bytes[20] is not (0 or 8) || bytes[21] != 0 ||
            Checksum(bytes[20..]) != 0) return false;
        source = BinaryPrimitives.ReadUInt32BigEndian(bytes[12..]);
        destination = BinaryPrimitives.ReadUInt32BigEndian(bytes[16..]);
        return true;
    }

    private static bool ValidHeader(ReadOnlySpan<byte> bytes) =>
        bytes.Length is >= 28 and <= Mtu && bytes[0] == 0x45 && Read16(bytes[2..]) == bytes.Length &&
        (Read16(bytes[6..]) & ~0x4000) == 0 && bytes[8] != 0 && Checksum(bytes[..20]) == 0;

    // Accept complete, unambiguous IP datagrams only. No options, fragments,
    // nested tunnels, DHCP injection, or alternate interpretations of lengths.
    internal static bool TryParse(ReadOnlySpan<byte> bytes, out VpnPacket packet)
    {
        packet = default;
        if (!ValidHeader(bytes) || bytes[9] is not (6 or 17)) return false;
        var segment = bytes[20..];
        var udp = bytes[9] == 17;
        if (udp ? Read16(segment[4..]) != segment.Length :
            segment.Length < 20 || segment[12] >> 4 < 5 || (segment[12] >> 4) * 4 > segment.Length)
            return false;
        var sourcePort = Read16(segment);
        var destinationPort = Read16(segment[2..]);
        if (sourcePort == 0 || destinationPort == 0 ||
            udp && (sourcePort is 67 or 68 || destinationPort is 67 or 68)) return false;
        if ((!udp || Read16(segment[6..]) != 0) && SegmentChecksum(bytes) != 0) return false;
        packet = new(BinaryPrimitives.ReadUInt32BigEndian(bytes[12..]), BinaryPrimitives.ReadUInt32BigEndian(bytes[16..]),
            sourcePort, destinationPort, udp);
        return true;
    }

    private static int Read16(ReadOnlySpan<byte> data) => BinaryPrimitives.ReadUInt16BigEndian(data);
    internal static ushort SegmentChecksum(ReadOnlySpan<byte> bytes) =>
        Checksum(bytes[20..], Read16(bytes[12..]) + Read16(bytes[14..]) + Read16(bytes[16..]) + Read16(bytes[18..]) +
            bytes[9] + bytes.Length - 20);

    internal static ushort Checksum(ReadOnlySpan<byte> bytes, int seed = 0)
    {
        uint sum = (uint)seed;
        // Accumulate whole native-endian words in widened lanes. A full IP
        // datagram fits in 32 bits. Fold before swapping the partial sum into
        // network order, keeping the pseudo-header and odd tail separate.
        if (Vector.IsHardwareAccelerated && bytes.Length >= Vector<byte>.Count * 2)
        {
            var lanes = Vector<uint>.Zero;
            do
            {
                Vector.Widen(new Vector<ushort>(bytes), out var low, out var high);
                lanes += low + high;
                bytes = bytes[Vector<byte>.Count..];
            } while (bytes.Length >= Vector<byte>.Count);
            var native = Vector.Sum(lanes);
            native = (native & 65535) + (native >> 16);
            var folded = (ushort)((native & 65535) + (native >> 16));
            sum += BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(folded) : folded;
        }
        while (bytes.Length >= 2)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(bytes);
            bytes = bytes[2..];
        }
        if (!bytes.IsEmpty) sum += (uint)bytes[0] << 8;
        while (sum > 65535) sum = (sum & 65535) + (sum >> 16);
        return (ushort)~sum;
    }
}

// Wintun is layer 3. Carry DHCPv4 messages directly on the authenticated
// control channel, without exposing a UDP listener on the physical LAN.
internal static class VpnDhcp
{
    internal const int Version = 1;
    internal const int LeaseSeconds = 3600;
    internal const byte Discover = 1, Offer = 2, Request = 3, Ack = 5, Nak = 6;
    internal static uint Transaction() => BinaryPrimitives.ReadUInt32BigEndian(RandomNumberGenerator.GetBytes(4));

    internal static byte[] Message(byte type, uint transaction, string deviceId, VpnSubnet subnet, uint address = 0)
    {
        var reply = type is Offer or Ack or Nak;
        var bytes = new byte[300];
        bytes[0] = reply ? (byte)2 : (byte)1;
        bytes[1] = 1;
        bytes[2] = 6;
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(4), transaction);
        if (type is Offer or Ack) BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(16), address);
        // A locally administered synthetic chaddr. Authorization always uses the full proven identity.
        Convert.FromHexString(deviceId.AsSpan(0, 12)).CopyTo(bytes, 28);
        bytes[28] = (byte)((bytes[28] & 0xfc) | 2);
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(236), 0x63825363);
        bytes[240] = 53; bytes[241] = 1; bytes[242] = type;
        var i = 243;
        void Option(byte tag, uint value)
        {
            bytes[i++] = tag;
            bytes[i++] = 4;
            BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(i), value);
            i += 4;
        }
        if (type != Discover) Option(54, subnet.Gateway);
        if (type == Request) Option(50, address);
        if (type is Offer or Ack)
        {
            Option(1, subnet.Mask);
            Option(28, subnet.Broadcast);
            Option(51, LeaseSeconds);
        }
        bytes[i] = 255;
        return bytes;
    }

    // Fixed profile makes duplicate options, alternate gateways and DNS
    // injection impossible. The VPN never installs a default route.
    internal static void Require(ReadOnlySpan<byte> data, byte type, uint transaction, string deviceId,
        VpnSubnet subnet, uint address = 0)
    {
        if (!data.SequenceEqual(Message(type, transaction, deviceId, subnet, address)))
            throw new InvalidDataException("Invalid VPN DHCP exchange.");
    }

    internal static async Task<uint> JoinAsync(SecureTransport transport, Guid id, VpnSubnet subnet,
        string deviceId, CancellationToken token, bool acceptEcho = true) =>
        (await LeaseAsync(transport, id, subnet, deviceId, token, acceptEcho, datagrams: false)).Address;

    internal static async Task<(uint Address, Guid DatagramId)> LeaseAsync(SecureTransport transport, Guid id, VpnSubnet subnet,
        string deviceId, CancellationToken token, bool acceptEcho = true, bool datagrams = true, Guid handoverId = default)
    {
        var xid = Transaction();
        var negotiate = datagrams && transport.SupportsVpnDatagrams;
        Guid datagramId = default;
        async Task<byte[]> Exchange(long sequence, byte type, uint address)
        {
            await transport.SendAsync(new RpcRequest
            {
                Operation = type == Discover ? "OpenVpn" : "RequestVpnLease", RequestId = sequence,
                VpnVersion = Version, Handle = id, AcceptVpnEcho = sequence == 1 && acceptEcho,
                AcceptVpnDatagrams = sequence == 1 && negotiate,
                    VpnHandoverId = sequence == 1 ? handoverId : Guid.Empty,
                AcceptCompression = sequence == 1 && transport.SupportsCompression,
                Data = Message(type, xid, deviceId, subnet, address)
            }, token);
            var reply = await transport.ReceiveAsync<RpcResponse>(token);
            if (reply.RequestId != sequence) throw new InvalidDataException("Unexpected DHCP response.");
            if (sequence == 2) transport.CompressRelay = transport.SupportsCompression && reply.Compression;
            if (reply.Error != null) throw new RemoteException(reply.Error);
            if (reply.VpnVersion != Version || reply.Data is not { Length: 300 } data)
                throw new InvalidDataException("Unsupported VPN response.");
            if (reply.VpnDatagramId != Guid.Empty)
            {
                if (!negotiate || sequence != 2) throw new InvalidDataException("Unexpected VPN datagram negotiation.");
                datagramId = reply.VpnDatagramId;
            }
            return data;
        }
        var offer = await Exchange(1, Discover, 0);
        var address = BinaryPrimitives.ReadUInt32BigEndian(offer.AsSpan(16));
        if (!subnet.IsHost(address)) throw new InvalidDataException("VPN address outside the approved subnet.");
        Require(offer, Offer, xid, deviceId, subnet, address);
        var ack = await Exchange(2, Request, address);
        Require(ack, Ack, xid, deviceId, subnet, address);
        return (address, datagramId);
    }
}
