using System.Buffers.Binary;
using System.Net;
using System.Security.Principal;
using BijouShare.Shared;

namespace BijouShare.Client;

internal static class VpnAdapterSelfTests
{
    internal static void Run(Action<bool, string> check)
    {
        var subnet = VpnSubnet.Parse("10.73.18.0/24");
        var address = subnet.Network + 2;
        var peer = address + 1;
        var server = IPAddress.Parse("192.168.10.20");
        var request = new VpnAdapterRequest(Guid.NewGuid(), subnet, address, server, new string('a', 64), Guid.NewGuid(), VpnAdapterOperation.Restore);
        var bytes = request.Encode();

        check(VpnAdapterRequest.Decode(bytes) == request &&
            VpnAdapterRequest.Decode((request with { Server = IPAddress.IPv6Loopback }).Encode()).Server.Equals(IPAddress.IPv6Loopback),
            "The VPN service request carries one exact share, private subnet, lease and transport peer");

        static bool Reject(byte[] message)
        {
            try { VpnAdapterRequest.Decode(message); return false; }
            catch (Exception e) when (e is InvalidDataException or ArgumentException) { return true; }
        }

        var badNetwork = bytes.ToArray();
        badNetwork[16] = 8;
        var badAddress = bytes.ToArray();
        badAddress[24] = 1;
        var badPrefix = bytes.ToArray();
        badPrefix[20] = 0;
        var missingGrant = bytes.ToArray();
        Array.Clear(missingGrant, 73, 16);
        var unknownOperation = bytes.ToArray();
        unknownOperation[^1] = 0;
        var join = request with { Operation = VpnAdapterOperation.Join };
        check(Reject(unknownOperation) && VpnAdapterRequest.Decode(join.Encode()) == join && !bytes.SequenceEqual(join.Encode()),
            "The service distinguishes an explicit VPN join from a grant-only restore and rejects unknown operations");
        check(Reject(missingGrant) && Reject(bytes[..^1]) && Reject([.. bytes, 0]) && Reject(badNetwork) && Reject(badAddress) && Reject(badPrefix),
            "The VPN service rejects truncated, extended, public, reserved and default-route lease requests");

        using var identity = WindowsIdentity.GetCurrent();
        var owner = identity.User!;
        var other = new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null);
        var scope = VpnConsent.Scope(owner, request.ServerId, request.ShareId, subnet);
        check(scope != VpnConsent.Scope(other, request.ServerId, request.ShareId, subnet) &&
            scope != VpnConsent.Scope(owner, new string('b', 64), request.ShareId, subnet) &&
            scope != VpnConsent.Scope(owner, request.ServerId, Guid.NewGuid(), subnet) &&
            scope != VpnConsent.Scope(owner, request.ServerId, request.ShareId, VpnSubnet.Parse("10.73.18.0/25")) &&
            !VpnConsent.IsApproved(owner, request),
            "VPN approval binds the Windows SID, fingerprint, exact share and network, and an unsaved grant never authorizes restoration");

        check(!UserSessionLauncher.IsLaunchedWorker(0, Environment.ProcessId, owner),
            "An unrelated process cannot present itself as a service-launched VPN worker");

        check(VpnAdapterNetwork.Intersects(subnet, subnet.Network, 24) &&
            VpnAdapterNetwork.Intersects(subnet, subnet.Network & 0xffff0000, 16) &&
            VpnAdapterNetwork.Intersects(subnet, subnet.Network + 128, 25) &&
            VpnAdapterNetwork.Intersects(subnet, peer, 32) &&
            !VpnAdapterNetwork.Intersects(subnet, subnet.Network + 256, 24) &&
            !VpnAdapterNetwork.Intersects(subnet, 0, 0),
            "VPN conflict detection covers both directions of containment and permits adjacent subnets and the default route");

        bool Conflicts(IPAddress target)
        {
            try { VpnAdapterNetwork.CheckConflict(subnet, target); return false; }
            catch (VpnConflictException) { return true; }
        }
        var control = IPAddress.Parse("10.73.18.10");
        check(Conflicts(control) && Conflicts(control.MapToIPv6()), "A VPN cannot capture its own control connection");

        static byte[] Datagram(uint source, uint destination, byte protocol, byte length)
        {
            var packet = new byte[length];
            packet[0] = 0x45;
            packet[3] = length;
            packet[8] = 64;
            packet[9] = protocol;
            BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(12), source);
            BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(16), destination);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10), VpnPacket.Checksum(packet.AsSpan(0, 20)));
            return packet;
        }
        bool Allowed(uint source, uint destination, bool inbound)
        {
            var packet = Datagram(source, destination, 17, 28);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20), 55000);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22), 8088);
            packet[25] = 8;
            return VpnPacket.AllowedAtAdapter(packet, subnet, address, inbound);
        }

        check(Allowed(address, peer, false) && Allowed(peer, address, true) &&
            Allowed(address, subnet.Broadcast, false) && Allowed(peer, uint.MaxValue, true),
            "Wintun accepts unicast UDP lease traffic and VPN-local UDP broadcasts");
        check(!Allowed(peer, address, false) && !Allowed(address, peer, true) && !Allowed(subnet.Gateway, address, true) &&
            !Allowed(peer, peer + 1, true) && !Allowed(0x7f000001, address, true) && !Allowed(address, 0x08080808, false) &&
            !Allowed(0x7f000001, uint.MaxValue, true) && !Allowed(address, subnet.Broadcast, true),
            "The VPN service rejects spoofing, reflection, delivery to a different peer and off-subnet injection");

        static byte[] Tcp(uint source, uint destination, ushort sourcePort, ushort destinationPort)
        {
            var packet = Datagram(source, destination, 6, 40);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20), sourcePort);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22), destinationPort);
            packet[32] = 0x50;
            packet[33] = 0x10;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(36), VpnPacket.SegmentChecksum(packet));
            return packet;
        }
        static byte[] Echo(uint source, uint destination, byte type)
        {
            var packet = Datagram(source, destination, 1, 31);
            packet[20] = type;
            "abc"u8.CopyTo(packet.AsSpan(28));
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22), VpnPacket.Checksum(packet.AsSpan(20)));
            return packet;
        }
        bool Accept(byte[] packet, bool inbound, bool supported = true) =>
            VpnPacket.AllowedAtAdapter(packet, subnet, address, inbound, supported);

        var gateway = subnet.Gateway;
        var http = Tcp(address, gateway, 55000, 80);
        var response = Tcp(gateway, address, 80, 55000);
        check(Accept(http, false) && Accept(response, true) && !Accept(http, false, false) && !Accept(response, true, false) &&
            !Accept(Tcp(address, gateway, 55000, 443), false) && !Accept(Tcp(gateway, address, 443, 80), true) &&
            !Accept(Tcp(gateway, peer, 80, 55000), true) && !Allowed(address, gateway, false),
            "Only gateway HTTP on TCP port 80 crosses an approved and supported lease");
        var ping = Echo(address, gateway, 8);
        var pong = Echo(gateway, address, 0);
        check(Accept(ping, false) && Accept(pong, true) && !Accept(ping, false, false) && !Accept(pong, true, false) &&
            !Accept(Echo(address, subnet.Broadcast, 8), false) && !Accept(Echo(gateway, address, 8), true) &&
            !Accept(Echo(gateway, address, 3), true), "The gateway accepts only client echo requests and matching-direction replies");
        check(Accept(Echo(address, peer, 8), false) && Accept(Echo(peer, address, 0), true) &&
            Accept(Echo(peer, address, 8), true) && Accept(Echo(address, peer, 0), false) &&
            !Accept(Echo(address, peer, 8), false, false) && !Accept(Echo(peer, address, 0), true, false),
            "Peer ping works in both directions only on VPNs with echo support");
        check(!Accept(Echo(address, address, 8), false) && !Accept(Echo(peer, address, 8), false) &&
            !Accept(Echo(peer, peer + 1, 8), true) && !Accept(Echo(peer, address, 3), true) &&
            !Accept(Echo(peer, uint.MaxValue, 8), true) && !Accept(Echo(0x7f000001, address, 0), true),
            "ICMP rejects reflection, spoofing, misdelivery, non-echo packets, broadcasts and off-subnet traffic");
        pong[^1] ^= 1;
        check(!Accept(pong, true), "The VPN service rejects an altered gateway echo payload");
    }
}
