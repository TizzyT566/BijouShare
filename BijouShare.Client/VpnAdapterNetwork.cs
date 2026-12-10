using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using BijouShare.Shared;

namespace BijouShare.Client;

// Only the Wintun interface created by this helper is ever modified. No default
// route, DHCP binding, DNS change, forwarding or change to another interface.
internal static class VpnAdapterNetwork
{
    private const ushort IPv4 = 2;
    private const string Library = "iphlpapi.dll";

    internal static bool Intersects(VpnSubnet subnet, uint other, int prefix)
    {
        if (prefix is < 0 or > 32) throw new InvalidDataException("Invalid Windows IPv4 route.");
        if (prefix == 0) return false; // The default route is not an assigned network.
        var mask = uint.MaxValue << (32 - Math.Min(prefix, subnet.Prefix));
        return (other & mask) == (subnet.Network & mask);
    }

    internal static void CheckConflict(VpnSubnet subnet, IPAddress server, ulong ownLuid = 0)
    {
        if (server.IsIPv4MappedToIPv6) server = server.MapToIPv4();
        if (server.AddressFamily == AddressFamily.InterNetwork &&
            subnet.Contains(BinaryPrimitives.ReadUInt32BigEndian(server.GetAddressBytes())))
            throw new VpnConflictException("The VPN overlaps the route to the BijouShare server. Choose a different subnet.");

        Check(GetUnicastIpAddressTable(IPv4, out var addresses));
        try
        {
            foreach (var row in Rows<Unicast>(addresses))
                if (row.Luid != ownLuid && Intersects(subnet, BinaryPrimitives.ReverseEndianness(row.IP),
                    row.Prefix is 0 or > 32 ? 32 : row.Prefix))
                    throw new VpnConflictException("The VPN overlaps a network address already assigned on this PC.");
        }
        finally { FreeMibTable(addresses); }

        Check(GetIpForwardTable2(IPv4, out var routes));
        try
        {
            foreach (var route in Rows<Route>(routes))
                if (route.Luid != ownLuid && Intersects(subnet, BinaryPrimitives.ReverseEndianness(route.Network), route.Prefix))
                    throw new VpnConflictException("The VPN overlaps an existing Windows route or another VPN.");
        }
        finally { FreeMibTable(routes); }
    }

    private static IEnumerable<T> Rows<T>(nint table) where T : struct
    {
        int count = Marshal.ReadInt32(table);
        if (count is < 0 or > 1_000_000) throw new InvalidDataException("Invalid Windows network table.");
        var size = Marshal.SizeOf<T>();
        for (var index = 0; index < count; index++)
            yield return Marshal.PtrToStructure<T>(table + 8 + checked(index * size));
    }

    internal static void Configure(ulong luid, VpnSubnet subnet, uint address)
    {
        if (luid == 0 || !subnet.IsHost(address))
            throw new InvalidDataException("The server assigned an invalid VPN address.");

        var settings = new IpInterface { Family = IPv4, Luid = luid };
        Check(GetIpInterfaceEntry(ref settings));
        settings.Forwarding = settings.WeakSend = settings.WeakReceive = 0;
        settings.DisableDefaultRoutes = 1;
        settings.SitePrefixLength = 0; // Required by SetIpInterfaceEntry for IPv4.
        settings.DadTransmits = 0;
        settings.Mtu = VpnPacket.Mtu;
        Check(SetIpInterfaceEntry(ref settings));

        InitializeUnicastIpAddressEntry(out var row);
        row.Family = IPv4;
        row.IP = BinaryPrimitives.ReverseEndianness(address);
        row.Luid = luid;
        row.Prefix = checked((byte)subnet.Prefix);
        row.DadState = 4; // IpDadStatePreferred. Server owns uniqueness and lease lifetime.
        Check(CreateUnicastIpAddressEntry(ref row));
    }

    private static void Check(uint status)
    {
        if (status != 0) throw new Win32Exception(unchecked((int)status));
    }

    // Native x64 layouts from netioapi.h. Retain all other values returned by
    // GetIpInterfaceEntry when changing the MTU and disabling weak-host routing.
    [StructLayout(LayoutKind.Explicit, Size = 168)]
    private struct IpInterface
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(8)] public ulong Luid;
        [FieldOffset(41)] public byte Forwarding;
        [FieldOffset(42)] public byte WeakSend;
        [FieldOffset(43)] public byte WeakReceive;
        [FieldOffset(56)] public uint DadTransmits;
        [FieldOffset(144)] public uint SitePrefixLength;
        [FieldOffset(152)] public uint Mtu;
        [FieldOffset(166)] public byte DisableDefaultRoutes;
    }

    [StructLayout(LayoutKind.Explicit, Size = 80)]
    private struct Unicast
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(4)] public uint IP;
        [FieldOffset(32)] public ulong Luid;
        [FieldOffset(60)] public byte Prefix;
        [FieldOffset(64)] public uint DadState;
    }

    [StructLayout(LayoutKind.Explicit, Size = 104)]
    private struct Route
    {
        [FieldOffset(0)] public ulong Luid;
        [FieldOffset(16)] public uint Network;
        [FieldOffset(40)] public byte Prefix;
    }

    [DllImport(Library)] private static extern uint GetIpForwardTable2(ushort family, out nint table);
    [DllImport(Library)] private static extern uint GetUnicastIpAddressTable(ushort family, out nint table);
    [DllImport(Library)] private static extern void FreeMibTable(nint table);
    [DllImport(Library)] private static extern uint GetIpInterfaceEntry(ref IpInterface row);
    [DllImport(Library)] private static extern uint SetIpInterfaceEntry(ref IpInterface row);
    [DllImport(Library)] private static extern void InitializeUnicastIpAddressEntry(out Unicast row);
    [DllImport(Library)] private static extern uint CreateUnicastIpAddressEntry(ref Unicast row);
}

internal sealed class VpnConflictException(string message) : IOException(message);
