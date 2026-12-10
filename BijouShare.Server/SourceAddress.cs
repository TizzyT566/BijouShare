using System.Net;

namespace BijouShare.Server;

// Use the transport peer throughout admission and enrollment. IPv6 privacy
// addresses in the same /64 share a budget, as do IPv4 and mapped IPv4.
internal static class SourceAddress
{
    internal static string Key(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            return address.ToString();

        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out var count) || count != bytes.Length)
            throw new ArgumentException("Expected an IPv4 or IPv6 address.", nameof(address));
        bytes[8..].Clear();
        return new IPAddress(bytes).ToString();
    }

    internal static bool IsCanonical(string? key) =>
        IPAddress.TryParse(key, out var address) && Key(address) == key;
}
