using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace BijouShare.Shared
{
    // Compiled into the .NET Framework launcher and the Windows service.
    internal static class ServerSetupData
    {
        internal const int Capacity = 8192;
        internal static string MapName(Guid id) { return @"Global\BijouShare.Server.Setup." + id.ToString("N"); }

        internal static string NormalizeLinkHost(string host)
        {
            const string error = "Enter a hostname or IP address without a scheme, port or path.";
            if (String.IsNullOrWhiteSpace(host) || host.Length > 253 || host.Any(Char.IsWhiteSpace) || host.Contains("%"))
                throw new ArgumentException(error);
            if (host.StartsWith("[", StringComparison.Ordinal) && host.EndsWith("]", StringComparison.Ordinal) && host.Contains(":"))
                host = host.Substring(1, host.Length - 2);
            if (host.Contains("[") || host.Contains("]")) throw new ArgumentException(error);
            var ip = IPAddress.None;
            if (IPAddress.TryParse(host, out ip))
            {
                if (!host.Contains(":") && ip.ToString() != host) throw new ArgumentException(error);
                var address = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
                if (address.AddressFamily == AddressFamily.InterNetwork)
                {
                    int first = address.GetAddressBytes()[0];
                    if (first == 0 || first >= 224) throw new ArgumentException(error);
                }
                else if (address.IsIPv6Multicast || address.Equals(IPAddress.IPv6Any)) throw new ArgumentException(error);
                return ip.ToString();
            }
            try { host = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(host); }
            catch (ArgumentException) { throw new ArgumentException(error); }
            var labels = host.TrimEnd('.').Split('.');
            if (host.Length > 253 || host.EndsWith("..", StringComparison.Ordinal) ||
                Uri.CheckHostName(host) != UriHostNameType.Dns || labels.Last().All(Char.IsDigit))
                throw new ArgumentException(error);
            return host.ToLowerInvariant();
        }

        internal static void Validate(string server, string host, string admin, string password, string confirmation)
        {
            if (server == null || !Regex.IsMatch(server, @"\A[A-Za-z0-9-]{1,100}\z", RegexOptions.CultureInvariant))
                throw new ArgumentException("Use 1 to 100 letters, digits or hyphens for the server name.");
            NormalizeLinkHost(host);
            if (String.IsNullOrWhiteSpace(admin) || admin.Length > 100 || admin != admin.Trim() || admin.Any(Char.IsControl))
                throw new ArgumentException("Enter a console administrator name without surrounding spaces or control characters.");
            if (String.IsNullOrWhiteSpace(password) || password.Length < 14 || password.Length > 1024)
                throw new ArgumentException("Use at least 14 characters for the console password.");
            if (password != confirmation) throw new ArgumentException("The console passwords do not match.");
        }

        internal static void Write(Stream destination, string server, string host, string admin, string password)
        {
            using (var writer = new BinaryWriter(destination, new UTF8Encoding(false, true), true))
            {
                writer.Write(server);
                writer.Write(NormalizeLinkHost(host));
                writer.Write(admin);
                writer.Write(password);
            }
        }

        internal static void Clear(Stream stream)
        {
            stream.Position = 0;
            stream.Write(new byte[Capacity], 0, Capacity);
        }
    }
}
