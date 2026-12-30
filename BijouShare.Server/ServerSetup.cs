using System.Net;
using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Server;

public sealed partial class StateStore
{
    internal static string NormalizeLinkHost(string? host) => ServerSetupData.NormalizeLinkHost(host ?? "");

    internal void CompleteInstallerSetup(Stream data)
    {
        if (IsInitialized) return;
        using var reader = new BinaryReader(data, new System.Text.UTF8Encoding(false, true), leaveOpen: true);
        var server = reader.ReadString();
        var host = reader.ReadString();
        var admin = reader.ReadString();
        var password = reader.ReadString();
        ServerSetupData.Clear(data);
        TryCompleteSetup(server, admin, password, password, host);
    }

    public bool TryCompleteSetup(string? serverName, string? adminName, string? password, string? confirmPassword,
        string? linkHost)
    {
        if (IsInitialized)
            return false;
        ValidateServerName(serverName);
        var address = NormalizeLinkHost(linkHost);
        ValidateName(adminName);
        if (string.IsNullOrWhiteSpace(password) || password.Length is < 14 or > 1024)
            throw new ArgumentException("Use an administrator password of 14 to 1024 characters.");
        if (string.IsNullOrWhiteSpace(confirmPassword) || password != confirmPassword)
            throw new ArgumentException("Enter the same password in both password fields.");
        var salt = RandomNumberGenerator.GetBytes(32);
        // Hashing must not block file authorization or another setup request's state inspection.
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA3_256, 32);
        var committed = false;
        try
        {
            Update(s =>
            {
                if (s.Admin is not null)
                    throw new SetupAlreadyCompletedException();
                s.Admin = new(adminName!, salt, hash);
                s.ServerName = serverName!;
                s.LinkHost = address;
                return true;
            });
            committed = true;
            return true;
        }
        catch (SetupAlreadyCompletedException) { return false; }
        finally { if (!committed) CryptographicOperations.ZeroMemory(hash); }
    }

    private sealed class SetupAlreadyCompletedException : Exception
    {
    }
}

public static class ServerSetupSecurity
{
    public static bool IsLocalRequest(HttpContext context)
    {
        var request = context.Request;
        if (!IPAddress.Loopback.Equals(context.Connection.RemoteIpAddress) ||
            !IPAddress.Loopback.Equals(context.Connection.LocalIpAddress) || request.Host.Host != "127.0.0.1" ||
            (request.Host.Port ?? (request.IsHttps ? 443 : 80)) != context.Connection.LocalPort ||
            request.Headers.Keys.Any(name => name.Equals("Forwarded", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith("X-Forwarded-", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith("X-Original-", StringComparison.OrdinalIgnoreCase)))
            return false;

        var origin = request.Headers.Origin.ToString();
        var source = request.Headers["Sec-Fetch-Site"].ToString();
        return (origin.Length == 0 || origin.Equals(request.Scheme + "://" + request.Host, StringComparison.OrdinalIgnoreCase)) &&
            source is "" or "none" or "same-origin" or "same-site";
    }
}
