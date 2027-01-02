using System.Net;
using System.Security.Cryptography;
using BijouShare.Shared;
#if BIJOU_WIN10
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
#endif

namespace BijouShare.Server;

public sealed partial class StateStore
{
    // Preserve the existing PBKDF2-HMAC-SHA3-256 credential format across editions.
    internal static byte[] AdminHash(string password, byte[] salt)
    {
        const int iterations = 600_000, size = 32;
#if BIJOU_WIN10
        var encoded = new System.Text.UTF8Encoding(false, true).GetBytes(password);
        var generator = new PasswordDeriver();
        try
        {
            generator.Init(encoded, salt, iterations);
            return ((KeyParameter)generator.GenerateDerivedMacParameters(size * 8)).GetKey();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encoded);
            generator.ClearPassword();
        }
#else
        return Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA3_256, size);
#endif
    }

#if BIJOU_WIN10
    // Init copies the password into its own buffer.
    private sealed class PasswordDeriver() : Pkcs5S2ParametersGenerator(new Sha3Digest(256))
    {
        internal void ClearPassword() => CryptographicOperations.ZeroMemory(mPassword);
    }
#endif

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
        var hash = AdminHash(password, salt);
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
