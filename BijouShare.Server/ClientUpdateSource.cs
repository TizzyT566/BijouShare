using BijouShare.Shared;
using System.Security.Cryptography;

namespace BijouShare.Server;

internal sealed class ClientUpdateSource
{
    internal Version Version { get; }
    internal int? AndroidBuild { get; }
    private readonly byte[] manifest;
    private readonly string package;
    private readonly int size;

    private ClientUpdateSource(string directory, string manifestPath, bool android)
    {
        manifest = File.ReadAllBytes(manifestPath);
        var key = File.ReadAllBytes(Path.Combine(directory, ClientRelease.KeyFile));
        package = Path.Combine(directory, android ? AndroidRelease.PackageFile : ClientRelease.PackageFile);
        using var stream = File.OpenRead(package);
        bool matches;
        if (android)
        {
            var release = AndroidRelease.Verify(manifest, key);
            (Version, AndroidBuild, size) = (release.Version, release.Build, release.Size);
            matches = release.Matches(stream);
        }
        else
        {
            var release = ClientRelease.Verify(manifest, key);
            (Version, size) = (release.Version, release.Size);
            matches = release.Matches(stream);
        }
        if (Version != ClientRelease.Current || !matches)
            throw new InvalidDataException("The bundled package does not match this server release.");
    }

    // Verify independently so a missing or corrupt APK never disables Windows updates.
    internal static ClientUpdateSource? Load(string directory, ILogger logger, bool android = false)
    {
        var manifestPath = Path.Combine(directory, android ? AndroidRelease.ManifestFile : ClientRelease.ManifestFile);
        if (!File.Exists(manifestPath)) return null;
        try { return new(directory, manifestPath, android); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or
            CryptographicException or NotSupportedException or ArgumentException)
        {
            logger.LogWarning(e, "{Platform} updates are unavailable. Check the bundled client package.",
                android ? "Android" : "Windows");
            return null;
        }
    }

    internal RpcResponse Read(RpcRequest request)
    {
        request.Validate();
        var android = AndroidBuild.HasValue;
        if (request.Operation == (android ? "GetAndroidUpdate" : "GetClientUpdate")) return new() { Data = manifest };
        if (request.Operation != (android ? "ReadAndroidUpdate" : "ReadClientUpdate") || request.Offset > size - request.Count)
            throw new ArgumentException("Invalid client update range.");
        // The request can never select a filesystem path or another package.
        using var input = File.OpenRead(package);
        input.Position = request.Offset;
        byte[] bytes = new byte[request.Count];
        input.ReadExactly(bytes);
        return new() { Data = bytes };
    }
}
