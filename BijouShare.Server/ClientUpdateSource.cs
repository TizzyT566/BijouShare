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
    private readonly UpdateTarget target;

    private ClientUpdateSource(string directory, string manifestPath, string packageFile, UpdateTarget target)
    {
        this.target = target;
        manifest = File.ReadAllBytes(manifestPath);
        var key = File.ReadAllBytes(Path.Combine(directory, ClientRelease.KeyFile));
        package = Path.Combine(directory, packageFile);
        using var stream = File.OpenRead(package);
        bool matches;
        if (target == UpdateTarget.Android)
        {
            var release = AndroidRelease.Verify(manifest, key);
            (Version, AndroidBuild, size) = (release.Version, release.Build, release.Size);
            matches = release.Matches(stream);
        }
        else
        {
            var release = ClientRelease.VerifyFor(manifest, key, target);
            (Version, size) = (release.Version, release.Size);
            matches = release.Matches(stream);
        }
        if (Version != ClientRelease.Current || !matches)
            throw new InvalidDataException("The bundled package does not match this server release.");
    }

    // The server's own Windows edition never selects the client's package.
    // Each missing or corrupt bundle disables only that target.
    internal static ClientUpdateSource? Load(string directory, ILogger logger, UpdateTarget target)
    {
        var (signature, installer) = target switch
        {
            UpdateTarget.Windows11 => (ClientRelease.ManifestFile, ClientRelease.PackageFile),
            UpdateTarget.Windows10 => (ClientRelease.Win10ManifestFile, ClientRelease.Win10PackageFile),
            UpdateTarget.Android => (AndroidRelease.ManifestFile, AndroidRelease.PackageFile),
            _ => throw new ArgumentOutOfRangeException(nameof(target))
        };
        var manifestPath = Path.Combine(directory, signature);
        if (!File.Exists(manifestPath)) return null;
        try { return new(directory, manifestPath, installer, target); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or
            CryptographicException or NotSupportedException or ArgumentException)
        {
            logger.LogWarning(e, "{Platform} updates are unavailable. Check the bundled client package.", target);
            return null;
        }
    }

    internal RpcResponse Read(RpcRequest request)
    {
        request.Validate();
        if (request.Update is not { } update || update.Target != target)
            throw new ArgumentException("Incorrect client update target.");
        if (!update.Read) return new() { Data = manifest };
        if (request.Offset > size - request.Count)
            throw new ArgumentException("Invalid client update range.");
        // The request can never select a filesystem path or another package.
        using var input = File.OpenRead(package);
        input.Position = request.Offset;
        byte[] bytes = new byte[request.Count];
        input.ReadExactly(bytes);
        return new() { Data = bytes };
    }
}
