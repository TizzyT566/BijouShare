using BijouShare.Shared;
using System.Security.Cryptography;

namespace BijouShare.Server;

internal sealed class ClientUpdateSource
{
    internal ClientRelease Release { get; }
    private readonly byte[] manifest;
    private readonly string package;

    private ClientUpdateSource(string directory)
    {
        manifest = File.ReadAllBytes(Path.Combine(directory, ClientRelease.ManifestFile));
        Release = ClientRelease.Verify(manifest, File.ReadAllBytes(Path.Combine(directory, ClientRelease.KeyFile)));
        package = Path.Combine(directory, ClientRelease.PackageFile);
        using var stream = File.OpenRead(package);
        if (Release.Version != ClientRelease.Current || !Release.Matches(stream))
            throw new InvalidDataException("The bundled package does not match this server release.");
    }

    internal static ClientUpdateSource? Load(string directory, ILogger logger)
    {
        if (!File.Exists(Path.Combine(directory, ClientRelease.ManifestFile))) return null;
        try { return new(directory); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or
            CryptographicException or NotSupportedException)
        {
            logger.LogWarning(e, "Client updates are unavailable. Check the bundled client package.");
            return null;
        }
    }

    internal RpcResponse Read(RpcRequest request)
    {
        request.Validate();
        if (request.Operation == "GetClientUpdate") return new() { Data = manifest };
        if (request.Operation != "ReadClientUpdate" || request.Offset > Release.Size - request.Count)
            throw new ArgumentException("Invalid client update range.");
        // The request can never select a filesystem path or another package.
        using var input = File.OpenRead(package);
        input.Position = request.Offset;
        byte[] bytes = new byte[request.Count];
        input.ReadExactly(bytes);
        return new() { Data = bytes };
    }
}
