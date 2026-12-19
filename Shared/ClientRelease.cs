using System.Buffers.Binary;
using System.Security.Cryptography;

namespace BijouShare.Shared;

// Fixed-size, detached signature. The signed header contains no URL, path,
// command line, or other publisher-controlled installer instructions.
internal sealed record ClientRelease(Version Version, int Size, byte[] Digest)
{
    internal const int MaximumSize = Wire.MaxUpdateBytes;
    internal const int HeaderSize = 50;
    internal const int ManifestSize = HeaderSize + 3309;
    internal const string KeyFile = "ClientUpdate.pub", PackageFile = "ClientUpdate.msi", ManifestFile = "ClientUpdate.sig";
    internal static readonly Version Current = Version.Parse(typeof(ClientRelease).Assembly.GetName().Version!.ToString(3));

    internal static ClientRelease Verify(ReadOnlySpan<byte> manifest, ReadOnlySpan<byte> publicKey)
    {
        if (manifest.Length != ManifestSize || publicKey.Length != 1952 ||
            !manifest[..8].SequenceEqual("BSCU0001"u8))
            throw new InvalidDataException("Invalid client update manifest.");
        using var signer = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, publicKey);
        if (!signer.VerifyData(manifest[..HeaderSize], manifest[HeaderSize..]))
            throw new CryptographicException("Untrusted client update.");
        var version = new Version(BinaryPrimitives.ReadUInt16BigEndian(manifest[8..]),
            BinaryPrimitives.ReadUInt16BigEndian(manifest[10..]),
            BinaryPrimitives.ReadUInt16BigEndian(manifest[12..]));
        var size = BinaryPrimitives.ReadInt32BigEndian(manifest[14..]);
        if (version.Major > 255 || version.Minor > 255 || size is <= 0 or > MaximumSize)
            throw new InvalidDataException("Invalid client package version or size.");
        return new(version, size, manifest[18..HeaderSize].ToArray());
    }

    internal bool Matches(Stream input) => input.Length == Size &&
        CryptographicOperations.FixedTimeEquals(SHA3_256.HashData(input), Digest);

    internal static byte[] InstalledKey() => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, KeyFile));
}
