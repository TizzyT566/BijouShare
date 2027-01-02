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
    internal const string Win10PackageFile = "ClientUpdate.win10.msi", Win10ManifestFile = "ClientUpdate.win10.sig";
#if BIJOU_WIN10
    internal const UpdateTarget InstalledTarget = UpdateTarget.Windows10;
    internal const string GetOperation = "GetWin10ClientUpdate", ReadOperation = "ReadWin10ClientUpdate";
#else
    internal const UpdateTarget InstalledTarget = UpdateTarget.Windows11;
    internal const string GetOperation = "GetClientUpdate", ReadOperation = "ReadClientUpdate";
#endif
    internal static readonly Version Current = Version.Parse(typeof(ClientRelease).Assembly.GetName().Version!.ToString(3));

    // Every client-side check, including the elevated service and boot-time
    // recheck, pins the signed edition to the installed build.
    internal static ClientRelease Verify(ReadOnlySpan<byte> manifest, ReadOnlySpan<byte> publicKey) =>
        VerifyFor(manifest, publicKey, InstalledTarget);

    internal static ClientRelease VerifyFor(ReadOnlySpan<byte> manifest, ReadOnlySpan<byte> publicKey, UpdateTarget target)
    {
        ReadOnlySpan<byte> magic = target switch
        {
            UpdateTarget.Windows11 => "BSCU0001"u8,
            UpdateTarget.Windows10 => "BSCU0010"u8,
            _ => throw new ArgumentOutOfRangeException(nameof(target))
        };
        if (manifest.Length != ManifestSize || publicKey.Length != 1952 ||
            !manifest[..8].SequenceEqual(magic))
            throw new InvalidDataException("Invalid client update manifest.");
        if (!ReleaseSignature.Verify(publicKey, manifest[..HeaderSize], manifest[HeaderSize..]))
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
