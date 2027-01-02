using System.Buffers.Binary;
using System.Security.Cryptography;
#if BIJOU_MOBILE
using SHA3_256 = BijouShare.Shared.PortableSha3;
#endif

namespace BijouShare.Shared;

// The publisher signs the Android versionCode as well as the display version and APK.
// A different magic and signed length prevent interpreting a Windows release as Android.
internal sealed record AndroidRelease(Version Version, int Build, int Size, byte[] Digest)
{
    internal const int HeaderSize = 54, ManifestSize = HeaderSize + 3309, PublicKeySize = 1952;
    internal const string PackageFile = "AndroidUpdate.apk", ManifestFile = "AndroidUpdate.sig";

    internal static AndroidRelease Verify(byte[] manifest, byte[] publicKey)
    {
        if (manifest is not { Length: ManifestSize } || publicKey is not { Length: PublicKeySize } ||
            !manifest.AsSpan(0, 8).SequenceEqual("BSAU0001"u8))
            throw new InvalidDataException("Invalid Android update manifest.");
        if (!ReleaseSignature.Verify(publicKey, manifest.AsSpan(0, HeaderSize), manifest.AsSpan(HeaderSize)))
            throw new CryptographicException("Untrusted Android update.");

        var version = new Version(BinaryPrimitives.ReadUInt16BigEndian(manifest.AsSpan(8)),
            BinaryPrimitives.ReadUInt16BigEndian(manifest.AsSpan(10)),
            BinaryPrimitives.ReadUInt16BigEndian(manifest.AsSpan(12)));
        var size = BinaryPrimitives.ReadInt32BigEndian(manifest.AsSpan(14));
        var build = BinaryPrimitives.ReadInt32BigEndian(manifest.AsSpan(50));
        if (version.Major > 255 || version.Minor > 255 || build <= 0 || size is <= 0 or > Wire.MaxUpdateBytes)
            throw new InvalidDataException("Invalid Android package version or size.");
        return new(version, build, size, manifest[18..50]);
    }

    internal bool Matches(Stream input)
    {
        if (input.Length != Size || input.Position != 0) return false;
        var actual = SHA3_256.HashData(input);
        return CryptographicOperations.FixedTimeEquals(actual, Digest);
    }
}
