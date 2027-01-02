using System.Buffers.Binary;
using System.Security.Cryptography;
#if BIJOU_WIN10
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
#endif

namespace BijouShare.Shared;

// A disposable test publisher. Never read or use the build account's signing key.
internal sealed class ClientReleaseFixture
{
    internal readonly byte[] PublicKey;
    internal readonly byte[] Package = RandomNumberGenerator.GetBytes(Wire.MaxChunk + 39);
    internal readonly byte[] Manifest = new byte[ClientRelease.ManifestSize];
    internal readonly byte[] Win10Package = RandomNumberGenerator.GetBytes(Wire.MaxChunk + 39);
    internal readonly byte[] Win10Manifest = new byte[ClientRelease.ManifestSize];
    internal const int AndroidBuild = 31415;
    internal readonly byte[] AndroidPackage = RandomNumberGenerator.GetBytes(Wire.MaxChunk + 19);
    internal readonly byte[] AndroidManifest = new byte[AndroidRelease.ManifestSize];
    internal ClientReleaseFixture()
    {
#if BIJOU_WIN10
        var algorithm = MLDsaParameters.ml_dsa_65;
        var generator = new MLDsaKeyPairGenerator();
        generator.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), algorithm));
        var keys = generator.GenerateKeyPair();
        PublicKey = ((MLDsaPublicKeyParameters)keys.Public).GetEncoded();
        void Sign(ReadOnlySpan<byte> header, Span<byte> signature)
        {
            var signer = new MLDsaSigner(algorithm, false);
            signer.Init(true, keys.Private);
            signer.BlockUpdate(header);
            signer.GenerateSignature().CopyTo(signature);
        }
#else
        using var signer = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        PublicKey = signer.ExportMLDsaPublicKey();
        void Sign(ReadOnlySpan<byte> header, Span<byte> signature) => signer.SignData(header, signature);
#endif
        "BSCU0001"u8.CopyTo(Manifest);
        var version = ClientRelease.Current;
        BinaryPrimitives.WriteUInt16BigEndian(Manifest.AsSpan(8), (ushort)version.Major);
        BinaryPrimitives.WriteUInt16BigEndian(Manifest.AsSpan(10), (ushort)version.Minor);
        BinaryPrimitives.WriteUInt16BigEndian(Manifest.AsSpan(12), (ushort)version.Build);
        BinaryPrimitives.WriteInt32BigEndian(Manifest.AsSpan(14), Package.Length);
        SHA3_256.HashData(Package).CopyTo(Manifest, 18);
        Sign(Manifest.AsSpan(0, ClientRelease.HeaderSize), Manifest.AsSpan(ClientRelease.HeaderSize));

        "BSCU0010"u8.CopyTo(Win10Manifest);
        Manifest.AsSpan(8, 6).CopyTo(Win10Manifest.AsSpan(8));
        BinaryPrimitives.WriteInt32BigEndian(Win10Manifest.AsSpan(14), Win10Package.Length);
        SHA3_256.HashData(Win10Package).CopyTo(Win10Manifest, 18);
        Sign(Win10Manifest.AsSpan(0, ClientRelease.HeaderSize), Win10Manifest.AsSpan(ClientRelease.HeaderSize));

        "BSAU0001"u8.CopyTo(AndroidManifest);
        Manifest.AsSpan(8, 6).CopyTo(AndroidManifest.AsSpan(8));
        BinaryPrimitives.WriteInt32BigEndian(AndroidManifest.AsSpan(14), AndroidPackage.Length);
        SHA3_256.HashData(AndroidPackage).CopyTo(AndroidManifest, 18);
        BinaryPrimitives.WriteInt32BigEndian(AndroidManifest.AsSpan(50), AndroidBuild);
        Sign(AndroidManifest.AsSpan(0, AndroidRelease.HeaderSize), AndroidManifest.AsSpan(AndroidRelease.HeaderSize));
    }
}
