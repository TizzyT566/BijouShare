using System.Buffers.Binary;
using System.Security.Cryptography;

namespace BijouShare.Shared;

// A disposable test publisher. Never read or use the build account's signing key.
internal sealed class ClientReleaseFixture
{
    internal readonly byte[] PublicKey;
    internal readonly byte[] Package = RandomNumberGenerator.GetBytes(Wire.MaxChunk + 39);
    internal readonly byte[] Manifest = new byte[ClientRelease.ManifestSize];
    internal ClientReleaseFixture()
    {
        using var signer = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        PublicKey = signer.ExportMLDsaPublicKey();
        "BSCU0001"u8.CopyTo(Manifest);
        var version = ClientRelease.Current;
        BinaryPrimitives.WriteUInt16BigEndian(Manifest.AsSpan(8), (ushort)version.Major);
        BinaryPrimitives.WriteUInt16BigEndian(Manifest.AsSpan(10), (ushort)version.Minor);
        BinaryPrimitives.WriteUInt16BigEndian(Manifest.AsSpan(12), (ushort)version.Build);
        BinaryPrimitives.WriteInt32BigEndian(Manifest.AsSpan(14), Package.Length);
        SHA3_256.HashData(Package).CopyTo(Manifest, 18);
        signer.SignData(Manifest.AsSpan(0, ClientRelease.HeaderSize), Manifest.AsSpan(ClientRelease.HeaderSize));
    }
}
