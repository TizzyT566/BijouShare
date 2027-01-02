using System.Security.Cryptography;
#if BIJOU_WIN10 || BIJOU_MOBILE
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
#endif

namespace BijouShare.Shared;

// Both Windows editions and Android verify the publisher's raw ML-DSA-65
// signature over the exact header bytes, with an empty signature context.
internal static class ReleaseSignature
{
#if BIJOU_WIN10 || BIJOU_MOBILE
    internal static bool IsSupported => true;
#else
    internal static bool IsSupported => MLDsa.IsSupported && SHA3_256.IsSupported;
#endif

    internal static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> header, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != 1952 || signature.Length != 3309) return false;
#if BIJOU_WIN10 || BIJOU_MOBILE
        var algorithm = MLDsaParameters.ml_dsa_65;
        var verifier = new MLDsaSigner(algorithm, false);
        verifier.Init(false, MLDsaPublicKeyParameters.FromEncoding(algorithm, publicKey.ToArray()));
        verifier.BlockUpdate(header);
        return verifier.VerifySignature(signature.ToArray());
#else
        using var verifier = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, publicKey);
        return verifier.VerifyData(header, signature);
#endif
    }
}
