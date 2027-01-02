#if BIJOU_WIN10 || BIJOU_MOBILE
#if !BIJOU_MOBILE
// Keep every Windows SHA3 call site on the selected provider, including
// the activation pipe, cache, tray and service helpers used before setup.
global using SHA3_256 = BijouShare.Shared.PortableSha3;
#endif
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;

namespace BijouShare.Shared;

internal sealed class PortableSha3 : IDisposable
{
    public static bool IsSupported => true;
    private readonly Sha3Digest digest = new(256);

    public void AppendData(ReadOnlySpan<byte> input) => digest.BlockUpdate(input);
    public byte[] GetHashAndReset()
    {
        var result = new byte[32];
        digest.DoFinal(result);
        return result;
    }

    public void Dispose() => digest.Reset();

    public static byte[] HashData(Stream input)
    {
        using var hash = new PortableSha3();
        var buffer = new byte[64 * 1024];
        try
        {
            int count;
            while ((count = input.Read(buffer)) != 0)
                hash.AppendData(buffer.AsSpan(0, count));
            return hash.GetHashAndReset();
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    public static byte[] HashData(ReadOnlySpan<byte> input)
    {
        var result = new byte[32];
        HashData(input, result);
        return result;
    }

    public static void HashData(ReadOnlySpan<byte> input, Span<byte> output)
    {
        var sha = new Sha3Digest(256);
        sha.BlockUpdate(input);
        sha.DoFinal(output);
    }
}

// All clients and servers use the same FIPS 203 wire formats, including 64-byte private seeds.
public sealed class HybridKem : IDisposable
{
    private static readonly MLKemParameters Algorithm = MLKemParameters.ml_kem_768;
    public const int PublicKeySize = 1184, CiphertextSize = 1088, SharedSecretSize = 32;
    public const string AlgorithmName = "ML-KEM-768";
    public static string ProviderName => "Bouncy Castle ML-KEM-768";
    public static bool IsSupported => true;
    public static void EnsureSupported() { }
    private byte[]? seed;

    private HybridKem(byte[] seed) => this.seed = seed;
    public static HybridKem Generate() => new(RandomNumberGenerator.GetBytes(64));
    public static HybridKem ImportPrivateSeed(byte[] seed) => seed is { Length: 64 }
        ? new(seed.ToArray()) : throw new CryptographicException("Invalid ML-KEM seed.");
    public byte[] ExportPrivateSeed() => (seed ?? throw new ObjectDisposedException(nameof(HybridKem))).ToArray();
    private MLKemPrivateKeyParameters Key => MLKemPrivateKeyParameters.FromSeed(Algorithm,
        seed ?? throw new ObjectDisposedException(nameof(HybridKem)));
    public byte[] ExportPublicKey() => Key.GetPublicKeyEncoded();

    private static MLKemPublicKeyParameters Parse(byte[] bytes)
    {
        if (bytes is not { Length: PublicKeySize }) throw new CryptographicException("Invalid ML-KEM key size.");
        // Require canonical 12-bit coefficients before deriving an identity, as CNG does.
        for (var i = 0; i < PublicKeySize - 32; i += 3)
            if ((bytes[i] | (bytes[i + 1] & 15) << 8) >= 3329 || ((bytes[i + 1] >> 4) | bytes[i + 2] << 4) >= 3329)
                throw new CryptographicException("Invalid ML-KEM key.");
        return MLKemPublicKeyParameters.FromEncoding(Algorithm, bytes);
    }

    internal static void ValidatePublicKey(byte[] bytes) => Parse(bytes);

    public static (byte[] Ciphertext, byte[] Secret) Encapsulate(byte[] bytes)
    {
        var enc = new MLKemEncapsulator(Algorithm);
        enc.Init(Parse(bytes));
        var ciphertext = new byte[CiphertextSize];
        var secret = new byte[SharedSecretSize];
        try { enc.Encapsulate(ciphertext, secret); return (ciphertext, secret); }
        catch { CryptographicOperations.ZeroMemory(secret); throw; }
    }

    public byte[] Decapsulate(byte[] ciphertext)
    {
        if (ciphertext is not { Length: CiphertextSize }) throw new CryptographicException("Invalid ML-KEM ciphertext.");
        var dec = new MLKemDecapsulator(Algorithm);
        dec.Init(Key);
        var secret = new byte[SharedSecretSize];
        try { dec.Decapsulate(ciphertext, secret); return secret; }
        catch { CryptographicOperations.ZeroMemory(secret); throw; }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref seed, null) is { } bytes) CryptographicOperations.ZeroMemory(bytes);
    }
}
#endif
