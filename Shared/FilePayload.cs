using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;

namespace BijouShare.Shared;

// One independent Brotli stream per block. No dictionary or compression
// context crosses a file, request, identity or control message boundary.
internal static class FilePayload
{
    internal static bool ValidSizes(int encoded, int raw) =>
        raw is >= 512 and <= Wire.MaxChunk && encoded > 0 && encoded <= raw - raw / 16;

    // 0xff is outside the relay, IPv4 and path probe type spaces. Both the
    // marker and size travel inside the authenticated encryption boundary.
    internal const byte Marker = 0xff;
    internal static int Pack(ReadOnlySpan<byte> source, Span<byte> destination)
    {
        if (source.Length < 512 || destination.Length < source.Length ||
            !BrotliEncoder.TryCompress(source, destination[5..(source.Length - source.Length / 16)],
                out int count, quality: 1, window: 16)) return 0;
        destination[0] = Marker;
        BinaryPrimitives.WriteInt32LittleEndian(destination[1..], source.Length);
        return count + 5;
    }

    internal static int UnpackedLength(ReadOnlySpan<byte> data, int maximum)
    {
        if (data.Length < 6 || data[0] != Marker) throw new InvalidDataException("Invalid compressed record.");
        int length = BinaryPrimitives.ReadInt32LittleEndian(data[1..]);
        if ((uint)length > maximum || !ValidSizes(data.Length, length))
            throw new InvalidDataException("Invalid compressed record length.");
        return length;
    }

    internal static int Unpack(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        int length = UnpackedLength(data, destination.Length);
        try { Expand(data[5..], destination[..length]); }
        catch (ArgumentException ex) { throw new InvalidDataException("Invalid compressed record.", ex); }
        return length;
    }

    internal static byte[]? Compress(ReadOnlySpan<byte> data)
    {
        if (data.Length is < 4096 or > Wire.MaxChunk) return null;
        var limit = data.Length - data.Length / 16;
        var temp = ArrayPool<byte>.Shared.Rent(limit);
        try
        {
            return BrotliEncoder.TryCompress(data, temp.AsSpan(0, limit), out var n, quality: 1, window: 20)
                ? temp.AsSpan(0, n).ToArray() : null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(temp.AsSpan(0, limit));
            ArrayPool<byte>.Shared.Return(temp);
        }
    }

    internal static void Expand(ReadOnlySpan<byte> encoded, Span<byte> target)
    {
        using var decoder = new BrotliDecoder();
        if (!ValidSizes(encoded.Length, target.Length) ||
            decoder.Decompress(encoded, target, out var consumed, out var written) != OperationStatus.Done ||
            consumed != encoded.Length || written != target.Length)
        {
            CryptographicOperations.ZeroMemory(target);
            throw new ArgumentException("Invalid compressed file block.");
        }
    }
}
