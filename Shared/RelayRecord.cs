using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace BijouShare.Shared;

internal enum RelayKind : byte { Data, Fin, Ack }

// These counters belong to the logical stream. Each transmission, including a
// retransmission, is authenticated with the fresh transport's own key and nonce.
internal sealed class RelayRecord(RelayKind kind, long number, ReadOnlyMemory<byte> data, byte[]? rental = null) : IDisposable
{
    internal const int Header = 10;
    internal RelayKind Kind => kind;
    internal int BufferCapacity => rental?.Length ?? 0;
    internal long Number => number;
    internal ReadOnlyMemory<byte> Data { get; private set; } = data;
    private readonly int clearLength = Header + data.Length;

    // The target socket has one reader and awaits each encrypted send. Reuse
    // the record and its entire rental until that pump stops, even for empty
    // datagrams. Dispose wipes the full capacity, including earlier packets.
    internal sealed class DatagramBuffer : IDisposable
    {
        private readonly RelayRecord record;
        internal Memory<byte> Payload { get; }

        internal DatagramBuffer()
        {
            var block = ArrayPool<byte>.Shared.Rent(Header + RelayFrame.MaxDatagramPayload);
            Payload = block.AsMemory(Header, RelayFrame.MaxDatagramPayload);
            record = new(RelayKind.Data, 0, Payload, block);
        }

        internal RelayRecord Slice(int count)
        {
            record.Data = Payload[..count];
            return record;
        }

        public void Dispose() => record.Dispose();
    }

    internal static RelayRecord CopyDatagram(ReadOnlySpan<byte> data)
    {
        if (data.Length > RelayFrame.MaxDatagramPayload) throw new InvalidDataException("Oversized relay datagram.");
        var block = ArrayPool<byte>.Shared.Rent(Header + data.Length);
        data.CopyTo(block.AsSpan(Header));
        return new(RelayKind.Data, 0, block.AsMemory(Header, data.Length), block);
    }

    // TCP replay storage and queued UDP packets already reserve the header. Encrypt directly from
    // that private plaintext into a distinct output rental on every transmission.
    internal ReadOnlyMemory<byte> PreparePlaintext()
    {
        if (rental == null) return default;
        Validate(kind, number, Data.Length);
        WriteHeader(rental);
        return rental.AsMemory(0, Header + Data.Length);
    }

    private static void Validate(RelayKind kind, long number, int length)
    {
        if (kind is not (RelayKind.Data or RelayKind.Fin or RelayKind.Ack) || number < 0 ||
            length is < 0 or > RelayFrame.MaxStreamPayload || kind != RelayKind.Data && (length != 0 || number == 0))
            throw new InvalidDataException("Invalid relay record.");
    }

    private void WriteHeader(Span<byte> bytes)
    {
        bytes[0] = 4;
        bytes[1] = (byte)kind;
        BinaryPrimitives.WriteInt64LittleEndian(bytes[2..], number);
    }

    internal (byte[], int) Encode(int start, int overhead)
    {
        Validate(kind, number, Data.Length);
        var bytes = ArrayPool<byte>.Shared.Rent(overhead + Header + Data.Length);
        WriteHeader(bytes.AsSpan(start));
        Data.Span.CopyTo(bytes.AsSpan(start + Header));
        return (bytes, Header + Data.Length);
    }

    internal static RelayRecord Decode(byte[] buffer, int length)
    {
        if (length < Header || buffer[0] != 4) throw new InvalidDataException("Malformed relay record.");
        var kind = (RelayKind)buffer[1];
        long number = BinaryPrimitives.ReadInt64LittleEndian(buffer.AsSpan(2));
        Validate(kind, number, length - Header);
        return new(kind, number, buffer.AsMemory(Header, length - Header), buffer);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref rental, null) is { } buffer)
        {
            CryptographicOperations.ZeroMemory(buffer.AsSpan(0, clearLength));
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
