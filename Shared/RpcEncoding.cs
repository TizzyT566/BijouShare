using System.Buffers;
using System.Buffers.Binary;

namespace BijouShare.Shared;

internal static class RpcEncoding
{
    // Binary traffic reserves a length prefix and authentication tag so the
    // private staging buffer can become the wire frame without a second rental.
    public static (byte[] Buffer, int Length) Encode<T>(T message, bool binary, bool reserveFrame = false)
    {
        var start = reserveFrame ? 4 : 0;
        var overhead = reserveFrame ? 4 + 16 : 0;
        if (message is RelayRecord record)
        {
            if (!binary) throw new InvalidDataException("A binary relay transport is required.");
            return record.Encode(start, overhead);
        }
        if (message is RelayFrame frame)
        {
            if (!binary || frame.Data == null || frame.Data.Length > RelayFrame.MaxStreamPayload || frame.End && frame.Data.Length != 0)
                throw new InvalidDataException("Invalid network service frame.");
            var buffer = ArrayPool<byte>.Shared.Rent(overhead + 2 + frame.Data.Length);
            buffer[start] = 3;
            buffer[start + 1] = frame.End ? (byte)1 : (byte)0;
            frame.Data.CopyTo(buffer, start + 2);
            return (buffer, 2 + frame.Data.Length);
        }
        if (!binary)
        {
            // Legacy JSON needs a standalone array; optimized frames can copy the caller's exact slice directly.
            if (message is RpcRequest { Data: not null, BorrowedCount: >= 0 } requestSlice)
                message = (T)(object)(requestSlice with
                {
                    Data = requestSlice.Data.AsSpan(requestSlice.DataOffset, requestSlice.DataCount).ToArray()
                });
            var legacy = Wire.Encode(message);
            return (legacy, legacy.Length);
        }
        byte kind;
        byte[]? data;
        byte[] json;
        int count;
        int offset = 0;
        if (message is RpcRequest request)
        {
            kind = 1;
            data = request.Data;
            count = request.DataCount;
            offset = request.DataOffset;
            json = Wire.Encode(request with
            {
                Data = null
            });
        }
        else if (message is RpcResponse response)
        {
            kind = 2;
            data = response.Data;
            count = response.DataCount;
            json = Wire.Encode(response with
            {
                Data = null
            });
        }
        else
            throw new InvalidDataException("Unsupported binary message type.");
        if (count < 0 || count > Wire.MaxChunk || offset < 0 ||
            (data is null ? count != 0 : offset > data.Length - count))
            throw new InvalidDataException("Invalid payload bounds.");
        var size = checked(9 + json.Length + count);
        if (size > Wire.MaxFrame - 16)
            throw new InvalidDataException("Message too large.");
        var result = ArrayPool<byte>.Shared.Rent(overhead + size);
        var body = result.AsSpan(start, size);
        body[0] = kind;
        BinaryPrimitives.WriteInt32LittleEndian(body[1..], json.Length);
        BinaryPrimitives.WriteInt32LittleEndian(body[5..], data is null ? -1 : count);
        json.CopyTo(body[9..]);
        if (data is not null)
            data.AsSpan(offset, count).CopyTo(body[(9 + json.Length)..]);
        return (result, size);
    }

    public static T Decode<T>(byte[] buffer, int length, bool binary, bool borrowResponse = false)
    {
        var bytes = buffer.AsSpan(0, length);
        if (typeof(T) == typeof(RelayRecord))
        {
            if (!binary) throw new InvalidDataException("A binary relay transport is required.");
            return (T)(object)RelayRecord.Decode(buffer, length);
        }
        if (typeof(T) == typeof(RelayFrame))
        {
            if (!binary || length < 2 || length > RelayFrame.MaxStreamPayload + 2 || bytes[0] != 3 ||
                bytes[1] > 1 || bytes[1] == 1 && length != 2)
                throw new InvalidDataException("Invalid network service frame.");
            return (T)(object)new RelayFrame(bytes[2..].ToArray(), bytes[1] == 1);
        }
        if (!binary)
            return System.Text.Json.JsonSerializer.Deserialize<T>(bytes, Wire.Json) ?? throw new InvalidDataException("Empty message.");
        if (bytes.Length < 9)
            throw new InvalidDataException("Truncated binary message.");
        var expectedKind = typeof(T) == typeof(RpcRequest) ? 1 : typeof(T) == typeof(RpcResponse) ? 2 : 0;
        var jsonLength = BinaryPrimitives.ReadInt32LittleEndian(bytes[1..]);
        var dataLength = BinaryPrimitives.ReadInt32LittleEndian(bytes[5..]);
        if (bytes[0] != expectedKind || jsonLength < 2 || dataLength < -1 || dataLength > Wire.MaxChunk ||
            jsonLength > bytes.Length - 9 || Math.Max(0, dataLength) != bytes.Length - 9 - jsonLength)
            throw new InvalidDataException("Invalid binary message bounds.");
        var metadata = System.Text.Json.JsonSerializer.Deserialize<T>(bytes.Slice(9, jsonLength), Wire.Json)
            ?? throw new InvalidDataException("Empty message.");
        if (metadata is RpcRequest borrowed && borrowed.Data is null && dataLength >= 0)
            return (T)(object)(borrowed with
            {
                Data = buffer,
                DataOffset = 9 + jsonLength,
                BorrowedCount = dataLength,
                OwnsFrame = true
            });
        if (borrowResponse && metadata is RpcResponse { Data: null } reply && dataLength >= 0)
            return (T)(object)(reply with { ReceivedPayload = new(buffer, 9 + jsonLength, dataLength) });
        var data = dataLength < 0 ? null : bytes[(9 + jsonLength)..].ToArray();
        return metadata switch
        {
            RpcRequest request when request.Data is null => (T)(object)(request with { Data = data }),
            RpcResponse response when response.Data is null => (T)(object)(response with { Data = data }),
            _ => throw new InvalidDataException("Inline file data is not allowed in binary metadata.")
        };
    }
}
