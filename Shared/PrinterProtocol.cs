using System.Buffers.Binary;

namespace BijouShare.Shared;

public readonly record struct PrinterResolution(int X, int Y)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsValid => X is > 0 and <= short.MaxValue && Y is > 0 and <= short.MaxValue;
}

public sealed record PrinterDescriptor(Guid Id, string Name)
{
    public PrinterResolution? DefaultResolution { get; init; }
    public PrinterResolution[]? Resolutions { get; init; }

    internal bool HasValidResolutions() =>
        Resolutions is { Length: > 0 and <= PrinterProtocol.MaxResolutions } options &&
        DefaultResolution is { } standard && options.Contains(standard) &&
        options.All(r => r.IsValid) && options.Distinct().Count() == options.Length;
}

// Rows are top-down, tightly packed B,G,R,unused. The server creates its own
// GDI headers and driver settings, independent of the uploaded pixels.
internal readonly record struct RasterPage(int Width, int Height, int DpiX, int DpiY)
{
    internal PrinterResolution Resolution => new(DpiX, DpiY);
    internal int ByteCount => checked(Width * Height * 4);
}

internal static class PrinterProtocol
{
    internal const int Version = 2;
    internal const int MaxResolutions = 128;
    internal const string Operation = "OpenRasterPrintJobV2";
    internal const int MaxPages = 100, MaxSide = 65535;
    internal const int MaxDocumentPixels = 256_000_000;
    internal const int MaxBytes = 32 * 1024 * 1024; // Client's local spool input only.
    internal const int ChunkSize = RelayFrame.MaxStreamPayload;
    private static ReadOnlySpan<byte> Magic => "BSBGRX02"u8;
    private const int HeaderSize = 20, PageSize = 8;

    internal static long ValidatePages(IReadOnlyList<RasterPage> pages)
    {
        if (pages.Count is < 1 or > MaxPages)
            throw new InvalidDataException("The print job must contain between 1 and 100 pages.");
        long pixels = 0;
        foreach (var page in pages)
        {
            if (!page.Resolution.IsValid || page.Resolution != pages[0].Resolution)
                throw new InvalidDataException("A print job must use one valid resolution.");
            if (page.Width is < 1 or > MaxSide || page.Height is < 1 or > MaxSide)
                throw new InvalidDataException("Invalid print page dimensions.");
            pixels = checked(pixels + (long)page.Width * page.Height);
            if (pixels > MaxDocumentPixels)
                throw new InvalidDataException("The print job exceeds the document pixel limit.");
        }
        return checked(pixels * 4);
    }

    internal static RpcRequest CreateRequest(Guid printerId, IReadOnlyList<RasterPage> pages)
    {
        if (printerId == Guid.Empty) throw new InvalidDataException("Missing printer ID.");
        var length = ValidatePages(pages);
        var data = new byte[HeaderSize + PageSize * pages.Count];
        Magic.CopyTo(data);
        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(8), pages.Count);
        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(12), pages[0].DpiX);
        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(16), pages[0].DpiY);
        for (var i = 0; i < pages.Count; i++)
        {
            var entry = data.AsSpan(HeaderSize + i * PageSize, PageSize);
            BinaryPrimitives.WriteInt32LittleEndian(entry, pages[i].Width);
            BinaryPrimitives.WriteInt32LittleEndian(entry[4..], pages[i].Height);
        }
        return new RpcRequest
        {
            Operation = Operation, RasterPrintVersion = Version, RequestId = 1,
            Handle = printerId, Length = length, Data = data
        };
    }

    internal static RasterPage[] ParseRequest(RpcRequest request)
    {
        // Record equality rejects unrelated filesystem, network or recovery
        // fields, including any future non-default options.
        var metadata = request with { Data = null, DataOffset = 0, BorrowedCount = -1, OwnsFrame = false };
        var expected = new RpcRequest
        {
            Operation = Operation, RasterPrintVersion = Version, RequestId = 1,
            Handle = request.Handle, Length = request.Length, AcceptCompression = request.AcceptCompression
        };
        if (request.Handle == Guid.Empty || metadata != expected || request.Data is null ||
            request.DataOffset < 0 || request.DataCount < HeaderSize || request.DataOffset > request.Data.Length - request.DataCount)
            throw new InvalidDataException("Invalid raster print request.");
        var data = request.Data.AsSpan(request.DataOffset, request.DataCount);
        var count = BinaryPrimitives.ReadInt32LittleEndian(data[8..]);
        if (!data.StartsWith(Magic) || count is < 1 or > MaxPages || data.Length != HeaderSize + PageSize * count)
            throw new InvalidDataException("Invalid raster print manifest.");
        var dpiX = BinaryPrimitives.ReadInt32LittleEndian(data[12..]);
        var dpiY = BinaryPrimitives.ReadInt32LittleEndian(data[16..]);
        var pages = new RasterPage[count];
        for (var i = 0; i < count; i++)
        {
            var entry = data.Slice(HeaderSize + i * PageSize, PageSize);
            pages[i] = new(BinaryPrimitives.ReadInt32LittleEndian(entry), BinaryPrimitives.ReadInt32LittleEndian(entry[4..]), dpiX, dpiY);
        }
        if (ValidatePages(pages) != request.Length)
            throw new InvalidDataException("Raster byte count does not match the page dimensions.");
        return pages;
    }
}
