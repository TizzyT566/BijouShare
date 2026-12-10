using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BijouShare.Shared;
using Windows.Data.Pdf;
using Windows.Graphics.Imaging;
using Windows.Storage.Streams;

namespace BijouShare.Client;

// Only the Windows user's worker opens the local spooler's PDF. The network
// payload contains dimensions and top-down BGRX pixels, never a PDF or bitmap header.
internal static class PrintRasterizer
{
    internal static FileStream CreateStagingFile(ClientSettings profile)
    {
        var root = Path.GetDirectoryName(profile.SettingsPath ?? throw new InvalidOperationException("Missing private profile."))!;
        var directory = Directory.CreateDirectory(Path.Combine(root, "print-jobs"));
        return new FileStream(Path.Combine(directory.FullName, $"{Guid.NewGuid():N}.raster"), FileMode.CreateNew,
            FileAccess.ReadWrite, FileShare.None, PrinterProtocol.ChunkSize,
            FileOptions.DeleteOnClose | FileOptions.SequentialScan | FileOptions.Asynchronous);
    }

    internal static async Task<RasterPage[]> RenderAsync(Stream pdf, Stream pixels, PrinterResolution resolution, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!resolution.IsValid) throw new RemoteException("ResolutionUnavailable");
        if (!pdf.CanRead || !pdf.CanSeek || pdf.Position != 0 || pdf.Length is < 8 or > PrinterProtocol.MaxBytes)
            throw new InvalidDataException("The local print document is incomplete or too large.");
        using var input = pdf.AsRandomAccessStream();
        try
        {
            var document = await PdfDocument.LoadFromStreamAsync(input).AsTask(token);
            if (document.PageCount is 0 or > PrinterProtocol.MaxPages || document.IsPasswordProtected)
                throw new InvalidDataException("Print a document containing 1 to 100 pages without password protection.");
            var pages = new RasterPage[document.PageCount];
            long totalPixels = 0;
            for (uint index = 0; index < document.PageCount; index++)
            {
                token.ThrowIfCancellationRequested();
                using var page = document.GetPage(index);
                var size = page.Size;
                if (!double.IsFinite(size.Width) || !double.IsFinite(size.Height) || size.Width <= 0 || size.Height <= 0)
                    throw new InvalidDataException("Invalid print page size.");
                int Dimension(double dips, int dpi)
                {
                    var count = Math.Round(dips * dpi / 96d, MidpointRounding.AwayFromZero);
                    if (count is < 1 or > PrinterProtocol.MaxSide) throw new RemoteException("PrintBudgetExceeded");
                    return (int)count;
                }
                var dimensions = new RasterPage(Dimension(size.Width, resolution.X), Dimension(size.Height, resolution.Y),
                    resolution.X, resolution.Y);
                totalPixels += (long)dimensions.Width * dimensions.Height;
                if (totalPixels > PrinterProtocol.MaxDocumentPixels) throw new RemoteException("PrintBudgetExceeded");
                pages[index] = dimensions;
            }
            // Preflight the whole job before creating a potentially large raster.
            for (uint index = 0; index < document.PageCount; index++)
            {
                token.ThrowIfCancellationRequested();
                using var page = document.GetPage(index);
                await RenderPageAsync(page, pages[index], pixels, token);
            }
            return pages;
        }
        catch (Exception ex) when (ex is COMException or UnauthorizedAccessException or ArgumentException or
            InvalidOperationException or NotSupportedException)
        {
            token.ThrowIfCancellationRequested();
            throw new InvalidDataException("Windows could not render the local print document.", ex);
        }
    }

    private static async Task RenderPageAsync(PdfPage page, RasterPage size, Stream pixels, CancellationToken token)
    {
        // Windows renders in DIPs. Compute both edges from the original page
        // to prevent cumulative rounding drift as tiles are stitched together.
        var source = page.Size;
        int bandHeight = Math.Min(2048, 2_000_000 / size.Width);
        const int tileWidth = 8192;
        byte[]? band = size.Width > tileWidth ? new byte[size.Width * bandHeight * 4] : null;
        try
        {
            for (int y = 0; y < size.Height; y += bandHeight)
            {
                int rows = Math.Min(bandHeight, size.Height - y);
                for (int x = 0; x < size.Width; x += tileWidth)
                {
                    int columns = Math.Min(tileWidth, size.Width - x);
                    var rect = new Windows.Foundation.Rect(source.Width * (double)x / size.Width,
                        source.Height * (double)y / size.Height, source.Width * (double)columns / size.Width,
                        source.Height * (double)rows / size.Height);
                    var tile = await RenderTileAsync(page, rect, columns, rows, token);
                    try
                    {
                        if (band is null) await pixels.WriteAsync(tile, token);
                        else for (int row = 0; row < rows; row++)
                            tile.AsSpan(row * columns * 4, columns * 4).CopyTo(band.AsSpan((row * size.Width + x) * 4));
                    }
                    finally { CryptographicOperations.ZeroMemory(tile); }
                }
                if (band is not null) await pixels.WriteAsync(band.AsMemory(0, size.Width * rows * 4), token);
            }
        }
        finally { if (band is not null) CryptographicOperations.ZeroMemory(band); }
    }

    private static async Task<byte[]> RenderTileAsync(PdfPage page, Windows.Foundation.Rect rect, int width, int height, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        int length = checked(width * height * 4);
        using var output = new InMemoryRandomAccessStream();
        var options = new PdfPageRenderOptions
        {
            SourceRect = rect, DestinationWidth = (uint)width, DestinationHeight = (uint)height,
            BitmapEncoderId = BitmapEncoder.BmpEncoderId, BackgroundColor = Windows.UI.Color.FromArgb(255, 255, 255, 255)
        };
        await page.RenderToStreamAsync(output, options).AsTask(token);
        if (output.Size < 54 || output.Size > 4096UL + (ulong)length)
            throw new InvalidDataException("The Windows renderer returned an invalid bitmap size.");
        output.Seek(0);
        // Only decode the BMP created above. Normalize bottom-up rows, stride
        // padding and both 24-bit and 32-bit Windows output to a single wire layout.
        var decoder = await BitmapDecoder.CreateAsync(BitmapDecoder.BmpDecoderId, output).AsTask(token);
        if (decoder.FrameCount != 1 || decoder.PixelWidth != width || decoder.PixelHeight != height)
            throw new InvalidDataException("The Windows renderer returned an unexpected page size.");
        var buffer = (await decoder.GetPixelDataAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Ignore,
            new BitmapTransform(), ExifOrientationMode.IgnoreExifOrientation, ColorManagementMode.DoNotColorManage)
            .AsTask(token)).DetachPixelData();
        if (buffer.Length != length)
        {
            CryptographicOperations.ZeroMemory(buffer);
            throw new InvalidDataException("The Windows renderer returned an invalid pixel buffer.");
        }
        for (int i = 3; i < buffer.Length; i += 4) buffer[i] = 255;
        return buffer;
    }
}
