using System.Buffers.Binary;

namespace BijouShare.Shared;

internal static class PrinterProtocolSelfTests
{
    internal static void Run(Action<bool, string> check)
    {
        var printer = Guid.NewGuid();
        RasterPage[] pages = [new(3, 2, 600, 1200), new(128, 128, 600, 1200)];
        var request = PrinterProtocol.CreateRequest(printer, pages);
        // An independent wire sample makes a simultaneous encoder/decoder change visible.
        byte[] manifest = [.. "BSBGRX02"u8, 2, 0, 0, 0, 88, 2, 0, 0, 176, 4, 0, 0, 3, 0, 0, 0, 2, 0, 0, 0, 128, 0, 0, 0, 128, 0, 0, 0];
        check(request is { Operation: "OpenRasterPrintJobV2", RasterPrintVersion: 2, RequestId: 1, Length: 65560 } &&
            request.Handle == printer && request.Data.AsSpan().SequenceEqual(manifest) &&
            PrinterProtocol.ParseRequest(request).SequenceEqual(pages), "Raster V2 includes both DPI axes in its little-endian manifest and exactly four bytes per pixel");

        void Reject(RpcRequest candidate)
        {
            try { PrinterProtocol.ParseRequest(candidate); }
            catch (InvalidDataException) { return; }
            throw new InvalidOperationException("Accepted a malformed raster job.");
        }
        foreach (var other in new RpcRequest[]
        {
            request with { Operation = "OpenPrintJob" }, request with { RasterPrintVersion = 0 },
            request with { RasterPrintVersion = 1 }, request with { RasterPrintVersion = 3 }, request with { RequestId = 2 }, request with { Handle = Guid.Empty },
            request with { NetworkProtocol = NetworkServiceProtocol.Tcp }, request with { Destination = "another printer" },
            request with { RecoveryAttempt = true }, request with { OutcomeId = 1 }, request with { Offset = 1 },
            request with { Length = long.MaxValue }, request with { Length = request.Length - 1 },
            request with { Data = null }, request with { Data = "%PDF-1.7\nunsupported\n%%EOF"u8.ToArray() },
            request with { Data = [.. "BSBGRX01"u8, .. manifest[8..]] }, request with { Data = [.. manifest, 0] }
        }) Reject(other);
        for (var length = 0; length < manifest.Length; length++)
            Reject(request with { Data = manifest[..length] });
        check(true, "Printing rejects foreign protocols, unsupported versions, ambiguous RPCs, incorrect totals and incomplete or trailing page headers");

        // Forge the manifest rather than relying on the sender to validate the attacker's inputs.
        foreach (var (offset, value) in new[] { (8, -1), (8, 0), (8, int.MaxValue), (12, 0), (16, -1),
            (12, 32768), (16, int.MaxValue), (20, 65536), (24, int.MaxValue) })
        {
            var malformed = manifest.ToArray();
            BinaryPrimitives.WriteInt32LittleEndian(malformed.AsSpan(offset), value);
            Reject(request with { Data = malformed });
        }
        var maxPages = PrinterProtocol.CreateRequest(printer, Enumerable.Repeat(new RasterPage(1, 1, 300, 300), 100).ToArray());
        var tooMany = maxPages.Data!.Concat(maxPages.Data!.TakeLast(8)).ToArray();
        BinaryPrimitives.WriteInt32LittleEndian(tooMany.AsSpan(8), 101);
        Reject(maxPages with { Data = tooMany, Length = 404 });
        var maxSide = PrinterProtocol.CreateRequest(printer, [new(65535, 1, 600, 600)]);
        BinaryPrimitives.WriteInt32LittleEndian(maxSide.Data!.AsSpan(20), 65536);
        Reject(maxSide with { Length = 65536 * 4 });
        var boundary = PrinterProtocol.CreateRequest(printer, [.. Enumerable.Repeat(new RasterPage(3000, 2000, 600, 600), 42), new(2000, 2000, 600, 600)]);
        var oversized = boundary.Data!.ToArray();
        BinaryPrimitives.WriteInt32LittleEndian(oversized.AsSpan(oversized.Length - 4), 2001);
        Reject(boundary with { Data = oversized, Length = boundary.Length + 8000 });
        var tooLarge = PrinterProtocol.CreateRequest(printer, [new(16000, 16000, 1200, 1200)]);
        BinaryPrimitives.WriteInt32LittleEndian(tooLarge.Data!.AsSpan(20), 16001);
        Reject(tooLarge with { Length = tooLarge.Length + 64000 });
        try
        {
            PrinterProtocol.ValidatePages([pages[0], pages[1] with { DpiX = 300 }]);
            throw new InvalidOperationException("A single document used mixed printer modes.");
        }
        catch (InvalidDataException) { }
        check(PrinterProtocol.ValidatePages([new(10200, 13200, 1200, 1200)]) == 538560000,
            "A letter-size page at 1200 DPI fits without downsampling and a job cannot mix modes");
        check(PrinterProtocol.ParseRequest(maxPages).Length == 100 && PrinterProtocol.ParseRequest(boundary).Length == 43,
            "Raster limits bound dimensions, page count, per-page pixels and cumulative pixels before accepting any image data");
    }
}
