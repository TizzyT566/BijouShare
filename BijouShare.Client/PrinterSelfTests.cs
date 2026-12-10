using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BijouShare.Shared;
using Microsoft.Extensions.Logging.Abstractions;

namespace BijouShare.Client;

internal static class PrinterSelfTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var dir = Directory.CreateTempSubdirectory("BijouShare-private-print-");
        try
        {
            var path = Path.Combine(dir.FullName, "client.json");
            var settings = ClientSettings.Create("Printer tests");
            settings.AttachPath(path);
            var id = new string('e', 64);
            var endpoint = settings.AddServer("127.0.0.1", 1, null, trustedServerId: id);
            var pref = new PrinterSetting(id, Guid.NewGuid(), "Server", "Office laser", 55123);
            CheckResolutionSelection(pref.ShareId, check);
            await CheckRenderingAsync(settings.ForServer(endpoint), pref.ShareId, check);
            check(WindowsPrinterQueue.QueueName("Office laser", id) == "Office laser (eeeeeeeeeeeeeeee)" &&
                WindowsPrinterQueue.QueueName("BijouShare laser", id) == "BijouShare laser (eeeeeeeeeeeeeeee)",
                "Windows printer labels start with the configured share name and retain their identity suffix");
            using var printers = new ClientPrinters(settings, NullLogger<ClientPrinters>.Instance);
            JsonElement Rows() => JsonSerializer.SerializeToElement(printers.Snapshot(), Wire.Json).GetProperty("printers");
            printers.Update(endpoint, [new(pref.ShareId, pref.Name)], null);
            check(Rows() is var rows && rows.GetArrayLength() == 1 && !rows[0].GetProperty("added").GetBoolean(),
                "Authorized printers are available on a client with no mounted drives");
            settings.ChangePrinter(pref, true);
            check(ClientSettings.Load(path).PrinterSnapshot().SequenceEqual([pref]),
                "A Windows printer selection and its protected port survive a profile reload");
            printers.Update(endpoint, [], null);
            var revoked = Rows()[0];
            check(revoked.GetProperty("added").GetBoolean() && !revoked.GetProperty("available").GetBoolean(),
                "Revoking access removes the grant and preserves the local queue's removal action");
            try { settings.ChangePrinter(pref with { ShareId = Guid.NewGuid() }, true); throw new Exception("Duplicate printer port accepted."); }
            catch (InvalidDataException) { check(settings.PrinterSnapshot().SequenceEqual([pref]), "Conflicting printer ports roll back atomically"); }
            var jobs = PrinterListener.SpoolDirectory(settings, pref);
            Directory.CreateDirectory(jobs);
            foreach (var ext in new[] { ".ready", ".committing", ".unknown", ".failed" })
                File.WriteAllText(Path.Combine(jobs, "test" + ext), "test");
            printers.ChangeAsync(id, pref.ShareId, "clear", default).GetAwaiter().GetResult();
            check(Directory.GetFiles(jobs).Length == 2 && File.Exists(Path.Combine(jobs, "test.ready")) &&
                File.Exists(Path.Combine(jobs, "test.committing")), "Clearing print history preserves queued jobs and live submissions");
            settings.ChangePrinter(pref, false);
            check(ClientSettings.Load(path).PrinterSnapshot().Length == 0, "Removed printer preferences stay removed after restart");
        }
        finally { dir.Delete(true); }
    }

    private static void CheckResolutionSelection(Guid id, Action<bool, string> check)
    {
        var standard = new PrinterResolution(300, 300);
        var high = new PrinterResolution(600, 1200);
        var printer = new PrinterDescriptor(id, "Fixture") { DefaultResolution = standard, Resolutions = [standard, high] };
        PrinterResolution Resolve(PrinterResolution? choice, PrinterResolution? job) =>
            PrinterListener.ResolveMode($"job{PrinterListener.ResolutionTag(choice, job)}.ready", printer);
        check(Resolve(high, standard) == high && Resolve(null, high) == high && Resolve(null, null) == standard &&
            Resolve(null, new(600, 600)) == standard, "Queued DPI choices take priority over Windows job hints and the actual driver default");
        try { Resolve(new(1200, 600), null); throw new Exception("Unavailable DPI substituted silently."); }
        catch (RemoteException e) when (e.Code == "ResolutionUnavailable")
        {
            check(true, "An explicit DPI which is no longer available cannot be silently changed");
        }
    }

    private static async Task CheckRenderingAsync(ClientSettings profile, Guid printer, Action<bool, string> check)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        string temporary;
        await using (var staged = PrintRasterizer.CreateStagingFile(profile))
        {
            temporary = staged.Name;
            using var pdf = TestDocument();
            var pages = await PrintRasterizer.RenderAsync(pdf, staged, new(600, 300), token);
            check(pages is [{ Width: 600, Height: 300 }, { Width: 1200, Height: 300 }] && staged.Length == 2160000,
                "Windows rasterizes both local pages at 600 x 300 DPI into tightly packed BGRX");
            staged.Position = 0;
            byte[] data = new byte[staged.Length];
            await staged.ReadExactlyAsync(data, token);
            check(data.AsSpan(600 * 4 * 10, 4) is [0, 0, 255, 255] &&
                data.AsSpan(600 * 4 * 280, 4) is [255, 0, 0, 255] &&
                data.AsSpan(pages[0].ByteCount + 1200 * 4 * 10, 4) is [0, 255, 0, 255],
                "Raster rows are top-down with opaque padding, BGR channels and no embedded page containers");
            staged.Position = 0;
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            using var sender = new TcpClient();
            await sender.ConnectAsync((IPEndPoint)listener.LocalEndpoint, token);
            using var receiver = await listener.AcceptTcpClientAsync(token);
            var key = RandomNumberGenerator.GetBytes(72);
            using var local = new SecureTransport(sender.GetStream(), key, false, true);
            using var remote = new SecureTransport(receiver.GetStream(), key, true, true);
            CryptographicOperations.ZeroMemory(key);
            int commits = 0;
            var sending = PrinterListener.SendRasterAsync(local, PrinterProtocol.CreateRequest(printer, pages),
                staged, () => Interlocked.Increment(ref commits), token);
            var manifest = await remote.ReceiveAsync<RpcRequest>(token);
            try
            {
                check(manifest.Handle == printer && PrinterProtocol.ParseRequest(manifest).SequenceEqual(pages),
                    "Encrypted print submissions start with a raster-only manifest");
            }
            finally { manifest.ReleasePayload(); }
            Task Ack(long id) => remote.SendAsync(new RpcResponse { RequestId = id }, token);
            await Ack(1);
            for (int offset = 0; offset < data.Length; offset += PrinterProtocol.ChunkSize)
            {
                var frame = await remote.ReceiveAsync<RelayFrame>(token);
                var count = Math.Min(PrinterProtocol.ChunkSize, data.Length - offset);
                if (frame.End || !data.AsSpan(offset, count).SequenceEqual(frame.Data))
                    throw new InvalidDataException("Invalid raster chunk.");
            }
            check(Volatile.Read(ref commits) == 0, "A complete upload, including the last short frame, waits for acceptance before commitment");
            await Ack(2);
            check(await remote.ReceiveAsync<RelayFrame>(token) is { End: true, Data.Length: 0 } &&
                Volatile.Read(ref commits) == 1, "The durable commitment callback runs once before the spooler submission marker");
            await Ack(3);
            await sending;
        }
        check(!File.Exists(temporary), "The private raster staging file is removed after use");
        await using (var staged = PrintRasterizer.CreateStagingFile(profile))
        {
            using var wide = TestDocument(wide: true);
            var pages = await PrintRasterizer.RenderAsync(wide, staged, new(1200, 1200), token);
            bool Pixel(int x, int y, byte b, byte g, byte r)
            {
                staged.Position = pages[0].ByteCount + ((long)y * pages[1].Width + x) * 4;
                Span<byte> pixel = stackalloc byte[4];
                staged.ReadExactly(pixel);
                return pixel[0] == b && pixel[1] == g && pixel[2] == r;
            }
            check(pages[1] is { Width: 9000, Height: 1200 } && staged.Length == PrinterProtocol.ValidatePages(pages) &&
                Pixel(8191, 221, 0, 255, 0) && Pixel(8192, 222, 0, 255, 0) &&
                Pixel(8500, 120, 0, 0, 255) && Pixel(8500, 1100, 255, 0, 0),
                "Windows renders 1200 DPI pages across multiple bands and tiles with correct placement and colors");
        }
        using (var oversized = TestDocument())
        using (var refused = new MemoryStream())
        {
            try
            {
                await PrintRasterizer.RenderAsync(oversized, refused, new(10000, 10000), token);
                throw new Exception("Rasterizer accepted an oversized job.");
            }
            catch (RemoteException e) when (e.Code == "PrintBudgetExceeded")
            {
                check(refused.Length == 0, "Oversized high-DPI jobs fail before rendering any page, without reducing resolution");
            }
        }
        using var malformed = new MemoryStream("%PDF-1.7\nnot a document\n%%EOF"u8.ToArray());
        try
        {
            await PrinterListener.SendAsync(profile, printer, malformed, new(300, 300), () => throw new Exception("Unexpected print commitment"), token);
            throw new Exception("A malformed local print job was accepted.");
        }
        catch (RemoteException ex) when (ex.Code == "LocalRenderFailed")
        {
            check(!Directory.EnumerateFiles(Path.GetDirectoryName(temporary)!, "*.raster").Any(),
                "Invalid local documents fail before connecting and leave no intermediate raster file");
        }
    }

    // ASCII-only PDF with two page sizes, color bands and no external resources.
    private static MemoryStream TestDocument(bool wide = false)
    {
        var text = new StringBuilder("%PDF-1.4\n");
        var offsets = new List<int>();
        void Object(string definition)
        {
            offsets.Add(text.Length);
            text.Append($"{offsets.Count} 0 obj\n{definition}\nendobj\n");
        }
        void PageContent(string drawing) => Object($"<< /Length {drawing.Length} >>\nstream\n{drawing}\nendstream");
        Object("<< /Type /Catalog /Pages 2 0 R >>");
        Object("<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>");
        Object("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 72 72] /Resources <<>> /Contents 5 0 R >>");
        Object($"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {(wide ? 540 : 144)} 72] /Resources <<>> /Contents 6 0 R >>");
        PageContent("1 0 0 rg 0 36 72 36 re f 0 0 1 rg 0 0 72 36 re f");
        PageContent(wide
            ? "0 1 0 rg 0 0 540 72 re f 1 0 0 rg 500 36 40 36 re f 0 0 1 rg 500 0 40 36 re f"
            : "0 1 0 rg 0 0 144 72 re f");
        var xref = text.Length;
        text.Append("xref\n0 7\n0000000000 65535 f \n");
        foreach (var offset in offsets) text.Append($"{offset:D10} 00000 n \n");
        text.Append($"trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n");
        return new MemoryStream(Encoding.ASCII.GetBytes(text.ToString()));
    }
}
