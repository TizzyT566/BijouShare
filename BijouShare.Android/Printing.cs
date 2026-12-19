using Android.App;
using Android.Content;
using Android.Graphics;
using Android.Graphics.Pdf;
using Android.OS;
using Android.Print;
using Android.PrintServices;
using BijouShare.Client;
using BijouShare.Shared;
using Path = System.IO.Path;
using PrintJob = Android.PrintServices.PrintJob;
using PrintService = Android.PrintServices.PrintService;

namespace BijouShare.Mobile;

[Service(Exported = true, Permission = "android.permission.BIND_PRINT_SERVICE", Label = "BijouShare")]
[IntentFilter(["android.printservice.PrintService"])]
[MetaData("android.printservice", Resource = "@xml/printers")]
public sealed class SharedPrinting : PrintService
{
    private sealed class Job
    {
        public readonly CancellationTokenSource Cancel = new(TimeSpan.FromMinutes(5));
        public volatile bool Committing;
    }
    private readonly Dictionary<PrintJobId, Job> active = [];
    private static readonly SemaphoreSlim RenderSlot = new(1, 1);

    protected override PrinterDiscoverySession OnCreatePrinterDiscoverySession() => new Discovery(this);

    private sealed class Discovery(SharedPrinting host) : PrinterDiscoverySession
    {
        private readonly CancellationTokenSource stop = new();
        private bool checking;
        public override void OnStartPrinterDiscovery(IList<PrinterId>? ids) => Discover();
        public override void OnValidatePrinters(IList<PrinterId>? ids) => Discover();
        public override void OnStartPrinterStateTracking(PrinterId? id) => Discover();
        public override void OnStopPrinterStateTracking(PrinterId? id) { }
        public override void OnStopPrinterDiscovery() { }
        public override void OnDestroy() => stop.Cancel();

        private async void Discover()
        {
            if (checking || stop.IsCancellationRequested) return;
            checking = true;
            try
            {
                if (!Phone.Client.Configured) return;
                await Task.Run(() => Phone.Client.RefreshAsync(stop.Token));
                if (stop.IsCancellationRequested) return;
                var found = new List<PrinterInfo>();
                foreach (var site in Phone.Client.Current.Servers)
                foreach (var printer in Phone.Client.Catalogs.GetValueOrDefault(site.Id)?.Printers ?? [])
                {
                    var id = host.GeneratePrinterId($"{site.Id:N}/{printer.Id:N}")!;
                    var caps = new PrinterCapabilitiesInfo.Builder(id);
                    caps.AddMediaSize(PrintAttributes.MediaSize.IsoA4!, true);
                    caps.AddMediaSize(PrintAttributes.MediaSize.NaLetter!, false);
                    caps.SetMinMargins(new PrintAttributes.Margins(0, 0, 0, 0));
                    caps.SetColorModes((int)Android.Print.PrintColorMode.Color, (int)Android.Print.PrintColorMode.Color);
                    foreach (var dpi in printer.Resolutions!)
                    {
                        var text = $"{dpi.X}×{dpi.Y}";
                        caps.AddResolution(new PrintAttributes.Resolution(text, text + " dpi", dpi.X, dpi.Y),
                            dpi == printer.DefaultResolution);
                    }
                    found.Add(new PrinterInfo.Builder(id, printer.Name, PrinterStatus.Idle)
                        .SetCapabilities(caps.Build())!.SetDescription(site.Name ?? site.Location)!.Build()!);
                }
                var removed = Printers!.Where(p => !found.Any(f => f.Id!.Equals(p.Id))).Select(p => p.Id!).ToList();
                if (removed.Count > 0) RemovePrinters(removed);
                AddPrinters(found);
            }
            catch (Exception) { /* The print picker can outlive its service binding. */ }
            finally { checking = false; }
        }
    }

    protected override void OnRequestCancelPrintJob(PrintJob? job)
    {
        if (job?.Id != null && active.TryGetValue(job.Id, out var running))
        {
            if (!running.Committing) running.Cancel.Cancel();
        }
        else job?.Cancel();
    }

    protected override async void OnPrintJobQueued(PrintJob? job)
    {
        if (job?.Id is not { } id || !job.Start()) return;
        var running = new Job();
        active.Add(id, running);
        try
        {
            var parts = job.Info?.PrinterId?.LocalId?.Split('/');
            if (parts is not [var server, var printer] ||
                !Guid.TryParseExact(server, "N", out var site) || !Guid.TryParseExact(printer, "N", out var share) ||
                job.Info!.Attributes?.GetResolution() is not { } quality)
                throw new IOException("Select a shared printer and a supported resolution.");
            var dpi = new PrinterResolution(quality.HorizontalDpi, quality.VerticalDpi);
            var token = running.Cancel.Token;
            int copies = job.Info.Copies;
            if (copies is < 1 or > PrinterProtocol.MaxPages) throw new IOException("Too many copies.");
            await RenderSlot.WaitAsync(token);
            try
            {
                // Android requires acquiring this pipe on the main thread. Everything else runs on a worker.
                using var pipe = job.Document?.Data ?? throw new IOException("No print data.");
                await Task.Run(() => Print(site, share, pipe, dpi, copies, running), token);
            }
            finally { RenderSlot.Release(); }
            job.Complete();
        }
        catch (Exception ex)
        {
            if (running.Committing) job.Fail("Delivery uncertain. Check the printer before retrying.");
            else if (running.Cancel.IsCancellationRequested) job.Cancel();
            else job.Fail(DirectoryClient.Describe(ex));
        }
        finally { active.Remove(id); running.Cancel.Dispose(); }
    }

    private async Task Print(Guid site, Guid printer, ParcelFileDescriptor pipe, PrinterResolution dpi, int copies, Job job)
    {
        var token = job.Cancel.Token;
        var path = Path.Combine(CacheDir!.AbsolutePath, Path.GetRandomFileName());
        using var pixels = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Delete,
            PrinterProtocol.ChunkSize, FileOptions.Asynchronous | FileOptions.SequentialScan);
        File.Delete(path); // Keep the private spool open by descriptor only, even if Android kills the app.
        var request = Render(pipe, printer, dpi, copies, pixels, token);
        await pixels.FlushAsync(token);
        var client = Phone.Client.For(site);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, client.VerificationToken);
        for (int attempt = 0; ; attempt++)
        {
            linked.Token.ThrowIfCancellationRequested();
            pixels.Position = 0;
            await client.Rpc.CallAsync(new() { Operation = "Ping" }, token: linked.Token);
            var connection = await client.AuxiliaryAsync(linked.Token);
            using var socket = connection.Socket;
            using var transport = connection.Transport;
            try
            {
                await PrintUpload.SendRasterAsync(transport, request, pixels, () =>
                {
                    linked.Token.ThrowIfCancellationRequested();
                    job.Committing = true;
                }, linked.Token);
                return;
            }
            catch (Exception e) when (attempt == 0 && !job.Committing && !linked.IsCancellationRequested &&
                (transport.RenewalDue || transport.Retired.IsCancellationRequested) &&
                e is IOException or System.Net.Sockets.SocketException or System.OperationCanceledException or ObjectDisposedException)
            {
                // Before the explicit commit marker the server discards interrupted uploads.
                // New authentication and printer authorization are required on the next attempt.
                await Task.Delay(500, linked.Token);
            }
        }
    }

    private RpcRequest Render(ParcelFileDescriptor pipe, Guid printer, PrinterResolution dpi, int copies,
        Stream pixels, CancellationToken stop)
    {
        var path = Path.Combine(CacheDir!.AbsolutePath, Path.GetRandomFileName());
        using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read | FileShare.Delete);
        using var descriptor = ParcelFileDescriptor.Open(new Java.IO.File(path), ParcelFileMode.ReadOnly)!;
        File.Delete(path);
        using (stop.Register(pipe.Close))
        using (var source = new ParcelFileDescriptor.AutoCloseInputStream(pipe))
        {
            var chunk = new byte[65536];
            int n;
            while ((n = source.Read(chunk, 0, chunk.Length)) > 0)
            {
                stop.ThrowIfCancellationRequested();
                if (file.Length + n > PrinterProtocol.MaxBytes) throw new IOException("Print input exceeds 32 MiB.");
                file.Write(chunk, 0, n);
            }
            file.Flush();
        }
        using var pdf = new PdfRenderer(descriptor);
        try
        {
            if (pdf.PageCount < 1 || pdf.PageCount > PrinterProtocol.MaxPages / copies)
                throw new IOException("A job can contain up to 100 pages, including copies.");
            var pages = new RasterPage[pdf.PageCount * copies];
            for (int i = 0; i < pdf.PageCount; i++)
            {
                using var page = pdf.OpenPage(i)!;
                try
                {
                    var spec = new RasterPage(checked((int)Math.Round(page.Width * (double)dpi.X / 72)),
                        checked((int)Math.Round(page.Height * (double)dpi.Y / 72)), dpi.X, dpi.Y);
                    for (int copy = 0; copy < copies; copy++) pages[copy * pdf.PageCount + i] = spec;
                }
                finally { page.Close(); }
            }
            var request = PrinterProtocol.CreateRequest(printer, pages);
            Rasterize(pdf, pages, pixels, stop);
            if (pixels.Length != request.Length) throw new IOException("Incomplete print data.");
            return request;
        }
        finally { pdf.Close(); }
    }

    // Bound memory even at high printer resolutions. PDF and driver commands never cross the wire.
    private static void Rasterize(PdfRenderer pdf, RasterPage[] pages, Stream output, CancellationToken stop)
    {
        int[] argb = [];
        for (int i = 0; i < pages.Length; i++)
        {
            using var page = pdf.OpenPage(i % pdf.PageCount)!;
            try
            {
                var spec = pages[i];
                int rows = 1_048_576 / spec.Width;
                for (int top = 0; top < spec.Height; top += rows)
                {
                    stop.ThrowIfCancellationRequested();
                    int height = Math.Min(spec.Height - top, rows);
                    int count = spec.Width * height;
                    if (argb.Length < count) argb = new int[count];
                    using var bitmap = Bitmap.CreateBitmap(spec.Width, height, Bitmap.Config.Argb8888!)!;
                    bitmap.EraseColor(Color.White);
                    using var matrix = new Matrix();
                    matrix.SetScale(spec.Width / (float)page.Width, spec.Height / (float)page.Height);
                    matrix.PostTranslate(0, -top);
                    page.Render(bitmap, null, matrix, PdfRenderMode.ForPrint);
                    bitmap.GetPixels(argb, 0, spec.Width, 0, 0, spec.Width, height);
                    bitmap.Recycle();
                    output.Write(System.Runtime.InteropServices.MemoryMarshal.AsBytes(argb.AsSpan(0, count)));
                }
            }
            finally { page.Close(); }
        }
    }
}
