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
using RemoteException = BijouShare.Shared.RemoteException;

namespace BijouShare.Mobile;

[Service(Exported = true, Permission = "android.permission.BIND_PRINT_SERVICE", Label = "BijouShare")]
[IntentFilter(["android.printservice.PrintService"])]
[MetaData("android.printservice", Resource = "@xml/printers")]
public sealed class SharedPrinting : PrintService
{
    private sealed class Job
    {
        public readonly CancellationTokenSource Cancel = new();
        public bool UserCancelled;
        public volatile bool Committing;

        public void Stop(bool byUser)
        {
            lock (this)
            {
                if (Committing) return;
                UserCancelled |= byUser;
                Cancel.Cancel();
            }
        }

        public void BeginCommit(CancellationToken token)
        {
            lock (this)
            {
                token.ThrowIfCancellationRequested();
                Committing = true;
            }
        }
    }
    private readonly Dictionary<PrintJobId, Job> active = [];
    private static readonly SemaphoreSlim RenderSlot = new(1, 1);

    protected override PrinterDiscoverySession OnCreatePrinterDiscoverySession() => new Discovery(this);

    private sealed class Discovery(SharedPrinting host) : PrinterDiscoverySession
    {
        private readonly SemaphoreSlim slots = new(4, 4);
        private readonly Dictionary<Guid, CancellationTokenSource> pending = [];
        private readonly HashSet<PrinterId> tracking = [];
        private bool searching, destroyed;

        public override void OnStartPrinterDiscovery(IList<PrinterId>? ids)
        {
            searching = true;
            Discover(ids, all: true);
        }

        public override void OnValidatePrinters(IList<PrinterId>? ids) => Discover(ids);

        public override void OnStartPrinterStateTracking(PrinterId? id)
        {
            if (id != null && tracking.Add(id)) Discover([id], tracked: id);
        }

        public override void OnStopPrinterStateTracking(PrinterId? id)
        {
            if (id != null) tracking.Remove(id);
            StopUnused();
        }

        public override void OnStopPrinterDiscovery()
        {
            searching = false;
            StopUnused();
        }

        public override void OnDestroy()
        {
            destroyed = true;
            searching = false;
            tracking.Clear();
            StopUnused();
        }

        private static Guid ServerId(PrinterId id) =>
            Guid.TryParseExact(id.LocalId?.Split('/')[0], "N", out var site) ? site : Guid.Empty;

        private void StopUnused()
        {
            if (searching) return;
            foreach (var (site, check) in pending.ToArray())
                if (!tracking.Any(id => ServerId(id) == site))
                {
                    pending.Remove(site);
                    check.Cancel();
                }
        }

        private async void Discover(IList<PrinterId>? ids, bool all = false, PrinterId? tracked = null)
        {
            try
            {
                var priority = (ids ?? []).Select(ServerId).ToHashSet();
                // Opening a cold profile can involve Android Keystore and disk I/O.
                var client = await Task.Run(() => Phone.Client);
                if (destroyed || all && !searching || !client.Configured) return;
                if (tracked != null && !tracking.Contains(tracked)) return;
                var sites = client.Current.Servers.Select(s => s.Id).ToHashSet();
                var stale = Printers!.Select(p => p.Id!).Where(id => !sites.Contains(ServerId(id))).ToList();
                if (stale.Count != 0) RemovePrinters(stale);
                foreach (var site in priority.Where(sites.Contains)) Check(site);
                if (all)
                    foreach (var site in sites.Except(priority)) Check(site);
            }
            catch (Exception) { /* The print picker can outlive its service binding. */ }
        }

        // Publish each server as soon as it answers. One offline server must not
        // stall the entire print picker, or block a different printer's validation.
        private async void Check(Guid siteId)
        {
            if (pending.ContainsKey(siteId)) return;
            using var check = new CancellationTokenSource();
            pending.Add(siteId, check);
            try
            {
                await slots.WaitAsync(check.Token);
                var before = Phone.Client.Current;
                try { await Task.Run(() => Phone.Client.RefreshAsync(siteId, check.Token), check.Token); }
                finally { slots.Release(); }
                if (check.IsCancellationRequested || destroyed) return;
                var current = Phone.Client.Current;
                var servers = current.Servers;
                if (searching && servers != before.Servers)
                    foreach (var child in servers.Where(s => s.Parent == siteId && !before.Servers.Any(old => old.Id == s.Id)))
                        Check(child.Id);
                var site = servers.FirstOrDefault(s => s.Id == siteId);
                var found = new List<PrinterInfo>();
                var catalog = site == null ? null : Phone.Client.Catalogs.GetValueOrDefault(siteId);
                foreach (var printer in catalog?.Printers ?? [])
                {
                    var id = host.GeneratePrinterId($"{siteId:N}/{printer.Id:N}")!;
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
                        .SetCapabilities(caps.Build())!.SetDescription(current.ServerLabel(site!))!.Build()!);
                }
                var available = found.Select(p => p.Id!).ToHashSet();
                var removed = Printers!.Select(p => p.Id!).Where(id =>
                    ServerId(id) == siteId && !available.Contains(id)).ToList();
                if (removed.Count > 0) RemovePrinters(removed);
                if (found.Count > 0) AddPrinters(found);
            }
            catch (Exception) { /* The print picker can outlive its service binding. */ }
            finally
            {
                if (pending.GetValueOrDefault(siteId) == check) pending.Remove(siteId);
            }
        }
    }

    protected override void OnConnected()
    {
        base.OnConnected();
        // Android can rebind after killing the process mid-job. A started job
        // may have reached the printer, so never replay it without user input.
        foreach (var job in ActivePrintJobs ?? [])
            if (job.Id is { } id && !active.ContainsKey(id) && job.IsStarted)
                job.Fail("Printing was interrupted. Check the printer before retrying.");
    }

    protected override void OnDisconnected()
    {
        foreach (var running in active.Values) running.Stop(byUser: false);
        base.OnDisconnected();
    }

    protected override void OnRequestCancelPrintJob(PrintJob? job)
    {
        if (job?.Id != null && active.TryGetValue(job.Id, out var running))
            running.Stop(byUser: true);
        else job?.Cancel();
    }

    protected override async void OnPrintJobQueued(PrintJob? job)
    {
        if (job?.Id is not { } id || active.ContainsKey(id) || !job.Start()) return;
        var running = new Job();
        active.Add(id, running);
        try
        {
            var info = job.Info;
            var parts = info?.PrinterId?.LocalId?.Split('/');
            if (parts is not [var server, var printer] ||
                !Guid.TryParseExact(server, "N", out var site) || !Guid.TryParseExact(printer, "N", out var share) ||
                info?.Attributes?.GetResolution() is not { } quality)
                throw new IOException("Select a shared printer and a supported resolution.");
            var dpi = new PrinterResolution(quality.HorizontalDpi, quality.VerticalDpi);
            // Android swaps the axes for landscape, retaining the original
            // resolution ID. The server authorizes the printer's native mode.
            if (dpi.X != dpi.Y && quality.Id == $"{dpi.Y}×{dpi.X}") dpi = new(dpi.Y, dpi.X);
            var token = running.Cancel.Token;
            int copies = info.Copies;
            if (copies is < 1 or > PrinterProtocol.MaxPages) throw new IOException("Too many copies.");
            if (RenderSlot.CurrentCount == 0) job.SetStatus("Waiting for the previous print job");
            await RenderSlot.WaitAsync(token);
            try
            {
                running.Cancel.CancelAfter(TimeSpan.FromMinutes(5));
                job.SetStatus("Preparing document");
                // Android requires acquiring this pipe on the main thread. Everything else runs on a worker.
                using var pipe = job.Document?.Data ?? throw new IOException("No print data.");
                IProgress<string> progress = new Progress<string>(status =>
                {
                    if (active.GetValueOrDefault(id) == running && !token.IsCancellationRequested)
                        job.SetStatus(status);
                });
                try { await Task.Run(() => Print(site, share, pipe, dpi, copies, running, progress), token); }
                finally { ClosePipe(pipe); }
            }
            finally { RenderSlot.Release(); }
            job.Complete();
        }
        catch (Exception ex)
        {
            if (running.Committing) job.Fail("Delivery uncertain. Check the printer before retrying.");
            else if (running.UserCancelled) job.Cancel();
            else if (running.Cancel.IsCancellationRequested) job.Fail("Printing stopped before submission. Try again.");
            else job.Fail(ex switch
            {
                RemoteException { Code: "PrinterBusy" } => "Printer busy. Try again shortly.",
                RemoteException { Code: "PrinterUnavailable" } => "Printer unavailable. Check the server's print queue.",
                RemoteException { Code: "ResolutionUnavailable" } => "Select a supported print resolution.",
                RemoteException { Code: "PrintBudgetExceeded" } => "Print fewer pages or choose a lower resolution.",
                RemoteException { Code: "AccessDenied" } => "This device does not have permission to print.",
                _ => DirectoryClient.Describe(ex)
            });
        }
        finally { active.Remove(id); running.Cancel.Dispose(); }
    }

    private static void ClosePipe(ParcelFileDescriptor pipe)
    {
        try { pipe.Close(); }
        catch (Java.IO.IOException) { /* The print spooler can close its end during cancellation. */ }
    }

    private async Task Print(Guid site, Guid printer, ParcelFileDescriptor pipe, PrinterResolution dpi,
        int copies, Job job, IProgress<string> progress)
    {
        var client = Phone.Client.For(site);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(job.Cancel.Token, client.VerificationToken);
        var token = linked.Token;
        var path = Path.Combine(CacheDir!.AbsolutePath, Path.GetRandomFileName());
        using var pixels = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Delete,
            PrinterProtocol.ChunkSize, FileOptions.Asynchronous | FileOptions.SequentialScan);
        File.Delete(path); // Keep the private spool open by descriptor only, even if Android kills the app.
        var request = Render(pipe, printer, dpi, copies, pixels, token);
        await pixels.FlushAsync(token);
        progress.Report("Sending to printer");
        for (int attempt = 0; ; attempt++)
        {
            token.ThrowIfCancellationRequested();
            pixels.Position = 0;
            await client.Rpc.CallAsync(new() { Operation = "Ping" }, token: token);
            var connection = await client.AuxiliaryAsync(token);
            using var socket = connection.Socket;
            using var transport = connection.Transport;
            try
            {
                using var document = new CollatedCopies(pixels, copies);
                await PrintUpload.SendRasterAsync(transport, request, document, () =>
                {
                    job.BeginCommit(token);
                    progress.Report("Waiting for printer confirmation");
                }, token);
                return;
            }
            catch (Exception e) when (attempt == 0 && !job.Committing && !linked.IsCancellationRequested &&
                (transport.RenewalDue || transport.Retired.IsCancellationRequested) &&
                e is IOException or System.Net.Sockets.SocketException or System.OperationCanceledException or ObjectDisposedException)
            {
                // Before the explicit commit marker the server discards interrupted uploads.
                // New authentication and printer authorization are required on the next attempt.
                await Task.Delay(500, token);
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
        using (stop.Register(() => ClosePipe(pipe)))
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
        stop.ThrowIfCancellationRequested();
        using var pdf = new PdfRenderer(descriptor);
        try
        {
            if (pdf.PageCount < 1 || pdf.PageCount > PrinterProtocol.MaxPages / copies)
                throw new IOException("A job can contain up to 100 pages, including copies.");
            var pages = new RasterPage[pdf.PageCount * copies];
            for (int i = 0; i < pdf.PageCount; i++)
            {
                stop.ThrowIfCancellationRequested();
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
            if (pixels.Length * copies != request.Length) throw new IOException("Incomplete print data.");
            return request;
        }
        finally { pdf.Close(); }
    }

    // The manifest describes all copies. Keep only one collated set on disk
    // and replay it while uploading, including when a session renews.
    private sealed class CollatedCopies(Stream pages, int copies) : Stream
    {
        private readonly long bytesPerCopy = pages.Length;
        private int completed;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => bytesPerCopy * copies;
        public override long Position
        {
            get => completed * bytesPerCopy + pages.Position;
            set => throw new NotSupportedException();
        }

        private void Advance()
        {
            if (pages.Position != bytesPerCopy || completed + 1 >= copies) return;
            pages.Position = 0;
            completed++;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            Advance();
            return pages.Read(buffer, offset, count);
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Advance();
            return pages.ReadAsync(buffer, cancellationToken);
        }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    // Bound memory even at high printer resolutions. PDF and driver commands never cross the wire.
    private static void Rasterize(PdfRenderer pdf, RasterPage[] pages, Stream output, CancellationToken stop)
    {
        int[] argb = [];
        for (int i = 0; i < pdf.PageCount; i++)
        {
            stop.ThrowIfCancellationRequested();
            using var page = pdf.OpenPage(i)!;
            try
            {
                var spec = pages[i];
                int rows = Math.Min(spec.Height, 1_048_576 / spec.Width);
                if (argb.Length < spec.Width * rows) argb = new int[spec.Width * rows];
                using var bitmap = Bitmap.CreateBitmap(spec.Width, rows, Bitmap.Config.Argb8888!)!;
                using var matrix = new Matrix();
                try
                {
                    for (int top = 0; top < spec.Height; top += rows)
                    {
                        stop.ThrowIfCancellationRequested();
                        int height = Math.Min(spec.Height - top, rows);
                        bitmap.EraseColor(Color.White);
                        matrix.SetScale(spec.Width / (float)page.Width, spec.Height / (float)page.Height);
                        matrix.PostTranslate(0, -top);
                        page.Render(bitmap, null, matrix, PdfRenderMode.ForPrint);
                        bitmap.GetPixels(argb, 0, spec.Width, 0, 0, spec.Width, height);
                        output.Write(System.Runtime.InteropServices.MemoryMarshal.AsBytes(argb.AsSpan(0, spec.Width * height)));
                    }
                }
                finally { bitmap.Recycle(); }
            }
            finally { page.Close(); }
        }
    }
}
