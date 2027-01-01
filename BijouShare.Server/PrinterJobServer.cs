using System.Collections.Concurrent;
using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Server;

internal sealed class PrinterJobServer(StateStore store, AuditLog audit,
    Func<string, Stream, IReadOnlyList<RasterPage>, string, CancellationToken, Task> print,
    Func<string, (PrinterResolution? Default, PrinterResolution[]? Supported)>? query = null)
{
    private readonly SemaphoreSlim slots = new(4);
    private readonly ConcurrentDictionary<Guid, byte> activeDevices = new();

    // Polling clients share the result of each slow driver call. Never invoke a
    // driver while holding the state lock, or expose local queue names on the wire.
    private readonly ConcurrentDictionary<string, Modes> modes = new(StringComparer.OrdinalIgnoreCase);
    private sealed class Modes
    {
        public long Expires;
        public PrinterResolution? Default;
        public PrinterResolution[]? Supported;
    }

    private PrinterDescriptor Describe(PrinterShare printer)
    {
        if (printer.Publisher is { } share)
        {
            var mode = store.Publishers.Find(share)?.Shares[share.Source!.Id].Printer;
            return new(printer.Id, printer.Name) { DefaultResolution = mode?.DefaultResolution, Resolutions = mode?.Resolutions };
        }
        if (modes.Count > 1024)
        {
            // Drop expired entries left behind by renamed or deleted queues.
            foreach (var item in modes)
                if (Volatile.Read(ref item.Value.Expires) <= Environment.TickCount64) modes.TryRemove(item);
        }
        var cached = modes.GetOrAdd(printer.QueueName, static _ => new Modes());
        lock (cached)
        {
            if (cached.Expires <= Environment.TickCount64)
            {
                (cached.Default, cached.Supported) = (query ?? WindowsPrinters.GetResolutions)(printer.QueueName);
                cached.Expires = Environment.TickCount64 + (cached.Default is null ? 10_000 : 60_000);
            }
            return new(printer.Id, printer.Name) { DefaultResolution = cached.Default, Resolutions = cached.Supported };
        }
    }

    internal PrinterDescriptor[] ListPrinters(Device device)
    {
        var revision = store.Revision;
        var authorized = store.AuthorizedPrinters(device);
        var result = authorized.Select(Describe).ToArray();
        if (store.Revision != revision)
        {
            var current = store.AuthorizedPrinters(device).ToHashSet();
            result = result.Where((_, index) => current.Contains(authorized[index])).ToArray();
        }
        return result;
    }

    internal async Task ServeAsync(SecureTransport transport, RpcRequest request, Device device, CancellationToken shutdown)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
        deadline.CancelAfter(TimeSpan.FromMinutes(5));
        var token = deadline.Token;
        long stage = 1;
        string targetName = request.Handle.ToString();
        Task Reply(string? error = null) => transport.SendAsync(new RpcResponse { RequestId = stage, Error = error,
            Compression = stage == 1 && error == null && transport.CompressRelay }, token);
        async Task Reject(string error)
        {
            audit.WriteFrequent(device, "Print", targetName, error);
            await Reply(error);
        }

        RasterPage[] pages;
        try { pages = PrinterProtocol.ParseRequest(request); }
        catch (InvalidDataException) { await Reject("InvalidPrintDocument"); return; }
        if (!slots.Wait(0)) { await Reject("PrinterBusy"); return; }
        try
        {
            if (!activeDevices.TryAdd(device.Id, 0)) { await Reject("PrinterBusy"); return; }
            var submitted = false;
            var committing = false;
            try
            {
                long revision = store.Revision;
                var target = store.AuthorizePrinter(device, request.Handle);
                transport.CompressRelay = request.AcceptCompression && target.Compression;
                targetName = target.Name;
                void Demand()
                {
                    transport.DemandActive();
                    var current = store.Revision;
                    if (current == Interlocked.Read(ref revision)) return;
                    var authorized = store.AuthorizePrinter(device, request.Handle);
                    if ((authorized.Publisher == null) != (target.Publisher == null) ||
                        !StringComparer.OrdinalIgnoreCase.Equals(authorized.QueueName, target.QueueName))
                        throw new UnauthorizedAccessException();
                    Interlocked.Exchange(ref revision, current);
                }

                var descriptor = Describe(target);
                Demand();
                if (!descriptor.HasValidResolutions()) { await Reject("PrinterUnavailable"); return; }
                if (!descriptor.Resolutions!.Contains(pages[0].Resolution)) { await Reject("ResolutionUnavailable"); return; }

                // Include both relay framing bytes on each chunk and the final empty commit frame.
                var frames = (request.Length + PrinterProtocol.ChunkSize - 1) / PrinterProtocol.ChunkSize + 1;
                if (transport.FramesDecrypted + frames >= transport.Offer.Policy.MaxFrames ||
                    transport.BytesDecrypted + request.Length + 2 * frames >= transport.Offer.Policy.MaxBytes)
                {
                    await Reject("PrintBudgetExceeded");
                    return;
                }
                // Raw pages can be much larger than the original document. Stage on
                // private storage with an exclusive, server-selected delete-on-close
                // handle. Never preallocate based on a peer's length declaration.
                using var document = new FileStream(Path.Combine(store.DataDirectory, $"print-{Guid.NewGuid():N}.tmp"),
                    FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, PrinterProtocol.ChunkSize,
                    FileOptions.Asynchronous | FileOptions.SequentialScan | FileOptions.DeleteOnClose);
                await Reply();
                stage = 2;
                while (document.Position < request.Length)
                {
                    var frame = await transport.ReceiveAsync<RelayFrame>(token);
                    try
                    {
                        if (frame.End || frame.Data.Length != Math.Min(PrinterProtocol.ChunkSize, request.Length - document.Position))
                            throw new InvalidDataException("Invalid raster chunk size.");
                        Demand();
                        await document.WriteAsync(frame.Data, token);
                    }
                    finally { CryptographicOperations.ZeroMemory(frame.Data); }
                }
                await document.FlushAsync(token);
                if (document.Length != request.Length)
                    throw new InvalidDataException("Incomplete raster print job.");
                document.Position = 0;
                Demand();
                await Reply();
                stage = 3;
                if (!(await transport.ReceiveAsync<RelayFrame>(token)).End)
                    throw new InvalidDataException("Missing print confirmation.");
                Demand();
                // A disconnected upload has no side effects. Only this explicit confirmation can submit paper.
                using var rendering = CancellationTokenSource.CreateLinkedTokenSource(token);
                async Task WatchAccess()
                {
                    try
                    {
                        while (true)
                        {
                            await Task.Delay(250, rendering.Token);
                            Demand();
                        }
                    }
                    catch (OperationCanceledException) when (rendering.IsCancellationRequested) { }
                    catch (UnauthorizedAccessException) { await rendering.CancelAsync(); throw; }
                }
                var watcher = WatchAccess();
                committing = true;
                try
                {
                    if (target.Publisher is { } share)
                        await store.Publishers.PrintAsync(share, document, pages, rendering.Token);
                    else await print(target.QueueName, document, pages, $"BijouShare - {device.Name}", rendering.Token);
                }
                finally { await rendering.CancelAsync(); await watcher; }
                submitted = true;
                audit.Write(device, "Print", targetName, "OK", $"{pages.Length} page(s), {pages[0].DpiX} x {pages[0].DpiY} DPI, {request.Length:N0} raster bytes submitted to {target.QueueName}.");
                await Reply();
            }
            catch (OperationCanceledException) when (!submitted)
            {
                audit.Write(device, "Print", targetName, committing ? "OutcomeUnknown" : "Cancelled");
                throw;
            }
            catch (Exception ex) when (!submitted && ex is UnauthorizedAccessException or InvalidDataException or IOException or
                ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException)
            {
                var error = ex switch { UnauthorizedAccessException => "AccessDenied", InvalidDataException => "InvalidPrintDocument", _ => "PrintFailed" };
                var detail = ex is UnauthorizedAccessException ? null : ex.InnerException is System.ComponentModel.Win32Exception windows
                    ? $"{ex.Message} {windows.Message} ({windows.NativeErrorCode})" : ex.Message;
                if (committing) detail = $"Submission started. Check the printer before retrying. {detail}".TrimEnd();
                audit.Write(device, "Print", targetName, error, detail);
                await Reply(error);
            }
            finally { activeDevices.TryRemove(device.Id, out _); }
        }
        finally { slots.Release(); }
    }
}
