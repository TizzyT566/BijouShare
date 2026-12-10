using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Client;

// Each spooler TCP connection contains one PDF rendered by the local Windows print queue.
internal sealed class PrinterListener(PrinterSetting setting, Socket listener, ClientSettings profile, string directory)
{
    // Across all private queues, bound concurrent Windows rendering and staged raster storage.
    private static readonly SemaphoreSlim activeDocuments = new(2, 2);
    internal Func<ServerEndpoint, bool> CanUpload { get; init; } = static _ => true;
    internal Func<PrinterResolution?> SelectedResolution { get; init; } = static () => null;
    internal Func<PrinterDescriptor?> CurrentPrinter { get; init; } = static () => null;
    internal string? Error => Volatile.Read(ref error);
    private string? error;
    internal void ClearFinishedError() => Volatile.Write(ref error, null);
    internal static string SpoolDirectory(ClientSettings profile, PrinterSetting setting) =>
        Path.Combine(Path.GetDirectoryName(profile.SettingsPath!)!, "print-jobs", setting.ServerId, setting.ShareId.ToString("N"));

    internal async Task RunAsync(CancellationToken token)
    {
        using var ownedListener = listener;
        Directory.CreateDirectory(directory);
        foreach (var incomplete in Directory.EnumerateFiles(directory, "*.part")) File.Delete(incomplete);
        foreach (var interrupted in Directory.EnumerateFiles(directory, "*.committing"))
            File.Move(interrupted, Path.ChangeExtension(interrupted, ".unknown"));
        using var stopping = CancellationTokenSource.CreateLinkedTokenSource(token);
        var capture = ReceiveAsync(stopping.Token);
        var delivery = DeliverAsync(stopping.Token);
        try { await Task.WhenAny(capture, delivery); }
        finally
        {
            await stopping.CancelAsync();
            listener.Dispose();
            await Task.WhenAll(capture, delivery);
        }
    }

    private async Task ReceiveAsync(CancellationToken token)
    {
        while (true)
        {
            using var socket = await listener.AcceptAsync(token);
            if (!WindowsPrinterQueue.IsSpoolerPeer(socket))
                continue;
            var choice = SelectedResolution();
            var tag = ResolutionTag(choice, choice is null ? PrinterSpoolerQueue.JobResolution(setting) : null);
            var path = Path.Combine(directory, $"{DateTime.UtcNow.Ticks:D19}-{Guid.NewGuid():N}{tag}.part");
            try
            {
                var existing = new DirectoryInfo(directory).GetFiles();
                if (existing.Length >= 32 || existing.Sum(f => f.Length) > 128L * 1024 * 1024 - PrinterProtocol.MaxBytes)
                    throw new IOException("The private print queue is full. Check pending jobs in the Printers tab.");
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(TimeSpan.FromMinutes(3));
                using var stream = new NetworkStream(socket);
                using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
                {
                    var buffer = new byte[PrinterProtocol.ChunkSize];
                    int read;
                    while ((read = await stream.ReadAsync(buffer, timeout.Token)) != 0)
                    {
                        if (file.Length + read > PrinterProtocol.MaxBytes) throw new InvalidDataException("A print job exceeds the 32 MiB limit.");
                        await file.WriteAsync(buffer.AsMemory(0, read), timeout.Token);
                    }
                    if (!HasPdfTrailer(file)) throw new InvalidDataException("Windows sent an incomplete PDF print job.");
                    file.Flush(flushToDisk: true);
                }
                File.Move(path, Path.ChangeExtension(path, ".ready"));
            }
            catch (Exception ex) when (!token.IsCancellationRequested && ex is IOException or InvalidDataException or SocketException or OperationCanceledException)
            {
                Volatile.Write(ref error, ex is InvalidDataException ? ex.Message : "Could not capture the Windows print job. Check the private print queue and available disk space.");
                socket.LingerState = new LingerOption(true, 0);
            }
            finally { File.Delete(path); }
        }
    }

    // Keep the job's DPI with the document through atomic renames, including
    // offline captures. A Windows job hint may fall back, an explicit choice may not.
    internal static string ResolutionTag(PrinterResolution? choice, PrinterResolution? job) =>
        (choice ?? job) is { } dpi ? FormattableString.Invariant($".{(choice is null ? "job" : "dpi")}-{dpi.X}x{dpi.Y}") : "";

    internal static PrinterResolution ResolveMode(string path, PrinterDescriptor printer)
    {
        if (!printer.HasValidResolutions()) throw new RemoteException("PrinterUnavailable");
        var tag = Path.GetExtension(Path.GetFileNameWithoutExtension(path));
        if (tag.Length == 0) return printer.DefaultResolution!.Value;
        var parts = tag.Split('-', 'x');
        if (parts.Length != 3 || parts[0] is not (".dpi" or ".job") ||
            !int.TryParse(parts[1], out int x) || !int.TryParse(parts[2], out int y))
            throw new RemoteException("ResolutionUnavailable");
        var requested = new PrinterResolution(x, y);
        if (printer.Resolutions!.Contains(requested)) return requested;
        if (parts[0] == ".job") return printer.DefaultResolution!.Value;
        throw new RemoteException("ResolutionUnavailable");
    }

    private static bool HasPdfTrailer(FileStream file)
    {
        if (file.Length < 8) return false;
        Span<byte> header = stackalloc byte[5];
        file.Position = 0;
        file.ReadExactly(header);
        if (!header.SequenceEqual("%PDF-"u8)) return false;
        Span<byte> tail = stackalloc byte[(int)Math.Min(1024, file.Length)];
        file.Position = file.Length - tail.Length;
        file.ReadExactly(tail);
        return tail.IndexOf("%%EOF"u8) >= 0;
    }

    private async Task DeliverAsync(CancellationToken token)
    {
        while (true)
        {
            token.ThrowIfCancellationRequested();
            var path = Directory.EnumerateFiles(directory, "*.ready").Min(StringComparer.Ordinal);
            var endpoint = profile.ServerSnapshot().FirstOrDefault(e => e.TrustedServerId == setting.ServerId);
            if (path == null || endpoint == null || !CanUpload(endpoint))
            {
                await Task.Delay(1000, token);
                continue;
            }
            var printer = CurrentPrinter();
            if (printer is null || !printer.HasValidResolutions())
            {
                Volatile.Write(ref error, "Waiting for the server to report this printer’s available resolutions.");
                await Task.Delay(2000, token);
                continue;
            }
            var committing = Path.ChangeExtension(path, ".committing");
            try
            {
                var view = profile.ForServer(endpoint);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token, view.VerificationToken);
                timeout.CancelAfter(TimeSpan.FromMinutes(5));
                using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
                if (file.Length > PrinterProtocol.MaxBytes || !HasPdfTrailer(file))
                    throw new RemoteException("InvalidPrintDocument");
                file.Position = 0;
                await SendAsync(view, setting.ShareId, file, ResolveMode(path, printer), () => BeginCommit(path, committing), timeout.Token);
                File.Delete(committing);
                Volatile.Write(ref error, null);
            }
            catch (RemoteException ex) when (ex.Code is "ResolutionUnavailable" or "LocalRenderFailed" or "PrintBudgetExceeded" or "AccessDenied" or "Unsupported" or "InvalidPrintDocument" or "InvalidParameter" or "PrintFailed" or "DeviceBlocked" or "DeviceRejected")
            {
                // A final server-side driver error may follow partial output. Never resubmit it automatically.
                var source = File.Exists(committing) ? committing : path;
                File.Move(source, Path.ChangeExtension(path, ".failed"));
                Volatile.Write(ref error, ex.Code switch
                {
                    "LocalRenderFailed" => "Windows could not render the print job. Check the document and print fewer pages at a time.",
                    "PrintBudgetExceeded" => "This job exceeds the raster or transfer limit. Print fewer pages or select a lower DPI.",
                    "ResolutionUnavailable" => "The selected DPI is no longer available. Choose a supported resolution and print again.",
                    "Unsupported" => "Update both BijouShare installations to enable raster printing.",
                    _ => $"The server could not print this job ({ex.Code}). Check server activity before printing again."
                });
            }
            catch (Exception ex) when (!token.IsCancellationRequested && ex is IOException or SocketException or CryptographicException or ObjectDisposedException or
                OperationCanceledException or UnauthorizedAccessException or ArgumentException or InvalidDataException)
            {
                Volatile.Write(ref error, File.Exists(committing)
                    ? "The final print confirmation was lost. Check the printer before submitting another copy."
                    : "Waiting for the server to accept this print job.");
                await Task.Delay(5000, token);
            }
            finally
            {
                if (File.Exists(committing)) File.Move(committing, Path.ChangeExtension(path, ".unknown"));
            }
        }
    }

    private static void BeginCommit(string source, string destination)
    {
        // Request a write-through rename before a remote printer can produce irreversible output.
        if (!MoveFileExW(source, destination, 8))
            throw new IOException("Could not mark the print job as submitted.", new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError()));
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool MoveFileExW(string source, string destination, uint flags);

    internal static async Task SendAsync(ClientSettings view, Guid shareId, Stream file, PrinterResolution resolution, Action beginCommit, CancellationToken token)
    {
        await activeDocuments.WaitAsync(token);
        try
        {
            // Finish local rendering before starting the short-lived encrypted session.
            await using var pixels = PrintRasterizer.CreateStagingFile(view);
            RasterPage[] pages;
            try { pages = await PrintRasterizer.RenderAsync(file, pixels, resolution, token); }
            catch (InvalidDataException) { throw new RemoteException("LocalRenderFailed"); }
            var request = PrinterProtocol.CreateRequest(shareId, pages);
            if (pixels.Length != request.Length) throw new RemoteException("LocalRenderFailed");
            pixels.Position = 0;
            await UploadAsync(view, request, pixels, beginCommit, token);
        }
        finally { activeDocuments.Release(); }
    }

    private static async Task UploadAsync(ClientSettings view, RpcRequest request, Stream pixels, Action beginCommit, CancellationToken token)
    {
        var key = UserSecrets.Unprotect(view.ProtectedPrivateKey);
        (TcpClient Socket, SecureTransport Transport) connected;
        try
        {
            using var kem = view.OpenIdentityKem();
            connected = await AuthenticatedClient.OpenAsync(s =>
                AuthenticatedClient.ConnectAsync(s, view.Host, view.Port, view.DeviceId, key, kem, view.TrustedServerId!, token), token);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        using var socket = connected.Socket;
        using var remote = connected.Transport;
        await SendRasterAsync(remote, request, pixels, beginCommit, token);
    }

    internal static async Task SendRasterAsync(SecureTransport remote, RpcRequest request, Stream pixels,
        Action beginCommit, CancellationToken token)
    {
        async Task Expect(long stage)
        {
            var reply = await remote.ReceiveAsync<RpcResponse>(token);
            if (reply.RequestId != stage) throw new InvalidDataException("Invalid print acknowledgement.");
            if (reply.Error != null) throw new RemoteException(reply.Error);
        }
        await remote.SendAsync(request, token);
        await Expect(1);
        // Each binary chunk and the commit marker have two framing bytes.
        var frames = (request.Length + PrinterProtocol.ChunkSize - 1) / PrinterProtocol.ChunkSize + 1;
        if (remote.FramesEncrypted + frames >= remote.Offer.Policy.MaxFrames ||
            remote.BytesEncrypted + request.Length + frames * 2 >= remote.Offer.Policy.MaxBytes)
            throw new RemoteException("PrintBudgetExceeded");
        var buffer = new byte[PrinterProtocol.ChunkSize];
        try
        {
            for (long remaining = request.Length; remaining > 0; remaining -= buffer.Length)
            {
                if (remaining < buffer.Length)
                {
                    CryptographicOperations.ZeroMemory(buffer);
                    buffer = new byte[(int)remaining];
                }
                await pixels.ReadExactlyAsync(buffer, token);
                await remote.SendAsync(new RelayFrame(buffer), token);
            }
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
        await Expect(2);
        // Persist this transition before sending the frame that can produce paper.
        remote.DemandActive();
        beginCommit();
        await remote.SendAsync(new RelayFrame([], true), token);
        await Expect(3);
    }
}
