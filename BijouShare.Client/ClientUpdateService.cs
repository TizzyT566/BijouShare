using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using BijouShare.Shared;

namespace BijouShare.Client;

// Only the service writes here. Staging and replacement stay on the same
// protected volume outside user profiles. The manifest is committed last.
internal sealed class ClientUpdateCache(string directory, byte[] publicKey)
{
    internal static ClientUpdateCache Installed() =>
        new(Path.Combine(AppContext.BaseDirectory, "PendingUpdate"), ClientRelease.InstalledKey());

    internal string Package => Path.Combine(directory, ClientRelease.PackageFile);
    private string Signature => Path.Combine(directory, ClientRelease.ManifestFile);
    private string Incoming => Path.Combine(directory, "incoming.tmp");
    private string Metadata => Path.Combine(directory, "manifest.tmp");

    internal void Prepare()
    {
        if ((Directory.CreateDirectory(directory).Attributes & FileAttributes.ReparsePoint) != 0)
            throw new UnauthorizedAccessException("Unsafe update directory.");
        File.Delete(Incoming);
        File.Delete(Metadata);
    }

    internal void Clear()
    {
        File.Delete(Signature);
        File.Delete(Package);
    }

    internal ClientRelease? Pending(Version current)
    {
        if (!File.Exists(Signature)) return null;
        var release = ClientRelease.Verify(File.ReadAllBytes(Signature), publicKey);
        if (release.Version <= current) return null;
        using var input = File.OpenRead(Package);
        if (!release.Matches(input)) throw new InvalidDataException("The staged update is corrupt.");
        return release;
    }

    internal ClientChangelog[] ReadChangelog(Version installed, Version expected)
    {
        // Keep the verified MSI pinned against replacement while reading its notes.
        using var pin = File.OpenRead(Package);
        if (Pending(installed)?.Version != expected)
            throw new InvalidDataException("The pending update changed.");
        return ClientChangelog.ReadPackage(Package, installed, expected);
    }

    internal async Task StageAsync(byte[] manifest, Stream source, Version floor, Func<bool> enabled, CancellationToken token)
    {
        var release = ClientRelease.Verify(manifest, publicKey);
        if (release.Version <= floor || !enabled()) throw new InvalidDataException("Update refused.");
        try
        {
            await using (var output = new FileStream(Incoming, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None,
                65536, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                var buffer = new byte[65536];
                for (var remaining = release.Size; remaining > 0;)
                {
                    var count = Math.Min(remaining, buffer.Length);
                    await source.ReadExactlyAsync(buffer.AsMemory(0, count), token);
                    await output.WriteAsync(buffer.AsMemory(0, count), token);
                    remaining -= count;
                }
                output.Flush(true);
                output.Position = 0;
                if (!release.Matches(output)) throw new InvalidDataException("The client update failed verification.");
            }
            using (var output = new FileStream(Metadata, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                output.Write(manifest);
                output.Flush(true);
            }
            token.ThrowIfCancellationRequested();
            if (!enabled()) throw new OperationCanceledException();
            File.Move(Incoming, Package, true);
            File.Move(Metadata, Signature, true);
        }
        finally
        {
            File.Delete(Incoming);
            File.Delete(Metadata);
        }
    }
}

internal sealed class ClientUpdateService(ILogger<ClientUpdateService> logger, IHostApplicationLifetime lifetime) : BackgroundService
{
    internal enum Request : byte { Stage = 1, Install = 2 }
    internal enum InstallReply : byte { Refused, Accepted, AdministratorRequired }
    internal static string PipeName(int pid) => $"BijouShare.Client.Update.v2.{pid}";

    // An early install request contains only the version reviewed by the user.
    // The service selects and verifies the staged package independently.
    internal static byte[] InstallRequest(Version version)
    {
        var request = new byte[5];
        request[0] = (byte)Request.Install;
        request[1] = checked((byte)version.Major);
        request[2] = checked((byte)version.Minor);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(3), checked((ushort)version.Build));
        return request;
    }

    internal static Version ReadVersion(ReadOnlySpan<byte> request) =>
        new(request[0], request[1], BinaryPrimitives.ReadUInt16BigEndian(request[2..]));

    internal static InstallReply ReviewInstall(bool enabled, Version reviewed, Version? pending, bool soleSession) =>
        !enabled || reviewed != pending ? InstallReply.Refused :
        soleSession ? InstallReply.Accepted : InstallReply.AdministratorRequired;
    private readonly TaskCompletionSource ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal Task Ready => ready.Task;
    private static bool Expected(Exception e) => e is IOException or UnauthorizedAccessException or CryptographicException or
        InvalidDataException or NotSupportedException or OperationCanceledException or Win32Exception or
        ArgumentException or InvalidOperationException or System.Security.SecurityException;

    protected override async Task ExecuteAsync(CancellationToken stop)
    {
        ClientUpdateCache cache;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (!identity.IsSystem || !UpdatePolicy.Installed) return;
            cache = ClientUpdateCache.Installed();
            cache.Prepare();
            // Let SCM finish starting this service before launching an MSI that
            // stops and replaces it. Don't create session workers in the gap.
            var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var registration = lifetime.ApplicationStarted.Register(() => started.TrySetResult());
            await started.Task.WaitAsync(stop);
            try { await ApplyAsync(cache, UpdatePolicy.BeginBoot(), stop); }
            catch (Exception e) when (!stop.IsCancellationRequested && Expected(e))
            {
                // A failed install must not prevent running the previous client
                // or accepting the next release.
                logger.LogWarning(e, "Could not apply the pending update. Continuing with the installed client.");
            }
        }
        catch (Exception e) when (Expected(e))
        {
            logger.LogWarning(e, "Automatic client updates are unavailable.");
            return;
        }
        finally { ready.TrySetResult(); }

        while (!stop.IsCancellationRequested)
        {
            try
            {
                using var listener = ElevatedDriveRestoreService.CreatePipe(PipeName(Environment.ProcessId), 65536);
                var accept = listener.WaitForConnectionAsync(stop);
                while (!accept.IsCompleted)
                {
                    await Task.WhenAny(accept, Task.Delay(3000, stop));
                    stop.ThrowIfCancellationRequested();
                    if (UpdatePolicy.Read("InstallNow") is string { Length: > 0 })
                        await ApplyAsync(cache, newBoot: false, stop);
                }
                await accept;
                await ReceiveAsync(cache, listener, stop);
            }
            catch (Exception e) when (Expected(e))
            {
                if (stop.IsCancellationRequested) return;
                logger.LogWarning("Client update was not accepted ({Error}).", e.GetType().Name);
                await Task.Delay(500, stop);
            }
        }
    }

    private async Task ReceiveAsync(ClientUpdateCache cache, NamedPipeServerStream pipe, CancellationToken stop)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        var header = new byte[1];
        await pipe.ReadExactlyAsync(header, deadline.Token);
        var request = (Request)header[0];
        if (request is not (Request.Stage or Request.Install)) return;
        var body = new byte[request == Request.Install ? 4 : ClientRelease.ManifestSize];
        await pipe.ReadExactlyAsync(body, deadline.Token);
        if (!ElevatedDriveRestoreService.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid) || pid <= 0) return;
        using var worker = Process.GetProcessById(pid);
        if (!ElevatedDriveRestoreService.IsInstalledWorker(worker.SafeHandle) || worker.SessionId == 0) return;
        SecurityIdentifier? owner = null;
        pipe.RunAsClient(() =>
        {
            using var peer = WindowsIdentity.GetCurrent(ifImpersonating: true);
            if (peer is { IsSystem: false, ImpersonationLevel: TokenImpersonationLevel.Identification }) owner = peer.User;
        });
        if (owner == null || worker.HasExited || !UserSessionLauncher.IsLaunchedWorker(worker.SessionId, pid, owner)) return;

        if (request == Request.Install)
        {
            var reviewed = ReadVersion(body);
            var reply = ReviewInstall(UpdatePolicy.Enabled, reviewed, UpdatePolicy.Pending,
                UserSessionLauncher.IsSoleUpdateSession(worker.SessionId));
            await pipe.WriteAsync(new byte[] { (byte)reply }, deadline.Token);
            if (reply == InstallReply.Accepted)
            {
                // This is a timing request for this session only. Do not persist it
                // across a service restart or write the administrator's policy.
                await ApplyAsync(cache, newBoot: false, stop, reviewed);
            }
            return;
        }

        var release = ClientRelease.Verify(body, ClientRelease.InstalledKey());
        var floor = UpdatePolicy.Pending ?? ClientRelease.Current;
        if (!UpdatePolicy.Enabled || release.Version <= floor)
        {
            await pipe.WriteAsync(new byte[] { 0 }, deadline.Token);
            return;
        }
        deadline.CancelAfter(TimeSpan.FromMinutes(15));
        await pipe.WriteAsync(new byte[] { 1 }, deadline.Token);
        await cache.StageAsync(body, pipe, floor, () => UpdatePolicy.Enabled, deadline.Token);
        UpdatePolicy.Write("Pending", release.Version.ToString());
        UpdatePolicy.Write("Status", "");
        await pipe.WriteAsync(new byte[] { 2 }, deadline.Token);
    }

    internal static bool ShouldInstall(bool enabled, bool newBoot, string? request, Version version) =>
        enabled && (newBoot || request == version.ToString());

    private async Task ApplyAsync(ClientUpdateCache cache, bool newBoot, CancellationToken stop, Version? reviewed = null)
    {
        var requested = reviewed?.ToString() ?? UpdatePolicy.Read("InstallNow") as string;
        if (reviewed == null) UpdatePolicy.Write("InstallNow", "");
        ClientRelease? pending;
        try { pending = cache.Pending(ClientRelease.Current); }
        catch (Exception e) when (Expected(e))
        {
            logger.LogWarning(e, "Discarding an invalid client update.");
            pending = null;
        }
        UpdatePolicy.Write("Pending", pending?.Version.ToString() ?? "");
        if (pending == null)
        {
            UpdatePolicy.Write("Status", "");
            // Windows Installer can still hold the old MSI during StartServices.
            // Leave it for cleanup at the next start or replacement download.
            try { cache.Clear(); }
            catch (IOException e) { logger.LogDebug(e, "Update cleanup deferred."); }
            return;
        }
        if (!ShouldInstall(UpdatePolicy.Enabled, newBoot, requested, pending.Version)) return;
        stop.ThrowIfCancellationRequested();
        UpdatePolicy.Write("Status", "Upgrade pending. If it did not complete, retry or restart Windows later.");
        if (!UpdatePolicy.Enabled) return;
        using var installer = Process.Start(InstallCommand(cache.Package)) ?? throw new IOException("Could not start Windows Installer.");
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(stop);
        wait.CancelAfter(TimeSpan.FromMinutes(2));
        await installer.WaitForExitAsync(wait.Token);
        // A successful major upgrade normally stops this service before returning.
        if (installer.ExitCode is not (0 or 3010 or 1641))
        {
            logger.LogWarning("Client upgrade returned Windows Installer code {Code}.", installer.ExitCode);
            UpdatePolicy.Write("Status", $"Windows Installer returned {installer.ExitCode}. Retry or restart Windows later.");
        }
    }

    internal static ProcessStartInfo InstallCommand(string package) => new(Path.Combine(Environment.SystemDirectory, "msiexec.exe"))
    {
        WorkingDirectory = Environment.SystemDirectory, UseShellExecute = false, CreateNoWindow = true,
        ArgumentList = { "/i", package, "/quiet", "/norestart" }
    };
}
