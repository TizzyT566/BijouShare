using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using BijouShare.Shared;
using Microsoft.Win32;

namespace BijouShare.Client;

// The MSI owns one machine-wide service. No per-user profile can change policy,
// choose an installer path or supply arguments to Windows Installer.
internal static class UpdatePolicy
{
    private const string Key = @"SOFTWARE\BijouShare\Client\Updates";
    internal static bool Installed => UnavailableReason == null;
    internal static string? UnavailableReason
    {
        get
        {
            if (!MountAliasPipe.IsInstalledClient)
                return "Install BijouShare Client to use automatic updates.";
            var issue = EditionIssue(ClientRelease.InstalledTarget, Environment.OSVersion.Version.Build,
                RuntimeInformation.OSArchitecture);
            if (issue != null) return issue;
            if (!ReleaseSignature.IsSupported)
                return "Install the latest Windows updates and restart to enable update signature verification.";
            return File.Exists(Path.Combine(AppContext.BaseDirectory, ClientRelease.KeyFile))
                ? null : "The update verification key is missing. Repair BijouShare Client with its installer.";
        }
    }

    // An OS upgrade can leave an older edition installed. Both the service and
    // the desktop worker must pause before staging or applying its signed MSI.
    internal static string? EditionIssue(UpdateTarget target, int build, Architecture architecture)
    {
        if (architecture != Architecture.X64)
            return "Automatic updates require x64 Windows on an Intel or AMD processor.";
        if (build < 17763)
            return "Update to Windows 10 version 1809 or Windows Server 2019 or later.";
        if (build < 22000)
            return target == UpdateTarget.Windows10 ? null : "Install the win10 edition of BijouShare Client to resume automatic updates.";
        if (build < 26100)
            return "Update to Windows 11 version 24H2 or later, then install the win11 edition of BijouShare Client.";
        return target == UpdateTarget.Windows11 ? null : "Install the win11 edition of BijouShare Client to resume automatic updates.";
    }

    internal static bool Enabled => Read("Enabled") is null or 1;
    internal static Version? Pending => Version.TryParse(Read("Pending") as string, out var version) &&
        version > ClientRelease.Current ? version : null;
    internal static string? Status => Read("Status") as string;
    internal static object? Read(string name)
    {
        using var key = Registry.LocalMachine.OpenSubKey(Key);
        return key?.GetValue(name);
    }
    internal static void Write(string name, object value)
    {
        using var key = Registry.LocalMachine.CreateSubKey(Key);
        key.SetValue(name, value);
    }

    // The volatile subkey survives service restarts and MSI rollback, but is
    // discarded when Windows unloads the machine hive on a full restart.
    internal static bool BeginBoot()
    {
        using var root = Registry.LocalMachine.CreateSubKey(Key);
        return BeginBoot(root);
    }

    internal static bool BeginBoot(RegistryKey root)
    {
        using var boot = root.CreateSubKey("Boot", true, RegistryOptions.Volatile);
        if (boot.GetValue("Started") is 1) return false;
        boot.SetValue("Started", 1);
        return true;
    }

    internal static bool ValidAction(string action, string? reviewed, Version? pending) =>
        action == "install" ? pending != null && reviewed == pending.ToString() :
        action is "enable" or "disable" && reviewed == null;

    internal static int Configure(string action, string? reviewed)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!Installed || !ValidAction(action, reviewed, Pending) ||
            !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return 1;
        if (action == "install")
        {
            if (!Enabled) return 1;
            // Record only the reviewed version, even if a download wins the race with UAC.
            Write("InstallNow", reviewed!);
        }
        else
        {
            Write("InstallNow", "");
            Write("Enabled", action == "enable" ? 1 : 0);
        }
        return 0;
    }

    internal static async Task<bool> RequestAsync(string action, string? reviewed, CancellationToken token)
    {
        if (!Installed) return false;
        var pending = Pending;
        if (!ValidAction(action, reviewed, pending) || action == "install" && !Enabled) return false;
        if (action == "install" && Environment.GetCommandLineArgs().Contains("--session-worker"))
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            try
            {
                await using var pipe = await ElevatedDriveRestoreService.OpenVerifiedPipeAsync(ClientUpdateService.PipeName, timeout.Token);
                await pipe.WriteAsync(ClientUpdateService.InstallRequest(pending!), timeout.Token);
                var reply = new byte[1];
                await pipe.ReadExactlyAsync(reply, timeout.Token);
                if ((ClientUpdateService.InstallReply)reply[0] != ClientUpdateService.InstallReply.AdministratorRequired)
                    return (ClientUpdateService.InstallReply)reply[0] == ClientUpdateService.InstallReply.Accepted;
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested)
            {
                throw new IOException("The update service is busy.");
            }
        }
        // Machine policy changes, standalone consoles and interruptions to
        // other sessions still require explicit administrator approval.
        var info = new ProcessStartInfo(MountAliasPipe.InstalledClient)
        {
            UseShellExecute = true, Verb = "runas", WorkingDirectory = AppContext.BaseDirectory,
            ArgumentList = { "--client-updates", action }, WindowStyle = ProcessWindowStyle.Hidden
        };
        if (reviewed != null) info.ArgumentList.Add(reviewed);
        using var process = Process.Start(info) ?? throw new IOException("Windows could not open update settings.");
        await process.WaitForExitAsync(token);
        return process.ExitCode == 0;
    }
}

internal sealed class ClientUpdates(ClientSettings settings, ILoggerFactory loggers) : BackgroundService
{
    private volatile string? progress;
    private volatile string? failure;
    private readonly Lock notesGate = new();
    private Version? loadedVersion;
    private ClientChangelog[]? notes;
    private long retryNotesAfter;

    internal object Snapshot()
    {
        var unavailableReason = UpdatePolicy.UnavailableReason;
        var available = unavailableReason == null;
        var pending = available ? UpdatePolicy.Pending : null;
        return new
        {
            available, unavailableReason, enabled = available && UpdatePolicy.Enabled, current = ClientRelease.Current.ToString(),
            pending = pending?.ToString(), changelog = pending == null ? null : ReadChangelog(pending),
            progress, error = failure, status = available ? UpdatePolicy.Status : null
        };
    }

    // All user sessions can read the same verified package, including after a
    // restart of the worker or a disconnect from the server that sent it.
    private ClientChangelog[]? ReadChangelog(Version pending)
    {
        lock (notesGate)
        {
            if (pending == loadedVersion && (notes != null || Environment.TickCount64 < retryNotesAfter))
                return notes;
            loadedVersion = pending;
            try { notes = ClientUpdateCache.Installed().ReadChangelog(ClientRelease.Current, pending); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or
                CryptographicException or Win32Exception or System.Text.Json.JsonException or NotSupportedException or ArgumentException)
            {
                notes = null;
                retryNotesAfter = Environment.TickCount64 + 30_000;
                loggers.CreateLogger<ClientUpdates>().LogWarning("Could not read the changelog for {Version} ({Error}).",
                    pending, e.GetType().Name);
            }
            return notes;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken token)
    {
        if (!UpdatePolicy.Installed) return;
        var retry = new Dictionary<ServerEndpoint, long>();
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(10));
        while (await timer.WaitForNextTickAsync(token))
        {
            if (!UpdatePolicy.Enabled) { failure = null; continue; }
            var servers = settings.ServerSnapshot();
            var minimum = UpdatePolicy.Pending ?? ClientRelease.Current;
            foreach (var gone in retry.Keys.Except(servers).ToArray()) retry.Remove(gone);
            if (!servers.Any(s => s.OfferedUpdate > minimum)) failure = null;
            foreach (var endpoint in servers.OrderByDescending(s => s.OfferedUpdate))
            {
                if (endpoint.OfferedUpdate is not { } version || version <= minimum ||
                    retry.GetValueOrDefault(endpoint) > Environment.TickCount64) continue;
                try
                {
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token, endpoint.VerificationToken);
                    timeout.CancelAfter(TimeSpan.FromMinutes(15));
                    using var remote = new RemoteConnection(settings.ForServer(endpoint), loggers.CreateLogger<RemoteConnection>());
                    failure = null;
                    await DownloadAsync(remote, version, timeout.Token);
                    break;
                }
                catch (Exception e) when (e is IOException or SocketException or CryptographicException or
                    OperationCanceledException or UnauthorizedAccessException or InvalidDataException or ArgumentException or
                    InvalidOperationException or Win32Exception or NotSupportedException or System.Text.Json.JsonException)
                {
                    if (token.IsCancellationRequested) return;
                    retry[endpoint] = Environment.TickCount64 + 300_000;
                    failure = e is CryptographicException or InvalidDataException
                        ? "Could not verify the update from this server. The installed client is unchanged."
                        : "Update download interrupted. Retrying automatically.";
                    loggers.CreateLogger<ClientUpdates>().LogWarning("Client update was not staged ({Error}).", e.GetType().Name);
                }
                finally { progress = null; }
            }
        }
    }

    private async Task DownloadAsync(IRemoteConnection remote, Version offered, CancellationToken token)
    {
        var signature = (await remote.CallAsync(new() { Operation = ClientRelease.GetOperation }, token: token)).Response.Data;
        var release = ClientRelease.Verify(signature, ClientRelease.InstalledKey());
        if (release.Version != offered || release.Version <= ClientRelease.Current) throw new InvalidDataException();
        using var connect = CancellationTokenSource.CreateLinkedTokenSource(token);
        connect.CancelAfter(TimeSpan.FromSeconds(10));
        await using var pipe = await ElevatedDriveRestoreService.OpenVerifiedPipeAsync(ClientUpdateService.PipeName, connect.Token);
        await pipe.WriteAsync(new byte[] { (byte)ClientUpdateService.Request.Stage }, connect.Token);
        await pipe.WriteAsync(signature!, connect.Token);
        var ack = new byte[1];
        await pipe.ReadExactlyAsync(ack, connect.Token);
        if (ack[0] == 0) return; // Already staged by another session, or disabled.
        if (ack[0] != 1) throw new IOException("Update service unavailable.");
        await CopyAsync(remote, release, pipe, done =>
        {
            if (!UpdatePolicy.Enabled) throw new OperationCanceledException();
            progress = $"Downloading {offered} · {done * 100L / release.Size}%";
        }, token);
        await pipe.ReadExactlyAsync(ack, token);
        if (ack[0] != 2) throw new IOException("Update was not staged.");
    }

    internal static async Task CopyAsync(IRemoteConnection remote, ClientRelease release, Stream destination,
        Action<int> progress, CancellationToken token)
    {
#if BIJOU_WIN10
        using var hash = new PortableSha3();
#else
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA3_256);
#endif
        for (var offset = 0; offset < release.Size;)
        {
            progress(offset);
            var count = Math.Min(Wire.MaxChunk, release.Size - offset);
            var chunk = (await remote.CallAsync(new() { Operation = ClientRelease.ReadOperation, Offset = offset, Count = count },
                token: token)).Response.Data;
            if (chunk?.Length != count) throw new InvalidDataException("Invalid update block.");
            hash.AppendData(chunk);
            offset += count;
            if (offset == release.Size && !CryptographicOperations.FixedTimeEquals(hash.GetHashAndReset(), release.Digest))
                throw new CryptographicException("Incorrect update digest.");
            await destination.WriteAsync(chunk, token);
        }
    }
}
