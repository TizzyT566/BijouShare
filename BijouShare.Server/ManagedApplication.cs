using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace BijouShare.Server;

internal sealed record ApplicationSettings(string Name, string Executable, string Hash, string Arguments,
    string? RelaunchArguments, string ExitPolicy, bool EnforceSingle)
{
    internal ApplicationSettings Validate()
    {
        if (string.IsNullOrWhiteSpace(Name) || Name.Length > 100 || Name != Name.Trim() || Name.Any(char.IsControl))
            throw new ArgumentException("Enter an application name with 1 to 100 characters.");
        if (Hash is not { Length: 64 } || !Hash.All(char.IsAsciiHexDigit))
            throw new ArgumentException("Review the executable’s SHA3-256 hash first.");
        if (Arguments == null || Arguments.Length > 4096 || Arguments.Any(char.IsControl) ||
            RelaunchArguments?.Length > 4096 || RelaunchArguments?.Any(char.IsControl) == true)
            throw new ArgumentException("Arguments must be a single line of up to 4,096 characters.");
        if (ExitPolicy is not ("stop" or "startup" or "always" or "failure"))
            throw new ArgumentException("Choose what to do when the application exits.");
        return this with { Executable = Normalize(Executable), Hash = Hash.ToLowerInvariant() };
    }

    internal static string Normalize(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length > 2048 || path.Any(char.IsControl) || path.Contains('"') ||
            !Path.IsPathFullyQualified(path) || path.Length < 4 || !char.IsAsciiLetter(path[0]) || path[1..3] != @":\" ||
            path.IndexOf(':', 2) >= 0 || !Path.GetExtension(path).Equals(".exe", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException(@"Enter the full local path to an .exe file, such as D:\Apps\Example\Server.exe.");
        path = Path.GetFullPath(path);
        if (new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed ||
            path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\", StringComparison.OrdinalIgnoreCase) ||
            path.Equals(Environment.ProcessPath, StringComparison.OrdinalIgnoreCase) ||
            Path.GetFileName(path).StartsWith("BijouShare.", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Choose a local application outside Windows and BijouShare.");
        return path;
    }

    internal bool Retry(int code) => ExitPolicy == "always" || ExitPolicy == "failure" && code != 0;
}

// Keep the directory chain and read-only image open between measuring the
// executable and CreateProcess. Deny write/delete sharing and all link aliases.
internal sealed class ApplicationImage : IDisposable
{
    private readonly ExportPathGuard guard;
    private readonly FileStream stream;
    internal string Hash { get; }

    internal ApplicationImage(string executable)
    {
        var path = ApplicationSettings.Normalize(executable);
        // Pin the leaf as well so a rename cannot substitute a reparse point
        // between the no-follow inspection and opening the read stream.
        guard = ExportPathGuard.Acquire(path, pinDirectory: true);
        try
        {
            if (!guard.Exists || guard.Directory) throw new ArgumentException("The executable does not exist.");
            stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.SequentialScan);
            ExportPathGuard.Verify(stream.SafeFileHandle, path, guard.Key);
            Hash = Convert.ToHexStringLower(SHA3_256.HashData(stream));
        }
        catch
        {
            stream?.Dispose();
            guard.Dispose();
            throw;
        }
    }

    internal void Verify(ApplicationSettings settings)
    {
        if (Hash != settings.Hash)
            throw new InvalidDataException("Executable changed. Review the new hash in Edit before starting it.");
    }

    public void Dispose()
    {
        stream.Dispose();
        guard.Dispose();
    }
}

internal readonly record struct DuplicateStatus(int Found, int Stopped);
internal interface IManagedProcess : IDisposable
{
    int Id { get; }
    int? ExitCode { get; }
    void Stop();
}

internal sealed class ManagedProcess(Process process) : IManagedProcess
{
    public int Id => process.Id;
    public int? ExitCode => process.HasExited ? process.ExitCode : null;
    public void Dispose() => process.Dispose();

    internal static IManagedProcess Launch(ApplicationSettings settings, string arguments)
    {
        // This is always a pinned application, never a shell command or file association.
        var start = new ProcessStartInfo
        {
            FileName = settings.Executable,
            Arguments = arguments,
            WorkingDirectory = Path.GetDirectoryName(settings.Executable)!,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        return new ManagedProcess(Process.Start(start) ?? throw new IOException("Windows did not start the application."));
    }

    public void Stop()
    {
        try
        {
            if (process.HasExited) return;
            if (process.CloseMainWindow() && process.WaitForExit(1500)) return;
            process.Kill();
            if (!process.WaitForExit(3000)) throw new IOException("Windows is still stopping the application.");
        }
        catch (InvalidOperationException) when (process.HasExited) { }
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsProcessCritical(SafeProcessHandle process, out bool critical);

    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags,
        [Out] char[] buffer, ref int length);

    private static bool SameAccount(SafeProcessHandle handle)
    {
        if (!OpenProcessToken(handle, 8 /* TOKEN_QUERY */, out var token)) return false;
        using (token)
        using (var candidate = new WindowsIdentity(token.DangerousGetHandle()))
        using (var owner = WindowsIdentity.GetCurrent())
            return owner.User != null && owner.User == candidate.User && !candidate.IsSystem &&
                !candidate.User!.IsWellKnown(WellKnownSidType.LocalServiceSid) &&
                !candidate.User.IsWellKnown(WellKnownSidType.NetworkServiceSid);
    }

    internal static DuplicateStatus Scan(ApplicationSettings settings, int? ownedId, bool imageVerified)
    {
        int found = 0, stopped = 0;
        var name = Path.GetFileNameWithoutExtension(settings.Executable);
        foreach (var candidate in Process.GetProcessesByName(name))
        {
            using (candidate)
            {
                try
                {
                    if (candidate.Id == ownedId || candidate.Id == Environment.ProcessId || candidate.HasExited) continue;
                    // Keep the queried process handle for the termination as well. A
                    // process name or a recycled PID can never authorize termination.
                    var handle = candidate.SafeHandle;
                    char[] path = new char[2049];
                    int length = path.Length;
                    if (!QueryFullProcessImageName(handle, 0, path, ref length) ||
                        !path.AsSpan(0, length).Equals(settings.Executable, StringComparison.OrdinalIgnoreCase)) continue;
                    found++;
                    // No other services, critical processes or other Windows users.
                    if (!settings.EnforceSingle || candidate.SessionId == 0 ||
                        !IsProcessCritical(handle, out var critical) || critical || !SameAccount(handle)) continue;
                    if (!imageVerified)
                    {
                        using var image = new ApplicationImage(settings.Executable);
                        image.Verify(settings);
                        candidate.Kill();
                    }
                    else candidate.Kill();
                    stopped++;
                }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or
                    IOException or UnauthorizedAccessException or InvalidDataException or ArgumentException)
                {
                    // The process exited, was inaccessible or changed. Leave it alone.
                }
            }
        }
        return new(found - stopped, stopped);
    }
}
