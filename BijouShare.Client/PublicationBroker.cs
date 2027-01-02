using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Xml.Linq;
using Microsoft.Win32;

namespace BijouShare.Client;

// Only the installed service can start the publisher for an enrolled Windows
// account. It stores the SID and an opaque task ID. The files, server links
// and identity material never cross this pipe or enter the service registry.
internal sealed class PublicationBroker(ILogger<PublicationBroker> logger, ClientUpdateService updates) : BackgroundService
{
    private const string RegistryPath = @"SOFTWARE\BijouShare\Client\Publications";
    private static readonly Lock Gate = new();
    private static string PipeName(int servicePid) => $"BijouShare.Client.Publish.v1.{servicePid}";

    internal static async Task<bool> SetEnabledAsync(bool enabled, CancellationToken token)
    {
        if (!MountAliasPipe.IsInstalledClient) return false;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(12));
            using var pipe = await ElevatedDriveRestoreService.OpenVerifiedPipeAsync(PipeName, timeout.Token);
            await pipe.WriteAsync(new[] { enabled ? (byte)1 : (byte)0 }, timeout.Token);
            var reply = new byte[1];
            await pipe.ReadExactlyAsync(reply, timeout.Token);
            return reply[0] == 1;
        }
        catch (Exception e) when (!token.IsCancellationRequested && Expected(e)) { return false; }
    }

    private static bool Expected(Exception e) => e is IOException or UnauthorizedAccessException or SecurityException or
        Win32Exception or OperationCanceledException or InvalidOperationException or ArgumentException or
        COMException or NotSupportedException or TypeLoadException or System.Xml.XmlException or
        Microsoft.CSharp.RuntimeBinder.RuntimeBinderException or System.Reflection.TargetInvocationException;

    protected override async Task ExecuteAsync(CancellationToken stop)
    {
        using var current = Process.GetCurrentProcess();
        using var identity = WindowsIdentity.GetCurrent();
        if (current.SessionId != 0 || !identity.IsSystem || !MountAliasPipe.IsInstalledClient) return;
        await updates.Ready.WaitAsync(stop);

        var requests = new HashSet<Task>();
        var reconcile = Task.Run(() => MonitorAsync(stop), CancellationToken.None);
        try
        {
            while (!stop.IsCancellationRequested)
            {
                requests.RemoveWhere(t => t.IsCompleted);
                if (requests.Count >= 32) { await Task.WhenAny(requests).WaitAsync(stop); continue; }
                NamedPipeServerStream? pipe = null;
                try
                {
                    pipe = ElevatedDriveRestoreService.CreatePipe(PipeName(Environment.ProcessId));
                    await pipe.WaitForConnectionAsync(stop);
                    var connected = pipe;
                    requests.Add(Task.Run(() => ServeAsync(connected, stop), CancellationToken.None));
                    pipe = null;
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    logger.LogDebug(e, "The publishing pipe is unavailable.");
                    await Task.Delay(1000, stop);
                }
                finally { pipe?.Dispose(); }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally
        {
            try { await Task.WhenAll(requests.Append(reconcile)); }
            finally { Reconcile(stopping: true, purge: false, logger); }
        }
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken stop)
    {
        using var connection = pipe;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            var command = new byte[1];
            await pipe.ReadExactlyAsync(command, deadline.Token);
            if (command[0] > 1 || !ElevatedDriveRestoreService.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out int pid)
                || pid <= 0) return;
            using var worker = Process.GetProcessById(pid);
            if (!ElevatedDriveRestoreService.IsInstalledWorker(worker.SafeHandle) || worker.SessionId == 0) return;
            SecurityIdentifier? owner = null;
            pipe.RunAsClient(() =>
            {
                using var peer = WindowsIdentity.GetCurrent(ifImpersonating: true);
                if (peer is { IsSystem: false, ImpersonationLevel: TokenImpersonationLevel.Identification })
                    owner = peer.User;
            });
            if (owner == null || !UserAccount(owner)) return;
            bool ok;
            lock (Gate)
            {
                deadline.Token.ThrowIfCancellationRequested();
                if (worker.HasExited || !UserSessionLauncher.IsLaunchedWorker(worker.SessionId, pid, owner)) return;
                ok = Configure(owner, command[0] == 1);
            }
            await pipe.WriteAsync(new[] { ok ? (byte)1 : (byte)0 }, stop);
        }
        catch (Exception e) when (Expected(e))
        {
            if (e is not (IOException or OperationCanceledException))
                logger.LogWarning("Background publication request failed ({Error:X8}).", e.HResult);
        }
    }

    private static bool UserAccount(SecurityIdentifier owner) =>
        owner.IsAccountSid() || owner.Value.StartsWith("S-1-12-1-", StringComparison.Ordinal);

    internal static bool TryVerifyPublisher(string ownerSid, out int servicePid)
    {
        servicePid = 0;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            using var process = Process.GetCurrentProcess();
            var principal = new WindowsPrincipal(identity);
            if (!MountAliasPipe.IsInstalledClient || process.SessionId != 0 || identity.IsSystem ||
                identity.User is not { } owner || owner.Value != ownerSid || !UserAccount(owner) ||
                !principal.IsInRole(new SecurityIdentifier(WellKnownSidType.BatchSid, null)) ||
                principal.IsInRole(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null)) ||
                principal.IsInRole(WindowsBuiltInRole.Administrator)) return false;
            servicePid = ElevatedDriveRestoreService.ServiceProcessId();
            return servicePid > 0;
        }
        catch (Exception e) when (Expected(e)) { return false; }
    }

    private async Task MonitorAsync(CancellationToken stop)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        try
        {
            do { if (!stop.IsCancellationRequested) Reconcile(stopping: false, purge: false, logger); }
            while (await timer.WaitForNextTickAsync(stop));
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }

    internal static void Purge()
    {
        using var caller = WindowsIdentity.GetCurrent();
        if (caller.IsSystem && MountAliasPipe.IsInstalledClient)
            Reconcile(stopping: true, purge: true, logger: null);
    }

    private static RegistryKey? Records(bool create)
    {
        if (!create) return Registry.LocalMachine.OpenSubKey(RegistryPath, writable: true);
        var security = new RegistrySecurity();
        security.SetSecurityDescriptorSddlForm("O:SYG:SYD:P(A;;KA;;;SY)(A;;KA;;;BA)");
        return Registry.LocalMachine.CreateSubKey(RegistryPath, RegistryKeyPermissionCheck.ReadWriteSubTree,
            RegistryOptions.None, security);
    }

    // S4U has no logon password, so it cannot rely on current-user DPAPI.
    // A machine-protected snapshot alone must be useless to another account,
    // even if that account obtains a copy of the snapshot file.
    internal static byte[]? GetEntropy(SecurityIdentifier owner)
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (!MountAliasPipe.IsInstalledClient || identity.User != owner || !UserAccount(owner)) return null;
            using var key = Registry.LocalMachine.OpenSubKey(RegistryPath + @"\" + owner.Value);
            return ReadEntropy(key);
        }
        catch (Exception e) when (Expected(e)) { return null; }
    }

    private static byte[]? ReadEntropy(RegistryKey? key)
    {
        if (key == null || key.GetValue("Entropy", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not byte[] data)
            return null;
        if (data.Length == 32 && key.GetValueKind("Entropy") == RegistryValueKind.Binary) return data;
        CryptographicOperations.ZeroMemory(data);
        return null;
    }

    internal static bool HasEntropy(RegistryKey? key)
    {
        if (ReadEntropy(key) is not { } data) return false;
        CryptographicOperations.ZeroMemory(data);
        return true;
    }

    private static void Provision(RegistryKey records, SecurityIdentifier owner)
    {
        var security = new RegistrySecurity();
        security.SetSecurityDescriptorSddlForm($"O:SYG:SYD:P(A;;KA;;;SY)(A;;KR;;;BA)(A;;KR;;;{owner.Value})");
        using var key = records.CreateSubKey(owner.Value, RegistryKeyPermissionCheck.ReadWriteSubTree,
            RegistryOptions.None, security);
        if (HasEntropy(key)) return;
        var entropy = RandomNumberGenerator.GetBytes(32);
        try { key.SetValue("Entropy", entropy, RegistryValueKind.Binary); }
        finally { CryptographicOperations.ZeroMemory(entropy); }
    }

    private static bool Configure(SecurityIdentifier owner, bool enabled)
    {
        using var records = Records(enabled);
        if (records == null) return !enabled;
        var value = records.GetValue(owner.Value) as string;
        if (value == null && !enabled) return true;
        if (!Guid.TryParseExact(value?.TrimStart('-'), "N", out var id))
        {
            if (value != null) return false;
            id = Guid.NewGuid();
        }
        // Commit disable before touching the scheduler. If Windows is shutting
        // down, the next service start will retry deletion instead of launching.
        string next = (enabled ? "" : "-") + id.ToString("N");
        if (value != next) records.SetValue(owner.Value, next, RegistryValueKind.String);
        if (enabled) Provision(records, owner);
        else records.DeleteSubKey(owner.Value, throwOnMissingSubKey: false);
        bool ok = Apply(owner, id, run: enabled, remove: !enabled);
        if (!enabled && ok) records.DeleteValue(owner.Value, throwOnMissingValue: false);
        return ok;
    }

    private static void Reconcile(bool stopping, bool purge, ILogger? logger)
    {
        lock (Gate)
        {
            try
            {
                using var records = Records(create: false);
                if (records == null) return;
                foreach (var name in records.GetValueNames())
                {
                    try
                    {
                        var owner = new SecurityIdentifier(name);
                        if (!UserAccount(owner) || owner.Value != name || records.GetValue(name) is not string value ||
                            !Guid.TryParseExact(value.TrimStart('-'), "N", out var id)) continue;
                        bool remove = purge || value.StartsWith('-');
                        if (purge && !value.StartsWith('-')) records.SetValue(name, "-" + value);
                        bool run = !stopping && !remove;
                        if (remove) records.DeleteSubKey(name, throwOnMissingSubKey: false);
                        else if (run)
                        {
                            // Only the signed-in owner can reseal the profile against a new key.
                            // Stop an existing worker and wait for an authenticated enable request
                            // if the secret disappeared or was damaged.
                            using var key = records.OpenSubKey(name);
                            run = HasEntropy(key);
                        }
                        if (Apply(owner, id, run, remove))
                        {
                            if (remove) records.DeleteValue(name, throwOnMissingValue: false);
                        }
                        else logger?.LogWarning("Background publishing did not reach the requested state for {Account}.", name);
                    }
                    catch (Exception e) when (Expected(e))
                    {
                        logger?.LogWarning("Could not manage background publishing for {Account} ({Error:X8}).", name, e.HResult);
                    }
                }
                if (purge && records.ValueCount == 0) Registry.LocalMachine.DeleteSubKey(RegistryPath, false);
            }
            catch (Exception e) when (Expected(e))
            {
                logger?.LogWarning("Could not open the background publishing registrations ({Error:X8}).", e.HResult);
            }
        }
    }

    // Task Scheduler handles passwordless, noninteractive logon. There are no
    // triggers, credential prompts, privilege changes or caller-supplied actions.
    // Only the installed service starts the task and monitors its lifetime.
    private static string Arguments(SecurityIdentifier owner) => "--publish-shares " + owner.Value;
    private const string TaskAcl = "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)";
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
    private static readonly Guid Scheduler = new("0F87369F-A4E5-4CFC-BD3E-73E6154572DD");

    internal static string Definition(SecurityIdentifier owner)
    {
        if (!UserAccount(owner)) throw new ArgumentException("Expected a Windows user account.");
        return new XElement(Ns + "Task", new XAttribute("version", "1.2"),
            new XElement(Ns + "RegistrationInfo",
                new XElement(Ns + "Description", "Publishes this account's selected BijouShare shares while the client service is running.")),
            new XElement(Ns + "Principals",
                new XElement(Ns + "Principal", new XAttribute("id", "Publisher"),
                    new XElement(Ns + "UserId", owner.Value),
                    new XElement(Ns + "LogonType", "S4U"),
                    new XElement(Ns + "RunLevel", "LeastPrivilege"))),
            new XElement(Ns + "Settings",
                new XElement(Ns + "MultipleInstancesPolicy", "IgnoreNew"),
                new XElement(Ns + "DisallowStartIfOnBatteries", false),
                new XElement(Ns + "StopIfGoingOnBatteries", false),
                new XElement(Ns + "ExecutionTimeLimit", "PT0S")),
            new XElement(Ns + "Actions", new XAttribute("Context", "Publisher"),
                new XElement(Ns + "Exec",
                    new XElement(Ns + "Command", MountAliasPipe.InstalledClient),
                    new XElement(Ns + "Arguments", Arguments(owner)),
                    new XElement(Ns + "WorkingDirectory", Path.GetDirectoryName(MountAliasPipe.InstalledClient)))))
            .ToString(SaveOptions.DisableFormatting);
    }

    internal static bool Matches(string xml, SecurityIdentifier owner)
    {
        var task = XElement.Parse(xml);
        var principal = task.Element(Ns + "Principals")?.Elements().SingleOrDefault();
        var action = task.Element(Ns + "Actions")?.Elements().SingleOrDefault();
        return UserAccount(owner) && task.Name == Ns + "Task" && task.Element(Ns + "Triggers")?.HasElements != true &&
            principal?.Name == Ns + "Principal" && principal.Element(Ns + "UserId")?.Value == owner.Value &&
            principal.Element(Ns + "LogonType")?.Value == "S4U" &&
            (principal.Element(Ns + "RunLevel")?.Value ?? "LeastPrivilege") == "LeastPrivilege" &&
            principal.Element(Ns + "RequiredPrivileges") == null && action?.Name == Ns + "Exec" &&
            action.Element(Ns + "Command")?.Value == MountAliasPipe.InstalledClient &&
            action.Element(Ns + "WorkingDirectory")?.Value == Path.GetDirectoryName(MountAliasPipe.InstalledClient) &&
            action.Element(Ns + "Arguments")?.Value == Arguments(owner);
    }

    private static bool Apply(SecurityIdentifier owner, Guid id, bool run, bool remove)
    {
        dynamic? scheduler = null, root = null;
        try
        {
            scheduler = Activator.CreateInstance(Type.GetTypeFromCLSID(Scheduler, throwOnError: true)!)!;
            scheduler.Connect();
            root = scheduler.GetFolder(@"\");
            return ManageTask((object)root, owner, id, run, remove);
        }
        finally
        {
            Release(root);
            Release(scheduler);
        }
    }

    // Separated from COM activation so scheduling and cleanup can be exercised
    // with a fake folder without registering any tasks on the test machine.
    internal static bool ManageTask(object folder, SecurityIdentifier owner, Guid id, bool run, bool remove)
    {
        if (!UserAccount(owner) || id == Guid.Empty || run && remove) return false;
        string name = "BijouShare Publisher " + id.ToString("N");
        dynamic root = folder;
        dynamic? task = null, instance = null;
        try
        {
            try { task = root.GetTask(name); }
            catch (Exception e) when (e.HResult is unchecked((int)0x80070002) or unchecked((int)0x80070003))
            {
                if (!run) return true;
                const int createOnly = 2, noPrincipalAce = 16, s4u = 2;
                task = root.RegisterTask(name, Definition(owner), createOnly | noPrincipalAce, owner.Value, null, s4u, TaskAcl);
            }
            // Never execute, stop or delete an unrelated or modified task.
            if (!Matches((string)task.Xml, owner)) return false;
            if (run)
            {
                if ((int)task.State is 2 or 4) return true; // queued or running
                if (!(bool)task.Enabled) return false;
                instance = task.Run(null);
                return instance is not null && (int)instance.State is 2 or 4;
            }
            if ((int)task.State is 2 or 4)
            {
                task.Stop(0);
                for (int i = 0; i < 40 && (int)task.State is 2 or 4; i++) Thread.Sleep(50);
                if ((int)task.State is 2 or 4) return false;
            }
            if (remove) root.DeleteTask(name, 0);
            return true;
        }
        finally
        {
            Release(instance);
            Release(task);
        }
    }

    private static void Release(object? instance)
    {
        if (instance != null && Marshal.IsComObject(instance)) Marshal.ReleaseComObject(instance);
    }
}
