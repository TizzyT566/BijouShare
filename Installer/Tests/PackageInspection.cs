using System;
using System.ComponentModel;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

public static class PackageInspection
{
    public static void CheckWindowsEdition(Assembly setup, string edition)
    {
        bool win10 = String.Equals(edition, "win10", StringComparison.OrdinalIgnoreCase);
        if (!win10 && !String.Equals(edition, "win11", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Unknown installer edition.", nameof(edition));
        const BindingFlags flags = BindingFlags.NonPublic | BindingFlags.Static;
        var type = setup.GetType("BijouShare.Installer.WindowsEdition", true);
        var check = type.GetMethod("Check", flags);
        if (check.Invoke(null, new object[] { "/uninstall" }) != null)
            throw new InvalidOperationException("Removal must still be allowed after an OS upgrade.");

        var problem = type.GetMethod("Problem", flags);
        // Include Windows Server 2019, 2022 and 2025, both client boundaries,
        // x64 emulation on Arm, and systems missing either native provider.
        foreach (int build in new[] { 0, 17762, 17763, 19045, 20348, 21999, 22000, 22631, 26099, 26100, 26200 })
        foreach (ushort machine in new ushort[] { 0, 0x8664, 0xaa64 })
        foreach (string missing in new string[] { null, "SHA3-256", "ML-KEM" })
        {
            bool canProbe = !win10 && build >= 26100 && machine == 0x8664;
            Func<string, bool> provider = algorithm =>
            {
                if (!canProbe || (algorithm != "SHA3-256" && algorithm != "ML-KEM"))
                    throw new InvalidOperationException("Unexpected native provider check: " + algorithm);
                return algorithm != missing;
            };
            var message = (string)problem.Invoke(null, new object[] { build, machine, provider });
            bool supported = win10 ? machine == 0x8664 && build >= 17763 && build < 22000 : canProbe && missing == null;
            if (supported ? message != null : String.IsNullOrWhiteSpace(message))
                throw new InvalidOperationException("Unexpected " + edition + " compatibility decision on build " + build);
            if (!supported && machine == 0x8664 && !message.Contains(win10 ? "Windows 10" : "Windows 11"))
                throw new InvalidOperationException("Setup did not identify the intended Windows edition.");
        }
    }

    public static void CheckServerConfirmation(Assembly setup)
    {
        var type = setup.GetType("BijouShare.Installer.Setup", true);
        var method = type.GetMethod("ServerConfirmation", BindingFlags.Static | BindingFlags.NonPublic);
        foreach (var account in new string[] { null, @"PC\Administrator", @"PC\RenamedAdmin",
            @"NT AUTHORITY\LocalService", @"DOMAIN\ServerAccount$" })
        foreach (var operation in new string[] { null, "/repair", "/uninstall" })
        {
            string text = (string)method.Invoke(null, new object[] { operation, account });
            bool chooseAccount = operation == null;
            if ((text == null) != chooseAccount)
                throw new InvalidOperationException("Both new installations and upgrades must offer a service account choice.");
            if (chooseAccount) continue;
            if (operation == "/uninstall" ? !text.Contains("Remove") :
                account == null ? !text.Contains("Local Service") :
                !text.Contains(account) || !text.Contains("restart"))
                throw new InvalidOperationException("Server setup did not explain its service account choice.");
        }
        var finish = type.GetMethod("FinishAccountChange", BindingFlags.Static | BindingFlags.NonPublic);
        foreach (int code in new[] { 0, 3010, 1641, 1602, 1603, 1618, 1638 })
        {
            int calls = 0;
            Action<bool> change = start =>
            {
                if (start != (code == 0)) throw new InvalidOperationException("Unexpected service start during account change.");
                calls++;
            };
            finish.Invoke(null, new object[] { code, change });
            if (calls != (code == 0 || code == 3010 || code == 1641 ? 1 : 0))
                throw new InvalidOperationException("Wrong service account action after MSI exit " + code);
        }
        var accountType = setup.GetType("BijouShare.Installer.ServerInstallAccount", true);
        var localUser = accountType.GetMethod("LocalUser", BindingFlags.Static | BindingFlags.NonPublic);
        foreach (var prefix in new[] { "", @".\", Environment.MachineName + "\\" })
            if (!Equals("Test Admin", localUser.Invoke(null, new object[] { prefix + "Test Admin" })))
                throw new InvalidOperationException("A valid local administrator name was rejected.");
        foreach (var input in new[] { "", @".\", @"\\remote\Admin", @"domain\user", @"name@domain", "a/b" })
        {
            try
            {
                localUser.Invoke(null, new object[] { input });
                throw new InvalidOperationException("A malformed or nonlocal name was accepted.");
            }
            catch (TargetInvocationException error) when (error.InnerException is InvalidOperationException) { }
        }
    }

    public static void CheckConsoleOwner(Assembly setup, string role)
    {
        var type = setup.GetType("BijouShare.Installer.ServerConsoleOwner");
        if (role == "Client")
        {
            if (type != null) throw new InvalidOperationException("Client setup must not claim the server console.");
            return;
        }
        const BindingFlags flags = BindingFlags.NonPublic | BindingFlags.Static;
        var registry = setup.GetType("BijouShare.Shared.ConsoleOwnerRegistry", true);
        if (type == null || !Equals(registry.GetField("Product", flags).GetRawConstantValue(), "BijouShare") ||
            !Equals(registry.GetField("Server", flags).GetRawConstantValue(), "Server") ||
            !Equals(registry.GetField("ValueName", flags).GetRawConstantValue(), "ConsoleOwnerSid"))
            throw new InvalidOperationException("Missing server console owner binding.");
        var sddl = (string)registry.GetField("Protection", flags).GetRawConstantValue();
        var security = new RawSecurityDescriptor(sddl);
        var acl = security.DiscretionaryAcl;
        if (!security.Owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) || acl == null ||
            (security.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0 || acl.Count != 4)
            throw new InvalidOperationException("Console ownership must be protected from inherited writes.");
        foreach (CommonAce rule in acl)
        {
            bool privileged = rule.SecurityIdentifier.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                rule.SecurityIdentifier.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
            if (rule.AceType != AceType.AccessAllowed || rule.AccessMask != (privileged ? 0xf003f : 0x20019))
                throw new InvalidOperationException("Unexpected write access to the console owner key.");
        }
        var protection = registry.GetMethod("IsProtected", flags);
        foreach (var policy in new[] { sddl, sddl + "(A;;KW;;;BU)", sddl + "(A;ID;WD;;;AU)",
            sddl + "(A;;0x20;;;BU)", sddl.Replace("O:BA", "O:BU"), "O:BAG:BAD:NO_ACCESS_CONTROL" })
        {
            var descriptor = new RegistrySecurity();
            descriptor.SetSecurityDescriptorSddlForm(policy);
            if ((bool)protection.Invoke(null, new object[] { descriptor }) != (policy == sddl))
                throw new InvalidOperationException("Unsafe owner key accepted or protected key refused.");
        }

        // Execute the actual install/rollback policy with an in-memory registry.
        var bind = type.GetMethod("InstallOnce", flags);
        foreach (var initial in new string[] { null, "S-1-5-21-1-2-3-1000" })
        foreach (var result in new[] { 0, 1602, 1603, 1641, 3010 })
        {
            const string installing = "S-1-5-21-1-2-3-1001";
            string stored = initial;
            int prompts = 0, transactions = 0;
            Func<object> read = () => stored;
            Func<string> choose = () => { prompts++; return installing; };
            Action<string> write = sid => stored = sid;
            Action undo = () => stored = null;
            Func<int> run = () =>
            {
                if (stored != (initial ?? installing)) throw new InvalidOperationException("Wrong owner before service start.");
                transactions++;
                return result;
            };
            int code = (int)bind.Invoke(null, new object[] { read, choose, write, undo, run });
            bool success = result == 0 || result == 3010 || result == 1641;
            if (transactions != 1 || prompts != (initial == null ? 1 : 0) || code != result ||
                stored != (initial ?? (success ? installing : null)))
                throw new InvalidOperationException("Console owner changed unexpectedly during setup.");
        }
        using (var current = WindowsIdentity.GetCurrent())
            if (!Equals(type.GetMethod("Capture", flags).Invoke(null, new object[] { true }), current.User.Value))
                throw new InvalidOperationException("Unattended setup must use its own token.");
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibraryEx(string path, IntPtr file, uint flags);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr FindResourceW(IntPtr module, IntPtr name, IntPtr type);
    [DllImport("kernel32.dll")] private static extern uint SizeofResource(IntPtr module, IntPtr resource);
    [DllImport("kernel32.dll")] private static extern IntPtr LoadResource(IntPtr module, IntPtr resource);
    [DllImport("kernel32.dll")] private static extern IntPtr LockResource(IntPtr resource);
    [DllImport("kernel32.dll")] private static extern bool FreeLibrary(IntPtr module);

    public static void CheckUnattendedArguments(Assembly setup)
    {
        // Include help to exercise the real command parser without starting an MSI transaction.
        foreach (string mode in new[] { "/quiet", "/qn", "/passive" })
        foreach (string action in new[] { "", "/repair", "/uninstall" })
        {
            string[] args = action.Length == 0 ? new[] { mode, "/norestart", "/?" } : new[] { mode, action, "/norestart", "/?" };
            if (!Equals(setup.EntryPoint.Invoke(null, new object[] { args }), 0))
                throw new InvalidOperationException("Unattended setup rejected " + String.Join(" ", args));
        }
        if (!Equals(setup.EntryPoint.Invoke(null, new object[] { new[] { "/quiet", "/norestart", "/unknown" } }), 1639))
            throw new InvalidOperationException("Unattended setup accepted an unknown switch.");
    }

    public static string ReadManifest(string file)
    {
        var module = LoadLibraryEx(file, IntPtr.Zero, 0x02 | 0x20); // LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE
        if (module == IntPtr.Zero) throw new Win32Exception();
        try
        {
            var resource = FindResourceW(module, (IntPtr)1, (IntPtr)24); // RT_MANIFEST, application manifest
            if (resource == IntPtr.Zero) throw new Win32Exception();
            var bytes = new byte[SizeofResource(module, resource)];
            var data = LockResource(LoadResource(module, resource));
            if (data == IntPtr.Zero || bytes.Length == 0) throw new Win32Exception();
            Marshal.Copy(data, bytes, 0, bytes.Length);
            return Encoding.UTF8.GetString(bytes).Trim('\uFEFF', '\0');
        }
        finally { FreeLibrary(module); }
    }

    public static void CheckDokanFlow(Assembly setup)
    {
        var type = setup.GetType("BijouShare.Installer.DokanPrerequisite", true);
        var ensure = type.GetMethod("Ensure", BindingFlags.NonPublic | BindingFlags.Static);
        var verify = type.GetMethod("Verify", BindingFlags.NonPublic | BindingFlags.Static);
        using (var resource = setup.GetManifestResourceStream("BijouShare.Dokan.x64.msi"))
        {
            if (resource == null || resource.Length != 9269248) throw new InvalidOperationException("Missing Dokan installer.");
            verify.Invoke(null, new object[] { resource });
            resource.Position = 0;
            var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(resource));
            if (hash != "69FF8CB37BFEC3A75921C85FFD1C6370B50A9EC4ECEF2CF3A009D488DCBF5465")
                throw new InvalidOperationException("Unexpected Dokan distribution.");
        }
        try
        {
            using var modified = new MemoryStream(new byte[] { 1, 2, 3 });
            verify.Invoke(null, new object[] { modified });
            throw new InvalidOperationException("Corrupt Dokan package accepted.");
        }
        catch (TargetInvocationException e) when (e.InnerException is InvalidDataException) { }

        CheckFlow(ensure, "/uninstall", 1, 0, 0, false, 0, 0);
        CheckFlow(ensure, null, 0, 0, 0, false, 1, 0);
        CheckFlow(ensure, "/repair", 0, 0, 0, false, 1, 0);
        CheckFlow(ensure, null, 1, 0, 0, false, 2, 1);
        CheckFlow(ensure, "/repair", 1, 0, 0, false, 2, 1);
        CheckFlow(ensure, null, 2, 0, 1603, true, 2, 1);
        CheckFlow(ensure, null, 1, 3010, 3010, false, 2, 1);
        CheckFlow(ensure, null, 2, 3010, 3010, true, 2, 1);
        CheckFlow(ensure, null, 1, 1641, 1641, true, 1, 1);
        CheckFlow(ensure, null, 1, 1638, 0, false, 2, 1);
        CheckFlow(ensure, null, 2, 1638, 1638, true, 2, 1);
        CheckFlow(ensure, null, 2, 1618, 1618, true, 2, 1);
        CheckFlow(ensure, null, 1, 0, 1633, true, 1, 0, 0xaa64);
    }

    public static void CheckPostInstall(Assembly setup, string role)
    {
        var type = setup.GetType("BijouShare.Installer.Setup", true);
        var complete = type.GetMethod("AfterInstall", BindingFlags.Static | BindingFlags.NonPublic);
        if (complete == null) throw new InvalidOperationException("Missing post-install tray instructions.");

        foreach (var operation in new string[] { null, "/repair", "/uninstall" })
        foreach (var mode in new[] { "interactive", "/quiet", "/passive" })
        foreach (var exitCode in new[] { 0, 1602, 1603, 1618, 1641, 3010 })
        {
            int attempts = 0;
            Func<bool> ensureTray = () => { attempts++; return true; };
            string instructions = (string)complete.Invoke(null, new object[] { operation, mode == "/quiet", mode == "/passive", exitCode, ensureTray });
            bool interactiveInstall = operation == null && mode == "interactive";
            bool showInstructions = interactiveInstall && (exitCode == 0 || exitCode == 1641 || exitCode == 3010);
            bool verifyServerTray = role == "Server" && interactiveInstall && exitCode == 0;
            if (attempts != (verifyServerTray ? 1 : 0) || (instructions != null) != showInstructions)
                throw new InvalidOperationException(String.Format("{0} tray startup count {1} for {2}, {3}, exit {4}.",
                    role, attempts, operation ?? "install", mode, exitCode));
            if (showInstructions && (!instructions.Contains("Click the BijouShare " + role + " tray icon") ||
                !instructions.Contains("web UI") || !instructions.Contains("Show hidden icons") ||
                (exitCode != 0 && !instructions.Contains("Restart Windows"))))
                throw new InvalidOperationException("Missing setup completion guidance for " + role + ".");
        }

        var startup = setup.GetType("BijouShare.Installer.ServerTrayStartup");
        if (role == "Client")
        {
            if (startup != null) throw new InvalidOperationException("Client setup contains the server tray startup helper.");
            return;
        }
        int unavailableChecks = 0;
        Func<bool> unavailable = () => { unavailableChecks++; return false; };
        string recovery = (string)complete.Invoke(null, new object[] { null, false, false, 0, unavailable });
        if (unavailableChecks != 1 || recovery == null ||
            !recovery.Contains("Setup could not confirm a tray icon in this Windows session.") ||
            !recovery.Contains("Start > BijouShare > BijouShare Server") ||
            recovery.IndexOf("Click the BijouShare Server tray icon", StringComparison.OrdinalIgnoreCase) >= 0)
            throw new InvalidOperationException("Server setup omitted Start menu recovery for an unconfirmed icon.");
        var method = startup == null ? null : startup.GetMethod("Ensure", BindingFlags.Static | BindingFlags.NonPublic);
        if (method == null) throw new InvalidOperationException("Missing server tray registration check.");
        var ensure = (Func<Func<bool>, Func<bool>, Action, bool>)Delegate.CreateDelegate(
            typeof(Func<Func<bool>, Func<bool>, Action, bool>), method);
        int initialChecks = 0, activeStarts = 0, activeWaits = 0;
        if (!ensure(() => { initialChecks++; return true; },
                () => { activeStarts++; return true; }, () => { activeWaits++; }) ||
            initialChecks != 1 || activeStarts != 0 || activeWaits != 0)
            throw new InvalidOperationException("Setup did not recognize an already active server tray icon.");

        foreach (string launchResult in new[] { "started", "failed", "denied" })
        foreach (bool appears in new[] { true, false })
            CheckTrayRegistration(ensure, launchResult, appears);
    }

    private static void CheckTrayRegistration(Func<Func<bool>, Func<bool>, Action, bool> ensure, string launchResult, bool appears)
    {
        int queries = 0, launches = 0, waits = 0;
        Func<bool> registered = () =>
        {
            if (++queries > 128) throw new InvalidOperationException("Server tray registration polling exceeded its bound.");
            // A tray can register asynchronously, even when a second launch failed during a restart.
            return appears && waits >= 2;
        };
        Func<bool> launch = () =>
        {
            if (queries == 0 || ++launches != 1)
                throw new InvalidOperationException("Setup must check registration before its single desktop launch.");
            if (launchResult == "denied") throw new UnauthorizedAccessException("Test desktop access denial.");
            return launchResult == "started";
        };
        bool result = ensure(registered, launch, () =>
        {
            if (++waits > 128) throw new InvalidOperationException("Setup kept waiting for a missing icon.");
        });
        if (result != appears || launches != 1 || queries < 2 || waits < 2 || (appears && waits != 2))
            throw new InvalidOperationException("Server tray readiness did not match observed registration after desktop launch " + launchResult + ".");
    }

    private static void CheckFlow(MethodInfo ensure, string operation, int failures, int installerCode,
        int expectedCode, bool blocked, int expectedChecks, int expectedInstalls, ushort native = 0x8664)
    {
        int checks = 0, installs = 0;
        Func<string> check = () => checks++ < failures ? "Missing Dokan." : null;
        Func<int> install = () => { installs++; return installerCode; };
        Func<ushort> machine = () => native;
        object[] args = { operation, machine, check, install, null };
        int code = (int)ensure.Invoke(null, args);
        if (code != expectedCode || checks != expectedChecks || installs != expectedInstalls ||
            !string.IsNullOrWhiteSpace((string)args[4]) != blocked)
            throw new InvalidOperationException("Unexpected Dokan prerequisite result for " + operation + " with exit code " + installerCode);
    }

    public static void CheckStorageDiagnostics(Assembly setup, string role)
    {
        var type = setup.GetType("BijouShare.Installer.StorageFailure");
        if (role == "Client")
        {
            if (type != null) throw new InvalidOperationException("Client setup contains server storage diagnostics.");
            return;
        }
        var describe = type.GetMethod("Describe", BindingFlags.Static | BindingFlags.NonPublic);
        var start = DateTime.UtcNow.AddMinutes(-1);
        var end = DateTime.UtcNow;
        foreach (var operation in new string[] { null, "/repair" })
        foreach (var eventId in new int?[] { null, 4201, 4202, 4203, 4204, 8192 })
        {
            int reads = 0;
            Func<DateTime, DateTime, int?> lookup = (from, until) =>
            {
                if (from != start || until != end) throw new InvalidOperationException("Incorrect MSI event interval.");
                reads++;
                return eventId;
            };
            var detail = (string)describe.Invoke(null, new object[] { operation, 1603, start, end, lookup });
            var known = eventId >= 4201 && eventId <= 4204;
            if (reads != 1 || (known ? detail == null || !detail.Contains("BijouShare.Server event " + eventId) : detail != null))
                throw new InvalidOperationException("Unexpected server storage failure explanation for " + eventId);
        }
        Func<DateTime, DateTime, int?> unexpected = (from, until) => { throw new InvalidOperationException("Unrelated failure queried the Application log."); };
        foreach (var code in new[] { 0, 1602, 1618, 3010 })
            if (describe.Invoke(null, new object[] { null, code, start, end, unexpected }) != null)
                throw new InvalidOperationException("Storage diagnostics must apply only to failed installation or repair.");
        if (describe.Invoke(null, new object[] { "/uninstall", 1603, start, end, unexpected }) != null)
            throw new InvalidOperationException("Uninstall should retain its MSI details.");
        Func<DateTime, DateTime, int?> denied = (from, until) => { throw new UnauthorizedAccessException(); };
        if (describe.Invoke(null, new object[] { null, 1603, start, end, denied }) != null)
            throw new InvalidOperationException("An unavailable Application log must retain the ordinary MSI details.");
    }
}
