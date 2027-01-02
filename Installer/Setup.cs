using System;
using System.Diagnostics;
#if SERVER
using System.Diagnostics.Eventing.Reader;
#endif
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Windows.Forms;
using Microsoft.Win32;

namespace BijouShare.Installer
{
    internal static class Setup
    {
#if CLIENT && SERVER
#error Define exactly one installer role.
#elif CLIENT
        private const string Role = "Client";
#elif SERVER
        private const string Role = "Server";
#else
#error Define CLIENT or SERVER.
#endif
        private const string Product = "BijouShare " + Role;
        private const string Caption = Product + " Setup";

        [STAThread]
        private static int Main(string[] args)
        {
            bool quiet = false, passive = false, help = false, invalid = false;
            string operation = null;
            foreach (string argument in args)
            {
                switch (argument.ToLowerInvariant())
                {
                    case "/quiet": case "/qn": quiet = true; break;
                    case "/passive": passive = true; break;
                    case "/norestart": break; // All installations already pass /norestart to Windows Installer.
                    case "/?": case "/help": case "--help": help = true; break;
#if SERVER
                    case "/serviceaccount":
#endif
                    case "/repair": case "/uninstall":
                        if (operation != null) invalid = true;
                        operation = argument.ToLowerInvariant();
                        break;
                    default: invalid = true; break;
                }
            }
            bool unattended = quiet || passive;
#if SERVER
            if (operation == "/serviceaccount" && unattended) invalid = true;
#endif
            if (invalid || help)
            {
                if (!unattended) Show("Run setup to install " + Product +
                    ". Use /repair to repair it or /uninstall to remove it. Use /quiet (or /qn) for silent setup, or /passive for unattended setup with progress. " +
#if SERVER
                    "Choose the service account during interactive upgrades. Unattended upgrades and repairs keep the existing account. Use /serviceaccount to enter local administrator credentials and restart the service. " +
#else
                    "Setup includes the x64 Dokan driver and runtime. Removing BijouShare leaves Dokan installed. " +
#endif
                    "Setup always uses /norestart. Run unattended commands from an elevated terminal.", MessageBoxIcon.Information);
                return invalid ? 1639 : 0;
            }
#if SERVER
            FileStream serverOperation = null;
            var initial = new ServerInitialSetup();
#endif
            try
            {
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    if (!Environment.Is64BitProcess || !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                    {
                        if (!unattended) Show("Run the 64-bit setup as a Windows administrator.", MessageBoxIcon.Error);
                        return 1603;
                    }
                }
                // Check before asking for credentials, staging files or installing Dokan.
                string platformIssue = WindowsEdition.Check(operation);
                if (platformIssue != null)
                {
                    if (unattended) Console.Error.WriteLine(platformIssue);
                    else Show(platformIssue, MessageBoxIcon.Error);
                    return 1633; // ERROR_INSTALL_PLATFORM_UNSUPPORTED
                }
#if SERVER
                // Serialize credential validation, its temporary logon right, and service
                // changes across sessions, including the interval before MSI takes its lock.
                try
                {
                    serverOperation = new FileStream(Path.Combine(ProtectedProgramFiles(), ".BijouShare-ServerSetup.lock"),
                        FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose);
                }
                catch (IOException error)
                {
                    int reason = error.HResult & 0xffff;
                    if (reason != 32 && reason != 33) throw;
                    if (!unattended) Show("Another BijouShare Server setup is running. Wait for it to finish, then try again.", MessageBoxIcon.Information);
                    return 1618;
                }
                if (operation == "/serviceaccount") return ServerAccountMaintenance.Run();
                if (ServerInitialSetup.Needed(operation, unattended, ServerInitialSetup.HasConfiguration) && !initial.Prompt())
                    return 1602;
                ServerInstallAccount account = null;
                string existing = null;
#endif
                if (!unattended)
                {
#if SERVER
                    if (operation != "/uninstall") existing = ServerAccountMaintenance.InstalledAccount();
                    string confirmation = ServerConfirmation(operation, existing);
                    if (confirmation == null && !ServerInstallAccount.Prompt(out account, existing)) return 1602;
#else
                    string action = operation == "/uninstall" ? "Remove" : operation == "/repair" ? "Repair" : "Install";
                    string confirmation = action + " " + Product + " for this computer?";
                    confirmation += operation == "/uninstall"
                        ? "\r\n\r\nDokan will remain installed for other applications."
                        : "\r\n\r\nSetup installs the bundled Dokan 2.3.1 x64 driver and runtime if needed. " +
                          "Compatible installations are kept.\r\n\r\nDokan uses the GNU LGPL v3. " +
                          "Source and licenses are included in ThirdParty\\Dokan in the client folder.";
#endif
                    if (confirmation != null && MessageBox.Show(confirmation, Caption, MessageBoxButtons.OKCancel,
                            MessageBoxIcon.Question) != DialogResult.OK) return 1602;
                }
#if SERVER
                DateTime installStart = DateTime.UtcNow;
                int code;
                using (account)
                {
                    bool changeLogon = existing != null && account != null;
                    Func<string, int> installWithAccount = null;
                    if (initial.Id != null || changeLogon || (account != null && !account.IsLocalService))
                        installWithAccount = package => InstallWithAccount(package, account, changeLogon, initial.Id);
                    code = ServerConsoleOwner.Install(operation, unattended,
                        () => RunPackage(operation, quiet, passive, installWithAccount));
                    if (changeLogon)
                        FinishAccountChange(code, start => ServerAccountMaintenance.Apply(account, start));
                    else if (account != null && (code == 0 || code == 3010 || code == 1641)) account.KeepLogonRight();
                }
#else
                string issue;
                int prerequisite = DokanPrerequisite.Ensure(operation, WindowsEdition.NativeMachine,
                    DokanPrerequisite.Problem, () => RunPackage(null, true, false, null,
                        "BijouShare.Dokan.x64.msi", DokanPrerequisite.Verify), out issue);
                if (issue != null)
                {
                    if (!unattended) Show(issue, prerequisite == 3010 || prerequisite == 1641
                        ? MessageBoxIcon.Information : MessageBoxIcon.Error);
                    return prerequisite;
                }
                int code = RunPackage(operation, quiet, passive, null);
                if (code == 0 && prerequisite == 3010) code = 3010;
#endif
#if SERVER
                Func<bool> ensureTray = ServerTrayStartup.EnsureInstalled;
#else
                Func<bool> ensureTray = null;
#endif
                string instructions = AfterInstall(operation, quiet, passive, code, ensureTray);
                if (instructions != null) Show(instructions, MessageBoxIcon.Information);
                else if (!unattended && code != 1602)
                {
                    string result = operation == "/uninstall" ? "removed" : operation == "/repair" ? "repaired" : "installed";
                    if (code == 0 || code == 3010 || code == 1641)
                        Show(Product + " was " + result + "." + (code == 0 ? "" : "\r\nRestart Windows to finish setup."), MessageBoxIcon.Information);
                    else
                    {
                        string reason = new System.ComponentModel.Win32Exception(code).Message;
#if SERVER
                        reason = StorageFailure.Describe(operation, code, installStart, DateTime.UtcNow, StorageFailure.ReadEvent) ?? reason;
                        if (operation != "/uninstall" && code == 1603)
                            reason += "\r\nIf Windows reports a service logon failure, check the Log On tab in Services or run setup with /serviceaccount to enter local administrator credentials.";
#endif
                        Show("Windows Installer could not complete setup.\r\n\r\n" + reason +
                            " (" + code.ToString(CultureInfo.InvariantCulture) + ")", MessageBoxIcon.Error);
                    }
                }
                return code;
            }
            catch (Exception error)
            {
                if (!unattended) Show("Setup could not continue.\r\n\r\n" + error.Message, MessageBoxIcon.Error);
                return 1603;
            }
#if SERVER
            finally
            {
                initial.Dispose();
                if (serverOperation != null) serverOperation.Dispose();
            }
#endif
        }

        private static void Show(string message, MessageBoxIcon icon)
        {
            MessageBox.Show(message, Caption, MessageBoxButtons.OK, icon);
        }

#if SERVER
        // Interactive installations and upgrades use the account picker as confirmation.
        internal static string ServerConfirmation(string operation, string existing)
        {
            if (operation == "/uninstall") return "Remove " + Product + " from this computer?";
            if (operation == null) return null;
            string details = existing == null
                ? "The Windows service is missing. Setup will recreate it as Local Service."
                : "Setup will restart the service as " + existing + ". Active connections will be interrupted.";
            return "Repair " + Product + " on this computer?\r\n\r\n" + details;
        }

        internal static void FinishAccountChange(int result, Action<bool> apply)
        {
            // A cancelled or rolled-back MSI must leave the original SCM logon intact.
            if (result != 0 && result != 3010 && result != 1641) return;
            try { apply(result == 0); }
            catch (Exception error)
            {
                throw new InvalidOperationException("The server files were updated, but the service account change could not finish.\r\n\r\n" +
                    error.Message + "\r\nCheck the Log On tab in Services before restarting the server.", error);
            }
        }

        private static int InstallWithAccount(string package, ServerInstallAccount account, bool changeLogon, string setupId)
        {
            Application.OleRequired(); // MSI requires COM on the thread that opens the package.
            const int basicProgress = 3, rebootAtEnd = 6;
            int previousUi = MsiSetInternalUI(basicProgress, IntPtr.Zero);
            uint session = 0;
            try
            {
                int code = MsiOpenPackageExW(package, 0, out session);
                if (code != 0) return code;
                code = MsiSetPropertyW(session, "REBOOT", "ReallySuppress");
                if (code != 0) return code;
                if (setupId != null)
                {
                    code = MsiSetPropertyW(session, "BIJOUSETUPID", setupId);
                    if (code != 0) return code;
                }
                if (changeLogon)
                {
                    // The existing service stays stopped until the launcher applies the
                    // validated logon. No upgrade credentials cross the MSI boundary.
                    code = MsiSetPropertyW(session, "BIJOUCHANGELOGON", "1");
                }
                else if (account != null && !account.IsLocalService)
                {
                    // Fresh install only. Never serialize a password as command-line syntax.
                    code = MsiSetPropertyW(session, "BIJOUSERVICEACCOUNT", account.AccountName);
                    if (code != 0) return code;
                    IntPtr password = Marshal.SecureStringToGlobalAllocUnicode(account.Password);
                    try { code = MsiSetPasswordProperty(session, "BIJOUSERVICEPASSWORD", password); }
                    finally { Marshal.ZeroFreeGlobalAllocUnicode(password); }
                }
                if (code != 0) return code;
                code = MsiDoActionW(session, "INSTALL");
                return code == 0 && MsiGetMode(session, rebootAtEnd) ? 3010 : code;
            }
            finally
            {
                if (session != 0) MsiCloseHandle(session);
                MsiSetInternalUI(previousUi, IntPtr.Zero);
            }
        }

        [DllImport("msi.dll", ExactSpelling = true)] private static extern int MsiSetInternalUI(int level, IntPtr window);
        [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern int MsiOpenPackageExW(string path, uint options, out uint session);
        [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern int MsiSetPropertyW(uint session, string property, string value);
        [DllImport("msi.dll", EntryPoint = "MsiSetPropertyW", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int MsiSetPasswordProperty(uint session, string property, IntPtr value);
        [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)] private static extern int MsiDoActionW(uint session, string action);
        [DllImport("msi.dll", ExactSpelling = true)] private static extern bool MsiGetMode(uint session, int mode);
        [DllImport("msi.dll", ExactSpelling = true)] private static extern int MsiCloseHandle(uint session);
#endif

        internal static string AfterInstall(string operation, bool quiet, bool passive, int exitCode, Func<bool> ensureTray)
        {
            if (operation != null || quiet || passive || (exitCode != 0 && exitCode != 3010 && exitCode != 1641)) return null;
            string shortcut = "Start > BijouShare > " + Product;
            string recovery = "If the icon is missing, open " + shortcut + ".";
#if SERVER
            if (exitCode == 0 && !ensureTray())
                return Product + " was installed.\r\n\r\nSetup could not confirm a tray icon in this Windows session. " +
                    "Open " + shortcut + " to show the icon. It may appear under Show hidden icons (^) beside the clock.";
#endif
            return Product + " was installed." + (exitCode == 0 ? "" : " Restart Windows to finish setup.") +
                "\r\n\r\nClick the " + Product + " tray icon beside the clock to open the web UI. " +
                "Select Show hidden icons (^) if you don't see it.\r\n\r\n" + recovery;
        }

        private static string ProtectedProgramFiles()
        {
            string root = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (String.IsNullOrEmpty(root) || !Path.IsPathRooted(root) || (File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The protected Program Files directory is unavailable.");
            return root;
        }

        private static int RunPackage(string operation, bool quiet, bool passive, Func<string, int> installWithAccount,
            string resource = "BijouShare.Package.msi", Action<Stream> verify = null)
        {
            // A split-token administrator's normal desktop processes can change entries in
            // the user's TEMP directory. Stage installer input in the machine's protected
            // Program Files directory with an explicit administrator/SYSTEM-only DACL.
            string directory = Path.Combine(ProtectedProgramFiles(), ".BijouShare-Setup-" + Guid.NewGuid().ToString("N"));
            string msi = Path.Combine(directory, verify == null ? "BijouShare.msi" : "Dokan_x64.msi");
            var acl = new DirectorySecurity();
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            acl.SetAccessRuleProtection(true, false);
            acl.SetOwner(admins);
            foreach (var identity in new[] { admins, system })
                acl.AddAccessRule(new FileSystemAccessRule(identity, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            Directory.CreateDirectory(directory, acl);
            try
            {
                using (Stream embedded = Assembly.GetExecutingAssembly().GetManifestResourceStream(resource))
                {
                    if (embedded == null) throw new InvalidDataException("The installer package is missing. Obtain a fresh copy of setup.");
                    using (var file = new FileStream(msi, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
                    {
                        embedded.CopyTo(file);
                        if (verify != null)
                        {
                            file.Position = 0;
                            verify(file);
                        }
                    }
                }
                if (installWithAccount != null) return installWithAccount(msi);
                // Repair from the embedded package even if the original staging path has gone away.
                string action = operation == "/uninstall" ? "/x" : operation == "/repair" ? "/fvomus" : "/i";
                string display = quiet ? "/qn" : passive ? "/passive" : "/qb";
                var launch = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
                    action + " \"" + msi + "\" " + display + " /norestart");
                launch.UseShellExecute = false;
                launch.WorkingDirectory = Environment.SystemDirectory;
                using (var installer = Process.Start(launch))
                {
                    installer.WaitForExit();
                    return installer.ExitCode;
                }
            }
            finally
            {
                // Never recurse into an installation or user-data directory during cleanup.
                try { File.Delete(msi); Directory.Delete(directory); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    internal static class WindowsEdition
    {
        internal static string Check(string operation)
        {
            // Allow removing the old package after an in-place Windows upgrade.
            if (operation == "/uninstall") return null;
            // The MSI reads the same native registry view. ProductName can still
            // report Windows 10 on Windows 11, and VersionNT does not identify a build.
            int build;
            if (!Int32.TryParse(Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                    "CurrentBuildNumber", null) as string, NumberStyles.None, CultureInfo.InvariantCulture, out build))
                return "Setup could not determine the Windows build. Check Windows Update and run setup again.";
            return Problem(build, NativeMachine(), ProviderAvailable);
        }

        internal static string Problem(int build, ushort machine, Func<string, bool> provider)
        {
            if (machine != 0x8664) return "BijouShare requires x64 Windows on an Intel or AMD processor.";
#if BIJOU_WIN10
            if (build < 17763 || build >= 22000)
                return "This installer requires Windows 10 version 1809 or later, or Windows Server 2019 or 2022. " +
                    "For Windows 11 or Windows Server 2025, use the Windows 11 installer.";
#else
            if (build < 22000)
                return "This is the Windows 11 installer. For Windows 10 or Windows Server 2019 or 2022, use the Windows 10 installer.";
            if (build < 26100)
                return "Update to Windows 11 version 24H2 or later before installing BijouShare.";
            if (!provider("SHA3-256") || !provider("ML-KEM"))
                return "This Windows build lacks the native SHA3-256 or ML-KEM support BijouShare requires. " +
                    "Install the latest cumulative update for Windows 11 or Windows Server 2025, restart Windows and try again.";
#endif
            return null;
        }

        internal static ushort NativeMachine()
        {
            ushort process, native;
            // A win-x64 program emulated on Windows on Arm is not a native x64 system.
            try { if (IsWow64Process2(new IntPtr(-1), out process, out native)) return native; }
            catch (EntryPointNotFoundException) { } // Predates all supported Windows builds.
            return 0;
        }

        private static bool ProviderAvailable(string algorithm)
        {
            IntPtr provider;
            if (BCryptOpenAlgorithmProvider(out provider, algorithm, null, 0) != 0) return false;
            BCryptCloseAlgorithmProvider(provider, 0);
            return true;
        }

        [DllImport("kernel32.dll")]
        private static extern bool IsWow64Process2(IntPtr process, out ushort processMachine, out ushort nativeMachine);

        [DllImport("bcrypt.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int BCryptOpenAlgorithmProvider(out IntPtr provider, string algorithm, string implementation, int flags);

        [DllImport("bcrypt.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int BCryptCloseAlgorithmProvider(IntPtr provider, int flags);
    }

#if SERVER
    internal static class ServerTrayStartup
    {
        internal static bool EnsureInstalled()
        {
            string directory = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (String.IsNullOrEmpty(directory) || !Path.IsPathRooted(directory)) return false;
            string executable = Path.Combine(directory, "BijouShare", "Server", "BijouShare.Server.Tray.exe");
            return Ensure(() => ServerTrayRegistration.IsRegistered(executable),
                () => ExplorerDesktop.Start(executable, "--tray-only"), () => System.Threading.Thread.Sleep(200));
        }

        internal static bool Ensure(Func<bool> isRegistered, Func<bool> start, Action wait)
        {
            if (isRegistered()) return true;
            // Explorer can register the icon asynchronously, including during another launch at sign-in.
            try { start(); }
            catch (UnauthorizedAccessException) { }
            catch (System.Security.SecurityException) { }
            catch (COMException) { }
            for (int attempt = 0; attempt < 25; attempt++)
            {
                if (isRegistered()) return true;
                wait();
            }
            return isRegistered();
        }
    }

    internal static class StorageFailure
    {
        internal static int? ReadEvent(DateTime startUtc, DateTime endUtc)
        {
            string filter = String.Format(CultureInfo.InvariantCulture,
                "*[System[Provider[@Name='BijouShare.Server'] and (EventID=4201 or EventID=4202 or EventID=4203 or EventID=4204)" +
                " and TimeCreated[@SystemTime >= '{0:O}' and @SystemTime <= '{1:O}']]]", startUtc, endUtc);
            var query = new EventLogQuery("Application", PathType.LogName, filter) { ReverseDirection = true };
            using (var reader = new EventLogReader(query))
            using (var entry = reader.ReadEvent())
                return entry == null ? (int?)null : entry.Id;
        }

        internal static string Describe(string operation, int exitCode, DateTime startUtc, DateTime endUtc,
            Func<DateTime, DateTime, int?> readEvent)
        {
            if (exitCode != 1603 || operation == "/uninstall") return null;
            int? eventId;
            try { eventId = readEvent(startUtc, endUtc); }
            catch (EventLogException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
            catch (System.Security.SecurityException) { return null; }
            string reason;
            switch (eventId)
            {
                case 4201: reason = @"Windows denied access to the server data folder. Have an administrator check the owner and write permissions on %ProgramData%\BijouShare and its Server folder."; break;
                case 4202: reason = @"The server data path contains an unsafe directory. Check %ProgramData%\BijouShare\Server and its parent directories for symbolic links or junctions."; break;
                case 4203: reason = @"A folder in the server data path is in use. Close any BijouShare Server instance or other program holding the folder, then run setup again."; break;
                case 4204: reason = @"Windows could not prepare the server data folder under %ProgramData%\BijouShare. Check the drive and the Windows error recorded below before retrying."; break;
                default: return null;
            }
            return reason + "\r\n\r\nFor details, open Event Viewer → Windows Logs → Application and find BijouShare.Server event " +
                eventId.Value.ToString(CultureInfo.InvariantCulture) + ".";
        }
    }
#endif

#if CLIENT
    internal static class DokanPrerequisite
    {
        internal static void Verify(Stream package)
        {
            using (var sha = System.Security.Cryptography.SHA256.Create())
            {
                string digest = BitConverter.ToString(sha.ComputeHash(package)).Replace("-", "");
                if (!String.Equals(digest, DokanPackage.Sha256, StringComparison.Ordinal))
                    throw new InvalidDataException("The bundled Dokan installer failed verification. Obtain a fresh copy of BijouShare Client Setup.");
            }
        }

        // The caller confirms setup before entering this path. Never remove or
        // downgrade a shared driver, even if a repair or upgrade fails.
        internal static int Ensure(string operation, Func<ushort> machine, Func<string> check, Func<int> install,
            out string issue)
        {
            issue = null;
            if (operation == "/uninstall" || check() == null) return 0;
            if (machine() != 0x8664)
            {
                issue = "The bundled Dokan driver requires x64 Windows. Install a compatible Dokan 2.x driver for your processor before running setup again.";
                return 1633;
            }

            int result = install();
            if (result == 1641)
            {
                issue = "Dokan started a Windows restart. Run BijouShare Client Setup again after restarting.";
                return result;
            }
            string problem = check();
            if (result == 3010 && problem != null)
            {
                issue = "Dokan requires a restart before it can be used. Restart Windows, then run BijouShare Client Setup again.";
                return result;
            }
            if (result == 1638 && problem == null) return 0; // A compatible install completed concurrently.
            if (result != 0 && result != 3010)
            {
                issue = "Windows Installer could not install Dokan (" + result.ToString(CultureInfo.InvariantCulture) +
                    "). " + new System.ComponentModel.Win32Exception(result).Message +
                    "\r\n\r\nIf an older or disabled Dokan driver is installed, check the applications that use it before repairing or updating it. Then run BijouShare Client Setup again.";
                return result;
            }
            if (problem == null) return result;
            issue = problem + "\r\n\r\nRestart Windows and run BijouShare Client Setup again. If the problem continues, repair Dokan in Windows Installed apps.";
            return 1603;
        }

        internal static string Problem()
        {
            try
            {
                string runtime = Path.Combine(Environment.SystemDirectory, "dokan2.dll");
                if (!VersionMatches(runtime) || !MatchesMachine(runtime, 0x8664))
                    return "The 64-bit Dokany runtime is missing or incompatible.";
                using (RegistryKey service = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Dokan2"))
                {
                    int start = service == null ? -1 : service.GetValue("Start") as int? ?? -1;
                    if (service == null || !Object.Equals(service.GetValue("Type"), 2) || start < 0 || start > 3)
                        return "The Dokany filesystem driver is missing or disabled.";
                    string driver = ResolveDriverPath(service.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string);
                    if (driver == null || !VersionMatches(driver) || !MatchesMachine(driver, WindowsEdition.NativeMachine()))
                        return "The registered Dokany driver is missing or incompatible.";
                }
                return null;
            }
            catch (Exception error)
            {
                if (!(error is IOException || error is UnauthorizedAccessException || error is System.ComponentModel.Win32Exception ||
                      error is System.Security.SecurityException || error is ArgumentException || error is NotSupportedException)) throw;
                return "Setup could not verify the installed Dokany runtime and driver.";
            }
        }

        internal static string ResolveDriverPath(string value)
        {
            if (String.IsNullOrWhiteSpace(value)) return null;
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string path = value.Trim().Trim('"').Replace('/', '\\');
            if (path.StartsWith(@"\??\", StringComparison.Ordinal)) path = path.Substring(4);
            foreach (string prefix in new[] { @"\SystemRoot\", @"%SystemRoot%\", @"%windir%\" })
                if (path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    return Path.Combine(windows, path.Substring(prefix.Length));
            if (path.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase)) return Path.Combine(windows, path);
            if (path.Length >= 3 && Char.IsLetter(path[0]) && path[1] == ':' && path[2] == '\\') return path;
            return null;
        }

        private static bool VersionMatches(string path)
        {
            if (!File.Exists(path)) return false;
            var version = FileVersionInfo.GetVersionInfo(path);
            return version.FileMajorPart == 2 && version.FileMinorPart >= 3;
        }

        private static bool MatchesMachine(string path, ushort machine)
        {
            using (var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
            using (var image = new BinaryReader(file))
            {
                if (file.Length < 64 || image.ReadUInt16() != 0x5a4d) return false;
                file.Position = 60;
                int header = image.ReadInt32();
                if (header < 64 || header > file.Length - 6) return false;
                file.Position = header;
                return image.ReadUInt32() == 0x4550 && image.ReadUInt16() == machine;
            }
        }

    }

#endif
}
