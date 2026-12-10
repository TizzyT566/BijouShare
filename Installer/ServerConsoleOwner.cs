#if SERVER
using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Windows.Forms;
using Microsoft.Win32;
using BijouShare.Shared;

namespace BijouShare.Installer
{
    // The elevated launcher holds the server setup lock across this operation.
    // Never take the owner from a command-line argument or an MSI property.
    internal static class ServerConsoleOwner
    {
        private const string ValueName = ConsoleOwnerRegistry.ValueName;

        internal static int Install(string operation, bool unattended, Func<int> install)
        {
            // Repairs, account changes and removals never establish a new owner.
            if (operation != null) return install();
            using (var key = ConsoleOwnerRegistry.Open(true))
            {
                return InstallOnce(
                    () => key.GetValue(ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames),
                    () => Capture(unattended),
                    sid => key.SetValue(ValueName, sid, RegistryValueKind.String),
                    () => key.DeleteValue(ValueName, false), install);
            }
        }

        internal static int InstallOnce(Func<object> read, Func<string> capture, Action<string> write,
            Action rollback, Func<int> install)
        {
            // Preserve prior ownership across upgrades and reinstalls, even if
            // the original owner no longer exists. The server fails closed.
            if (read() != null) return install();
            string owner = capture();
            if (owner == null) return 1602;
            write(owner); // The service reads this value during MSI StartServices.
            bool installed = false;
            try
            {
                int result = install();
                installed = result == 0 || result == 3010 || result == 1641;
                return result;
            }
            finally
            {
                if (!installed && Equals(read(), owner)) rollback();
            }
        }

        private static string Capture(bool unattended)
        {
            using (var identity = WindowsIdentity.GetCurrent())
            {
                string installer = identity.User.Value;
                if (unattended || identity.IsSystem || !Environment.UserInteractive) return installer;
                // With alternate credentials the elevated process and the user
                // who started setup from the desktop have different identities.
                string user = SessionField(5); // WTSUserName
                string domain = SessionField(7); // WTSDomainName
                if (String.IsNullOrEmpty(user) || String.IsNullOrEmpty(domain)) return installer;
                var account = new NTAccount(domain, user);
                SecurityIdentifier desktop;
                try { desktop = (SecurityIdentifier)account.Translate(typeof(SecurityIdentifier)); }
                catch (SystemException) { return installer; } // e.g. domain controller unavailable
                if (desktop.Equals(identity.User)) return installer;
                var answer = MessageBox.Show("Allow the signed-in Windows user " + account.Value +
                    " to set up and open the BijouShare Server console?\r\n\r\nChoose No to use " + identity.Name +
                    " instead. Windows administrators can also access the console.",
                    "BijouShare Server Setup", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question,
                    MessageBoxDefaultButton.Button2);
                return answer == DialogResult.Yes ? desktop.Value : answer == DialogResult.No ? installer : null;
            }
        }

        private static string SessionField(int field)
        {
            IntPtr data;
            int size;
            if (!WTSQuerySessionInformationW(IntPtr.Zero, -1, field, out data, out size)) return null;
            try { return data != IntPtr.Zero && size >= 2 ? Marshal.PtrToStringUni(data, size / 2 - 1) : null; }
            finally { WTSFreeMemory(data); }
        }

        [DllImport("wtsapi32.dll", ExactSpelling = true)]
        private static extern bool WTSQuerySessionInformationW(IntPtr server, int session, int field,
            out IntPtr buffer, out int size);
        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr data);
    }
}
#endif
