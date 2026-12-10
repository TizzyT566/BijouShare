using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace BijouShare.Shared
{
    // Compiled into both the .NET Framework setup launcher and the server.
    // Validate the very same registry handles used for traversal and access.
    internal static class ConsoleOwnerRegistry
    {
        internal const string Product = "BijouShare";
        internal const string Server = "Server";
        internal const string ValueName = "ConsoleOwnerSid";
        internal const string Protection = "O:BAG:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;LS)(A;CI;KR;;;AU)";

        internal static string Read()
        {
            using (var key = Open(false))
            {
                var value = key.GetValue(ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (value is string && key.GetValueKind(ValueName) == RegistryValueKind.String)
                    return (string)value;
                return String.Empty;
            }
        }

        internal static RegistryKey Open(bool create)
        {
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var software = machine.OpenSubKey("SOFTWARE", create))
            {
                if (software == null) throw new IOException("Windows software registry is unavailable.");
                using (var product = Child(software, Product, create))
                    return Child(product, Server, create);
            }
        }

        private static RegistryKey Child(RegistryKey parent, string name, bool create)
        {
            const int openLink = 8, missing = 2, view64 = 0x100;
            int rights = (int)RegistryRights.ReadKey | view64;
            if (create) rights |= (int)(RegistryRights.SetValue | RegistryRights.CreateSubKey);
            SafeRegistryHandle handle;
            int error = RegOpenKeyExW(parent.Handle, name, openLink, rights, out handle);
            if (error == missing && create)
            {
                handle.Dispose();
                var security = new RegistrySecurity();
                security.SetSecurityDescriptorSddlForm(Protection);
                using (parent.CreateSubKey(name, RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryOptions.None, security)) { }
                error = RegOpenKeyExW(parent.Handle, name, openLink, rights, out handle);
            }
            if (error != 0)
            {
                handle.Dispose();
                throw new IOException("Cannot open the protected server console owner key. Windows error " + error + ".");
            }
            try
            {
                // REG_OPTION_OPEN_LINK ensures the lookup above never follows
                // this component into a different registry location.
                if (RegQueryValueExW(handle, "SymbolicLinkValue", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero) != missing)
                    throw new UnauthorizedAccessException("A server console registry key cannot be a link.");
                var key = RegistryKey.FromHandle(handle, RegistryView.Registry64);
                if (!IsProtected(key.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)))
                    throw new UnauthorizedAccessException("The server console owner registry key has unsafe permissions.");
                return key;
            }
            catch { handle.Dispose(); throw; }
        }

        private static bool Trusted(SecurityIdentifier sid)
        {
            return sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
        }

        internal static bool IsProtected(RegistrySecurity security)
        {
            var acl = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
            if (acl.Owner == null || !Trusted(acl.Owner) || acl.DiscretionaryAcl == null) return false;
            foreach (GenericAce ace in acl.DiscretionaryAcl)
            {
                if ((ace.AceFlags & AceFlags.InheritOnly) != 0 || ace.AceType == AceType.AccessDenied) continue;
                var allow = ace as CommonAce;
                if (allow == null || allow.AceType != AceType.AccessAllowed ||
                    (!Trusted(allow.SecurityIdentifier) && (allow.AccessMask & ~(int)RegistryRights.ReadKey) != 0)) return false;
            }
            return true;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int RegOpenKeyExW(SafeRegistryHandle parent, string name, int options, int rights, out SafeRegistryHandle key);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int RegQueryValueExW(SafeRegistryHandle key, string name, IntPtr reserved, IntPtr type, IntPtr data, IntPtr size);
    }
}
