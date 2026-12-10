using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace BijouShare.Client;

internal static partial class PrinterSpoolerQueue
{
    private const string Driver = "Microsoft Print To PDF";
    private const string Monitor = "Standard TCP/IP Port";
    private const int ServerAdmin = 1, PrinterAdminister = 4, PrinterUse = 8, DeleteAccess = 0x10000;
    private static string PortName(string key) => "BijouShare_" + key[..48]; // TCPMON accepts up to 63 UTF-16 characters.

    internal static void Ensure(string queue, string key, int port, SecurityIdentifier owner)
    {
        var portName = PortName(key);
        if (!PortExists(portName, port))
        {
            // tcpxcv.h PORT_DATA_1, using documented byte offsets for its fixed Unicode fields.
            var data = new byte[964];
            WriteName(portName, data);
            Put(data, 128, 1); // version
            Put(data, 132, 1); // PROTOCOL_RAWTCP_TYPE
            Put(data, 136, data.Length);
            WriteName("127.0.0.1", data.AsSpan(144, 98)); // host address
            WriteName("127.0.0.1", data.AsSpan(378, 32)); // IP address
            Put(data, 952, port);
            PortCommand("AddPort", data);
        }
        using var existing = FindOwned(queue, key, PrinterUse);
        if (existing != null) return;

        // Set the ACL on creation. SYSTEM and administrators administer the queue;
        // the owner's unelevated Windows token can print and manage its own jobs.
        var acl = new RawSecurityDescriptor($"O:BAG:BAD:P(A;;0xf000c;;;SY)(A;;0xf000c;;;BA)(A;;0x20008;;;{owner.Value})(A;OIIO;0xf0030;;;CO)");
        var security = new byte[acl.BinaryLength];
        acl.GetBinaryForm(security, 0);
        var pin = GCHandle.Alloc(security, GCHandleType.Pinned);
        try
        {
            var info = new PrinterInfo
            {
                Name = queue, Port = portName, Driver = Driver, Processor = "winprint", Datatype = "RAW",
                Comment = "BijouShare/" + key, Descriptor = pin.AddrOfPinnedObject(),
                Attributes = 1, Priority = 1, DefaultPriority = 1
            };
            using var printer = AddPrinterW(null, 2, ref info);
            if (printer.IsInvalid) throw LastError();
        }
        finally { pin.Free(); }
    }

    internal static void Remove(string queue, string key, int port)
    {
        using (var printer = FindOwned(queue, key, PrinterAdminister | DeleteAccess))
        {
            if (printer != null)
            {
                if (!SetPrinterW(printer, 0, 0, 3)) throw LastError(); // purge our private queue before deleting
                if (!DeletePrinter(printer)) throw LastError();
            }
        }
        var portName = PortName(key);
        if (!PortExists(portName, port)) return;
        var data = new byte[236]; // DELETE_PORT_DATA_1
        WriteName(portName, data);
        Put(data, 228, 1);
        PortCommand("DeletePort", data);
    }

    private static bool PortExists(string name, int port)
    {
        // The TCPMON service owns these machine settings. Verify the destination
        // before reusing or removing any existing port, including after a crash.
        using var record = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Control\Print\Monitors\{Monitor}\Ports\{name}");
        if (record == null) return false;
        string host = record.GetValue("HostName") as string ?? "";
        string ip = record.GetValue("IPAddress") as string ?? "";
        if ((host.Length == 0 ? ip : host) != "127.0.0.1" || record.GetValue("PortNumber") is not int target ||
            target != port || record.GetValue("Protocol") is not 1 || record.GetValue("SNMP Enabled") is not 0)
            throw new InvalidDataException("The existing Windows print port belongs to a different destination.");
        return true;
    }

    internal static bool Exists(string queue, string key)
    {
        using var owned = FindOwned(queue, key, PrinterUse);
        return owned != null;
    }

    internal static void Rename(string oldName, string newName, string key)
    {
        using var original = FindOwned(oldName, key, PrinterAdminister, newName);
        // After an interruption, the spooler may already know the new name. If both
        // names are absent, Repair printer can recreate the queue with the new name.
        if (original == null) _ = Exists(newName, key);
    }

    private static PrinterHandle? FindOwned(string queue, string key, int access, string? renameTo = null)
    {
        var defaults = new Defaults { DesiredAccess = access | PrinterUse };
        if (!OpenPrinterW(queue, out var printer, ref defaults))
        {
            int error = Marshal.GetLastPInvokeError();
            printer.Dispose();
            if (error is 1801 or 2) return null; // ERROR_INVALID_PRINTER_NAME / ERROR_FILE_NOT_FOUND
            throw new Win32Exception(error);
        }
        try
        {
            GetPrinterW(printer, 2, 0, 0, out var size);
            if (size is < 1 or > 4 * 1024 * 1024) throw LastError();
            var data = Marshal.AllocHGlobal(size);
            try
            {
                if (!GetPrinterW(printer, 2, data, size, out _)) throw LastError();
                var info = Marshal.PtrToStructure<PrinterInfo>(data);
                if (info.Port != PortName(key) || info.Comment != "BijouShare/" + key ||
                    !Driver.Equals(info.Driver, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("A different Windows printer already uses this queue name.");
                if (renameTo != null)
                {
                    var name = Marshal.StringToHGlobalUni(renameTo);
                    try
                    {
                        Marshal.WriteIntPtr(data, (int)Marshal.OffsetOf<PrinterInfo>(nameof(PrinterInfo.Name)), name);
                        // A null security descriptor tells SetPrinter to preserve the existing permissions.
                        Marshal.WriteIntPtr(data, (int)Marshal.OffsetOf<PrinterInfo>(nameof(PrinterInfo.Descriptor)), 0);
                        if (!SetPrinterW(printer, 2, data, 0)) throw LastError();
                    }
                    finally { Marshal.FreeHGlobal(name); }
                }
            }
            finally { Marshal.FreeHGlobal(data); }
            return printer;
        }
        catch { printer.Dispose(); throw; }
    }

    private static void PortCommand(string command, byte[] data)
    {
        var defaults = new Defaults { DesiredAccess = ServerAdmin };
        if (!OpenPrinterW(",XcvMonitor " + Monitor, out var handle, ref defaults)) throw LastError();
        using (handle)
        {
            if (!XcvDataW(handle, command, data, data.Length, 0, 0, out _, out int status)) throw LastError();
            if (status != 0) throw new Win32Exception(status);
        }
    }

    private static void Put(byte[] buffer, int at, int value) => BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(at), value);
    private static void WriteName(string name, Span<byte> destination) => Encoding.Unicode.GetBytes(name.AsSpan(), destination);
    private static Win32Exception LastError() => new(Marshal.GetLastPInvokeError());
    [StructLayout(LayoutKind.Sequential)] private struct Defaults { internal nint Datatype, DevMode; internal int DesiredAccess; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PrinterInfo
    {
        internal string? Server, Name, Share, Port, Driver, Comment, Location;
        internal nint DevMode;
        internal string? Separator, Processor, Datatype, Parameters;
        internal nint Descriptor;
        internal int Attributes, Priority, DefaultPriority, StartTime, UntilTime, Status, Jobs, AveragePpm;
    }
    private sealed class PrinterHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public PrinterHandle() : base(true) { }
        protected override bool ReleaseHandle() => ClosePrinter(handle);
    }
    private const string Dll = "winspool.drv";
    [DllImport(Dll, CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool OpenPrinterW(string name, out PrinterHandle handle, ref Defaults defaults);
    [DllImport(Dll, CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern PrinterHandle AddPrinterW(string? server, int level, ref PrinterInfo printer);
    [DllImport(Dll, ExactSpelling = true, SetLastError = true)] private static extern bool GetPrinterW(PrinterHandle handle, int level, nint printer, int size, out int needed);
    [DllImport(Dll, ExactSpelling = true, SetLastError = true)] private static extern bool SetPrinterW(PrinterHandle handle, int level, nint printer, int command);
    [DllImport(Dll, ExactSpelling = true, SetLastError = true)] private static extern bool DeletePrinter(PrinterHandle handle);
    [DllImport(Dll, ExactSpelling = true)] private static extern bool ClosePrinter(nint handle);
    [DllImport(Dll, CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool XcvDataW(PrinterHandle handle, string command, byte[] input, int size, nint output, int outSize, out int needed, out int status);
}
