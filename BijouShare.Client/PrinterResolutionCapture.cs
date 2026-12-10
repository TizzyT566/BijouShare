using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using BijouShare.Shared;

namespace BijouShare.Client;

internal static partial class PrinterSpoolerQueue
{
    // TCPMON supplies a PDF and no job ID. Query the verified, single-port
    // queue while the spooler is connected, before a short job can disappear.
    // An unavailable or ambiguous selection leaves the server in control.
    internal static PrinterResolution? JobResolution(PrinterSetting setting)
    {
        try
        {
            var key = WindowsPrinterQueue.IdentityKey(UserDriveSecurity.Owner, setting.ServerId, setting.ShareId);
            using var printer = FindOwned(WindowsPrinterQueue.DisplayName(setting), key, PrinterUse);
            if (printer is null) return null;
            var length = 64 * 1024;
            for (int attempt = 0; attempt < 2; attempt++)
            {
                var buffer = GC.AllocateArray<byte>(length, pinned: true);
                var address = Marshal.UnsafeAddrOfPinnedArrayElement(buffer, 0);
                if (EnumJobsW(printer, 0, MaxJobs + 1, 2, address, length, out var needed, out var count))
                {
                    // Pointer targets can be packed from the end of the supplied buffer.
                    // pcbNeeded reports occupied bytes, not the last occupied offset.
                    return needed > 0 && needed <= length ? ReadJobResolution(buffer, address, count) : null;
                }
                if (Marshal.GetLastPInvokeError() != 122 || needed <= length || needed > 4 * 1024 * 1024) return null;
                length = needed;
            }
        }
        catch (Exception e) when (e is Win32Exception or IOException or UnauthorizedAccessException or
            ArgumentException or InvalidDataException or System.Security.SecurityException) { }
        return null;
    }

    private const int MaxJobs = 256;

    internal static PrinterResolution? ReadJobResolution(ReadOnlySpan<byte> buffer, nint address, int count)
    {
        var stride = Marshal.SizeOf<JobInfo2>();
        if (count is < 1 or > MaxJobs || buffer.Length < stride * count) return null;
        const uint printing = 0x10, ended = 0x04 | 0x80 | 0x100 | 0x1000; // deleting, printed, deleted, complete
        nint mode = 0;
        foreach (var job in MemoryMarshal.Cast<byte, JobInfo2>(buffer[..(stride * count)]))
        {
            if ((job.Status & (printing | ended)) != printing) continue;
            if (mode != 0 || job.DevMode == 0) return null;
            mode = job.DevMode;
        }
        if (mode == 0 || mode < address) return null;
        var offset = (nuint)mode - (nuint)address;
        if (offset < (nuint)(stride * count) || offset >= (nuint)buffer.Length) return null;
        // Read only the declared public DEVMODEW fields, never any private driver data.
        var data = buffer[(int)offset..];
        if (data.Length < 98) return null;
        int size = BinaryPrimitives.ReadUInt16LittleEndian(data[68..]);
        const uint fields = 0x400 | 0x2000; // DM_PRINTQUALITY and DM_YRESOLUTION
        if (size < 98 || size > data.Length || (BinaryPrimitives.ReadUInt32LittleEndian(data[72..]) & fields) != fields)
            return null;
        var dpi = new PrinterResolution(BinaryPrimitives.ReadInt16LittleEndian(data[90..]),
            BinaryPrimitives.ReadInt16LittleEndian(data[96..]));
        return dpi.IsValid ? dpi : null; // Negative print-quality values are named presets, not DPI.
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobInfo2
    {
        internal uint JobId;
        internal nint Printer, Machine, User, Document, NotifyName, DataType, Processor, Parameters, Driver,
            DevMode, StatusText, SecurityDescriptor;
        internal uint Status, Priority, Position, StartTime, UntilTime, TotalPages, Size;
        internal ushort Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds;
        internal uint Time, PagesPrinted;
    }

    [DllImport(Dll, ExactSpelling = true, SetLastError = true)]
    private static extern bool EnumJobsW(PrinterHandle printer, int firstJob, int jobs, int level,
        nint data, int length, out int needed, out int returned);
}
