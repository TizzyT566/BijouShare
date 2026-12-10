using System.Buffers.Binary;
using BijouShare.Shared;

namespace BijouShare.Client;

internal static class PrinterResolutionCaptureSelfTests
{
    internal static void Run(Action<bool, string> check)
    {
        // Native x64 JOB_INFO_2W layout from winspool.h. Offset the mode data
        // beyond the array to exercise the bounds checks on spooler pointers.
        const int stride = 160, status = 104, devMode = 80, offset = 2 * stride + 16;
        const long address = 0x100000000;
        byte[] data = new byte[offset + 220];
        void Int(int at, int value) => BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(at), value);
        void Short(int at, short value) => BinaryPrimitives.WriteInt16LittleEndian(data.AsSpan(offset + at), value);
        void Pointer(long pointer) => BinaryPrimitives.WriteInt64LittleEndian(data.AsSpan(stride + devMode), pointer);
        PrinterResolution? Read() => PrinterSpoolerQueue.ReadJobResolution(data, unchecked((nint)address), 2);

        Int(status, 0x08); // A separate job is still spooling.
        Int(stride + status, 0x10);
        Pointer(address + offset);
        Short(68, 220);
        Int(offset + 72, 0x2400);
        Short(90, 1200);
        Short(96, 600);
        check(Read() == new PrinterResolution(1200, 600),
            "The private queue captures both DPI axes from the sole printing job, ignoring waiting jobs");
        Int(status, 0x10);
        check(Read() is null, "Two active print jobs cannot be attributed to a single capture socket");
        Int(status, 0);
        Int(stride + status, 0x1010);
        check(Read() is null, "A completed print job cannot supply a resolution for a new job");
        Int(stride + status, 0x10);
        Short(90, -4);
        check(Read() is null, "Symbolic quality presets are not treated as a numeric resolution");
        Short(90, 600);
        Int(offset + 72, 0x400);
        check(Read() is null, "A missing vertical DPI setting leaves the resolution choice to the printer");
        Int(offset + 72, 0x2400);
        Short(68, 96);
        check(Read() is null, "A short public DEVMODE cannot contribute undeclared fields");
        Short(68, 220);
        foreach (var pointer in new[] { 0L, address - 1, address + 1, address + data.Length - 1, long.MaxValue })
        {
            Pointer(pointer);
            if (Read() != null) throw new InvalidOperationException("Out-of-range DEVMODE accepted.");
        }
        check(PrinterSpoolerQueue.ReadJobResolution(data.AsSpan(0, stride), unchecked((nint)address), 2) is null &&
            PrinterSpoolerQueue.ReadJobResolution(data, unchecked((nint)address), int.MaxValue) is null,
            "Invalid job pointers, truncated spooler arrays and excess job counts are safely ignored");
    }
}
