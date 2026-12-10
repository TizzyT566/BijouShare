using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Server;

internal static class WindowsPrinters
{
    internal static string[] ListQueues() => [.. DeviceQueues().Keys];

    private static SortedDictionary<string, string> DeviceQueues()
    {
        var drivers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Enumerate<DriverInfo>((nint p, int size, out int needed, out int count) =>
            EnumPrinterDriversW(null, null, 8, p, size, out needed, out count), driver =>
        {
            // File, virtual, fax and service driver categories. These can require desktop interaction.
            if ((driver.Attributes & 0x3C0) == 0) drivers.Add(Text(driver.Name));
        });
        var monitors = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        Enumerate<MonitorInfo>((nint p, int size, out int needed, out int count) =>
            EnumMonitorsW(null, 2, p, size, out needed, out count),
            monitor =>
            {
                var dll = Path.GetFileName(Text(monitor.Dll));
                monitors[Text(monitor.Name)] = dll;
                monitors[dll] = dll;
            });
        var ports = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Enumerate<PortInfo>((nint p, int size, out int needed, out int count) =>
            EnumPortsW(null, 2, p, size, out needed, out count), port =>
        {
            var name = Text(port.Name);
            var reported = Text(port.Monitor);
            if (IsDevicePort(name, monitors.GetValueOrDefault(reported) ?? reported))
                ports.Add(name);
        });
        var queues = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        Enumerate<PrinterInfo>((nint p, int size, out int needed, out int count) =>
            EnumPrintersW(2 /* PRINTER_ENUM_LOCAL */, null, 2, p, size, out needed, out count), queue =>
        {
            var name = Text(queue.Name);
            const uint faxOrTerminalServices = 0x4000 | 0x8000;
            var targets = Text(queue.Port).Split(',', StringSplitOptions.TrimEntries);
            if ((queue.Attributes & faxOrTerminalServices) == 0 && name.Length > 0 && !name.Contains('\\') && !name.Any(char.IsControl) &&
                drivers.Contains(Text(queue.Driver)) && targets.All(ports.Contains))
                queues[name] = targets[0];
        });
        return queues;
    }

    internal static bool IsDevicePort(string port, string monitor)
    {
        if (string.IsNullOrWhiteSpace(port) || port.Contains('\\') || port.Contains('/') || port.Any(char.IsControl)) return false;
        // EnumPorts may identify plug-and-play USB and session-redirected ports with the same provider.
        if (monitor.Equals("Dynamic Print Monitor", StringComparison.OrdinalIgnoreCase))
            return NumberedDevice(port, "USB") || NumberedDevice(port, "DOT4_");
        // The local port monitor accepts arbitrary filenames as ports. Only its serial/parallel device ports qualify.
        if (monitor.Equals("localspl.dll", StringComparison.OrdinalIgnoreCase) || monitor.Equals("localmon.dll", StringComparison.OrdinalIgnoreCase) ||
            monitor.Equals("Local Monitor", StringComparison.OrdinalIgnoreCase))
            return port.Length >= 5 && port.EndsWith(':') &&
                (port.StartsWith("COM", StringComparison.OrdinalIgnoreCase) || port.StartsWith("LPT", StringComparison.OrdinalIgnoreCase)) &&
                port.AsSpan(3, port.Length - 4).IndexOfAnyExceptInRange('0', '9') < 0;
        return monitor.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) && !monitor.Equals("VirtualMon.dll", StringComparison.OrdinalIgnoreCase) &&
            !monitor.Equals("AppMon.dll", StringComparison.OrdinalIgnoreCase) &&
            !port.Equals("FILE:", StringComparison.OrdinalIgnoreCase) && !port.Equals("PORTPROMPT:", StringComparison.OrdinalIgnoreCase) &&
            !port.Equals("NUL:", StringComparison.OrdinalIgnoreCase) && !Path.IsPathRooted(port);
    }

    private static bool NumberedDevice(string name, string prefix) =>
        name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && name.Length > prefix.Length &&
        name.AsSpan(prefix.Length).IndexOfAnyExceptInRange('0', '9') < 0;

    // Only administrator-configured, eligible queues reach the driver. Discovery
    // must still work for other devices when a printer is removed or offline.
    internal static (PrinterResolution? Default, PrinterResolution[]? Supported) GetResolutions(string queueName)
    {
        try
        {
            if (!DeviceQueues().TryGetValue(queueName, out var port)) return (null, null);
            return QueryDriver(queueName, port);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or Win32Exception)
        {
            return (null, null);
        }
    }

    private static (PrinterResolution? Default, PrinterResolution[]? Supported) QueryDriver(string queueName, string port)
    {
        var dc = CreateDCW("WINSPOOL", queueName, null, 0);
        if (dc == 0) return (null, null);
        PrinterResolution current;
        try { current = DeviceResolution(dc); }
        finally { DeleteDC(dc); }
        if (!current.IsValid) return (null, null);
        // DC_ENUMRESOLUTIONS can include modes which require a different kind
        // of paper or driver option. Offer only modes we can actually select.
        var supported = new List<PrinterResolution> { current };
        foreach (var mode in NormalizeResolutions(current, DriverResolutions(queueName, port)).Skip(1))
        {
            try
            {
                DeleteDC(CreateModeContext(queueName, mode));
                supported.Add(mode);
            }
            catch (IOException) { /* Keep the verified modes, including the default. */ }
        }
        return (current, [.. supported]);
    }

    internal static PrinterResolution[] NormalizeResolutions(PrinterResolution current, IEnumerable<PrinterResolution> modes) =>
        [.. modes.Prepend(current).Where(mode => mode.IsValid).Distinct().Take(PrinterProtocol.MaxResolutions)];

    private static PrinterResolution DeviceResolution(nint dc) =>
        new(GetDeviceCaps(dc, 88) /* LOGPIXELSX */, GetDeviceCaps(dc, 90) /* LOGPIXELSY */);

    private static PrinterResolution[] DriverResolutions(string name, string port)
    {
        // DC_ENUMRESOLUTIONS returns pairs of LONG values. Some drivers only
        // expose their configured default via the printer DC.
        const ushort enumResolutions = 13;
        const int capacity = 8192;
        int count = DeviceCapabilitiesW(name, port, enumResolutions, 0, 0);
        if (count is <= 0 or > capacity) return [];
        // The native fill API has no size argument. Allow headroom in case the
        // driver settings change between the count and fill calls.
        var data = Marshal.AllocHGlobal(capacity * 8);
        try
        {
            int filled = DeviceCapabilitiesW(name, port, enumResolutions, data, 0);
            if (filled is <= 0 or > capacity) return [];
            var modes = new PrinterResolution[filled];
            for (int i = 0; i < filled; i++)
                modes[i] = new(Marshal.ReadInt32(data, i * 8), Marshal.ReadInt32(data, i * 8 + 4));
            return modes;
        }
        finally { Marshal.FreeHGlobal(data); }
    }

    private static nint CreatePrinterContext(string name, string port, PrinterResolution requested)
    {
        var dc = CreateDCW("WINSPOOL", name, null, 0);
        if (dc == 0) throw PrintingError("open the printer");
        if (DeviceResolution(dc) == requested) return dc;
        DeleteDC(dc);
        if (!requested.IsValid || !DriverResolutions(name, port).Contains(requested))
            throw new IOException($"The printer no longer offers {requested.X} x {requested.Y} DPI.");
        return CreateModeContext(name, requested);
    }

    private static nint CreateModeContext(string name, PrinterResolution requested)
    {
        // Start with the local driver's complete DEVMODEW including its private
        // bytes. Never accept a driver blob from the client or change queue defaults.
        nint dc;
        if (!OpenPrinterW(name, out var printer, 0)) throw PrintingError("open the printer settings");
        try
        {
            const int output = 2, input = 8, ok = 1;
            const int maxBytes = 2 * ushort.MaxValue; // dmSize + dmDriverExtra
            int bytes = DocumentPropertiesW(0, printer, name, 0, 0, 0);
            if (bytes is < 98 or > maxBytes) throw new IOException("Invalid printer settings size.");
            var mode = Marshal.AllocHGlobal(maxBytes);
            try
            {
                if (DocumentPropertiesW(0, printer, name, mode, 0, output) != ok)
                    throw PrintingError("read printer settings");
                ApplyResolution(mode, bytes, requested);
                if (DocumentPropertiesW(0, printer, name, mode, mode, input | output) != ok)
                    throw PrintingError("apply the requested resolution");
                dc = CreateDCW("WINSPOOL", name, null, mode);
                if (dc == 0) throw PrintingError("open the printer at the requested resolution");
            }
            finally { Marshal.FreeHGlobal(mode); }
        }
        finally { ClosePrinter(printer); }

        // Windows can silently substitute a supported mode during validation.
        // Check the effective DPI before initiating any irreversible spool work.
        if (DeviceResolution(dc) == requested) return dc;
        DeleteDC(dc);
        throw new IOException($"The printer driver did not accept {requested.X} x {requested.Y} DPI.");
    }

    internal static void ApplyResolution(nint mode, int bytes, PrinterResolution requested)
    {
        // DEVMODEW's fixed public prefix has identical layout on x86 and x64.
        const int size = 68, extra = 70, fields = 72, printQuality = 90, yResolution = 96;
        const int dmPrintQuality = 0x400, dmYResolution = 0x2000;
        if (!requested.IsValid || bytes < yResolution + sizeof(short) ||
            (ushort)Marshal.ReadInt16(mode, size) < yResolution + sizeof(short) ||
            (ushort)Marshal.ReadInt16(mode, size) + (ushort)Marshal.ReadInt16(mode, extra) > bytes)
            throw new IOException("Invalid printer resolution or device settings.");
        Marshal.WriteInt32(mode, fields, Marshal.ReadInt32(mode, fields) | dmPrintQuality | dmYResolution);
        Marshal.WriteInt16(mode, printQuality, checked((short)requested.X));
        Marshal.WriteInt16(mode, yResolution, checked((short)requested.Y));
    }

    internal static Task PrintRasterAsync(string queueName, Stream pixels, IReadOnlyList<RasterPage> pages,
        string title, CancellationToken token)
    {
        if (!pixels.CanRead || !pixels.CanSeek || pixels.Position != 0 || pixels.Length != PrinterProtocol.ValidatePages(pages))
            throw new InvalidDataException("A complete raster print job is required.");
        var requested = pages[0].Resolution;
        return Task.Run(() =>
        {
            token.ThrowIfCancellationRequested();
            if (!DeviceQueues().TryGetValue(queueName, out var port))
                throw new IOException("The selected Windows printer is unavailable.");
            RenderToQueue(queueName, port, requested, pixels, pages, title, token);
        }, token);
    }

    private static void RenderToQueue(string installed, string port, PrinterResolution requested, Stream pixels,
        IReadOnlyList<RasterPage> pages, string title, CancellationToken token)
    {
        var dc = CreatePrinterContext(installed, port, requested);
        try
        {
            var printableWidth = GetDeviceCaps(dc, 8); // HORZRES and VERTRES exclude hardware margins.
            var printableHeight = GetDeviceCaps(dc, 10);
            if (Math.Min(printableWidth, printableHeight) <= 0)
                throw new IOException("The Windows printer did not report a printable area.");
            using var registration = token.Register(() => CancelDC(dc));
            var sanitized = new string(title.Take(128).Where(c => !char.IsControl(c)).ToArray()).Trim();
            var info = new DocInfo { Size = Marshal.SizeOf<DocInfo>(), Name = sanitized.Length == 0 ? "BijouShare document" : sanitized };
            token.ThrowIfCancellationRequested();
            var buffer = GC.AllocateUninitializedArray<byte>((int)Math.Min(4 << 20, pages.Max(page => (long)page.ByteCount)));
            if (StartDocW(dc, ref info) <= 0) throw PrintingError("start the print job");
            var completed = false;
            try
            {
                foreach (var page in pages)
                {
                    token.ThrowIfCancellationRequested();
                    if (StartPage(dc) <= 0) throw PrintingError("start the page");
                    DrawPage(dc, pixels, page, printableWidth, printableHeight, buffer, token);
                    token.ThrowIfCancellationRequested();
                    if (EndPage(dc) <= 0) throw PrintingError("finish the page");
                }
                token.ThrowIfCancellationRequested();
                if (EndDoc(dc) <= 0) throw PrintingError("finish the print job");
                completed = true;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer);
                if (!completed) AbortDoc(dc);
            }
        }
        finally { DeleteDC(dc); }
    }

    internal static void DrawPage(nint dc, Stream pixels, RasterPage page, int printableWidth, int printableHeight,
        byte[] buffer, CancellationToken token)
    {
        // The raster and DC already have matching X and Y resolutions. A single
        // scale preserves the physical aspect ratio even for asymmetric modes.
        var scale = Math.Min(printableWidth / (double)page.Width, printableHeight / (double)page.Height);
        int w = Math.Clamp((int)Math.Round(page.Width * scale), 1, printableWidth);
        int h = Math.Clamp((int)Math.Round(page.Height * scale), 1, printableHeight);
        int stride = checked(page.Width * 4), capacity = buffer.Length / stride;
        if (capacity == 0) throw new InvalidDataException("A raster row exceeds the print buffer.");
        int top = 0;
        for (int row = 0; row < page.Height;)
        {
            token.ThrowIfCancellationRequested();
            var lines = Math.Min(capacity, page.Height - row);
            var length = checked(lines * stride);
            pixels.ReadExactly(buffer, 0, length);
            row += lines;
            // Round cumulative boundaries, never individual strip heights.
            int bottom = (int)(((long)row * h + page.Height / 2) / page.Height);
            if (bottom == top) continue;
            var header = new BitmapInfoHeader
            {
                Size = Marshal.SizeOf<BitmapInfoHeader>(), Width = page.Width, Height = -lines,
                Planes = 1, BitCount = 32, ImageSize = length
            };
            if (StretchDIBits(dc, (printableWidth - w) / 2, (printableHeight - h) / 2 + top, w, bottom - top,
                0, 0, page.Width, lines, buffer, ref header, 0, 0x00CC0020 /* SRCCOPY */) <= 0)
                throw PrintingError("draw a page strip");
            top = bottom;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BitmapInfoHeader
    {
        public int Size, Width, Height;
        public ushort Planes, BitCount;
        public int Compression, ImageSize, XPelsPerMeter, YPelsPerMeter, ColorsUsed, ImportantColors;
    }

    private delegate bool Inventory(nint buffer, int size, out int needed, out int count);

    private static void Enumerate<T>(Inventory inventory, Action<T> use) where T : struct
    {
        int capacity = 0;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            nint buffer = capacity == 0 ? 0 : Marshal.AllocHGlobal(capacity);
            try
            {
                if (inventory(buffer, capacity, out int needed, out int count))
                {
                    var width = Marshal.SizeOf<T>();
                    if (count < 0 || count > capacity / width) throw new IOException("Invalid printer inventory.");
                    for (int index = 0; index < count; index++) use(Marshal.PtrToStructure<T>(buffer + index * width));
                    return;
                }
                if (Marshal.GetLastWin32Error() != 122 || needed <= capacity || needed > 32 * 1024 * 1024)
                    throw PrintingError("read the local printer inventory");
                capacity = needed;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        throw new IOException("The printer inventory changed during enumeration. Refresh and try again.");
    }

    private static IOException PrintingError(string action) =>
        new($"Windows could not {action}.", new Win32Exception(Marshal.GetLastWin32Error()));
    private static string Text(nint ptr) => Marshal.PtrToStringUni(ptr) ?? "";

    [StructLayout(LayoutKind.Sequential)]
    private struct PrinterInfo
    {
        public nint Server, Name, Share, Port, Driver, Comment, Location, DevMode, Separator, Processor, DataType, Parameters, Security;
        public uint Attributes, Priority, DefaultPriority, Start, Until, Status, JobCount, AveragePpm;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct DriverInfo
    {
        public uint Version;
        public nint Name, Environment, DriverPath, DataFile, Config, Help, Dependencies, Monitor, DataType, PreviousNames;
        public long Date, DriverVersion;
        public nint Manufacturer, Url, Hardware, Provider, Processor, VendorSetup, Profiles, Inf;
        public uint Attributes;
        public nint CoreDependencies;
        public long MinDate, MinVersion;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct PortInfo
    {
        public nint Name, Monitor, Description;
        public uint Type, Reserved;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct MonitorInfo { public nint Name, Environment, Dll; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct DocInfo
    {
        public int Size;
        public string Name;
        public nint Output, DataType;
        public uint Type;
    }
    [DllImport("winspool.drv", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool EnumPrintersW(uint flags, string? server, uint level, nint data, int size, out int needed, out int count);
    [DllImport("winspool.drv", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool EnumPrinterDriversW(string? server, string? environment, uint level, nint data, int size, out int needed, out int count);
    [DllImport("winspool.drv", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool EnumPortsW(string? server, uint level, nint data, int size, out int needed, out int count);
    [DllImport("winspool.drv", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool EnumMonitorsW(string? server, uint level, nint data, int size, out int needed, out int count);
    [DllImport("winspool.drv", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int DeviceCapabilitiesW(string name, string port, ushort capability, nint output, nint mode);
    [DllImport("winspool.drv", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool OpenPrinterW(string name, out nint printer, nint defaults);
    [DllImport("winspool.drv", SetLastError = true)]
    private static extern bool ClosePrinter(nint printer);
    [DllImport("winspool.drv", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int DocumentPropertiesW(nint window, nint printer, string name, nint output, nint input, int mode);
    [DllImport("gdi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint CreateDCW(string driver, string device, string? output, nint devMode);
    [DllImport("gdi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int StartDocW(nint dc, ref DocInfo info);
    [DllImport("gdi32.dll", SetLastError = true)] private static extern int EndDoc(nint dc);
    [DllImport("gdi32.dll", SetLastError = true)] private static extern int StartPage(nint dc);
    [DllImport("gdi32.dll", SetLastError = true)] private static extern int EndPage(nint dc);
    [DllImport("gdi32.dll")] private static extern int AbortDoc(nint dc);
    [DllImport("gdi32.dll")] private static extern bool CancelDC(nint dc);
    [DllImport("gdi32.dll")] private static extern bool DeleteDC(nint dc);
    [DllImport("gdi32.dll")] private static extern int GetDeviceCaps(nint dc, int index);
    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern int StretchDIBits(nint dc, int x, int y, int w, int h, int sourceX, int sourceY, int sourceW,
        int sourceH, [In] byte[] pixels, ref BitmapInfoHeader bitmapInfo, uint usage, uint operation);
}
