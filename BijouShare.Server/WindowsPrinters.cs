using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Windows.Data.Pdf;
using Windows.Graphics.Imaging;
using Windows.Storage.Streams;

namespace BijouShare.Server;

internal static class WindowsPrinters
{
    internal const int MaxPdfBytes = 32 * 1024 * 1024;
    private const int MaxPages = 100;
    private const int MaxSide = 4096;
    private const long MaxPagePixels = 6_000_000, MaxDocumentPixels = 256_000_000;
    private const double RasterDpi = 150;

    internal static string[] ListQueues()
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
        var queues = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        Enumerate<PrinterInfo>((nint p, int size, out int needed, out int count) =>
            EnumPrintersW(2 /* PRINTER_ENUM_LOCAL */, null, 2, p, size, out needed, out count), queue =>
        {
            var name = Text(queue.Name);
            const uint faxOrTerminalServices = 0x4000 | 0x8000;
            if ((queue.Attributes & faxOrTerminalServices) == 0 && name.Length > 0 && !name.Contains('\\') && !name.Any(char.IsControl) &&
                drivers.Contains(Text(queue.Driver)) && Text(queue.Port).Split(',').All(port => ports.Contains(port.Trim())))
                queues.Add(name);
        });
        return [.. queues];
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

    internal static Task PrintPdfAsync(string queueName, Stream pdf, string title, CancellationToken token)
    {
        // The receiver supplies a completed, seekable upload. No path or device name from the PDF is used.
        if (!pdf.CanRead || !pdf.CanSeek || pdf.Length is <= 0 or > MaxPdfBytes || pdf.Position != 0)
            throw new InvalidDataException("The print job requires a complete PDF of up to 32 MiB.");
        return Task.Run(() =>
        {
            token.ThrowIfCancellationRequested();
            var installed = ListQueues().FirstOrDefault(q => q.Equals(queueName, StringComparison.OrdinalIgnoreCase))
                ?? throw new IOException("The selected Windows printer is unavailable.");
            RenderToQueue(installed, pdf, title, token);
        }, token);
    }

    private static void RenderToQueue(string installed, Stream pdf, string title, CancellationToken token)
    {
        using var input = pdf.AsRandomAccessStream();
        var document = OpenPdf(input, token);
        var dc = CreateDCW("WINSPOOL", installed, null, 0);
        if (dc == 0) throw PrintingError("open the printer");
        try
        {
            var printableWidth = GetDeviceCaps(dc, 8); // HORZRES and VERTRES exclude hardware margins.
            var printableHeight = GetDeviceCaps(dc, 10);
            var dpiX = GetDeviceCaps(dc, 88);
            var dpiY = GetDeviceCaps(dc, 90);
            if (Math.Min(printableWidth, printableHeight) <= 0 || Math.Min(dpiX, dpiY) <= 0)
                throw new IOException("The Windows printer did not report a printable area.");
            using var registration = token.Register(() => CancelDC(dc));
            var sanitized = new string(title.Take(128).Where(c => !char.IsControl(c)).ToArray()).Trim();
            var info = new DocInfo { Size = Marshal.SizeOf<DocInfo>(), Name = sanitized.Length == 0 ? "BijouShare document" : sanitized };
            token.ThrowIfCancellationRequested();
            if (StartDocW(dc, ref info) <= 0) throw PrintingError("start the print job");
            var completed = false;
            try
            {
                RenderPages(document, token, (bitmap, width, height) =>
                {
                    var scale = Math.Min(printableWidth / (width * (double)dpiX), printableHeight / (height * (double)dpiY));
                    int w = Math.Clamp((int)Math.Round(width * dpiX * scale), 1, printableWidth);
                    int h = Math.Clamp((int)Math.Round(height * dpiY * scale), 1, printableHeight);
                    if (StartPage(dc) <= 0) throw PrintingError("start the page");
                    var pin = GCHandle.Alloc(bitmap, GCHandleType.Pinned);
                    try
                    {
                        var address = pin.AddrOfPinnedObject();
                        int pixels = BinaryPrimitives.ReadInt32LittleEndian(bitmap.AsSpan(10));
                        if (StretchDIBits(dc, (printableWidth - w) / 2, (printableHeight - h) / 2, w, h, 0, 0, width, height,
                            address + pixels, address + 14, 0, 0x00CC0020 /* SRCCOPY */) <= 0)
                            throw PrintingError("draw the page");
                    }
                    finally { pin.Free(); }
                    token.ThrowIfCancellationRequested();
                    if (EndPage(dc) <= 0) throw PrintingError("finish the page");
                });
                token.ThrowIfCancellationRequested();
                if (EndDoc(dc) <= 0) throw PrintingError("finish the print job");
                completed = true;
            }
            finally { if (!completed) AbortDoc(dc); }
        }
        finally { DeleteDC(dc); }
    }

    private static PdfDocument OpenPdf(IRandomAccessStream input, CancellationToken token)
    {
        try
        {
            var doc = PdfDocument.LoadFromStreamAsync(input).AsTask(token).GetAwaiter().GetResult();
            if (doc.PageCount is 0 or > MaxPages)
                throw new InvalidDataException("Print a PDF containing between 1 and 100 pages.");
            return doc;
        }
        catch (Exception ex) when (ex is COMException or UnauthorizedAccessException or ArgumentException)
        {
            throw new InvalidDataException("Windows could not open the PDF. Use a readable PDF without a password.", ex);
        }
    }

    private static void RenderPages(PdfDocument document, CancellationToken token, Action<byte[], int, int> draw)
    {
        long totalPixels = 0;
        for (uint index = 0; index < document.PageCount; index++)
        {
            token.ThrowIfCancellationRequested();
            using var page = document.GetPage(index);
            var size = page.Size;
            if (!double.IsFinite(size.Width) || !double.IsFinite(size.Height) || size.Width <= 0 || size.Height <= 0)
                throw new InvalidDataException("The PDF contains an invalid page size.");
            var scale = Math.Min(RasterDpi / 96, Math.Min(MaxSide / Math.Max(size.Width, size.Height),
                Math.Sqrt(MaxPagePixels / (size.Width * size.Height))));
            int w = Math.Clamp((int)(size.Width * scale), 1, MaxSide);
            int h = Math.Clamp((int)(size.Height * scale), 1, MaxSide);
            totalPixels += (long)w * h;
            if (totalPixels > MaxDocumentPixels) throw new InvalidDataException("The document exceeds the print job's raster limit.");
            using var output = new InMemoryRandomAccessStream();
            var options = new PdfPageRenderOptions
            {
                DestinationWidth = (uint)w, DestinationHeight = (uint)h, BitmapEncoderId = BitmapEncoder.BmpEncoderId,
                BackgroundColor = Windows.UI.Color.FromArgb(255, 255, 255, 255)
            };
            page.RenderToStreamAsync(output, options).AsTask(token).GetAwaiter().GetResult();
            if (output.Size < 54 || output.Size > 4096UL + (ulong)w * (ulong)h * 4 + (ulong)h * 3)
                throw new InvalidDataException("The PDF renderer returned an invalid bitmap size.");
            output.Seek(0);
            var bitmap = new byte[(int)output.Size];
            using var stream = output.AsStreamForRead();
            stream.ReadExactly(bitmap);
            if (!IsRenderedBitmap(bitmap, w, h))
                throw new InvalidDataException("The PDF renderer returned an unsupported page bitmap.");
            token.ThrowIfCancellationRequested();
            draw(bitmap, w, h);
        }
    }

    private static bool IsRenderedBitmap(ReadOnlySpan<byte> data, int w, int h)
    {
        if (data.Length < 54 || !data[..2].SequenceEqual("BM"u8)) return false;
        int offset = BinaryPrimitives.ReadInt32LittleEndian(data[10..]);
        int header = BinaryPrimitives.ReadInt32LittleEndian(data[14..]);
        int depth = BinaryPrimitives.ReadUInt16LittleEndian(data[28..]);
        int mode = BinaryPrimitives.ReadInt32LittleEndian(data[30..]);
        int height = BinaryPrimitives.ReadInt32LittleEndian(data[22..]);
        return header >= 40 && offset >= 54 && offset <= data.Length && header <= offset - 14 &&
            BinaryPrimitives.ReadInt32LittleEndian(data[18..]) == w && (height == h || height == -h) &&
            BinaryPrimitives.ReadUInt16LittleEndian(data[26..]) == 1 && depth is 24 or 32 &&
            (mode == 0 || (mode == 3 && depth == 32 && offset >= 66)) &&
            BinaryPrimitives.ReadInt32LittleEndian(data[46..]) == 0 &&
            (long)((w * depth + 31) / 32 * 4) * h <= data.Length - offset;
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
        int sourceH, nint pixels, nint bitmapInfo, uint usage, uint operation);
}
