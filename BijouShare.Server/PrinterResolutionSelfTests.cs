using System.Runtime.InteropServices;
using BijouShare.Shared;

namespace BijouShare.Server;

internal static class PrinterResolutionSelfTests
{
    internal static void Run(Action<bool, string> check)
    {
        var standard = new PrinterResolution(600, 600);
        var selected = new PrinterResolution(600, 1200);
        var modes = WindowsPrinters.NormalizeResolutions(standard,
            [selected, new(0, 600), standard, new(600, short.MaxValue + 1), selected]);
        check(modes.SequenceEqual([standard, selected]), "Offer unique positive printer modes and retain both DPI axes.");
        check(WindowsPrinters.NormalizeResolutions(standard, []).SequenceEqual([standard]),
            "Keep the effective printer default even if the driver lists no modes.");
        var many = Enumerable.Range(1, 500).Select(x => new PrinterResolution(x, x));
        var bounded = WindowsPrinters.NormalizeResolutions(standard, many);
        check(bounded.Length == PrinterProtocol.MaxResolutions && bounded[0] == standard,
            "Preserve the default when limiting the number of printer modes.");
        CheckDriverSettings(check, selected);
        CheckRasterBands(check);
    }

    private static void CheckDriverSettings(Action<bool, string> check, PrinterResolution selected)
    {
        // DEVMODEW with a synthetic vendor-specific tail. Only the two DPI
        // fields and flags may change when applying the client's selection.
        var expected = Enumerable.Repeat((byte)0xA5, 220 + 32).ToArray();
        BitConverter.GetBytes((short)220).CopyTo(expected, 68);
        BitConverter.GetBytes((short)32).CopyTo(expected, 70);
        BitConverter.GetBytes(0x11).CopyTo(expected, 72);
        var mode = Marshal.AllocHGlobal(expected.Length);
        try
        {
            Marshal.Copy(expected, 0, mode, expected.Length);
            WindowsPrinters.ApplyResolution(mode, expected.Length, selected);
            BitConverter.GetBytes(0x2411).CopyTo(expected, 72);
            BitConverter.GetBytes((short)selected.X).CopyTo(expected, 90);
            BitConverter.GetBytes((short)selected.Y).CopyTo(expected, 96);
            var actual = new byte[expected.Length];
            Marshal.Copy(mode, actual, 0, actual.Length);
            check(expected.SequenceEqual(actual), "Preserve unrelated public and private driver settings.");
            bool Rejects(int bytes, PrinterResolution value)
            {
                try { WindowsPrinters.ApplyResolution(mode, bytes, value); return false; }
                catch (IOException) { return true; }
            }
            check(Rejects(expected.Length - 1, selected) && Rejects(expected.Length, new(600, -1)),
                "Reject truncated settings and invalid DPI selections.");
            Marshal.WriteInt16(mode, 68, 96);
            check(Rejects(expected.Length, selected), "Reject DEVMODEW without a vertical resolution field.");
        }
        finally { Marshal.FreeHGlobal(mode); }
    }

    private static void CheckRasterBands(Action<bool, string> check)
    {
        // Real GDI drawing using only a memory target, without opening a printer.
        var page = new RasterPage(3, 5, 600, 1200);
        var header = new byte[40];
        header[0] = 40;
        BitConverter.GetBytes(page.Width).CopyTo(header, 4);
        BitConverter.GetBytes(-page.Height).CopyTo(header, 8);
        header[12] = 1;
        header[14] = 32;
        var dc = CreateCompatibleDC(0);
        if (dc == 0) throw new IOException("Could not create the test memory DC.");
        try
        {
            var bitmap = CreateDIBSection(dc, header, 0, out _, 0, 0);
            if (bitmap == 0) throw new IOException("Could not create the test bitmap.");
            var previous = SelectObject(dc, bitmap);
            try
            {
                using var pixels = new MemoryStream();
                for (int y = 0; y < page.Height; y++)
                    for (int x = 0; x < page.Width; x++)
                        pixels.Write([0x7F, (byte)(x + 1), (byte)(y + 1), 0]);
                pixels.Position = 0;
                WindowsPrinters.DrawPage(dc, pixels, page, page.Width, page.Height, new byte[page.Width * 4 * 2], default);
                bool correct = pixels.Position == pixels.Length;
                for (int y = 0; y < page.Height; y++)
                    for (int x = 0; x < page.Width; x++)
                        correct &= GetPixel(dc, x, y) == (uint)(0x7F0000 | (x + 1) << 8 | (y + 1));
                check(correct, "Render complete top-down BGRX bands and the final partial band in the correct order.");
            }
            finally { SelectObject(dc, previous); DeleteObject(bitmap); }
        }
        finally { DeleteDC(dc); }
    }

    [DllImport("gdi32.dll")] private static extern nint CreateCompatibleDC(nint dc);
    [DllImport("gdi32.dll")] private static extern nint CreateDIBSection(nint dc, byte[] header, uint usage, out nint bits, nint section, uint offset);
    [DllImport("gdi32.dll")] private static extern nint SelectObject(nint dc, nint obj);
    [DllImport("gdi32.dll")] private static extern uint GetPixel(nint dc, int x, int y);
    [DllImport("gdi32.dll")] private static extern bool DeleteObject(nint obj);
    [DllImport("gdi32.dll")] private static extern bool DeleteDC(nint dc);
}
