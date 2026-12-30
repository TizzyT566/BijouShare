using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text.Json;
using BijouShare.Shared;

namespace BijouShare.Client;

internal sealed record ClientChange(string Title, string Description);

internal sealed record ClientChangelog(Version Version, ClientChange[] Changes)
{
    private const int MaxBytes = 256 * 1024;

    internal static ClientChangelog[] Parse(ReadOnlySpan<byte> json, Version installed, Version target)
    {
        if (json.Length is 0 or > MaxBytes) throw new InvalidDataException("Invalid changelog size.");
        var releases = JsonSerializer.Deserialize<ClientChangelog[]>(json, Wire.Json);
        if (releases is not { Length: > 0 } || releases[0]?.Version != target)
            throw new InvalidDataException("The changelog does not match the update.");
        Version? previous = null;
        foreach (var entry in releases)
        {
            if (entry?.Version is not { Build: >= 0, Revision: -1 } version ||
                previous != null && version >= previous || entry.Changes is not { Length: > 0 } ||
                entry.Changes.Any(change => change == null || string.IsNullOrWhiteSpace(change.Title) ||
                    string.IsNullOrWhiteSpace(change.Description)))
                throw new InvalidDataException("Invalid client changelog.");
            previous = version;
        }
        return releases.TakeWhile(entry => entry.Version > installed).ToArray();
    }

    // Call only after verifying the package. Open the database read-only and
    // read one named stream. No installation session or custom actions run.
    internal static ClientChangelog[] ReadPackage(string package, Version installed, Version target)
    {
        static void Check(uint result)
        {
            if (result != 0) throw new Win32Exception((int)result);
        }

        uint database = 0, view = 0, row = 0;
        try
        {
            Check(MsiOpenDatabaseW(package, IntPtr.Zero, out database));
            Check(MsiDatabaseOpenViewW(database,
                "SELECT `Data` FROM `Binary` WHERE `Name` = 'BijouShareChangelog'", out view));
            Check(MsiViewExecute(view, 0));
            var result = MsiViewFetch(view, out row);
            if (result == 259) return []; // ERROR_NO_MORE_ITEMS on older installers.
            Check(result);
            uint length = 0;
            Check(MsiRecordReadStream(row, 1, null, ref length));
            if (length is 0 or > MaxBytes) throw new InvalidDataException("Invalid changelog size.");
            var bytes = new byte[length];
            Check(MsiRecordReadStream(row, 1, bytes, ref length));
            if (length != bytes.Length) throw new EndOfStreamException();
            return Parse(bytes, installed, target);
        }
        finally
        {
            if (row != 0) MsiCloseHandle(row);
            if (view != 0) MsiCloseHandle(view);
            if (database != 0) MsiCloseHandle(database);
        }
    }

    [DllImport("msi.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint MsiOpenDatabaseW(string path, IntPtr mode, out uint database);
    [DllImport("msi.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint MsiDatabaseOpenViewW(uint database, string query, out uint view);
    [DllImport("msi.dll", ExactSpelling = true)]
    private static extern uint MsiViewExecute(uint view, uint arguments);
    [DllImport("msi.dll", ExactSpelling = true)]
    private static extern uint MsiViewFetch(uint view, out uint record);
    [DllImport("msi.dll", ExactSpelling = true)]
    private static extern uint MsiRecordReadStream(uint record, uint field, [Out] byte[]? bytes, ref uint count);
    [DllImport("msi.dll", ExactSpelling = true)]
    private static extern uint MsiCloseHandle(uint handle);
}
