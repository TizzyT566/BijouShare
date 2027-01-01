using BijouShare.Server;
using BijouShare.Shared;

namespace BijouShare.Client;

internal static class DropInbox
{
    // The atomic rename is final even if the subsequent DropFinish RPC fails.
    internal sealed class ConfirmationFailed(string fileName, Exception cause)
        : IOException("The file was saved, but delivery could not be confirmed.", cause)
    {
        internal string FileName { get; } = fileName;
    }

    // A confirmed receive is written to a fresh, private name first. Pin every
    // directory and rename the verified object without replacing another file.
    internal static async Task<string> SaveAsync(string destination, string name, long length,
        Func<Stream, Func<Task>, Task> receive, CancellationToken token)
    {
        if (!PeerProtocol.ValidName(name) || length is < 0 or > PeerProtocol.MaxFileSize)
            throw new InvalidDataException("Invalid Data Drop offer.");
        using var folder = SharingPaths.Destination(destination);
        var drive = new DriveInfo(destination[..3]);
        if (length > drive.AvailableFreeSpace) throw new IOException("Insufficient space for this file.");
        var temp = Path.Join(destination, $".bijoushare-{Guid.NewGuid():N}.partial");
        ExportPathGuard.FileKey? key = null;
        string? saved = null;
        try
        {
            await using var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.Read,
                65536, FileOptions.Asynchronous | FileOptions.SequentialScan);
            key = ExportPathGuard.Verify(output.SafeFileHandle, temp).Key;
            // Preserve Windows' normal downloaded-file protections on file systems
            // with alternate streams. The user never supplies the stream name.
            if (drive.DriveFormat is "NTFS" or "ReFS")
                File.WriteAllText(temp + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n");
            await receive(output, async () =>
            {
                await output.FlushAsync(token);
                if (output.Length != length) throw new InvalidDataException("Incomplete Data Drop file.");
                await output.DisposeAsync();
                using var handle = ExportPathGuard.OpenChecked(temp, AccessMask.Delete, key!.Value);
                for (int i = 0; i <= 999; ++i)
                {
                    token.ThrowIfCancellationRequested();
                    var candidate = UniqueName(name, i);
                    if (candidate.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase) ||
                        candidate.Equals("autorun.inf", StringComparison.OrdinalIgnoreCase)) continue;
                    var path = Path.Join(destination, candidate);
                    using var target = ExportPathGuard.Acquire(path);
                    if (target.Exists) continue;
                    try { target.RenameToHere(handle, false); }
                    catch (IOException e) when ((e.HResult & 0xffff) is 80 or 183) { continue; }
                    key = null;
                    saved = candidate;
                    return;
                }
                throw new IOException("Too many files have this name.");
            });
            return saved ?? throw new InvalidDataException("The transfer did not complete.");
        }
        catch (Exception ex) when (saved != null)
        {
            throw new ConfirmationFailed(saved, ex);
        }
        finally
        {
            if (key is { } expected)
            {
                try
                {
                    using var cleanup = ExportPathGuard.OpenChecked(temp, AccessMask.Delete, expected);
                    ExportPathGuard.Delete(cleanup);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }
    }

    private static string UniqueName(string name, int index)
    {
        if (index == 0) return name;
        var extension = Path.GetExtension(name);
        var stem = Path.GetFileNameWithoutExtension(name);
        var suffix = $" ({index})" + extension;
        if (suffix.Length >= 255) throw new IOException("The filename is too long to add a number.");
        var length = Math.Min(stem.Length, 255 - suffix.Length);
        if (length > 0 && char.IsHighSurrogate(stem[length - 1])) length--;
        return stem[..length] + suffix;
    }
}
