using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using BijouShare.Shared;
using Microsoft.Win32.SafeHandles;

namespace BijouShare.Server;

// Hold the directory chain for the duration of a pathname operation. Open each
// component itself, never its reparse target. Validate the object Windows actually
// opened, including short names and changes made outside BijouShare.
internal sealed class ExportPathGuard : IDisposable
{
    private const uint NoFollow = 0x00200000, BackupSemantics = 0x02000000;
    private const FileShare Shared = FileShare.ReadWrite | FileShare.Delete;
    private readonly List<SafeFileHandle> pins = [];
    internal readonly record struct FileKey(uint Volume, uint High, uint Low);
    private NativeInfo? metadata;
    internal NativeInfo Metadata => metadata ?? throw new FileNotFoundException();
    internal FileKey? Key => metadata?.Key;
    internal bool Exists => metadata.HasValue;
    internal bool Directory => metadata is { IsDirectory: true };
    internal bool ParentExists { get; private set; }
    internal SafeFileHandle Leaf => Exists ? pins[^1] : throw new FileNotFoundException();

    private readonly string path;
    private ExportPathGuard(string path) => this.path = path;

    internal static ExportPathGuard Acquire(string path, bool pinDirectory = false)
    {
        var guard = new ExportPathGuard(path);
        try
        {
            var root = Path.GetPathRoot(path);
            if (root is not { Length: 3 } || !char.IsAsciiLetter(root[0]) || root[1..] != @":\")
                throw new UnauthorizedAccessException();
            var current = root;
            while (true)
            {
                bool leaf = current.Length == path.Length;
                guard.ParentExists = leaf;
                // Attribute-only handles do not prevent directory renames. Request
                // traverse access on ancestors and omit FILE_SHARE_DELETE.
                bool pin = !leaf || pinDirectory;
                var handle = Open(current, AccessMask.ReadAttributes | (pin ? 0x20u : 0),
                    pin ? FileShare.ReadWrite : Shared);
                if (handle.IsInvalid)
                {
                    int error = Marshal.GetLastPInvokeError();
                    handle.Dispose();
                    if (error is 2 or 3) return guard;
                    throw new UnauthorizedAccessException();
                }
                guard.pins.Add(handle);
                var info = Inspect(handle, current);
                if (leaf)
                {
                    guard.metadata = info;
                    return guard;
                }
                // A verified regular file cannot serve as a parent. Treat it like a
                // missing directory. Inspect has already rejected links and aliases.
                if (!info.IsDirectory) return guard;
                int end = path.IndexOf('\\', current.Length + (current == root ? 0 : 1));
                current = end < 0 ? path : path[..end];
            }
        }
        catch { guard.Dispose(); throw; }
    }

    // Used while enumerating an already pinned directory. Fail closed on
    // inaccessible entries and on files with more than one filesystem name.
    internal static bool TryInspectChild(string path, bool directory, out NativeInfo metadata)
    {
        using var handle = Open(path, AccessMask.ReadAttributes, Shared);
        metadata = handle.IsInvalid ? default : Inspect(handle, path);
        return !handle.IsInvalid && metadata.IsDirectory == directory;
    }

    internal static NativeInfo Verify(SafeFileHandle handle, string path, FileKey? expected = null)
    {
        var info = Inspect(handle, path);
        if (expected.HasValue && info.Key != expected) throw new UnauthorizedAccessException();
        return info;
    }

    internal static SafeFileHandle PinDirectory(string path, FileKey expected)
    {
        var handle = Open(path, AccessMask.ReadAttributes | AccessMask.Execute, FileShare.ReadWrite);
        try
        {
            if (handle.IsInvalid) throw new UnauthorizedAccessException();
            var info = Inspect(handle, path);
            if (info.Key != expected || (info.Attributes & FileAttributes.Directory) == 0)
                throw new UnauthorizedAccessException();
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }

    internal static SafeFileHandle OpenChecked(string path, uint access, FileKey expected)
    {
        var handle = Open(path, access | AccessMask.ReadAttributes,
            (access & AccessMask.Delete) != 0 ? FileShare.ReadWrite : Shared);
        try
        {
            if (handle.IsInvalid) ThrowWindowsError();
            Verify(handle, path, expected);
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }

    internal static void CreateFolder(string path)
    {
        // Create exactly one child. Directory.CreateDirectory may create parents
        // which the caller has no permission to create.
        if (!CreateDirectoryW(@"\\?\" + path, 0)) ThrowWindowsError();
    }

    internal static void Delete(SafeFileHandle handle)
    {
        // Mark this exact object for removal. Prefer unlink semantics so a mapped
        // file can still service paging reads through its original handle.
        if (SetFileInformationByHandle(handle, 21, [3, 0, 0, 0], 4)) return;
        if (Marshal.GetLastPInvokeError() is not (1 or 50 or 87) ||
            !SetFileInformationByHandle(handle, 4, [1, 0, 0, 0], 4))
            ThrowWindowsError();
    }

    internal void RenameToHere(SafeFileHandle handle, bool replace)
    {
        // FILE_RENAME_INFO with a null RootDirectory and an absolute destination.
        var name = Encoding.Unicode.GetBytes(@"\\?\" + path);
        int lengthOffset = 2 * IntPtr.Size;
        byte[] info = new byte[lengthOffset + 4 + name.Length + 2];
        info[0] = replace ? (byte)1 : (byte)0;
        BinaryPrimitives.WriteInt32LittleEndian(info.AsSpan(lengthOffset), name.Length);
        name.CopyTo(info, lengthOffset + 4);
        // NTFS refuses to replace an open destination, even our own inspection
        // handle. Keep every ancestor pinned through the atomic rename.
        if (replace)
        {
            if (Directory || !Exists) throw new UnauthorizedAccessException();
            Leaf.Dispose();
        }
        if (!SetFileInformationByHandle(handle, 3, info, info.Length)) ThrowWindowsError();
    }

    private static SafeFileHandle Open(string path, uint access, FileShare share) =>
        CreateFileW(@"\\?\" + path, access, share, 0, 3, BackupSemantics | NoFollow, 0);

    private static NativeInfo Inspect(SafeFileHandle handle, string expected)
    {
        if (!GetFileInformationByHandle(handle, out var info) ||
            (info.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Device)) != 0 ||
            ((info.Attributes & FileAttributes.Directory) == 0 && info.Links != 1))
            throw new UnauthorizedAccessException();

        // The normalized long DOS path must match the authorized spelling. In
        // particular, an 8.3 alias must not bypass path-specific denies.
        var buffer = ArrayPool<char>.Shared.Rent(expected.Length + 5);
        try
        {
            uint length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Length, 0);
            if (length != expected.Length + 4 || !buffer.AsSpan(0, 4).SequenceEqual(@"\\?\") ||
                !buffer.AsSpan(4, expected.Length).Equals(expected, StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException();
        }
        finally { ArrayPool<char>.Shared.Return(buffer); }
        return info;
    }

    private static void ThrowWindowsError()
    {
        int hr = Marshal.GetHRForLastWin32Error();
        var error = Marshal.GetExceptionForHR(hr);
        throw error is UnauthorizedAccessException or IOException ? error : new IOException("Windows rejected the file operation.", hr);
    }

    public void Dispose()
    {
        for (int i = pins.Count - 1; i >= 0; i--) pins[i].Dispose();
        pins.Clear();
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NativeInfo
    {
        internal FileAttributes Attributes;
        internal System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
        internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        internal readonly FileKey Key => new(Volume, IndexHigh, IndexLow);
        internal readonly bool IsDirectory => (Attributes & FileAttributes.Directory) != 0;
        internal readonly long Length => IsDirectory ? 0 : ((long)SizeHigh << 32) | SizeLow;
        internal readonly DateTime CreationTimeUtc => Utc(Created);
        internal readonly DateTime LastAccessTimeUtc => Utc(Accessed);
        internal readonly DateTime LastWriteTimeUtc => Utc(Written);

        private static DateTime Utc(System.Runtime.InteropServices.ComTypes.FILETIME time) =>
            DateTime.FromFileTimeUtc(((long)time.dwHighDateTime << 32) | (uint)time.dwLowDateTime);
    }

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, FileShare share, nint security, uint creation, uint flags, nint template);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateDirectoryW(string path, nint security);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out NativeInfo info);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, [Out] char[] buffer, uint length, uint flags);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind, byte[] info, int length);
}
