using System.IO.Enumeration;
using System.Security.AccessControl;
using System.Security.Principal;
using DokanNet;
using BijouShare.Shared;
using DokanAccess = DokanNet.FileAccess;

namespace BijouShare.Client;

public sealed class DriveOperations(IRemoteConnection connection, ILogger<DriveOperations> logger,
    string initialVolumeName = ClientSettings.DefaultDriveName, TransferMeter? transfers = null) : IDokanOperations
{
    private int labelRootOpen;
    internal Func<bool> PrefetchEnabled { get; init; } = static () => false;
    // A fixed number of slots bounds memory even when many files are open.
    private sealed record ReadWindow(Context Owner, long Offset, byte[] Data, long Expires);
    private readonly ReadWindow?[] readWindows = new ReadWindow?[16];
    private ref ReadWindow? WindowFor(Context c) => ref readWindows[(uint)c.Handle.GetHashCode() % (uint)readWindows.Length];
    private void DropWindow(Context c)
    {
        ref var slot = ref WindowFor(c);
        var window = Volatile.Read(ref slot);
        if (window?.Owner == c) Interlocked.CompareExchange(ref slot, null, window);
    }
    internal MountLogonAccess? LogonAccess { private get; init; }

    internal void ExpectLabelRootOpen() => Volatile.Write(ref labelRootOpen, 1);
    internal bool FinishLabelRootOpen() => Interlocked.Exchange(ref labelRootOpen, 0) == 2;

    private sealed class Context(Guid handle, long generation)
    {
        public Guid Handle { get; } = handle;
        public long Generation { get; } = generation;
        public int Cleaned;
        public int Closed;
        public bool ArchiveReadAhead;
        public bool DirectReads;
        public bool Compression;
        public int Confidence;
        public long PreviousReadEnd = -1;
        public long PreviousReadAt;
        public long RetryReadAheadAt;
    }
    private static FileInformation Info(RemoteEntry entry) => new()
    {
        FileName = entry.Name,
        Attributes = entry.Attributes,
        Length = entry.Length,
        CreationTime = entry.CreationTime.ToLocalTime(),
        LastAccessTime = entry.LastAccessTime.ToLocalTime(),
        LastWriteTime = entry.LastWriteTime.ToLocalTime()
    };
    private RemoteReply Send(RpcRequest request, IDokanFileInfo? info = null, bool useHandle = true)
    {
        if (useHandle && info?.Context is Context c && c.Handle != Guid.Empty)
        {
            if (Volatile.Read(ref c.Closed) != 0)
                throw new RemoteException("InvalidHandle");
            return connection.Call(request with
            {
                Handle = c.Handle
            }, c.Generation);
        }
        return connection.Call(request);
    }
    private static NtStatus Status(Exception ex) => ex switch
    {
        RemoteException r => r.Code switch
        {
            "AccessDenied" => NtStatus.AccessDenied,
            "NotFound" => NtStatus.ObjectNameNotFound,
            "PathNotFound" => NtStatus.ObjectPathNotFound,
            "Exists" => NtStatus.ObjectNameCollision,
            "SharingViolation" => NtStatus.SharingViolation,
            "LockViolation" => NtStatus.FileLockConflict,
            "RangeNotLocked" => NtStatus.RangeNotLocked,
            "NotEmpty" => NtStatus.DirectoryNotEmpty,
            "NotADirectory" => NtStatus.NotADirectory,
            "IsDirectory" => unchecked((NtStatus)0xC00000BA),
            "InvalidHandle" => NtStatus.FileClosed,
            "InvalidParameter" => NtStatus.InvalidParameter,
            "Unsupported" or "HybridUnavailable" => unchecked((NtStatus)0xC00000BB),
            "DiskFull" => NtStatus.DiskFull,
            "TooManyOpenFiles" => NtStatus.TooManyOpenedFiles,
            "Disconnected" => unchecked((NtStatus)0xC000009D),
            "OutcomeUnknown" => unchecked((NtStatus)0xC0000185), // STATUS_IO_DEVICE_ERROR
            "Timeout" => NtStatus.IoTimeout,
            "PendingApproval" or "EnrollmentReplaced" or "DeviceRejected" or "DeviceBlocked" or "ServerIdentityChanged" or "ServerIdentityConflict" or "AuthenticationFailed" => NtStatus.AccessDenied,
            "NotSameDevice" => unchecked((NtStatus)0xC00000D4),
            _ => NtStatus.Unsuccessful
        },
        OperationCanceledException => NtStatus.IoTimeout,
        ObjectDisposedException => NtStatus.FileClosed,
        ArgumentException => NtStatus.InvalidParameter,
        _ => NtStatus.Unsuccessful
    };
    private NtStatus Try(Action action)
    {
        try
        {
            action();
            return NtStatus.Success;
        }
        catch (Exception ex) { logger.LogDebug(ex, "Filesystem callback failed"); return Status(ex); }
    }
    // Dokany retries STATUS_ACCESS_DENIED on DELETE opens by opening the parent, without
    // retaining the parent callback's context for cleanup. BijouShare authorizes the child
    // on the server. STATUS_CANNOT_DELETE preserves Win32 ERROR_ACCESS_DENIED and ends the open.
    private static NtStatus OpenDenied(DokanAccess access) =>
        AccessMask.Deletes((uint)access) ? NtStatus.CannotDelete : NtStatus.AccessDenied;

    public NtStatus CreateFile(string fileName, DokanAccess access, FileShare share, FileMode mode,
        FileOptions options, FileAttributes attributes, IDokanFileInfo info)
    {
        try
        {
            if ((options & FileOptions.Encrypted) != 0)
                return unchecked((NtStatus)0xC00000BB);
            using var requestor = info.GetRequestor();
            if (requestor?.User is not { } sid || !UserDriveSecurity.Owner.Equals(sid) ||
                (LogonAccess is { } scope && !scope.Allows(requestor)))
                return OpenDenied(access);
            // ReplaceFileW asks for ACL/owner access on its exclusive temporary
            // file even on a volume without persistent ACLs. Request only the
            // ordinary file rights. SetFileSecurity still rejects every change.
            const uint replaceAccess = AccessMask.GenericRead | AccessMask.GenericWrite | AccessMask.Delete;
            uint requested = (uint)access;
            if (mode == FileMode.Open && share == FileShare.None && !info.IsDirectory &&
                (requested == (replaceAccess | AccessMask.WriteDac | AccessMask.WriteOwner) ||
                 requested == (replaceAccess | AccessMask.WriteDac)))
                requested = replaceAccess;
            bool directReads = info.NoCache || AccessMask.IsImageRead((uint)access, fileName);
            bool archiveRead = !directReads && (options & FileOptions.RandomAccess) == 0 &&
                PrefetchEnabled() && mode == FileMode.Open && !info.IsDirectory &&
                AccessMask.Reads((uint)access) && !AccessMask.Writes((uint)access);
            var reply = Send(new()
            {
                Operation = "Open",
                ArchiveReadAhead = archiveRead,
                Path = fileName,
                Access = requested,
                Share = share,
                Mode = mode,
                Attributes = attributes,
                Directory = info.IsDirectory,
                DeleteOnClose = (options & FileOptions.DeleteOnClose) != 0 || info.DeletePending,
                WriteThrough = (options & FileOptions.WriteThrough) != 0
            }, useHandle: false);
            info.IsDirectory = (reply.Response.Entry ?? throw new InvalidDataException("Missing open-file metadata.")).IsDirectory;
            info.Context = new Context(reply.Response.Handle, reply.Generation)
                { ArchiveReadAhead = archiveRead && reply.Response.ArchiveReadAhead,
                  DirectReads = directReads, Compression = reply.Response.Compression };
            // Only the worker's synchronous, specially flagged volume-label open can bind its handle to this instance.
            if (Volatile.Read(ref labelRootOpen) == 1 && fileName == @"\" && info.IsDirectory &&
                info.ProcessId == Environment.ProcessId && mode == FileMode.Open && (options & FileOptions.RandomAccess) != 0 &&
                share == (FileShare.ReadWrite | FileShare.Delete) && (access & DokanAccess.WriteData) != 0)
                Interlocked.CompareExchange(ref labelRootOpen, 2, 1);
            return reply.Response.Existed && mode is FileMode.Create or FileMode.OpenOrCreate
                ? DokanResult.AlreadyExists : NtStatus.Success;
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Open failed for {Path}", fileName);
            var status = Status(ex);
            return status == NtStatus.AccessDenied ? OpenDenied(access) : status;
        }
    }
    public void Cleanup(string fileName, IDokanFileInfo info)
    {
        if (info.Context is not Context context || Interlocked.Exchange(ref context.Cleaned, 1) != 0 ||
            Volatile.Read(ref context.Closed) != 0 || context.Handle == Guid.Empty)
            return;
        DropWindow(context);
        try
        {
            connection.Call(new()
            {
                Operation = "Cleanup",
                Path = fileName,
                Handle = context.Handle,
                DeleteOnClose = info.DeletePending
            }, context.Generation);
        }
        catch (Exception ex) when (info.DeletePending)
        {
            logger.LogWarning("Could not confirm deletion of {Path} during cleanup: {Reason}", fileName, ex.Message);
        }
        catch (RemoteException ex) when (ex.Code is "InvalidHandle" or "Disconnected")
        {
            logger.LogDebug("Remote cleanup for {Path} ended with {Reason}", fileName, ex.Code);
        }
        catch (Exception ex) { logger.LogWarning("Cleanup of {Path} failed: {Reason}", fileName, ex.Message); }
    }
    public void CloseFile(string fileName, IDokanFileInfo info)
    {
        Close(fileName, info);
        info.Context = null;
    }
    private void Close(string fileName, IDokanFileInfo info)
    {
        if (info.Context is not Context context || Interlocked.Exchange(ref context.Closed, 1) != 0 || context.Handle == Guid.Empty)
            return;
        DropWindow(context);
        try
        {
            connection.Call(new()
            {
                Operation = "Close",
                Path = fileName,
                Handle = context.Handle
            }, context.Generation);
        }
        catch (RemoteException ex) when (ex.Code is "InvalidHandle" or "Disconnected")
        {
            logger.LogDebug("Remote close for {Path} ended with {Reason}", fileName, ex.Code);
        }
        catch (Exception ex) { logger.LogWarning("Closing {Path} failed: {Reason}", fileName, ex.Message); }
    }
    public NtStatus ReadFile(string fileName, byte[] buffer, out int bytesRead, long offset, IDokanFileInfo info)
    {
        var count = 0;
        var status = Try(() =>
        {
            if (offset < 0 || offset > long.MaxValue - buffer.Length)
                throw new ArgumentOutOfRangeException(nameof(offset));
            while (count < buffer.Length)
            {
                var size = Math.Min(connection.MaxTransferSizeFor(fileName), buffer.Length - count);
                var position = offset + count;
                var context = info.Context as Context;
                bool direct = info.PagingIo || info.NoCache || context is not { DirectReads: false, Cleaned: 0, Closed: 0 };
                bool ahead = !direct && context!.ArchiveReadAhead && PrefetchEnabled() && size < Wire.ArchiveReadSize;
                var previous = ahead ? Interlocked.Exchange(ref context!.PreviousReadEnd, position + size) : -1;
                var start = Environment.TickCount64;
                // Grow after useful adjacent reads. Seeking away drops the
                // prediction immediately, but a seek inside a lease still hits.
                int window = 0;
                if (ahead)
                {
                    var lastRead = Interlocked.Exchange(ref context!.PreviousReadAt, start);
                    bool near = previous >= 0 && position >= previous && position - previous <= Math.Min(size, 4096) &&
                        start - lastRead is >= 0 and < Wire.ArchiveReadMilliseconds;
                    int confidence = near ? Math.Min(4, Volatile.Read(ref context!.Confidence) + 1) : 0;
                    Volatile.Write(ref context!.Confidence, confidence);
                    if (confidence > 0) window = Math.Min(Wire.ArchiveReadSize,
                        Math.Max(16384 << confidence, size * (confidence + 1)));
                }
                if (ahead && Volatile.Read(ref WindowFor(context!)) is { } cached && cached.Owner == context &&
                    position >= cached.Offset && position - cached.Offset <= cached.Data.Length - size &&
                    start < cached.Expires && connection.IsHandleCurrent(context!.Handle, context.Generation))
                {
                    cached.Data.AsSpan((int)(position - cached.Offset), size).CopyTo(buffer.AsSpan(count));
                    count += size;
                    continue;
                }
                ahead = window > size && start >= Volatile.Read(ref context!.RetryReadAheadAt);
                var response = Send(new()
                {
                    Operation = "Read",
                    ArchiveReadAhead = ahead,
                    PrefetchBytes = ahead ? window : 0,
                    FileCompression = !direct && context!.Compression,
                    BypassReadCache = direct,
                    SkipDiskCache = context is not { Closed: 0 } || !info.PagingIo && context.Cleaned != 0,
                    ReadDestination = ahead ? default : buffer.AsMemory(count, size),
                    Path = fileName,
                    Offset = position,
                    Count = size,
                    PagingIo = info.PagingIo
                }, info).Response;
                if (response.DirectReadCount >= 0)
                {
                    count += response.DirectReadCount;
                    if (!response.FromDiskCache) transfers?.AddRead(response.DirectReadCount);
                    if (response.DirectReadCount < size) break;
                    info.TryResetTimeout(60000);
                    continue;
                }
                var data = response.Data ?? throw new InvalidDataException("Missing read data.");
                if (data.Length > (ahead && response.ArchiveReadAhead ? window : size))
                    throw new InvalidDataException("Server returned more bytes than requested.");
                var received = Environment.TickCount64;
                if (ahead && (!response.ArchiveReadAhead || received - start >= Wire.ArchiveReadMilliseconds))
                {
                    // Avoid repeatedly transferring speculative bytes on a slow link or a busy backing file.
                    Volatile.Write(ref context!.RetryReadAheadAt, received + 5_000);
                    Volatile.Write(ref context.Confidence, 0);
                }
                else if (ahead && data.Length > size)
                {
                    Volatile.Write(ref WindowFor(context!), new(context!, position, data, start + Wire.ArchiveReadMilliseconds));
                    if (Volatile.Read(ref context!.Cleaned) != 0 || Volatile.Read(ref context.Closed) != 0)
                        DropWindow(context);
                }
                int copied = Math.Min(size, data.Length);
                data.AsSpan(0, copied).CopyTo(buffer.AsSpan(count));
                count += copied;
                if (!response.FromDiskCache) transfers?.AddRead(data.Length);
                if (data.Length < size)
                    break;
                info.TryResetTimeout(60000);
            }
        });
        bytesRead = count;
        return status;
    }
    public NtStatus WriteFile(string fileName, byte[] buffer, out int bytesWritten, long offset, IDokanFileInfo info)
    {
        var count = 0;
        var status = Try(() =>
        {
            if (!info.WriteToEndOfFile && (offset < 0 || offset > long.MaxValue - buffer.Length))
                throw new ArgumentOutOfRangeException(nameof(offset));
            while (count < buffer.Length)
            {
                var size = Math.Min(connection.MaxTransferSizeFor(fileName), buffer.Length - count);
                var reply = Send(new()
                {
                    Operation = "Write",
                    FileCompression = info.Context is Context { Compression: true },
                    Path = fileName,
                    Offset = info.WriteToEndOfFile ? 0 : checked(offset + count),
                    Data = buffer,
                    DataOffset = count,
                    BorrowedCount = size,
                    Append = info.WriteToEndOfFile,
                    PagingIo = info.PagingIo
                }, info);
                if (reply.Response.Length < 0 || reply.Response.Length > size || (reply.Response.Length == 0 && !info.PagingIo))
                    throw new InvalidDataException("Server returned an invalid write acknowledgement.");
                count += (int)reply.Response.Length;
                transfers?.AddWrite(reply.Response.Length);
                if (reply.Response.Length < size)
                    break;
                info.TryResetTimeout(60000);
            }
        });
        bytesWritten = count;
        return status;
    }
    public NtStatus FlushFileBuffers(string fileName, IDokanFileInfo info) =>
        Try(() => Send(new() { Operation = "Flush", Path = fileName }, info));
    public NtStatus GetFileInformation(string fileName, out FileInformation fileInfo, IDokanFileInfo info)
    {
        FileInformation result = default;
        var status = Try(() => result = Info(Send(new() { Operation = "Stat", Path = fileName }, info).Response.Entry!));
        fileInfo = result;
        return status;
    }
    public NtStatus FindFiles(string fileName, out IList<FileInformation> files, IDokanFileInfo info) => FindFilesWithPattern(fileName, "*", out files, info);
    public NtStatus FindFilesWithPattern(string fileName, string searchPattern, out IList<FileInformation> files, IDokanFileInfo info)
    {
        IList<FileInformation> result = [];
        var status = Try(() =>
        {
            long offset = 0;
            while (true)
            {
                var page = Send(new()
                {
                    Operation = "List",
                    Path = fileName,
                    // A zero count selects the server's bounded default. Keep local matching
                    // for older servers and the synthetic drive root.
                    SearchPattern = searchPattern.Length <= 255 ? searchPattern : "*",
                    BasicDirectoryInfo = true,
                    Offset = offset
                }, info).Response;
                if (page.Items is { } items)
                {
                    foreach (var item in items)
                        if (Matches(item.Name))
                            result.Add(new FileInformation
                            {
                                FileName = item.Name, Attributes = (FileAttributes)item.Attributes, Length = item.Size,
                                CreationTime = LocalTime(item.Created ?? item.Modified),
                                LastAccessTime = LocalTime(item.Accessed ?? item.Modified),
                                LastWriteTime = LocalTime(item.Modified)
                            });
                }
                else
                {
                    foreach (var entry in page.Entries ?? throw new InvalidDataException("Missing directory page."))
                        if (Matches(entry.Name)) result.Add(Info(entry));
                }
                if (!page.More)
                    break;
                if (page.Length <= offset)
                    throw new IOException("Directory enumeration made no progress.");
                offset = page.Length;
                info.TryResetTimeout(60000);
            }
            // Win32 FindFirstFile reports FILE_NOT_FOUND when an empty virtual volume
            // yields no entries. Native directory readers need the dot entries to
            // distinguish an existing empty root from a missing directory.
            if (result.Count == 0 && fileName.Trim('\\', '/').Length == 0)
                foreach (var name in new[] { ".", ".." })
                    if (FileSystemName.MatchesWin32Expression(searchPattern, name, true))
                        result.Add(new FileInformation
                        {
                            FileName = name,
                            Attributes = FileAttributes.Directory,
                            CreationTime = DateTime.UnixEpoch,
                            LastAccessTime = DateTime.UnixEpoch,
                            LastWriteTime = DateTime.UnixEpoch
                        });
        });
        files = result;
        return status;

        bool Matches(string name) => searchPattern == "*" || FileSystemName.MatchesWin32Expression(searchPattern, name, true);
        static DateTime LocalTime(long ticks) => new DateTime(ticks, DateTimeKind.Utc).ToLocalTime();
    }
    // Dokan calls both setters for FILE_BASIC_INFORMATION. Zero attributes and null times mean unchanged.
    public NtStatus SetFileAttributes(string fileName, FileAttributes attributes, IDokanFileInfo info) =>
        attributes == 0 ? NtStatus.Success :
        Try(() => Send(new() { Operation = "Attributes", Path = fileName, Attributes = attributes }, info));
    public NtStatus SetFileTime(string fileName, DateTime? creationTime, DateTime? lastAccessTime, DateTime? lastWriteTime, IDokanFileInfo info) =>
        creationTime is null && lastAccessTime is null && lastWriteTime is null ? NtStatus.Success :
        Try(() => Send(new()
        {
            Operation = "Times",
            Path = fileName,
            CreationTime = creationTime?.ToUniversalTime(),
            LastAccessTime = lastAccessTime?.ToUniversalTime(),
            LastWriteTime = lastWriteTime?.ToUniversalTime()
        }, info));
    // Clearing the disposition cancels a pending delete. Only Cleanup acts on the final disposition.
    public NtStatus DeleteFile(string fileName, IDokanFileInfo info) =>
        info.DeletePending ? Try(() => Send(new() { Operation = "CanDelete", Path = fileName }, info)) : NtStatus.Success;
    public NtStatus DeleteDirectory(string fileName, IDokanFileInfo info) => DeleteFile(fileName, info);
    public NtStatus MoveFile(string oldName, string newName, bool replace, IDokanFileInfo info) =>
        Try(() => Send(new() { Operation = "Move", Path = oldName, Destination = newName, Replace = replace }, info));
    public NtStatus SetEndOfFile(string fileName, long length, IDokanFileInfo info) =>
        Try(() => Send(new() { Operation = "Resize", Path = fileName, Length = length }, info));
    public NtStatus SetAllocationSize(string fileName, long length, IDokanFileInfo info)
    {
        return Try(() =>
        {
            if (length < 0)
                throw new ArgumentException("Invalid allocation size.");
            Send(new()
            {
                Operation = "Allocate",
                Path = fileName,
                Length = length
            }, info);
        });
    }
    public NtStatus LockFile(string fileName, long offset, long length, IDokanFileInfo info) =>
        Try(() => Send(new() { Operation = "Lock", Path = fileName, Offset = offset, Length = length }, info));
    public NtStatus UnlockFile(string fileName, long offset, long length, IDokanFileInfo info) =>
        Try(() => Send(new() { Operation = "Unlock", Path = fileName, Offset = offset, Length = length }, info));
    public NtStatus GetDiskFreeSpace(out long freeBytesAvailable, out long totalNumberOfBytes, out long totalNumberOfFreeBytes, IDokanFileInfo info)
    {
        long free = 0, total = 0;
        var status = Try(() => { var r = Send(new() { Operation = "Space" }).Response; free = r.FreeBytes; total = r.TotalBytes; });
        freeBytesAvailable = totalNumberOfFreeBytes = free;
        totalNumberOfBytes = total;
        return status;
    }
    public NtStatus GetVolumeInformation(out string volumeLabel, out FileSystemFeatures features, out string fileSystemName,
        out uint maximumComponentLength, IDokanFileInfo info)
    {
        volumeLabel = initialVolumeName;
        // Windows uses the filesystem name when handling UAC executable launches (Dokany #678).
        fileSystemName = "NTFS";
        maximumComponentLength = 255;
        features = FileSystemFeatures.CasePreservedNames | FileSystemFeatures.UnicodeOnDisk;
        return NtStatus.Success;
    }
    public NtStatus GetFileSecurity(string fileName, out FileSystemSecurity security, AccessControlSections sections, IDokanFileInfo info)
    {
        FileSystemSecurity result = info.IsDirectory ? new DirectorySecurity() : new FileSecurity();
        var status = Try(() =>
        {
            if ((sections & AccessControlSections.Audit) != 0)
                throw new RemoteException("AccessDenied");
            var p = Send(new()
            {
                Operation = "Security",
                Path = fileName
            }, info).Response.Permissions;
            FileSystemRights rights = FileSystemRights.Synchronize;
            if (info.IsDirectory)
            {
                if (p.HasFlag(Permission.ListDirectory))
                    rights |= FileSystemRights.ListDirectory | FileSystemRights.Traverse;
                if (p.HasFlag(Permission.CreateFiles))
                    rights |= FileSystemRights.CreateFiles;
                if (p.HasFlag(Permission.CreateDirectories))
                    rights |= FileSystemRights.CreateDirectories;
            }
            else
            {
                if (p.HasFlag(Permission.ReadData))
                    rights |= FileSystemRights.ReadData | FileSystemRights.ExecuteFile;
                if (p.HasFlag(Permission.WriteData))
                    rights |= FileSystemRights.WriteData | FileSystemRights.AppendData;
            }
            if ((p & (Permission.Delete | Permission.Rename)) != 0)
                rights |= FileSystemRights.Delete;
            if (p.HasFlag(Permission.ReadAttributes))
                rights |= FileSystemRights.ReadAttributes | FileSystemRights.ReadExtendedAttributes;
            if (p.HasFlag(Permission.WriteAttributes))
                rights |= FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes;
            if (p.HasFlag(Permission.ReadPermissions))
                rights |= FileSystemRights.ReadPermissions;
            var owner = UserDriveSecurity.Owner;
            result.SetOwner(owner);
            result.SetGroup(owner);
            result.SetAccessRuleProtection(true, false);
            result.AddAccessRule(new FileSystemAccessRule(owner, rights, AccessControlType.Allow));
        });
        security = result;
        return status;
    }
    public NtStatus SetFileSecurity(string fileName, FileSystemSecurity security, AccessControlSections sections, IDokanFileInfo info) => NtStatus.AccessDenied;
    public NtStatus Mounted(string mountPoint, IDokanFileInfo info)
    {
        logger.LogInformation("Mounted {Mount}", mountPoint);
        return NtStatus.Success;
    }
    public NtStatus Unmounted(IDokanFileInfo info)
    {
        logger.LogInformation("Virtual drive unmounted");
        return NtStatus.Success;
    }
    public NtStatus FindStreams(string fileName, out IList<FileInformation> streams, IDokanFileInfo info)
    {
        streams = [];
        return NtStatus.NotImplemented;
    }
}
