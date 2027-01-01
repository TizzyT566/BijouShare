using System.Buffers;
using System.Collections.Concurrent;
using System.IO.Enumeration;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using BijouShare.Shared;

namespace BijouShare.Server;

// Only the administrator audit receives this explanation. The file protocol still returns AccessDenied.
internal sealed class FileAccessDenial(string detail, Exception? inner = null) : UnauthorizedAccessException(detail, inner);
internal sealed class FileSharingConflict(string detail) : IOException(detail);

public sealed partial class FileService(StateStore store, AuditLog audit) : IDisposable
{
    internal static string StorageAccount { get; } = GetStorageAccount();
    private static string GetStorageAccount()
    {
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        try { return identity.Name; }
        catch (System.Security.Principal.IdentityNotMappedException) { return identity.User!.Value; }
    }
    private readonly ReaderWriterLockSlim gate = new();
    private long prunedRevision = -1;
    private readonly ConcurrentDictionary<(Guid principal, Guid Share, string Path), Permission> permissions = new();
    private int permissionCacheMisses;
    private readonly ConcurrentDictionary<Guid, string> shareRoots = new();
    private readonly string[] protectedRoots = ProtectedRoots(store.DataDirectory);
    internal static string[] ProtectedRoots(string dataDirectory)
    {
        var programData = WindowsPaths.Canonical(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        // Older installations can still have private identities in their original ProgramData tree.
        return [WindowsPaths.Canonical(dataDirectory), WindowsPaths.Canonical(AppContext.BaseDirectory),
            Path.Combine(programData, "BijouShare"), Path.Combine(programData, "NetworkDrive")];
    }
    private readonly Dictionary<Guid, OpenHandle> handles = [];
    private readonly List<RangeLock> ranges = [];
    private readonly Dictionary<(Guid Session, Guid Handle, string Path), DirectoryCursor> directoryCursors = [];
    private sealed class DirectoryCursor(string path, ExportPathGuard.FileKey key, string? pattern, Guid share) : IDisposable
    {
        public ExportPathGuard.FileKey Key { get; } = key;
        public string? Pattern { get; } = pattern;
        public Guid Share { get; } = share;
        public IEnumerator<FileSystemInfo> Iterator { get; } = new DirectoryInfo(path).EnumerateFileSystemInfos().GetEnumerator();
        public long Position;
        public bool Pending;
        public void Dispose() => Iterator.Dispose();
    }
    private sealed record Location(ExportShare Share, string Relative, string Physical);
    private sealed class OpenHandle(Guid id, Guid session, Device identity, Location location, uint access,
        FileShare share, FileStream? stream, bool directory, bool appendOnly)
    {
        public Guid Id { get; } = id;
        public Guid Session { get; } = session;
        public long OpenOutcomeId { get; init; }
        public Device Identity { get; } = identity;
        public Location Location { get; set; } = location;
        public uint Access { get; } = access;
        public FileShare Share { get; } = share;
        public FileShare SharingAccess { get; } = GetSharingAccess(access);
        public bool ReservesSharing => !Cleaned && SharingAccess != FileShare.None;
        public bool DeniesDeleteSharing => ReservesSharing && !Share.HasFlag(FileShare.Delete);
        public FileStream? Stream { get; } = stream;
        public bool Directory { get; } = directory;
        public bool AppendOnly { get; } = appendOnly;
        public bool Cleaned
        {
            get; set;
        }
        public required ExportPathGuard.FileKey Key { get; init; }
        public bool Unlinked { get; set; }
        public bool Writer => !Directory && AccessMask.Writes(Access);
        public bool ArchiveReadAhead { get; init; }
        public long BytesRead;
        public long BytesWritten;
        public bool TriedArchiveGuard;
        public ArchiveReadGuard? ArchiveGuard;
        public ArchiveReadGuard? SharedGuard;
        public bool TriedSharedGuard;
        public object WriteGate { get; } = new();
    }
    private sealed record RangeLock(Guid Handle, ExportPathGuard.FileKey Key, long Offset, long Length);
    private sealed record PolicyScope(ExportShare Share, string Root);
    private static readonly DateTime VolumeTime = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    private static RemoteEntry Root => new("", FileAttributes.Directory, 0, VolumeTime, VolumeTime, VolumeTime,
        Permission.ListDirectory | Permission.ReadAttributes | Permission.ReadPermissions);

    public RpcResponse Execute(Guid session, Guid deviceId, RpcRequest request, Device? authenticatedDevice = null) =>
        Execute(session, deviceId, request, authenticatedDevice, null);

    internal RpcResponse Execute(Guid session, Guid deviceId, RpcRequest request, Device? authenticatedDevice,
        OperationReceipts? receipts, ServerTransfers.Counters? transfers = null, SecureTransport? transport = null)
    {
        // A scoped request must never resolve under a different device, even
        // when an export disappears and another host reuses its share name.
        if (request.FileRoot == null || request.FileRoot != store.ServerId && request.Operation != "GetOutcome")
        {
            if (TryPublished(session, deviceId, request, authenticatedDevice, receipts, transport) is { } remote)
                return remote;
            if (request.FileRoot != null)
                throw new RemoteException(request.Handle == Guid.Empty ? "NotFound" : "InvalidHandle");
        }
        return ExecuteLocal(session, deviceId, request, authenticatedDevice, receipts, transfers, transport);
    }

    private RpcResponse ExecuteLocal(Guid session, Guid deviceId, RpcRequest request, Device? authenticatedDevice,
        OperationReceipts? receipts, ServerTransfers.Counters? transfers, SecureTransport? transport,
        List<RemoteEntry>? publishedRoots = null)
    {
        RpcResponse Run()
        {
            transport?.DemandActive();
            var device = store.Identity(deviceId);
            if (authenticatedDevice is not null && !device.HasSameIdentity(authenticatedDevice))
                throw new UnauthorizedAccessException("The device binding changed. Authenticate again.");
            if (receipts is not null && request.Operation == "AbandonOpen")
            {
                // The application never got this open's reply. Release only the original handle.
                var orphan = handles.Values.FirstOrDefault(h => h.Session == session && h.OpenOutcomeId == request.OutcomeId);
                if (orphan is not null)
                    Release(orphan);
                return new();
            }
            if (receipts is not null && request.OutcomeId > 0)
                return receipts.Execute(request, store.Revision, () => ExecuteLocked(session, device, request, transfers, publishedRoots));
            return ExecuteLocked(session, device, request, transfers, publishedRoots);
        }
        // Read/data requests run concurrently; mutations and policy invalidation remain exclusive.
        if (request.Operation is "Read" or "Write" or "Flush" or "Stat" or "Ping" or "Security" or "Space")
        {
            gate.EnterReadLock();
            try
            {
                var response = store.Read(_ => prunedRevision == store.Revision
                    ? Run() : null);
                if (response is not null)
                    return response;
            }
            finally { gate.ExitReadLock(); }
        }
        gate.EnterWriteLock();
        try
        {
            return store.Read(_ =>
            {
                var changed = prunedRevision != store.Revision;
                if (changed)
                {
                    permissions.Clear();
                    shareRoots.Clear();
                    ClearDirectoryCursors();
                    PruneRevokedHandles(request.Handle);
                }
                try
                {
                    return Run();
                }
                finally
                {
                    if (changed)
                    {
                        PruneRevokedHandles(Guid.Empty);
                        prunedRevision = store.Revision;
                    }
                }
            });
        }
        finally { gate.ExitWriteLock(); }
    }
    private RpcResponse ExecuteLocked(Guid session, Device device, RpcRequest request, ServerTransfers.Counters? transfers,
        List<RemoteEntry>? publishedRoots)
    {
        var principal = device; // Re-evaluated even on existing handles.
        if (request.Operation == "Ping")
            return new() { PublishedRoots = store.PublishedFileRoots(principal) };
        if (request.Operation == "Space")
            return Space(principal);
        if (request.Operation == "Close")
        {
            var h = GetHandle(session, request.Handle);
            h.ArchiveGuard?.EndClientReads();
            try
            {
                if (request.DeleteOnClose)
                    Delete(h.Location, principal, h);
            }
            finally { Release(h); }
            return new();
        }
        if (request.Operation == "Cleanup")
            return Cleanup(GetHandle(session, request.Handle), principal, request.DeleteOnClose);
        if (request.Path is "" or "\\" or "/" && request.Handle == Guid.Empty)
        {
            return request.Operation == "List" ? Page(ListShares(principal, publishedRoots), request) : VirtualRoot(request);
        }
        if (request.Operation == "Open" && request.Handle != Guid.Empty)
            throw new RemoteException("InvalidHandle");
        var handle = request.Handle != Guid.Empty ? GetHandle(session, request.Handle) : null;
        if (handle is { Cleaned: true } && request.Operation is not ("Read" or "Write" or "Flush" or "Stat" or "Security"))
            throw new RemoteException("InvalidHandle");
        var location = handle?.Location ?? Resolve(request.Path);
        var currentShare = CheckShare(location);
        // Reject disallowed operations before probing the filesystem. This also
        // covers SYNCHRONIZE-only opens that request no explicit data rights.
        if (handle is null) Preauthorize(location, principal, request);
        bool byStream = handle?.Stream is not null && request.Operation is
            "Read" or "Write" or "Flush" or "Stat" or "Security" or "Resize" or "Allocate" or "Lock" or "Unlock";
        using var path = byStream ? null : CheckLocation(location, request.Operation == "List");
        ExportPathGuard.NativeInfo? streamInfo = null;
        if (byStream)
        {
            if (handle!.Unlinked)
            {
                // A reader that shared DELETE still owns the original stream.
                // Read rechecks permissions and limits cleaned handles to paging.
                if (request.Operation != "Read") throw new UnauthorizedAccessException();
            }
            else streamInfo = ExportPathGuard.Verify(handle.Stream!.SafeFileHandle, location.Physical, handle.Key);
            if (IsClientProfilePath(location.Physical)) throw new UnauthorizedAccessException();
        }
        else if (handle is not null && (handle.Unlinked || path!.Key != handle.Key))
            throw new UnauthorizedAccessException();
        else if (handle is null && request.Operation != "Open" && path is { ParentExists: false })
            throw MissingParent(location, principal);
        return request.Operation switch
        {
            "Open" => Open(session, device, principal, location, request, path!),
            "Stat" => new() { Entry = Stat(location, principal, path, streamInfo) },
            "List" => List(session, location, principal, request, path!),
            "Read" => Read(RequireHandle(handle), principal, request, currentShare.Prefetch),
            "Write" => Write(RequireHandle(handle), principal, request, transfers),
            "Flush" => Flush(RequireHandle(handle)),
            "Resize" => Resize(RequireHandle(handle), principal, request.Length),
            "Allocate" => Allocate(RequireHandle(handle), principal, request.Length),
            "Attributes" => SetAttributes(location, principal, handle, request.Attributes, path!),
            "Times" => SetTimes(location, principal, handle, request, path!),
            "CanDelete" => CanDelete(location, principal, handle, path!),
            "Move" => Move(location, principal, handle, request, path!),
            "Lock" => Lock(RequireHandle(handle), request),
            "Unlock" => Unlock(RequireHandle(handle), request),
            "Security" => Security(location, principal),
            _ => throw new RemoteException("Unsupported")
        };
    }

    private static RpcResponse VirtualRoot(RpcRequest request) => request.Operation switch
    {
        "Stat" => new() { Entry = Root, Existed = true },
        "Open" => OpenRoot(request),
        "Security" => new() { Permissions = Root.Permissions },
        _ => throw new UnauthorizedAccessException()
    };

    private static RpcResponse OpenRoot(RpcRequest request)
    {
        if (!Enum.IsDefined(request.Mode))
            throw new ArgumentException("Invalid open mode.");
        if (request.Mode == FileMode.CreateNew)
            throw new RemoteException("Exists");
        if (request.DeleteOnClose || request.Mode is not (FileMode.Open or FileMode.OpenOrCreate) ||
            (RequiredAccess(request.Access, true) & ~Root.Permissions) != 0)
            throw new UnauthorizedAccessException("The virtual root is read-only.");
        return new()
        {
            Entry = Root,
            Existed = true
        };
    }

    private Location Resolve(string virtualPath)
    {
        var path = StateStore.NormalizeRelative(virtualPath);
        var parts = path.Split('/', 2);
        var share = store.Read(s => s.Shares.SingleOrDefault(x => x.Enabled && x.Name.Equals(parts[0], StringComparison.OrdinalIgnoreCase)))
            ?? throw new UnauthorizedAccessException();
        var root = ShareRoot(share);
        var relative = parts.Length == 2 ? parts[1] : "";
        var physical = relative.Length == 0 ? root : Path.Combine(root, relative.Replace('/', '\\'));
        if (!Within(physical, root)) throw new UnauthorizedAccessException();
        return new(share, relative, physical);
    }

    private string ShareRoot(ExportShare share) => shareRoots.GetOrAdd(share.Id,
        _ => Path.TrimEndingDirectorySeparator(StateStore.NormalizeLocalSharePath(share.LocalPath)));

    private void Preauthorize(Location location, Device principal, RpcRequest request)
    {
        var required = request.Operation switch
        {
            "Stat" => Permission.ReadAttributes,
            "List" => Permission.ListDirectory,
            "Security" => Permission.ReadPermissions,
            "CanDelete" => Permission.Delete,
            "Move" => Permission.Rename | Permission.ReadAttributes,
            "Attributes" or "Times" => Permission.WriteAttributes,
            _ => Permission.None
        };
        if (required != Permission.None) Demand(location, principal, required);
        if (Effective(location, principal) == Permission.None)
            throw new UnauthorizedAccessException();
        if (request.Operation != "Open") return;
        if (request.DeleteOnClose)
        {
            // DELETE access alone may be granted for a rename. A caller explicitly
            // requesting deletion must qualify before we create or truncate anything.
            if (location.Relative.Length == 0 || !AccessMask.Deletes(request.Access))
                throw new UnauthorizedAccessException();
            Demand(location, principal, Permission.Delete);
        }
        // With FILE_OPEN, Windows may discover a directory even when Directory
        // is false. At least one possible object type must permit the open.
        if (!request.Directory)
        {
            try { DemandHandleAccess(location, principal, request.Access, false); return; }
            catch (FileAccessDenial) { }
        }
        DemandHandleAccess(location, principal, request.Access, true);
    }

    private static bool Within(string path, string root) =>
        path.Equals(root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase) ||
        path.Equals(root, StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith(root.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
    internal static bool IsProtectedExportPath(string canonicalPath, string[] protectedRoots)
    {
        if (protectedRoots.Any(root => Within(canonicalPath, root)))
            return true;
        return IsClientProfilePath(canonicalPath);
    }

    private static bool IsClientProfilePath(string path)
    {
        if (path.EndsWith(@"\.bijoushare", StringComparison.OrdinalIgnoreCase) ||
            path.Contains(@"\.bijoushare\", StringComparison.OrdinalIgnoreCase))
            return true;
        const string defaultBase = @"\AppData\Local\BijouShare\Client";
        if (path.EndsWith(defaultBase, StringComparison.OrdinalIgnoreCase) ||
            path.Contains(defaultBase + "\\", StringComparison.OrdinalIgnoreCase))
            return true;

        // Custom profile bases can be on any drive. Only probe SID components:
        // normal shares and their file operations do not need any extra file I/O.
        var offset = 0;
        while ((offset = path.IndexOf(@"\S-1-", offset, StringComparison.OrdinalIgnoreCase)) >= 0)
        {
            var end = path.IndexOf('\\', offset + 1);
            var directory = end < 0 ? path : path[..end];
            var component = directory.AsSpan(offset + 5);
            if (component.Length != 0 && component.IndexOfAnyExcept("0123456789-") < 0 &&
                (WindowsPaths.TryGetAttributes(Path.Combine(directory, ".instance.lock"), out _) ||
                 WindowsPaths.TryGetAttributes(Path.Combine(directory, "client.json"), out _)))
                return true;
            if (end < 0)
                break;
            offset = end;
        }
        return false;
    }
    private ExportPathGuard CheckLocation(Location location, bool pinDirectory = false)
    {
        CheckShare(location);
        if (!Within(location.Physical, ShareRoot(location.Share))) throw new UnauthorizedAccessException();
        var path = ExportPathGuard.Acquire(location.Physical, pinDirectory);
        try
        {
            if (IsProtectedExportPath(location.Physical, protectedRoots)) throw new UnauthorizedAccessException();
            return path;
        }
        catch { path.Dispose(); throw; }
    }
    private ExportShare CheckShare(Location location)
    {
        var current = store.Read(s => s.Shares.SingleOrDefault(x => x.Id == location.Share.Id && x.Enabled));
        if (current is null || !current.SameTarget(location.Share))
            throw new UnauthorizedAccessException();
        return current;
    }
    private Permission Effective(Location location, Device principal)
    {
        var key = (principal.Id, location.Share.Id, location.Relative);
        if (permissions.TryGetValue(key, out var cached))
            return cached;
        if (Interlocked.Increment(ref permissionCacheMisses) > 8192)
        {
            permissions.Clear();
            Interlocked.Exchange(ref permissionCacheMisses, 0);
        }
        return permissions.GetOrAdd(key, _ => store.Permissions(principal, location.Share.Id, location.Relative));
    }
    private void Demand(Location location, Device principal, Permission permission)
    {
        var missing = permission & ~Effective(location, principal);
        if (missing != Permission.None)
            throw new FileAccessDenial($"Device group permissions do not grant {missing} on {Virtual(location)}.");
    }
    private Location Parent(Location location)
    {
        if (location.Relative.Length == 0)
            throw new UnauthorizedAccessException("Share roots are protected.");
        var index = location.Relative.LastIndexOf('/');
        return Resolve(location.Share.Name + (index < 0 ? "" : "/" + location.Relative[..index]));
    }
    private Exception MissingParent(Location location, Device principal)
    {
        // Only distinguish a missing ancestor from a missing leaf when the
        // caller can inspect the directory chain within this export.
        const Permission inspect = Permission.ListDirectory | Permission.ReadAttributes;
        if (location.Relative.Length == 0 || (Effective(location, principal) & Permission.ReadAttributes) == 0)
            return new FileNotFoundException();
        while (location.Relative.Length != 0)
        {
            location = Parent(location);
            if ((Effective(location, principal) & inspect) != inspect)
                return new FileNotFoundException();
        }
        return new RemoteException("PathNotFound");
    }
    private RemoteEntry Stat(Location location, Device principal, ExportPathGuard? path, in ExportPathGuard.NativeInfo? streamInfo)
    {
        Demand(location, principal, Permission.ReadAttributes);
        return Describe(location, streamInfo ?? path!.Metadata, Effective(location, principal));
    }

    // Inspection already obtained the size, attributes and timestamps in one
    // native call. Use that verified snapshot only for the current operation.
    private static string EntryName(Location location) =>
        location.Relative.Length == 0 ? location.Share.Name : Path.GetFileName(location.Physical);
    private static RemoteEntry Describe(Location location, in ExportPathGuard.NativeInfo info, Permission allowed,
        string? name = null) =>
        new(name ?? EntryName(location),
            ExportAttributes(location, info.Attributes), info.Length, info.CreationTimeUtc,
            info.LastAccessTimeUtc, info.LastWriteTimeUtc, allowed);
    private static FileAttributes ExportAttributes(Location location, FileAttributes attributes)
    {
        // Drive roots are normally Hidden|System on Windows. An explicitly named export is a
        // visible entry in our virtual namespace, independent of those physical root flags.
        if (location.Relative.Length == 0)
        {
            attributes &= ~(FileAttributes.Hidden | FileAttributes.System);
            if (attributes == 0)
                attributes = FileAttributes.Normal;
        }
        return attributes;
    }
    private List<RemoteEntry> ListShares(Device principal, List<RemoteEntry>? publishedRoots)
    {
        var entries = new List<RemoteEntry>();
        foreach (var share in store.Read(s => s.Shares.Where(x => x.Enabled).ToArray()))
        {
            try
            {
                var location = Resolve(share.Name);
                Demand(location, principal, Permission.ReadAttributes);
                using var path = CheckLocation(location);
                entries.Add(Describe(location, path.Metadata, Effective(location, principal)));
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }
        }
        if (publishedRoots != null) entries.AddRange(publishedRoots);
        return entries;
    }
    private static RpcResponse Page(List<RemoteEntry> entries, RpcRequest r)
    {
        if (r.Offset is < 0 or > int.MaxValue || r.Count is < 0 or > 256)
            throw new ArgumentException("Invalid page.");
        var count = r.Count == 0 ? 256 : r.Count;
        var page = entries.Skip((int)r.Offset).Take(count).ToList();
        return new()
        {
            Entries = r.SearchPattern is null or "*" ? page :
                page.Where(entry => FileSystemName.MatchesWin32Expression(r.SearchPattern, entry.Name, true)).ToList(),
            Length = r.Offset + page.Count,
            More = r.Offset + page.Count < entries.Count
        };
    }
    private RpcResponse List(Guid session, Location location, Device principal, RpcRequest request, ExportPathGuard path)
    {
        Demand(location, principal, Permission.ListDirectory);
        if (!path.Exists) throw new FileNotFoundException();
        if (!path.Directory)
            throw new RemoteException("NotADirectory");
        if (request.Offset is < 0 or > int.MaxValue || request.Count is < 0 or > 256)
            throw new ArgumentException("Invalid page.");
        // Clients opt in to larger pages by providing a filter and leaving the count at zero.
        var count = request.Count != 0 ? request.Count : request.SearchPattern is null ? 256 : 4096;
        var result = new List<RemoteEntry>();
        var key = (session, request.Handle, location.Physical);
        if (!directoryCursors.TryGetValue(key, out var cursor) || cursor.Position != request.Offset || request.Offset == 0 ||
            cursor.Pattern != request.SearchPattern || cursor.Key != path.Key || cursor.Share != location.Share.Id)
        {
            if (cursor is not null)
            {
                cursor.Dispose();
                directoryCursors.Remove(key);
            }
            if (directoryCursors.Count >= 256)
            {
                var oldest = directoryCursors.First();
                oldest.Value.Dispose();
                directoryCursors.Remove(oldest.Key);
            }
            cursor = new DirectoryCursor(location.Physical, path.Key!.Value, request.SearchPattern, location.Share.Id);
            directoryCursors[key] = cursor;
        }
        int estimatedBytes = 0;
        while (cursor.Pending || cursor.Iterator.MoveNext())
        {
            cursor.Pending = false;
            var entry = cursor.Iterator.Current;
            try
            {
                if ((entry.Attributes & FileAttributes.ReparsePoint) != 0 ||
                    request.SearchPattern is { } pattern && pattern != "*" &&
                    !FileSystemName.MatchesWin32Expression(pattern, entry.Name, true))
                    continue;
                StateStore.NormalizeRelative(entry.Name);
                var child = new Location(location.Share, (location.Relative.Length == 0 ? "" : location.Relative + "/") + entry.Name,
                    Path.Combine(location.Physical, entry.Name));
                var allowed = Effective(child, principal);
                if ((allowed & Permission.ReadAttributes) == 0 ||
                    !ExportPathGuard.TryInspectChild(child.Physical, entry is DirectoryInfo, out var info) ||
                    IsProtectedExportPath(child.Physical, protectedRoots))
                    continue;
                // Offsets and lookahead are over visible entries only. Revalidate
                // the pending entry when it is consumed on the next request.
                if (cursor.Position < request.Offset) { cursor.Position++; continue; }
                if (result.Count == count || estimatedBytes >= Wire.MaxFrame - 4096)
                {
                    cursor.Pending = true;
                    break;
                }
                result.Add(Describe(child, info, allowed, entry.Name));
                cursor.Position++;
                estimatedBytes += 768 + 6 * entry.Name.Length;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException) { }
        }
        if (!cursor.Pending)
        {
            cursor.Dispose();
            directoryCursors.Remove(key);
        }
        return new() { Entries = result, Length = cursor.Position, More = cursor.Pending };
    }
    private static Permission RequiredAccess(uint access, bool directory)
    {
        if ((access & (AccessMask.WriteDac | AccessMask.WriteOwner)) != 0)
            throw new FileAccessDenial($"The open (access 0x{access:X8}) requested a change to the Windows owner or ACL. BijouShare manages access through group permissions.");
        var permission = Permission.None;
        if (AccessMask.Reads(access))
            permission |= directory ? Permission.ListDirectory : Permission.ReadData;
        if (directory)
        {
            if ((access & (AccessMask.WriteData | AccessMask.GenericWrite | AccessMask.GenericAll)) != 0)
                permission |= Permission.CreateFiles;
            if ((access & (AccessMask.AppendData | AccessMask.GenericWrite | AccessMask.GenericAll)) != 0)
                permission |= Permission.CreateDirectories;
            if ((access & AccessMask.DeleteChild) != 0)
                permission |= Permission.Delete;
        }
        else if (AccessMask.Writes(access))
            permission |= Permission.WriteData;
        if (AccessMask.Deletes(access))
            permission |= Permission.Delete;
        if ((access & (AccessMask.ReadAttributes | AccessMask.ReadEa | AccessMask.GenericRead | AccessMask.GenericAll)) != 0)
            permission |= Permission.ReadAttributes;
        if ((access & (AccessMask.WriteAttributes | AccessMask.WriteEa | AccessMask.GenericWrite | AccessMask.GenericAll)) != 0)
            permission |= Permission.WriteAttributes;
        if ((access & (AccessMask.ReadControl | AccessMask.GenericRead | AccessMask.GenericAll)) != 0)
            permission |= Permission.ReadPermissions;
        if (access == 0)
            permission = Permission.ReadAttributes;
        return permission;
    }
    private void DemandHandleAccess(Location location, Device principal, uint access, bool directory)
    {
        var required = RequiredAccess(access, directory);
        // Windows requests DELETE access for both renaming and deleting. The final operation still
        // demands its exact server permission; admitting the handle must not make Rename depend on Delete.
        if (AccessMask.Deletes(access) && (Effective(location, principal) & Permission.Rename) != 0)
            required &= ~Permission.Delete;
        Demand(location, principal, required);
    }
    private RpcResponse Open(Guid session, Device identity, Device principal, Location location, RpcRequest request, ExportPathGuard path)
    {
        if (handles.Count >= 4096 || handles.Values.Count(x => x.Session == session) >= 512)
            throw new RemoteException("TooManyOpenFiles");
        if (!Enum.IsDefined(request.Mode) || (request.Share & ~(FileShare.ReadWrite | FileShare.Delete)) != 0)
            throw new ArgumentException("Invalid open flags.");
        bool existed = path.Exists, directory = path.Directory || request.Directory;
        DemandHandleAccess(location, principal, request.Access, directory);
        if (RequiredAccess(request.Access, directory) == Permission.None &&
            (existed || request.Mode is FileMode.Open or FileMode.Truncate))
            Demand(location, principal, Permission.ReadAttributes);
        if (request.Mode == FileMode.CreateNew && location.Relative.Length != 0)
            Demand(Parent(location), principal, request.Directory ? Permission.CreateDirectories : Permission.CreateFiles);
        if (existed && request.Mode == FileMode.CreateNew)
            throw new RemoteException("Exists");
        if (!existed && request.Mode is FileMode.Open or FileMode.Truncate)
            throw path.ParentExists ? new FileNotFoundException() : MissingParent(location, principal);
        if (request.Directory && existed && !path.Directory)
            throw new RemoteException("NotADirectory");
        var write = AccessMask.Writes(request.Access);
        if (!directory && !write &&
            (request.Mode is FileMode.Truncate or FileMode.Append || existed && request.Mode == FileMode.Create))
            throw new UnauthorizedAccessException();
        if (!directory && existed && request.Mode is (FileMode.Create or FileMode.Truncate) && AccessMask.AppendOnly(request.Access))
            throw new UnauthorizedAccessException();
        if (!existed)
        {
            var parent = Parent(location);
            Demand(parent, principal, directory ? Permission.CreateDirectories : Permission.CreateFiles);
            if (!path.ParentExists) throw MissingParent(location, principal);
            ValidateAttributes(request.Attributes);
        }
        if (request.DeleteOnClose && ((existed ? path.Metadata.Attributes : request.Attributes) & FileAttributes.ReadOnly) != 0)
            throw new UnauthorizedAccessException();
        if (existed && request.Mode == FileMode.Create)
        {
            // We open then truncate the verified object, so reproduce CREATE_ALWAYS's
            // protection against accidentally overwriting hidden or system files.
            const FileAttributes protectedFlags = FileAttributes.Hidden | FileAttributes.System;
            if ((path.Metadata.Attributes & protectedFlags & ~request.Attributes) != 0)
                throw new UnauthorizedAccessException();
        }
        if (directory && existed && request.Mode is FileMode.Create or FileMode.Truncate or FileMode.Append)
            throw new UnauthorizedAccessException();
        CheckSharing(location.Physical, request.Access, request.Share, directory);
        FileStream? stream = null;
        bool cacheable = !directory && existed && !write && AccessMask.Reads(request.Access) &&
            request.Mode == FileMode.Open && !AccessMask.IsImageRead(request.Access, location.Physical);
        bool archiveRead = cacheable && request.ArchiveReadAhead && location.Share.Prefetch;
        bool overlapped = archiveRead || cacheable && store.Read(s => s.Performance.RamCache);
        try
        {
            ExportPathGuard.NativeInfo metadata;
            if (directory)
            {
                if (existed) metadata = path.Metadata;
                else
                {
                    ExportPathGuard.CreateFolder(location.Physical);
                    using var created = CheckLocation(location, true);
                    if (!created.Directory) throw new UnauthorizedAccessException();
                    metadata = created.Metadata;
                    if ((request.Attributes & SettableAttributes) != 0)
                    {
                        ApplyAttributes(location, request.Attributes, metadata.Key);
                        metadata = ExportPathGuard.Verify(created.Leaf, location.Physical, metadata.Key);
                    }
                }
            }
            else if (AccessMask.Reads(request.Access) || write || !existed)
            {
                // Never let CreateFile truncate a target before checking the
                // returned object. CREATE_NEW cannot clobber racing entries.
                bool read = AccessMask.Reads(request.Access);
                uint access = (read ? AccessMask.GenericRead : 0u) |
                    (write ? AccessMask.GenericWrite : 0u) | AccessMask.ReadAttributes;
                uint flags = 0x00200000u | (uint)FileOptions.RandomAccess |
                    (overlapped ? (uint)FileOptions.Asynchronous : 0u) |
                    (request.WriteThrough ? unchecked((uint)FileOptions.WriteThrough) : 0u);
                // Let NTFS apply creation defaults and inherited indexing flags.
                if (!existed) flags |= (uint)(request.Attributes & SettableAttributes);
                var opened = CreateFileNative(@"\\?\" + location.Physical, access,
                    write ? FileShare.Read | FileShare.Delete : FileShare.ReadWrite | FileShare.Delete,
                    IntPtr.Zero, existed ? FileMode.Open : FileMode.CreateNew, flags, IntPtr.Zero);
                try
                {
                    if (opened.IsInvalid)
                    {
                        var hr = Marshal.GetHRForLastWin32Error();
                        var error = Marshal.GetExceptionForHR(hr)!;
                        throw error is COMException ? new IOException(error.Message, hr) : error;
                    }
                    metadata = ExportPathGuard.Verify(opened, location.Physical, path.Key);
                    if (read || write)
                    {
                        stream = new FileStream(opened, read ? write ? FileAccess.ReadWrite : FileAccess.Read : FileAccess.Write,
                            4096, overlapped);
                        if (existed && request.Mode is FileMode.Create or FileMode.Truncate)
                        {
                            stream.SetLength(0);
                            metadata = ExportPathGuard.Verify(opened, location.Physical, metadata.Key);
                        }
                    }
                }
                finally { if (stream is null) opened.Dispose(); }
            }
            else metadata = path.Metadata;
            if (!existed)
                ClearDirectoryCursors();
            var id = Guid.NewGuid();
            var handle = new OpenHandle(id, session, identity, location, request.Access, request.Share, stream, directory,
                request.Mode == FileMode.Append || AccessMask.AppendOnly(request.Access))
                { OpenOutcomeId = request.OutcomeId, ArchiveReadAhead = archiveRead, Key = metadata.Key };
            // Opening requires only requested rights; it must not silently require ReadAttributes as well.
            var allowed = Effective(location, principal);
            var info = (allowed & Permission.ReadAttributes) != 0
                ? Describe(location, metadata, allowed)
                : new RemoteEntry(EntryName(location), ExportAttributes(location, metadata.Attributes),
                    stream is null ? 0 : metadata.Length, VolumeTime, VolumeTime, VolumeTime, allowed);
            audit.WriteFrequent(principal, "Open", Virtual(location),
                detail: $"{(existed ? "Existing" : "Created")} {(directory ? "folder" : "file")} · {request.Mode} · Access 0x{request.Access:X8}");
            handles.Add(id, handle);
            stream = null; // The registered handle now owns the stream.
            return new()
            {
                Handle = id,
                Compression = location.Share.Compression,
                ArchiveReadAhead = archiveRead,
                Entry = info,
                Existed = existed
            };
        }
        catch (UnauthorizedAccessException ex) when (ex is not FileAccessDenial)
        {
            var operation = existed ? "opening the item" : directory ? "creating the folder" : "creating the file";
            throw new FileAccessDenial($"Windows denied storage access for {StorageAccount} while {operation}. Check the NTFS permissions on the item and its parent.", ex);
        }
        finally { stream?.Dispose(); }
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern SafeFileHandle CreateFileNative(string path, uint access, FileShare share, IntPtr security,
        FileMode mode, uint flags, IntPtr template);

    private static FileShare GetSharingAccess(uint access)
    {
        var required = FileShare.None;
        if (AccessMask.Reads(access)) required |= FileShare.Read;
        if (AccessMask.Writes(access)) required |= FileShare.Write;
        if (AccessMask.Deletes(access)) required |= FileShare.Delete;
        return required;
    }

    private static FileSharingConflict SharingConflict(OpenHandle holder, string reason) =>
        new($"{reason} Device '{holder.Identity.Name}' has '{Virtual(holder.Location)}' open (access 0x{holder.Access:X8}, sharing {holder.Share}).");

    private void CheckSharing(string path, uint access, FileShare share, bool directory)
    {
        // Attribute, security and synchronize-only opens do not participate in Windows share-mode checks.
        var required = GetSharingAccess(access);
        if (required == FileShare.None)
            return;
        foreach (var h in handles.Values.Where(x => !x.Unlinked && x.Location.Physical.Equals(path, StringComparison.OrdinalIgnoreCase)))
        {
            if (!directory && AccessMask.Writes(access) && h.Writer)
                throw SharingConflict(h, "A writable file handle is already open.");
            if (h.ReservesSharing && ((required & ~h.Share) != 0 || (h.SharingAccess & ~share) != 0))
                throw SharingConflict(h, $"Requested access 0x{access:X8} with sharing {share} conflicts with an open handle.");
        }
    }
    private OpenHandle GetHandle(Guid session, Guid id) => handles.TryGetValue(id, out var h) && h.Session == session
        ? h : throw new RemoteException("InvalidHandle");
    private static OpenHandle RequireHandle(OpenHandle? h) => h ?? throw new RemoteException("InvalidHandle");
    private static void Bounds(long offset, long length)
    {
        if (offset < 0 || length < 0 || offset > long.MaxValue - length)
            throw new ArgumentException("Invalid range.");
    }
    private void CheckRanges(OpenHandle h, long offset, long length)
    {
        Bounds(offset, length);
        if (length == 0)
            return;
        if (ranges.Any(x => x.Handle != h.Id && x.Key == h.Key &&
            offset < x.Offset + x.Length && x.Offset < offset + length))
            throw new RemoteException("LockViolation");
    }
    private RpcResponse Read(OpenHandle h, Device principal, RpcRequest request, bool allowPrefetch)
    {
        if (h.Cleaned && !request.PagingIo)
            throw new RemoteException("InvalidHandle");
        Demand(h.Location, principal, Permission.ReadData);
        if (h.Stream is null || !AccessMask.Reads(h.Access))
            throw new UnauthorizedAccessException();
        if (request.Count is < 0 or > Wire.MaxChunk)
            throw new ArgumentException("Invalid read size.");
        CheckRanges(h, request.Offset, request.Count);
        int size = request.Count;
        int window = request.PrefetchBytes == 0 ? Wire.ArchiveReadSize : request.PrefetchBytes;
        bool readAhead = false;
        bool direct = request.PagingIo || request.BypassReadCache || h.Cleaned || h.Unlinked;
        if (!direct && allowPrefetch && h.ArchiveReadAhead && request.ArchiveReadAhead &&
            size > 0 && window > size && window <= Wire.ArchiveReadSize && request.Offset <= long.MaxValue - window &&
            !ranges.Any(r => r.Handle != h.Id && r.Key == h.Key &&
                request.Offset < r.Offset + r.Length && r.Offset < request.Offset + window))
        {
            lock (h.WriteGate)
            {
                // Never switch legacy oplock types on a live file handle.
                // A handle already serving shared RAM hits keeps doing that.
                if (!h.TriedArchiveGuard && h.SharedGuard == null)
                {
                    h.TriedArchiveGuard = true;
                    h.ArchiveGuard = ArchiveReadGuard.TryAcquire(h.Stream.SafeFileHandle);
                }
                readAhead = h.ArchiveGuard?.TryGrant(store) == true;
            }
            if (readAhead) size = window;
        }
        var borrowed = request.BorrowReadBuffer && request.Count != 0;
        var buffer = borrowed ? ArrayPool<byte>.Shared.Rent(size) : new byte[size];
        try
        {
            int count;
            bool unchanged = false;
            // The candidate covers the full requested range. A denied window
            // is a different range and must return ordinary bytes. Direct reads
            // always check the actual file even when the digest matches.
            var hash = request.ArchiveReadAhead == readAhead ? request.IfReadHash : null;
            try
            {
                var target = buffer.AsSpan(0, size);
                var tuning = !direct && h.Stream.IsAsync && !h.Writer && size > 0
                    ? store.Read(s => s.Performance) : null;
                count = ReadRange(h, principal.Id, request.Offset, target, tuning, hash, out unchanged);
            }
            catch (IOException) when (readAhead)
            {
                readAhead = false;
                count = RandomAccess.Read(h.Stream.SafeFileHandle, buffer.AsSpan(0, request.Count), request.Offset);
            }
            if (unchanged)
            {
                if (borrowed) ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
                return new() { ReadUnchanged = true, Length = count, ArchiveReadAhead = readAhead };
            }
            if (count > 0) Interlocked.Add(ref h.BytesRead, count);
            if (borrowed)
                return new()
                {
                    Data = buffer,
                    Compression = !direct && h.Location.Share.Compression && request.FileCompression,
                    ArchiveReadAhead = readAhead,
                    BorrowedCount = count,
                    OwnsData = true
                };
            if (count != buffer.Length)
                Array.Resize(ref buffer, count);
            return new()
            {
                Data = buffer, ArchiveReadAhead = readAhead, Compression = !direct && h.Location.Share.Compression && request.FileCompression
            };
        }
        catch { if (borrowed) ArrayPool<byte>.Shared.Return(buffer, clearArray: true); throw; }
    }
    private int ReadRange(OpenHandle h, Guid device, long offset, Span<byte> data, ServerPerformance? tuning,
        ReadOnlySpan<byte> hash, out bool unchanged)
    {
        ArchiveReadGuard? guard = null;
        HotReadCache.Range range = default;
        if (tuning is { RamCache: true })
        {
            range = new(h.Location.Share.Id, h.Key, offset, data.Length);
            if (store.ReadCache.TryRead(range, device, data, hash, out int cached, out bool promote, out unchanged))
                return cached;
            if (promote)
            {
                lock (h.WriteGate)
                {
                    if (h.ArchiveGuard == null && !h.TriedSharedGuard)
                    {
                        h.TriedSharedGuard = true;
                        h.SharedGuard = ArchiveReadGuard.TryAcquire(h.Stream!.SafeFileHandle, shared: true);
                    }
                    guard = h.ArchiveGuard ?? h.SharedGuard;
                }
            }
        }
        int count = RandomAccess.Read(h.Stream!.SafeFileHandle, data, offset);
        byte[]? digest = count > 0 && !hash.IsEmpty ? SHA3_256.HashData(data[..count]) : null;
        unchanged = digest != null && CryptographicOperations.FixedTimeEquals(hash, digest);
        if (guard != null) store.ReadCache.Store(range, guard, data[..count], tuning!.LimitMiB, digest);
        return count;
    }

    private RpcResponse Write(OpenHandle h, Device principal, RpcRequest request, ServerTransfers.Counters? transfers)
    {
        lock (h.WriteGate)
        {
            var response = WriteLocked(h, principal, request);
            // Count the accepted length once, even if the acknowledgement is recovered from a receipt later.
            if (response.Length > 0)
                transfers?.AddWrite(response.Length);
            return response;
        }
    }
    private RpcResponse WriteLocked(OpenHandle h, Device principal, RpcRequest request)
    {
        if (h.Cleaned && !request.PagingIo)
            throw new RemoteException("InvalidHandle");
        Demand(h.Location, principal, Permission.WriteData);
        if (!h.Writer || h.Stream is null)
            throw new UnauthorizedAccessException();
        if (request.Data is null || request.DataCount > Wire.MaxChunk)
            throw new ArgumentException("Invalid write size.");
        bool compressed = request.BrotliLength != 0;
        if (compressed && (!h.Location.Share.Compression || !FilePayload.ValidSizes(request.DataCount, request.BrotliLength)))
            throw new ArgumentException("Invalid compressed write.");
        int length = compressed ? request.BrotliLength : request.DataCount;
        var offset = request.Append || h.AppendOnly ? h.Stream.Length : request.Offset;
        Bounds(offset, length);
        var count = request.PagingIo ? (int)Math.Min(length, Math.Max(0, h.Stream.Length - offset)) : length;
        CheckRanges(h, offset, count);
        // Check the logical range and permissions before expanding. A short
        // paging write must still validate the entire compressed payload.
        var payload = request.Data.AsSpan(request.DataOffset, request.DataCount);
        var expanded = compressed ? ArrayPool<byte>.Shared.Rent(length) : null;
        try
        {
            if (expanded != null)
            {
                FilePayload.Expand(payload, expanded.AsSpan(0, length));
                payload = expanded;
            }
            if (count == 0) return new() { Length = 0 };
            RandomAccess.Write(h.Stream.SafeFileHandle, payload[..count], offset);
        }
        finally { if (expanded != null) ArrayPool<byte>.Shared.Return(expanded, clearArray: true); }
        if (request.WriteThrough)
            h.Stream.Flush(true);
        h.BytesWritten += count;
        audit.WriteFrequent(principal, "Write", Virtual(h.Location), detail: $"{count} bytes at offset {offset}");
        return new()
        {
            Length = count
        };
    }
    private static RpcResponse Flush(OpenHandle h)
    {
        h.Stream?.Flush(true);
        return new();
    }
    private RpcResponse Resize(OpenHandle h, Device principal, long length)
    {
        Demand(h.Location, principal, Permission.WriteData);
        if (!h.Writer || h.Stream is null || h.AppendOnly)
            throw new UnauthorizedAccessException();
        Bounds(0, length);
        CheckRanges(h, Math.Min(length, h.Stream.Length), Math.Abs(length - h.Stream.Length));
        h.Stream.SetLength(length);
        audit.Write(principal, "Resize", Virtual(h.Location), detail: $"New length {length} bytes");
        return new();
    }
    private RpcResponse Allocate(OpenHandle h, Device principal, long length)
    {
        Demand(h.Location, principal, Permission.WriteData);
        if (!h.Writer || h.Stream is null)
            throw new UnauthorizedAccessException();
        Bounds(0, length);
        return length < h.Stream.Length ? Resize(h, principal, length) : new();
    }
    private RpcResponse Cleanup(OpenHandle h, Device principal, bool delete)
    {
        if (h.Cleaned)
            return new();
        try
        {
            if (delete)
                Delete(h.Location, principal, h);
        }
        finally
        {
            h.Cleaned = true;
            h.ArchiveGuard?.EndClientReads();
            // Windows may retain a closed image or mapped file for late paging.
            // Leave the backing stream alive without holding cache locks.
            ReleaseReadGuards(h);
            ranges.RemoveAll(range => range.Handle == h.Id);
        }
        return new();
    }
    private void Mutation(Location location, OpenHandle? handle)
    {
        var writer = handles.Values.FirstOrDefault(x => !x.Unlinked && x.Id != handle?.Id && x.Writer && x.Location.Physical.Equals(location.Physical, StringComparison.OrdinalIgnoreCase));
        if (writer is not null)
            throw SharingConflict(writer, "A writable file handle is still open.");
    }
    // Attribute-only access does not contend for the file's data writer lease.
    private void DemandMetadataWrite(Location location, Device principal, OpenHandle? h)
    {
        Demand(location, principal, Permission.WriteAttributes);
        if (h is not null && (h.Access & (AccessMask.WriteAttributes | AccessMask.GenericWrite | AccessMask.GenericAll)) == 0)
            throw new UnauthorizedAccessException();
    }
    private const FileAttributes SettableAttributes = FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System |
        FileAttributes.Archive | FileAttributes.Temporary | FileAttributes.NotContentIndexed;

    // Explorer can copy these source-volume attributes along with ordinary file data.
    // Only SettableAttributes are written. A reparse tag and its data cannot be set by an attribute bit.
    private const FileAttributes SourceStorageAttributes = FileAttributes.ReparsePoint | FileAttributes.SparseFile |
        FileAttributes.Compressed | FileAttributes.Offline |
        (FileAttributes)(0x00040000 | 0x00080000 | 0x00100000 | 0x00400000); // Recall on open, pinned, unpinned, recall on data access.

    private static void ValidateAttributes(FileAttributes attributes)
    {
        if ((attributes & ~(SettableAttributes | SourceStorageAttributes | FileAttributes.Normal | FileAttributes.Directory)) != 0)
            throw new RemoteException("Unsupported");
    }
    private static void ApplyAttributes(Location location, FileAttributes attributes, ExportPathGuard.FileKey key)
    {
        ValidateAttributes(attributes);
        using var target = ExportPathGuard.OpenChecked(location.Physical, AccessMask.WriteAttributes, key);
        var flags = (attributes & SettableAttributes) | (File.GetAttributes(target) & FileAttributes.Directory);
        // A zero FILE_BASIC_INFO field leaves the old flags in place.
        File.SetAttributes(target, flags == 0 ? FileAttributes.Normal : flags);
    }
    private RpcResponse SetAttributes(Location location, Device principal, OpenHandle? h, FileAttributes attributes, ExportPathGuard path)
    {
        DemandMetadataWrite(location, principal, h);
        var key = path.Key ?? throw new FileNotFoundException();
        if (attributes == 0) return new();
        ApplyAttributes(location, attributes, key);
        audit.Write(principal, "Attributes", Virtual(location));
        return new();
    }
    private RpcResponse SetTimes(Location location, Device principal, OpenHandle? h, RpcRequest r, ExportPathGuard path)
    {
        DemandMetadataWrite(location, principal, h);
        using var target = ExportPathGuard.OpenChecked(location.Physical, AccessMask.WriteAttributes,
            path.Key ?? throw new FileNotFoundException());
        if (r.CreationTime is { } creation)
            File.SetCreationTimeUtc(target, creation.ToUniversalTime());
        if (r.LastAccessTime is { } access)
            File.SetLastAccessTimeUtc(target, access.ToUniversalTime());
        if (r.LastWriteTime is { } write)
            File.SetLastWriteTimeUtc(target, write.ToUniversalTime());
        audit.Write(principal, "Times", Virtual(location));
        return new();
    }
    private RpcResponse CanDelete(Location location, Device principal, OpenHandle? h, ExportPathGuard path)
    {
        if (location.Relative.Length == 0)
            throw new UnauthorizedAccessException();
        Demand(location, principal, Permission.Delete);
        if (h is not null && !AccessMask.Deletes(h.Access))
            throw new UnauthorizedAccessException();
        Mutation(location, h);
        foreach (var other in handles.Values.Where(x => !x.Unlinked && x.Id != h?.Id && Within(x.Location.Physical, location.Physical)))
            if (other.DeniesDeleteSharing)
                throw SharingConflict(other, "An open handle prevents deletion.");
        if (path.Directory)
        {
            using var pin = ExportPathGuard.PinDirectory(location.Physical, path.Key!.Value);
            foreach (var child in Directory.EnumerateFileSystemEntries(location.Physical))
            {
                // An unlisted child must not become visible via a NotEmpty probe.
                if ((Effective(location, principal) & Permission.ListDirectory) == 0)
                    throw new UnauthorizedAccessException();
                var entry = Resolve(Virtual(location) + "/" + Path.GetFileName(child));
                Demand(entry, principal, Permission.ReadAttributes);
                using var proof = CheckLocation(entry);
                throw new RemoteException("NotEmpty");
            }
        }
        if ((File.GetAttributes(path.Leaf) & FileAttributes.ReadOnly) != 0)
            throw new UnauthorizedAccessException();
        return new();
    }
    private void Delete(Location location, Device principal, OpenHandle h)
    {
        using var path = CheckLocation(location);
        if (path.Key != h.Key) throw new UnauthorizedAccessException();
        CanDelete(location, principal, h, path);
        using var target = ExportPathGuard.OpenChecked(location.Physical, AccessMask.Delete, h.Key);
        ExportPathGuard.Delete(target);
        // Cleanup can precede Close by a long time for mapped files. Surviving
        // handles still identify the old file, never a new file at this name.
        MarkUnlinked(h.Key);
        ClearDirectoryCursors();
        audit.Write(principal, "Delete", Virtual(location));
    }
    private void MarkUnlinked(ExportPathGuard.FileKey key)
    {
        foreach (var open in handles.Values)
            if (open.Key == key) open.Unlinked = true;
    }
    private RpcResponse Move(Location source, Device principal, OpenHandle? h, RpcRequest request, ExportPathGuard path)
    {
        var destination = Resolve(request.Destination ?? throw new ArgumentException("Missing destination."));
        if (source.Relative.Length == 0 || destination.Relative.Length == 0 || source.Share.Id != destination.Share.Id)
            throw new UnauthorizedAccessException("Share roots and cross-share renames are protected.");
        Demand(source, principal, Permission.Rename | Permission.ReadAttributes);
        if (Effective(destination, principal) == Permission.None) throw new UnauthorizedAccessException();
        var directory = path.Directory;
        Demand(Parent(destination), principal, directory ? Permission.CreateDirectories : Permission.CreateFiles);
        using var targetPath = CheckLocation(destination);
        if (!path.Exists) throw new FileNotFoundException();
        if (!targetPath.ParentExists) throw MissingParent(destination, principal);
        if (directory && Within(destination.Physical, source.Physical) &&
            !destination.Physical.Equals(source.Physical, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Invalid destination.");
        Mutation(source, h);
        Mutation(destination, source.Physical.Equals(destination.Physical, StringComparison.OrdinalIgnoreCase) ? h : null);
        foreach (var other in handles.Values.Where(x => !x.Unlinked && x.Id != h?.Id &&
            (Within(x.Location.Physical, source.Physical) || x.Location.Physical.Equals(destination.Physical, StringComparison.OrdinalIgnoreCase))))
            if (other.DeniesDeleteSharing || other.Writer)
                throw SharingConflict(other, "An open handle prevents the rename.");
        // A directory rename must not move unreadable descendants into a more permissive path.
        var scopes = store.Read(s => s.Shares.Where(x => x.Enabled &&
                string.Equals(Path.GetPathRoot(x.LocalPath), Path.GetPathRoot(source.Physical), StringComparison.OrdinalIgnoreCase))
            .Select(x => new PolicyScope(x, ShareRoot(x))).ToArray());
        VerifyMoveTree(source, destination, source, principal, scopes);
        var same = source.Physical.Equals(destination.Physical, StringComparison.OrdinalIgnoreCase);
        bool replacing = !same && targetPath.Exists;
        if (replacing)
        {
            if (!request.Replace)
                throw new RemoteException("Exists");
            if (directory || targetPath.Directory)
                throw new RemoteException("IsDirectory");
            Demand(destination, principal, Permission.Delete | Permission.WriteData);
        }
        foreach (var open in handles.Values)
            if (!open.Unlinked && open.ArchiveGuard is { } guard && (Within(open.Location.Physical, source.Physical) ||
                open.Location.Physical.Equals(destination.Physical, StringComparison.OrdinalIgnoreCase)))
                guard.Drain();
        try
        {
            using var target = ExportPathGuard.OpenChecked(source.Physical, AccessMask.Delete, path.Key!.Value);
            targetPath.RenameToHere(target, replacing);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException || ex is IOException && (ex.HResult & 0xffff) == 5)
        {
            // Windows can also refuse a directory move while a file inside it is open.
            throw new FileAccessDenial($"Windows denied the rename on backing storage for {StorageAccount}. Check for open files and verify permissions on the source and destination folders.", ex);
        }
        if (replacing) MarkUnlinked(targetPath.Key!.Value);
        // Enumerators are bound to the original physical directory. Discard them before a
        // renamed/recreated path can reuse that cursor and expose entries from the moved tree.
        ClearDirectoryCursors();
        foreach (var other in handles.Values.Where(x => !x.Unlinked && Within(x.Location.Physical, source.Physical)).ToArray())
        {
            var suffix = other.Location.Physical[source.Physical.Length..];
            var physical = destination.Physical + suffix;
            var originalRoot = scopes.Single(x => x.Share.Id == other.Location.Share.Id).Root;
            if (!Within(physical, originalRoot))
            {
                // A handle must never acquire another export's authorization context after an alias rename.
                Release(other);
                continue;
            }
            var relative = RelativeToRoot(originalRoot, physical);
            other.Location = new(other.Location.Share, relative, physical);
            try
            {
                var owner = store.Identity(other.Identity.Id);
                DemandHandleAccess(other.Location, owner, other.Access, other.Directory);
            }
            catch (UnauthorizedAccessException) { Release(other); }
        }
        audit.Write(principal, "Rename", Virtual(source) + " -> " + Virtual(destination));
        return new();
    }
    private static string RelativeToRoot(string root, string physical)
    {
        var relative = Path.GetRelativePath(root, physical);
        return relative == "." ? "" : relative.Replace('\\', '/');
    }
    private void VerifyMoveTree(Location location, Location destination, Location source, Device principal, PolicyScope[] scopes)
    {
        using var path = CheckLocation(location);
        if (!path.Exists) throw new UnauthorizedAccessException();
        var directory = path.Directory;
        Demand(location, principal, Permission.Rename | Permission.ReadAttributes | (directory ? Permission.ListDirectory : Permission.ReadData));
        // Rules stay attached to paths. A rename may not bypass a restriction by moving data to a looser path.
        var targetPhysical = destination.Physical + location.Physical[source.Physical.Length..];
        store.Read(s =>
        {
            foreach (var scope in scopes.Where(x => Within(targetPhysical, x.Root)))
            {
                var beforeRelative = Within(location.Physical, scope.Root) ? RelativeToRoot(scope.Root, location.Physical) : null;
                var afterRelative = RelativeToRoot(scope.Root, targetPhysical);
                foreach (var group in s.Groups)
                {
                    (Permission Allow, Permission Deny) Policy(string? relative)
                    {
                        if (relative is null)
                            return (Permission.None, Permission.None);
                        var allow = Permission.None;
                        var deny = Permission.None;
                        foreach (var rule in s.Rules.Where(x => x.GroupId == group.Id && x.AppliesToShare(scope.Share.Id)))
                        {
                            var matching = rule.MatchingPermissions(relative);
                            allow |= matching.Allow;
                            deny |= matching.Deny;
                        }
                        return (allow & ~deny, deny);
                    }
                    var before = Policy(beforeRelative);
                    var after = Policy(afterRelative);
                    if ((after.Allow & ~before.Allow) != 0 || (before.Deny & ~after.Deny) != 0)
                        throw new UnauthorizedAccessException("A move cannot loosen group permissions in any overlapping export. Adjust the rules in the server UI first.");
                }
            }
            return true;
        });
        if (directory)
        {
            using var pin = ExportPathGuard.PinDirectory(location.Physical, path.Key!.Value);
            foreach (var child in Directory.EnumerateFileSystemEntries(location.Physical))
                VerifyMoveTree(Resolve(location.Share.Name + "/" + location.Relative + "/" + Path.GetFileName(child)), destination, source, principal, scopes);
        }
    }
    private RpcResponse Lock(OpenHandle h, RpcRequest r)
    {
        if (h.Stream is null)
            throw new RemoteException("InvalidHandle");
        if (r.Length == 0)
            throw new ArgumentException("Empty lock.");
        CheckRanges(h, r.Offset, r.Length);
        if (ranges.Any(x => x.Key == h.Key &&
            r.Offset < x.Offset + x.Length && x.Offset < r.Offset + r.Length))
            throw new RemoteException("LockViolation");
        foreach (var open in handles.Values)
            if (open.Id != h.Id && open.Key == h.Key)
                open.ArchiveGuard?.Drain();
        ranges.Add(new(h.Id, h.Key, r.Offset, r.Length));
        return new();
    }
    private RpcResponse Unlock(OpenHandle h, RpcRequest r)
    {
        var range = ranges.SingleOrDefault(x => x.Handle == h.Id && x.Offset == r.Offset && x.Length == r.Length)
            ?? throw new RemoteException("RangeNotLocked");
        ranges.Remove(range);
        return new();
    }
    private RpcResponse Security(Location location, Device principal)
    {
        Demand(location, principal, Permission.ReadPermissions);
        return new()
        {
            Permissions = Effective(location, principal)
        };
    }
    private RpcResponse Space(Device principal)
    {
        long free = 0, total = 0;
        var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var share in store.Read(s => s.Shares.Where(x => x.Enabled).ToArray()))
        {
            if ((store.Permissions(principal, share.Id, "") & Permission.ReadAttributes) == 0)
                continue;
            try
            {
                var path = ShareRoot(share);
                using var guard = CheckLocation(new(share, "", path));
                if (!guard.Exists)
                    continue;
                var root = Path.GetPathRoot(path)!;
                if (!roots.Add(root))
                    continue;
                var drive = new DriveInfo(root);
                var available = drive.AvailableFreeSpace;
                var capacity = drive.TotalSize;
                free += available;
                total += capacity;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Removable volumes may be unready after resume. Keep reporting the healthy volumes.
            }
        }
        return new()
        {
            FreeBytes = free,
            TotalBytes = total
        };
    }
    private static string Virtual(Location l) => l.Share.Name + (l.Relative.Length == 0 ? "" : "/" + l.Relative);
    private void ReleaseReadGuards(OpenHandle h)
    {
        if (h.SharedGuard != null)
        {
            store.ReadCache.Forget(h.SharedGuard);
            h.SharedGuard.Dispose();
            h.SharedGuard = null;
        }
        if (h.ArchiveGuard != null)
        {
            store.ReadCache.Forget(h.ArchiveGuard);
            h.ArchiveGuard.Dispose();
            h.ArchiveGuard = null;
        }
    }
    private void Release(OpenHandle h)
    {
        ReleaseReadGuards(h);
        h.Stream?.Dispose();
        if (h.BytesRead != 0 || h.BytesWritten != 0)
            audit.WriteFrequent(h.Identity, "FileTransfer", Virtual(h.Location),
                detail: $"Read {h.BytesRead} bytes · Wrote {h.BytesWritten} bytes");
        handles.Remove(h.Id);
        ranges.RemoveAll(x => x.Handle == h.Id);
        foreach (var key in directoryCursors.Keys.Where(key => key.Session == h.Session && key.Handle == h.Id).ToArray())
        {
            directoryCursors[key].Dispose();
            directoryCursors.Remove(key);
        }
    }
    private void ClearDirectoryCursors()
    {
        foreach (var cursor in directoryCursors.Values)
            cursor.Dispose();
        directoryCursors.Clear();
    }
    private void PruneRevokedHandles(Guid except)
    {
        foreach (var h in handles.Values.Where(x => x.Id != except).ToArray())
        {
            try
            {
                var identity = store.Identity(h.Identity.Id);
                var owner = identity;
                if (!identity.HasSameIdentity(h.Identity))
                {
                    Release(h);
                    continue;
                }
                var share = store.Read(s => s.Shares.SingleOrDefault(x => x.Id == h.Location.Share.Id && x.Enabled));
                if (share is null || !share.SameTarget(h.Location.Share))
                {
                    Release(h);
                    continue;
                }
                DemandHandleAccess(h.Location, owner, h.Access, h.Directory);
            }
            catch (UnauthorizedAccessException) { Release(h); }
        }
    }
    public void ReleaseSession(Guid session)
    {
        ClosePublished(session);
        gate.EnterWriteLock();
        try
        {
            foreach (var h in handles.Values.Where(x => x.Session == session).ToArray())
                Release(h);
            foreach (var key in directoryCursors.Keys.Where(key => key.Session == session).ToArray())
            {
                directoryCursors[key].Dispose();
                directoryCursors.Remove(key);
            }
        }
        finally { gate.ExitWriteLock(); }
    }
    public void Dispose()
    {
        ClosePublished(null);
        gate.EnterWriteLock();
        try
        {
            foreach (var h in handles.Values.ToArray())
                Release(h);
            ClearDirectoryCursors();
        }
        finally { gate.ExitWriteLock(); }
    }

    public static string ErrorCode(Exception exception) => exception switch
    {
        RemoteException remote => remote.Code,
        FileSharingConflict => "SharingViolation",
        UnauthorizedAccessException => "AccessDenied",
        FileNotFoundException or DirectoryNotFoundException => "NotFound",
        ArgumentException or NotSupportedException => "InvalidParameter",
        IOException io when (io.HResult & 0xffff) == 32 => "SharingViolation",
        IOException io when (io.HResult & 0xffff) == 33 => "LockViolation",
        IOException io when (io.HResult & 0xffff) is 80 or 183 => "Exists",
        IOException io when (io.HResult & 0xffff) == 145 => "NotEmpty",
        IOException io when (io.HResult & 0xffff) is 39 or 112 => "DiskFull",
        _ => "IOError"
    };
}
