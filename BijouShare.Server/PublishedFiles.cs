using System.Collections.Concurrent;
using System.IO.Enumeration;
using BijouShare.Shared;

namespace BijouShare.Server;

public sealed partial class StateStore
{
    // Use the enrolled display name (which can change during a connection).
    // Discovery and listing must apply exactly the same visibility checks.
    internal (Device Device, PeerShare Share, Permission Rights)[] VisiblePublishedFiles(Device authenticated, string? root) =>
        Read(state =>
        {
            var current = CurrentEnrolledDevice(state, authenticated);
            List<(Device, PeerShare, Permission)> visible = [];
            foreach (var share in state.PeerShares)
            {
                if (!share.Enabled || share.Source?.Kind != "File" || Publishers.Find(share) is not { } owner ||
                    root != null && owner.Device.PublicIdentity != root) continue;
                var device = state.Devices.Find(d => d.Id == share.DeviceId);
                if (device is not { Enabled: true } || !device.HasSameIdentity(owner.Device) ||
                    device.PublicIdentity == state.ServerId) continue;
                var rights = Permissions(current, share.Id, "");
                if (rights.HasFlag(Permission.ReadAttributes)) visible.Add((device, share, rights));
            }
            return visible.ToArray();
        });

    internal PublishedFileRoot[] PublishedFileRoots(Device authenticated) =>
        VisiblePublishedFiles(authenticated, null).DistinctBy(item => item.Device.PublicIdentity)
            .Select(item => new PublishedFileRoot(item.Device.Name, item.Device.PublicIdentity)).ToArray();
}

public sealed partial class FileService
{
    private const Permission PublishedRights = Permission.ReadAttributes | Permission.ListDirectory |
        Permission.ReadData | Permission.ReadPermissions;
    private sealed record PublishedHandle(Guid Session, Guid Share, string Path, PublisherHub.Publisher Owner,
        Guid Source, Guid Remote, uint Access, long Outcome);
    private readonly ConcurrentDictionary<Guid, PublishedHandle> published = new();

    private static async Task EndPublished(PublishedHandle handle)
    {
        if (handle.Remote == Guid.Empty) return;
        try
        {
            await handle.Owner.CallAsync(handle.Source, new() { Operation = "Close", Handle = handle.Remote,
                Path = handle.Path }, handle.Owner.Closed.Token);
        }
        catch (Exception) { /* The publisher releases remaining handles on disconnect. */ }
    }

    private void ClosePublished(Guid? session)
    {
        foreach (var entry in published)
            if ((session == null || entry.Value.Session == session) && published.TryRemove(entry))
                _ = EndPublished(entry.Value);
    }

    private RpcResponse? TryPublished(Guid session, Guid deviceId, RpcRequest r, Device? authenticated,
        OperationReceipts? receipts, SecureTransport? transport)
    {
        if (r.Operation is "Ping" or "Space" or "GetOutcome") return null;
        PublishedHandle? handle = null;
        string relative = "";
        PeerShare? share;
        if (r.Operation == "AbandonOpen")
        {
            var orphan = published.FirstOrDefault(e => e.Value.Session == session && e.Value.Outcome == r.OutcomeId);
            if (orphan.Value == null || r.OutcomeId == 0) return r.FileRoot == null ? null : new();
            if (r.FileRoot != null && r.FileRoot != orphan.Value.Owner.Device.PublicIdentity)
                throw new RemoteException("InvalidHandle");
            if (published.TryRemove(orphan)) _ = EndPublished(orphan.Value);
            return new();
        }
        if (r.Handle != Guid.Empty)
        {
            if (!published.TryGetValue(r.Handle, out handle)) return null;
            if (handle.Session != session || r.FileRoot != null && r.FileRoot != handle.Owner.Device.PublicIdentity)
                throw new RemoteException("InvalidHandle");
            if (r.Operation == "Close")
            {
                if (published.TryRemove(r.Handle, out var closed)) _ = EndPublished(closed);
                return r.DeleteOnClose ? RpcResponse.Fail("AccessDenied") : new();
            }
            relative = handle.Path;
            share = store.Read(s => s.PeerShares.Find(p => p.Id == handle.Share));
            if (share == null) throw new UnauthorizedAccessException();
        }
        else
        {
            if (r.FileRoot == null && !store.Read(s => s.PeerShares.Any(p => p.Source?.Kind == "File"))) return null;
            var path = StateStore.NormalizeRelative(r.Path);
            if (path == "")
            {
                if (r.Operation != "List" && r.FileRoot == null) return null;
                var revision = store.Revision;
                if (authenticated != null && authenticated.Id != deviceId) throw new UnauthorizedAccessException();
                var principal = authenticated ?? store.Identity(deviceId);
                var exports = store.VisiblePublishedFiles(principal, r.FileRoot);
                if (r.FileRoot != null && exports.Length == 0) throw new RemoteException("NotFound");
                if (r.Operation != "List") return VirtualRoot(r);
                // Never wait for an external publisher while holding the file service or state lock.
                var list = new List<RemoteEntry>();
                foreach (var (_, p, allowed) in exports)
                {
                    var rights = allowed & PublishedRights;
                    if (p.Source!.Directory) list.Add(Root with { Name = p.Name, Permissions = rights });
                    else
                    {
                        try
                        {
                            var stat = TryPublished(session, deviceId, new() { Operation = "Stat", Path = p.Name,
                                FileRoot = r.FileRoot }, authenticated, null, transport);
                            if (stat?.Entry != null) list.Add(stat.Entry);
                        }
                        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or InvalidDataException) { }
                    }
                }
                var page = r.FileRoot != null ? Page(list, r) :
                    ExecuteLocal(session, deviceId, r, authenticated, receipts, null, transport, list);
                transport?.DemandActive();
                if (store.Revision != revision) throw new UnauthorizedAccessException();
                return page;
            }
            var parts = path.Split('/', 2);
            share = store.Read(s => s.PeerShares.Find(p => p.Source?.Kind == "File" &&
                string.Equals(p.Name, parts[0], StringComparison.OrdinalIgnoreCase) &&
                (r.FileRoot == null || store.Publishers.Find(p)?.Device.PublicIdentity == r.FileRoot)));
            if (share == null) return null;
            relative = parts.Length == 1 ? "" : parts[1];
        }
        if (share.Source is not { Kind: "File" } source || !share.Enabled ||
            !source.Directory && relative != "" || r.DeleteOnClose || r.Replace)
            throw new UnauthorizedAccessException();
        RpcResponse Execute()
        {
            transport?.DemandActive();
            var revision = store.Revision;
            var principal = store.Identity(deviceId);
            if (authenticated != null && !principal.HasSameIdentity(authenticated) ||
                !store.Read(s => ReferenceEquals(s.PeerShares.Find(p => p.Id == share.Id), share) && store.Online(s, share)))
                throw new UnauthorizedAccessException();
            var rights = store.Permissions(principal, share.Id, relative) & PublishedRights;
            if (!rights.HasFlag(Permission.ReadAttributes)) throw new UnauthorizedAccessException();
            var owner = store.Publishers.Find(share) ?? throw new UnauthorizedAccessException();
            if (r.FileRoot != null && r.FileRoot != owner.Device.PublicIdentity) throw new UnauthorizedAccessException();
            if (handle != null && (handle.Owner != owner || handle.Source != source.Id)) throw new RemoteException("InvalidHandle");
            RpcResponse Ask(RpcRequest request)
            {
                RpcResponse result;
                try
                {
                    result = owner.CallAsync(source.Id, request with { Path = relative }, owner.Closed.Token)
                        .GetAwaiter().GetResult();
                }
                catch (OperationCanceledException) when (owner.Closed.IsCancellationRequested)
                {
                    // A withdrawn publication must not cancel the consumer's other shares.
                    throw new RemoteException("Disconnected");
                }
                try
                {
                    transport?.DemandActive();
                    if (revision != store.Revision || store.Publishers.Find(share) != owner)
                        throw new UnauthorizedAccessException();
                    return result;
                }
                catch
                {
                    // The publisher has already opened the file but the handle
                    // was never registered here. Only its original owner can close it.
                    if (request.Operation == "Open" && result.Handle != Guid.Empty)
                        _ = EndPublished(new(session, share.Id, relative, owner, source.Id, result.Handle, r.Access, r.OutcomeId));
                    throw;
                }
            }
            RemoteEntry Sanitize(RemoteEntry? item, string name, Permission allowed)
            {
                if (item == null || item.Length < 0 || !PeerProtocol.ValidName(name)) throw new RemoteException("InvalidParameter");
                return item with { Name = name, Permissions = allowed, Length = item.IsDirectory ? 0 : item.Length,
                    Attributes = item.IsDirectory ? FileAttributes.Directory : FileAttributes.ReadOnly };
            }
            if (r.Operation == "List" && rights.HasFlag(Permission.ListDirectory))
            {
                if (r.Offset is < 0 or > int.MaxValue || r.Count is < 0 or > 256) throw new ArgumentException();
                int count = r.Count == 0 ? 256 : r.Count;
                var response = Ask(new() { Operation = "List", Offset = r.Offset, Count = count });
                if (response.Entries is not { } entries || entries.Count > 256 || response.More && entries.Count == 0)
                    throw new RemoteException("InvalidParameter");
                List<RemoteEntry> page = [];
                foreach (var child in entries.Take(count))
                {
                    if (child == null || !PeerProtocol.ValidName(child.Name)) continue;
                    var childPath = relative == "" ? child.Name : relative + "/" + child.Name;
                    var allowed = store.Permissions(principal, share.Id, childPath) & PublishedRights;
                    if (allowed.HasFlag(Permission.ReadAttributes) && (r.SearchPattern is null or "*" ||
                        FileSystemName.MatchesWin32Expression(r.SearchPattern, child.Name, true)))
                        page.Add(Sanitize(child, child.Name, allowed));
                }
                if (revision != store.Revision) throw new UnauthorizedAccessException();
                return new() { Entries = page, More = response.More || entries.Count > count,
                    Length = r.Offset + Math.Min(entries.Count, count) };
            }
            if (r.Operation == "Read" && handle != null && handle.Remote != Guid.Empty &&
                AccessMask.Reads(handle.Access) && rights.HasFlag(Permission.ReadData))
            {
                if (r.Offset < 0 || r.Count < 0 || r.Count > Wire.MaxChunk || r.Offset > long.MaxValue - r.Count)
                    throw new ArgumentException();
                var result = Ask(new() { Operation = "Read", Offset = r.Offset, Count = r.Count, Handle = handle.Remote });
                if (result.Data is not { } bytes || bytes.Length > r.Count) throw new RemoteException("InvalidParameter");
                return new() { Data = bytes, Length = bytes.Length };
            }
            if (r.Operation == "Security" && rights.HasFlag(Permission.ReadPermissions)) return new() { Permissions = rights };
            if (r.Operation is "Flush" or "Cleanup" && handle != null) return new();
            if (r.Operation is not ("Stat" or "Open") || r.Operation == "Open" &&
                (r.Mode is not (FileMode.Open or FileMode.OpenOrCreate) || handle != null))
                throw new UnauthorizedAccessException();
            var name = relative == "" ? share.Name : relative.Split('/')[^1];
            var info = Sanitize(Ask(new() { Operation = "Stat" }).Entry, name, rights);
            if (relative == "" && info.IsDirectory != source.Directory) throw new RemoteException("InvalidParameter");
            if (r.Operation == "Stat") return new() { Entry = info, Existed = true };
            if ((RequiredAccess(r.Access, info.IsDirectory) & ~rights) != 0) throw new UnauthorizedAccessException();
            if (r.Directory && !info.IsDirectory) throw new RemoteException("NotDirectory");
            if (published.Count >= 4096 || published.Values.Count(h => h.Session == session) >= 512)
                throw new RemoteException("TooManyOpenFiles");
            Guid remote = default;
            if (!info.IsDirectory && AccessMask.Reads(r.Access))
            {
                remote = Ask(new() { Operation = "Open", Access = AccessMask.GenericRead, Share = FileShare.Read }).Handle;
                if (remote == Guid.Empty) throw new RemoteException("InvalidHandle");
            }
            var id = Guid.NewGuid();
            published[id] = new(session, share.Id, relative, owner, source.Id, remote, r.Access, r.OutcomeId);
            audit.WriteFrequent(principal, "Open", r.Path);
            return new() { Existed = true, Entry = info, Handle = id };
        }
        return receipts != null && r.OutcomeId != 0 ? receipts.Execute(r, store.Revision, Execute) : Execute();
    }
}
