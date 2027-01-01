using Android.Content;
using Android.Database;
using Android.OS;
using Android.Provider;
using Android.Systems;
using BijouShare.Client;
using BijouShare.Shared;
using Permission = BijouShare.Shared.Permission;
using Uri = Android.Net.Uri;

namespace BijouShare.Mobile;

// One registry per authenticated publish connection. Handles are bound to
// both the advertised share and the lifetime of that connection.
internal sealed class HostedFiles(HostedDocument[] shares) : IDisposable
{
    private static readonly string[] Columns = ["document_id", "_display_name", "mime_type", "_size", "last_modified"];
    private readonly ContentResolver resolver = Android.App.Application.Context.ContentResolver!;
    private readonly Dictionary<Guid, (Guid Share, ParcelFileDescriptor File, long Size)> handles = [];
    private const int Limit = 128;
    private bool disposed;

    public Task<RpcResponse> Handle(Guid shareId, RpcRequest request, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var share = shares.FirstOrDefault(s => s.Id == shareId);
        if (share == null || !Phone.Client.Current.Hosted.Contains(share))
            return Task.FromResult(new RpcResponse { Error = "AccessDenied" });
        try
        {
            return Task.FromResult(request.Operation switch
            {
                "Stat" => new() { Entry = Resolve(share, request.Path, token).Entry },
                "List" => List(share, request, token),
                "Open" => Open(share, request.Path, token),
                "Read" or "Close" => Use(shareId, request),
                _ => new RpcResponse { Error = "Unsupported" }
            });
        }
        catch (FileNotFoundException) { return Task.FromResult(new RpcResponse { Error = "NotFound" }); }
        catch (Exception) when (!token.IsCancellationRequested)
        {
            // Provider errors can contain private paths, account IDs and URIs.
            return Task.FromResult(new RpcResponse { Error = "AccessDenied" });
        }
    }

    private static RemoteEntry Entry(ICursor row, string name)
    {
        var directory = row.GetString(2) == DocumentsContract.Document.MimeTypeDir;
        var length = directory ? 0 : row.IsNull(3) ? -1 : row.GetLong(3);
        if (length < 0) throw new IOException("Unknown file size.");
        var time = row.IsNull(4) ? DateTime.UnixEpoch : DateTimeOffset.FromUnixTimeMilliseconds(row.GetLong(4)).UtcDateTime;
        var access = Permission.ReadAttributes | Permission.ReadPermissions |
            (directory ? Permission.ListDirectory : Permission.ReadData);
        return new(name, FileAttributes.ReadOnly | (directory ? FileAttributes.Directory : 0),
            length, time, time, time, access);
    }

    private IEnumerable<(Uri Uri, RemoteEntry Entry)> Children(Uri parent, CancellationToken token)
    {
        var children = DocumentsContract.BuildChildDocumentsUriUsingTree(parent, DocumentsContract.GetDocumentId(parent))!;
        using var rows = resolver.Query(children, Columns, null, null, null) ?? throw new FileNotFoundException();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (rows.MoveToNext())
        {
            token.ThrowIfCancellationRequested();
            var name = rows.GetString(1);
            if (!PeerProtocol.ValidName(name) || !names.Add(name!) || rows.IsNull(0)) continue;
            if (rows.GetString(2) != DocumentsContract.Document.MimeTypeDir && (rows.IsNull(3) || rows.GetLong(3) < 0))
                continue;
            // Never combine a remote string with a provider ID. Resolve each
            // name only among the actual children of the selected parent.
            var child = DocumentsContract.BuildDocumentUriUsingTree(parent, rows.GetString(0))!;
            yield return (child, Entry(rows, name!));
        }
    }

    private (Uri Uri, RemoteEntry Entry) Resolve(HostedDocument share, string path, CancellationToken token)
    {
        if (path.Length > 2048 || path.Contains('\\')) throw new UnauthorizedAccessException();
        var selected = DocumentStorage.Local(Uri.Parse(share.Uri)!);
        var current = share.Directory ? DocumentStorage.Root(selected) : selected;
        using var root = resolver.Query(current, Columns, null, null, null);
        if (root?.MoveToFirst() != true) throw new FileNotFoundException();
        var entry = Entry(root, share.Name);
        if (entry.IsDirectory != share.Directory) throw new UnauthorizedAccessException();
        if (path.Length > 0)
        {
            foreach (var name in path.Split('/'))
            {
                if (!entry.IsDirectory || !PeerProtocol.ValidName(name)) throw new UnauthorizedAccessException();
                var next = Children(current, token).FirstOrDefault(child =>
                    string.Equals(name, child.Entry.Name, StringComparison.OrdinalIgnoreCase));
                if (next.Uri == null) throw new FileNotFoundException();
                (current, entry) = next;
            }
        }
        return (current, entry);
    }

    private RpcResponse List(HostedDocument share, RpcRequest request, CancellationToken token)
    {
        if (request.Offset is < 0 or > int.MaxValue || request.Count is < 0 or > PeerProtocol.PageSize)
            return new() { Error = "InvalidParameter" };
        var folder = Resolve(share, request.Path, token);
        if (!folder.Entry.IsDirectory) return new() { Error = "NotDirectory" };
        var count = request.Count == 0 ? PeerProtocol.PageSize : request.Count;
        var entries = Children(folder.Uri, token).Skip((int)request.Offset).Take(count + 1).Select(c => c.Entry).ToList();
        var more = entries.Count > count;
        if (more) entries.RemoveAt(count);
        return new() { Entries = entries, More = more, Length = request.Offset + entries.Count };
    }

    private RpcResponse Open(HostedDocument share, string path, CancellationToken token)
    {
        var file = Resolve(share, path, token);
        if (file.Entry.IsDirectory) return new() { Error = "IsDirectory" };
        var stream = resolver.OpenFileDescriptor(file.Uri, "r") ?? throw new FileNotFoundException();
        lock (handles)
        {
            if (disposed || handles.Count >= Limit || token.IsCancellationRequested)
            {
                stream.Close();
                stream.Dispose();
                return new() { Error = "ServerBusy" };
            }
            var id = Guid.NewGuid();
            handles.Add(id, (share.Id, stream, file.Entry.Length));
            return new() { Entry = file.Entry, Handle = id, Existed = true };
        }
    }

    private RpcResponse Use(Guid shareId, RpcRequest request)
    {
        lock (handles)
        {
            if (!handles.TryGetValue(request.Handle, out var found) || found.Share != shareId)
                return new() { Error = "InvalidHandle" };
            if (request.Operation == "Close")
            {
                handles.Remove(request.Handle);
                found.File.Close();
                found.File.Dispose();
                return new();
            }
            if (request.Count is < 0 or > Wire.MaxChunk || request.Offset < 0 || request.Offset > long.MaxValue - request.Count)
                return new() { Error = "InvalidParameter" };
            var data = new byte[request.Count];
            int count = 0;
            while (count < data.Length)
            {
                var n = Os.Pread(found.File.FileDescriptor!, data, count, data.Length - count, request.Offset + count);
                if (n <= 0) break;
                count += n;
            }
            return new() { Data = count == data.Length ? data : data[..count], Length = found.Size };
        }
    }

    public void Dispose()
    {
        lock (handles)
        {
            disposed = true;
            foreach (var (_, file, _) in handles.Values)
            {
                try { file.Close(); } catch (Exception) { }
                file.Dispose();
            }
            handles.Clear();
        }
    }
}
