using System.Net.Sockets;
using System.Security.Cryptography;
using BijouShare.Server;
using BijouShare.Shared;
using Microsoft.Win32.SafeHandles;

namespace BijouShare.Client;

// Open handles belong to one publication session. The remote endpoint can
// address a resource by its opaque ID only, never by a Windows path or host.
internal sealed class LocalPublisher(LocalPublication[] items) : IDisposable
{
    private sealed record OpenFile(Guid Publication, string Path, SafeFileHandle Handle);
    private readonly Dictionary<Guid, LocalPublication> publications = items.ToDictionary(p => p.Id);
    private readonly Dictionary<Guid, OpenFile> handles = [];
    private bool disposed;

    internal static LocalPublication Prepare(string serverId, string kind, string name, string source,
        NetworkServiceProtocol protocol, int port)
    {
        if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(source))
            throw new ArgumentException("Enter a share name and select a source.");
        var item = new LocalPublication(Guid.NewGuid(), serverId, kind, name.Trim(), source.Trim());
        if (kind == "File")
        {
            var path = SharingPaths.Normalize(source.Trim());
            using var root = SharingPaths.Open(path);
            if (!root.Exists) throw new ArgumentException("Select an existing file, folder or local drive.");
            item = item with { Source = path, Directory = root.Directory };
        }
        else if (kind == "Network") item = item with { Protocol = protocol, Port = port };
        item.Validate();
        if (kind == "Printer") _ = item.Describe();
        return item;
    }

    internal async Task ServeAsync(ClientSettings view, PublishedShare[] available, CancellationToken token,
        Action ready, bool hasAlternate)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, view.VerificationToken);
        async Task<(TcpClient Socket, SecureTransport Transport)> Connect(CancellationToken cancel)
        {
            var key = view.OpenPrivateKey();
            try
            {
                using var kem = view.OpenIdentityKem();
                // Keep time for another verified address if the first is offline.
                using var opening = hasAlternate ? CancellationTokenSource.CreateLinkedTokenSource(cancel) : null;
                opening?.CancelAfter(TimeSpan.FromSeconds(6));
                return await view.OpenRoutedAsync(key, kem, opening?.Token ?? cancel);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        await PeerClient.PublishAsync(Connect, available, FilesAsync, linked.Token, ConnectNetworkAsync, PrintAsync, ready);
    }

    private async Task<Socket> ConnectNetworkAsync(Guid id, NetworkServiceProtocol protocol, CancellationToken token)
    {
        if (!publications.TryGetValue(id, out var item) || item.Kind != "Network" ||
            protocol is not (NetworkServiceProtocol.Tcp or NetworkServiceProtocol.Udp) || (item.Protocol & protocol) != protocol)
            throw new UnauthorizedAccessException();
        var socket = protocol == NetworkServiceProtocol.Tcp
            ? new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true }
            : new Socket(SocketType.Dgram, ProtocolType.Udp);
        try
        {
            await socket.ConnectAsync(item.Source, item.Port, token);
            return socket;
        }
        catch { socket.Dispose(); throw; }
    }

    private Task PrintAsync(Guid id, Stream pixels, IReadOnlyList<RasterPage> pages, CancellationToken token)
    {
        if (!publications.TryGetValue(id, out var item) || item.Kind != "Printer") throw new UnauthorizedAccessException();
        return WindowsPrinters.PrintRasterAsync(item.Source, pixels, pages, "BijouShare print job", token);
    }

    private static RemoteEntry Describe(string name, ExportPathGuard.NativeInfo info) =>
        new(name, info.Attributes, info.Length, info.CreationTimeUtc, info.LastAccessTimeUtc, info.LastWriteTimeUtc,
            Permission.ReadAttributes | Permission.ReadPermissions | (info.IsDirectory ? Permission.ListDirectory : Permission.ReadData));

    internal Task<RpcResponse> FilesAsync(Guid id, RpcRequest request, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        try { return Task.FromResult(Handle(id, request, token)); }
        catch (Exception ex) when (ex is IOException or ArgumentException or UnauthorizedAccessException or NotSupportedException)
        { return Task.FromResult(RpcResponse.Fail("AccessDenied")); }
    }

    private RpcResponse Handle(Guid id, RpcRequest request, CancellationToken token)
    {
        if (!publications.TryGetValue(id, out var item) || item.Kind != "File") return RpcResponse.Fail("AccessDenied");
        if (request.Operation is "Read" or "Close")
        {
            OpenFile? file;
            lock (handles)
            {
                if (!handles.TryGetValue(request.Handle, out file) || file.Publication != id) return RpcResponse.Fail("InvalidHandle");
                if (request.Operation == "Close")
                {
                    handles.Remove(request.Handle);
                    file.Handle.Dispose();
                    return new();
                }
            }
            if (request.Offset < 0 || request.Count is < 0 or > Wire.MaxChunk) return RpcResponse.Fail("InvalidParameter");
            var info = ExportPathGuard.Verify(file.Handle, file.Path);
            var bytes = new byte[request.Count];
            var read = RandomAccess.Read(file.Handle, bytes, request.Offset);
            return new() { Data = read == bytes.Length ? bytes : bytes[..read], Length = info.Length };
        }
        if (request.Operation is not ("Stat" or "List" or "Open")) return RpcResponse.Fail("AccessDenied");
        if (request.Path is not { Length: <= 2048 } relative || relative.Contains('\\')) return RpcResponse.Fail("AccessDenied");
        var path = item.Source;
        if (relative != "")
        {
            if (!item.Directory) return RpcResponse.Fail("AccessDenied");
            foreach (var part in relative.Split('/'))
            {
                if (!PeerProtocol.ValidName(part)) return RpcResponse.Fail("AccessDenied");
                path = Path.Join(path, part);
            }
        }
        using var guard = SharingPaths.Open(path, request.Operation == "List");
        if (!guard.Exists) return RpcResponse.Fail("NotFound");
        if (relative == "" && guard.Directory != item.Directory) return RpcResponse.Fail("AccessDenied");
        var entry = Describe(relative == "" ? item.Name : Path.GetFileName(path), guard.Metadata);
        if (request.Operation == "Stat") return new() { Entry = entry };
        if (request.Operation == "List")
        {
            if (!guard.Directory || request.Offset is < 0 or > int.MaxValue || request.Count is < 0 or > 256)
                return RpcResponse.Fail("InvalidParameter");
            var capacity = request.Count == 0 ? 256 : request.Count;
            var entries = new List<RemoteEntry>();
            long skipped = 0;
            foreach (var child in new DirectoryInfo(path).EnumerateFileSystemInfos())
            {
                token.ThrowIfCancellationRequested();
                if (!PeerProtocol.ValidName(child.Name) || SharingPaths.Private(child.FullName)) continue;
                try
                {
                    if (!ExportPathGuard.TryInspectChild(child.FullName, child is DirectoryInfo, out var info)) continue;
                    if (skipped++ < request.Offset) continue;
                    if (entries.Count == capacity) return new() { Entries = entries, More = true };
                    entries.Add(Describe(child.Name, info));
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }
            }
            return new() { Entries = entries };
        }
        if (guard.Directory) return new() { Entry = entry, Existed = true };
        lock (handles)
        {
            if (disposed || handles.Count >= 512) return RpcResponse.Fail("ServerBusy");
            var handle = Guid.NewGuid();
            handles.Add(handle, new(id, path, ExportPathGuard.OpenChecked(path, AccessMask.ReadData, guard.Metadata.Key)));
            return new() { Handle = handle, Entry = entry, Existed = true };
        }
    }

    public void Dispose()
    {
        lock (handles)
        {
            disposed = true;
            foreach (var file in handles.Values) file.Handle.Dispose();
            handles.Clear();
        }
    }
}
