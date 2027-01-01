using System.Buffers;
using BijouShare.Shared;

namespace BijouShare.Client;

// A server grant retains its existing ID. A publisher grant also binds the
// full identity to that connection, outside the share/file path namespace.
internal readonly record struct Document(Guid Drive, Guid? Site = null, string Path = "", string? Publisher = null)
{
    internal bool Root => Path.Length == 0;
    internal bool Share => !Root && Path.IndexOf('/', 1) < 0;
    internal Document? Parent => Site == null ? null :
        Root ? new(Drive) : this with { Path = Path[..Path.LastIndexOf('/')] };
    internal Document Child(string name)
    {
        if (Site == null || string.IsNullOrWhiteSpace(name) || name is "." or ".." ||
            name.EndsWith('.') || name.EndsWith(' ') ||
            name.AsSpan().IndexOfAny("/\\:\"<>|?*") >= 0 || name.Any(char.IsControl) ||
            name.Length > 255 || Path.Length + name.Length >= 2048)
            throw new ArgumentException("Use a single valid file name.");
        return this with { Path = Path + "/" + name };
    }
    public override string ToString() => Site == null ? Drive.ToString("N") :
        Publisher == null ? $"{Drive:N}/{Site:N}{Path}" : $"{Drive:N}/{Site:N}~{Publisher}{Path}";
    internal static Document Parse(string? value)
    {
        if (value is not { Length: > 0 and <= 2178 }) throw new FileNotFoundException();
        var fields = value.Split('/');
        if (!Guid.TryParseExact(fields[0], "N", out var drive)) throw new FileNotFoundException();
        if (fields.Length == 1) return new(drive);
        var route = fields[1].Split('~', 2);
        if (!Guid.TryParseExact(route[0], "N", out var site)) throw new FileNotFoundException();
        var publisher = route.Length == 1 ? null : ServerIdentityNaming.ValidateId(route[1]);
        var current = new Document(drive, site, Publisher: publisher);
        for (int i = 2; i < fields.Length; i++) current = current.Child(fields[i]);
        return current;
    }
    internal bool Contains(Document other) => Drive == other.Drive && this != other &&
        (Site == null || Site == other.Site && Publisher == other.Publisher &&
            other.Path.StartsWith(Path + "/", StringComparison.Ordinal));
}

internal sealed record Item(Document Doc, string Name, bool Directory, long Size, long Modified, Permission Rights)
{
    public bool Has(Permission right) => Rights.HasFlag(right);
    public bool CanRename => !Doc.Root && !Doc.Share && Has(Permission.Rename);
    public bool CanDelete => !Doc.Root && !Doc.Share && Has(Permission.Delete);
    public bool CanCopy => !Directory && Has(Permission.ReadData);
}

internal sealed class RemoteFiles(DirectoryClient owner)
{
    private const Permission PublishedRights = Permission.ReadAttributes | Permission.ReadPermissions |
        Permission.ReadData | Permission.ListDirectory;

    private (RemoteConnection Rpc, string Scope) Connection(Document doc)
    {
        if (doc.Site is not { } id) throw new FileNotFoundException();
        var site = owner.Find(id);
        if (site.Drive != doc.Drive || doc.Publisher == site.Pin) throw new FileNotFoundException();
        return (owner.For(id).Rpc, doc.Publisher ?? site.Pin);
    }
    private static Item Row(Document doc, RemoteEntry entry) => new(doc, entry.Name, entry.IsDirectory, entry.Length,
        new DateTimeOffset(entry.LastWriteTime.ToUniversalTime()).ToUnixTimeMilliseconds(),
        doc.Publisher == null ? entry.Permissions : entry.Permissions & PublishedRights);

    public async Task<Item> Stat(Document doc, CancellationToken token = default)
    {
        var drive = owner.Current.Drives.FirstOrDefault(x => x.Id == doc.Drive) ?? throw new FileNotFoundException();
        if (doc.Site == null) return new(doc, drive.Name, true, 0, 0, Permission.ListDirectory);
        var (conn, scope) = Connection(doc);
        if (doc.Root)
        {
            if (doc.Publisher != null && !owner.Catalogs.ContainsKey(doc.Site.Value))
                await owner.RefreshAsync(doc.Site.Value, token);
            var location = owner.Locations(doc.Drive, includePending: true).FirstOrDefault(l => l.Document == doc)
                ?? throw new FileNotFoundException("This device is no longer sharing files.");
            return new(doc, location.Name, true, 0, 0, Permission.ListDirectory);
        }
        var result = await conn.CallAsync(new() { Operation = "Stat", FileRoot = scope, Path = doc.Path }, token: token);
        return Row(doc, result.Response.Entry ?? throw new InvalidDataException());
    }

    internal List<Item> Locations(Guid drive) => owner.Locations(drive).Select(location =>
        new Item(location.Document, location.Name, true, 0, 0, Permission.ListDirectory)).ToList();

    public async Task<List<Item>> List(Document doc, CancellationToken stopAfterPage = default)
    {
        var rows = new List<Item>();
        if (doc.Site == null)
        {
            await owner.DiscoverLocations(doc.Drive, stopAfterPage);
            return Locations(doc.Drive);
        }
        var (conn, scope) = Connection(doc);
        long? generation = null;
        long offset = 0;
        while (true)
        {
            // Abandon stale views between requests. Canceling a live RPC would
            // tear down the transport shared with media players and other apps.
            stopAfterPage.ThrowIfCancellationRequested();
            var reply = await conn.CallAsync(new() { Operation = "List", FileRoot = scope, Path = doc.Root ? "/" : doc.Path,
                Offset = offset, SearchPattern = "*" }, generation);
            stopAfterPage.ThrowIfCancellationRequested();
            generation = reply.Generation;
            var page = reply.Response;
            foreach (var item in page.Entries ?? throw new InvalidDataException())
                rows.Add(Row(doc.Child(item.Name), item));
            if (!page.More) return rows;
            if (page.Length <= offset) throw new InvalidDataException("Invalid directory continuation.");
            offset = page.Length;
        }
    }

    public async Task<RemoteFile> Open(Document doc, bool read, bool write, FileMode mode,
        bool directory = false, bool delete = false, CancellationToken token = default, bool append = false,
        FileShare share = FileShare.ReadWrite | FileShare.Delete)
    {
        // A share can itself be a file. Its contents can be edited when allowed,
        // but the share entry can never be created, deleted or moved by a phone.
        if (doc.Root || doc.Share && (directory || delete || mode is not (FileMode.Open or FileMode.Truncate)) ||
            doc.Publisher != null && (write || delete || append || mode != FileMode.Open))
            throw new UnauthorizedAccessException();
        var (rpc, scope) = Connection(doc);
        // Open an existing file with append-only access. The server selects
        // EOF under the write lock, even if the Android proxy supplies offset 0.
        uint access = (read ? AccessMask.ReadData : 0u) | (delete ? AccessMask.Delete : 0u) |
            (write ? append ? AccessMask.AppendData : AccessMask.WriteData : 0u);
        var reply = await rpc.CallAsync(new()
        {
            Operation = "Open", FileRoot = scope, Path = doc.Path, Mode = mode, Directory = directory,
            Access = access, Share = share
        }, token: token);
        if (reply.Response.Handle == Guid.Empty) throw new InvalidDataException("Invalid file handle.");
        var file = new RemoteFile(rpc, scope, reply.Response.Handle, reply.Generation, owner.Meter,
            reply.Response.Compression, reply.Response.Entry?.Length ?? 0);
        if (reply.Response.Entry?.IsDirectory != directory)
        {
            await file.DisposeAsync();
            throw new IOException("The requested file type has changed.");
        }
        return file;
    }

    internal Task<RemoteFile> OpenDocument(Document doc, string? mode) => mode switch
    {
        "r" => Open(doc, true, false, FileMode.Open),
        "rw" => Open(doc, true, true, FileMode.Open),
        "w" or "wt" => Open(doc, false, true, FileMode.Truncate),
        "rwt" => Open(doc, true, true, FileMode.Truncate),
        "wa" => Open(doc, false, true, FileMode.Open, append: true),
        _ => throw new IOException("Unsupported file mode.")
    };

    public async Task Create(Document doc, bool folder, CancellationToken token = default)
    {
        await using var file = await Open(doc, false, false, FileMode.CreateNew, folder, token: token);
    }

    public async Task Remove(Document doc, bool folder, CancellationToken token = default)
    {
        await using var file = await Open(doc, false, false, FileMode.Open, folder, true, token);
        await file.Command(new() { Operation = "CanDelete", Directory = folder }, token);
        await file.Command(new() { Operation = "Cleanup", Directory = folder, DeleteOnClose = true }, token);
    }

    public async Task Move(Document from, Document to, CancellationToken token = default)
    {
        if (from.Site != to.Site || from.Drive != to.Drive || from.Publisher != null || to.Publisher != null ||
            from.Root || to.Root || from.Share || to.Share)
            throw new UnauthorizedAccessException();
        var (rpc, scope) = Connection(from);
        await rpc.CallAsync(new() { Operation = "Move", FileRoot = scope, Path = from.Path, Destination = to.Path }, token: token);
    }
}

internal sealed class RemoteFile(RemoteConnection connection, string scope, Guid handle, long generation, TransferMeter meter,
    bool compression, long openedLength) : IAsyncDisposable
{
    private int closed;
    public async Task<RpcResponse> Command(RpcRequest request, CancellationToken token = default) =>
        (await connection.CallAsync(request with { FileRoot = scope, Handle = handle }, generation, token)).Response;

    public async Task<long> Size(CancellationToken token = default) =>
        (await Command(new() { Operation = "Stat" }, token)).Entry?.Length ?? throw new InvalidDataException();

    public async Task<int> Read(long position, Memory<byte> data, CancellationToken token = default)
    {
        if (position < 0) throw new ArgumentOutOfRangeException(nameof(position));
        // ProxyFileDescriptorCallback requires the complete requested range
        // unless EOF intervenes, including on short underlying filesystem reads.
        int done = 0;
        while (done < data.Length)
        {
            var count = Math.Min(Wire.MaxChunk, data.Length - done);
            var target = data.Slice(done, count);
            var response = await Command(new() { Operation = "Read", Offset = checked(position + done), Count = count,
                ReadDestination = target, FileCompression = compression }, token);
            int size = response.Data?.Length ?? response.DirectReadCount;
            if ((uint)size > count) throw new InvalidDataException("Invalid read size.");
            if (size == 0) break;
            response.Data?.CopyTo(target);
            meter.AddRead(size);
            done += size;
        }
        return done;
    }

    public async Task Write(long position, byte[] data, int count, CancellationToken token = default)
    {
        if (position < 0 || (uint)count > data.Length) throw new ArgumentOutOfRangeException(nameof(count));
        for (int done = 0; done < count;)
        {
            var size = Math.Min(Wire.MaxChunk, count - done);
            var response = await Command(new() { Operation = "Write", Offset = checked(position + done),
                Data = data, DataOffset = done, BorrowedCount = size, FileCompression = compression }, token);
            if (response.Length < 1 || response.Length > size) throw new IOException("Invalid write acknowledgement.");
            done += (int)response.Length;
            meter.AddWrite(response.Length);
        }
    }

    public async Task CopyFrom(Stream input, CancellationToken token)
    {
        // Android providers can return just a few KiB per read. Group those
        // fragments into a single server write without buffering the entire file.
        var buffer = ArrayPool<byte>.Shared.Rent(Wire.MaxChunk);
        try
        {
            long position = 0;
            while (true)
            {
                int count = await input.ReadAtLeastAsync(buffer.AsMemory(0, Wire.MaxChunk), Wire.MaxChunk,
                    throwOnEndOfStream: false, cancellationToken: token);
                if (count > 0) await Write(position, buffer, count, token);
                if (count < Wire.MaxChunk) break;
                position += count;
            }
            await Command(new() { Operation = "Flush" }, token);
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
    }

    public async Task CopyTo(Stream output, CancellationToken token)
    {
        // Only a user-requested full copy pipelines reads. Proxy reads for
        // players and editors always request precisely the range they ask for.
        int capacity = (int)Math.Min(openedLength, 2 * Wire.MaxChunk);
        var buffer = ArrayPool<byte>.Shared.Rent(capacity);
        try
        {
            long position = 0;
            while (position < openedLength)
            {
                int count = (int)Math.Min(capacity, openedLength - position);
                if (count > Wire.MaxChunk)
                    await Task.WhenAll(Fill(position, buffer.AsMemory(0, Wire.MaxChunk)),
                        Fill(position + Wire.MaxChunk, buffer.AsMemory(Wire.MaxChunk, count - Wire.MaxChunk)));
                else await Fill(position, buffer.AsMemory(0, count));
                await output.WriteAsync(buffer.AsMemory(0, count), token);
                position += count;
            }
            await output.FlushAsync(token);
        }
        finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }

        async Task Fill(long position, Memory<byte> data)
        {
            if (await Read(position, data, token) != data.Length)
                throw new EndOfStreamException("The file changed during the copy. Save a new copy.");
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref closed, 1) == 0)
            await Command(new() { Operation = "Close" });
    }
}
