using BijouShare.Shared;

namespace BijouShare.Client;

// A URI grant must identify a fixed drive/server pair even after display names change.
internal readonly record struct Document(Guid Drive, Guid? Site = null, string Path = "")
{
    internal bool Root => Path.Length == 0;
    internal bool Share => !Root && !Path[1..].Contains('/');
    internal Document? Parent => Site == null ? null :
        Root ? new(Drive) : new(Drive, Site, Path[..Path.LastIndexOf('/')]);
    internal Document Child(string name)
    {
        if (Site == null || string.IsNullOrWhiteSpace(name) || name is "." or ".." ||
            name.IndexOfAny(['/', '\\', ':', '\0']) >= 0 || name.Any(char.IsControl) ||
            name.Length > 255 || Path.Length + name.Length >= 2048)
            throw new ArgumentException("Use a single valid file name.");
        return new(Drive, Site, Path + "/" + name);
    }
    public override string ToString() => Site == null ? Drive.ToString("N") : $"{Drive:N}/{Site:N}{Path}";
    internal static Document Parse(string? value)
    {
        if (value is not { Length: > 0 and <= 2113 }) throw new FileNotFoundException();
        var fields = value.Split('/');
        if (!Guid.TryParseExact(fields[0], "N", out var drive)) throw new FileNotFoundException();
        if (fields.Length == 1) return new(drive);
        if (!Guid.TryParseExact(fields[1], "N", out var site)) throw new FileNotFoundException();
        var current = new Document(drive, site);
        for (int i = 2; i < fields.Length; i++) current = current.Child(fields[i]);
        return current;
    }
    internal bool Contains(Document other) => Drive == other.Drive && this != other &&
        (Site == null || Site == other.Site && other.Path.StartsWith(Path + "/", StringComparison.Ordinal));
}

internal sealed record Item(Document Doc, string Name, bool Directory, long Size, long Modified, Permission Rights)
{
    public bool Has(Permission right) => Rights.HasFlag(right);
}

internal sealed class RemoteFiles(DirectoryClient owner)
{
    private RemoteConnection Connection(Document doc)
    {
        if (doc.Site is not { } id || owner.Find(id).Drive != doc.Drive) throw new FileNotFoundException();
        return owner.For(id).Rpc;
    }
    private static Item Row(Document doc, RemoteEntry entry) => new(doc, entry.Name, entry.IsDirectory, entry.Length,
        new DateTimeOffset(entry.LastWriteTime.ToUniversalTime()).ToUnixTimeMilliseconds(), entry.Permissions);

    public async Task<Item> Stat(Document doc, CancellationToken token = default)
    {
        var drive = owner.Current.Drives.FirstOrDefault(x => x.Id == doc.Drive) ?? throw new FileNotFoundException();
        if (doc.Site == null) return new(doc, drive.Name, true, 0, 0, Permission.ListDirectory);
        var conn = Connection(doc);
        if (doc.Root) return new(doc, owner.Find(doc.Site.Value).Folder, true, 0, 0, Permission.ListDirectory);
        var result = await conn.CallAsync(new() { Operation = "Stat", Path = doc.Path }, token: token);
        return Row(doc, result.Response.Entry ?? throw new InvalidDataException());
    }

    public async Task<List<Item>> List(Document doc, CancellationToken token = default)
    {
        var rows = new List<Item>();
        if (doc.Site == null)
        {
            foreach (var site in owner.Current.Servers.Where(s => s.Drive == doc.Drive && s.Name != null))
                rows.Add(new(new(doc.Drive, site.Id), site.Folder, true, 0, 0, Permission.ListDirectory));
            return rows;
        }
        var conn = Connection(doc);
        long? generation = null;
        long offset = 0;
        while (true)
        {
            var reply = await conn.CallAsync(new() { Operation = "List", Path = doc.Root ? "/" : doc.Path,
                Offset = offset, SearchPattern = "*" }, generation, token);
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
        bool directory = false, bool delete = false, CancellationToken token = default)
    {
        if (doc.Root || doc.Share) throw new UnauthorizedAccessException();
        var rpc = Connection(doc);
        uint access = (read ? 1u : 0u) | (write ? 2u : 0u) | (delete ? 0x10000u : 0u);
        var reply = await rpc.CallAsync(new()
        {
            Operation = "Open", Path = doc.Path, Mode = mode, Directory = directory,
            Access = access, Share = FileShare.ReadWrite | FileShare.Delete
        }, token: token);
        if (reply.Response.Handle == Guid.Empty) throw new InvalidDataException("Invalid file handle.");
        var file = new RemoteFile(rpc, reply.Response.Handle, reply.Generation, owner.Meter);
        if (reply.Response.Entry?.IsDirectory != directory)
        {
            await file.DisposeAsync();
            throw new IOException("The requested file type has changed.");
        }
        return file;
    }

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
        if (from.Site != to.Site || from.Drive != to.Drive || from.Root || to.Root || from.Share || to.Share)
            throw new UnauthorizedAccessException();
        await Connection(from).CallAsync(new() { Operation = "Move", Path = from.Path, Destination = to.Path }, token: token);
    }
}

internal sealed class RemoteFile(RemoteConnection connection, Guid handle, long generation, TransferMeter meter) : IAsyncDisposable
{
    private int closed;
    public async Task<RpcResponse> Command(RpcRequest request, CancellationToken token = default) =>
        (await connection.CallAsync(request with { Handle = handle }, generation, token)).Response;

    public async Task<long> Size(CancellationToken token = default) =>
        (await Command(new() { Operation = "Stat" }, token)).Entry?.Length ?? throw new InvalidDataException();

    public async Task<int> Read(long position, Memory<byte> data, CancellationToken token = default)
    {
        if (position < 0) throw new ArgumentOutOfRangeException(nameof(position));
        if (data.IsEmpty) return 0;
        var count = Math.Min(Wire.MaxChunk, data.Length);
        var response = await Command(new() { Operation = "Read", Offset = position, Count = count,
            ReadDestination = data[..count] }, token);
        int size = response.DirectReadCount;
        if (response.Data != null)
        {
            size = response.Data.Length;
            response.Data.CopyTo(data);
        }
        if ((uint)size > count) throw new InvalidDataException("Invalid read size.");
        meter.AddRead(size);
        return size;
    }

    public async Task Write(long position, byte[] data, int count, CancellationToken token = default)
    {
        if (position < 0 || (uint)count > data.Length) throw new ArgumentOutOfRangeException(nameof(count));
        for (int done = 0; done < count;)
        {
            var size = Math.Min(Wire.MaxChunk, count - done);
            var response = await Command(new() { Operation = "Write", Offset = checked(position + done),
                Data = data, DataOffset = done, BorrowedCount = size }, token);
            if (response.Length < 1 || response.Length > size) throw new IOException("Invalid write acknowledgement.");
            done += (int)response.Length;
            meter.AddWrite(response.Length);
        }
    }
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref closed, 1) == 0)
            await Command(new() { Operation = "Close" });
    }
}
