using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json.Serialization;
using BijouShare.Shared;

namespace BijouShare.Client;

public sealed record ClientPerformance(bool DiskCache = false, string Folder = "", int LimitMiB = 1024, bool Prefetch = false)
{
    internal void Validate()
    {
        if (LimitMiB is < 16 or > 65536) throw new ArgumentException("Choose a cache limit from 16 to 65,536 MiB.");
        if (Folder is null || Folder.Length > 1024 || Folder.Any(char.IsControl))
            throw new ArgumentException("Invalid cache folder.");
        if (DiskCache && (Folder.Length < 3 || !char.IsAsciiLetter(Folder[0]) || Folder[1..3] != @":\" ||
            Folder[2..].Contains(':') || Folder != Path.GetFullPath(Folder)))
            throw new ArgumentException("Choose an existing local folder using an absolute drive path.");
    }
}

public sealed partial class ClientSettings
{
    private volatile ClientPerformance performance = new();
    [JsonInclude] public ClientPerformance Performance { get => performance; private set => performance = value; }
    private volatile ClientBlockCache? cache;
    internal ClientBlockCache? Cache => (parent ?? this).cache is { Available: true } active ? active : null;
    internal bool PrefetchEnabled => (parent ?? this).Performance.Prefetch;
    internal void CloseCache() => Interlocked.Exchange(ref cache, null)?.Dispose();

    internal void StartCache()
    {
        if (!Performance.DiskCache) return;
        try { cache = new(Performance, DriveSnapshot()); }
        catch (Exception ex) when (ClientBlockCache.OptionalFailure(ex)) { /* A missing disk must not prevent startup. */ }
    }

    internal void ConfigurePerformance(ClientPerformance options)
    {
        if (parent != null || !SetupComplete) throw new ArgumentException("Complete device setup first.");
        options.Validate();
        lock (persistenceGate)
        {
            var previous = Performance;
            // A prefetch-only change shouldn't erase a warm cache. A resave
            // after an unavailable disk should retry opening it.
            bool replace = options.DiskCache != previous.DiskCache || options.DiskCache &&
                (Cache == null || options.LimitMiB != previous.LimitMiB ||
                 !string.Equals(Path.TrimEndingDirectorySeparator(options.Folder),
                     Path.TrimEndingDirectorySeparator(previous.Folder), StringComparison.OrdinalIgnoreCase));
            if (!replace && previous == options) return;
            ClientBlockCache? replacement = null;
            try
            {
                if (replace && options.DiskCache) replacement = new(options, DriveSnapshot());
                Performance = options;
                if (SettingsPath != null) Save(SettingsPath);
            }
            catch
            {
                Performance = previous;
                replacement?.Dispose();
                throw;
            }
            if (replace) Interlocked.Exchange(ref cache, replacement)?.Dispose();
        }
    }
}

// Only ciphertext goes to the selected folder. All drives in this profile share
// one page budget and one delete-on-close file. The index lock never covers a
// disk transfer, hashing, encryption or decryption.
internal sealed class ClientBlockCache : IDisposable
{
    internal readonly record struct Range(string ServerId, string Path, long Offset, int Count)
    {
        public bool Equals(Range other) => Offset == other.Offset && Count == other.Count &&
            ServerId == other.ServerId && string.Equals(Path, other.Path, StringComparison.OrdinalIgnoreCase);
        public override int GetHashCode() => HashCode.Combine(ServerId,
            StringComparer.OrdinalIgnoreCase.GetHashCode(Path), Offset, Count);
    }
    internal readonly record struct Candidate(int Length, byte[] Hash);
    private sealed record Entry(Range Key, int[] Pages, int Length, byte[] Hash)
    {
        internal readonly byte[] Nonce = new byte[12], Tag = new byte[16];
        internal int Readers;
    }

    private const int Page = 16384, MaxEntries = 32768, MaxTransfers = 16;
    private readonly Microsoft.Win32.SafeHandles.SafeFileHandle file;
    private readonly Stack<AesGcm> ciphers = new(MaxTransfers);
    private readonly Lock gate = new();
    // An indexed node without a list is being written and cannot be served.
    private readonly Dictionary<Range, LinkedListNode<Entry>> entries = [];
    private readonly LinkedList<Entry> probation = new(), frequent = new();
    private readonly Stack<int> free = new();
    private readonly int maxPages;
    private int allocated, frequentPages;
    private volatile bool closed;
    private long usedBytes, hits;
    internal bool Available => !closed;
    internal long UsedBytes => Interlocked.Read(ref usedBytes);
    internal long Hits => Interlocked.Read(ref hits);
    internal static bool OptionalFailure(Exception ex) => ex is IOException or UnauthorizedAccessException or
        CryptographicException or ArgumentException or NotSupportedException or ObjectDisposedException;

    internal ClientBlockCache(ClientPerformance options, string[] mounts)
    {
        options.Validate();
        if (!options.DiskCache) throw new ArgumentException("Disk caching is disabled.");
        var folder = options.Folder;
        if (mounts.Any(m => char.ToUpperInvariant(m[0]) == char.ToUpperInvariant(folder[0])) ||
            new DriveInfo(folder[..3]).DriveType != DriveType.Fixed)
            throw new ArgumentException("Use a local fixed disk outside BijouShare drives.");
        try
        {
            for (DirectoryInfo? dir = new(folder); dir != null; dir = dir.Parent)
                if (!dir.Exists || (dir.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new ArgumentException("Choose an existing folder without junctions or symbolic links.");
            file = File.OpenHandle(Path.Combine(folder, $"bijoushare-{Guid.NewGuid():N}.cache"), FileMode.CreateNew,
                FileAccess.ReadWrite, FileShare.None, FileOptions.RandomAccess | FileOptions.DeleteOnClose | FileOptions.Asynchronous);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        { throw new ArgumentException("Cannot create the cache file. Choose a writable local folder.", e); }
        Span<byte> key = stackalloc byte[32];
        try
        {
            RandomNumberGenerator.Fill(key);
            for (int i = 0; i < MaxTransfers; i++) ciphers.Push(new AesGcm(key, 16));
        }
        catch
        {
            foreach (var cipher in ciphers) cipher.Dispose();
            file.Dispose();
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        maxPages = options.LimitMiB * (1048576 / Page);
    }

    internal Candidate? Find(Range key)
    {
        if (!gate.TryEnter()) return null;
        try
        {
            if (closed || !entries.TryGetValue(key, out var node) || node.List == null) return null;
            return new(node.Value.Length, node.Value.Hash);
        }
        finally { gate.Exit(); }
    }

    // Only after an authenticated ReadUnchanged. The exact candidate must
    // still be present, and its pages stay pinned throughout the read.
    internal bool TryCopy(Range key, Candidate validated, Span<byte> destination)
    {
        LinkedListNode<Entry> node;
        AesGcm cipher;
        if (!gate.TryEnter()) return false;
        try
        {
            if (closed || !entries.TryGetValue(key, out var found) || found.List == null ||
                found.Value.Hash != validated.Hash || found.Value.Length != validated.Length ||
                validated.Length > destination.Length || !ciphers.TryPop(out var available)) return false;
            node = found;
            cipher = available;
            node.Value.Readers++;
        }
        finally { gate.Exit(); }

        var entry = node.Value;
        bool copied = false, failed = false;
        try
        {
            var encoded = ArrayPool<byte>.Shared.Rent(entry.Length);
            try
            {
                var block = encoded.AsSpan(0, entry.Length);
                Transfer(entry.Pages, block, write: false);
                cipher.Decrypt(entry.Nonce, block, entry.Tag, destination[..entry.Length], entry.Hash);
                copied = true;
            }
            finally { ArrayPool<byte>.Shared.Return(encoded, clearArray: true); }
        }
        catch (Exception ex) when (OptionalFailure(ex)) { failed = ex is not CryptographicException; }
        finally
        {
            lock (gate)
            {
                if (!copied && node.List != null) Remove(node);
                if (--entry.Readers == 0 && node.List == null) Recycle(entry);
                copied = copied && !closed && node.List != null;
                if (copied)
                {
                    Promote(node);
                    Interlocked.Increment(ref hits);
                }
                EndTransfer(cipher, failed);
            }
        }
        if (!copied) CryptographicOperations.ZeroMemory(destination[..entry.Length]);
        return copied;
    }

    internal void Remember(Range key, ReadOnlySpan<byte> data)
    {
        if (closed || data.Length > key.Count || data.Length > Wire.MaxChunk) return;
        byte[] hash;
        try { hash = data.IsEmpty ? [] : SHA3_256.HashData(data); }
        catch (Exception ex) when (OptionalFailure(ex)) { Dispose(); return; }
        LinkedListNode<Entry> node;
        AesGcm cipher;
        if (!gate.TryEnter()) return;
        try
        {
            if (closed || ciphers.Count == 0) return;
            if (entries.TryGetValue(key, out var current))
            {
                // An identical response must not invalidate another in-flight validation.
                if (current.List == null || current.Value.Length == data.Length &&
                    CryptographicOperations.FixedTimeEquals(hash, current.Value.Hash)) return;
                Remove(current);
            }
            if (data.IsEmpty) return;
            var pages = new int[(data.Length + Page - 1) / Page];
            while (maxPages - allocated + free.Count < pages.Length || entries.Count >= MaxEntries)
            {
                // Pending writes and pinned reads can temporarily own all the
                // spare pages. Skip this admission instead of evicting hot data.
                if (probation.First == null) return;
                Remove(probation.First);
            }
            for (int i = 0; i < pages.Length; ++i) pages[i] = free.Count == 0 ? allocated++ : free.Pop();
            node = new(new(key, pages, data.Length, hash));
            entries.Add(key, node);
            cipher = ciphers.Pop();
        }
        finally { gate.Exit(); }

        long end = 0;
        try
        {
            var entry = node.Value;
            var encoded = ArrayPool<byte>.Shared.Rent(data.Length);
            try
            {
                RandomNumberGenerator.Fill(entry.Nonce);
                var block = encoded.AsSpan(0, data.Length);
                cipher.Encrypt(entry.Nonce, data, block, entry.Tag, entry.Hash);
                end = Transfer(entry.Pages, block, write: true);
            }
            finally { ArrayPool<byte>.Shared.Return(encoded, clearArray: true); }
        }
        catch (Exception ex) when (OptionalFailure(ex)) { /* EndTransfer retires the failed cache. */ }
        finally
        {
            lock (gate)
            {
                if (!closed && end != 0)
                {
                    probation.AddLast(node);
                    if (end > usedBytes) Interlocked.Exchange(ref usedBytes, end);
                }
                EndTransfer(cipher, end == 0);
            }
        }
    }

    private void Promote(LinkedListNode<Entry> node)
    {
        if (node.List == probation) frequentPages += node.Value.Pages.Length;
        node.List!.Remove(node);
        frequent.AddLast(node);
        while (frequent.Count > MaxEntries * 3 / 4 || frequentPages > maxPages * 3 / 4)
        {
            var oldest = frequent.First!;
            frequent.RemoveFirst();
            frequentPages -= oldest.Value.Pages.Length;
            probation.AddLast(oldest);
        }
    }

    // One positioned I/O per contiguous run, including recycled pages.
    private long Transfer(int[] pages, Span<byte> block, bool write)
    {
        long end = 0;
        for (int i = 0; i < pages.Length;)
        {
            int start = i++;
            while (i < pages.Length && pages[i] == pages[i - 1] + 1) ++i;
            long position = (long)pages[start] * Page;
            var run = block[(start * Page)..Math.Min(i * Page, block.Length)];
            if (write)
            {
                RandomAccess.Write(file, run, position);
                end = Math.Max(end, position + run.Length);
            }
            else if (RandomAccess.Read(file, run, position) != run.Length)
                throw new EndOfStreamException();
        }
        return end;
    }

    private void Remove(LinkedListNode<Entry> node)
    {
        entries.Remove(node.Value.Key);
        if (node.List == frequent) frequentPages -= node.Value.Pages.Length;
        node.List!.Remove(node);
        if (node.Value.Readers == 0) Recycle(node.Value);
    }

    private void Recycle(Entry entry)
    {
        for (int i = entry.Pages.Length - 1; i >= 0; --i) free.Push(entry.Pages[i]);
    }

    private void EndTransfer(AesGcm cipher, bool failed)
    {
        ciphers.Push(cipher);
        if (failed) closed = true;
        if (closed) CloseIfIdle();
    }

    private void CloseIfIdle()
    {
        // No new borrower may enter after close. Let the last transfer release
        // the file so toggling caching never waits on a slow disk operation.
        if (ciphers.Count != MaxTransfers) return;
        entries.Clear();
        probation.Clear();
        frequent.Clear();
        Interlocked.Exchange(ref usedBytes, 0);
        while (ciphers.TryPop(out var cipher)) cipher.Dispose();
        file.Dispose();
    }

    public void Dispose()
    {
        lock (gate)
        {
            closed = true;
            CloseIfIdle();
        }
    }
}
