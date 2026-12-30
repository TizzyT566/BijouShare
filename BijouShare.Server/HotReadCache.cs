using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Server;

// Entries live only as long as a guarded, read-only backing handle. Other
// authorized handles can use them without keeping an extra OS file open.
internal sealed class HotReadCache
{
    internal readonly record struct Range(Guid Share, ExportPathGuard.FileKey Key, long Offset, int Count);
    private sealed class Frequency(Guid first)
    {
        internal Guid First = first;
        internal int Count;
    }
    private sealed class Entry(Range range, ArchiveReadGuard guard, byte[] data)
    {
        internal readonly Range Range = range;
        internal readonly ArchiveReadGuard Guard = guard;
        internal readonly byte[] Data = data;
        internal byte[]? Digest;
        internal bool Released;
    }
    private readonly RangeHistory<Range, Frequency> requests = new();
    private readonly RangeHistory<Range, Entry> entries = new();
    private readonly Dictionary<ArchiveReadGuard, HashSet<Range>> owners = [];
    private readonly Lock gate = new();
    private long bytes, hits;
    internal long Bytes { get { lock (gate) return bytes; } }
    internal long Hits => Interlocked.Read(ref hits);

    // One-off scans leave just a bounded history. A second device, or three
    // references by one device, qualify a range for promotion.
    internal bool TryRead(Range range, Guid device, Span<byte> target, ReadOnlySpan<byte> hash,
        out int count, out bool promote, out bool unchanged)
    {
        Entry hit;
        count = 0;
        unchanged = promote = false;
        lock (gate)
        {
            if (!entries.TryGet(range, out hit))
            {
                if (!requests.TryGet(range, out var frequency))
                {
                    if (requests.Count >= 32768) requests.Evict();
                    requests.Add(range, frequency = new(device));
                }
                promote = ++frequency.Count >= 3 || frequency.First != device;
                return false;
            }
        }
        // Unrelated ranges needn't queue behind a large copy or the first
        // digest calculation. Eviction takes this same lock before wiping.
        lock (hit)
        {
            if (hit.Released) return false;
            if (hit.Guard.IsCurrent)
            {
                count = hit.Data.Length;
                unchanged = !hash.IsEmpty && CryptographicOperations.FixedTimeEquals(hash,
                    hit.Digest ??= SHA3_256.HashData(hit.Data));
                if (!unchanged) hit.Data.CopyTo(target);
                Interlocked.Increment(ref hits);
                return true;
            }
        }
        Forget(hit.Guard);
        return false;
    }

    internal void Store(Range range, ArchiveReadGuard guard, ReadOnlySpan<byte> data, int limitMiB, byte[]? digest)
    {
        lock (gate)
        {
            if (data.IsEmpty || !guard.IsCurrent || entries.TryGet(range, out _)) return;
            long limit = (long)limitMiB << 20;
            while (bytes + data.Length > limit || entries.Count >= 32768)
                Release(entries.Evict());
            entries.Add(range, new(range, guard, data.ToArray()) { Digest = digest });
            if (!owners.TryGetValue(guard, out var owned)) owners.Add(guard, owned = []);
            owned.Add(range);
            bytes += data.Length;
        }
    }

    private void Remove(Range range) => Release(entries.Remove(range));
    private void Release(Entry entry)
    {
        if (owners.TryGetValue(entry.Guard, out var ranges))
        {
            ranges.Remove(entry.Range);
            if (ranges.Count == 0) owners.Remove(entry.Guard);
        }
        lock (entry)
        {
            entry.Released = true;
            CryptographicOperations.ZeroMemory(entry.Data);
            if (entry.Digest != null) CryptographicOperations.ZeroMemory(entry.Digest);
        }
        bytes -= entry.Data.Length;
    }

    internal void Forget(ArchiveReadGuard guard)
    {
        lock (gate)
        {
            if (!owners.Remove(guard, out var owned)) return;
            foreach (var range in owned)
                if (entries.TryGet(range, out var entry) && entry.Guard == guard) Remove(range);
        }
    }

    internal void Clear()
    {
        lock (gate)
        {
            while (entries.Count > 0) Release(entries.Evict());
            owners.Clear();
            requests.Clear();
            Interlocked.Exchange(ref hits, 0);
        }
    }
}
