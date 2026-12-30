namespace BijouShare.Shared;

// Bound both the admission history (including misses) and the resident LRU index.
// Owners serialize access and release the underlying pages on removal.
internal sealed class RangeHistory<TKey, TValue> where TKey : notnull
{
    private readonly Dictionary<TKey, LinkedListNode<(TKey Key, TValue Value)>> index = [];
    private readonly LinkedList<(TKey Key, TValue Value)> recency = new();

    internal int Count => index.Count;

    internal bool TryGet(TKey key, out TValue value)
    {
        if (!index.TryGetValue(key, out var node)) { value = default!; return false; }
        recency.Remove(node);
        recency.AddLast(node);
        value = node.Value.Value;
        return true;
    }

    internal void Add(TKey key, TValue value) => index.Add(key, recency.AddLast((key, value)));

    internal TValue Remove(TKey key)
    {
        var node = index[key];
        recency.Remove(node);
        index.Remove(key);
        return node.Value.Value;
    }

    internal TValue Evict() => Remove(recency.First!.Value.Key);

    internal void Clear()
    {
        index.Clear();
        recency.Clear();
    }
}
