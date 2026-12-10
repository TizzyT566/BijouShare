namespace BijouShare.Client;

// Only this projection crosses the management API. The invite stays in the profile worker.
internal sealed record PendingLinkSummary(Guid Id, string Host, int Port, string Fingerprint,
    string? MountPoint, bool HasInvite, DateTimeOffset ExpiresAt);

internal sealed class PendingServerLinks(TimeProvider clock)
{
    private sealed record Entry(PendingLinkSummary Summary, WadUri Link);
    private readonly Lock gate = new();
    private readonly List<Entry> entries = [];
    private long? lastNotice;
    private long? lastConsolePoll;
    internal event Action<bool>? ReviewRequested;

    internal void ConsoleActive()
    {
        lock (gate) lastConsolePoll = clock.GetTimestamp();
    }

    internal void Queue(WadUri link, string? mountPoint)
    {
        bool openConsole;
        lock (gate)
        {
            var now = clock.GetUtcNow();
            Prune(now);
            var previous = entries.Find(entry => entry.Link.Host.Equals(link.Host, StringComparison.OrdinalIgnoreCase) &&
                entry.Link.Port == link.Port && entry.Link.TrustedServerId == link.TrustedServerId);
            if (previous is not null)
            {
                // Replaying the same link never extends its lifetime. Any change, even
                // to a hidden invite, invalidates all currently displayed confirmations.
                if (previous.Summary.MountPoint == mountPoint && previous.Link.InviteCode == link.InviteCode)
                    return;
                entries.Remove(previous);
            }
            if (entries.Count == 8) entries.RemoveAt(0);
            entries.Add(new(new(Guid.NewGuid(), link.Host, link.Port, link.TrustedServerId,
                mountPoint, link.InviteCode is not null, now.AddMinutes(10)), link));
            if (lastNotice.HasValue && clock.GetElapsedTime(lastNotice.Value) < TimeSpan.FromSeconds(30))
                return;
            lastNotice = clock.GetTimestamp();
            openConsole = !lastConsolePoll.HasValue || clock.GetElapsedTime(lastConsolePoll.Value) > TimeSpan.FromSeconds(8);
        }
        ReviewRequested?.Invoke(openConsole);
    }

    internal PendingLinkSummary[] Snapshot()
    {
        lock (gate)
        {
            Prune(clock.GetUtcNow());
            return entries.Select(entry => entry.Summary).ToArray();
        }
    }

    internal (WadUri Link, string? MountPoint) Take(Guid id)
    {
        lock (gate)
        {
            Prune(clock.GetUtcNow());
            var index = entries.FindIndex(entry => entry.Summary.Id == id);
            if (index < 0)
                throw new ArgumentException("This link expired or changed, or was already handled. Review the current links.");
            var entry = entries[index];
            entries.RemoveAt(index);
            return (entry.Link, entry.Summary.MountPoint);
        }
    }

    internal void Expire()
    {
        lock (gate) Prune(clock.GetUtcNow());
    }

    private void Prune(DateTimeOffset now) => entries.RemoveAll(entry => entry.Summary.ExpiresAt <= now);
}
