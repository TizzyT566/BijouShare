using System.Diagnostics;

namespace BijouShare.Server;

// Lock order: state -> generation registry -> admission. Never call out to the
// registry, wait for crypto work, log or touch the network under the admission lock.
internal sealed class ConnectionAdmission
{
    private readonly object gate = new();
    private readonly Dictionary<string, int> addresses = new(StringComparer.Ordinal);
    private readonly Dictionary<Guid, int> relays = [];
    private readonly int pendingLimit, addressLimit, establishedLimit, deviceLimit;
    private readonly SemaphoreSlim crypto;
    private int pending, established;

    internal ConnectionAdmission(ServerOptions options)
    {
        static int Limit(int value, int max, string name) => value >= 1 && value <= max
            ? value : throw new ArgumentException($"Server:{name} must be between 1 and {max}.");
        pendingLimit = Limit(options.MaxPendingHandshakes, 1024, nameof(options.MaxPendingHandshakes));
        addressLimit = Limit(options.MaxPendingHandshakesPerAddress, 1024, nameof(options.MaxPendingHandshakesPerAddress));
        establishedLimit = Limit(options.MaxConnections, 4096, nameof(options.MaxConnections));
        deviceLimit = Limit(options.MaxDeviceRelays, 256, nameof(options.MaxDeviceRelays));
        var concurrency = Limit(options.MaxConcurrentHandshakes, 128, nameof(options.MaxConcurrentHandshakes));
        crypto = new(concurrency, concurrency);
    }

    internal Ticket? TryAccept(string source, out string? rejection)
    {
        lock (gate)
        {
            var count = addresses.GetValueOrDefault(source);
            rejection = count >= addressLimit ? "AddressLimit" : pending >= pendingLimit ? "PendingLimit" : null;
            if (rejection is not null) return null;
            addresses[source] = count + 1;
            pending++;
            return new Ticket(this, source);
        }
    }

    internal (int Pending, int Addresses, int Established, int RelayDevices) Counts
    {
        get { lock (gate) return (pending, addresses.Count, established, relays.Count); }
    }

    // At most one outstanding wait per pending ticket. A peer stalled on the
    // network never owns a worker, and cancellation removes queued waits.
    internal async ValueTask<IDisposable> AcquireCryptoAsync(CancellationToken token)
    {
        await crypto.WaitAsync(token);
        return new Work(crypto);
    }

    private sealed class Work(SemaphoreSlim semaphore) : IDisposable
    {
        private SemaphoreSlim? held = semaphore;
        public void Dispose() => Interlocked.Exchange(ref held, null)?.Release();
    }

    internal sealed class Ticket(ConnectionAdmission owner, string source) : IDisposable
    {
        private readonly long accepted = Stopwatch.GetTimestamp();
        private bool authorized, disposed;
        private Guid? relay;

        internal string Source => source;

        internal TimeSpan Remaining(bool firstFrame = false)
        {
            var left = TimeSpan.FromSeconds(firstFrame ? 3 : 10) - Stopwatch.GetElapsedTime(accepted);
            return left > TimeSpan.Zero ? left : throw new OperationCanceledException("Handshake deadline exceeded.");
        }

        // Called only from Commit, after proof, identity, generation and fence
        // checks. One extra socket permits a live generation to hand over at
        // capacity. No other admission can use it while old members drain.
        internal bool TryPromote(bool replacingLiveGeneration)
        {
            lock (owner.gate)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                if (authorized) throw new InvalidOperationException("Already admitted.");
                Remaining();
                if (owner.established >= owner.establishedLimit &&
                    (!replacingLiveGeneration || owner.established > owner.establishedLimit))
                    return false;
                ReleasePending();
                owner.established++;
                authorized = true;
                return true;
            }
        }

        // Relay and printer transports share a budget across all generations.
        // Keep it until the socket closes, even while a revoked job winds down.
        internal bool TryStartRelay(Guid device)
        {
            lock (owner.gate)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                if (!authorized || relay.HasValue) throw new InvalidOperationException("Invalid relay admission.");
                var count = owner.relays.GetValueOrDefault(device);
                if (count >= owner.deviceLimit) return false;
                owner.relays[device] = count + 1;
                relay = device;
                return true;
            }
        }

        private void ReleasePending()
        {
            owner.pending--;
            if (--owner.addresses[source] == 0) owner.addresses.Remove(source);
        }

        public void Dispose()
        {
            lock (owner.gate)
            {
                if (disposed) return;
                disposed = true;
                if (authorized) owner.established--;
                else ReleasePending();
                if (relay is { } device && --owner.relays[device] == 0)
                    owner.relays.Remove(device);
            }
        }
    }
}
