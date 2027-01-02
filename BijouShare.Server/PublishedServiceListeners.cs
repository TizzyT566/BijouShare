using System.Collections.Concurrent;
using System.Net.Sockets;
using BijouShare.Shared;

namespace BijouShare.Server;

// The admin API reserves replacements before committing state. Restoring a
// saved port on startup is best effort and must never keep the server down.
internal sealed class PublishedServiceListeners(StateStore store, ServerOptions options,
    IHostApplicationLifetime application, ILogger<PublishedServiceListeners> logger) : BackgroundService
{
    private readonly Lock gate = new();
    private readonly ConcurrentDictionary<Guid, PublishedServiceListener> active = new();
    private readonly ConcurrentDictionary<Guid, string> failures = new();
    private readonly List<Task> draining = [];
    private readonly SemaphoreSlim slots = new(Math.Clamp(options.MaxConnections, 1, RelaySockets.MaximumPerDevice));
    private bool stopped;

    // Called under the store read lock. Never take the change lock in this direction.
    internal string? Status(ServerState state, PeerShare share)
    {
        if (share.ListenerPort == null) return null;
        if (!share.Enabled) return "Disabled";
        if (!active.TryGetValue(share.Id, out var listener) || !listener.Matches(share))
            return failures.GetValueOrDefault(share.Id, "Unavailable");
        return store.Online(state, share) ? "Listening" : "Waiting";
    }

    internal bool Save(Guid id, Func<ServerState, PeerShare?> change)
    {
        lock (gate)
        {
            if (stopped) throw new ArgumentException("The server is stopping.");
            PublishedServiceListener? pending = null;
            var retain = false;
            try
            {
                store.Update(state =>
                {
                    var share = change(state);
                    if (share is { Enabled: true, ListenerPort: not null })
                    {
                        retain = active.TryGetValue(id, out var current) && current.Matches(share);
                        if (!retain) pending = Prepare(share);
                    }
                    return true;
                });
            }
            catch (SocketException ex)
            {
                pending?.Stop();
                throw new ArgumentException(PortBusy(ex)
                    ? "The server port is already in use or reserved by Windows. Choose another port."
                    : "Windows could not open this server port. Choose another port.", ex);
            }
            catch
            {
                pending?.Stop();
                throw;
            }
            if (!retain)
            {
                Remove(id);
                if (pending != null) Start(id, pending);
            }
            return true;
        }
    }

    private static bool PortBusy(SocketException ex) =>
        ex.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied;

    private PublishedServiceListener Prepare(PeerShare share)
    {
        if (share.Source?.Kind != "Network" || share.ListenerPort is not (>= 1 and <= 65535))
            throw new ArgumentException("Choose a device network service and a port between 1 and 65535.");
        if (share.ListenerPort == options.Port)
            throw new ArgumentException("The server uses this port for BijouShare connections. Choose another port.");
        return new(store, share, slots, logger);
    }

    private void Start(Guid id, PublishedServiceListener listener)
    {
        failures.TryRemove(id, out _);
        active[id] = listener;
        listener.Start();
    }

    private void Remove(Guid id)
    {
        failures.TryRemove(id, out _);
        if (active.TryRemove(id, out var listener))
        {
            listener.Stop();
            draining.Add(listener.Completion);
        }
    }

    internal void Reconcile()
    {
        lock (gate)
        {
            if (stopped) return;
            draining.RemoveAll(t => t.IsCompleted);
            var configured = store.Read(s => s.PeerShares.Where(p => p.Enabled && p.ListenerPort != null)
                .ToDictionary(p => p.Id));
            foreach (var (id, listener) in active)
                if (!configured.TryGetValue(id, out var share) || !listener.Matches(share)) Remove(id);
            foreach (var id in failures.Keys)
                if (!configured.ContainsKey(id)) failures.TryRemove(id, out _);
            foreach (var (id, share) in configured)
            {
                if (active.ContainsKey(id)) continue;
                try { Start(id, Prepare(share)); }
                catch (Exception ex) when (ex is SocketException or ArgumentException)
                {
                    string reason = ex is ArgumentException || ex is SocketException socket && PortBusy(socket)
                        ? "PortInUse" : "Unavailable";
                    if (failures.GetValueOrDefault(id) != reason)
                        logger.LogWarning("Server listener at 127.0.0.1:{Port} is unavailable ({Reason}). Retrying.",
                            share.ListenerPort, reason);
                    failures[id] = reason;
                }
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            // Give the web UI and encrypted service priority over optional listeners.
            var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var registration = application.ApplicationStarted.Register(() => started.TrySetResult());
            await started.Task.WaitAsync(stoppingToken);
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
            long revision = -1, nextRetry = 0;
            do
            {
                var latest = store.Revision;
                if (revision == latest && (failures.IsEmpty || Environment.TickCount64 < nextRetry) &&
                    !active.Any(pair => pair.Value.Completion.IsCompleted)) continue;
                revision = latest;
                Reconcile();
                nextRetry = Environment.TickCount64 + 5000;
            } while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
        finally
        {
            lock (gate)
            {
                stopped = true;
                foreach (var id in active.Keys) Remove(id);
            }
            await Task.WhenAll(draining);
            slots.Dispose();
        }
    }
}
