using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using BijouShare.Shared;

namespace BijouShare.Client;

internal sealed record DropTarget(string ServerId, string ServerName, DropPeer Peer)
{
    // A stale shortcut can never silently switch to a device with the same name.
    public string Id => Convert.ToHexStringLower(SHA3_256.HashData(
        Encoding.ASCII.GetBytes($"{ServerId}/{Peer.DropId:N}/{Peer.Fingerprint}")));
}

// Only an acknowledged catalog can mark an item as published. A running task
// or a previous catalog for the same server is not an acknowledgement.
internal sealed record PublicationReport(Guid[] Items, string? Error, Guid[]? UnavailablePrinters = null)
{
    internal static string? Problem(PublicationReport? report, Guid item)
    {
        if (report?.Items?.Contains(item) != true) return "Waiting for the server…";
        if (report.UnavailablePrinters?.Contains(item) == true) return "Check the local printer.";
        return report.Error;
    }
}

internal sealed class LocalSharing(ClientSettings settings, DriveConnections connections,
    NetworkServices discovery, ILoggerFactory logs, ILogger<LocalSharing> logger, TransferMeter transfers) : BackgroundService
{
    internal event Action<string>? Notify;
    private readonly ConcurrentDictionary<string, Session> sites = [];
    private readonly ConcurrentDictionary<string, Session> publishers = [];
    private readonly BackgroundPublisher background = new(settings, logger);
    private readonly SemaphoreSlim wake = new(0, 1);
    private readonly ReceiveSettings inbox = new(settings);
    private readonly ConcurrentQueue<string> activity = new();
    private readonly SendToTargets shortcuts = new();
    private const string ReviewNotice = "A file is waiting in Data Drop. Open the client console to review it.";

    // Receiving preferences are local to the inbox. Changing the destination
    // must interrupt writes to the old folder, never the shared RPC or sends.
    internal sealed class ReceiveSettings(ClientSettings settings)
    {
        private readonly Lock gate = new();
        private readonly SemaphoreSlim recipients = new(4, 4);
        private CancellationTokenSource changed = new();
        private string? destination;

        internal (string? Folder, CancellationToken Changed) Current()
        {
            CancellationTokenSource previous;
            (string? Folder, CancellationToken Changed) current;
            lock (gate)
            {
                var options = settings.SharingSnapshot();
                var folder = options.Receiving ? options.Destination : null;
                if (folder == destination) return (destination, changed.Token);
                previous = changed;
                destination = folder;
                changed = new();
                current = (destination, changed.Token);
            }
            previous.Cancel();
            previous.Dispose();
            return current;
        }

        internal async Task<bool> TryEnterAsync(string serverId, DropOffer offer, bool automatic, CancellationToken token)
        {
            await recipients.WaitAsync(token);
            // The user may revoke trust while this transfer waits for a slot.
            var options = settings.SharingSnapshot();
            if (!token.IsCancellationRequested && options.Receiving &&
                (!automatic || options.Accepts(serverId, offer.Sender.Fingerprint))) return true;
            recipients.Release();
            return false;
        }

        internal void Exit() => recipients.Release();
    }

    private sealed class Session
    {
        internal readonly ServerEndpoint Endpoint;
        private readonly CancellationTokenSource lifetime;
        internal readonly CancellationToken Token;
        internal Session(ServerEndpoint endpoint, CancellationToken token)
        {
            Endpoint = endpoint;
            lifetime = CancellationTokenSource.CreateLinkedTokenSource(token, endpoint.VerificationToken);
            Token = lifetime.Token;
        }

        internal void Stop()
        {
            lock (lifetime) if (!Token.IsCancellationRequested) lifetime.Cancel();
        }

        internal async Task DrainAsync()
        {
            Stop();
            try { await Worker; }
            finally { lock (lifetime) lifetime.Dispose(); }
        }

        internal string Id => Endpoint.TrustedServerId!;
        internal string Name => Endpoint.PresentedServerName ?? Endpoint.Name;
        internal volatile DropState State = new([], []);
        internal volatile string? Error = "Checking Data Drop…";
        internal volatile PublicationReport? Publication;
        internal readonly ConcurrentDictionary<Guid, DropOffer> Claimed = [];
        internal readonly ConcurrentDictionary<Guid, Task> Receiving = [];
        internal Task Worker = Task.CompletedTask;
        internal volatile IRemoteConnection? Rpc;
        internal LocalPublication[] Items = [];
    }

    private void Report(string message)
    {
        activity.Enqueue(message);
        while (activity.Count > 10) activity.TryDequeue(out _);
        Notify?.Invoke(message);
    }

    private DropTarget[] Targets() => [.. sites.Values.Where(s => s.Rpc != null && !s.Token.IsCancellationRequested)
        .SelectMany(s => s.State.Peers.Select(p => new DropTarget(s.Id, s.Name, p)))
        .DistinctBy(p => p.Id).OrderBy(p => p.Peer.Name, StringComparer.OrdinalIgnoreCase)];

    internal TrustedSender FindSender(string serverId, string fingerprint)
    {
        if (sites.TryGetValue(serverId, out var site))
        {
            var state = site.State;
            var peer = state.Peers.Concat(state.Incoming.Select(o => o.Sender)).FirstOrDefault(p => p.Fingerprint == fingerprint);
            if (peer != null) return new(serverId, fingerprint, peer.Name);
        }
        throw new ArgumentException("This device is no longer available.");
    }

    private static IEnumerable<DropOffer> Pending(Session s) =>
        s.Token.IsCancellationRequested || s.Rpc == null ? [] :
        s.State.Incoming.Where(offer => !s.Claimed.ContainsKey(offer.Id));

    internal int PendingCount => settings.SharingSnapshot().Receiving
        ? sites.Values.Sum(s => Pending(s).Count()) : 0;

    internal object Snapshot()
    {
        var options = settings.SharingSnapshot();
        var reports = background.Reports;
        return new
        {
            options,
            backgroundPublishing = reports != null,
            backgroundStarting = reports == null && background.Starting,
            publicationStatus = options.Publications.ToDictionary(p => p.Id, p =>
                PublicationReport.Problem(reports == null ? publishers.GetValueOrDefault(p.ServerId)?.Publication :
                    reports.GetValueOrDefault(p.ServerId), p.Id)),
            downloads = SharingPaths.Downloads,
            servers = settings.ServerSnapshot().DistinctBy(e => e.TrustedServerId).Select(e =>
            {
                sites.TryGetValue(e.TrustedServerId!, out var session);
                return new { id = e.TrustedServerId, name = e.PresentedServerName ?? e.Name,
                    error = session == null ? "Waiting for the server." : session.Error };
            }).ToArray(),
            peers = Targets(),
            incoming = sites.Values.SelectMany(s => (options.Receiving ? Pending(s) : [])
                .Select(offer => new { serverId = s.Id, serverName = s.Name, offer })).ToArray(),
            receiving = sites.Values.Sum(s => s.Receiving.Count),
            recent = activity.Reverse().ToArray()
        };
    }

    internal void Changed()
    {
        inbox.Current();
        var options = settings.SharingSnapshot();
        foreach (var s in publishers.Values)
            if (!Matches(s, options)) s.Stop();
        try { wake.Release(); } catch (SemaphoreFullException) { }
    }

    private static bool Matches(Session s, SharingOptions options) =>
        s.Items.Length == 0 || s.Items.SequenceEqual(options.Publications.Where(p => p.ServerId == s.Id));

    protected override async Task ExecuteAsync(CancellationToken token)
    {
        var draining = new List<Task>();
        try
        {
            while (!token.IsCancellationRequested)
            {
                var options = settings.SharingSnapshot();
                background.Refresh(options.Publications.Length > 0, token);
                bool delegated = background.Reports != null;
                var current = settings.SetupComplete ? settings.ServerSnapshot().Where(e => e.PresentedServerId != null)
                    .GroupBy(e => e.TrustedServerId!).Select(discovery.SelectEndpoint).ToArray() : [];
                foreach (var s in sites.Values.Concat(publishers.Values))
                {
                    if ((!delegated || s.Items.Length == 0) && !s.Worker.IsCompleted && !s.Token.IsCancellationRequested &&
                        current.Contains(s.Endpoint) && Matches(s, options)) continue;
                    (s.Items.Length == 0 ? sites : publishers).TryRemove(s.Id, out _);
                    draining.Add(s.DrainAsync());
                }
                foreach (var completed in draining.Where(t => t.IsCompleted).ToArray())
                {
                    await completed;
                    draining.Remove(completed);
                }
                foreach (var endpoint in current)
                {
                    // Changing a drop destination or remounting a drive must not
                    // retire the publisher and all of its open remote handles.
                    var items = options.Publications.Where(p => p.ServerId == endpoint.TrustedServerId).ToArray();
                    if (!delegated && items.Length > 0 && !publishers.ContainsKey(endpoint.TrustedServerId!))
                    {
                        var publication = new Session(endpoint, token) { Items = items };
                        if (publishers.TryAdd(publication.Id, publication))
                            publication.Worker = Task.Run(() => RunSiteAsync(publication), CancellationToken.None);
                    }
                    if (sites.ContainsKey(endpoint.TrustedServerId!)) continue;
                    var s = new Session(endpoint, token);
                    if (sites.TryAdd(s.Id, s)) s.Worker = Task.Run(() => RunSiteAsync(s), CancellationToken.None);
                }
                if (ShellIntegration) shortcuts.Update(Targets(), logger);
                await wake.WaitAsync(TimeSpan.FromSeconds(2), token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally
        {
            await Task.WhenAll(draining.Concat(sites.Values.Concat(publishers.Values).Select(s => s.DrainAsync())));
            if (ShellIntegration) shortcuts.Update([], logger);
        }
    }

    // Shell integration belongs to the interactive owner's actual profile only.
    private bool ShellIntegration => settings.SetupComplete && Environment.UserInteractive &&
        string.Equals(Path.GetDirectoryName(settings.SettingsPath), UserProfileStorage.ProfileDirectory, StringComparison.OrdinalIgnoreCase);

    private async Task RunSiteAsync(Session s)
    {
        var token = s.Token;
        try
        {
            var view = settings.ForServer(s.Endpoint);
            if (s.Items.Length != 0)
            {
                await PublishAsync([view], s.Items, report => s.Publication = report, logger, token);
                return;
            }
            var existing = connections.ConnectionFor(s.Endpoint);
            using var independent = existing == null ? new RemoteConnection(view, logs.CreateLogger<RemoteConnection>()) : null;
            var rpc = s.Rpc = existing ?? independent!;
            await PollAsync(s, rpc, token);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception ex) { logger.LogDebug("Sharing connection closed ({Reason})", ex.GetType().Name); }
        finally { s.Rpc = null; }
    }

    internal static async Task PublishAsync(ClientSettings[] routes, LocalPublication[] items, Action<PublicationReport> report,
        ILogger? logger, CancellationToken token)
    {
        string id = items[0].ServerId;
        if (routes.Length == 0 || routes.Any(r => r.TrustedServerId != id) || items.Any(p => p.ServerId != id))
            throw new ArgumentException("Publication routes and items must belong to the same server.");
        var ids = items.Select(p => p.Id).ToArray();
        report(new(ids, "Publishing…"));
        int delay = 1;
        int route = 0;
        while (!token.IsCancellationRequested)
        {
            var view = routes[route];
            try
            {
                using var lane = MountAliasPipe.IsInstalledClient ? BackgroundPublisher.Claim(id) : null;
                if (MountAliasPipe.IsInstalledClient && lane == null)
                {
                    await Task.Delay(400, token);
                    continue;
                }
                var available = new List<PublishedShare>();
                var missing = new List<Guid>();
                foreach (var item in items)
                {
                    try { available.Add(item.Describe()); }
                    catch (Exception) when (item.Kind == "Printer") { missing.Add(item.Id); }
                }
                var catalog = new PublicationReport(ids, null, missing.Count == 0 ? null : [..missing]);
                if (available.Count > 0)
                {
                    using var publisher = new LocalPublisher(items);
                    await publisher.ServeAsync(view, [..available], token, () =>
                    {
                        report(catalog);
                        delay = 1;
                    }, routes.Length > 1);
                }
                else report(catalog);
            }
            catch (Exception ex) when (!token.IsCancellationRequested)
            {
                logger?.LogWarning("Publication to {Server} interrupted ({Reason})", view.Host,
                    ex is RemoteException remote ? remote.Code : ex.GetType().Name);
                report(new(ids, ex switch
                {
                    ServerIdentityMismatchException => "Server fingerprint mismatch. Check the connection link.",
                    RemoteException { Code: "PendingApproval" } => "Waiting for server approval.",
                    RemoteException { Code: "InviteRequired" } => "Reconnect with a valid invite link.",
                    RemoteException { Code: "DeviceBlocked" or "DeviceRejected" } => "This device is blocked on the server.",
                    RemoteException { Code: "EnrollmentReplaced" } => "Reconnect to renew this device’s enrollment.",
                    RemoteException { Code: "AccessDenied" } => "Publishing denied. Check this device’s access on the server.",
                    RemoteException { Code: "ServerBusy" } => "Server busy. Retrying publication…",
                    RemoteException { Code: "Unsupported" } => "Update the server to publish from this device.",
                    _ => "Reconnecting shared items…"
                }));
                if (routes.Length > 1 && CanTryAnotherRoute(ex))
                    route = (route + 1) % routes.Length;
            }
            await Task.Delay(TimeSpan.FromSeconds(delay), token);
            delay = Math.Min(delay * 2, 15);
        }
    }

    internal static bool CanTryAnotherRoute(Exception error) => error is
        System.Net.Sockets.SocketException or OperationCanceledException or TimeoutException or
        (IOException and not RemoteException) or RemoteException { Code: "Disconnected" or "Timeout" };

    private async Task PollAsync(Session s, IRemoteConnection rpc, CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                var (folder, changed) = inbox.Current();
                int seconds = 4;
                try
                {
                    var receive = folder != null;
                    if (folder != null)
                    {
                        try { using var pin = SharingPaths.Destination(folder); }
                        catch (Exception) { receive = false; }
                    }
                    var state = await PeerClient.PollAsync(rpc, receive, token);
                    token.ThrowIfCancellationRequested();
                    if (changed.IsCancellationRequested) continue;
                    var last = s.State;
                    s.State = state;
                    s.Error = !receive && folder != null ? "Receiving paused. Check the destination folder." : null;
                    foreach (var key in s.Claimed.Keys)
                        if (!s.Receiving.ContainsKey(key) && state.Incoming.All(o => o.Id != key)) s.Claimed.TryRemove(key, out _);
                    foreach (var offer in state.Incoming)
                    {
                        if (!receive || s.Claimed.ContainsKey(offer.Id)) continue;
                        if (settings.SharingSnapshot().Accepts(s.Id, offer.Sender.Fingerprint))
                            Decide(s, offer, true, automatic: true);
                        else if (!last.Incoming.Contains(offer))
                            Notify?.Invoke(ReviewNotice);
                    }
                }
                catch (ObjectDisposedException) when (!token.IsCancellationRequested)
                {
                    // A drive was remounted. Reacquire its connection on the next pass.
                    s.Stop();
                    break;
                }
                catch (Exception ex) when (!token.IsCancellationRequested)
                {
                    s.State = new([], []);
                    var old = ex is RemoteException { Code: "Unsupported" or "InvalidRequest" };
                    s.Error = old ? "Update the server to use Data Drop." : "Data Drop unavailable. Retrying…";
                    seconds = old ? 60 : 8;
                }
                using var delay = CancellationTokenSource.CreateLinkedTokenSource(token, changed);
                try { await Task.Delay(TimeSpan.FromSeconds(seconds), delay.Token); }
                catch (OperationCanceledException) when (changed.IsCancellationRequested) { }
            }
        }
        finally { await Task.WhenAll(s.Receiving.Values); }
    }

    internal void Decide(string serverId, DropOffer offer, bool accept)
    {
        if (!sites.TryGetValue(serverId, out var s) || !s.State.Incoming.Contains(offer) ||
            s.Token.IsCancellationRequested || !Decide(s, offer, accept))
            throw new ArgumentException("This offer is no longer available.");
    }

    private bool Decide(Session s, DropOffer offer, bool accept, bool automatic = false)
    {
        var (folder, changed) = inbox.Current();
        if (folder == null || s.Rpc is not { } rpc || !s.Claimed.TryAdd(offer.Id, offer)) return false;
        bool waiting = accept;
        var task = Task.Run(async () =>
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(s.Token, changed);
            var token = linked.Token;
            try
            {
                if (!accept) { await PeerClient.DeclineAsync(rpc, offer.Id, s.Token); return; }
                if (!await inbox.TryEnterAsync(s.Id, offer, automatic, token)) return;
                try
                {
                    token.ThrowIfCancellationRequested();
                    waiting = false;
                    var file = await DropInbox.SaveAsync(folder, offer.FileName, offer.Size,
                        (stream, commit) => PeerClient.ReceiveAsync(rpc, offer, stream, token, commit, transfers), token);
                    Report($"Received {file} from {offer.Sender.Name}.");
                }
                finally { inbox.Exit(); }
            }
            catch (DropInbox.ConfirmationFailed ex)
            {
                Report($"Saved {ex.FileName} from {offer.Sender.Name}. Delivery could not be confirmed.");
            }
            catch (Exception)
            {
                if (!token.IsCancellationRequested)
                {
                    try { await PeerClient.DeclineAsync(rpc, offer.Id, token); } catch (Exception) { }
                    Report($"Couldn’t receive {offer.FileName}. Check the destination folder and connection.");
                }
            }
        }, CancellationToken.None);
        s.Receiving[offer.Id] = task;
        _ = task.ContinueWith(_task =>
        {
            s.Receiving.TryRemove(offer.Id, out _);
            if (waiting && s.Claimed.TryRemove(offer.Id, out _) && !s.Token.IsCancellationRequested &&
                settings.SharingSnapshot().Receiving && s.State.Incoming.Contains(offer))
                Notify?.Invoke(ReviewNotice);
        }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        return true;
    }

    internal async Task SendAsync(string id, string name, long size, Stream input, CancellationToken token)
    {
        var target = Targets().FirstOrDefault(t => t.Id == id);
        if (target == null || !sites.TryGetValue(target.ServerId, out var s) || s.Rpc is not { } rpc)
            throw new ArgumentException("The receiving device is no longer available.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, s.Token);
        await PeerClient.SendAsync(rpc, target.Peer, name, size, input, linked.Token, transfers);
        Report($"Sent {name} to {target.Peer.Name}.");
    }
}
