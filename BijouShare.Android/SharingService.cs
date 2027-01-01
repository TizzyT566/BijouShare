using System.Collections.Concurrent;
using Android.App;
using Android.Content;
using Android.Content.PM;
using IBinder = Android.OS.IBinder;
using BijouShare.Client;
using BijouShare.Shared;

namespace BijouShare.Mobile;

internal static class DataDrops
{
    internal const string Show = "com.tizzyt.bijoushare.SHOW_DROPS";
    private const int Notice = 13, ResultNotice = 14;
    private sealed record Response(DropDestination Destination, CancellationTokenSource Stop);
    // Polls and the three receive workers must agree about which offers are
    // still actionable. No network or document-provider calls under this lock.
    private static readonly Lock Gate = new();
    private static readonly Dictionary<string, DropState> States = [];
    private static readonly Dictionary<(string Server, Guid Offer), Response> Active = [];
    private static readonly Android.OS.Handler Main = new(Android.OS.Looper.MainLooper!);
    private static HashSet<(string Server, Guid Offer)>? notified;
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> Polls = new();
    private static readonly ConcurrentDictionary<string, string> Publishers = new();
    private static readonly ConcurrentDictionary<string, string> Failures = new();
    private static readonly SemaphoreSlim Writes = new(3);
    public static event Action? Changed;
    public static string? LastResult { get; private set; }
    internal static bool Receiving(Profile data) => data.ReceiveDrops && data.Destination != null;
    internal static IEnumerable<Site> Servers(Profile data) => data.Servers.DistinctBy(s => s.Pin);
    internal static IEnumerable<HostedDocument> Shares(Profile data, Site site) =>
        data.Hosted.Where(h => data.Servers.Any(s => s.Id == h.Site && s.Pin == site.Pin));
    internal static string Publisher(Site site) => Publishers.GetValueOrDefault(site.Pin) ?? "Connecting…";
    internal static string? Failure(Site site) => Failures.GetValueOrDefault(site.Pin);
    internal static DropPeer[] Peers(Site site)
    {
        lock (Gate) return States.GetValueOrDefault(site.Pin)?.Peers ?? [];
    }
    internal static DropOffer[] Incoming(Site site)
    {
        lock (Gate) return (States.GetValueOrDefault(site.Pin)?.Incoming ?? [])
            .Where(o => !Active.ContainsKey((site.Pin, o.Id))).ToArray();
    }
    internal static bool UsesFolder(string tree)
    {
        lock (Gate) return Active.Values.Any(a => a.Destination.Tree == tree);
    }
    internal static bool Trusted(Profile data, Site site, DropPeer sender) => data.AcceptAllDrops ||
        data.TrustedSenders.Any(t => t.Server == site.Pin && t.Fingerprint == sender.Fingerprint);

    public static void Apply(Context context, Profile data)
    {
        var pins = Servers(data).Select(s => s.Pin).ToHashSet();
        lock (Gate)
        {
            foreach (var pin in States.Keys.Except(pins).ToArray()) States.Remove(pin);
            if (!Receiving(data))
                foreach (var (pin, state) in States.Where(e => e.Value.Incoming.Length > 0))
                    States[pin] = state with { Incoming = [] };
            foreach (var (key, response) in Active)
                if (!Receiving(data) || response.Destination != data.Destination || !pins.Contains(key.Server))
                    _ = response.Stop.CancelAsync();
        }
        foreach (var pin in Failures.Keys.Except(pins)) Failures.TryRemove(pin, out _);
        foreach (var pin in Publishers.Keys.Except(pins)) Publishers.TryRemove(pin, out _);
        Main.Post(UpdateNotice);
        var service = new Intent(context, typeof(SharingService));
        if (Receiving(data) && pins.Count != 0 || data.Hosted.Length > 0) context.StartForegroundService(service);
        else context.StopService(service);
    }

    // When only sending, discover peers while the sharing screen is visible.
    // No idle polling or persistent Android service is needed in that case.
    public static void Discover()
    {
        var profile = Phone.Client.Current;
        if (Receiving(profile)) return;
        foreach (var site in Servers(profile))
            _ = Task.Run(() => Poll(site, false, CancellationToken.None));
    }

    private static async Task Poll(Site site, bool receive, CancellationToken token, bool stopping = false)
    {
        var gate = Polls.GetOrAdd(site.Pin, _ => new(1, 1));
        if (!await gate.WaitAsync(stopping ? Timeout.Infinite : 0, token)) return;
        var destination = Phone.Client.Current.Destination;
        bool Current()
        {
            var data = Phone.Client.Current;
            return !token.IsCancellationRequested && Receiving(data) == receive && (!receive || destination == data.Destination) &&
                data.Servers.Any(s => s.Id == site.Id && s.Pin == site.Pin);
        }
        try
        {
            if (!Current()) return;
            DropState? previous;
            lock (Gate) previous = States.GetValueOrDefault(site.Pin);
            var settings = Phone.Client.For(site.Id);
            var state = await PeerClient.PollAsync(settings.Rpc, receive, CancellationToken.None);
            if (!receive) state = state with { Incoming = [] };
            lock (Gate)
            {
                // A response can finish while this poll is on the wire. Don't
                // put an already answered offer back into the approval list.
                if (!settings.IsVerificationCurrent || !Current() || !ReferenceEquals(previous, States.GetValueOrDefault(site.Pin))) return;
                States[site.Pin] = state;
            }
            foreach (var offer in state.Incoming)
                if (Trusted(Phone.Client.Current, site, offer.Sender)) Respond(site, offer, destination!, true, token, automatic: true);
            if (Failures.TryRemove(site.Pin, out _) || previous == null || !state.Incoming.SequenceEqual(previous.Incoming) || !state.Peers.SequenceEqual(previous.Peers))
            {
                Main.Post(UpdateNotice);
                Changed?.Invoke();
            }
        }
        catch (Exception e)
        {
            lock (Gate)
            {
                if (!Current()) return;
                States.Remove(site.Pin);
            }
            Main.Post(UpdateNotice);
            var error = e is RemoteException { Code: "Unsupported" or "InvalidRequest" } ?
                "Update this server to use Data Drop." : DirectoryClient.Describe(e);
            if (Failures.GetValueOrDefault(site.Pin) != error)
            {
                Failures[site.Pin] = error;
                Changed?.Invoke();
            }
        }
        finally { gate.Release(); }
    }

    internal static async Task Listen(Site site, CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                await Poll(site, true, token);
                await Task.Delay(4000, token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally
        {
            if (!Receiving(Phone.Client.Current) && Phone.Client.Current.Servers.Any(s => s.Id == site.Id))
                await Poll(site, false, CancellationToken.None, stopping: true);
        }
    }

    internal static async Task Publish(Site site, HostedDocument[] shared, CancellationToken token)
    {
        var descriptor = shared.Select(d => new PublishedShare(d.Id, d.Name, "File") { Directory = d.Directory }).ToArray();
        var delay = 2;
        void Report(string status)
        {
            if (token.IsCancellationRequested || Publishers.GetValueOrDefault(site.Pin) == status) return;
            Publishers[site.Pin] = status;
            Changed?.Invoke();
        }
        try
        {
            Report("Connecting…");
            while (!token.IsCancellationRequested)
            {
                using var files = new HostedFiles(shared);
                try
                {
                    var settings = Phone.Client.For(site.Id);
                    await PeerClient.PublishAsync(settings.AuxiliaryAsync, descriptor, files.Handle, token, ready: () =>
                    {
                        delay = 2;
                        Report("Connected");
                    });
                    Report("Disconnected · retrying");
                }
                catch (Exception ex) when (!token.IsCancellationRequested)
                {
                    Report(ex switch
                    {
                        RemoteException { Code: "Unsupported" or "InvalidRequest" } => "Update this server to publish files.",
                        RemoteException => DirectoryClient.Describe(ex) + " · retrying",
                        _ => "Disconnected · retrying"
                    });
                }
                await Task.Delay(TimeSpan.FromSeconds(delay), token);
                delay = Math.Min(30, delay * 2);
            }
        }
        catch (Exception) when (token.IsCancellationRequested) { }
    }

    public static void Respond(Site site, DropOffer offer, DropDestination destination, bool accept,
        CancellationToken listener = default, bool automatic = false)
    {
        var key = (site.Pin, offer.Id);
        bool Pending() => States.GetValueOrDefault(site.Pin)?.Incoming.Contains(offer) == true;
        Response response;
        lock (Gate)
        {
            var data = Phone.Client.Current;
            if (!Receiving(data) || destination != data.Destination || listener.IsCancellationRequested ||
                !data.Servers.Any(s => s.Id == site.Id && s.Pin == site.Pin) || !Pending() || Active.ContainsKey(key)) return;
            response = new(destination, new());
            Active.Add(key, response);
        }
        Main.Post(UpdateNotice);
        _ = Task.Run(async () =>
        {
            bool entered = false;
            string? result = null;
            DocumentStorage.ReceivedFile? file = null;
            try
            {
                var settings = Phone.Client.For(site.Id);
                var rpc = settings.Rpc;
                using var stop = CancellationTokenSource.CreateLinkedTokenSource(listener, response.Stop.Token, settings.VerificationToken);
                var token = stop.Token;
                if (accept)
                {
                    await Writes.WaitAsync(token);
                    entered = true;
                    // Queued approvals can expire or lose consent while other files save.
                    lock (Gate)
                    {
                        token.ThrowIfCancellationRequested();
                        var data = Phone.Client.Current;
                        if (!Receiving(data) || data.Destination != destination) throw new OperationCanceledException();
                        if (!Pending() || automatic && !Trusted(data, site, offer.Sender)) return;
                    }
                    file = await DocumentStorage.ReceiveAsync(destination, offer, rpc, token);
                    result = $"Saved {file.Name} in {destination.Name}.";
                    if (!file.Confirmed) result += " Couldn’t confirm delivery with the sender.";
                }
                else
                {
                    await PeerClient.DeclineAsync(rpc, offer.Id, token);
                    result = "Transfer declined.";
                }
            }
            catch (Exception)
            {
                result = !accept ? $"Couldn’t decline {offer.FileName}. Check your connection." :
                    response.Stop.IsCancellationRequested ? $"Stopped receiving {offer.FileName}." :
                    $"Couldn’t receive {offer.FileName}. Check your connection and destination.";
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                try { await PeerClient.DeclineAsync(Phone.Client.For(site.Id).Rpc, offer.Id, timeout.Token); }
                catch (Exception) { }
            }
            finally
            {
                if (entered) Writes.Release();
                lock (Gate)
                {
                    if (result != null && States.TryGetValue(site.Pin, out var state) && Pending())
                        States[site.Pin] = state with { Incoming = state.Incoming.Where(o => o.Id != offer.Id).ToArray() };
                    Active.Remove(key);
                }
                // Serialize grant release with folder selection on the main thread.
                if (destination.Tree is { } tree && Phone.Client.Current.Destination?.Tree != tree)
                    Main.Post(() => DocumentStorage.ReleaseUnused(tree));
                Main.Post(UpdateNotice);
                if (result != null)
                {
                    LastResult = result;
                    if (accept && (file != null || !response.Stop.IsCancellationRequested)) Notify("Data Drop", result, ResultNotice, file);
                }
                response.Stop.Dispose();
                Changed?.Invoke();
            }
        });
        Changed?.Invoke();
    }

    // One prompt covers all outstanding approvals, separate from the
    // per-document notifications. Reconcile after failures and removals too.
    private static void UpdateNotice()
    {
        HashSet<(string Server, Guid Offer)> pending = [];
        lock (Gate)
        {
            var data = Phone.Client.Current;
            if (Receiving(data))
                foreach (var site in Servers(data))
                    foreach (var offer in Incoming(site))
                        if (!Trusted(data, site, offer.Sender)) pending.Add((site.Pin, offer.Id));
        }
        if (pending.Count == 0 && notified?.Count != 0) Manager.Cancel(Notice);
        else if (pending.Count > 0 && (notified == null || !pending.IsSubsetOf(notified)))
            Notify("Incoming Data Drop", "Open BijouShare to accept or decline the file.");
        notified = pending;
    }

    private static NotificationManager Manager =>
        (NotificationManager)Application.Context.GetSystemService(Context.NotificationService)!;

    private static void Notify(string title, string text, int id = Notice, DocumentStorage.ReceivedFile? file = null)
    {
        try
        {
            const string channel = "drops";
            var context = Application.Context;
            var manager = Manager;
            manager.CreateNotificationChannel(new NotificationChannel(channel, "Data Drop", NotificationImportance.Default));
            // Intent identity includes the saved URI. Each notification must
            // still open its own document after later transfers or a restart.
            using var intent = file == null
                ? new Intent(context, typeof(MainActivity)).SetAction(Show)
                : new Intent(context, typeof(OpenDropActivity)).SetDataAndType(file.Uri, file.Mime);
            using var open = PendingIntent.GetActivity(context, id, intent!, PendingIntentFlags.Immutable | PendingIntentFlags.UpdateCurrent);
            using var builder = new Notification.Builder(context, channel);
            using var notice = builder.SetContentTitle(title)!.SetContentText(text)!.SetContentIntent(open)!
                .SetAutoCancel(true)!.SetSmallIcon(Resource.Drawable.diamond)!.Build();
            if (file == null) manager.Notify(id, notice);
            else manager.Notify(Guid.NewGuid().ToString("N"), id, notice);
        }
        catch (Exception) { /* Pending requests also appear in the app. */ }
    }
}

[Service(Exported = false, ForegroundServiceType = ForegroundService.TypeConnectedDevice)]
public sealed class SharingService : Service
{
    private sealed record Connection(Guid Site, HostedDocument[] Files, CancellationTokenSource Stop);
    // Receiving and publishing use separate channels. Changing one must not
    // interrupt a transfer or invalidate open handles on the other.
    private readonly Dictionary<(string Pin, bool Receive), Connection> clients = [];
    public override IBinder? OnBind(Intent? intent) => null;
    public override StartCommandResult OnStartCommand(Intent? intent, StartCommandFlags flags, int startId)
    {
        Services.Foreground(this, 12, "Connected for sharing");
        if (!Phone.Client.Configured) { StopSelf(startId); return StartCommandResult.NotSticky; }
        var data = Phone.Client.Current;
        var receive = DataDrops.Receiving(data);
        var servers = DataDrops.Servers(data).ToArray();
        foreach (var (key, state) in clients.ToArray())
        {
            var site = servers.FirstOrDefault(s => s.Pin == key.Pin);
            if (site?.Id == state.Site && (key.Receive ? receive : state.Files.SequenceEqual(DataDrops.Shares(data, site)))) continue;
            state.Stop.Cancel();
            clients.Remove(key);
        }
        foreach (var site in servers)
        {
            if (receive && !clients.ContainsKey((site.Pin, true)))
            {
                var stop = new CancellationTokenSource();
                clients.Add((site.Pin, true), new(site.Id, [], stop));
                _ = Task.Run(() => DataDrops.Listen(site, stop.Token));
            }
            if (clients.ContainsKey((site.Pin, false))) continue;
            var files = DataDrops.Shares(data, site).ToArray();
            if (files.Length > 0)
            {
                var stop = new CancellationTokenSource();
                clients.Add((site.Pin, false), new(site.Id, files, stop));
                _ = Task.Run(() => DataDrops.Publish(site, files, stop.Token));
            }
        }
        if (clients.Count > 0) return StartCommandResult.Sticky;
        StopSelf(startId);
        return StartCommandResult.NotSticky;
    }

    public override void OnDestroy()
    {
        foreach (var state in clients.Values) state.Stop.Cancel();
        clients.Clear();
        base.OnDestroy();
    }
}
