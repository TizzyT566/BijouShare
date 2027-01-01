using Android.App;
using Android.Content;
using Android.Widget;
using BijouShare.Client;
using BijouShare.Shared;
using Icons = BijouShare.Mobile.Resource.Drawable;
using Uri = Android.Net.Uri;

namespace BijouShare.Mobile;

public sealed partial class MainActivity
{
    private const int PickDropFiles = 20, PickInbox = 21, PickSharedFile = 22, PickSharedTree = 23;
    private Guid pendingHost;
    private Uri[] outgoing = [];
    private (Site Site, DropPeer Peer)? pendingRecipient;
    private long lastDiscovery;

    private void SharingChanged() => RunOnUiThread(() =>
    {
        if (foreground && ready && !IsFinishing && !IsDestroyed && tab is Tab.Sharing or Tab.Device or Tab.Overview)
            Guard(() => Render(true));
    });

    private void SharingShortcut(Profile profile)
    {
        var count = DataDrops.Receiving(profile) ? DataDrops.Servers(profile).Sum(s => DataDrops.Incoming(s).Length) : 0;
        var row = Stack(Card(vertical: 8), true);
        row.SetMinimumHeight(Dp(48));
        Icon(row, Icons.bs_upload, 30, 12, true);
        var copy = Expand(row);
        Label(copy, "Data Drop & sharing", 16, true);
        Label(copy, count > 0 ? $"{count} waiting for approval" : "Send files or share from this device", 13);
        Icon(row, Icons.bs_next, 18, tint: Muted);
        Tappable(row, $"Data Drop and sharing. {count} requests", () => Navigate(Tab.Sharing));
    }

    private void Sharing(Profile profile)
    {
        void Discover()
        {
            if (Environment.TickCount64 - lastDiscovery < 4000) return;
            lastDiscovery = Environment.TickCount64;
            DataDrops.Discover();
        }
        onTick += Discover;
        Discover();
        var heading = Heading("Data Drop");
        if (outgoing.Length == 0) ActionButton(heading, "Choose files", () => PickForDrop(), true, icon: Icons.bs_plus);
        else ActionButton(heading, "Clear", () => { outgoing = []; Render(); }, outlined: true);
        var servers = DataDrops.Servers(profile).ToArray();
        if (DataDrops.Receiving(profile))
            foreach (var site in servers)
                foreach (var offer in DataDrops.Incoming(site))
                    Incoming(profile, site, offer);

        Label(content, outgoing.Length == 0 ? "Choose files or select a receiving device." :
            $"{outgoing.Length} {(outgoing.Length == 1 ? "file" : "files")} selected. Choose a recipient.");
        LinearLayout? group = null;
        foreach (var site in servers)
        {
            foreach (var peer in DataDrops.Peers(site))
            {
                var (row, detail) = Entry(group ??= Card(vertical: 5), Icons.device, peer.Name,
                    $"{profile.ServerLabel(site)}  ·  {peer.DropName}");
                Label(detail, ShortId(peer.Fingerprint), 12);
                Icon(row, Icons.bs_next, 17, tint: Muted);
                Tappable(row, $"Send to {peer.Name}, {peer.DropName}, {ShortId(peer.Fingerprint)}", () =>
                {
                    if (outgoing.Length == 0) PickForDrop(site, peer);
                    else ReviewDrop(site, peer);
                });
            }
        }
        if (group == null)
            Empty(Icons.device, "No recipients available", servers.Length == 0 ? "Connect a server in Drives first." :
                "Only online devices with receiving enabled in a shared Data Drop appear here.");
        foreach (var site in servers)
            if (DataDrops.Failure(site) is { } error) Hint($"{profile.ServerLabel(site)}  ·  {error}");
        if (DataDrops.LastResult is { } status) Hint(status);

        ReceiveSettings(profile);
        HostedSettings(profile, servers);
    }

    private static string ShortId(string fingerprint) => fingerprint.Length > 16 ? fingerprint[..16] : fingerprint;

    private void Incoming(Profile profile, Site site, DropOffer offer)
    {
        var card = Card();
        Label(card, $"From {offer.Sender.Name}", 17, true);
        Label(card, $"{profile.ServerLabel(site)}  ·  {offer.Sender.DropName}", 13);
        Label(card, offer.Sender.Fingerprint, 12);
        Divider(card, 8);
        Label(card, offer.FileName, 16, true);
        Label(card, $"{Bytes(offer.Size)}  ·  Save to {profile.Destination!.Name}", 13);
        var row = Stack(card, true);
        ActionButton(row, "Decline", () => DataDrops.Respond(site, offer, profile.Destination!, false), flex: true);
        ActionButton(row, "Accept", () => DataDrops.Respond(site, offer, profile.Destination!, true), true, true);
        ActionButton(card, "Always accept from this device", () => Trust(site, offer.Sender));
    }

    private void ReceiveSettings(Profile profile)
    {
        Heading("Receiving", 19, 14);
        var settings = Card(5);
        var row = Stack(settings, true);
        var detail = Expand(row);
        var enabled = DataDrops.Receiving(profile);
        Label(detail, "Receive files", 16, true);
        Label(detail, profile.Destination?.Name ?? "Choose a destination to enable", 13);
        if (profile.Destination != null)
            ActionButton(row, enabled ? "Disable" : "Enable", () =>
            {
                ChangeSharing(p => p with { ReceiveDrops = !enabled && p.Destination != null });
                if (!enabled) Notifications();
            }, !enabled, outlined: enabled);
        ActionButton(settings, profile.Destination == null ? "Choose destination" : "Change destination", Destination, outlined: true);
        Divider(settings);
        row = Stack(settings, true);
        detail = Expand(row);
        Label(detail, "Auto-accept", 16, true);
        Label(detail, profile.AcceptAllDrops ? "All devices" : profile.TrustedSenders.Length == 0 ?
            "Ask every time" : $"Trusted devices only  ·  {profile.TrustedSenders.Length}", 13);
        ActionButton(row, "Edit", () => Acceptance(profile));
        if (profile.AcceptAllDrops) return;
        foreach (var sender in profile.TrustedSenders)
        {
            var server = profile.Servers.FirstOrDefault(s => s.Pin == sender.Server);
            var (line, info) = Entry(settings, Icons.device, sender.Name, server == null ? ShortId(sender.Server) : profile.ServerLabel(server));
            Label(info, ShortId(sender.Fingerprint), 12);
            IconAction(line, Icons.bs_remove, $"Remove {sender.Name}", () =>
                ChangeSharing(p => p with { TrustedSenders = p.TrustedSenders.Except([sender]).ToArray() }));
        }
    }

    private void ChangeSharing(Func<Profile, Profile> change)
    {
        Phone.Client.Change(change);
        DataDrops.Apply(this, Phone.Client.Current);
        Render(true);
    }

    private void Destination()
    {
        new AlertDialog.Builder(this)!.SetTitle("Save received files to")!
            .SetItems(["Downloads (default)", "Choose another folder…"], (_, e) => Guard(() =>
            {
                if (e.Which == 0) SaveDestination(new("Downloads"));
                else Launch(new Intent(Intent.ActionOpenDocumentTree).AddFlags(ActivityFlags.GrantReadUriPermission |
                    ActivityFlags.GrantWriteUriPermission | ActivityFlags.GrantPersistableUriPermission)!, PickInbox);
            }))!.SetNegativeButton("Cancel", (_, _) => { })!.Show();
    }

    private void SaveDestination(DropDestination destination)
    {
        var previous = Phone.Client.Current.Destination;
        if (destination.Tree != null) DocumentStorage.Keep(Uri.Parse(destination.Tree)!, true);
        try { ChangeSharing(p => p with { Destination = destination }); }
        finally
        {
            DocumentStorage.ReleaseUnused(previous?.Tree);
            DocumentStorage.ReleaseUnused(destination.Tree);
        }
    }

    private void Acceptance(Profile profile)
    {
        new AlertDialog.Builder(this)!.SetTitle("Accept incoming files")!
            .SetItems(["Ask every time", "Choose trusted devices…", "Automatically from everyone"], (_, e) => Guard(() =>
            {
                if (e.Which == 0)
                    ChangeSharing(p => p with { AcceptAllDrops = false, TrustedSenders = [] });
                else if (e.Which == 1)
                {
                    var options = DataDrops.Servers(profile).SelectMany(s => DataDrops.Peers(s)
                        .Concat(DataDrops.Incoming(s).Select(i => i.Sender))
                        .DistinctBy(p => p.Fingerprint).Select(p => (Site: s, Peer: p))).ToArray();
                    if (options.Length == 0)
                    {
                        Hint("Add a trusted device when it appears online or sends a file.");
                        Toast.MakeText(this, "Trust a device when it sends you a file.", ToastLength.Long)!.Show();
                        return;
                    }
                    var names = options.Select(o => $"{o.Peer.Name}  ·  {profile.ServerLabel(o.Site)}\n{ShortId(o.Peer.Fingerprint)}").ToArray();
                    new AlertDialog.Builder(this)!.SetTitle("Trust a device")!.SetItems(names, (_, pick) =>
                    {
                        var choice = options[pick.Which];
                        Guard(() => Trust(choice.Site, choice.Peer));
                    })!.SetNegativeButton("Cancel", (_, _) => { })!.Show();
                }
                else Confirm("Accept all files?", "Any device in a shared Data Drop can save files to your destination without asking.",
                    "Allow all", () => ChangeSharing(p => p with { AcceptAllDrops = true }));
            }))!.SetNegativeButton("Cancel", (_, _) => { })!.Show();
    }

    private void Trust(Site site, DropPeer sender) =>
        Confirm($"Trust {sender.Name}?", $"Automatically accept current and future files from this device on {Phone.Client.Current.ServerLabel(site)}. Verify its fingerprint first.\n\n{sender.Fingerprint}",
            "Trust device", () =>
            {
                if (Phone.Client.Find(site.Id).Pin != site.Pin) throw new UnauthorizedAccessException();
                var trust = new TrustedSender(site.Pin, sender.Fingerprint, sender.Name);
                ChangeSharing(p => p with { AcceptAllDrops = false, TrustedSenders =
                    [..p.TrustedSenders.Where(t => t.Server != site.Pin || t.Fingerprint != sender.Fingerprint), trust] });
            });

    private void HostedSettings(Profile profile, Site[] servers)
    {
        var heading = Heading("Share from this device", 19, 14);
        if (servers.Length > 0) ActionButton(heading, "Add", () => ChooseHost(profile, servers), outlined: true, icon: Icons.bs_plus);
        if (profile.Hosted.Length == 0)
            Label(content, servers.Length == 0 ? "Connect a server to share files." :
                "Offer a read-only file, folder or available storage volume to a server. Its administrator controls who can read it.", 13);
        else
        {
            var card = Card(5, 4);
            foreach (var item in profile.Hosted)
            {
                var site = profile.Servers.FirstOrDefault(s => s.Id == item.Site);
                if (site == null) continue;
                var (row, info) = Entry(card, item.Directory ? Icons.bs_folder : Icons.bs_file, item.Name,
                    $"{profile.ServerLabel(site)}  ·  Read only");
                Label(info, DataDrops.Publisher(site), 13);
                IconAction(row, Icons.bs_remove, "Stop sharing " + item.Name, () =>
                    Confirm($"Stop sharing {item.Name}?", "This removes access through this server. Your local files stay on this device.",
                        "Stop sharing", () =>
                        {
                            ChangeSharing(p => p with { Hosted = p.Hosted.Except([item]).ToArray() });
                            DocumentStorage.ReleaseUnused(item.Uri);
                        }));
            }
        }
    }

    private void ChooseHost(Profile profile, Site[] servers)
    {
        void Pick(Site site)
        {
            new AlertDialog.Builder(this)!.SetTitle("Share with " + profile.ServerLabel(site))!
                .SetItems(["File", "Folder or storage volume"], (_, choice) => Guard(() =>
                {
                    pendingHost = site.Id;
                    var tree = choice.Which == 1;
                    var intent = tree ? new Intent(Intent.ActionOpenDocumentTree) : OpenFiles();
                    Launch(intent.AddFlags(ActivityFlags.GrantReadUriPermission | ActivityFlags.GrantPersistableUriPermission)!, tree ? PickSharedTree : PickSharedFile);
                }))!.SetNegativeButton("Cancel", (_, _) => { })!.Show();
        }
        if (servers.Length == 1) Pick(servers[0]);
        else new AlertDialog.Builder(this)!.SetTitle("Choose a server")!
            .SetItems(servers.Select(profile.ServerLabel).ToArray(), (_, e) => Guard(() => Pick(servers[e.Which])))!
            .SetNegativeButton("Cancel", (_, _) => { })!.Show();
    }

    private void OfferDocument(Site site, Uri uri, bool tree, string name)
    {
        var server = Phone.Client.Current.ServerLabel(site);
        Ask("Share with " + server, name, "Share name", label =>
        {
            var item = new HostedDocument(site.Id, Guid.NewGuid(), label, uri.ToString()!, tree);
            if (label.Length > 80 || !PeerProtocol.ValidName(label))
                throw new ArgumentException("Use a Windows-compatible name of up to 80 characters.");
            DocumentStorage.Keep(uri, false);
            try
            {
                ChangeSharing(p =>
                {
                    if (!p.Servers.Any(s => s.Id == site.Id && s.Pin == site.Pin)) throw new IOException("Server disconnected.");
                    var all = DataDrops.Shares(p, site).ToArray();
                    if (all.Length >= PeerProtocol.MaxPublished || all.Any(h => h.Uri == item.Uri || h.Name.Equals(label, StringComparison.OrdinalIgnoreCase)))
                        throw new ArgumentException("Choose a new name and item, or remove an existing share.");
                    return p with { Hosted = [..p.Hosted, item] };
                });
                Notifications();
            }
            finally { DocumentStorage.ReleaseUnused(item.Uri); }
        }, message: $"Offer read-only access to {name}{(tree ? " and its contents" : "")}. The server administrator chooses who can read it.",
            submit: "Share");
    }

    private static Intent OpenFiles() => new Intent(Intent.ActionOpenDocument).AddCategory(Intent.CategoryOpenable)!.SetType("*/*")!;

    private void PickForDrop(Site? site = null, DropPeer? peer = null)
    {
        if (busy) return;
        pendingRecipient = (site != null && peer != null) ? (site, peer) : null;
        Launch(OpenFiles().PutExtra(Intent.ExtraAllowMultiple, true)!, PickDropFiles);
    }

    private bool HandleSelection(int code, Intent data)
    {
        if (code == PickDropFiles)
        {
            outgoing = Selection(data);
            var choice = pendingRecipient;
            pendingRecipient = null;
            Render();
            if (choice != null) ReviewDrop(choice.Value.Site, choice.Value.Peer);
            return true;
        }
        if (code is not (PickInbox or PickSharedFile or PickSharedTree)) return false;
        var uri = DocumentStorage.Local(data.Data ?? throw new ArgumentException("Choose a local document."));
        bool tree = code != PickSharedFile;
        var host = pendingHost;
        string name = "";
        Work(_ =>
        {
            name = DocumentStorage.Label(tree ? DocumentStorage.Root(uri) : uri, file: !tree);
            return Task.CompletedTask;
        }, () =>
        {
            if (code == PickInbox) SaveDestination(new(name, uri.ToString()));
            else OfferDocument(Phone.Client.Find(host), uri, tree, name);
        }, "Checking selection…");
        return true;
    }

    private static Uri[] Selection(Intent intent)
    {
        var files = new List<Uri>();
        // Sharesheet intents often mirror EXTRA_STREAM in ClipData to grant
        // access. Use one source, never the union of those two lists.
#pragma warning disable CS0618, CA1422 // Android 10–12
        if (intent.Action == Intent.ActionSendMultiple && intent.GetParcelableArrayListExtra(Intent.ExtraStream!) is { } items)
        {
            if (items.Count > DocumentStorage.MaxSelection) throw new ArgumentException("Choose up to 100 files at a time.");
            files.AddRange(items.OfType<Uri>());
        }
        else if (intent.Action == Intent.ActionSend && intent.GetParcelableExtra(Intent.ExtraStream!) is Uri stream)
            files.Add(stream);
#pragma warning restore CS0618, CA1422
        if (files.Count == 0 && intent.ClipData is { ItemCount: > 0 } clip)
        {
            if (clip.ItemCount > DocumentStorage.MaxSelection) throw new ArgumentException("Choose up to 100 files at a time.");
            for (int i = 0; i < clip.ItemCount; i++)
                if (clip.GetItemAt(i)?.Uri is { } file) files.Add(file);
        }
        if (files.Count == 0 && intent.Data is { } uri) files.Add(uri);
        if (files.Count == 0) throw new ArgumentException("Choose between 1 and 100 files.");
        return files.DistinctBy(u => u.ToString(), StringComparer.Ordinal).ToArray();
    }

    private bool CaptureShare(Intent intent)
    {
        if (intent.Action is not (Intent.ActionSend or Intent.ActionSendMultiple or DataDrops.Show)) return false;
        try
        {
            if (intent.Action != DataDrops.Show) outgoing = Selection(intent);
            incoming = null;
            folder = null;
            tab = Tab.Sharing;
            if (ready) Render();
        }
        catch (Exception)
        {
            Toast.MakeText(this, "Choose local files to send through Data Drop.", ToastLength.Long)!.Show();
        }
        return true;
    }

    private void ReviewDrop(Site site, DropPeer peer)
    {
        if (busy) return;
        var selected = outgoing;
        List<DocumentStorage.Source> files = [];
        List<string> skipped = [];
        Work(ct =>
        {
            for (var i = 0; i < selected.Length; i++)
            {
                ct.ThrowIfCancellationRequested();
                try { files.Add(DocumentStorage.Inspect(selected[i])); }
                catch (Exception ex)
                {
                    var reason = ex is ArgumentException or IOException ? ex.Message : "Unavailable or permission denied.";
                    skipped.Add($"Item {i + 1}  ·  {reason}");
                }
            }
            return Task.CompletedTask;
        }, () =>
        {
            if (files.Count == 0)
            {
                ShowDropResult("No files available to send", skipped);
                return;
            }
            var names = string.Join("\n", files.Select(f => $"{f.Name}  ·  {Bytes(f.Size)}"));
            if (skipped.Count > 0) names += $"\n\nSkipped {skipped.Count}\n" + string.Join("\n", skipped);
            Confirm($"Send to {peer.Name}?", $"{Phone.Client.Current.ServerLabel(site)}  ·  {peer.DropName}\n{peer.Fingerprint}\n\n{names}",
                "Send", () => SendDrop(site, peer, selected, files, skipped));
        }, "Checking files…");
    }

    private void ShowDropResult(string title, IEnumerable<string> details) =>
        new AlertDialog.Builder(this)!.SetTitle(title)!.SetMessage(string.Join("\n", details))!
            .SetPositiveButton("OK", (_, _) => { })!.Show();

    private void SendDrop(Site site, DropPeer peer, Uri[] selected, List<DocumentStorage.Source> files, List<string> skipped)
    {
        var failed = new string?[files.Count];
        Work(async ct =>
        {
            if (Phone.Client.Find(site.Id).Pin != site.Pin) throw new UnauthorizedAccessException();
            var settings = Phone.Client.For(site.Id);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct, settings.VerificationToken);
            var options = new ParallelOptions { MaxDegreeOfParallelism = 3, CancellationToken = stop.Token };
            await Parallel.ForEachAsync(Enumerable.Range(0, files.Count), options, async (i, token) =>
            {
                var file = files[i];
                try
                {
                    using var input = ContentResolver!.OpenInputStream(file.Uri) ?? throw new IOException();
                    await PeerClient.SendAsync(settings.Rpc, peer, file.Name, file.Size, input, token, Phone.Client.Meter);
                }
                catch (Exception ex) when (!token.IsCancellationRequested)
                {
                    var reason = ex is RemoteException or OperationCanceledException ? DirectoryClient.Describe(ex) :
                        "Couldn’t read or transfer this file.";
                    failed[i] = $"{file.Name}  ·  {reason}";
                }
            });
        }, () =>
        {
            var remaining = files.Where((_, i) => failed[i] != null).Select(f => f.Uri).ToArray();
            if (ReferenceEquals(outgoing, selected)) outgoing = remaining;
            Render(true);
            var sent = files.Count - remaining.Length;
            if (remaining.Length > 0 || skipped.Count > 0)
                ShowDropResult($"Sent {sent} of {selected.Length} to {peer.Name}", failed.OfType<string>().Concat(skipped));
            else Toast.MakeText(this, $"Sent {sent} {(sent == 1 ? "file" : "files")} to {peer.Name}", ToastLength.Long)!.Show();
        }, "Sending files…");
    }
}
