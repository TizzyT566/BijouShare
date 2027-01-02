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
        if (foreground && ready && !IsFinishing && !IsDestroyed && tab is Tab.Sharing or Tab.Device or Tab.Overview or Tab.Hosted or Tab.Receiving)
            Guard(() => Render(true));
    });

    private void SharingShortcut(Profile profile)
    {
        var count = DataDrops.Receiving(profile) ? DataDrops.Servers(profile).Sum(s => DataDrops.Incoming(s).Length) : 0;
        var row = Stack(Card(vertical: 7, accent: Violet), true);
        row.SetMinimumHeight(Dp(48));
        Icon(row, Icons.bs_drop, 35, 11, true, Violet);
        var copy = Expand(row);
        Label(copy, "Data Drop & sharing", 15, true);
        Label(copy, count > 0 ? $"{count} waiting for approval" : "Send files or share from this device", 13);
        if (count > 0) Badge(row, count.ToString(), Violet);
        Icon(row, Icons.bs_next, 17, tint: Muted);
        Tappable(row, $"Data Drop and sharing. {count} requests", () => Navigate(Tab.Sharing));
    }

    private static string HostedSummary(Profile profile) => profile.Hosted.Length switch
    {
        0 => "Share files or folders",
        1 => "1 item",
        _ => $"{profile.Hosted.Length} items"
    };

    private void WatchRecipients()
    {
        void Discover()
        {
            if (Environment.TickCount64 - lastDiscovery < 4000) return;
            lastDiscovery = Environment.TickCount64;
            DataDrops.Discover();
        }
        onTick += Discover;
        Discover();
    }

    private void Sharing(Profile profile)
    {
        WatchRecipients();
        var heading = BackHeading("Data Drop", BackFromDetails);
        if (outgoing.Length == 0) ActionButton(heading, Compact ? "Files" : "Choose files", () => PickForDrop(), true, icon: Icons.bs_plus);
        else ActionButton(heading, "Clear", () => { outgoing = []; Render(); }, outlined: true);
        var servers = DataDrops.Servers(profile).ToArray();
        if (DataDrops.Receiving(profile))
            foreach (var site in servers)
                foreach (var offer in DataDrops.Incoming(site))
                    Incoming(profile, site, offer);

        if (outgoing.Length > 0)
            Label(content, $"{outgoing.Length} {(outgoing.Length == 1 ? "file" : "files")} selected. Choose a recipient.");
        var send = Section("Send to");
        var count = 0;
        LinearLayout? group = null;
        foreach (var site in servers)
        {
            foreach (var peer in DataDrops.Peers(site))
            {
                count++;
                var (row, detail) = Entry(group ??= Card(7, 1), Icons.device, peer.Name,
                    $"{profile.ServerLabel(site)}  ·  {peer.DropName}");
                Label(detail, ShortId(peer.Fingerprint), 12);
                Icon(row, Icons.bs_send, 18, tint: Blue);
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
        else Badge(send, $"{count} available", Mint);
        foreach (var site in servers)
            if (DataDrops.Failure(site) is { } error) Hint($"{profile.ServerLabel(site)}  ·  {error}");
        if (DataDrops.LastResult is { } status) Hint(status);

        Section("Sharing settings");
        var settings = Card(7, 1);
        MenuLink(settings, Icons.bs_download, Mint, "Receiving",
            DataDrops.Receiving(profile) ? $"On  ·  {profile.Destination!.Name}" : "Off", () => Navigate(Tab.Receiving));
        MenuLink(settings, Icons.bs_folder, Amber, "Shared by me", HostedSummary(profile), () => Navigate(Tab.Hosted));
    }

    private static string ShortId(string fingerprint) => fingerprint.Length > 16 ? fingerprint[..16] : fingerprint;

    private void Incoming(Profile profile, Site site, DropOffer offer)
    {
        var card = Card(vertical: 6, accent: Violet);
        var (sender, detail) = Entry(card, Icons.device, $"From {offer.Sender.Name}",
            $"{profile.ServerLabel(site)}  ·  {offer.Sender.DropName}", Violet);
        Badge(Narrow ? detail : sender, "Incoming", Violet);
        Label(card, offer.Sender.Fingerprint, 12).Typeface = Android.Graphics.Typeface.Monospace;
        var (symbol, tone) = FileIcon(offer.FileName, false);
        Entry(card, symbol, offer.FileName, $"{Bytes(offer.Size)}  ·  Save to {profile.Destination!.Name}", tone);
        var row = Stack(card, true);
        ActionButton(row, "Decline", () => DataDrops.Respond(site, offer, profile.Destination!, false), flex: true, outlined: true);
        row.AddView(new Space(this), Dp(10), 1);
        ActionButton(row, "Accept", () => DataDrops.Respond(site, offer, profile.Destination!, true), true, true);
        ActionButton(card, "Always accept from this device", () => Trust(site, offer.Sender), flex: true);
    }

    private void ReceiveSettings(Profile profile)
    {
        WatchRecipients();
        BackHeading("Receiving", BackFromDetails);
        var settings = Card(vertical: 1);
        var enabled = DataDrops.Receiving(profile);
        var (row, _) = Entry(settings, Icons.bs_download, "Receive files",
            profile.Destination == null ? "Choose a destination to enable" : "Data Drop", Mint);
        var toggle = new Switch(this)
        {
            ContentDescription = "Receive files", Checked = enabled, Enabled = profile.Destination != null
        };
        row.AddView(toggle, Fit, Dp(48));
        toggle.CheckedChange += (_, e) => Guard(() =>
        {
            ChangeSharing(p => p with { ReceiveDrops = e.IsChecked && p.Destination != null });
            if (e.IsChecked) Notifications();
        });
        MenuLink(settings, Icons.bs_folder, Amber, profile.Destination?.Name ?? "Choose destination",
            "Save files on this device", Destination);
        Section("Accept incoming files");
        var choices = Card(7, 1);
        void Choice(string label, bool selected, Action action)
        {
            if (choices.ChildCount > 0) Divider(choices, 0);
            var option = Stack(choices, true);
            option.SetMinimumHeight(Dp(55));
            Label(option, label, 15, true, true);
            var radio = new RadioButton(this) { Checked = selected, Clickable = false, Focusable = false,
                ImportantForAccessibility = Android.Views.ImportantForAccessibility.No };
            option.AddView(radio, Fit, Fit);
            Tappable(option, selected ? label + ", selected" : label, action);
        }
        var trusted = !profile.AcceptAllDrops && profile.TrustedSenders.Length > 0;
        Choice("Ask every time", !profile.AcceptAllDrops && !trusted, () =>
        {
            if (profile.TrustedSenders.Length == 0)
                ChangeSharing(p => p with { AcceptAllDrops = false });
            else Confirm("Ask every time?", "This also clears the trusted device list.", "Clear list", () =>
                ChangeSharing(p => p with { AcceptAllDrops = false, TrustedSenders = [] }));
        });
        Choice("Trust selected devices", trusted, () =>
        {
            if (profile.TrustedSenders.Length == 0) ChooseTrustedDevice(profile);
            else ChangeSharing(p => p with { AcceptAllDrops = false });
        });
        Choice("Accept from everyone", profile.AcceptAllDrops, () =>
            Confirm("Accept all files?", "Any device in a shared Data Drop can save files to your destination without asking.",
                "Allow all", () => ChangeSharing(p => p with { AcceptAllDrops = true })));
        if (profile.AcceptAllDrops) return;
        var heading = Heading("Trusted devices", 16, 5);
        ActionButton(heading, "Add", () => ChooseTrustedDevice(profile), icon: Icons.bs_plus);
        if (trusted)
        {
            var list = Card(2, 1);
            foreach (var sender in profile.TrustedSenders)
            {
                var server = profile.Servers.FirstOrDefault(s => s.Pin == sender.Server);
                var (line, info) = Entry(list, Icons.device, sender.Name, server == null ? ShortId(sender.Server) : profile.ServerLabel(server));
                Label(info, ShortId(sender.Fingerprint), 12);
                IconAction(line, Icons.bs_remove, $"Remove {sender.Name}", () =>
                    ChangeSharing(p => p with { TrustedSenders = p.TrustedSenders.Except([sender]).ToArray() }));
            }
        }
        Hint("Verify each device fingerprint before trusting it. Files from trusted devices save automatically.");
    }

    private void ChangeSharing(Func<Profile, Profile> change)
    {
        Phone.Client.Change(change);
        DataDrops.Apply(this, Phone.Client.Current);
        Render(true);
    }

    private void Destination()
    {
        Choose("Save received files to", ["Downloads (default)", "Choose another folder…"], i =>
        {
            if (i == 0) SaveDestination(new("Downloads"));
            else Launch(new Intent(Intent.ActionOpenDocumentTree).AddFlags(ActivityFlags.GrantReadUriPermission |
                ActivityFlags.GrantWriteUriPermission | ActivityFlags.GrantPersistableUriPermission)!, PickInbox);
        });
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

    private void ChooseTrustedDevice(Profile profile)
    {
        var options = DataDrops.Servers(profile).SelectMany(s => DataDrops.Peers(s)
            .Concat(DataDrops.Incoming(s).Select(i => i.Sender))
            .DistinctBy(p => p.Fingerprint).Select(p => (Site: s, Peer: p))).ToArray();
        if (options.Length == 0)
        {
            Toast.MakeText(this, "Trust a device when it comes online or sends a file.", ToastLength.Long)!.Show();
            return;
        }
        var names = options.Select(o => $"{o.Peer.Name}  ·  {profile.ServerLabel(o.Site)}\n{ShortId(o.Peer.Fingerprint)}").ToArray();
        Choose("Trust a device", names, i => Trust(options[i].Site, options[i].Peer));
    }

    private void Trust(Site site, DropPeer sender) =>
        Confirm("Trust this device?", $"Automatically accept current and future files from {sender.Name} on {Phone.Client.Current.ServerLabel(site)}. Verify its fingerprint first.\n\n{sender.Fingerprint}",
            "Trust device", () =>
            {
                if (Phone.Client.Find(site.Id).Pin != site.Pin) throw new UnauthorizedAccessException();
                var trust = new TrustedSender(site.Pin, sender.Fingerprint, sender.Name);
                ChangeSharing(p => p with { AcceptAllDrops = false, TrustedSenders =
                    [..p.TrustedSenders.Where(t => t.Server != site.Pin || t.Fingerprint != sender.Fingerprint), trust] });
            });

    private void HostedSettings(Profile profile, Site[] servers)
    {
        var heading = BackHeading("Shared by me", BackFromDetails);
        if (servers.Length > 0) ActionButton(heading, "Add", () => ChooseHost(profile, servers), primary: true, icon: Icons.bs_plus);
        if (profile.Hosted.Length == 0)
            Label(content, servers.Length == 0 ? "Connect a server to share files." :
                "Offer a read-only file, folder or available storage volume to a server. Its administrator controls who can read it.", 13);
        else
        {
            foreach (var items in profile.Hosted.GroupBy(h => h.Site))
            {
                var site = profile.Servers.FirstOrDefault(s => s.Id == items.Key);
                if (site == null) continue;
                var card = Card(vertical: 4);
                var (_, info) = Entry(card, Icons.bs_server, profile.ServerLabel(site), site.Location);
                Label(info, DataDrops.Publisher(site), 13);
                foreach (var item in items)
                {
                    var (symbol, tone) = FileIcon(item.Name, item.Directory);
                    var (row, _) = Entry(card, symbol, item.Name, item.Directory ? "Folder  ·  Read only" : "File  ·  Read only", tone);
                    IconAction(row, Icons.bs_remove, "Stop sharing " + item.Name, () =>
                        Confirm("Stop sharing?", $"{item.Name}\n\nThis removes access through this server. Your local files stay on this device.",
                            "Stop sharing", () =>
                            {
                                ChangeSharing(p => p with { Hosted = p.Hosted.Except([item]).ToArray() });
                                DocumentStorage.ReleaseUnused(item.Uri);
                            }));
                }
            }
            Hint("Server administrators control who can read these items. Stopping a share keeps your local files.");
        }
    }

    private void ChooseHost(Profile profile, Site[] servers)
    {
        void Pick(Site site)
        {
            Choose("Share with " + profile.ServerLabel(site), ["File", "Folder or storage volume"], choice =>
            {
                pendingHost = site.Id;
                var tree = choice == 1;
                var intent = tree ? new Intent(Intent.ActionOpenDocumentTree) : OpenFiles();
                Launch(intent.AddFlags(ActivityFlags.GrantReadUriPermission | ActivityFlags.GrantPersistableUriPermission)!, tree ? PickSharedTree : PickSharedFile);
            });
        }
        if (servers.Length == 1) Pick(servers[0]);
        else Choose("Choose a server", servers.Select(profile.ServerLabel).ToArray(), i => Pick(servers[i]));
    }

    private void OfferDocument(Site site, Uri uri, bool tree, string name)
    {
        var server = Phone.Client.Current.ServerLabel(site);
        Ask("Share item", name, "Share name", label =>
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
        }, message: $"Offer {server} read-only access to {name}{(tree ? " and its contents" : "")}. The server administrator chooses who can read it.",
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
            Render();
            if (choice != null) ReviewDrop(choice.Value.Site, choice.Value.Peer);
            return true;
        }
        if (code is not (PickInbox or PickSharedFile or PickSharedTree)) return false;
        var uri = DocumentStorage.Local(data.Data ?? throw new ArgumentException("Choose a local document."));
        bool tree = code != PickSharedFile;
        var host = pendingHost;
        int opened = navigationId;
        string name = "";
        Work(_ =>
        {
            name = DocumentStorage.Label(tree ? DocumentStorage.Root(uri) : uri, file: !tree);
            return Task.CompletedTask;
        }, () =>
        {
            if (opened != navigationId) return;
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
            navigationId++;
            pendingRecipient = null;
            incoming = null;
            folder = null;
            tab = Tab.Sharing;
            sharingOrigin = Tab.Overview;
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
        var opened = navigationId;
        bool StillSelected() => tab == Tab.Sharing && opened == navigationId && ReferenceEquals(outgoing, selected);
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
            // Inspecting several provider-backed files can outlive this page or
            // overlap a replacement Share intent. Review exactly one selection.
            if (!StillSelected()) return;
            if (files.Count == 0)
            {
                ShowDropResult("No files available to send", skipped);
                return;
            }
            var body = Stack();
            Entry(body, Icons.device, peer.Name, $"{Phone.Client.Current.ServerLabel(site)}  ·  {peer.DropName}", Violet);
            Fingerprint(body, "Recipient fingerprint", peer.Fingerprint);
            Divider(body, 10);
            Label(body, files.Count == 1 ? "1 file" : $"{files.Count} files", 15, true);
            Label(body, string.Join("\n", files.Select(f => $"{f.Name}  ·  {Bytes(f.Size)}")), 13).SetLineSpacing(0, 1.3f);
            if (skipped.Count > 0)
            {
                Label(body, $"Skipped {skipped.Count}", 14, true).SetTextColor(Amber);
                Label(body, string.Join("\n", skipped), 13);
            }
            ReviewDetails("Send files", body, "Send", () =>
            {
                if (!StillSelected()) throw new IOException("The selection changed. Choose a recipient again.");
                SendDrop(site, peer, selected, files, skipped);
            });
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
            if (ReferenceEquals(outgoing, selected))
            {
                outgoing = remaining;
                if (tab == Tab.Sharing) Render(true);
            }
            var sent = files.Count - remaining.Length;
            if (remaining.Length > 0 || skipped.Count > 0)
                ShowDropResult($"Sent {sent} of {selected.Length} to {peer.Name}", failed.OfType<string>().Concat(skipped));
            else Toast.MakeText(this, $"Sent {sent} {(sent == 1 ? "file" : "files")} to {peer.Name}", ToastLength.Long)!.Show();
        }, "Sending files…");
    }
}
