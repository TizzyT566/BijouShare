using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Graphics;
using Icons = BijouShare.Mobile.Resource.Drawable;
using Android.OS;
using Android.Text;
using Android.Views;
using Android.Widget;
using BijouShare.Client;

namespace BijouShare.Mobile;

[Activity(MainLauncher = true, Exported = true, LaunchMode = LaunchMode.SingleTop,
    ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.ScreenSize | ConfigChanges.KeyboardHidden)]
[IntentFilter([Intent.ActionView], Categories = [Intent.CategoryDefault, Intent.CategoryBrowsable], DataScheme = "wad")]
[IntentFilter([Intent.ActionSend, Intent.ActionSendMultiple], Categories = [Intent.CategoryDefault],
    DataMimeType = "*/*", Label = "BijouShare Data Drop")]
public sealed partial class MainActivity : Activity, View.IOnApplyWindowInsetsListener
{
    private enum Tab { Overview, Drives, Services, VPN, Device, Sharing }
    private static readonly Color White = Color.Rgb(244, 244, 246), Muted = Color.Rgb(177, 177, 184),
        Edge = Color.Rgb(56, 56, 61), Dark = Color.Rgb(17, 17, 19);
    private const int Fill = ViewGroup.LayoutParams.MatchParent, Fit = ViewGroup.LayoutParams.WrapContent;
    private const int PickUpload = 1, PickDownload = 2, ApproveVpn = 3;
    private readonly CancellationTokenSource lifetime = new();
    private readonly Dictionary<Tab, (LinearLayout Target, ImageView Icon, TextView Label)> tabs = [];
    private LinearLayout content = null!, navigation = null!;
    private ScrollView scroll = null!;
    private Button refresh = null!;
    private TextView workStatus = null!;
    private ProgressBar progress = null!;
    private Tab tab;
    private string? incoming;
    private bool busy, foreground, ready;
    private bool checking, checkAgain;
    private NetworkWatch? network;
    private long previousNetwork, pausedAt, lastCheck;
    private CancellationTokenSource? ticker;
    private Document? folder;
    private VpnSetting? pendingVpn;
    private Document? pendingUpload;
    private Item? pendingDownload;
    private Action? onTick;
    private int page;

    private void Guard(Action action)
    {
        try { action(); }
        catch (Exception ex) { Fail(ex); }
    }

    private void Fail(Exception ex)
    {
        if (IsFinishing || IsDestroyed) return;
        new AlertDialog.Builder(this)!.SetTitle("BijouShare")!.SetMessage(DirectoryClient.Describe(ex))!
            .SetPositiveButton("OK", (_, _) => { })!.Show();
    }

    private void Confirm(string title, string message, string button, Action apply)
    {
        new AlertDialog.Builder(this)!.SetTitle(title)!.SetMessage(message)!
            .SetNegativeButton("Cancel", (_, _) => { })!.SetPositiveButton(button, (_, _) => Guard(apply))!.Show();
    }

    private EditText Input(string hint, bool number = false)
    {
        var input = new EditText(this)
        {
            Hint = hint, TextSize = 16, Background = Tile(Dark, 11, true),
            ImportantForAutofill = ImportantForAutofill.No,
            InputType = number ? InputTypes.ClassNumber : InputTypes.ClassText | InputTypes.TextFlagNoSuggestions
        };
        input.SetPadding(Dp(14), Dp(11), Dp(14), Dp(11));
        input.SetMinimumHeight(Dp(50));
        input.SetTextColor(White);
        input.SetHintTextColor(Secondary);
        input.SetSingleLine(true);
        return input;
    }

    private void Ask(string title, string value, string hint, Action<string> apply, bool number = false,
        string? message = null, string submit = "Save")
    {
        var holder = Stack();
        holder.SetPadding(Dp(22), Dp(12), Dp(22), Dp(6));
        var input = Input(hint, number);
        input.Text = value;
        input.SelectAll();
        holder.AddView(input, Fill, Fit);
        var dialog = new AlertDialog.Builder(this)!.SetTitle(title)!.SetView(holder)!
            .SetNegativeButton("Cancel", (_, _) => { })!.SetPositiveButton(submit, (_, _) => { })!;
        if (message != null) dialog.SetMessage(message);
        var shown = dialog.Show()!;
        var positive = shown.GetButton((int)DialogButtonType.Positive)!;
        positive.Background = new Android.Graphics.Drawables.InsetDrawable(Touch(White, 10), 0, Dp(5), 0, Dp(5));
        positive.SetTextColor(Dark);
        positive.Click += (_, _) =>
        {
            try { apply(input.Text?.Trim() ?? ""); shown.Dismiss(); }
            catch (Exception ex) { input.Error = DirectoryClient.Describe(ex); }
        };
    }

    private void UpdateRefresh(string status = "Refresh")
    {
        bool working = busy || checking && folder == null;
        if (!busy && working) status = "Checking servers";
        refresh.Enabled = !working;
        refresh.Text = Compact ? "" : status;
        refresh.ContentDescription = refresh.TooltipText = status;
        progress.ContentDescription = status;
        refresh.Visibility = Phone.Client.Configured && !working ? ViewStates.Visible : ViewStates.Gone;
        progress.Visibility = working ? ViewStates.Visible : ViewStates.Gone;
        workStatus.Text = status;
        workStatus.Visibility = working && busy && !Compact ? ViewStates.Visible : ViewStates.Gone;
    }

    private async void Work(Func<CancellationToken, Task> work, Action? finished = null, string status = "Working…")
    {
        if (busy) { Toast.MakeText(this, "Another operation is in progress.", ToastLength.Short)!.Show(); return; }
        busy = true;
        UpdateRefresh(status);
        try
        {
            await Task.Run(() => work(lifetime.Token), lifetime.Token);
            if (!lifetime.IsCancellationRequested) finished?.Invoke();
        }
        catch (Exception e) { if (!lifetime.IsCancellationRequested) Fail(e); }
        finally
        {
            busy = false;
            if (!lifetime.IsCancellationRequested)
            {
                UpdateRefresh();
                if (foreground) ShowInvite();
            }
        }
    }

    protected override void OnCreate(Bundle? state)
    {
        base.OnCreate(state);
        var root = Stack();
        root.SetOnApplyWindowInsetsListener(this);
        var header = Stack(root, true);
        header.SetPadding(Dp(18), Dp(4), Dp(8), Dp(4));
        Icon(header, Icons.diamond, 28, 9);
        Label(header, "BijouShare", 20, true);
        var package = PackageManager!.GetPackageInfo(PackageName!, 0)!;
        Label(header, $"v{package.VersionName}", 13, flex: true).SetPadding(Dp(8), Dp(5), 0, 0);
        refresh = ActionButton(header, "Refresh", Reload, icon: Icons.bs_refresh);
        refresh.SetTextColor(Muted);
        workStatus = Label(header, "", 13);
        progress = new ProgressBar(this) { Visibility = ViewStates.Gone };
        int inset = Dp(13);
        progress.SetPadding(inset, inset, inset, inset);
        header.AddView(progress, Dp(48), Dp(48));
        Divider(root, 0);
        scroll = new ScrollView(this) { FillViewport = true };
        root.AddView(scroll, new LinearLayout.LayoutParams(Fill, 0, 1));
        content = Stack();
        content.SetPadding(Dp(16), Dp(14), Dp(16), Dp(26));
        scroll.AddView(content, Fill, Fit);
        BuildFileList(root);
        BuildNavigation(root);
        SetContentView(root);
        Guard(() =>
        {
            if (state == null) Capture(Intent);
            if (state != null && Phone.Client.Configured)
            {
                if (Enum.TryParse<Tab>(state.GetString("tab"), out var saved)) tab = saved;
                if (Guid.TryParse(state.GetString("hosting"), out var siteId)) pendingHost = siteId;
                if (state.GetStringArray("send") is { } files)
                    outgoing = files.Select(s => Android.Net.Uri.Parse(s)!).ToArray();
                if (tab == Tab.Drives && state.GetString("folder") is { } path)
                {
                    var document = Document.Parse(path);
                    if (Phone.Client.Current.Servers.Any(s => s.Id == document.Site && s.Drive == document.Drive))
                        folder = document;
                }
                if (state.GetString("vpnSite") is { } site && state.GetString("vpnId") is { } vpn &&
                    state.GetString("vpnName") is { } name && state.GetString("vpnSubnet") is { } subnet)
                    pendingVpn = new(Guid.Parse(site), Guid.Parse(vpn), name, subnet);
            }
            if (state?.GetString("upload") is { } up) pendingUpload = Document.Parse(up);
            if (state?.GetString("download") is { } down)
                pendingDownload = new Item(Document.Parse(down), "", false, 0, 0, 0);
            Render();
            ready = true;
        });
    }

    protected override void OnSaveInstanceState(Bundle state)
    {
        base.OnSaveInstanceState(state);
        state.PutString("tab", tab.ToString());
        if (pendingHost != Guid.Empty) state.PutString("hosting", pendingHost.ToString());
        if (outgoing.Length != 0) state.PutStringArray("send", outgoing.Select(u => u.ToString()!).ToArray());
        if (folder is { } current) state.PutString("folder", current.ToString());
        if (pendingVpn is { } vpn)
        {
            state.PutString("vpnSite", vpn.Site.ToString());
            state.PutString("vpnId", vpn.Id.ToString());
            state.PutString("vpnName", vpn.Name);
            state.PutString("vpnSubnet", vpn.Subnet);
        }
        if (pendingUpload is { } up) state.PutString("upload", up.ToString());
        if (pendingDownload is { } down) state.PutString("download", down.Doc.ToString());
    }

    protected override void OnNewIntent(Intent? intent)
    {
        base.OnNewIntent(intent);
        Guard(() => Capture(intent));
        if (foreground) ShowInvite();
    }

    private void Capture(Intent? intent)
    {
        if (intent != null && CaptureShare(intent)) return;
        if (intent?.Action == Intent.ActionView && intent.DataString is { Length: <= 2048 } link)
        {
            incoming = link;
            intent.SetData(null);
        }
    }

    protected override void OnResume()
    {
        base.OnResume();
        foreground = true;
        DataDrops.Changed += SharingChanged;
        if (Phone.Updates is { } updates) updates.Changed += UpdateChanged;
        Guard(() =>
        {
            if (!ready || !Phone.Client.Configured) return;
            if (lastCheck == 0) Phone.CheckUpdates();
            WatchNetwork();
            var now = SystemClock.ElapsedRealtime();
            var wake = pausedAt != 0 && (now - pausedAt >= 60_000 || previousNetwork != network?.NetworkId);
            Services.Apply(this);
            UpdateTicker();
            if (wake) Phone.Client.PrepareAfterWake();
            if (!busy) UpdateRefresh();
            if (incoming != null) ShowInvite();
            if (folder == null && (wake || checkAgain || lastCheck == 0 || now - lastCheck >= 15_000))
            {
                if (!checking || wake) CheckServers();
            }
            else if (folder == null && !busy) Render(true);
        });
    }

    protected override void OnPause()
    {
        foreground = false;
        DataDrops.Changed -= SharingChanged;
        if (Phone.Updates is { } updates) updates.Changed -= UpdateChanged;
        pausedAt = SystemClock.ElapsedRealtime();
        previousNetwork = network?.NetworkId ?? 0;
        network?.Dispose();
        network = null;
        UpdateTicker();
        base.OnPause();
    }

    protected override void OnDestroy()
    {
        lifetime.Cancel();
        base.OnDestroy();
    }

    private void WatchNetwork()
    {
        network ??= new NetworkWatch(this, () => Guard(() =>
        {
            if (!foreground || network == null) return;
            Phone.Client.PrepareAfterWake();
            if (network.Available) CheckServers();
            else if (folder == null) Render(true);
        }));
    }

    private async void UpdateTicker()
    {
        if (!foreground || onTick == null)
        {
            ticker?.Cancel();
            ticker = null;
            return;
        }
        if (ticker != null) return;
        using var active = ticker = new CancellationTokenSource();
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        try
        {
            while (await timer.WaitForNextTickAsync(active.Token))
                if (foreground && !active.IsCancellationRequested) onTick?.Invoke();
        }
        catch (System.OperationCanceledException) when (active.IsCancellationRequested) { }
        catch (Exception ex) { Fail(ex); }
        finally { if (ticker == active) ticker = null; }
    }

#pragma warning disable CS0618, CA1422 // Classic windows and Activity results are supported back to Android 10.
    public WindowInsets OnApplyWindowInsets(View? v, WindowInsets? insets)
    {
        v?.SetPadding(insets!.SystemWindowInsetLeft, insets.SystemWindowInsetTop, insets.SystemWindowInsetRight, insets.SystemWindowInsetBottom);
        return insets!;
    }

    public override void OnBackPressed()
    {
        if (folder is { } current)
        {
            folder = current.Parent is { Site: not null } parent ? parent : null;
            Render();
        }
        else if (tab != Tab.Overview) Navigate(Tab.Overview);
        else base.OnBackPressed();
    }

    private void Launch(Intent intent, int code) => StartActivityForResult(intent, code);
    protected override void OnActivityResult(int requestCode, Result resultCode, Intent? data)
    {
        base.OnActivityResult(requestCode, resultCode, data);
        try
        {
            if (resultCode != Result.Ok) return;
            if (data != null && HandleSelection(requestCode, data)) return;
            if (requestCode == ApproveVpn && pendingVpn is { } vpn) Join(vpn);
            if (data?.Data is not { Scheme: "content" } uri) return;
            if (requestCode == PickUpload && pendingUpload is { } up) Upload(up, uri);
            if (requestCode == PickDownload && pendingDownload is { } down) Download(down, uri);
        }
        catch (Exception e) { Fail(e); }
        finally { pendingVpn = null; pendingUpload = null; pendingDownload = null; pendingHost = Guid.Empty; }
    }
#pragma warning restore CS0618, CA1422

    private void Reload()
    {
        if (tab == Tab.Sharing) DataDrops.Discover();
        if (folder != null) { Render(true); return; }
        CheckServers();
    }

    // A slow server shouldn't block browsing, accepting an invite or using other
    // servers. Batch partial results to avoid rebuilding the view per reply.
    private async void CheckServers()
    {
        if (checking) { checkAgain = true; return; }
        checkAgain = false;
        if (Phone.Client.Current.Servers.Length == 0) return;
        checking = true;
        if (!busy) UpdateRefresh();
        int pending = 0;
        void Progress()
        {
            if (Interlocked.Exchange(ref pending, 1) == 0)
                content.PostDelayed(() =>
                {
                    if (Interlocked.Exchange(ref pending, 0) == 1 && foreground && folder == null && tab != Tab.Device)
                        Guard(() => Render(true));
                }, 250);
        }
        try
        {
            await Task.Run(() => Phone.Client.RefreshAsync(lifetime.Token, Progress), lifetime.Token);
            lastCheck = SystemClock.ElapsedRealtime();
            Phone.CheckUpdates();
        }
        catch (Exception ex) { if (!lifetime.IsCancellationRequested) Fail(ex); }
        finally
        {
            Interlocked.Exchange(ref pending, 0);
            checking = false;
            if (foreground && !lifetime.IsCancellationRequested)
            {
                if (!busy) UpdateRefresh();
                if (folder == null) Guard(() => Render(true));
                if (checkAgain) CheckServers();
            }
        }
    }

    private void Navigate(Tab destination, Document? directory = null)
    {
        bool firstCheck = tab == Tab.Device && destination != Tab.Device && lastCheck == 0 && !checking;
        tab = destination;
        folder = directory;
        Render();
        if (firstCheck) CheckServers();
    }

    private void Render(bool keep = false)
    {
        var browsing = tab == Tab.Drives && folder != null;
        var y = keep && !browsing ? scroll.ScrollY : 0;
        scroll.Visibility = browsing ? ViewStates.Gone : ViewStates.Visible;
        fileList.Visibility = browsing ? ViewStates.Visible : ViewStates.Gone;
        if (!browsing && fileList.Adapter != null) fileList.Adapter = null;
        StopBrowsing();
        fileHeader.RemoveAllViews();
        content.RemoveAllViews();
        onTick = null;
        page++;
        scroll.ScrollTo(0, 0);
        if (!busy) UpdateRefresh();
        if (!Phone.Client.Configured)
        {
            navigation.Visibility = ViewStates.Gone;
            Heading("Welcome to BijouShare");
            Label(content, "Access shared files, printers and private networks.");
            var card = Card();
            Label(card, "Name this device", 18, true);
            Label(card, "Server owners will see this name when you request access.");
            var input = Input("Device name");
            card.AddView(input, new LinearLayout.LayoutParams(Fill, Fit) { TopMargin = Dp(12), BottomMargin = Dp(7) });
            ActionButton(card, "Set up device", () =>
            {
                var name = input.Text?.Trim() ?? "";
                DirectoryClient.CheckName(name);
                Work(_ => { Phone.Client.Initialize(name); return Task.CompletedTask; }, () =>
                {
                    if (foreground) WatchNetwork();
                    Render();
                });
            }, true, true);
            return;
        }
        navigation.Visibility = ViewStates.Visible;
        SelectTab();
        var data = Phone.Client.Current;
        switch (tab)
        {
            case Tab.Overview: Overview(data); break;
            case Tab.Drives when folder is { } dir: Browse(dir, page, keep); break;
            case Tab.Drives: Drives(data); break;
            case Tab.Services: ListServices(data); break;
            case Tab.VPN: Networks(data); break;
            case Tab.Device: Account(data); break;
            case Tab.Sharing: Sharing(data); break;
        }
        UpdateTicker();
        int rendered = page;
        if (y > 0) scroll.Post(() => { if (rendered == page) scroll.ScrollTo(0, y); });
    }

    private void ShowInvite()
    {
        if (!ready || incoming == null || busy || !Phone.Client.Configured) return;
        var link = incoming;
        incoming = null;
        Guard(() => ChooseDrive(WadUri.Parse(link)));
    }

    private void ChooseDrive(WadUri link)
    {
        var drives = Phone.Client.Current.Drives;
        if (drives.Length == 0) { NewDrive(d => Review(d, link)); return; }
        if (drives.Length == 1) { Review(drives[0], link); return; }
        new AlertDialog.Builder(this)!.SetTitle("Choose a drive")!
            .SetItems(drives.Select(d => d.Name).ToArray(), (_, e) => Guard(() => Review(drives[e.Which], link)))!
            .SetNegativeButton("Cancel", (_, _) => { })!.Show();
    }

    private void ConnectServer(Drive? drive = null) =>
        Ask("Server or invitation link", "", "wad://host:port/fingerprint#invite", value =>
        {
            var link = WadUri.Parse(value);
            if (drive == null) ChooseDrive(link);
            else Review(drive, link);
        }, submit: "Review");

    private void Review(Drive drive, WadUri link)
    {
        Confirm("Connect to " + link.Host + "?", $"Drive   {drive.Name}\nPort   {link.Port}\n\nConfirm this fingerprint with the server owner.\n\n{link.TrustedServerId}",
            "Connect", () =>
            {
                Phone.Client.Connect(drive.Id, link);
                Services.Apply(this);
                Navigate(Tab.Drives);
                Reload();
            });
    }

    private void NewDrive(Action<Drive>? after = null) => Ask("New drive", "", "Drive name", name =>
    {
        var drive = new Drive(Guid.NewGuid(), name);
        Phone.Client.SaveDrive(drive.Id, name);
        Navigate(Tab.Drives);
        after?.Invoke(drive);
    }, submit: "Add drive");

    private void Drives(Profile data)
    {
        var row = Heading("Your drives");
        ActionButton(row, Compact ? "Drive" : "Add drive", () => NewDrive(), true, icon: Icons.bs_plus);
        if (data.Drives.Length == 0)
        {
            Empty(Icons.drives, "No drives yet", "Add a drive, then connect a server using its wad:// link.");
            Hint("Your drives also appear in the Android file picker.");
        }
        foreach (var drive in data.Drives)
        {
            var locations = Phone.Client.Locations(drive.Id, includePending: true);
            int servers = locations.Count(l => l.Device == null), devices = locations.Length - servers;
            var card = Card(vertical: 7);
            var title = Stack(card, true);
            title.SetPadding(0, Dp(3), 0, 0);
            Icon(title, Icons.drives, 40, 12, true);
            var name = Expand(title);
            Label(name, drive.Name, 18, true);
            var summary = servers switch { 0 => "No servers", 1 => "1 server", _ => $"{servers} servers" };
            if (devices > 0) summary += devices == 1 ? "  ·  1 device" : $"  ·  {devices} devices";
            Label(name, summary, 13);
            IconAction(title, Icons.bs_edit, "Rename " + drive.Name, () => Ask("Rename drive", drive.Name, "Drive name", value =>
            {
                Phone.Client.SaveDrive(drive.Id, value);
                Render();
            }));
            if (servers == 0)
                IconAction(title, Icons.bs_remove, "Remove " + drive.Name, () => Confirm("Remove drive?",
                    $"Remove {drive.Name} from the Android file picker?", "Remove", () =>
                    {
                        Phone.Client.Change(p => p with { Drives = p.Drives.Where(d => d.Id != drive.Id).ToArray() });
                        Render();
                    }));
            foreach (var location in locations)
            {
                var site = location.Site;
                Divider(card, 8);
                var state = Phone.Client.Catalogs.GetValueOrDefault(site.Id);
                var line = Stack(card, true);
                var open = Expand(line, true);
                Icon(open, location.Device == null ? Icons.bs_server : Icons.device, 21, 11, tint: Muted);
                var info = Expand(open);
                Label(info, location.Name, 15, true);
                if (location.Device != null)
                {
                    Label(info, location.Name == location.Device.FolderName ? $"Read only  ·  via {site.Folder}" : "Read only", 13);
                    Icon(open, Icons.bs_next, 17, tint: Muted);
                    Tappable(open, $"Open device {location.Device.FolderName} via {site.Folder}", () => Navigate(Tab.Drives, location.Document));
                    IconAction(line, Icons.bs_info, "Device info for " + location.Name, () => PublishedDetails(location));
                    continue;
                }
                if (site.Name != null) Label(info, site.Location, 13);
                var meta = Stack(info, true);
                meta.SetPadding(0, Dp(3), 0, 0);
                if (network?.Available == false) Label(meta, "Offline", 13, flex: true);
                else if (state is { Failure: null })
                {
                    Icon(meta, Icons.bs_check, 15, 4);
                    Label(meta, state.Route, 12, true);
                    Label(meta, $"   ·   {state.Milliseconds:N0} ms", 12, flex: true);
                }
                else Label(meta, state?.Failure ?? "Connecting…", 13, flex: true);
                Icon(open, Icons.bs_next, 17, tint: Muted);
                var status = network?.Available == false ? "Offline" : state?.Failure ?? state?.Route ?? "Connecting";
                Tappable(open, $"Open {location.Name}. {site.Location}. {status}",
                    () => Navigate(Tab.Drives, location.Document));
                IconAction(line, Icons.bs_info, "Server info for " + location.Name, () => ServerDetails(site));
            }
            Divider(card, 4);
            var link = Stack(card, true);
            link.SetMinimumHeight(Dp(48));
            link.SetGravity(GravityFlags.Center);
            Icon(link, Icons.bs_plus, 18, 6);
            Label(link, "Connect server", 14, true);
            Tappable(link, "Connect server to " + drive.Name, () => ConnectServer(drive));
        }
    }

    private void PublishedDetails(DriveLocation location)
    {
        var body = Stack();
        body.SetPadding(Dp(22), Dp(12), Dp(22), Dp(6));
        Label(body, $"Read-only files shared through {location.Site.Folder}.");
        Fingerprint(body, "Device fingerprint", location.Device!.Fingerprint);
        Fingerprint(body, "Server fingerprint", location.Site.Pin);
        var viewport = new ScrollView(this);
        viewport.AddView(body, Fill, Fit);
        new AlertDialog.Builder(this)!.SetTitle(location.Device.FolderName)!.SetView(viewport)!
            .SetPositiveButton("Done", (_, _) => { })!.Show();
    }

    private void ServerDetails(Site site)
    {
        var server = site.Name == null ? site.Location : site.Folder;
        var body = Stack();
        body.SetPadding(Dp(22), Dp(12), Dp(22), Dp(6));
        if (site.Name != null) Label(body, site.Location);
        if (network?.Available == false) Label(body, "Offline");
        else if (Phone.Client.Catalogs.GetValueOrDefault(site.Id) is { } catalog)
            Label(body, catalog.Failure ?? $"{catalog.Route}  ·  {catalog.Milliseconds:N0} ms");
        Fingerprint(body, "Pinned fingerprint", site.Pin);
        var viewport = new ScrollView(this);
        viewport.AddView(body, Fill, Fit);
        new AlertDialog.Builder(this)!.SetTitle(server)!.SetView(viewport)!
            .SetNeutralButton("Disconnect", (_, _) => Confirm($"Disconnect {server}?",
                "This removes the server and its saved network services and VPNs from this device.", "Disconnect", () =>
                {
                    var removed = Phone.Client.Current.Hosted.Where(h => h.Site == site.Id).ToArray();
                    Phone.Client.Disconnect(site.Id);
                    foreach (var file in removed) DocumentStorage.ReleaseUnused(file.Uri);
                    Services.Apply(this);
                    Render(true);
                }))!
            .SetPositiveButton("Done", (_, _) => { })!.Show();
    }
}
