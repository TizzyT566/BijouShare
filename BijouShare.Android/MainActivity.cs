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
    private enum Tab { Overview, Drives, Services, VPN, Device, Sharing, Receiving, Hosted, Updates }
    private const int Fill = ViewGroup.LayoutParams.MatchParent, Fit = ViewGroup.LayoutParams.WrapContent;
    private const int PickUpload = 1, PickDownload = 2, ApproveVpn = 3;
    private readonly CancellationTokenSource lifetime = new();
    private readonly Dictionary<Tab, (LinearLayout Target, ImageView Icon, TextView Label)> tabs = [];
    private LinearLayout content = null!, navigation = null!;
    private ScrollView scroll = null!;
    private ImageButton refresh = null!;
    private TextView workStatus = null!;
    private ProgressBar progress = null!;
    private Tab tab, sharingOrigin;
    private bool hostedFromDevice;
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
    private int page, navigationId;
    private int layoutWidth;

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
        input.SetHintTextColor(Muted);
        input.FocusChange += (_, e) =>
        {
            var background = Tile(Dark, 11, true);
            if (e.HasFocus) background.SetStroke(Dp(1), Blue);
            input.Background = background;
        };
        input.SetSingleLine(true);
        return input;
    }

    private void Ask(string title, string value, string hint, Action<string> apply, bool number = false,
        string? message = null, string submit = "Save")
    {
        var holder = Stack();
        if (message != null)
            Label(holder, message, 14).SetPadding(0, 0, 0, Dp(12));
        var input = Input(hint, number);
        input.Text = value;
        input.SelectAll();
        holder.AddView(input, Fill, Fit);
        var dialog = new AlertDialog.Builder(this)!.SetTitle(title)!.SetView(DialogContent(holder))!
            .SetNegativeButton("Cancel", (_, _) => { })!.SetPositiveButton(submit, (_, _) => { })!;
        var shown = dialog.Show()!;
        var positive = HighlightAction(shown);
        positive.Click += (_, _) =>
        {
            try { apply(input.Text?.Trim() ?? ""); shown.Dismiss(); }
            catch (Exception ex) { input.Error = DirectoryClient.Describe(ex); }
        };
        input.ImeOptions = Android.Views.InputMethods.ImeAction.Done;
        input.EditorAction += (_, e) =>
        {
            if (e.ActionId != Android.Views.InputMethods.ImeAction.Done) return;
            e.Handled = true;
            positive.PerformClick();
        };
    }

    private Button HighlightAction(AlertDialog dialog)
    {
        var button = dialog.GetButton((int)DialogButtonType.Positive)!;
        button.Background = new Android.Graphics.Drawables.InsetDrawable(Touch(Blue, 10), 0, Dp(5), 0, Dp(5));
        button.SetTextColor(Dark);
        return button;
    }

    private void UpdateRefresh(string status = "Refresh")
    {
        bool working = busy || checking && folder == null;
        if (!busy && working) status = "Checking servers";
        refresh.Enabled = !working;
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
            if (!lifetime.IsCancellationRequested && !IsFinishing && !IsDestroyed) finished?.Invoke();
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
        root.SetBackgroundColor(Shell);
        root.SetOnApplyWindowInsetsListener(this);
        var header = Stack(root, true);
        header.SetPadding(Dp(14), Dp(3), Dp(6), Dp(3));
        Icon(header, Icons.diamond, 30, 6);
        var brand = Expand(header, true);
        var title = Label(brand, "BijouShare", 18, true);
        var package = PackageManager!.GetPackageInfo(PackageName!, 0)!;
        var version = Label(brand, $"v{package.VersionName}", 12);
        foreach (var text in new[] { title, version })
        {
            text.SetMaxLines(1);
            text.Ellipsize = TextUtils.TruncateAt.End;
        }
        void LayoutBrand()
        {
            brand.Orientation = Narrow ? Android.Widget.Orientation.Vertical : Android.Widget.Orientation.Horizontal;
            brand.SetGravity(GravityFlags.CenterVertical);
            version.SetPadding(Narrow ? 0 : Dp(8), Narrow ? 0 : Dp(4), 0, 0);
        }
        LayoutBrand();
        brand.LayoutChange += (_, e) =>
        {
            if (e.Right - e.Left != e.OldRight - e.OldLeft) LayoutBrand();
        };
        refresh = IconAction(header, Icons.bs_refresh, "Refresh", Reload);
        workStatus = Label(header, "", 13);
        progress = new ProgressBar(this) { Visibility = ViewStates.Gone };
        int inset = Dp(13);
        progress.SetPadding(inset, inset, inset, inset);
        header.AddView(progress, Dp(48), Dp(48));
        Divider(root, 0);
        scroll = new ScrollView(this) { FillViewport = true };
        scroll.SetBackgroundColor(Dark);
        root.AddView(scroll, new LinearLayout.LayoutParams(Fill, 0, 1));
        content = Stack();
        content.SetPadding(Dp(16), Dp(11), Dp(16), Dp(22));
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
                sharingOrigin = state.GetBoolean("sharingFromDevice") ? Tab.Device : Tab.Overview;
                hostedFromDevice = state.GetBoolean("hostedFromDevice");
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

    public override void OnConfigurationChanged(Android.Content.Res.Configuration newConfig)
    {
        base.OnConfigurationChanged(newConfig);
        if (!ready || !Phone.Client.Configured) return;
        if ((layoutWidth < 300) != Narrow || (layoutWidth < 355) != Compact)
            Guard(() => Render(true));
    }

    protected override void OnSaveInstanceState(Bundle state)
    {
        base.OnSaveInstanceState(state);
        state.PutString("tab", tab.ToString());
        state.PutBoolean("sharingFromDevice", sharingOrigin == Tab.Device);
        state.PutBoolean("hostedFromDevice", hostedFromDevice);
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
            if (folder != null && wake && !busy && network?.Available != false)
                Render(true);
            else if (folder == null && (wake || checkAgain || lastCheck == 0 || now - lastCheck >= 15_000))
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
            if (network.Available)
            {
                CheckServers();
                if (folder != null && !busy) Render(true);
            }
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
        else if (tab is Tab.Sharing or Tab.Receiving or Tab.Hosted or Tab.Updates) BackFromDetails();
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
        finally
        {
            // A result belongs to one picker. Other pending work may have been
            // restored by Android, or started from a new sharesheet intent.
            switch (requestCode)
            {
                case ApproveVpn: pendingVpn = null; break;
                case PickUpload: pendingUpload = null; break;
                case PickDownload: pendingDownload = null; break;
                case PickDropFiles: pendingRecipient = null; break;
                case PickSharedFile or PickSharedTree: pendingHost = Guid.Empty; break;
            }
        }
    }
#pragma warning restore CS0618, CA1422

    private void Reload()
    {
        if (tab is Tab.Sharing or Tab.Receiving or Tab.Hosted) DataDrops.Discover();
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
                    if (Interlocked.Exchange(ref pending, 0) == 1 && foreground && folder == null &&
                        tab is not (Tab.Device or Tab.Updates or Tab.Receiving))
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

    private Tab ActiveTabForPage() => tab switch
    {
        Tab.Updates => Tab.Device,
        Tab.Hosted when hostedFromDevice => Tab.Device,
        Tab.Sharing or Tab.Receiving or Tab.Hosted => sharingOrigin,
        _ => tab
    };

    private void BackFromDetails() => Navigate(tab switch
    {
        Tab.Updates => Tab.Device,
        Tab.Hosted when hostedFromDevice => Tab.Device,
        Tab.Receiving or Tab.Hosted => Tab.Sharing,
        _ => sharingOrigin
    });

    private void Navigate(Tab destination, Document? directory = null)
    {
        navigationId++;
        if (destination == Tab.Sharing && tab is Tab.Device or Tab.Overview) sharingOrigin = tab;
        if (destination == Tab.Hosted) hostedFromDevice = tab == Tab.Device;
        bool firstCheck = tab == Tab.Device && destination != Tab.Device && lastCheck == 0 && !checking;
        tab = destination;
        folder = directory;
        Render();
        if (firstCheck) CheckServers();
    }

    private void Render(bool keep = false)
    {
        layoutWidth = TextWidth;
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
            var welcome = Stack(content);
            welcome.SetGravity(GravityFlags.CenterHorizontal);
            welcome.SetPadding(Dp(10), Dp(34), Dp(10), Dp(12));
            var mark = Icon(welcome, Icons.diamond, 126);
            mark.Background = Tile(Wash(Blue, 25), 63);
            mark.SetScaleType(ImageView.ScaleType.FitCenter);
            mark.SetPadding(Dp(26), Dp(26), Dp(26), Dp(26));
            var title = Label(welcome, "Welcome to BijouShare", 25, true);
            title.Gravity = GravityFlags.Center;
            title.SetPadding(0, Dp(22), 0, Dp(9));
            Label(welcome, "Connect to shared drives, printers and private networks from this device.").Gravity = GravityFlags.Center;
            var card = Card(vertical: 15);
            Label(card, "Device name", 14, true);
            var input = Input("Name your phone or tablet");
            card.AddView(input, new LinearLayout.LayoutParams(Fill, Fit) { TopMargin = Dp(12), BottomMargin = Dp(7) });
            Label(card, "Server owners see this name when you request access. You can change it later.", 13);
            ActionButton(content, "Set up device", () =>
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
            case Tab.Receiving: ReceiveSettings(data); break;
            case Tab.Hosted: HostedSettings(data, DataDrops.Servers(data).ToArray()); break;
            case Tab.Updates: UpdateSettings(data); break;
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
        Choose("Choose a drive", drives.Select(d => d.Name).ToArray(), i => Review(drives[i], link));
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
        var body = Stack();
        Entry(body, Icons.drives, drive.Name, "Drive on this device");
        Entry(body, Icons.bs_server, link.Host, $"Port {link.Port}");
        Divider(body, 1);
        Fingerprint(body, "Server fingerprint", link.TrustedServerId);
        Label(body, "Check that the fingerprint matches the one from the server owner.", 13)
            .SetPadding(0, Dp(10), 0, Dp(6));
        ReviewDetails("Connect server", body, "Connect", () =>
        {
            Phone.Client.Connect(drive.Id, link);
            Services.Apply(this);
            Navigate(Tab.Drives);
            Reload();
        });
    }

    private void ReviewDetails(string title, LinearLayout body, string action, Action apply)
    {
        var dialog = new AlertDialog.Builder(this)!.SetTitle(title)!.SetView(DialogContent(body))!
            .SetNegativeButton("Cancel", (_, _) => { })!.SetPositiveButton(action, (_, _) => Guard(apply))!.Show()!;
        HighlightAction(dialog);
    }

    private void NewDrive(Action<Drive>? after = null) => Ask("Add drive", "", "Drive name", name =>
    {
        var drive = new Drive(Guid.NewGuid(), name);
        Phone.Client.SaveDrive(drive.Id, name);
        Navigate(Tab.Drives);
        after?.Invoke(drive);
    }, message: "A drive groups servers in the Android file picker. You can connect more servers later.", submit: "Add drive");

    private void Drives(Profile data)
    {
        var row = Heading("Drives");
        ActionButton(row, Compact ? "Drive" : "Add drive", () => NewDrive(), true, icon: Icons.bs_plus);
        if (data.Drives.Length == 0)
        {
            Empty(Icons.drives, "No drives yet", "Add a drive, then connect a server using its wad:// link.");
        }
        foreach (var drive in data.Drives)
        {
            var locations = Phone.Client.Locations(drive.Id, includePending: true);
            int servers = locations.Count(l => l.Device == null), devices = locations.Length - servers;
            var card = Card(vertical: 4);
            var title = Stack(card, true);
            title.SetPadding(0, Dp(3), 0, 0);
            Icon(title, Icons.drives, 40, 12, true);
            var name = Expand(title);
            Label(name, drive.Name, 17, true);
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
                Icon(open, location.Device == null ? Icons.bs_server : Icons.device, 35, 11, true,
                    location.Device == null ? Blue : Violet);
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
                    Icon(meta, Icons.bs_check, 15, 4, tint: Mint);
                    Label(meta, $"{state.Route}  ·  {state.Milliseconds:N0} ms", 12, true, true).SetTextColor(Mint);
                }
                else Label(meta, state?.Failure ?? "Connecting…", 13, flex: true).SetTextColor(Amber);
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
            Icon(link, Icons.bs_plus, 18, 6, tint: Blue);
            Label(link, "Connect server", 14, true).SetTextColor(Blue);
            Tappable(link, "Connect server to " + drive.Name, () => ConnectServer(drive));
        }
        Hint("Your drives also appear in the Android file picker.", Icons.bs_folder);
    }

    private void PublishedDetails(DriveLocation location)
    {
        var body = Stack();
        Label(body, location.Device!.FolderName, 16, true);
        Label(body, $"Read-only files shared through {location.Site.Folder}.");
        Fingerprint(body, "Device fingerprint", location.Device.Fingerprint);
        Fingerprint(body, "Server fingerprint", location.Site.Pin);
        new AlertDialog.Builder(this)!.SetTitle("Device details")!.SetView(DialogContent(body))!
            .SetPositiveButton("Done", (_, _) => { })!.Show();
    }

    private static string DisconnectMessage(Site site)
    {
        var profile = Phone.Client.Current;
        var message = "This removes the server from this drive.";
        if (profile.Listeners.Any(l => l.Site == site.Id) || profile.Networks.Any(n => n.Site == site.Id))
            message += " Saved network services and VPNs for this connection will be removed.";
        if (profile.Hosted.Any(h => h.Site == site.Id))
            message += " Items published through this connection will stop being shared. Your local files stay on this device.";
        if (profile.TrustedSenders.Any(t => t.Server == site.Pin) && !profile.Servers.Any(s => s.Id != site.Id && s.Pin == site.Pin))
            message += " This device will forget trusted Data Drop senders for this server.";
        return message;
    }

    private void ServerDetails(Site site)
    {
        var server = site.Name == null ? site.Location : site.Folder;
        var body = Stack();
        Label(body, server, 16, true);
        var drive = Phone.Client.Current.Drives.First(d => d.Id == site.Drive);
        Entry(body, Icons.drives, drive.Name, "Drive on this device");
        var (_, address) = Entry(body, Icons.bs_server, site.Location, "");
        if (network?.Available == false) Label(address, "Offline").SetTextColor(Amber);
        else if (Phone.Client.Catalogs.GetValueOrDefault(site.Id) is { } catalog)
            Label(address, catalog.Failure ?? $"{catalog.Route}  ·  {catalog.Milliseconds:N0} ms", 13)
                .SetTextColor(catalog.Failure == null ? Mint : Amber);
        Divider(body, 1);
        Fingerprint(body, "Pinned fingerprint", site.Pin);
        var dialog = new AlertDialog.Builder(this)!.SetTitle("Server details")!.SetView(DialogContent(body))!
            .SetNeutralButton("Disconnect", (_, _) => Confirm("Disconnect server?",
                $"{server}\n\n{DisconnectMessage(site)}", "Disconnect", () =>
                {
                    var removed = Phone.Client.Current.Hosted.Where(h => h.Site == site.Id).ToArray();
                    Phone.Client.Disconnect(site.Id);
                    foreach (var file in removed) DocumentStorage.ReleaseUnused(file.Uri);
                    Services.Apply(this);
                    Render(true);
                }))!
            .SetPositiveButton("Done", (_, _) => { })!.Show()!;
        dialog.GetButton((int)DialogButtonType.Neutral)?.SetTextColor(Red);
    }
}
