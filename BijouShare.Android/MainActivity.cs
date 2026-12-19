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
public sealed partial class MainActivity : Activity, View.IOnApplyWindowInsetsListener
{
    private enum Tab { Overview, Drives, Services, VPN, Device }
    private static readonly Color White = Color.Rgb(244, 244, 246), Muted = Color.Rgb(177, 177, 184),
        Edge = Color.Rgb(56, 56, 61), Dark = Color.Rgb(17, 17, 19);
    private const int Fill = ViewGroup.LayoutParams.MatchParent, Fit = ViewGroup.LayoutParams.WrapContent;
    private const int PickUpload = 1, PickDownload = 2, ApproveVpn = 3;
    private readonly CancellationTokenSource lifetime = new();
    private readonly Dictionary<Tab, (LinearLayout Target, ImageView Icon, TextView Label)> tabs = [];
    private LinearLayout content = null!, navigation = null!;
    private ScrollView scroll = null!;
    private Button refresh = null!;
    private ProgressBar progress = null!;
    private Tab tab;
    private string? incoming;
    private bool busy, foreground, ready;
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
        bool compact = Compact;
        refresh.Enabled = !busy;
        refresh.Text = compact ? "" : status;
        refresh.ContentDescription = refresh.TooltipText = status;
        progress.ContentDescription = status;
        refresh.Visibility = Phone.Client.Configured && !(compact && busy) ? ViewStates.Visible : ViewStates.Gone;
        progress.Visibility = compact && busy ? ViewStates.Visible : ViewStates.Gone;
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
            if (state?.GetString("upload") is { } up) pendingUpload = Document.Parse(up);
            if (state?.GetString("download") is { } down)
                pendingDownload = new Item(Document.Parse(down), "", false, 0, 0, 0);
            Render();
            ready = true;
            _ = Tick(lifetime.Token);
        });
    }

    protected override void OnSaveInstanceState(Bundle state)
    {
        base.OnSaveInstanceState(state);
        if (pendingUpload is { } up) state.PutString("upload", up.ToString());
        if (pendingDownload is { } down) state.PutString("download", down.Doc.ToString());
    }

    protected override void OnNewIntent(Intent? intent)
    {
        base.OnNewIntent(intent);
        Capture(intent);
        if (foreground) ShowInvite();
    }

    private void Capture(Intent? intent)
    {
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
        Guard(() =>
        {
            if (!ready || !Phone.Client.Configured) return;
            Services.Apply(this);
            if (incoming != null) ShowInvite();
            else if (!busy && folder == null && tab != Tab.Device) Reload();
        });
    }

    protected override void OnPause()
    {
        foreground = false;
        base.OnPause();
    }

    protected override void OnDestroy()
    {
        lifetime.Cancel();
        base.OnDestroy();
    }

    private async Task Tick(CancellationToken stop)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        while (await timer.WaitForNextTickAsync())
        {
            if (stop.IsCancellationRequested) return;
            if (foreground) onTick?.Invoke();
        }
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
            if (requestCode == ApproveVpn && pendingVpn is { } vpn) Join(vpn);
            if (data?.Data is not { Scheme: "content" } uri) return;
            if (requestCode == PickUpload && pendingUpload is { } up) Upload(up, uri);
            if (requestCode == PickDownload && pendingDownload is { } down) Download(down, uri);
        }
        catch (Exception e) { Fail(e); }
        finally { pendingVpn = null; pendingUpload = null; pendingDownload = null; }
    }
#pragma warning restore CS0618, CA1422

    private void Reload()
    {
        if (folder != null) { Render(true); return; }
        Work(Phone.Client.RefreshAsync, () => { if (folder == null) Render(true); }, "Checking…");
    }

    private void Navigate(Tab destination, Document? directory = null)
    {
        tab = destination;
        folder = directory;
        Render();
    }

    private void Render(bool keep = false)
    {
        var browsing = tab == Tab.Drives && folder != null;
        var y = keep && !browsing ? scroll.ScrollY : 0;
        scroll.Visibility = browsing ? ViewStates.Gone : ViewStates.Visible;
        fileList.Visibility = browsing ? ViewStates.Visible : ViewStates.Gone;
        if (!browsing && fileList.Adapter != null) fileList.Adapter = null;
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
                Work(_ => { Phone.Client.Initialize(name); return Task.CompletedTask; }, () => Render());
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
        }
        if (y > 0) scroll.Post(() => scroll.ScrollTo(0, y));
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
            var sites = data.Servers.Where(s => s.Drive == drive.Id).ToArray();
            var card = Card(vertical: 7);
            var title = Stack(card, true);
            title.SetPadding(0, Dp(3), 0, 0);
            Icon(title, Icons.drives, 40, 12, true);
            var name = Expand(title);
            Label(name, drive.Name, 18, true);
            Label(name, sites.Length switch { 0 => "No servers", 1 => "1 server", _ => $"{sites.Length} servers" }, 13);
            IconAction(title, Icons.bs_edit, "Rename " + drive.Name, () => Ask("Rename drive", drive.Name, "Drive name", value =>
            {
                Phone.Client.SaveDrive(drive.Id, value);
                Render();
            }));
            if (sites.Length == 0)
                IconAction(title, Icons.bs_remove, "Remove " + drive.Name, () => Confirm("Remove drive?",
                    $"Remove {drive.Name} from the Android file picker?", "Remove", () =>
                    {
                        Phone.Client.Change(p => p with { Drives = p.Drives.Where(d => d.Id != drive.Id).ToArray() });
                        Render();
                    }));
            foreach (var site in sites)
            {
                Divider(card, 8);
                var state = Phone.Client.Catalogs.GetValueOrDefault(site.Id);
                var line = Stack(card, true);
                var open = Expand(line, true);
                Icon(open, Icons.bs_server, 21, 11, tint: Muted);
                var info = Expand(open);
                var server = site.Name ?? site.Location;
                Label(info, server, 16, true);
                if (site.Name != null) Label(info, site.Location, 13);
                var meta = Stack(info, true);
                meta.SetPadding(0, Dp(3), 0, 0);
                if (state is { Failure: null })
                {
                    Icon(meta, Icons.bs_check, 15, 4);
                    Label(meta, state.Route, 12, true);
                    Label(meta, $"   ·   {state.Milliseconds:N0} ms", 12, flex: true);
                }
                else Label(meta, state?.Failure ?? "Connecting…", 13, flex: true);
                Icon(open, Icons.bs_next, 17, tint: Muted);
                Tappable(open, $"Open {server}. {site.Location}. {state?.Failure ?? state?.Route ?? "Connecting"}",
                    () => OpenServer(site));
                IconAction(line, Icons.bs_info, "Server info for " + server, () => Confirm(server,
                    $"{site.Location}\n\nPinned fingerprint\n{site.Pin}\n\nDisconnecting removes this connection and its saved network services and VPNs.",
                    "Disconnect", () => { Phone.Client.Disconnect(site.Id); Services.Apply(this); Render(); }));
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
}
