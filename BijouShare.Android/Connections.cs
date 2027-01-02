using Android.Content;
using Android.Graphics;
using Android.Net;
using Android.Provider;
using Android.Views;
using Icons = BijouShare.Mobile.Resource.Drawable;
using Android.Widget;
using BijouShare.Client;
using BijouShare.Shared;

namespace BijouShare.Mobile;

public sealed partial class MainActivity
{
    private void Notifications()
    {
        if (OperatingSystem.IsAndroidVersionAtLeast(33) &&
            CheckSelfPermission(Android.Manifest.Permission.PostNotifications) != Android.Content.PM.Permission.Granted)
            RequestPermissions([Android.Manifest.Permission.PostNotifications], 5);
    }

    private (LinearLayout Row, LinearLayout Detail) Entry(LinearLayout group, int icon, string title, string detail, Color? tint = null)
    {
        if (group.ChildCount != 0) Divider(group, 0);
        var row = Stack(group, true);
        row.SetMinimumHeight(Dp(61));
        row.SetPadding(0, Dp(7), 0, Dp(7));
        Icon(row, icon, Compact ? 32 : 35, 11, true, tint);
        var copy = Expand(row);
        copy.SetPadding(0, 0, Dp(6), 0);
        Label(copy, title, 15, true);
        if (!string.IsNullOrEmpty(detail)) Label(copy, detail, 13);
        return (row, copy);
    }

    private void MenuLink(LinearLayout group, int icon, Color tint, string title, string detail, Action action)
    {
        var (row, _) = Entry(group, icon, title, detail, tint);
        Icon(row, Icons.bs_next, 17, tint: Muted);
        Tappable(row, $"{title}. {detail}", action);
    }

    private void Endpoint(LinearLayout group, string label, Func<string> current, TextView? badge = null)
    {
        var row = Stack(group, true);
        row.Background = Tile(Dark, 10);
        row.SetPadding(Dp(12), 0, 0, 0);
        row.SetMinimumHeight(Dp(48));
        var text = Expand(row);
        var caption = Label(text, label, 11);
        var value = Label(text, "", 13, true);
        value.Typeface = Typeface.Monospace;
        var copy = IconAction(row, Icons.bs_copy, "Copy " + label, () => Copy(label, value.Text!));
        void Update()
        {
            var status = current();
            if (value.Text == status) return;
            value.Text = status;
            bool address = System.Net.IPAddress.TryParse(status, out _) ||
                status.StartsWith("127.0.0.1:", StringComparison.Ordinal);
            copy.Visibility = address ? ViewStates.Visible : ViewStates.Gone;
            caption.Text = address ? label : "Status";
            value.SetTextColor(address ? Mint : Amber);
            if (badge != null)
            {
                badge.Text = address ? "Connected" : "Pending";
                badge.SetTextColor(address ? Mint : Amber);
                badge.Background = Tile(Wash(address ? Mint : Amber), 8);
            }
        }
        onTick += Update;
        Update();
    }

    private void EmptyCatalog(Profile data, int icon, string title, string detail)
    {
        if (data.Servers.Length == 0)
        {
            Empty(icon, title, "Connect a server in Drives to see what’s available.");
            return;
        }
        if (network?.Available == false)
            Empty(icon, "Offline", "BijouShare will check again when your network returns.");
        else if (checking && data.Servers.Any(s => !Phone.Client.Catalogs.ContainsKey(s.Id)))
            Empty(icon, "Checking servers…", "Waiting for a response.");
        else if (data.Servers.All(s => Phone.Client.Catalogs.GetValueOrDefault(s.Id)?.Failure != null))
            Empty(icon, "No servers online", "Check the connection details in Drives.");
        else Empty(icon, title, detail);
    }

    private void ListServices(Profile data)
    {
        Heading("Network services");
        LinearLayout? group = null;
        foreach (var site in data.Servers)
        {
            var catalog = Phone.Client.Catalogs.GetValueOrDefault(site.Id);
            foreach (var setting in data.Listeners.Where(n => n.Site == site.Id))
            {
                if (group == null)
                {
                    Section("Enabled");
                    group = Card(7, 1);
                }
                var (row, detail) = Entry(group, Icons.bs_network, setting.Name,
                    $"{data.ServerLabel(site)}  ·  {Protocols(setting.Protocol)}", Mint);
                var suggested = catalog?.Services.FirstOrDefault(s => s.Id == setting.Id)?.Port;
                if (suggested != null && suggested != setting.Port)
                    Label(detail, $"Suggested port {suggested}", 12);
                var address = Label(detail, "", 13, true);
                void RefreshAddress()
                {
                    var value = Services.Ports.GetValueOrDefault(setting) ?? "Starting…";
                    if (address.Text == value) return;
                    address.Text = value;
                    var bound = value.StartsWith("127.0.0.1:", StringComparison.Ordinal);
                    address.SetTextColor(bound ? Mint : Amber);
                    detail.Enabled = bound;
                    detail.ContentDescription = $"{setting.Name}, {data.ServerLabel(site)}, {Protocols(setting.Protocol)}, {value}" +
                        (bound ? ". Copy local address" : "");
                }
                Tappable(detail, "Copy local address", () => Copy("Local address", address.Text!));
                RefreshAddress();
                onTick += RefreshAddress;
                ActionButton(Narrow ? group : row, "Disable", () =>
                {
                    Phone.Client.Change(p => p with { Listeners = p.Listeners.Except([setting]).ToArray() });
                    Services.Apply(this);
                    Render(true);
                }, flex: Narrow, outlined: true);
            }
        }
        LinearLayout? available = null;
        foreach (var site in data.Servers)
        {
            foreach (var service in Phone.Client.Catalogs.GetValueOrDefault(site.Id)?.Services ?? [])
            {
                if (data.Listeners.Any(s => s.Site == site.Id && s.Id == service.Id)) continue;
                if (available == null)
                {
                    Section("Available");
                    available = Card(7, 1);
                }
                var (row, detail) = Entry(available, Icons.services, service.Name,
                    $"{data.ServerLabel(site)}  ·  {Protocols(service.Protocol)}");
                var access = service.Access == NetworkServiceAccess.Both ? "Send and receive" : service.Access + " only";
                Label(detail, service.Access == NetworkServiceAccess.Both ? $"Suggested port {service.Port}" :
                    $"{access}  ·  Suggested port {service.Port}", 12);
                ActionButton(Narrow ? available : row, "Enable", () => Ask("Local port", service.Port.ToString(), "1024 – 65535", text =>
                {
                    if (!int.TryParse(text, out int port)) throw new ArgumentException("Enter a port number.");
                    var choice = new RelaySetting(site.Id, service.Id, service.Name, service.Protocol, port);
                    if (Phone.Client.Current.Listeners.Any(s => s.Port == port && (s.Protocol & service.Protocol) != 0))
                        throw new IOException("Another service already uses this port.");
                    using (new PortRelay(Phone.Client, choice, _ => { })) { }
                    Phone.Client.Change(p => p with { Listeners = [..p.Listeners, choice] });
                    Services.Apply(this);
                    Notifications();
                    Render(true);
                }, true, $"{service.Name}\n{access}  ·  {Protocols(service.Protocol)}\n\nUse a free port from 1024 to 65535. Other apps on this device can use this port with your access. Enable only if you trust them. It stays enabled until you disable it.", "Enable"), primary: true, flex: Narrow);
            }
        }
        if (group == null && available == null) EmptyCatalog(data, Icons.services, "No network services", "No connected server shares a service with this device.");
        var heading = Heading("Printers", 16, 6);
        ActionButton(heading, "Print settings", PrintSettings, icon: Icons.bs_external);
        LinearLayout? printers = null;
        foreach (var site in data.Servers)
        foreach (var printer in Phone.Client.Catalogs.GetValueOrDefault(site.Id)?.Printers ?? [])
        {
            var dpi = string.Join(", ", printer.Resolutions!.Select(r => r.X == r.Y ? $"{r.X}" : $"{r.X}×{r.Y}"));
            Entry(printers ??= Card(2, 1), Icons.bs_printer, printer.Name, $"{data.ServerLabel(site)}  ·  {dpi} dpi", Violet);
        }
        if (printers == null) Empty(Icons.bs_printer, "No shared printers", "Printers from connected servers appear here.");
        else Hint("If a printer is missing from the print dialog, enable BijouShare in Print settings.");
    }

    private void PrintSettings() => StartActivity(new Intent(Settings.ActionPrintSettings));

    private static string Protocols(NetworkServiceProtocol value) =>
        value == NetworkServiceProtocol.Both ? "TCP\u00a0+\u00a0UDP" : value.ToString().ToUpperInvariant();

    private void Networks(Profile data)
    {
        Heading("Private networks");
        LinearLayout? group = null;
        foreach (var site in data.Servers)
        {
            foreach (var choice in data.Networks.Where(n => n.Site == site.Id))
            {
                var joined = Card(vertical: 9, accent: Mint);
                var head = Stack(joined, true);
                Icon(head, Icons.vpn, 36, 12, true, Mint);
                var name = Expand(head);
                Label(name, choice.Name, 18, true);
                Label(name, data.ServerLabel(site), 13);
                var tag = Badge(Narrow ? name : head, "Pending", Amber);
                Label(joined, choice.Subnet, 13).SetPadding(0, Dp(8), 0, Dp(9));
                if (VpnService.Prepare(this) != null)
                    ActionButton(joined, "Reconnect", () => RequestVpn(choice), true, true);
                else Endpoint(joined, "Your VPN address", () => Services.Tunnels.GetValueOrDefault(choice) ?? "Waiting for VPN", tag);
                ActionButton(joined, "Leave network", () =>
                {
                    Phone.Client.Change(p => p with { Networks = p.Networks.Except([choice]).ToArray() });
                    Services.Apply(this);
                    Render(true);
                }, flex: true);
            }
        }
        foreach (var site in data.Servers)
        {
            foreach (var vpn in Phone.Client.Catalogs.GetValueOrDefault(site.Id)?.Networks ?? [])
            {
                if (data.Networks.Any(v => v.Site == site.Id && v.Id == vpn.Id)) continue;
                if (group == null)
                {
                    Section("Available networks");
                    group = Card(7, 1);
                }
                var (row, _) = Entry(group, Icons.vpn, vpn.Name, $"{data.ServerLabel(site)}  ·  {vpn.Subnet}");
                ActionButton(Narrow ? group : row, "Join", () => RequestVpn(new(site.Id, vpn.Id, vpn.Name, vpn.Subnet)), true, Narrow);
            }
        }
        if (group == null && data.Networks.Length == 0) EmptyCatalog(data, Icons.vpn, "No private networks", "No connected server shares a VPN with this device.");
        else Hint("Other members can see your name, fingerprint and VPN address. Joined subnets share one Android VPN. Other traffic keeps its normal route.");
    }

    private void RequestVpn(VpnSetting setting)
    {
        var intent = VpnService.Prepare(this);
        if (intent == null) Join(setting);
        else { pendingVpn = setting; Launch(intent, ApproveVpn); }
    }

    private void Join(VpnSetting setting)
    {
        if (VpnService.Prepare(this) != null) throw new UnauthorizedAccessException("Android needs permission to connect.");
        var data = Phone.Client.Current;
        _ = Phone.Client.Find(setting.Site);
        if (!data.Networks.Any(n => n.Site == setting.Site && n.Id == setting.Id))
        {
            TunnelService.CheckNetwork(this, setting, data.Networks);
            Phone.Client.Change(p => p with { Networks = [..p.Networks, setting.WithHandoverId()] });
        }
        Services.Apply(this);
        Notifications();
        Render(true);
    }

    private static string Bytes(long n)
    {
        string[] units = ["B", "KiB", "MiB", "GiB", "TiB"];
        var value = (double)n;
        int i = 0;
        while (value >= 1024 && i < units.Length - 1) { value /= 1024; i++; }
        return $"{value:0.##} {units[i]}";
    }

    private void Account(Profile data)
    {
        Heading("This device");
        var card = Card(vertical: 14);
        var title = Stack(card, true);
        Icon(title, Icons.device, 40, 12, true);
        var name = Expand(title);
        Label(name, data.Name, 17, true);
        var package = PackageManager!.GetPackageInfo(PackageName!, 0)!;
        Label(name, $"Android  ·  {package.VersionName} (build {package.LongVersionCode})", 13);
        IconAction(title, Icons.bs_edit, "Rename device", () => Ask("Device name", data.Name, "Device name", value =>
        {
            DirectoryClient.CheckName(value);
            Phone.Client.Change(p => p with { Name = value });
            Services.Apply(this);
            Render(true);
            if (!busy) Reload();
        }));
        Divider(card, 8);
        Fingerprint(card, "Device fingerprint", data.Fingerprint);
        Section("App settings");
        var settings = Card(7, 1);
        var updates = Phone.Updates?.Status;
        string release = updates is { Offer: { } offer } ? $"{offer.Release.Version}  ·  {UpdateLabel(updates)}" :
            Phone.Updates == null ? "Manual updates" : data.AutoDownloadUpdates ? "Automatic downloads on" : "Automatic downloads off";
        MenuLink(settings, Icons.bs_download, Mint, "App updates", release, () => Navigate(Tab.Updates));
        MenuLink(settings, Icons.bs_drop, Violet, "Data Drop",
            DataDrops.Receiving(data) ? $"Receiving on  ·  {data.Destination!.Name}" : "Receiving off", () => Navigate(Tab.Sharing));
        MenuLink(settings, Icons.bs_folder, Amber, "Shared by me", HostedSummary(data), () => Navigate(Tab.Hosted));
        Hint("Your fingerprint identifies this device to servers. Renaming your device keeps the same fingerprint.");
    }

    private void Fingerprint(LinearLayout card, string title, string value)
    {
        var heading = Stack(card, true);
        Label(heading, title, 15, true, true);
        IconAction(heading, Icons.bs_copy, "Copy fingerprint", () => Copy(title, value));
        var formatted = value.Length == 64 ? string.Join("\n", value.Chunk(Narrow ? 16 : 32)
            .Select(line => string.Join(" ", line.Chunk(8).Select(chunk => new string(chunk))))) : value;
        var id = Label(card, formatted, Compact ? 11 : 12, true);
        id.Typeface = Typeface.Monospace;
        id.Background = Tile(Dark, 10);
        id.SetPadding(Dp(12), Dp(10), Dp(12), Dp(10));
        id.Gravity = GravityFlags.Center;
        id.SetTextColor(Color.Rgb(212, 225, 246));
        id.SetLineSpacing(0, 1.23f);
        id.ContentDescription = value;
    }
}
