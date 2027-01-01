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

    private (LinearLayout Row, LinearLayout Detail) Entry(LinearLayout group, int icon, string title, string detail)
    {
        if (group.ChildCount != 0) Divider(group, 3);
        var row = Stack(group, true);
        row.SetMinimumHeight(Dp(68));
        row.SetPadding(0, Dp(6), 0, Dp(6));
        Icon(row, icon, Compact ? 32 : 36, 11, true);
        var copy = Expand(row);
        copy.SetPadding(0, 0, Dp(6), 0);
        Label(copy, title, 16, true);
        Label(copy, detail, 13);
        return (row, copy);
    }

    private void Endpoint(LinearLayout group, string label, Func<string> current)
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
        Label(content, "Use a shared service through a local port.");
        LinearLayout? group = null;
        foreach (var site in data.Servers)
        {
            var catalog = Phone.Client.Catalogs.GetValueOrDefault(site.Id);
            foreach (var setting in data.Listeners.Where(n => n.Site == site.Id))
            {
                var (row, _) = Entry(group ??= Card(vertical: 6), Icons.bs_network, setting.Name,
                    $"{data.ServerLabel(site)}  ·  {Protocols(setting.Protocol)}");
                ActionButton(row, "Disable", () =>
                {
                    Phone.Client.Change(p => p with { Listeners = p.Listeners.Except([setting]).ToArray() });
                    Services.Apply(this);
                    Render(true);
                }, outlined: true);
                Endpoint(group, "Local address", () => Services.Ports.GetValueOrDefault(setting) ?? "Starting…");
            }
            foreach (var service in catalog?.Services ?? [])
            {
                if (data.Listeners.Any(s => s.Site == site.Id && s.Id == service.Id)) continue;
                var (row, detail) = Entry(group ??= Card(vertical: 6), Icons.services, service.Name,
                    $"{data.ServerLabel(site)}  ·  {Protocols(service.Protocol)}");
                Label(detail, service.Access == NetworkServiceAccess.Both ? "Send and receive" : service.Access + " only", 12);
                ActionButton(row, "Enable", () => Ask("Local port for " + service.Name, service.Port.ToString(), "1024 – 65535", text =>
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
                }, true, "Other apps on this device can use this port with your access. Enable only if you trust them. It stays enabled until you disable it.", "Enable"), true);
            }
        }
        if (group == null) EmptyCatalog(data, Icons.services, "No network services", "No connected server shares a service with this device.");
        var heading = Heading("Printers", 21, 17);
        ActionButton(heading, "Print settings", PrintSettings, icon: Icons.bs_external);
        LinearLayout? printers = null;
        foreach (var site in data.Servers)
        foreach (var printer in Phone.Client.Catalogs.GetValueOrDefault(site.Id)?.Printers ?? [])
        {
            var (_, detail) = Entry(printers ??= Card(4, 5), Icons.bs_printer, printer.Name, data.ServerLabel(site));
            Label(detail, string.Join(", ", printer.Resolutions!.Select(r => $"{r.X}×{r.Y}")) + " dpi", 12);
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
        Label(content, "Other members can see your device name, fingerprint and VPN address.");
        LinearLayout? group = null;
        foreach (var site in data.Servers)
        {
            foreach (var choice in data.Networks.Where(n => n.Site == site.Id))
            {
                var (row, detail) = Entry(group ??= Card(vertical: 7), Icons.vpn, choice.Name, data.ServerLabel(site));
                Label(detail, choice.Subnet, 13);
                ActionButton(row, "Leave", () =>
                {
                    Phone.Client.Change(p => p with { Networks = p.Networks.Except([choice]).ToArray() });
                    Services.Apply(this);
                    Render(true);
                }, outlined: true);
                if (VpnService.Prepare(this) != null)
                    ActionButton(group, "Reconnect", () => RequestVpn(choice), true, true);
                else Endpoint(group, "Assigned IP address", () => Services.Tunnels.GetValueOrDefault(choice) ?? "Waiting for VPN");
            }
            foreach (var vpn in Phone.Client.Catalogs.GetValueOrDefault(site.Id)?.Networks ?? [])
            {
                if (data.Networks.Any(v => v.Site == site.Id && v.Id == vpn.Id)) continue;
                var (row, detail) = Entry(group ??= Card(vertical: 7), Icons.vpn, vpn.Name, data.ServerLabel(site));
                Label(detail, vpn.Subnet, 13);
                ActionButton(row, "Join", () => RequestVpn(new(site.Id, vpn.Id, vpn.Name, vpn.Subnet)), true);
            }
        }
        if (group == null) EmptyCatalog(data, Icons.vpn, "No private networks", "No connected server shares a VPN with this device.");
        else Hint("Joined subnets share one Android VPN connection. Other traffic keeps its normal route.");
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
        Icon(title, Icons.device, 44, 12, true);
        var name = Expand(title);
        Label(name, data.Name, 19, true);
        var package = PackageManager!.GetPackageInfo(PackageName!, 0)!;
        Label(name, $"Android build {package.LongVersionCode}", 13);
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
        SharingShortcut(data);
        UpdateSettings(data);
    }

    private void Fingerprint(LinearLayout card, string title, string value)
    {
        var heading = Stack(card, true);
        Label(heading, title, 15, true, true);
        IconAction(heading, Icons.bs_copy, "Copy fingerprint", () => Copy(title, value));
        var id = Label(card, value, 13, true);
        id.Typeface = Typeface.Monospace;
        id.Background = Tile(Dark, 10);
        id.SetPadding(Dp(12), Dp(10), Dp(12), Dp(10));
        id.SetTextColor(Color.Rgb(214, 214, 221));
        id.SetLineSpacing(0, 1.23f);
        id.SetTextIsSelectable(true);
    }
}
