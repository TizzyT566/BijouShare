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
        Label(text, label, 11);
        var value = Label(text, "", 13, true);
        value.Typeface = Typeface.Monospace;
        var copy = IconAction(row, Icons.bs_copy, "Copy " + label, () => Copy(label, current()));
        void Update()
        {
            var status = current();
            if (value.Text == status) return;
            value.Text = status;
            copy.Visibility = System.Net.IPAddress.TryParse(status, out _) ||
                status.StartsWith("127.0.0.1:", StringComparison.Ordinal) ? ViewStates.Visible : ViewStates.Gone;
        }
        onTick += Update;
        Update();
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
                    $"{site.Name}  ·  {Protocols(setting.Protocol)}");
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
                    $"{site.Name}  ·  {Protocols(service.Protocol)}");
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
        if (group == null) Empty(Icons.services, "No network services", "Services shared with this device will appear here.");
        var heading = Heading("Printers", 21, 17);
        ActionButton(heading, "Print settings", PrintSettings, icon: Icons.bs_external);
        LinearLayout? printers = null;
        foreach (var site in data.Servers)
        foreach (var printer in Phone.Client.Catalogs.GetValueOrDefault(site.Id)?.Printers ?? [])
        {
            var (_, detail) = Entry(printers ??= Card(4, 5), Icons.bs_printer, printer.Name, site.Name ?? site.Location);
            Label(detail, string.Join(", ", printer.Resolutions!.Select(r => $"{r.X}×{r.Y}")) + " dpi", 12);
        }
        if (printers == null) Empty(Icons.bs_printer, "No shared printers", "Printers available to this device will appear here.");
        else Hint("Enable BijouShare in Android print settings to use these printers from other apps.");
    }

    private void PrintSettings() => StartActivity(new Intent(Settings.ActionPrintSettings));

    private static string Protocols(NetworkServiceProtocol value) =>
        value == NetworkServiceProtocol.Both ? "TCP\u00a0+\u00a0UDP" : value.ToString().ToUpperInvariant();

    private void Networks(Profile data)
    {
        Heading("Private networks");
        Label(content, "Join a VPN to access devices on its subnet.");
        LinearLayout? group = null;
        foreach (var site in data.Servers)
        {
            foreach (var choice in data.Networks.Where(n => n.Site == site.Id))
            {
                var (row, detail) = Entry(group ??= Card(vertical: 7), Icons.vpn, choice.Name, site.Name ?? site.Location);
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
                var (row, detail) = Entry(group ??= Card(vertical: 7), Icons.vpn, vpn.Name, site.Name ?? site.Location);
                Label(detail, vpn.Subnet, 13);
                ActionButton(row, "Join", () => RequestVpn(new(site.Id, vpn.Id, vpn.Name, vpn.Subnet)), true);
            }
        }
        if (group == null) Empty(Icons.vpn, "No private networks", "Your server administrator can share a VPN with this device.");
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
        if (!data.Networks.Contains(setting))
        {
            TunnelService.CheckNetwork(this, setting, data.Networks);
            Phone.Client.Change(p => p with { Networks = [..p.Networks, setting] });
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
        var heading = Stack(card, true);
        Label(heading, "Device fingerprint", 15, true, true);
        IconAction(heading, Icons.bs_copy, "Copy fingerprint", () => Copy("Device fingerprint", data.Fingerprint));
        var id = Label(card, data.Fingerprint, 13, true);
        id.Typeface = Typeface.Monospace;
        id.Background = Tile(Dark, 10);
        id.SetPadding(Dp(12), Dp(10), Dp(12), Dp(10));
        id.SetTextColor(Color.Rgb(214, 214, 221));
        id.SetLineSpacing(0, 1.23f);
        id.SetTextIsSelectable(true);
    }
}
