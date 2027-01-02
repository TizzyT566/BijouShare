using Android.App;
using Android.Views;
using Android.Widget;
using BijouShare.Client;
using Icons = BijouShare.Mobile.Resource.Drawable;

namespace BijouShare.Mobile;

public sealed partial class MainActivity
{
    private void Overview(Profile data)
    {
        var heading = Heading("Overview");
        ActionButton(heading, "Connect", () => ConnectServer(), true, icon: Icons.bs_plus);
        UpdateNotice();
        if (data.Servers.Length == 0)
        {
            Empty(Icons.drives, "No servers yet", data.Drives.Length == 0
                ? "Connect with a server link and name your first drive, or add an empty drive below."
                : "Use Connect to add a server to one of your drives.");
        }
        else ConnectionSummary(data);
        SharingShortcut(data);
        Transfers();

        Section("Quick actions");
        var actions = Card(7, 2);
        var top = Narrow ? actions : Stack(actions, true);
        if (data.Servers.Length > 0)
            Shortcut(top, Icons.bs_folder, "Browse files", BrowseLocations);
        else
            Shortcut(top, Icons.drives, "View drives", () => Navigate(Tab.Drives));
        Shortcut(top, Icons.bs_plus, "Add drive", () => NewDrive());
        if (!Narrow) Divider(actions, 0);
        var bottom = Narrow ? actions : Stack(actions, true);
        Shortcut(bottom, Icons.bs_printer, "Print settings", PrintSettings);
        Shortcut(bottom, Icons.bs_copy, "Copy device ID", () => Copy("Device fingerprint", data.Fingerprint));
    }

    private void ConnectionSummary(Profile data)
    {
        var card = Card(9, 9);
        var row = Narrow ? card : Stack(card, true);
        bool offline = network?.Available == false;
        var online = offline ? 0 : data.Servers.Count(s => Phone.Client.Catalogs.GetValueOrDefault(s.Id) is { Failure: null });
        Metric(Icons.bs_server, "Servers online", Tab.Drives, () => online);
        Metric(Icons.bs_network, "Local ports", Tab.Services, () => data.Listeners
            .Where(s => Services.Ports.GetValueOrDefault(s)?.StartsWith("127.0.0.1:", StringComparison.Ordinal) == true)
            .DistinctBy(s => s.Port).Count());
        Metric(Icons.vpn, "Active VPNs", Tab.VPN, () => data.Networks
            .Count(n => System.Net.IPAddress.TryParse(Services.Tunnels.GetValueOrDefault(n), out _)));

        if (online < data.Servers.Length)
        {
            Divider(card, 6);
            var status = Stack(card, true);
            status.SetMinimumHeight(Dp(48));
            Icon(status, Icons.bs_info, 17, 8, tint: Amber);
            var failed = data.Servers.Count(s => Phone.Client.Catalogs.GetValueOrDefault(s.Id)?.Failure != null);
            var message = offline ? "Offline. Waiting for network." : failed switch
            {
                0 => "Checking servers…",
                1 => "1 server needs attention",
                _ => $"{failed} servers need attention"
            };
            Label(status, message, 13, flex: true);
            Icon(status, Icons.bs_next, 16, tint: Muted);
            Tappable(status, message + ". View drives", () => Navigate(Tab.Drives));
        }

        void Metric(int icon, string label, Tab destination, Func<int> count)
        {
            if (Narrow && row.ChildCount > 0) Divider(row, 0);
            else if (row.ChildCount > 0)
            {
                var line = new View(this);
                line.SetBackgroundColor(Edge);
                row.AddView(line, Math.Max(1, Dp(1) / 2), Dp(38));
            }
            var cell = Narrow ? Stack(row, true) : Expand(row);
            cell.SetMinimumHeight(Dp(54));
            if (!Narrow) cell.SetGravity(GravityFlags.Center);
            var value = Narrow ? cell : Stack(cell, true);
            if (!Narrow) value.SetGravity(GravityFlags.Center);
            Icon(value, icon, 19, 7, tint: destination == Tab.Drives ? Blue : destination == Tab.VPN ? Mint : Violet);
            if (Narrow) Label(cell, label, 14, true, true);
            var number = Label(value, "", Narrow ? 18 : 23, true);
            if (!Narrow) Label(cell, Compact ? label.Replace(' ', '\n') : label, 12).Gravity = GravityFlags.Center;
            Tappable(cell, label, () => Navigate(destination));
            int last = -1;
            void Update()
            {
                var current = count();
                if (current == last) return;
                last = current;
                number.Text = current.ToString();
                cell.ContentDescription = $"{label}, {current}. Open {destination}";
            }
            Update();
            if (destination != Tab.Drives) onTick += Update;
        }
    }

    private void Shortcut(LinearLayout row, int icon, string title, Action action)
    {
        if (Narrow && row.ChildCount > 0) Divider(row, 0);
        var right = !Narrow && row.ChildCount > 0;
        if (right)
        {
            var line = new View(this);
            line.SetBackgroundColor(Edge);
            row.AddView(line, Math.Max(1, Dp(1) / 2), Dp(42));
        }
        var cell = Narrow ? Stack(row, true) : Expand(row, true);
        cell.SetMinimumHeight(Dp(48));
        cell.SetPadding(Dp(right ? 12 : 1), Dp(4), Dp(4), Dp(4));
        var tone = icon == Icons.bs_folder ? Amber : icon == Icons.bs_copy ? Mint : icon == Icons.bs_printer ? Violet : Blue;
        Icon(cell, icon, 18, 8, tint: tone);
        Label(cell, title, 13, true, true);
        Tappable(cell, title, action);
    }

    private void BrowseLocations()
    {
        var drives = Phone.Client.Current.Drives;
        var locations = drives.SelectMany(d => Phone.Client.Locations(d.Id, includePending: true)
            .Select(l => (Label: $"{d.Name}  /  {l.Name}", l.Document))).ToArray();
        if (locations.Length == 0) { Navigate(Tab.Drives); return; }
        if (locations.Length == 1) { Navigate(Tab.Drives, locations[0].Document); return; }
        Choose("Browse files", locations.Select(l => l.Label).ToArray(), i => Navigate(Tab.Drives, locations[i].Document));
    }
}
