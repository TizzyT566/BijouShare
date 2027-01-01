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
        SharingShortcut(data);
        if (data.Servers.Length == 0)
        {
            Empty(Icons.drives, "No servers yet", data.Drives.Length == 0
                ? "Connect with a server link and name your first drive, or add an empty drive below."
                : "Use Connect to add a server to one of your drives.");
        }
        else ConnectionSummary(data);
        Transfers();

        Heading("Quick actions", 19, 14);
        var actions = Card(5, 6);
        var top = Stack(actions, true);
        if (data.Servers.Length > 0)
            Shortcut(top, Icons.bs_folder, "Browse files", BrowseLocations);
        else
            Shortcut(top, Icons.drives, "View drives", () => Navigate(Tab.Drives));
        Shortcut(top, Icons.bs_plus, "Add drive", () => NewDrive());
        Divider(actions, 2);
        var bottom = Stack(actions, true);
        Shortcut(bottom, Icons.bs_printer, "Print settings", PrintSettings);
        Shortcut(bottom, Icons.bs_copy, "Copy device ID", () => Copy("Device fingerprint", data.Fingerprint));
    }

    private void ConnectionSummary(Profile data)
    {
        var card = Card(9, 12);
        var row = Stack(card, true);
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
            Icon(status, Icons.bs_info, 17, 8, tint: Muted);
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
            if (row.ChildCount > 0)
            {
                var line = new View(this);
                line.SetBackgroundColor(Edge);
                row.AddView(line, Math.Max(1, Dp(1) / 2), Dp(38));
            }
            var cell = Expand(row);
            cell.SetMinimumHeight(Dp(54));
            cell.SetGravity(GravityFlags.Center);
            var value = Stack(cell, true);
            value.SetGravity(GravityFlags.Center);
            Icon(value, icon, 19, 7, tint: Muted);
            var number = Label(value, "", 23, true);
            Label(cell, Compact ? label.Replace(' ', '\n') : label, 12).Gravity = GravityFlags.Center;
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
        var cell = Expand(row, true);
        cell.SetMinimumHeight(Dp(49));
        cell.SetPadding(Dp(4), Dp(4), Dp(4), Dp(4));
        Icon(cell, icon, 19, 9, tint: Muted);
        Label(cell, title, 14, true, true);
        Tappable(cell, title, action);
    }

    private void BrowseLocations()
    {
        var drives = Phone.Client.Current.Drives;
        var locations = drives.SelectMany(d => Phone.Client.Locations(d.Id, includePending: true)
            .Select(l => (Label: $"{d.Name}  /  {l.Name}", l.Document))).ToArray();
        if (locations.Length == 0) { Navigate(Tab.Drives); return; }
        if (locations.Length == 1) { Navigate(Tab.Drives, locations[0].Document); return; }
        new AlertDialog.Builder(this)!.SetTitle("Browse files")!
            .SetItems(locations.Select(l => l.Label).ToArray(), (_, e) =>
                Guard(() => Navigate(Tab.Drives, locations[e.Which].Document)))!
            .SetNegativeButton("Cancel", (_, _) => { })!.Show();
    }
}
