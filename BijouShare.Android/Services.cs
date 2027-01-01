using System.Collections.Concurrent;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Net;
using Android.OS;
using BijouShare.Client;

namespace BijouShare.Mobile;

// Observe the default route only while a screen or a service needs it. The
// first Android callback repeats the current network and isn't a handover.
internal sealed class NetworkWatch : IDisposable
{
    private sealed class Callback(NetworkWatch owner) : ConnectivityManager.NetworkCallback
    {
        public override void OnAvailable(Network network) => owner.Update(network);
        public override void OnLost(Network network)
        {
            if (network.Equals(owner.network)) owner.Update(null);
        }
    }

    private readonly ConnectivityManager manager;
    private readonly Callback callback;
    private readonly Action? onChange;
    private volatile Network? network;
    private CancellationTokenSource changed = new();
    private volatile bool disposed;

    internal NetworkWatch(Context context, Action? onChange = null)
    {
        this.onChange = onChange;
        manager = (ConnectivityManager)context.GetSystemService(Context.ConnectivityService)!;
        network = manager.ActiveNetwork;
        callback = new(this);
        manager.RegisterDefaultNetworkCallback(callback, new Handler(Looper.MainLooper!));
    }

    internal bool Available => network != null;
    internal long NetworkId => network?.NetworkHandle ?? 0;
    internal CancellationToken Changed => Volatile.Read(ref changed).Token;

    private void Update(Network? next)
    {
        if (disposed || Equals(next, network)) return;
        network = next;
        // Active transfers may be blocked in a read on a socket that Android
        // silently lost during sleep. Cancel their network lifetime off the UI.
        _ = Interlocked.Exchange(ref changed, new()).CancelAsync();
        onChange?.Invoke();
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        // The service owns shutdown. A route change here would interrupt the
        // final encrypted VPN leave before it could release the DHCP lease.
        manager.UnregisterNetworkCallback(callback);
    }
}

internal static class Services
{
    internal static readonly ConcurrentDictionary<RelaySetting, string> Ports = new();
    internal static readonly ConcurrentDictionary<VpnSetting, string> Tunnels = new();

    public static void Apply(Context context, bool resumeVpn = true)
    {
        var data = Phone.Client.Current;
        DataDrops.Apply(context, data);
        foreach (var stale in Ports.Keys.Except(data.Listeners)) Ports.TryRemove(stale, out _);
        foreach (var stale in Tunnels.Keys.Except(data.Networks)) Tunnels.TryRemove(stale, out _);
        var relay = new Intent(context, typeof(PortService));
        if (data.Listeners.Length > 0) context.StartForegroundService(relay);
        else context.StopService(relay);

        var vpn = new Intent(context, typeof(TunnelService));
        if (data.Networks.Length == 0) context.StopService(vpn);
        else if (resumeVpn && Android.Net.VpnService.Prepare(context) == null) context.StartForegroundService(vpn);
    }

    public static void Foreground(Service service, int id, string text)
    {
        const string channel = "connections";
        var manager = (NotificationManager)service.GetSystemService(Context.NotificationService)!;
        manager.CreateNotificationChannel(new NotificationChannel(channel, "Connections", NotificationImportance.Low));
        var open = PendingIntent.GetActivity(service, 0, new Intent(service, typeof(MainActivity)),
            PendingIntentFlags.Immutable | PendingIntentFlags.UpdateCurrent);
        using var builder = new Notification.Builder(service, channel);
        var notice = builder.SetContentTitle("BijouShare")!.SetContentText(text)!.SetContentIntent(open)!
            .SetSmallIcon(Resource.Drawable.diamond)!.SetOngoing(true)!.Build();
        service.StartForeground(id, notice);
    }
}

[Service(Exported = false, ForegroundServiceType = ForegroundService.TypeConnectedDevice)]
public sealed class PortService : Service
{
    private readonly Dictionary<RelaySetting, PortRelay> active = [];
    private NetworkWatch? network;
    public override IBinder? OnBind(Intent? intent) => null;
    public override StartCommandResult OnStartCommand(Intent? intent, StartCommandFlags flags, int startId)
    {
        Services.Foreground(this, 10, "Network service listeners are enabled");
        var settings = Phone.Client.Configured ? Phone.Client.Current.Listeners : [];
        foreach (var old in active.Keys.Where(key => !settings.Contains(key) || active[key].Stopped).ToArray())
        {
            active[old].Dispose();
            active.Remove(old);
            Services.Ports.TryRemove(old, out _);
        }
        foreach (var setting in settings.Except(active.Keys).ToArray())
        {
            try
            {
                var watch = network ??= new NetworkWatch(this);
                var listener = new PortRelay(Phone.Client, setting, message => Services.Ports[setting] = message,
                    () => watch.Changed);
                active.Add(setting, listener);
                listener.Start();
            }
            catch (Exception e) { Services.Ports[setting] = DirectoryClient.Describe(e); }
        }
        if (active.Count == 0) { StopSelf(startId); return StartCommandResult.NotSticky; }
        return StartCommandResult.Sticky;
    }

    public override void OnDestroy()
    {
        foreach (var relay in active.Values)
        {
            relay.Dispose();
            Services.Ports.TryRemove(relay.Setting, out _);
        }
        network?.Dispose();
        base.OnDestroy();
    }
}
