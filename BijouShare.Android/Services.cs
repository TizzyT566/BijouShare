using System.Collections.Concurrent;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.OS;
using BijouShare.Client;

namespace BijouShare.Mobile;

internal static class Services
{
    internal static readonly ConcurrentDictionary<RelaySetting, string> Ports = new();
    internal static readonly ConcurrentDictionary<VpnSetting, string> Tunnels = new();

    public static void Apply(Context context, bool resumeVpn = true)
    {
        var data = Phone.Client.Current;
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
    public override IBinder? OnBind(Intent? intent) => null;
    public override StartCommandResult OnStartCommand(Intent? intent, StartCommandFlags flags, int startId)
    {
        Services.Foreground(this, 10, "Network service listeners are enabled");
        var settings = Phone.Client.Current.Listeners;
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
                var listener = new PortRelay(Phone.Client, setting, message => Services.Ports[setting] = message);
                active.Add(setting, listener);
                listener.Start();
            }
            catch (Exception e) { Services.Ports[setting] = DirectoryClient.Describe(e); }
        }
        if (settings.Length == 0) StopSelf();
        return StartCommandResult.Sticky;
    }

    public override void OnDestroy()
    {
        foreach (var relay in active.Values) relay.Dispose();
        Services.Ports.Clear();
        base.OnDestroy();
    }
}
