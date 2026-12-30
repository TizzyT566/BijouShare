using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.Net;
using Android.OS;
using Android.Systems;
using BijouShare.Client;
using BijouShare.Shared;
using Environment = System.Environment;

namespace BijouShare.Mobile;

// Android has a single VPN slot per profile. Only the selected private networks
// get routes. Keep this app outside the VPN, including all its tunnel sockets.
[Service(Exported = true, Permission = "android.permission.BIND_VPN_SERVICE",
    ForegroundServiceType = ForegroundService.TypeSystemExempted)]
[IntentFilter(["android.net.VpnService"])]
public sealed class TunnelService : VpnService
{
    private sealed class Peer(VpnSetting choice)
    {
        internal readonly VpnSetting Setting = choice;
        internal readonly VpnSubnet Subnet = VpnSubnet.Parse(choice.Subnet);
        internal readonly CancellationTokenSource Stop = new();
        internal uint Address;
        internal bool Gateway;
        internal Channel<byte[]>? Outgoing;
        private long activeUntil;
        private TaskCompletionSource? waiting;

        // A dormant game path would otherwise wake the radio four times per
        // second. Traffic in either direction travels on the authenticated TCP
        // tunnel until the UDP probes establish two-way reachability again.
        internal void Observe(ReadOnlySpan<byte> packet)
        {
            if (!VpnGamePath.Eligible(packet, Subnet)) return;
            Volatile.Write(ref activeUntil, Environment.TickCount64 + 30_000);
            Interlocked.Exchange(ref waiting, null)?.TrySetResult();
        }

        internal Task WaitForTraffic(CancellationToken token)
        {
            if (Volatile.Read(ref activeUntil) > Environment.TickCount64) return Task.CompletedTask;
            var wake = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Volatile.Write(ref waiting, wake);
            // Don't miss a packet that raced publishing the waiter.
            return Volatile.Read(ref activeUntil) > Environment.TickCount64 ? Task.CompletedTask : wake.Task.WaitAsync(token);
        }
    }

    private readonly object gate = new();
    private readonly List<Peer> peers = [];
    private NetworkWatch? watch;
    private int latestStart;
    private ParcelFileDescriptor? adapter;
    private string installed = "";
    private volatile bool stopping;

    internal static void CheckNetwork(Context context, VpnSetting setting, IEnumerable<VpnSetting> others)
    {
        var subnet = VpnSubnet.Parse(setting.Subnet);
        if (others.Any(n => VpnSubnet.Parse(n.Subnet).Overlaps(subnet)))
            throw new ArgumentException("This subnet overlaps another joined VPN.");
        var manager = (ConnectivityManager)context.GetSystemService(ConnectivityService)!;
        var addresses = manager.GetLinkProperties(manager.ActiveNetwork)?.LinkAddresses;
        if (addresses == null) return;
        foreach (var local in addresses)
        {
            if (local.Address?.GetAddress() is not { Length: 4 } bytes || local.PrefixLength is <= 0 or > 32) continue;
            var mask = uint.MaxValue << (32 - Math.Min(local.PrefixLength, subnet.Prefix));
            if ((BinaryPrimitives.ReadUInt32BigEndian(bytes) & mask) == (subnet.Network & mask))
                throw new ArgumentException("That subnet is already in use by the current network.");
        }
    }

    public override StartCommandResult OnStartCommand(Intent? intent, StartCommandFlags flags, int startId)
    {
        if (!Phone.Client.Configured || Prepare(this) != null) { StopSelf(); return StartCommandResult.NotSticky; }
        Services.Foreground(this, 11, "Private VPN connections");
        lock (gate)
        {
            latestStart = startId;
            var wanted = Phone.Client.Current.Networks;
            foreach (var old in peers.Where(p => !wanted.Contains(p.Setting)).ToArray())
            {
                old.Stop.Cancel();
                peers.Remove(old);
                Services.Tunnels.TryRemove(old.Setting, out _);
            }
            foreach (var network in wanted.Except(peers.Select(p => p.Setting)).ToArray())
            {
                try
                {
                    CheckNetwork(this, network, peers.Select(p => p.Setting));
                    var changes = watch ??= new NetworkWatch(this);
                    var peer = new Peer(network);
                    peers.Add(peer);
                    _ = Task.Run(() => Run(peer, changes));
                }
                catch (Exception ex) { Services.Tunnels[network] = DirectoryClient.Describe(ex); }
            }
            try { Rebuild(); }
            catch (Exception) { StopSelf(); }
            if (peers.Count == 0) { StopSelf(startId); return StartCommandResult.NotSticky; }
        }
        return StartCommandResult.Sticky;
    }

    private void Rebuild()
    {
        var up = peers.Where(p => p.Address != 0).ToArray();
        var revision = string.Join(",", up.Select(p => $"{p.Setting.Site}:{p.Setting.Id}:{p.Address}"));
        if (revision == installed) return;
        if (up.Length == 0)
        {
            adapter?.Close();
            adapter = null;
            installed = "";
            return;
        }
        using var builder = new Builder(this);
        builder.SetSession("BijouShare");
        builder.SetMtu(VpnPacket.Mtu);
        builder.AddDisallowedApplication(PackageName!);
        builder.SetBlocking(false);
        foreach (var peer in up)
        {
            builder.AddAddress(VpnSubnet.Format(peer.Address), peer.Subnet.Prefix);
            builder.AddRoute(VpnSubnet.Format(peer.Subnet.Network), peer.Subnet.Prefix);
        }
        var next = builder.Establish() ?? throw new UnauthorizedAccessException("Reconnect the Android VPN.");
        var old = adapter;
        adapter = next;
        installed = revision;
        old?.Close();
        _ = Task.Run(() => ReadAdapter(next));
    }

    private void ReadAdapter(ParcelFileDescriptor tunnel)
    {
        try
        {
            var fd = tunnel.FileDescriptor!;
            using var request = new StructPollfd { Fd = fd, Events = (short)OsConstants.Pollin };
            StructPollfd[] watch = [request];
            var bytes = new byte[VpnPacket.Mtu + 1];
            while (Volatile.Read(ref adapter) == tunnel && !stopping)
            {
                int length;
                try
                {
                    if (Os.Poll(watch, 5000) == 0) continue;
                    length = Os.Read(fd, bytes, 0, bytes.Length);
                }
                catch (ErrnoException ex) when (ex.Errno == OsConstants.Eintr || ex.Errno == OsConstants.Eagain)
                { continue; }
                if (length <= 0) break;
                if (length is < 20 or > VpnPacket.Mtu) continue;
                uint source = BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(12));
                lock (gate)
                {
                    if (adapter != tunnel) return;
                    foreach (var p in peers)
                        if (p.Address == source && p.Outgoing != null && VpnPacket.AllowedAtAdapter(
                            bytes.AsSpan(0, length), p.Subnet, source, false, p.Gateway))
                            p.Outgoing.Writer.TryWrite(bytes[..length]);
                }
            }
        }
        catch (Exception) { /* Replacing the VPN descriptor wakes the old poll. */ }
        lock (gate) if (adapter == tunnel && !stopping) StopSelf();
    }

    private async Task Run(Peer peer, NetworkWatch network)
    {
        var option = peer.Setting;
        var stop = peer.Stop.Token;
        int delay = 300;
        while (!stop.IsCancellationRequested)
        {
            var change = network.Changed;
            using var path = CancellationTokenSource.CreateLinkedTokenSource(stop, change);
            var renew = false;
            try
            {
                if (!network.Available)
                {
                    Services.Tunnels[option] = "Waiting for network";
                    await Task.Delay(Timeout.Infinite, path.Token);
                }
                // A new Wi-Fi network might already use the selected VPN addresses.
                CheckNetwork(this, option, []);
                Services.Tunnels[option] = "Connecting";
                var client = Phone.Client.For(option.Site);
                using var dial = CancellationTokenSource.CreateLinkedTokenSource(path.Token);
                dial.CancelAfter(TimeSpan.FromSeconds(15));
                var connection = await client.AuxiliaryAsync(dial.Token);
                using var socket = connection.Socket;
                using var transport = connection.Transport;
                var endpoint = (IPEndPoint)socket.Client.RemoteEndPoint!;
                var gateway = Phone.Client.Catalogs.GetValueOrDefault(option.Site)?.Networks
                    .FirstOrDefault(x => x.Id == option.Id)?.GatewayStatus ?? true;
                var (address, datagram) = await VpnDhcp.LeaseAsync(transport, option.Id, peer.Subnet, client.DeviceId,
                    dial.Token, gateway, handoverId: option.HandoverId);
                dial.CancelAfter(Timeout.Infinite);
                using var games = VpnGameClient.Open(endpoint, transport, option.Id, datagram, peer.Subnet, address);
                var outgoing = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(128)
                    { SingleReader = true, FullMode = BoundedChannelFullMode.DropOldest });
                lock (gate)
                {
                    path.Token.ThrowIfCancellationRequested();
                    peer.Gateway = gateway;
                    peer.Address = address;
                    peer.Outgoing = outgoing;
                    Rebuild();
                    Services.Tunnels[option] = VpnSubnet.Format(address);
                }
                delay = 300;
                using var run = CancellationTokenSource.CreateLinkedTokenSource(transport.Retired, change);
                var token = run.Token;
                async Task Send()
                {
                    await foreach (var packet in outgoing.Reader.ReadAllAsync(token))
                    {
                        if (games != null) peer.Observe(packet);
                        if (games?.TrySend(packet) != true) await transport.SendAsync(new RelayFrame(packet), token);
                    }
                }
                ValueTask Deliver(ReadOnlyMemory<byte> data, CancellationToken ct)
                {
                    ct.ThrowIfCancellationRequested();
                    if (!VpnPacket.AllowedAtAdapter(data.Span, peer.Subnet, address, true, gateway))
                        throw new InvalidDataException("Rejected a packet outside this VPN.");
                    if (games != null) peer.Observe(data.Span);
                    lock (gate)
                    {
                        if (peer.Outgoing != outgoing || adapter == null || stop.IsCancellationRequested) return ValueTask.CompletedTask;
                        try
                        {
                            if (!MemoryMarshal.TryGetArray(data, out var buffer)) buffer = new(data.ToArray());
                            Os.Write(adapter.FileDescriptor!, buffer.Array!, buffer.Offset, buffer.Count);
                        }
                        catch (ErrnoException e) when (e.Errno == OsConstants.Eagain) { }
                    }
                    return ValueTask.CompletedTask;
                }
                async Task Receive()
                {
                    while (true)
                    {
                        var frame = await transport.ReceiveAsync<RelayFrame>(token);
                        if (frame.End) throw new EndOfStreamException();
                        await Deliver(frame.Data, token);
                    }
                }
                var tasks = new[] { Send(), Receive(), games?.RunAsync(Deliver, token, peer.WaitForTraffic) ?? Task.Delay(Timeout.Infinite, token) };
                var leaving = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                using var registration = stop.Register(() => leaving.TrySetResult());
                await Task.WhenAny(tasks.Append(leaving.Task));
                renew = transport.RetirementReason == "Expired";
                if (stop.IsCancellationRequested)
                {
                    outgoing.Writer.TryComplete();
                    using var timeout = new CancellationTokenSource(1000);
                    try { await tasks[0].WaitAsync(timeout.Token); await transport.SendAsync(new RelayFrame([], true), timeout.Token); }
                    catch (Exception) { }
                }
                await run.CancelAsync();
                await Task.WhenAll(tasks);
            }
            catch (Exception ex)
            {
                if (stop.IsCancellationRequested) break;
                if (change.IsCancellationRequested || renew) continue;
                if (ex is ArgumentException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException or
                    BijouShare.Shared.RemoteException { Code: "AccessDenied" or "DeviceBlocked" or "DeviceRejected" or
                        "InviteRequired" or "InvalidParameter" or "PendingApproval" })
                {
                    lock (gate)
                    {
                        // A dead entry would suppress future attempts after access is restored.
                        if (peers.Remove(peer))
                        {
                            Services.Tunnels[option] = DirectoryClient.Describe(ex);
                            try { Rebuild(); } catch (Exception) { StopSelf(latestStart); }
                            if (peers.Count == 0) StopSelf(latestStart);
                        }
                    }
                    break;
                }
                Services.Tunnels[option] = ex is System.OperationCanceledException ? "Reconnecting" : DirectoryClient.Describe(ex);
            }
            finally { lock (gate) peer.Outgoing = null; }
            await Task.Delay(delay, path.Token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            delay = change.IsCancellationRequested ? 300 : Math.Min(30000, delay * 2);
        }
        lock (gate) peer.Stop.Dispose();
    }

    public override void OnRevoke() { Shutdown(); base.OnRevoke(); }
    public override void OnDestroy() { Shutdown(); base.OnDestroy(); }
    private void Shutdown()
    {
        lock (gate)
        {
            if (stopping) return;
            stopping = true;
            foreach (var peer in peers)
            {
                peer.Stop.Cancel();
                Services.Tunnels.TryRemove(peer.Setting, out _);
            }
            peers.Clear();
            watch?.Dispose();
            adapter?.Close();
            adapter = null;
        }
    }
}
