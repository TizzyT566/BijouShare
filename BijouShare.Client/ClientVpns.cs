using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Client;

// A fresh authenticated catalog drives restoration. Manual joins additionally
// require a live button token from this Windows user's management console.
internal sealed partial class ClientVpns(ClientSettings settings, ILogger<ClientVpns> logger, TimeProvider? clock = null) : IHostedService
{
    private sealed record Catalog(ServerEndpoint Endpoint, VpnDescriptor[] Shares, string? Warning);
    private readonly record struct Key(string ServerId, Guid ShareId);
    private sealed class Membership(VpnJoinSetting setting, bool restore, bool gatewayStatus, CancellationToken verification)
    {
        internal readonly VpnJoinSetting Setting = setting;
        internal readonly VpnSubnet Subnet = VpnSubnet.Parse(setting.Subnet);
        internal bool Saved = restore;
        internal volatile bool GatewayStatus = gatewayStatus;
        internal readonly CancellationTokenSource Stop = CancellationTokenSource.CreateLinkedTokenSource(verification);
        internal Task Worker = Task.CompletedTask;
        internal string Status = restore ? "Restoring" : "Joining";
        internal string? Address;
        internal VpnGameClient? Games;
    }
    private readonly Lock gate = new();
    private readonly Dictionary<string, Catalog> catalogs = [];
    private readonly Dictionary<Key, Membership> joined = [];
    private readonly Dictionary<Key, string> errors = [];
    private readonly Dictionary<Key, long> retryAfter = [];
    private bool stopping;

    internal bool HasMemberships { get { lock (gate) return joined.Count > 0 || settings.VpnJoinSnapshot().Length > 0; } }

    internal string[] WatchedServers()
    {
        lock (gate) return joined.Keys.Select(k => k.ServerId)
            .Concat(settings.VpnJoinSnapshot().Select(s => s.ServerId)).Distinct().ToArray();
    }

    internal void Update(ServerEndpoint endpoint, VpnDescriptor[]? shares, string? error, bool transient, bool revoked = false)
    {
        var server = endpoint.TrustedServerId!;
        lock (gate)
        {
            if (stopping || !settings.ServerSnapshot().Contains(endpoint)) return;
            if (transient && !revoked && catalogs.TryGetValue(server, out var old) && old.Endpoint == endpoint)
            {
                catalogs[server] = old with { Warning = error };
                InvalidateButtons((key, _) => key.ServerId == server);
                return;
            }
            if (error == null && shares != null)
            {
                try
                {
                    if (shares.Length > 1024 || shares.Any(v => v is null || v.Id == Guid.Empty ||
                        string.IsNullOrWhiteSpace(v.Name) || v.Name.Length > 100 || v.Name.Any(char.IsControl)) ||
                        shares.DistinctBy(v => v.Id).Count() != shares.Length)
                        throw new ArgumentException();
                    var networks = shares.Select(v => VpnSubnet.Parse(v.Subnet)).OrderBy(s => s.Network).ToArray();
                    for (int i = 1; i < networks.Length; i++)
                        if (networks[i - 1].Overlaps(networks[i])) throw new ArgumentException();
                }
                catch (ArgumentException) { error = "Invalid VPN catalog. Check server network settings."; }
            }
            var visible = error == null && !revoked ? shares ?? [] : [];
            var byId = visible.ToDictionary(v => v.Id);
            InvalidateButtons((key, button) => key.ServerId == server &&
                (button.Verification != endpoint.VerificationToken || byId.GetValueOrDefault(key.ShareId) != button.Share));
            catalogs[server] = new(endpoint, visible, error ?? (shares == null ? "Update this server to use VPN shares." : null));
            foreach (var (key, running) in joined)
            {
                if (key.ServerId != server) continue;
                var share = visible.FirstOrDefault(v => v.Id == key.ShareId);
                if (share == null || share.Subnet != running.Subnet.ToString()) _ = running.Stop.CancelAsync();
                else running.GatewayStatus = share.GatewayStatus;
            }
            if (!revoked && (error != null || transient || shares == null)) return;
            foreach (var key in errors.Keys.Where(k => k.ServerId == server && !byId.ContainsKey(k.ShareId)).ToArray())
            {
                errors.Remove(key);
                retryAfter.Remove(key);
            }
            foreach (var saved in settings.VpnJoinSnapshot().Where(s => s.ServerId == server))
            {
                var key = new Key(server, saved.ShareId);
                if (!byId.TryGetValue(saved.ShareId, out var current) || current.Subnet != saved.Subnet)
                {
                    Retire(saved);
                    if (current != null) errors[key] = "The network changed. Review the new subnet and join again.";
                    continue;
                }
                if (joined.ContainsKey(key) || Environment.TickCount64 < retryAfter.GetValueOrDefault(key)) continue;
                try { Start(endpoint, key, saved, current.GatewayStatus, restore: true); }
                catch (ArgumentException) when (!settings.ServerSnapshot().Contains(endpoint)) { return; }
            }
        }
    }

    private void Retire(VpnJoinSetting setting)
    {
        try { settings.ForgetVpn(setting); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or
            ArgumentException or CryptographicException or InvalidOperationException or System.Security.SecurityException)
        {
            logger.LogWarning("Unable to clear saved VPN membership ({Reason})", ex.GetType().Name);
        }
        finally { _ = setting.RevokeAsync(); }
    }

    internal object Snapshot()
    {
        lock (gate)
        {
            var endpoints = settings.ServerSnapshot().DistinctBy(e => e.TrustedServerId).ToArray();
            var saved = settings.VpnJoinSnapshot().ToDictionary(s => new Key(s.ServerId, s.ShareId));
            var reserved = saved.Values.Select(s => VpnSubnet.Parse(s.Subnet)).Concat(joined.Values.Select(v => v.Subnet)).ToArray();
            var rows = new List<object>();
            var warnings = new List<string>();
            foreach (var endpoint in endpoints)
            {
                var id = endpoint.TrustedServerId!;
                var name = endpoint.PresentedServerName ?? endpoint.Name;
                catalogs.TryGetValue(id, out var catalog);
                if (catalog == null) warnings.Add(name + " · Checking available VPNs…");
                else if (catalog.Warning != null) warnings.Add(name + " · " + catalog.Warning);
                // An offline server must never hide the Leave button for a saved membership.
                var available = catalog?.Shares ?? [];
                var missing = saved.Values.Where(s => s.ServerId == id && available.All(v => v.Id != s.ShareId))
                    .Select(s => new VpnDescriptor(s.ShareId, s.Name, s.Subnet));
                foreach (var vpn in available.Concat(missing))
                {
                    var key = new Key(id, vpn.Id);
                    joined.TryGetValue(key, out var running);
                    var remembered = saved.ContainsKey(key);
                    var subnet = VpnSubnet.Parse(vpn.Subnet);
                    var conflict = !remembered && running == null && reserved.Any(subnet.Overlaps);
                    rows.Add(new { serverId = id, serverName = name, shareId = vpn.Id, vpn.Name, vpn.Subnet,
                        mask = VpnSubnet.Format(subnet.Mask), address = running?.Address,
                        status = running?.Status ?? (remembered ? "Waiting to reconnect" : null), remembered,
                        gameTransport = running?.Status == "Connected" ? running.Games?.Active == true ? "UDP" : "TCP" : null,
                        gateway = running is { Status: "Connected", GatewayStatus: true } && !running.Stop.IsCancellationRequested
                            ? VpnSubnet.Format(running.Subnet.Gateway) : null,
                        joined = running != null || remembered, available = !conflict && catalog is { Warning: null },
                        error = conflict ? "Overlaps a VPN already joined on this PC." : errors.GetValueOrDefault(key) });
                }
            }
            return new { vpns = rows, warnings };
        }
    }

    // Both token issuance and redemption must use the current catalog and reservations.
    private (ServerEndpoint Endpoint, VpnDescriptor Share) JoinTarget(Key key, string? subnet)
    {
        ServerIdentityNaming.ValidateId(key.ServerId);
        if (stopping || !catalogs.TryGetValue(key.ServerId, out var catalog) || catalog.Warning != null ||
            !settings.ServerSnapshot().Contains(catalog.Endpoint) || catalog.Endpoint.VerificationToken.IsCancellationRequested ||
            catalog.Shares.FirstOrDefault(v => v.Id == key.ShareId) is not { } share || share.Subnet != subnet)
            throw new ArgumentException("This VPN is unavailable or has changed. Refresh and review the network before joining.");
        var network = VpnSubnet.Parse(share.Subnet);
        var saved = settings.VpnJoinSnapshot();
        if (joined.ContainsKey(key) || saved.Any(s => s.ServerId == key.ServerId && s.ShareId == key.ShareId))
            throw new ArgumentException("This VPN is already joined or changing state. Refresh the VPN list.");
        if (joined.Values.Any(v => v.Subnet.Overlaps(network)) ||
            saved.Any(s => VpnSubnet.Parse(s.Subnet).Overlaps(network)))
            throw new ArgumentException("The address range conflicts with another joined VPN. Leave that VPN first.");
        return (catalog.Endpoint, share);
    }

    private void Start(ServerEndpoint endpoint, Key key, VpnJoinSetting setting, bool gatewayStatus, bool restore)
    {
        var view = settings.ForServer(endpoint);
        var membership = new Membership(setting, restore, gatewayStatus, view.VerificationToken);
        InvalidateButtons((k, button) => k == key || membership.Subnet.Overlaps(VpnSubnet.Parse(button.Share.Subnet)));
        errors.Remove(key);
        retryAfter.Remove(key);
        joined.Add(key, membership);
        membership.Worker = Task.Run(() => RunAsync(view, key, membership));
    }

    internal async Task LeaveAsync(string serverId, Guid shareId)
    {
        ServerIdentityNaming.ValidateId(serverId);
        Task stop = Task.CompletedTask, revoke = Task.CompletedTask;
        try
        {
            lock (gate)
            {
                var key = new Key(serverId, shareId);
                errors.Remove(key);
                retryAfter.Remove(key);
                if (joined.TryGetValue(key, out var membership))
                {
                    membership.Status = "Leaving";
                    _ = membership.Stop.CancelAsync();
                    stop = membership.Worker;
                }
                var saved = settings.VpnJoinSnapshot().SingleOrDefault(s => s.ServerId == serverId && s.ShareId == shareId);
                if (saved != null)
                {
                    revoke = saved.RevokeAsync();
                    settings.ForgetVpn(saved);
                }
            }
        }
        finally { await Task.WhenAll(stop, revoke); }
    }

    public Task StartAsync(CancellationToken token) => Task.CompletedTask;
    public Task StopAsync(CancellationToken token)
    {
        lock (gate)
        {
            stopping = true;
            views.Clear();
            foreach (var member in joined.Values) _ = member.Stop.CancelAsync();
            return Task.WhenAll(joined.Values.Select(m => m.Worker)).WaitAsync(token);
        }
    }

    private static async Task<SecureTransport> ConnectAsync(TcpClient socket, ClientSettings view, CancellationToken token)
    {
        var key = UserSecrets.Unprotect(view.ProtectedPrivateKey);
        try
        {
            using var kem = view.OpenIdentityKem();
            return await AuthenticatedClient.ConnectAsync(socket, view.Host, view.Port, view.DeviceId, key, kem, view.TrustedServerId!, token);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private async Task RunAsync(ClientSettings view, Key key, Membership membership)
    {
        var stop = membership.Stop.Token;
        VpnAdapter? adapter = null;
        string? failure = null;
        uint address = 0;
        long interrupted = 0;
        int backoff = 100;
        long connectedAt = 0;
        try
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
                    timeout.CancelAfter(TimeSpan.FromSeconds(view.RequestTimeoutSeconds));
                    var connected = await AuthenticatedClient.OpenAsync(s => ConnectAsync(s, view, timeout.Token), timeout.Token);
                    using var socket = connected.Socket;
                    using var remote = connected.Transport;
                    var (offered, datagramId) = await VpnDhcp.LeaseAsync(remote, key.ShareId, membership.Subnet, view.DeviceId,
                        timeout.Token, membership.GatewayStatus);
                    var endpoint = (IPEndPoint)socket.Client.RemoteEndPoint!;
                    try
                    {
                        if (adapter != null && address != offered)
                        {
                            // DHCP may change the lease after a restart. The approved subnet
                            // remains fixed and the service validates this new address again.
                            await adapter.DisposeAsync();
                            adapter = null;
                        }
                        if (adapter is null)
                        {
                            lock (gate) membership.Status = membership.Saved ? "Restoring" : "Creating adapter";
                            address = offered;
                            adapter = await VpnAdapter.OpenAsync(key.ServerId, key.ShareId, membership.Subnet, address,
                                endpoint.Address, membership.Setting.Grant, membership.Saved, stop);
                            lock (gate)
                            {
                                stop.ThrowIfCancellationRequested();
                                if (!membership.Saved)
                                {
                                    settings.RememberVpn(membership.Setting);
                                    membership.Saved = true;
                                }
                            }
                        }
                    }
                    catch
                    {
                        await ReleaseAsync(remote);
                        throw;
                    }
                    using var games = VpnGameClient.Open(endpoint, remote, key.ShareId, datagramId, membership.Subnet, address);
                    lock (gate)
                    {
                        membership.Games = games;
                        membership.Status = "Connected";
                        membership.Address = VpnSubnet.Format(address);
                    }
                    interrupted = 0;
                    backoff = 100;
                    connectedAt = Environment.TickCount64;
                    await PumpAsync(remote, adapter, membership, address, games, stop);
                }
                catch (Exception ex) when (adapter != null && membership.Saved && !stop.IsCancellationRequested && Transient(ex))
                {
                    if (interrupted == 0) interrupted = Environment.TickCount64;
                    if (Environment.TickCount64 - interrupted > 120_000)
                        throw new IOException("The VPN server did not reconnect.");
                    lock (gate) membership.Status = "Reconnecting";
                    // Reattach immediately after a stable session rotates. Repeated
                    // failures still back off to avoid a tight handshake loop.
                    if (connectedAt != 0 && Environment.TickCount64 - connectedAt >= 4000)
                    {
                        connectedAt = 0;
                        continue;
                    }
                    connectedAt = 0;
                    await Task.Delay(backoff, stop);
                    backoff = Math.Min(5000, backoff * 2);
                }
            }
        }
        catch (Exception ex)
        {
            if (!stop.IsCancellationRequested)
            {
                failure = Describe(ex);
                if (membership.Saved && ex is VpnRestoreDeniedException or
                    RemoteException { Code: "DeviceBlocked" or "DeviceRejected" or "PendingApproval" or "InviteRequired" or "AccessDenied" })
                {
                    lock (gate)
                    {
                        if (!stop.IsCancellationRequested) Retire(membership.Setting);
                        membership.Saved = false;
                    }
                }
                logger.LogWarning("VPN connection ended ({Reason})", ex.GetType().Name);
            }
        }
        finally
        {
            try { if (adapter != null) await adapter.DisposeAsync(); }
            catch (Exception ex) { logger.LogWarning("VPN adapter shutdown failed ({Reason})", ex.GetType().Name); }
            if (!membership.Saved && adapter != null) await membership.Setting.RevokeAsync();
            lock (gate)
            {
                if (failure != null && !stop.IsCancellationRequested)
                {
                    if (membership.Saved)
                    {
                        retryAfter[key] = Environment.TickCount64 + 15_000;
                        failure += " Retrying automatically.";
                    }
                    errors[key] = failure;
                }
                joined.Remove(key);
                membership.Stop.Dispose();
            }
        }
    }

    private static bool Transient(Exception ex) => ex switch
    {
        RemoteException remote => remote.Code is "ServerBusy" or "Disconnected" or "GenerationChanged" or "VpnAlreadyJoined",
        IOException or SocketException or OperationCanceledException or ObjectDisposedException => true,
        _ => false
    };

    private static async Task ReleaseAsync(SecureTransport remote)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(1));
        try { await remote.SendAsync(new RelayFrame([], End: true), timeout.Token); }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException or OperationCanceledException) { }
    }

    private static string Describe(Exception ex) => ex switch
    {
        RemoteException remote => remote.Code switch
        {
            "VpnFull" => "This VPN has no free addresses.",
            "VpnAlreadyJoined" => "This device is already connected to the VPN.",
            "AccessDenied" or "DeviceBlocked" => "Your device no longer has access to this VPN.",
            _ => "The VPN server declined the connection. Refresh the list and try again."
        },
        CryptographicException => "Could not verify the encrypted VPN connection.",
        OperationCanceledException => "VPN setup was canceled or timed out.",
        ArgumentException or InvalidDataException or InvalidOperationException or IOException or
            UnauthorizedAccessException or System.ComponentModel.Win32Exception => ex.Message,
        _ => "Could not start the VPN. Check Wintun and the BijouShare Client service."
    };

    private static async Task PumpAsync(SecureTransport remote, VpnAdapter adapter, Membership membership, uint address,
        VpnGameClient? games, CancellationToken stop)
    {
        // Canceling ReceiveAsync also closes the encrypted transport. Keep the
        // reader alive long enough to explicitly release a lease on Leave.
        using var life = CancellationTokenSource.CreateLinkedTokenSource(remote.Retired);
        var leaving = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var registration = stop.Register(() => leaving.TrySetResult());
        async Task Upload()
        {
            while (true)
            {
                ArraySegment<byte> bytes;
                try { bytes = await adapter.ReadAsync(life.Token); }
                catch (IOException ex) when (!life.IsCancellationRequested) { throw new InvalidOperationException("The VPN adapter closed. Join again.", ex); }
                if (!VpnPacket.AllowedAtAdapter(bytes.AsSpan(), membership.Subnet, address, inbound: false, membership.GatewayStatus)) continue;
                if (stop.IsCancellationRequested) return;
                if (games?.TrySend(bytes.AsSpan()) == true) continue;
                await remote.SendAsync(new RelayFrame(bytes.ToArray()), life.Token);
            }
        }
        async Task Download()
        {
            while (true)
            {
                var frame = await remote.ReceiveAsync<RelayFrame>(life.Token);
                if (frame.End) throw new InvalidDataException("The server ended this VPN connection.");
                if (!VpnPacket.AllowedAtAdapter(frame.Data, membership.Subnet, address, inbound: true, membership.GatewayStatus))
                    throw new InvalidDataException("The server returned an invalid VPN packet.");
                await Deliver(frame.Data, life.Token);
            }
        }
        async ValueTask Deliver(ReadOnlyMemory<byte> packet, CancellationToken cancellation)
        {
            try { await adapter.WriteAsync(packet, cancellation); }
            catch (IOException ex) when (!life.IsCancellationRequested) { throw new InvalidOperationException("The VPN adapter closed. Join again.", ex); }
        }
        var gameTraffic = games?.RunAsync(Deliver, life.Token) ?? Task.Delay(Timeout.Infinite, life.Token);
        var up = Upload();
        var down = Download();
        var first = await Task.WhenAny(up, down, gameTraffic, leaving.Task);
        if (stop.IsCancellationRequested || first.Exception?.GetBaseException() is InvalidOperationException)
            await ReleaseAsync(remote);
        await life.CancelAsync();
        try { await Task.WhenAll(up, down, gameTraffic); }
        catch { await first; throw; }
    }
}
