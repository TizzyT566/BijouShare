using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using BijouShare.Shared;

namespace BijouShare.Client;

public sealed partial class ClientSettings
{
    internal void RestoreChildren(string host, int port, string? mountPoint)
    {
        lock (persistenceGate)
        {
            var root = ServerSnapshot(mountPoint ?? MountPoint).SingleOrDefault(s => s.ParentId == null && SameAddress(s, host, port))
                ?? throw new ArgumentException("The parent is no longer configured on this drive.");
            var previous = root.HiddenChildren;
            root.HiddenChildren = [];
            try { PersistChange(); }
            catch { root.HiddenChildren = previous; throw; }
        }
    }

    private static void ValidateChild(FederatedServer server, string parentId)
    {
        ServerIdentityNaming.ValidateId(parentId);
        if (server == null || ServerIdentityNaming.ValidateId(server.Id) == parentId ||
            server.Addresses is not { Length: <= 2 } || server.Addresses.Length == 0 && !server.Relay)
            throw new InvalidDataException("Invalid child route.");
        ServerIdentityNaming.ValidateName(server.Name);
        foreach (var address in server.Addresses)
        {
            ArgumentNullException.ThrowIfNull(address);
            address.Validate();
        }
    }

    // Save discovery on each drive containing the parent. Never replace an
    // independently configured server or delete a route because a catalog shrank.
    internal bool DiscoverChildren(ServerEndpoint source, FederatedServer[] catalog)
    {
        lock (persistenceGate)
        {
            if (source.ParentId != null || source.TrustedServerId is not { } id || !Servers.Contains(source)) return false;
            if (catalog.Length > 128) throw new InvalidDataException("Too many advertised children.");
            foreach (var child in catalog) ValidateChild(child, id);
            var previous = Servers.ToArray();
            var changed = new Dictionary<ServerEndpoint, FederatedServer?>();
            try
            {
                foreach (var owner in previous.Where(s => s.TrustedServerId == id && s.ParentId == null))
                {
                    var letter = owner.MountPoint ?? MountPoint;
                    foreach (var child in catalog)
                    {
                        if (owner.HiddenChildren.Contains(child.Id)) continue;
                        var peers = ServerSnapshot(letter);
                        var target = peers.FirstOrDefault(s => s.TrustedServerId == child.Id);
                        if (target == null)
                        {
                            // Stable local key for disconnect/lookup even for a relay-only child.
                            string key = child.Id[..32] + ".bijou.invalid";
                            if (Servers.Count >= 64 || peers.Any(s => SameAddress(s, key, 7443))) continue;
                            target = UpsertServer(key, 7443, letter.Length == 0 ? null : letter);
                            SetTrustedServerId(target, child.Id);
                            target.ParentId = id;
                        }
                        if (target.ParentId != id) continue;
                        var old = target.Federation;
                        if (old != null && old.Name == child.Name && old.Relay == child.Relay && old.Addresses.SequenceEqual(child.Addresses)) continue;
                        changed.TryAdd(target, old);
                        target.Federation = child;
                    }
                }
                if (changed.Count == 0) return false;
                PersistChange();
                return true;
            }
            catch
            {
                foreach (var pair in changed) pair.Key.Federation = pair.Value;
                Servers.Clear();
                Servers.AddRange(previous);
                throw;
            }
        }
    }

    internal async Task<(TcpClient Socket, SecureTransport Transport)> OpenRoutedAsync(byte[] key, HybridKem kem,
        CancellationToken token, bool primary = false, string? invite = null)
    {
        var target = endpoint ?? throw new RemoteException("ServerLinkRequired");
        var id = TrustedServerId ?? throw new RemoteException("ServerLinkRequired");
        var route = target.Federation;
        string? name = primary ? DeviceName : null;
        async Task<(TcpClient, SecureTransport)> Open(string label, Func<TcpClient, Task<SecureTransport>> connect)
        {
            var started = Stopwatch.GetTimestamp();
            var result = await AuthenticatedClient.OpenAsync(connect, token);
            if (primary) target.Route = new(label, (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds);
            return result;
        }
        if (route == null)
            return await Open("Direct", s => AuthenticatedClient.ConnectCoreAsync(s, Host, Port, DeviceId, name,
                key, kem, token, id, invite, true));

        var relay = parent?.ServerSnapshot(MountPoint).FirstOrDefault(s => s.ParentId == null && s.TrustedServerId == target.ParentId);
        foreach (var address in route.Addresses)
        {
            bool reached = false;
            try
            {
                return await Open("Direct", async s =>
                {
                    using var attempt = CancellationTokenSource.CreateLinkedTokenSource(token);
                    attempt.CancelAfter(TimeSpan.FromMilliseconds(850));
                    var ips = await Dns.GetHostAddressesAsync(address.Host, attempt.Token);
                    // An explicitly configured loopback parent can link another
                    // local instance. Remote servers cannot redirect to localhost.
                    bool local = IPAddress.TryParse(relay?.Host, out var ownerIp) && IPAddress.IsLoopback(ownerIp)
                        && IPAddress.TryParse(address.Host, out var directIp) && IPAddress.IsLoopback(directIp);
                    var usable = ips.Where(ip => IsUnicast(ip) || local && IPAddress.IsLoopback(ip)).ToArray();
                    if (usable.Length == 0) throw new SocketException((int)SocketError.HostUnreachable);
                    await s.ConnectAsync(usable, address.Port, attempt.Token);
                    // Once TCP is established, a failed identity check or enrollment
                    // must not be retried through an alternative route.
                    reached = true;
                    return await AuthenticatedClient.ConnectCoreAsync(s, address.Host, address.Port, DeviceId, name,
                        key, kem, token, id, null, true, s.GetStream());
                });
            }
            catch (Exception e) when (!reached && !token.IsCancellationRequested && e is SocketException or OperationCanceledException) { }
        }
        if (!route.Relay || relay == null) throw new IOException("The child's direct endpoints are unreachable.");
        return await Open("Relayed", s => FederationStream.ConnectAsync(s, relay.Host, relay.Port,
            relay.TrustedServerId!, id, DeviceId, name, key, kem, token));
    }

    private static bool IsUnicast(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
            ip.IsIPv6LinkLocal || ip.IsIPv6Multicast) return false;
        if (ip.AddressFamily == AddressFamily.InterNetworkV6) return true;
        var bytes = ip.GetAddressBytes();
        return bytes[0] is > 0 and < 224 && !(bytes[0] == 169 && bytes[1] == 254);
    }
}
