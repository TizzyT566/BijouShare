using System.Buffers.Binary;
using System.Net;
using System.Threading.Channels;
using BijouShare.Shared;

namespace BijouShare.Server;

// The router only forwards between authenticated, leased peers on the same
// export. It never opens a host socket to a destination from an inner packet.
internal sealed class VpnRouter(StateStore store, AuditLog audit)
{
    private readonly Lock gate = new();
    private readonly Dictionary<Guid, Network> networks = [];
    private readonly VpnDatagramHub datagrams = new();

    private sealed class Network(VpnSubnet subnet)
    {
        internal readonly VpnSubnet Subnet = subnet;
        internal readonly Dictionary<Guid, Lease> Leases = [];
        internal readonly Dictionary<uint, Lease> Addresses = [];
        internal uint Next = subnet.Gateway + 1;

        internal void Release(Lease lease)
        {
            Leases.Remove(lease.Device.EnrollmentId);
            Addresses.Remove(lease.Address);
        }

        internal Lease Offer(Device device, long now)
        {
            if (Leases.TryGetValue(device.EnrollmentId, out var prior)) return prior;
            var capacity = Subnet.Broadcast - Subnet.Gateway - 1;
            if (Leases.Count >= capacity) throw new RemoteException("VpnFull");
            while (Addresses.ContainsKey(Next)) Advance();
            var lease = new Lease(device, Next, now + 10_000);
            Advance();
            Leases.Add(device.EnrollmentId, lease);
            Addresses.Add(lease.Address, lease);
            return lease;
        }

        private void Advance()
        {
            if (++Next >= Subnet.Broadcast) Next = Subnet.Gateway + 1;
        }
    }

    private sealed class Lease(Device device, uint address, long expires)
    {
        internal readonly Guid Id = Guid.NewGuid();
        internal readonly Device Device = device;
        internal readonly uint Address = address;
        internal long Expires = expires;
        internal Peer? Active;
        // Reverse traffic is bound to the lifetime of both leases, even if the
        // same enrollment leaves and returns with the same IP address.
        internal readonly Dictionary<ReverseFlow, Reply> Replies = [];
    }

    private readonly record struct ReverseFlow(Guid Origin, int Source, int Destination, bool Udp);
    private readonly record struct Reply(long Expires, bool Broadcast);
    private readonly record struct Delivery(byte[] Data, long Revision);

    private sealed class Peer(Guid id, Network network, Lease lease, SecureTransport transport, CancellationTokenSource stop)
    {
        internal readonly Guid Id = id;
        internal bool AcceptEcho { get; init; }
        internal Guid HandoverId { get; init; }
        internal VpnDatagramHub.Registration? Games;
        internal readonly Network Network = network;
        internal readonly Lease Lease = lease;
        internal readonly SecureTransport Transport = transport;
        internal readonly CancellationTokenSource Stop = stop;
        internal readonly Channel<Delivery> Outgoing = Channel.CreateBounded<Delivery>(new BoundedChannelOptions(128)
        {
            SingleReader = true, SingleWriter = false, FullMode = BoundedChannelFullMode.Wait
        });
        internal VpnGrant? Grant;
        internal long Revision = -1;
        internal readonly long JoinedAt = Environment.TickCount64;
        internal long NextEcho;
        internal int EchoCredit;
        internal long NextBroadcast;
        internal int BroadcastCredit = 64;
        internal long Sent, Received, Dropped;
    }

    private (Network, Lease) Reserve(Guid id, Device device, VpnSubnet subnet)
    {
        lock (gate)
        {
            var now = Environment.TickCount64;
            foreach (var (key, previous) in networks.ToArray())
            {
                foreach (var old in previous.Leases.Values.Where(l => l.Active is null && l.Expires <= now).ToArray())
                    previous.Release(old);
                if (previous.Leases.Count == 0) networks.Remove(key);
            }
            if (!networks.TryGetValue(id, out var network) || network.Subnet != subnet)
            {
                if (network != null)
                    foreach (var old in network.Leases.Values) _ = old.Active?.Stop.CancelAsync();
                networks[id] = network = new(subnet);
            }
            return (network, network.Offer(device, now));
        }
    }

    private static uint ValidateRequest(RpcRequest request, Guid id, Device device, VpnSubnet subnet,
        uint? transaction = null, uint address = 0)
    {
        var discover = transaction is null;
        var metadata = request with { Data = null, DataOffset = 0, BorrowedCount = -1, OwnsFrame = false };
        var expected = new RpcRequest
        {
            Handle = id, VpnVersion = VpnDhcp.Version, RequestId = discover ? 1 : 2,
            AcceptVpnEcho = discover && request.AcceptVpnEcho,
            AcceptVpnDatagrams = discover && request.AcceptVpnDatagrams,
            VpnHandoverId = discover ? request.VpnHandoverId : Guid.Empty,
            AcceptCompression = discover && request.AcceptCompression,
            Operation = discover ? "OpenVpn" : "RequestVpnLease"
        };
        if (id == Guid.Empty || metadata != expected || request.DataCount != 300 || request.Data is null)
            throw new InvalidDataException("Invalid VPN request.");
        var data = request.Data.AsSpan(request.DataOffset, request.DataCount);
        var xid = transaction ?? BinaryPrimitives.ReadUInt32BigEndian(data[4..]);
        VpnDhcp.Require(data, discover ? VpnDhcp.Discover : VpnDhcp.Request, xid, device.PublicIdentity, subnet, address);
        return xid;
    }

    internal async Task ServeAsync(SecureTransport transport, RpcRequest first, Device device, CancellationToken token,
        IPEndPoint local, IPAddress remoteAddress)
    {
        var id = first.Handle;
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
        using var setup = CancellationTokenSource.CreateLinkedTokenSource(token);
        setup.CancelAfter(TimeSpan.FromSeconds(10));
        Peer? peer = null;
        var sequence = 1;
        var joined = false;
        try
        {
            var grant = store.AuthorizeVpn(device, id);
            var subnet = grant.Subnet;
            var xid = ValidateRequest(first, id, device, subnet);
            transport.CompressRelay = first.AcceptCompression && grant.Compression;
            var (network, lease) = Reserve(id, device, subnet);
            Task ReplyAsync(byte type) => transport.SendAsync(new RpcResponse
            {
                RequestId = sequence, VpnVersion = VpnDhcp.Version,
                Compression = type == VpnDhcp.Ack && transport.CompressRelay,
                VpnDatagramId = type == VpnDhcp.Ack ? peer?.Games?.Id ?? Guid.Empty : Guid.Empty,
                Data = VpnDhcp.Message(type, xid, device.PublicIdentity, subnet, lease.Address)
            }, setup.Token);
            await ReplyAsync(VpnDhcp.Offer);
            sequence = 2;
            var request = await transport.ReceiveAsync<RpcRequest>(setup.Token);
            try { ValidateRequest(request, id, device, subnet, xid, lease.Address); }
            finally { request.ReleasePayload(); }

            lock (gate)
            {
                transport.DemandActive();
                if (networks.GetValueOrDefault(id) != network || network.Addresses.GetValueOrDefault(lease.Address) != lease ||
                    !lease.Device.HasSameIdentity(device) || store.AuthorizeVpn(device, id).Subnet != subnet)
                    throw new UnauthorizedAccessException();
                if (lease.Active is { } existing && !existing.Stop.IsCancellationRequested && !existing.Transport.Retired.IsCancellationRequested)
                {
                    // A phone may lose its route before TCP can signal closure.
                    // Only the same authenticated enrollment and saved join can
                    // replace that socket. Current() fences off the retired peer.
                    if (first.VpnHandoverId == Guid.Empty || first.VpnHandoverId != existing.HandoverId)
                        throw new RemoteException("VpnAlreadyJoined");
                    _ = existing.Stop.CancelAsync();
                }
                peer = lease.Active = new(id, network, lease, transport, lifetime)
                    { AcceptEcho = first.AcceptVpnEcho, HandoverId = first.VpnHandoverId };
                lease.Expires = Environment.TickCount64 + VpnDhcp.LeaseSeconds * 1000L;
            }
            if (first.AcceptVpnDatagrams)
                peer.Games = datagrams.Register(local, remoteAddress, transport, id, bytes => ReceiveGame(peer, bytes));
            await ReplyAsync(VpnDhcp.Ack);
            joined = true;
            audit.WriteFrequent(device, "VpnJoin", id.ToString(), detail: $"{grant.Name} · {VpnSubnet.Format(lease.Address)}");
            var gateway = new VpnGateway(subnet, lease.Address, revision => StatusPage(peer, revision),
                (data, revision) => store.Revision == revision && peer.Outgoing.Writer.TryWrite(new(data, revision)));
            var send = SendAsync(peer);
            var receive = ReceiveAsync(peer, gateway);
            var watch = WatchAsync(peer, gateway);
            await Task.WhenAny(send, receive, watch);
            await lifetime.CancelAsync();
            try { await Task.WhenAll(send, receive, watch); }
            catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
        }
        catch (Exception ex) when (!joined && ex is (UnauthorizedAccessException or InvalidDataException or RemoteException))
        {
            var code = ex is RemoteException remote ? remote.Code :
                ex is UnauthorizedAccessException ? "AccessDenied" : "InvalidParameter";
            audit.WriteFrequent(device, "VpnJoin", id.ToString(), code);
            await transport.SendAsync(RpcResponse.Fail(code) with { RequestId = sequence }, setup.Token);
        }
        catch (InvalidDataException) when (joined)
        {
            audit.WriteFrequent(device, "VpnPacket", id.ToString(), "InvalidParameter");
        }
        finally
        {
            if (peer is not null)
            {
                peer.Games?.Dispose();
                lock (gate)
                {
                    if (peer.Lease.Active == peer) peer.Lease.Active = null;
                    peer.Outgoing.Writer.TryComplete();
                }
                audit.WriteFrequent(device, "VpnLeave", id.ToString(),
                    detail: $"Received {peer.Received} bytes · Sent {peer.Sent} bytes · Dropped {peer.Dropped} packets");
            }
        }
    }

    internal sealed record AdminMember(string Name, string Fingerprint, string Address, long ConnectedSeconds,
        long FromDevice, long ToDevice, long Dropped);
    internal sealed record AdminNetwork(Guid Id, string Name, bool Enabled, string Subnet, string Gateway, string Broadcast,
        uint Capacity, int Reserved, List<AdminMember> Members);

    // The management console sees all configured networks. Read in the same
    // lock order as forwarding and keep unconnected reservations anonymous.
    internal AdminNetwork[] Overview()
    {
        lock (gate)
            return store.Read(state =>
            {
                var revision = store.Revision;
                var now = Environment.TickCount64;
                return state.Vpns.Select(share =>
                {
                    var subnet = VpnSubnet.Parse(share.Subnet);
                    List<AdminMember> members = [];
                    var reserved = 0;
                    if (share.Enabled && networks.TryGetValue(share.Id, out var network) && network.Subnet == subnet)
                    {
                        foreach (var lease in network.Addresses.Values)
                        {
                            if (lease.Expires <= now) continue;
                            if (lease.Active is not { } peer || Current(peer, revision) is not { } access)
                            {
                                reserved++;
                                continue;
                            }
                            members.Add(new(access.MemberName, lease.Device.PublicIdentity, VpnSubnet.Format(lease.Address),
                                (now - peer.JoinedAt) / 1000, Volatile.Read(ref peer.Received), Volatile.Read(ref peer.Sent),
                                Volatile.Read(ref peer.Dropped)));
                        }
                    }
                    return new AdminNetwork(share.Id, share.Name, share.Enabled, share.Subnet, VpnSubnet.Format(subnet.Gateway),
                        VpnSubnet.Format(subnet.Broadcast), subnet.Broadcast - subnet.Gateway - 1, reserved, members);
                }).ToArray();
            });
    }

    private byte[]? StatusPage(Peer requester, long revision)
    {
        VpnGrant requesterGrant;
        List<VpnStatusMember> members = [];
        lock (gate)
        {
            if (store.Revision != revision || Current(requester, revision) is not { } grant) return null;
            requesterGrant = grant;
            var now = Environment.TickCount64;
            foreach (var lease in requester.Network.Addresses.Values)
            {
                if (lease.Active is not { } peer || Current(peer, revision) is not { } access) continue;
                members.Add(new(lease.Address, access.MemberName, lease.Device.PublicIdentity, (now - peer.JoinedAt) / 1000));
            }
        }
        // Format outside the forwarding lock. Stale responses are discarded before transmission.
        return VpnStatusPage.Render(requesterGrant, requester.Lease.Address, members);
    }

    private async Task WatchAsync(Peer peer, VpnGateway gateway)
    {
        while (true)
        {
            await Task.Delay(1000, peer.Stop.Token);
            lock (gate)
                if (Current(peer, store.Revision) is null) return;
            gateway.Tick(store.Revision);
        }
    }

    private async Task SendAsync(Peer peer)
    {
        await foreach (var item in peer.Outgoing.Reader.ReadAllAsync(peer.Stop.Token))
        {
            if (item.Revision != store.Revision) continue;
            await peer.Transport.SendAsync(new RelayFrame(item.Data), peer.Stop.Token);
            Interlocked.Add(ref peer.Sent, item.Data.Length);
        }
    }

    private async Task ReceiveAsync(Peer peer, VpnGateway gateway)
    {
        while (true)
        {
            var frame = await peer.Transport.ReceiveAsync<RelayFrame>(peer.Stop.Token);
            if (frame.End)
            {
                lock (gate)
                    if (peer.Lease.Active == peer)
                    {
                        peer.Lease.Active = null;
                        peer.Network.Release(peer.Lease);
                    }
                return;
            }
            Interlocked.Add(ref peer.Received, frame.Data.Length);
            var subnet = peer.Network.Subnet;
            var echo = frame.Data.Length > 9 && frame.Data[9] == 1;
            if (echo)
            {
                if (!VpnPacket.TryEcho(frame.Data, out var source, out var destination) || source != peer.Lease.Address)
                    throw new InvalidDataException("Invalid ICMP echo packet or source address.");
                if (!peer.AcceptEcho) { Interlocked.Increment(ref peer.Dropped); continue; }
                var now = Environment.TickCount64;
                if (now >= peer.NextEcho)
                {
                    peer.NextEcho = now + 1000;
                    peer.EchoCredit = 64;
                }
                if (peer.EchoCredit-- <= 0) { Interlocked.Increment(ref peer.Dropped); continue; }
                if (destination != subnet.Gateway)
                {
                    lock (gate)
                        if (!ForwardEcho(peer, destination, frame.Data)) Interlocked.Increment(ref peer.Dropped);
                    continue;
                }
                if (frame.Data[20] != 8) { Interlocked.Increment(ref peer.Dropped); continue; }
            }
            else
            {
                if (!VpnPacket.TryParse(frame.Data, out var packet) || packet.Source != peer.Lease.Address)
                    throw new InvalidDataException("Invalid VPN datagram or source address.");
                if (packet.Destination != subnet.Gateway)
                {
                    Forward(peer, packet, frame.Data, frame.Data);
                    continue;
                }
                if (packet.Udp || packet.DestinationPort != 80) { Interlocked.Increment(ref peer.Dropped); continue; }
            }

            var revision = store.Revision;
            lock (gate)
                if (Current(peer, revision) is null) return;
            gateway.Receive(frame.Data, revision);
        }
    }

    private VpnGrant? Current(Peer peer, long revision)
    {
        if (peer.Stop.IsCancellationRequested || peer.Transport.Retired.IsCancellationRequested ||
            peer.Lease.Active != peer || peer.Lease.Expires <= Environment.TickCount64 ||
            networks.GetValueOrDefault(peer.Id) != peer.Network) return null;
        if (peer.Revision == revision) return peer.Grant;
        try
        {
            var grant = store.AuthorizeVpn(peer.Lease.Device, peer.Id);
            if (grant.Subnet != peer.Network.Subnet) return null;
            peer.Grant = grant;
            peer.Revision = revision;
            return grant;
        }
        catch (UnauthorizedAccessException) { return null; }
    }

    // Echo is an independent unicast service for active members. A peer's OS,
    // never the router, decides whether to answer a request to its address.
    private bool ForwardEcho(Peer from, uint destination, byte[] bytes)
    {
        var revision = store.Revision;
        return destination != from.Lease.Address && Current(from, revision) is not null &&
            from.Network.Addresses.TryGetValue(destination, out var lease) && lease.Active is { AcceptEcho: true } to &&
            Current(to, revision) is not null && store.Revision == revision &&
            to.Outgoing.Writer.TryWrite(new(bytes, revision));
    }

    private void ReceiveGame(Peer from, ReadOnlySpan<byte> bytes)
    {
        Interlocked.Add(ref from.Received, bytes.Length);
        if (!VpnGamePath.Eligible(bytes, from.Network.Subnet) ||
            !VpnPacket.TryParse(bytes, out var packet) || packet.Source != from.Lease.Address)
        {
            Interlocked.Increment(ref from.Dropped);
            return;
        }
        Forward(from, packet, bytes);
    }

    // A UDP span is borrowed from the listener until this call returns.
    // Only copy it if the packet must outlive this call in a TCP queue.
    private void Forward(Peer from, VpnPacket packet, ReadOnlySpan<byte> bytes, byte[]? owned = null)
    {
        var revision = store.Revision;
        Peer? direct = null;
        lock (gate)
        {
            if (!Route(from, packet, bytes, owned, revision, ref direct))
            {
                Interlocked.Increment(ref from.Dropped);
                return;
            }
        }
        if (direct == null) return;
        // The fast path skips the TCP queue. Never perform socket I/O while
        // holding the routing lock, and never transfer a packet to a new lease.
        if (store.Revision != revision || direct.Stop.IsCancellationRequested || from.Stop.IsCancellationRequested) return;
        try
        {
            if (direct.Games!.Path.TrySend(bytes))
            {
                Interlocked.Add(ref direct.Sent, bytes.Length);
                return;
            }
        }
        catch (SessionExpiredException) { return; }
        if (store.Revision != revision || !direct.Outgoing.Writer.TryWrite(new(owned ?? bytes.ToArray(), revision)))
            Interlocked.Increment(ref from.Dropped);
    }

    private bool Route(Peer from, VpnPacket packet, ReadOnlySpan<byte> bytes, byte[]? owned, long revision, ref Peer? direct)
    {
        var source = Current(from, revision);
        if (source is null) return false;
        var network = from.Network;
        var broadcast = network.Subnet.IsBroadcast(packet.Destination);
        var now = Environment.TickCount64;
        if (!broadcast)
            return network.Addresses.TryGetValue(packet.Destination, out var lease) && Deliver(lease, bytes, ref direct);
        if (!packet.Udp || !source.Allows(packet.SourcePort, packet.DestinationPort, packet.Udp, true)) return false;
        // Bound broadcast amplification independently of unicast traffic.
        if (now >= from.NextBroadcast)
        {
            from.NextBroadcast = now + 1000;
            from.BroadcastCredit = 64;
        }
        if (from.BroadcastCredit-- <= 0) return false;
        var delivered = false;
        foreach (var target in network.Addresses.Values) delivered |= Deliver(target, bytes, ref direct);
        return delivered;

        bool Deliver(Lease target, ReadOnlySpan<byte> data, ref Peer? fast)
        {
            if (target == from.Lease || target.Active is not { } to || Current(to, revision) is not { } destination)
                return false;
            var src = packet.SourcePort;
            var dst = packet.DestinationPort;
            var forward = source.Allows(src, dst, packet.Udp, broadcast) && destination.Allows(src, dst, packet.Udp, broadcast);
            var flow = new ReverseFlow(target.Id, src, dst, packet.Udp);
            if (!forward)
            {
                // A remembered flow never bypasses a change to either endpoint's original grant.
                if (broadcast || !from.Lease.Replies.TryGetValue(flow, out var reply) || reply.Expires <= now ||
                    !source.Allows(dst, src, packet.Udp, reply.Broadcast) ||
                    !destination.Allows(dst, src, packet.Udp, reply.Broadcast)) return false;
            }
            if (store.Revision != revision) return false;
            if (!broadcast && packet.Udp && data.Length <= VpnDatagramCipher.Maximum && to.Games?.Path.Active == true)
                fast = to;
            else if (!to.Outgoing.Writer.TryWrite(new(owned ?? data.ToArray(), revision))) return false;
            if (forward)
            {
                var replies = target.Replies;
                var reverse = new ReverseFlow(from.Lease.Id, dst, src, packet.Udp);
                if (replies.Count >= 4096 && !replies.ContainsKey(reverse))
                    replies.Remove(replies.Keys.First());
                replies[reverse] = new(now + (packet.Udp ? 60_000 : 600_000), broadcast);
            }
            return true;
        }
    }
}
