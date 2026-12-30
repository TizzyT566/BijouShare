using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using BijouShare.Shared;

namespace BijouShare.Server;

// Exercise the live encrypted listener with disposable enrollments. No Windows
// adapter, physical LAN, host DHCP service or administrator access is required.
internal static class VpnRouterSelfTests
{
    private sealed class Member : IDisposable
    {
        internal readonly Device Device;
        private readonly HybridKem kem = HybridKem.Generate();
        private readonly byte[] key;

        internal Member(StateStore store, AppGroup group)
        {
            using var identity = KeyAgreement.NewKey();
            key = identity.ExportPkcs8PrivateKey();
            Device = store.Enroll(TestRegistration.Create(group.Name,
                Convert.ToBase64String(identity.ExportSubjectPublicKeyInfo()), kem), [group.Id]);
        }

        internal async Task<SecureTransport> Connect(int port, string pin, CancellationToken token)
        {
            var socket = new TcpClient();
            try
            {
                return await AuthenticatedClient.ConnectAsync(socket, "127.0.0.1", port,
                    Device.PublicIdentity, key, kem, pin, token);
            }
            catch { socket.Dispose(); throw; }
        }

        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(key);
            kem.Dispose();
        }
    }

    internal static async Task RunAsync(ServerOptions options, StateStore store, FileServer server, Action<bool, string> check, CancellationToken token)
    {
        var first = new VpnShare(Guid.NewGuid(), "Game VPN", "10.89.0.0/29", true, Compression: true);
        var second = new VpnShare(Guid.NewGuid(), "Other VPN", "10.89.0.8/29", true);
        var tiny = new VpnShare(Guid.NewGuid(), "Single lease", "10.89.0.16/30", true);
        var subnet = VpnSubnet.Parse(first.Subnet);
        var players = new AppGroup(Guid.NewGuid(), "VPN players");
        var hosts = new AppGroup(Guid.NewGuid(), "VPN hosts <untrusted>");
        var game = new VpnPortRule("Game", true, NetworkServiceProtocol.Both, null, 8088, false);
        var discover = game with { Broadcast = true };
        store.Update(s =>
        {
            s.Vpns.AddRange([first, second, tiny]);
            s.Groups.AddRange([players, hosts]);
            foreach (var group in new[] { players, hosts })
                foreach (var share in new[] { first, second, tiny })
                    s.Rules.Add(new(Guid.NewGuid(), group.Id, share.Id, "", 0, 0, false)
                        { VpnRules = [share == first ? game : discover] });
            return true;
        });
        using var player = new Member(store, players);
        using var host = new Member(store, hosts);
        Task<SecureTransport> Connect(Member member) => member.Connect(options.Port, store.ServerId, token);
        Task<uint> Join(SecureTransport transport, Member member, VpnShare share) =>
            VpnDhcp.JoinAsync(transport, share.Id, VpnSubnet.Parse(share.Subnet), member.Device.PublicIdentity, token);
        async Task Rejected(Member member, VpnShare share, string code, string label)
        {
            using var connection = await Connect(member);
            try { await Join(connection, member, share); }
            catch (RemoteException ex) when (ex.Code == code) { check(true, label); return; }
            check(false, label);
        }
        async Task<bool> Closed(SecureTransport connection)
        {
            try { await connection.ReceiveAsync<RelayFrame>(token); return false; }
            catch (IOException) { return true; }
        }
        void Change(AppGroup group, params VpnPortRule[] rules) => store.Update(s =>
        {
            var index = s.Rules.FindIndex(r => r.GroupId == group.Id && r.ShareId == first.Id);
            return s.Rules[index] = s.Rules[index] with { VpnRules = rules };
        });
        Task Send(SecureTransport sender, byte[] packet) => sender.SendAsync(new RelayFrame(packet), token);
        async Task Delivered(SecureTransport sender, SecureTransport receiver, byte[] packet, string label)
        {
            // An allowed packet after a blocked packet is an ordered sentinel.
            // Never use a canceled read to infer non-delivery on a healthy socket.
            await Send(sender, packet);
            var received = await receiver.ReceiveAsync<RelayFrame>(token);
            check(!received.End && received.Data.SequenceEqual(packet), label);
        }

        using (var channel = await Connect(player))
        using (var rpc = new RpcClientSession(channel))
        {
            var legacy = await rpc.CallAsync(new() { Operation = "ListNetworkServices" }, token);
            var catalog = await rpc.CallAsync(new() { Operation = "ListNetworkServices", VpnVersion = VpnDhcp.Version }, token);
            var files = await rpc.CallAsync(new() { Operation = "List" }, token);
            check(legacy.Vpns is null && catalog.VpnVersion == VpnDhcp.Version &&
                catalog.Vpns?.Contains(new VpnDescriptor(first.Id, first.Name, first.Subnet) { GatewayStatus = true }) == true &&
                files.Entries!.All(entry => entry.Name != first.Name), "Encrypted VPN discovery requires support and stays outside the file namespace");
        }
        using var a = await Connect(player);
        using var b = await Connect(host);
        var left = await Join(a, player, first);
        var right = await Join(b, host, first);
        var overview = server.VpnOverview();
        var active = overview.Single(v => v.Id == first.Id);
        check(active.Enabled && active.Subnet == first.Subnet && active.Gateway == VpnSubnet.Format(subnet.Gateway) &&
            active.Members.Count == 2 && active.Members.Any(m => m.Fingerprint == host.Device.PublicIdentity &&
            m.Address == VpnSubnet.Format(right) && m.Name == host.Device.Name) &&
            overview.Single(v => v.Id == tiny.Id) is { Members.Count: 0, Capacity: 1, Reserved: 0 },
            "Admin overview distinguishes active VPN memberships from unoccupied networks");
        check(subnet.IsHost(left) && subnet.IsHost(right) && left != right,
            "DHCP offers and acknowledges distinct non-reserved VPN addresses");
        await Rejected(player, first, "VpnAlreadyJoined", "A second VPN connection cannot take over a live lease");
        using (var phone = new Member(store, players))
        using (var initial = await Connect(phone))
        {
            var join = Guid.NewGuid();
            async Task<uint> MobileJoin(SecureTransport connection, Guid handoverId) =>
                (await VpnDhcp.LeaseAsync(connection, first.Id, subnet, phone.Device.PublicIdentity,
                    token, datagrams: false, handoverId: handoverId)).Address;
            var ip = await MobileJoin(initial, join);
            using var unrelated = await Connect(phone);
            try { await MobileJoin(unrelated, Guid.NewGuid()); check(false, "Incorrect VPN handover ID accepted"); }
            catch (RemoteException ex) when (ex.Code == "VpnAlreadyJoined")
            {
                await Delivered(initial, b, Packet(ip, right, 49002, 8088), "Another join cannot interrupt the active phone");
            }
            using var resumed = await Connect(phone);
            check(await MobileJoin(resumed, join) == ip && await Closed(initial),
                "Mobile handover keeps the same address and retires the old tunnel");
            await Delivered(resumed, b, Packet(ip, right, 49003, 8088), "The replacement VPN tunnel carries authorized packets");
            await resumed.SendAsync(new RelayFrame([], true), token);
            check(await Closed(resumed), "Leaving a resumed VPN releases the tunnel");
        }
        using (var bad = await Connect(player))
        {
            var xid = VpnDhcp.Transaction();
            RpcRequest Request(int step, byte type, uint ip = 0) => new()
            {
                RequestId = step, Operation = step == 1 ? "OpenVpn" : "RequestVpnLease",
                Handle = first.Id, VpnVersion = VpnDhcp.Version,
                Data = VpnDhcp.Message(type, xid, player.Device.PublicIdentity, subnet, ip)
            };
            await bad.SendAsync(Request(1, VpnDhcp.Discover), token);
            var offer = await bad.ReceiveAsync<RpcResponse>(token);
            VpnDhcp.Require(offer.Data!, VpnDhcp.Offer, xid, player.Device.PublicIdentity, subnet, left);
            await bad.SendAsync(Request(2, VpnDhcp.Request, right), token);
            check((await bad.ReceiveAsync<RpcResponse>(token)).Error == "InvalidParameter",
                "DHCP cannot substitute another member's address in a lease request");
        }
        using var c = await Connect(player);
        using var d = await Connect(host);
        var left2 = await Join(c, player, second);
        check(a.CompressRelay && b.CompressRelay && !c.CompressRelay, "The same device negotiates compression separately for each VPN");
        var right2 = await VpnDhcp.JoinAsync(d, second.Id, VpnSubnet.Parse(second.Subnet), host.Device.PublicIdentity, token,
            acceptEcho: false);
        await Send(c, Echo(left2, right2));
        await Delivered(c, d, Packet(left2, right2, 49002, 8088), "Older clients receive no unexpected ICMP packets");
        check(!subnet.Contains(left2) && !subnet.Contains(right2) && left2 != right2,
            "The same devices can simultaneously lease addresses on disjoint VPNs");
        var echo = Echo(left, subnet.Gateway);
        await Send(a, echo);
        var pong = (await a.ReceiveAsync<RelayFrame>(token)).Data;
        check(pong.Length == echo.Length && pong[9] == 1 && pong[20] == 0 && pong[21] == 0 &&
            BinaryPrimitives.ReadUInt32BigEndian(pong.AsSpan(12)) == subnet.Gateway &&
            BinaryPrimitives.ReadUInt32BigEndian(pong.AsSpan(16)) == left &&
            VpnPacket.Checksum(pong.AsSpan(0, 20)) == 0 && VpnPacket.Checksum(pong.AsSpan(20)) == 0 &&
            pong.AsSpan(24).SequenceEqual(echo.AsSpan(24)), "Gateway ping preserves identifier, sequence and odd-length payload");
        await Send(a, Echo(left, right2));
        await Send(a, Echo(left, subnet.Broadcast));
        await Send(a, Echo(left, uint.MaxValue));
        await Delivered(a, b, Echo(left, right), "Only the destination member receives an unchanged unicast echo request");
        await Delivered(b, a, Packet(right, left, 49152, 8088),
            "The router never answers on behalf of a peer that has yet to respond");
        await Delivered(b, a, Echo(right, left, reply: true),
            "The remote member's echo reply crosses the encrypted tunnel with both checksums intact");
        var page = await GetStatus(a, left, subnet, 50100, token);
        check(page.StartsWith("HTTP/1.1 200 ", StringComparison.Ordinal) && page.Contains(first.Name) &&
            page.Contains(player.Device.PublicIdentity) && page.Contains(host.Device.PublicIdentity) &&
            page.Contains(player.Device.Name) && page.Contains("VPN hosts &lt;untrusted&gt;") && !page.Contains("<untrusted>") &&
            page.Contains(VpnSubnet.Format(left)) && page.Contains(VpnSubnet.Format(right)) &&
            !page.Contains(VpnSubnet.Format(left2)) && !page.Contains(VpnSubnet.Format(right2)),
            "The router serves escaped member names, full fingerprints and VPN addresses through a game-only grant");
        var invalidHost = await GetStatus(a, left, subnet, 50101, token, "foreign.invalid");
        check((invalidHost.StartsWith("HTTP/1.1 400 ", StringComparison.Ordinal) ||
            invalidHost.StartsWith("HTTP/1.1 403 ", StringComparison.Ordinal)) && !invalidHost.Contains(host.Device.PublicIdentity),
            "A foreign HTTP Host cannot read VPN membership");
        using (var single = await Connect(player))
        {
            var singleIp = await Join(single, player, tiny);
            var isolated = await GetStatus(single, singleIp, VpnSubnet.Parse(tiny.Subnet), 50100, token);
            check(isolated.Contains(tiny.Name) && isolated.Contains(player.Device.PublicIdentity) &&
                !isolated.Contains(host.Device.PublicIdentity), "A different VPN cannot see a connected member of the game network");
            await Rejected(host, tiny, "VpnFull", "DHCP refuses exhaustion without recycling an active lease");
            await single.SendAsync(new RelayFrame([], true), token);
            check(await Closed(single), "A clean VPN leave terminates the tunnel");
            using var next = await Connect(host);
            check(await Join(next, host, tiny) == VpnSubnet.Parse(tiny.Subnet).Gateway + 1,
                "An explicit VPN leave immediately releases the lease for another device");
        }

        await Send(a, Packet(left, right, 50000, 8089));
        await Send(a, Packet(left, right, 50000, 80, tcp: true));
        await Send(a, Packet(left, subnet.Broadcast, 50000, 8088));
        await Send(a, Packet(left, uint.MaxValue, 50000, 8088));
        await Delivered(a, b, Packet(left, right, 50000, 8088, tcp: true),
            "Only the allowed unicast destination reaches a VPN peer when broadcasts are disabled");
        await Send(b, Packet(right, left, 8088, 50000));
        await Send(b, Packet(right, left, 8088, 50001, tcp: true));
        await Delivered(b, a, Packet(right, left, 8088, 50000, tcp: true),
            "TCP replies to port 8088 flows require matching ports and cannot open a UDP pinhole");
        await Delivered(a, b, Packet(left, right, 50000, 8088), "An allowed UDP packet reaches the other VPN member intact");
        await Delivered(b, a, Packet(right, left, 8088, 50000), "An established UDP return flow reaches its original ephemeral port");
        var tcp = game with { Name = "Game TCP", Protocol = NetworkServiceProtocol.Tcp };
        var udp = game with { Name = "Game UDP", Protocol = NetworkServiceProtocol.Udp };
        Change(hosts, tcp with { Name = "Host <TCP>" }, udp with { Enabled = false });
        var hostRules = await GetStatus(b, right, subnet, 50103, token);
        var playerRules = await GetStatus(a, left, subnet, 50104, token);
        check(hostRules.Contains("Host &lt;TCP&gt;") && !hostRules.Contains("Host <TCP>") &&
            !hostRules.Contains(udp.Name) && !playerRules.Contains("Host &lt;TCP&gt;") &&
            playerRules.Contains("TCP + UDP") && hostRules.Contains(">TCP</td>") &&
            hostRules.Contains(">Any</td>") && hostRules.Contains(">8088</td>") && hostRules.Contains(">Disabled</td>"),
            "Router status shows only the requesting device's enabled VPN rules and escapes their names");
        await Send(a, Packet(left, right, 50001, 8088));
        await Delivered(a, b, Packet(left, right, 50001, 8088, tcp: true),
            "Disabling the recipient's UDP rule leaves TCP on the same port available");
        await Send(b, Packet(right, left, 8088, 50000));
        await Delivered(b, a, Packet(right, left, 51000, 8088, tcp: true),
            "Disabling UDP immediately blocks replies on an established UDP flow");
        Change(hosts, tcp with { Enabled = false }, udp);
        var revisedRules = await GetStatus(b, right, subnet, 50105, token);
        check(revisedRules.Contains(udp.Name) && !revisedRules.Contains(tcp.Name) && !revisedRules.Contains("Host &lt;TCP&gt;"),
            "The router rechecks the requester's active rules without requiring a new VPN session");
        await Send(b, Packet(right, left, 8088, 50001, tcp: true));
        await Send(b, Packet(right, left, 51001, 8088, tcp: true));
        await Delivered(b, a, Packet(right, left, 51001, 8088),
            "A UDP-only sender can neither resume TCP flows nor initiate new TCP traffic");
        await Delivered(a, b, Packet(left, right, 8088, 51001),
            "A re-enabled UDP rule permits matching return traffic");

        Change(players, discover);
        await Send(a, Packet(left, subnet.Broadcast, 50000, 8088));
        await Delivered(a, b, Packet(left, right, 51000, 8088), "Broadcast permission is required at both VPN endpoints");
        Change(hosts, discover);
        await Send(a, Packet(left, right2, 51000, 8088));
        await Send(a, Echo(left, subnet.Broadcast));
        await Send(a, Echo(left, uint.MaxValue));
        await Send(a, Packet(left, subnet.Broadcast, 51000, 8088, tcp: true));
        await Delivered(a, b, Packet(left, subnet.Broadcast, 51000, 8088),
            "Only UDP broadcasts reach authorized members of the selected VPN");
        await Delivered(a, b, Packet(left, uint.MaxValue, 52000, 8088), "Limited broadcasts stay within the selected virtual subnet");
        await Delivered(b, a, Packet(right, left, 8088, 52000), "Authorized UDP discovery receives a matching unicast response");
        Change(players, udp);
        await Send(b, Packet(right, left, 8088, 52000));
        await Send(a, Packet(left, subnet.Broadcast, 51002, 8088));
        await Delivered(b, a, Packet(right, left, 51002, 8088),
            "Removing broadcast access invalidates discovery responses despite the remaining unicast grant");
        await Delivered(a, b, Packet(left, right, 51002, 8088),
            "The sender needs an enabled broadcast grant to send discovery packets");
        Change(players, udp with { SourcePort = 55001 });
        await Send(a, Packet(left, right, 55000, 8088));
        await Delivered(a, b, Packet(left, right, 55001, 8088),
            "A matching destination and protocol still require the allowed source port");
        Change(players, udp);
        await Delivered(c, d, Packet(left2, right2, 53000, 8088),
            "The second VPN receives neither cross-network unicasts nor broadcasts from the first");
        await Delivered(d, c, Packet(right2, left2, 54000, 8088), "Other VPN memberships of the sender stay isolated");

        store.Update(s => s.Vpns[s.Vpns.IndexOf(second)] = second with { Enabled = false });
        check(server.VpnOverview().Single(v => v.Id == second.Id) is { Enabled: false, Members.Count: 0 },
            "The admin overview immediately hides memberships on disabled VPNs");
        check(await Closed(c) && await Closed(d), "Disabling a VPN closes even idle tunnels on that share");
        await Rejected(host, second, "AccessDenied", "An enabled device cannot open a disabled VPN");
        await Send(a, Packet(right, right, 55000, 8088));
        check(await Closed(a), "Source address spoofing closes the offending encrypted VPN tunnel");
        foreach (var fault in new[] { "fragment", "IP checksum", "UDP checksum", "TCP checksum", "ICMP checksum", "spoofed ping" })
        {
            using var invalid = await Connect(player);
            var leased = await Join(invalid, player, first);
            var packet = fault switch
            {
                "ICMP checksum" => Echo(leased, subnet.Gateway),
                "spoofed ping" => Echo(right, subnet.Gateway),
                _ => Packet(leased, right, 55000, 8088, tcp: fault == "TCP checksum", fragment: fault == "fragment")
            };
            if (fault == "IP checksum") packet[10] ^= 1;
            else if (fault is not ("fragment" or "spoofed ping")) packet[^1] ^= 1;
            await Send(invalid, packet);
            check(leased == left && await Closed(invalid), $"VPN lease survives reconnection and rejects an invalid {fault}");
        }
        using var final = await Connect(player);
        var restored = await Join(final, player, first);
        await Delivered(final, b, Packet(restored, right, 56000, 8088),
            "Malformed or spoofed VPN traffic never reaches the destination and a valid reconnect works");
        Change(hosts, discover with { Enabled = false });
        check(server.VpnOverview().Single(v => v.Id == first.Id) is { Members.Count: 1, Reserved: 1 } current &&
            current.Members[0].Fingerprint == player.Device.PublicIdentity,
            "Revoked VPN members disappear from the admin overview before tunnel cleanup");
        check(await Closed(b), "Disabling the last VPN rule closes the live tunnel");
        await Rejected(host, first, "AccessDenied", "A disabled rule cannot authorize a VPN join");
        Change(hosts, discover);
        await Send(final, Echo(restored, right));
        var offline = await GetStatus(final, restored, subnet, 50102, token);
        check(offline.Contains(player.Device.PublicIdentity) && !offline.Contains(host.Device.PublicIdentity),
            "Reserved addresses without active tunnels neither answer pings nor appear in the gateway directory");
        using var rejoined = await Connect(host);
        check(await Join(rejoined, host, first) == right, "Re-enabling a VPN rule permits the host to rejoin");
        store.Update(s => s.Devices[s.Devices.FindIndex(dev => dev.Id == host.Device.Id)] = host.Device with { GroupIds = [] });
        check(await Closed(rejoined), "Removing the recipient's group closes its live VPN tunnel");
        await Rejected(host, first, "AccessDenied", "A revoked VPN member cannot reclaim its lease");
        await GameTrafficAsync(options, store, server, check, null, token);
    }

    // Compare both paths through the same two hybrid sessions and router.
    // No Wintun driver, elevated service, or physical network is involved.
    internal static async Task GameTrafficAsync(ServerOptions options, StateStore store, FileServer server,
        Action<bool, string> check, List<object>? results, CancellationToken token)
    {
        var vpn = new VpnShare(Guid.NewGuid(), "Datagram test", "10.117.82.0/28", true, Compression: results == null);
        var subnet = VpnSubnet.Parse(vpn.Subnet);
        var group = new AppGroup(Guid.NewGuid(), "Datagram members");
        var game = new VpnPortRule("Game UDP", true, NetworkServiceProtocol.Udp, null, 8088, false);
        var rule = new AccessRule(Guid.NewGuid(), group.Id, vpn.Id, "", 0, 0, false) { VpnRules = [game] };
        store.Update(s =>
        {
            s.Vpns.Add(vpn);
            s.Groups.Add(group);
            s.Rules.Add(rule);
            return true;
        });
        using var one = new Member(store, group);
        using var two = new Member(store, group);
        var endpoint = new IPEndPoint(IPAddress.Loopback, options.Port);
        if (results == null)
        {
            using var occupied = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)
                { ExclusiveAddressUse = true };
            occupied.Bind(endpoint);
            using var other = new Member(store, group);
            using var fallback = await other.Connect(options.Port, store.ServerId, token);
            var (address, route) = await VpnDhcp.LeaseAsync(fallback, vpn.Id, subnet, other.Device.PublicIdentity, token);
            await fallback.SendAsync(new RelayFrame(Echo(address, subnet.Gateway)), token);
            var echo = await fallback.ReceiveAsync<RelayFrame>(token);
            check(route == Guid.Empty && echo.Data[20] == 0, "An occupied UDP port still permits an encrypted TCP VPN");
        }
        using var a = await one.Connect(options.Port, store.ServerId, token);
        using var b = await two.Connect(options.Port, store.ServerId, token);
        var (left, firstId) = await VpnDhcp.LeaseAsync(a, vpn.Id, subnet, one.Device.PublicIdentity, token);
        var (right, nextId) = await VpnDhcp.LeaseAsync(b, vpn.Id, subnet, two.Device.PublicIdentity, token);
        using var sender = VpnGameClient.Open(new(IPAddress.Loopback.MapToIPv6(), options.Port), a, vpn.Id, firstId, subnet, left)!;
        using var receiver = VpnGameClient.Open(endpoint, b, vpn.Id, nextId, subnet, right)!;
        check(sender != null && receiver != null && firstId != nextId, "Each VPN attachment negotiates an independent datagram route");
        var forward = Packet(left, right, 54000, 8088, length: 128);
        var reverse = Packet(right, left, 8088, 54000, length: 128);
        var incoming = Channel.CreateBounded<byte[]>(8);
        var replies = Channel.CreateBounded<byte[]>(8);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        async Task Exchange(bool udp)
        {
            async Task Hop(SecureTransport source, SecureTransport dest, VpnGameClient path, Channel<byte[]> channel, byte[] data)
            {
                byte[] received;
                if (udp)
                {
                    if (!path.TrySend(data)) throw new IOException("Game datagram path unavailable.");
                    received = await channel.Reader.ReadAsync(stop.Token);
                }
                else
                {
                    await source.SendAsync(new RelayFrame(data), stop.Token);
                    received = (await dest.ReceiveAsync<RelayFrame>(stop.Token)).Data;
                }
                if (!received.AsSpan().SequenceEqual(data)) throw new InvalidDataException("Unexpected game packet.");
            }
            await Hop(a, b, sender!, incoming, forward);
            await Hop(b, a, receiver!, replies, reverse);
        }
        async Task Measure(bool udp)
        {
            await Exchange(udp);
            if (results == null) return;
            var samples = new double[1000];
            for (var i = -100; i < samples.Length; i++)
            {
                var started = Stopwatch.GetTimestamp();
                await Exchange(udp);
                if (i >= 0) samples[i] = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            }
            Array.Sort(samples);
            var result = new { name = udp ? "vpn-udp-128" : "vpn-tcp-128", roundTrips = samples.Length,
                medianMs = samples[499], p95Ms = samples[949], p99Ms = samples[989] };
            results.Add(result);
            Console.WriteLine(Encoding.UTF8.GetString(Wire.Encode(result)));
        }
        check(!sender!.TrySend(forward), "No application data is sent over an unconfirmed UDP path");
        await Measure(false);
        check(true, "The encrypted TCP fallback carries game packets before UDP confirmation");
        var first = sender.RunAsync((data, ct) => replies.Writer.WriteAsync(data.ToArray(), ct), stop.Token);
        var second = receiver!.RunAsync((data, ct) => incoming.Writer.WriteAsync(data.ToArray(), ct), stop.Token);
        try
        {
            using var ready = CancellationTokenSource.CreateLinkedTokenSource(token);
            ready.CancelAfter(TimeSpan.FromSeconds(4));
            while (!sender.Active || !receiver.Active)
            {
                if (first.IsCompleted) await first;
                if (second.IsCompleted) await second;
                await Task.Delay(5, ready.Token);
            }
            await Measure(true);
            check(true, "Encrypted UDP carries game updates and permitted replies through the actual VPN router");
            if (results == null)
            {
                var full = Packet(left, right, 54000, 8088, length: 1280);
                long bytesBefore = a.BytesEncrypted;
                check(a.CompressRelay && sender.TrySend(full) &&
                    (await incoming.Reader.ReadAsync(ready.Token)).SequenceEqual(full) && a.BytesEncrypted - bytesBefore < full.Length,
                    "A compressible game datagram uses fewer encrypted bytes and retains its exact packet contents");
            }
            check(!sender.TrySend(Packet(left, subnet.Broadcast, 52000, 8088)) &&
                !sender.TrySend(Packet(left, right, 52000, 8088, tcp: true)) &&
                !sender.TrySend(Packet(left, right, 52000, 8088, length: VpnPacket.Mtu)),
                "Broadcasts, inner TCP and oversized datagrams stay on the ordered path");
            long Drops() => server.VpnOverview().Single(v => v.Id == vpn.Id).Members.Sum(m => m.Dropped);
            var before = Drops();
            if (!sender.TrySend(Packet(left, right, 54000, 8089)) || !sender.TrySend(Packet(right, right, 54000, 8088)))
                throw new IOException("Cannot send VPN filter checks.");
            while (Drops() < before + 2) await Task.Delay(5, ready.Token);
            store.Update(s => s.Rules[s.Rules.FindIndex(r => r.Id == rule.Id)] =
                rule with { VpnRules = [game with { DestinationPort = 8090 }] });
            if (!receiver.TrySend(reverse)) throw new IOException("Cannot send revoked reply.");
            while (Drops() < before + 3) await Task.Delay(5, ready.Token);
            check(!incoming.Reader.TryRead(out _) && !replies.Reader.TryRead(out _),
                "Datagram routing blocks spoofing, denied ports and return flows after a policy change");
        }
        finally
        {
            await stop.CancelAsync();
            try { await Task.WhenAll(first, second); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        }
        if (results == null)
        {
            // Stop only UDP probes and keep both authenticated sessions and leases.
            await Task.Delay(1400, token);
            var allowed = Packet(left, right, 54000, 8090);
            check(!sender.Active && !receiver.Active && !sender.TrySend(allowed),
                "Lost UDP reachability expires without a VPN reconnect");
            await a.SendAsync(new RelayFrame(allowed), token);
            check((await b.ReceiveAsync<RelayFrame>(token)).Data.SequenceEqual(allowed),
                "The existing encrypted TCP path resumes after loss of UDP");
        }
    }

    private static byte[] Ip(uint from, uint to, byte protocol, int length, bool fragment = false)
    {
        var data = new byte[length];
        data[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(2), (ushort)data.Length);
        data[6] = fragment ? (byte)0x20 : (byte)0x40;
        data[8] = 64;
        data[9] = protocol;
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(12), from);
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(16), to);
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(10), VpnPacket.Checksum(data.AsSpan(0, 20)));
        return data;
    }

    private static byte[] Echo(uint from, uint to, bool reply = false)
    {
        var data = Ip(from, to, 1, 31);
        data[20] = reply ? (byte)0 : (byte)8;
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(24), 0xFEDC0001);
        "vpn"u8.CopyTo(data.AsSpan(28));
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(22), VpnPacket.Checksum(data.AsSpan(20)));
        return data;
    }

    // Speak TCP over the actual encrypted tunnel. Split the Host field across
    // two datagrams, acknowledge response segments and check the entire body.
    private static async Task<string> GetStatus(SecureTransport transport, uint from, VpnSubnet subnet, ushort port,
        CancellationToken token, string? host = null)
    {
        // Exercise sequence wraparound and force the page through multiple receive windows.
        uint seq = uint.MaxValue - 15, ack = 0;
        Task Send(byte flags, string payload = "")
        {
            var data = Ip(from, subnet.Gateway, 6, 40 + payload.Length);
            var tcp = data.AsSpan(20);
            BinaryPrimitives.WriteUInt16BigEndian(tcp, port);
            BinaryPrimitives.WriteUInt16BigEndian(tcp[2..], 80);
            BinaryPrimitives.WriteUInt32BigEndian(tcp[4..], seq);
            BinaryPrimitives.WriteUInt32BigEndian(tcp[8..], ack);
            tcp[12] = 0x50;
            tcp[13] = flags;
            BinaryPrimitives.WriteUInt16BigEndian(tcp[14..], 400);
            Encoding.ASCII.GetBytes(payload, tcp[20..]);
            BinaryPrimitives.WriteUInt16BigEndian(tcp[16..], VpnPacket.SegmentChecksum(data));
            seq += (uint)payload.Length + ((flags & 2) != 0 ? 1u : 0);
            return transport.SendAsync(new RelayFrame(data), token);
        }
        async Task<byte[]> Receive()
        {
            var data = (await transport.ReceiveAsync<RelayFrame>(token)).Data;
            if (!VpnPacket.TryParse(data, out var p) || p.Udp || p.Source != subnet.Gateway || p.Destination != from ||
                p.SourcePort != 80 || p.DestinationPort != port || (data[33] & 0x14) != 0x10)
                throw new InvalidDataException("Unexpected packet from the VPN status page.");
            return data;
        }
        await Send(0x02);
        var syn = await Receive();
        if ((syn[33] & 0x03) != 2 || BinaryPrimitives.ReadUInt32BigEndian(syn.AsSpan(28)) != seq)
            throw new InvalidDataException("Expected SYN-ACK from the VPN router.");
        ack = BinaryPrimitives.ReadUInt32BigEndian(syn.AsSpan(24)) + 1;
        await Send(0x10);
        await Send(0x18, "GET / HTTP/1.1\r\nHo");
        await Send(0x18, $"st: {host ?? VpnSubnet.Format(subnet.Gateway)}\r\nConnection: close\r\n\r\n");
        using var response = new MemoryStream();
        for (var packets = 0; packets < 128; packets++)
        {
            var data = await Receive();
            var start = 20 + (data[32] >> 4) * 4;
            var fin = (data[33] & 1) != 0;
            if (!fin && data.Length == start) continue;
            if (data.Length - start > 400 || BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(24)) != ack ||
                BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(28)) != seq)
                throw new InvalidDataException("Gateway TCP sequence mismatch.");
            response.Write(data, start, data.Length - start);
            ack += (uint)(data.Length - start) + (fin ? 1u : 0);
            await Send(0x10);
            if (!fin) continue;
            var raw = response.ToArray();
            var end = raw.AsSpan().IndexOf("\r\n\r\n"u8);
            if (end < 0 || !Encoding.ASCII.GetString(raw, 0, end).Split("\r\n").Contains(
                $"Content-Length: {raw.Length - end - 4}", StringComparer.OrdinalIgnoreCase))
                throw new InvalidDataException("Truncated gateway HTTP response.");
            return Encoding.UTF8.GetString(raw);
        }
        throw new InvalidDataException("VPN status response did not end.");
    }

    private static byte[] Packet(uint from, uint to, ushort source, ushort destination, bool tcp = false, bool fragment = false, int length = 31)
    {
        var data = Ip(from, to, tcp ? (byte)6 : (byte)17, tcp ? 43 : length, fragment);
        var segment = data.AsSpan(20);
        BinaryPrimitives.WriteUInt16BigEndian(segment, source);
        BinaryPrimitives.WriteUInt16BigEndian(segment[2..], destination);
        if (tcp)
        {
            segment[12] = 0x50;
            segment[13] = 0x18;
        }
        else BinaryPrimitives.WriteUInt16BigEndian(segment[4..], (ushort)segment.Length);
        "vpn"u8.CopyTo(segment[^3..]);
        var checksum = VpnPacket.SegmentChecksum(data);
        BinaryPrimitives.WriteUInt16BigEndian(segment[(tcp ? 16 : 6)..], checksum == 0 ? ushort.MaxValue : checksum);
        return data;
    }
}
