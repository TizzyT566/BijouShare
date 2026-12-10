using System.Text;
using System.Text.Json.Nodes;
using BijouShare.Shared;

namespace BijouShare.Server;

internal static class VpnPolicySelfTests
{
    private static void CheckPacketChecksums(Action<bool, string> check)
    {
        // Independent byte-wise reference with a pseudo-header and unaligned starts.
        var data = new byte[VpnPacket.Mtu + 32];
        new Random(9834).NextBytes(data);
        for (var length = 0; length <= VpnPacket.Mtu; length++)
        {
            var bytes = data.AsSpan(length % 32, length);
            int seed = 0x30123 + length, sum = seed;
            for (var i = 0; i < length; i++)
                sum += bytes[i] << (i % 2 == 0 ? 8 : 0);
            while (sum > 65535) sum = (sum & 65535) + (sum >> 16);
            if (VpnPacket.Checksum(bytes, seed) != (ushort)~sum)
                throw new InvalidOperationException($"Invalid checksum for {length} bytes.");
        }
        check(true, "VPN checksums match a byte-wise reference at every packet length through the MTU");
    }

    internal static void Run(string root, Action<bool, string> check)
    {
        CheckPacketChecksums(check);
        var (store, options, device, _, _) = ServerSelfTests.CreateFixture(Path.Combine(root, "vpn-policy"));
        var group = device.GroupIds.Single();
        var path = Path.Combine(options.DataDirectory, "state.json");
        var legacy = JsonNode.Parse(File.ReadAllBytes(path))!;
        legacy.AsObject().Remove("vpns");
        foreach (var r in legacy["rules"]!.AsArray()) r!.AsObject().Remove("vpnRules");
        PrivateStorage.AtomicWrite(path, Encoding.UTF8.GetBytes(legacy.ToJsonString()));
        store = new StateStore(options);
        check(store.VisibleVpns(device).Length == 0 && store.Read(s => s.Rules.All(r => r.VpnRules.Length == 0)),
            "Legacy settings retain no implicit VPN rights");

        void Denied(Action operation, string label)
        {
            try { operation(); }
            catch (UnauthorizedAccessException) { check(true, label); return; }
            check(false, label);
        }
        void Reject(Action operation, string label)
        {
            var revision = store.Revision;
            try { operation(); }
            catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidDataException)
            {
                check(store.Revision == revision, label);
                return;
            }
            check(false, label);
        }

        var vpn = new VpnShare(Guid.NewGuid(), "Game", "10.60.30.0/24", true);
        var other = new VpnShare(Guid.NewGuid(), "Another", "10.60.31.0/24", true);
        void Add(VpnShare share) => store.Update(s => { s.Vpns.Add(share); return true; });
        Add(vpn);
        check(store.VisibleVpns(device).Length == 0 && store.Permissions(device, vpn.Id, "") == Permission.None,
            "File access alone cannot expose a VPN and VPNs never grant filesystem access");
        Denied(() => store.AuthorizeVpn(device, vpn.Id), "Guessing a private VPN ID grants no access");
        Reject(() => Add(other with { Id = StateStore.AllSharesId }), "A VPN cannot replace built-in All");
        Reject(() => Add(other with { Name = "tEam" }), "VPN share names are unique across types");
        Reject(() => Add(other with { Id = store.Read(s => s.Shares.Single().Id) }), "VPN IDs are unique across types");
        foreach (var subnet in new[] { "not-a-subnet", "0.0.0.0/0", "8.8.8.0/24", "10.60.31.1/24",
            "10.60.30.0/24", "10.60.30.128/25", "10.60.30.0/23" })
            Reject(() => Add(other with { Subnet = subnet }), "Invalid or overlapping VPN range rejected " + subnet);

        var game = new VpnPortRule("Game", true, NetworkServiceProtocol.Both, null, 8088, false);
        var rule = new AccessRule(Guid.NewGuid(), group, vpn.Id, "", Permission.None, Permission.None, false)
            { VpnRules = [game] };
        void AddRule(AccessRule candidate) => store.Update(s => { s.Rules.Add(candidate); return true; });
        Reject(() => AddRule(rule with { VpnRules = [] }), "An empty VPN assignment is rejected");
        Reject(() => AddRule(rule with { VpnRules = [game, game with { Name = "Duplicate", Enabled = false }] }),
            "Disabled rules cannot duplicate a port tuple");
        Reject(() => AddRule(rule with { VpnRules = [game, game with { Name = "GAME", DestinationPort = 42 }] }),
            "VPN rule names are unique within an assignment regardless of case");
        foreach (var name in new[] { "", " ", " Game", "Game ", "Ga\tme", new string('a', 65) })
            Reject(() => AddRule(rule with { VpnRules = [game with { Name = name }] }), "Invalid VPN rule name rejected");
        foreach (var protocol in new[] { (NetworkServiceProtocol)0, (NetworkServiceProtocol)4 })
            Reject(() => AddRule(rule with { VpnRules = [game with { Protocol = protocol, Enabled = false }] }),
                "Unknown protocols are rejected even on disabled rules");
        Reject(() => AddRule(rule with { VpnRules = [game with { Protocol = NetworkServiceProtocol.Tcp, Broadcast = true }] }),
            "TCP-only rules cannot include broadcasts");
        Reject(() => AddRule(rule with { VpnRules = [game with { SourcePort = 0 }] }), "VPN port zero is not a wildcard");
        Reject(() => AddRule(rule with { VpnRules = [game with { DestinationPort = 65536 }] }), "VPN destination ports are bounded");
        Reject(() => AddRule(rule with { PrintAllow = true }), "Printer privileges cannot be assigned to a VPN");
        Reject(() => AddRule(rule with { NetworkAllow = NetworkServiceAccess.Send }), "Relay privileges cannot be assigned to a VPN");
        Reject(() => AddRule(rule with { Path = "content" }), "VPN rules reject file paths");
        Reject(() => store.Update(s => s.Rules[0] = s.Rules[0] with { VpnRules = [game] }),
            "File assignments reject VPN port rules");
        AddRule(rule);
        Reject(() => AddRule(rule with { Id = Guid.NewGuid() }), "VPN group and share assignments are unique");
        store = new StateStore(options);
        var grant = store.AuthorizeVpn(device, vpn.Id);
        check(store.Read(s => s.SchemaVersion == 11 && s.Rules.Single(r => r.Id == rule.Id).VpnRules.Single() == game) &&
            store.VisibleVpns(device).Single() == new VpnDescriptor(vpn.Id, vpn.Name, vpn.Subnet) { GatewayStatus = true } &&
            grant.Allows(1, 8088, true, false) && grant.Allows(65535, 8088, false, false) && !grant.Allows(0, 8088, true, false) &&
            !grant.Allows(8088, 5060, false, false) && !grant.Allows(5060, 8088, true, true),
            "A named Both rule persists and allows only unicast to the chosen destination");
        var tcp = game with { Protocol = NetworkServiceProtocol.Tcp, SourcePort = 9000 };
        var udp = game with { Protocol = NetworkServiceProtocol.Udp, Name = "Discover", Broadcast = true, Enabled = false };
        void SetPorts(params VpnPortRule[] ports) => store.Update(s =>
            s.Rules[s.Rules.FindIndex(r => r.Id == rule.Id)] = rule with { VpnRules = ports });
        SetPorts(tcp, udp);
        store = new StateStore(options);
        grant = store.AuthorizeVpn(device, vpn.Id);
        check(grant.Allows(9000, 8088, false, false) && !grant.Allows(9001, 8088, false, false) &&
            !grant.Allows(9000, 8088, true, false) && !grant.Allows(9000, 8088, true, true),
            "Disabled UDP rules remain disabled after restarting the server");
        SetPorts(tcp with { Enabled = false }, udp);
        check(store.VisibleVpns(device).Length == 0, "VPNs with only disabled grants disappear from discovery");
        Denied(() => store.AuthorizeVpn(device, vpn.Id), "Disabled port rules cannot authorize a join");
        var second = new AppGroup(Guid.NewGuid(), "Discovery");
        var all = rule with { Id = Guid.NewGuid(), GroupId = second.Id, ShareId = StateStore.AllSharesId,
            PrintAllow = true, VpnRules = [udp with { Enabled = true }] };
        store.Update(s =>
        {
            s.Groups.Add(second);
            s.Devices[0] = device with { GroupIds = [group, second.Id] };
            s.Rules.Add(all);
            return true;
        });
        Add(other);
        grant = store.AuthorizeVpn(device, vpn.Id);
        check(!grant.Allows(9000, 8088, false, false) && grant.Allows(9000, 8088, true, true) &&
            grant.Allows(9000, 8088, true, false) && store.AuthorizeVpn(device, other.Id).Allows(9000, 8088, true, true),
            "A second group's enabled All UDP grant covers future VPNs and never enables TCP");
        SetPorts(tcp, udp with { Enabled = true });
        grant = store.AuthorizeVpn(device, vpn.Id);
        var rulesHtml = Encoding.UTF8.GetString(VpnStatusPage.Render(grant, grant.Subnet.Gateway + 1, []));
        check(grant.ActiveRules.Count == 2 && rulesHtml.Contains(">9000</td>") && rulesHtml.Contains(">UDP</td>") &&
            rulesHtml.Contains(">Enabled</td>") && rulesHtml.Contains(">Disabled</td>") &&
            store.AuthorizeVpn(device, other.Id).ActiveRules.Single() == all.VpnRules.Single(),
            "Status combines named grants from this VPN and All, without duplicate rows or rules from unrelated shares");
        SetPorts(tcp with { Enabled = false }, udp);
        store.Update(s => s.Devices[0] = device with { GroupIds = [StateStore.AdministratorGroupId] });
        grant = store.AuthorizeVpn(device, vpn.Id);
        check(grant.Allows(1, 65535, true, true) && grant.Allows(9000, 9001, false, false) &&
            !grant.Allows(9000, 8088, false, true), "VPN Administrator retains full access without TCP broadcasts");
        check(grant.ActiveRules.Single() == new VpnPortRule(StateStore.AdministratorGroupName, true, NetworkServiceProtocol.Both,
            null, null, true), "Administrator sees a single implicit all-ports grant including UDP broadcasts");
        store.Update(s => s.Devices[0] = device);
        Denied(() => store.AuthorizeVpn(device, vpn.Id), "VPN access is re-evaluated after group changes");
        SetPorts(game);
        Denied(() => store.AuthorizeVpn(device with { EnrollmentId = Guid.NewGuid() }, vpn.Id),
            "A stale enrollment cannot join an authorized VPN");
        store.Update(s => s.Vpns[0] = vpn with { Enabled = false });
        Denied(() => store.AuthorizeVpn(device, vpn.Id), "Disabling a VPN revokes its live permissions");
        store.Update(s => s.Devices[0] = device with { Enabled = false });
        Denied(() => store.VisibleVpns(device), "A blocked device cannot discover VPNs");

        store.Update(s => s.Vpns[0] = vpn);
        var saved = JsonNode.Parse(File.ReadAllBytes(path))!;
        var old = saved.DeepClone();
        old["schemaVersion"] = 10;
        foreach (var r in old["rules"]!.AsArray())
        {
            if (r!["vpnRules"]!.AsArray().Count == 0) continue;
            r["vpnRules"] = new JsonArray(new JsonObject
            {
                ["sourcePort"] = null, ["destinationPort"] = 8088, ["broadcast"] = false,
                ["deny"] = r["shareId"]!.GetValue<Guid>() == vpn.Id
            });
        }
        PrivateStorage.AtomicWrite(path, Encoding.UTF8.GetBytes(old.ToJsonString()));
        _ = new StateStore(options);
        var reset = new StateStore(options);
        check(reset.Read(s => s.SchemaVersion == 11 && s.Vpns.Count == 2 && !s.Vpns[0].Enabled && s.Vpns[1].Enabled &&
            s.Rules.All(r => r.VpnRules.Length == 0 && r.ShareId != vpn.Id) && s.Rules.Single(r => r.Id == all.Id).PrintAllow &&
            s.Rules.Count == 2), "Upgrading resets only legacy VPN rules, preserving other permissions and disabling restricted VPNs");
        old["rules"]!.AsArray().Single(r => r!["id"]!.GetValue<Guid>() == all.Id)!["vpnRules"]![0]!["deny"] = true;
        PrivateStorage.AtomicWrite(path, Encoding.UTF8.GetBytes(old.ToJsonString()));
        check(new StateStore(options).Read(s => s.Vpns.All(v => !v.Enabled)), "A legacy All deny keeps every VPN offline for review");
        saved["schemaVersion"] = 9;
        PrivateStorage.AtomicWrite(path, Encoding.UTF8.GetBytes(saved.ToJsonString()));
        Reject(() => _ = new StateStore(options), "A legacy state file cannot embed VPN grants");
        saved["schemaVersion"] = 11;
        saved["rules"]!.AsArray().Last()!.AsObject().Remove("vpnRules");
        PrivateStorage.AtomicWrite(path, Encoding.UTF8.GetBytes(saved.ToJsonString()));
        Reject(() => _ = new StateStore(options), "Incomplete VPN policy data fails closed");
    }
}
