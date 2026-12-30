using System.Text.Json;
using System.Text.Json.Nodes;
using BijouShare.Shared;

namespace BijouShare.Server;

public sealed record VpnShare(Guid Id, string Name, string Subnet, bool Enabled, bool Compression = false);
public sealed record VpnPortRule(string Name, bool Enabled, NetworkServiceProtocol Protocol,
    int? SourcePort, int? DestinationPort, bool Broadcast);

// Compile only enabled grants. Port 0 is an internal wildcard and never a valid packet port.
internal sealed class VpnGrant
{
    private readonly HashSet<(int Source, int Destination)> tcp = [], udp = [], broadcasts = [];
    internal VpnSubnet Subnet { get; }
    internal string Name { get; }
    internal string MemberName { get; }
    internal IReadOnlyList<VpnPortRule> ActiveRules { get; }

    internal bool Compression { get; }
    internal VpnGrant(VpnShare share, string memberName, bool administrator, IEnumerable<VpnPortRule> rules)
    {
        Compression = share.Compression;
        Name = share.Name;
        MemberName = memberName;
        Subnet = VpnSubnet.Parse(share.Subnet);
        // The status page and packet filter use the same immutable rule snapshot.
        // Identical grants from multiple groups need only one entry.
        ActiveRules = administrator
            ? [new(StateStore.AdministratorGroupName, true, NetworkServiceProtocol.Both, null, null, true)]
            : rules.Where(r => r.Enabled).Distinct().ToArray();
        foreach (var rule in ActiveRules)
        {
            var ports = (rule.SourcePort ?? 0, rule.DestinationPort ?? 0);
            if (rule.Protocol is NetworkServiceProtocol.Tcp or NetworkServiceProtocol.Both)
                tcp.Add(ports);
            if (rule.Protocol is NetworkServiceProtocol.Udp or NetworkServiceProtocol.Both)
            {
                udp.Add(ports);
                if (rule.Broadcast) broadcasts.Add(ports);
            }
        }
    }

    internal bool HasAccess => tcp.Count != 0 || udp.Count != 0;

    internal bool Allows(int source, int destination, bool isUdp, bool broadcast)
    {
        if (source is < 1 or > 65535 || destination is < 1 or > 65535 || broadcast && !isUdp)
            return false;
        var ports = broadcast ? broadcasts : isUdp ? udp : tcp;
        return ports.Contains((0, 0)) || ports.Contains((0, destination)) ||
            ports.Contains((source, 0)) || ports.Contains((source, destination));
    }
}

public sealed partial class StateStore
{
    // Version 10 used allow/deny rows. Clear VPN permissions without touching the
    // other permissions in an All assignment. Former denies could also restrict
    // Administrator, so keep those networks offline until reviewed.
    private static ServerState ResetLegacyVpnRules(byte[] bytes)
    {
        var data = JsonNode.Parse(bytes)!;
        var restricted = new HashSet<Guid>();
        foreach (var rule in data["rules"]!.AsArray())
        {
            var ports = rule!["vpnRules"]!.AsArray();
            if (ports.Any(p => p?["deny"]?.GetValue<bool>() != false))
                restricted.Add(rule["shareId"]!.GetValue<Guid>());
            ports.Clear();
        }
        var state = data.Deserialize<ServerState>(Wire.Json) ?? throw new InvalidDataException("Missing server state.");
        var vpnIds = state.Vpns.Select(v => v.Id).ToHashSet();
        state.Rules.RemoveAll(r => vpnIds.Contains(r.ShareId));
        for (var i = 0; i < state.Vpns.Count; i++)
            if (restricted.Contains(AllSharesId) || restricted.Contains(state.Vpns[i].Id))
                state.Vpns[i] = state.Vpns[i] with { Enabled = false };
        return state;
    }

    private static void ValidateVpnShares(List<VpnShare> shares)
    {
        if (shares.Count > 1024) throw new ArgumentException("A server can share up to 1,024 VPNs.");
        var subnets = new List<VpnSubnet>(shares.Count);
        foreach (var share in shares)
        {
            ValidateName(share.Name);
            if (share.Id == Guid.Empty || share.Id == AllSharesId)
                throw new ArgumentException("Choose a unique VPN share ID.");
            var subnet = VpnSubnet.Parse(share.Subnet);
            if (share.Subnet != subnet.ToString())
                throw new ArgumentException("Enter the VPN network address and prefix in canonical CIDR form.");
            subnets.Add(subnet);
        }
        subnets.Sort((a, b) => a.Network.CompareTo(b.Network));
        for (var i = 1; i < subnets.Count; i++)
            if (subnets[i].Overlaps(subnets[i - 1]))
                throw new ArgumentException("The VPN subnet overlaps another VPN on this server.");
    }

    private static void ValidateVpnRules(VpnPortRule[] rules, bool vpn, bool allShares)
    {
        if (rules is null || rules.Length > 128 || vpn && rules.Length == 0)
            throw new ArgumentException("Specify 1 to 128 port rules for a VPN.");
        if (rules.Length == 0) return;
        if (!vpn && !allShares) throw new ArgumentException("VPN rules require a VPN or the built-in All share.");
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seen = new HashSet<(NetworkServiceProtocol, int?, int?, bool)>();
        foreach (var rule in rules)
        {
            if (rule is null || string.IsNullOrWhiteSpace(rule.Name) || rule.Name.Length > 64 ||
                rule.Name != rule.Name.Trim() || rule.Name.Any(char.IsControl))
                throw new ArgumentException("Enter a VPN rule name of 1 to 64 characters without outer whitespace or control characters.");
            if (!names.Add(rule.Name))
                throw new ArgumentException("Use a different name for each VPN rule in this assignment.");
            if (rule.Protocol is not (NetworkServiceProtocol.Tcp or NetworkServiceProtocol.Udp or NetworkServiceProtocol.Both))
                throw new ArgumentException("Choose TCP, UDP or Both for each VPN rule.");
            if (rule.Broadcast && rule.Protocol == NetworkServiceProtocol.Tcp)
                throw new ArgumentException("Only UDP supports broadcasts. Choose UDP or Both, or turn off broadcasts.");
            if (rule.SourcePort is < 1 or > 65535 || rule.DestinationPort is < 1 or > 65535)
                throw new ArgumentException("Choose Any or a port from 1 to 65535.");
            if (!seen.Add((rule.Protocol, rule.SourcePort, rule.DestinationPort, rule.Broadcast)))
                throw new ArgumentException("Each protocol, port pair and broadcast setting can appear only once.");
        }
    }

    private static IEnumerable<VpnPortRule> MatchingVpnRules(ServerState state, Device current, VpnShare share) =>
        state.Rules
            .Where(rule => rule.VpnRules.Length != 0 && rule.AppliesToShare(share.Id) && current.GroupIds.Contains(rule.GroupId))
            .SelectMany(rule => rule.VpnRules);

    internal VpnDescriptor[] VisibleVpns(Device device) => Read(state =>
    {
        var current = CurrentEnrolledDevice(state, device);
        var administrator = Administrator(state, current);
        return state.Vpns.Where(share => share.Enabled && (administrator || MatchingVpnRules(state, current, share).Any(r => r.Enabled)))
            .Select(share => new VpnDescriptor(share.Id, share.Name, share.Subnet) { GatewayStatus = true }).ToArray();
    });

    internal VpnGrant AuthorizeVpn(Device device, Guid id) => Read(state =>
    {
        var current = CurrentEnrolledDevice(state, device);
        var share = state.Vpns.Find(v => v.Id == id && v.Enabled) ?? throw new UnauthorizedAccessException();
        var grant = new VpnGrant(share, current.Name, Administrator(state, current), MatchingVpnRules(state, current, share));
        return grant.HasAccess ? grant : throw new UnauthorizedAccessException();
    });
}
