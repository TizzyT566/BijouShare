using System.Security.Cryptography;
using System.Text;
using BijouShare.Shared;

namespace BijouShare.Server;

public sealed record ParentLink(string Id, FederationAddress Address, byte[]? Invitation, bool TrustAdministrators, Guid LinkId);
public sealed record ChildPolicy(Guid[]? Groups, bool Relay, int Mbps, FederationAddress[] Addresses);
public sealed record ServerInvitation(Guid Id, string Name, DateTime ExpiresUtc, string Digest, bool Approval, ChildPolicy Policy);
public sealed record ChildLink(string Id, string Name, Guid LinkId, bool Pending, bool Suspended, ChildPolicy Policy);
public sealed record ImportedGroup(string Parent, Guid Source);
public sealed class FederationState
{
    public ParentLink? Parent { get; set; }
    public List<ChildLink> Children { get; set; } = [];
    public List<ServerInvitation> Invitations { get; set; } = [];
    public Dictionary<Guid, ImportedGroup> Groups { get; set; } = [];
    public HashSet<Guid> Devices { get; set; } = [];
    // Only identities from the current parent's latest snapshot may be
    // included in discovery feedback. Historical local grants stay private.
    public HashSet<Guid> Active { get; set; } = [];
}

internal sealed record DirectoryDevice(string Name, string Id, string Ec, string Kem, Guid[] Groups);
internal sealed record DirectorySnapshot(AppGroup[] Groups, DirectoryDevice[] Devices);
internal sealed record LinkPoll(string? Version, string[]? Visible);
internal sealed record RelayOffer(Guid Id, string Device);
internal sealed record LinkReply(string Status, string Version, DirectorySnapshot? Directory, RelayOffer[] Relays);

public sealed partial class StateStore
{
    private static void ValidatePolicy(ServerState s, ChildPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (policy.Mbps is < 0 or > 100000 || policy.Addresses is not { Length: <= 2 } ||
            policy.Addresses.Length == 0 && !policy.Relay)
            throw new ArgumentException("Provide a direct endpoint or enable relaying. Use 0 for unlimited bandwidth.");
        foreach (var address in policy.Addresses)
        {
            ArgumentNullException.ThrowIfNull(address);
            address.Validate();
        }
        if (policy.Groups != null) ValidateGroups(s, policy.Groups);
    }

    private static void ValidateFederation(ServerState s)
    {
        var f = s.Federation;
        if (f is null || f.Children is null || f.Invitations is null || f.Groups is null || f.Devices is null ||
            f.Active == null || !f.Active.IsSubsetOf(f.Devices) || f.Parent == null && f.Active.Count != 0 ||
            f.Children.Count > 128 || f.Invitations.Count > 128 ||
            f.Children.Select(c => c.Id).Distinct().Count() != f.Children.Count)
            throw new ArgumentException("Invalid federation or too many server links.");
        if (f.Parent is { } p)
        {
            if (p.LinkId == Guid.Empty || ServerIdentityNaming.ValidateId(p.Id) == s.ServerId ||
                f.Children.Count != 0 || f.Invitations.Count != 0 || p.Invitation is { Length: 0 or > 4096 })
                throw new ArgumentException("A child can have one parent and cannot host other children.");
            p.Address.Validate();
        }
        foreach (var c in f.Children)
        {
            if (ServerIdentityNaming.ValidateId(c.Id) == s.ServerId || c.LinkId == Guid.Empty)
                throw new ArgumentException("A server cannot link to itself.");
            ValidateServerName(c.Name);
            ValidatePolicy(s, c.Policy);
        }
        foreach (var i in f.Invitations)
        {
            ValidateName(i.Name);
            ValidatePolicy(s, i.Policy);
            ServerIdentityNaming.ValidateId(i.Digest);
        }
        if (f.Groups.Any(g => g.Key == AdministratorGroupId || g.Value.Source == Guid.Empty ||
                ServerIdentityNaming.ValidateId(g.Value.Parent) == s.ServerId || !s.Groups.Any(x => x.Id == g.Key)) ||
            f.Groups.Values.Distinct().Count() != f.Groups.Count ||
            f.Devices.Any(id => s.Devices.All(d => d.Id != id)))
            throw new ArgumentException("Invalid adopted directory.");
    }

    internal static void DemandLocalGroups(ServerState state, Guid[] ids)
    {
        ValidateGroups(state, ids);
        if (ids.Any(state.Federation.Groups.ContainsKey))
            throw new ArgumentException("Inherited memberships are managed by the parent server.");
    }

    internal static Guid[] SetLocalGroups(ServerState state, Device device, Guid[] selected)
    {
        DemandLocalGroups(state, selected);
        return [..selected, ..device.GroupIds.Where(state.Federation.Groups.ContainsKey)];
    }

    private static bool Administrator(ServerState state, Device device) =>
        device.GroupIds.Contains(AdministratorGroupId) ||
        state.Federation.Parent is { TrustAdministrators: true } parent &&
        device.GroupIds.Any(id => state.Federation.Groups.TryGetValue(id, out var source) &&
            source.Parent == parent.Id && source.Source == AdministratorGroupId);

    internal static void RemoveExportGroup(ServerState state, Guid id)
    {
        if (state.Federation.Groups.ContainsKey(id))
            throw new ArgumentException("Inherited groups cannot be deleted or renamed here.");
        ChildPolicy Remove(ChildPolicy policy) => policy with { Groups = policy.Groups?.Where(g => g != id).ToArray() };
        var f = state.Federation;
        f.Children = f.Children.Select(c => c with { Policy = Remove(c.Policy) }).ToList();
        f.Invitations = f.Invitations.Select(i => i with { Policy = Remove(i.Policy) }).ToList();
    }

    internal string InviteServer(string name, ChildPolicy policy, int minutes, bool approval)
    {
        if (minutes is < 1 or > 10080) throw new ArgumentException("Choose 1 minute to 7 days.");
        string code = "server." + Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)).Replace('+', '-').Replace('/', '_');
        return Update(s =>
        {
            var invites = s.Federation.Invitations;
            invites.RemoveAll(i => i.ExpiresUtc <= DateTime.UtcNow);
            invites.Add(new(Guid.NewGuid(), name, DateTime.UtcNow.AddMinutes(minutes), HashInvite(code), approval, policy));
            return code;
        });
    }

    internal bool SetParent(string link, bool trustAdministrators)
    {
        if (link is not { Length: > 0 and < 1500 } || !Uri.TryCreate(link, UriKind.Absolute, out var uri) ||
            uri.Scheme != "wad" || uri.Port is < 1 or > 65535 || uri.UserInfo.Length != 0 || uri.Query.Length != 0 ||
            uri.AbsolutePath.Length != 65 || !uri.Fragment.StartsWith("#server.", StringComparison.Ordinal) ||
            !IsCode(uri.Fragment[8..]) || link.Any(char.IsWhiteSpace) || link.Contains('\\'))
            throw new ArgumentException("Paste a server invitation from the parent's Federation page.");
        string id = ServerIdentityNaming.ValidateId(uri.AbsolutePath[1..]);
        return Update(s =>
        {
            if (s.Federation.Parent != null) throw new ArgumentException("Disconnect the existing parent first.");
            s.Federation.Parent = new(id, new(uri.IdnHost, uri.Port),
                PrivateStorage.Protect(Encoding.ASCII.GetBytes(uri.Fragment[1..])), trustAdministrators, Guid.NewGuid());
            return true;
        });
    }

    internal ChildLink? FindChild(string id) => Read(s => s.Federation.Children.Find(c => c.Id == id));

    internal ChildLink PairServer(string id, string name, string? code)
    {
        if (FindChild(id) is { } known) return known;
        if (code is not { Length: 39 } || !code.StartsWith("server.", StringComparison.Ordinal) || !IsCode(code[7..]))
            throw new RemoteException("LinkDenied");
        string hash = HashInvite(code);
        if (!Read(s => s.Federation.Invitations.Any(i => i.Digest == hash && i.ExpiresUtc > DateTime.UtcNow)))
            throw new RemoteException("LinkDenied");
        return Update(s =>
        {
            var f = s.Federation;
            var invite = f.Invitations.SingleOrDefault(i => i.Digest == hash && i.ExpiresUtc > DateTime.UtcNow)
                ?? throw new RemoteException("LinkDenied");
            f.Invitations.Remove(invite);
            var child = new ChildLink(id, name, Guid.NewGuid(), invite.Approval, false, invite.Policy);
            f.Children.Add(child);
            return child;
        });
    }

    internal static bool Exports(ServerState s, ChildLink link, Device device) =>
        device.Enabled && !link.Pending && !link.Suspended && !s.Federation.Devices.Contains(device.Id) &&
        (link.Policy.Groups == null || device.GroupIds.Intersect(link.Policy.Groups).Any());

    internal DirectorySnapshot Export(ChildLink link) => Read(s =>
    {
        link = s.Federation.Children.SingleOrDefault(c => c.LinkId == link.LinkId && c.Id == link.Id)
            ?? throw new RemoteException("LinkDenied");
        if (link.Pending || link.Suspended) throw new RemoteException("LinkDenied");
        var groups = s.Groups.Where(g => !s.Federation.Groups.ContainsKey(g.Id) &&
            (link.Policy.Groups == null || link.Policy.Groups.Contains(g.Id))).ToArray();
        var ids = groups.Select(g => g.Id).ToHashSet();
        return new DirectorySnapshot(groups, s.Devices.Where(d => Exports(s, link, d))
            .Select(d => new DirectoryDevice(d.Name, d.PublicIdentity, d.ClientPublicKey, d.ClientMlKemPublicKey,
                d.GroupIds.Where(ids.Contains).ToArray())).ToArray());
    });

    // Run only for a complete, authenticated directory or an explicit unlink.
    // No clock, timeout or connection error is allowed to modify memberships.
    internal static void WithdrawMemberships(ServerState state, string parent)
    {
        state.Federation.Active.Clear();
        var ids = state.Federation.Groups.Where(g => g.Value.Parent == parent).Select(g => g.Key).ToHashSet();
        state.Devices = state.Devices.Select(d => d.GroupIds.Any(ids.Contains)
            ? d with { GroupIds = d.GroupIds.Where(id => !ids.Contains(id)).ToArray() } : d).ToList();
    }

    internal void Withdraw(ParentLink link)
    {
        if (!Read(s => s.Federation.Parent?.LinkId == link.LinkId && s.Federation.Active.Count != 0)) return;
        Update(s =>
        {
            if (s.Federation.Parent?.LinkId == link.LinkId) WithdrawMemberships(s, link.Id);
            return true;
        });
    }

    internal int Adopt(ParentLink link, DirectorySnapshot snapshot) => Update(s =>
    {
        var f = s.Federation;
        if (f.Parent?.LinkId != link.LinkId) throw new RemoteException("LinkChanged");
        var map = f.Groups.Where(k => k.Value.Parent == link.Id).ToDictionary(k => k.Value.Source, k => k.Key);
        WithdrawMemberships(s, link.Id);
        var received = new HashSet<Guid>();
        var selected = new HashSet<Guid>();
        foreach (var remote in snapshot.Groups)
        {
            ValidateName(remote.Name);
            if (remote.Id == Guid.Empty || !selected.Add(remote.Id)) throw new ArgumentException("Invalid parent group.");
            if (!map.TryGetValue(remote.Id, out var local))
            {
                local = Guid.NewGuid();
                f.Groups.Add(local, new(link.Id, remote.Id));
                map.Add(remote.Id, local);
                s.Groups.Add(new(local, remote.Name));
            }
            else s.Groups[s.Groups.FindIndex(g => g.Id == local)] = new(local, remote.Name);
        }
        int count = 0;
        foreach (var incoming in snapshot.Devices)
        {
            var binding = ValidateRegistration(new(incoming.Id, incoming.Name, incoming.Ec, incoming.Kem));
            if (!received.Add(binding.Id) || incoming.Groups == null || incoming.Groups.Distinct().Count() != incoming.Groups.Length)
                throw new ArgumentException("Duplicate device or invalid membership in parent directory.");
            EnsureIdentityAvailable(s, binding);
            if (s.PendingDevices.Any(d => d.Id == binding.Id && d.Rejected)) continue;
            if (incoming.Groups.Any(g => !selected.Contains(g))) throw new ArgumentException("Unknown inherited membership.");
            var groups = incoming.Groups.Select(g => map[g]).ToArray();
            var index = s.Devices.FindIndex(d => d.Id == binding.Id);
            if (index == -1) CompleteEnrollment(s, binding, incoming.Name, groups);
            else
            {
                var device = s.Devices[index];
                s.Devices[index] = device with { Name = incoming.Name, GroupIds = device.GroupIds.Union(groups).ToArray() };
            }
            f.Devices.Add(binding.Id);
            f.Active.Add(binding.Id);
            count++;
        }
        f.Parent = f.Parent with { Invitation = null };
        return count;
    });

    internal string[] VisibleOnChild() => Read(s => s.Devices.Where(d => d.Enabled && s.Federation.Active.Contains(d.Id) &&
        (s.Shares.Any(x => x.Enabled && Permissions(d, x.Id, "").HasFlag(Permission.ReadAttributes)) ||
        s.NetworkServices.Any(x => x.Enabled && NetworkAccess(s, d, x.Id) != NetworkServiceAccess.None) ||
        s.Printers.Any(x => x.Enabled && CanPrint(s, d, x.Id)) ||
        s.Vpns.Any(x => x.Enabled && (Administrator(s, d) || MatchingVpnRules(s, d, x).Any(r => r.Enabled)))))
        .Select(d => d.PublicIdentity).ToArray());
}
