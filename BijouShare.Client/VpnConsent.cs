using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using BijouShare.Shared;

namespace BijouShare.Client;

// An enrollment is scoped to the authenticated server, share and canonical
// network. A new DHCP address on that network does not require a new approval.
internal static class VpnConsent
{
    private static readonly MachineConsent Grants = new(@"SOFTWARE\BijouShare.Client.VpnAccess");

    internal static string Scope(SecurityIdentifier owner, string serverId, Guid shareId, VpnSubnet subnet)
    {
        ServerIdentityNaming.ValidateId(serverId);
        if (shareId == Guid.Empty || VpnSubnet.Parse(subnet.ToString()) != subnet)
            throw new ArgumentException("An approval requires an exact VPN share and network.");
        var key = $"{owner.Value}|{serverId}|{shareId:N}|{subnet}";
        return Convert.ToHexString(SHA3_256.HashData(Encoding.ASCII.GetBytes(key)));
    }

    internal static void Approve(SecurityIdentifier owner, VpnAdapterRequest request)
    {
        var scope = Scope(owner, request.ServerId, request.ShareId, request.Subnet);
        if (request.Operation != VpnAdapterOperation.Join) throw new UnauthorizedAccessException("A restore cannot authorize a new VPN.");
        Grants.Approve(owner, scope, request.Grant);
    }

    internal static bool IsApproved(SecurityIdentifier owner, VpnAdapterRequest request) =>
        Grants.IsApproved(owner, Scope(owner, request.ServerId, request.ShareId, request.Subnet), request.Grant);

    internal static void Revoke(SecurityIdentifier owner, string serverId, Guid shareId, VpnSubnet subnet, Guid grant) =>
        Grants.Revoke(owner, Scope(owner, serverId, shareId, subnet), grant);
}

internal sealed class VpnRestoreDeniedException() : IOException(
    "The saved VPN grant is no longer valid. Join this VPN again.");
