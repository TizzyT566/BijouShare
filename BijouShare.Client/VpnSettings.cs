using System.Text.Json.Serialization;
using BijouShare.Shared;

namespace BijouShare.Client;

// The profile records what to rejoin, never the authority to create a route.
// The service checks the separate Windows grant before restoring an adapter.
internal sealed record VpnJoinSetting(string ServerId, Guid ShareId, string Name, string Subnet, Guid Grant)
{
    internal async Task RevokeAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try { await VpnAdapter.RevokeAsync(ServerId, ShareId, VpnSubnet.Parse(Subnet), Grant, timeout.Token); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or OperationCanceledException or
            System.ComponentModel.Win32Exception or InvalidOperationException or System.Security.SecurityException)
        {
            // A stopped or uninstalled service must not prevent forgetting the local join.
            System.Diagnostics.Trace.TraceWarning("VPN grant cleanup failed ({0}).", e.GetType().Name);
        }
    }
}

public sealed partial class ClientSettings
{
    [JsonInclude] private List<VpnJoinSetting> JoinedVpns { get; set; } = [];

    internal VpnJoinSetting[] VpnJoinSnapshot()
    {
        lock (persistenceGate) return JoinedVpns.ToArray();
    }

    internal void RememberVpn(VpnJoinSetting join)
    {
        lock (persistenceGate)
        {
            JoinedVpns.Add(join);
            try { PersistChange(); }
            catch { JoinedVpns.RemoveAt(JoinedVpns.Count - 1); throw; }
        }
    }

    internal bool ForgetVpn(VpnJoinSetting join)
    {
        lock (persistenceGate)
        {
            if (!JoinedVpns.Remove(join)) return false;
            // Leave and revocation also withdraw the Windows grant. Never restore
            // the in-memory intent on a disk error and start a fresh connection.
            PersistChange();
            return true;
        }
    }

    private void ValidateVpnJoins()
    {
        if (JoinedVpns is null) throw new InvalidDataException("Invalid saved VPN list.");
        var keys = new HashSet<(string, Guid)>();
        var networks = new List<VpnSubnet>(JoinedVpns.Count);
        foreach (var join in JoinedVpns)
        {
            if (join is null || join.ShareId == Guid.Empty || join.Grant == Guid.Empty ||
                !keys.Add((join.ServerId, join.ShareId)) || !Servers.Any(s => s.TrustedServerId == join.ServerId))
                throw new InvalidDataException("Invalid or duplicate saved VPN.");
            ServerIdentityNaming.ValidateId(join.ServerId);
            ValidateName(join.Name, "VPN name");
            networks.Add(VpnSubnet.Parse(join.Subnet));
        }
        networks.Sort((a, b) => a.Network.CompareTo(b.Network));
        for (int i = 1; i < networks.Count; i++)
            if (networks[i - 1].Overlaps(networks[i]))
                throw new InvalidDataException("Saved VPNs cannot have overlapping address ranges.");
    }
}
