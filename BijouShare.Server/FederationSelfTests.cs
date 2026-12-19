using System.Net.Sockets;
using BijouShare.Shared;
using Microsoft.Extensions.Logging.Abstractions;

namespace BijouShare.Server;

internal static class FederationSelfTests
{
    internal static async Task RunAsync(string root, Action<bool, string> check)
    {
        using var kem = HybridKem.Generate();
        var (parent, po, client, key, _) = ServerSelfTests.CreateFixture(Path.Combine(root, "parent"), kem);
        var (child, co, _, _, _) = ServerSelfTests.CreateFixture(Path.Combine(root, "child"));
        using var pa = new AuditLog(parent, NullLogger<AuditLog>.Instance);
        using var ca = new AuditLog(child, NullLogger<AuditLog>.Instance);
        using var pf = new FileService(parent, pa);
        using var cf = new FileService(child, ca);
        using var primary = new FileServer(po, parent, pf, pa, NullLogger<FileServer>.Instance);
        using var secondary = new FileServer(co, child, cf, ca, NullLogger<FileServer>.Instance);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var token = deadline.Token;
        const string host = "127.0.0.1";
        string code = parent.InviteServer("Lab", new(client.GroupIds, true, 0, [new(host, co.Port)]), 5, true);
        child.SetParent($"wad://{host}:{po.Port}/{parent.ServerId}#{code}", false);
        var share = child.Read(s => s.Shares.Single().Id);
        async Task Until(Func<bool> predicate, string label)
        {
            for (int i = 0; i < 200 && !predicate(); ++i) await Task.Delay(40, token);
            check(predicate(), label + " (" + secondary.Federation.Parent.Status + ")");
        }
        async Task<RpcResponse> Call(SecureTransport channel, string operation)
        {
            await channel.SendAsync(new RpcRequest { Operation = operation, RequestId = 1 }, token);
            return await channel.ReceiveAsync<RpcResponse>(token);
        }

        await primary.StartAsync(token);
        await secondary.StartAsync(token);
        try
        {
            await Until(() => parent.FindChild(child.ServerId)?.Pending == true, "Server pairing consumes a separate invitation");
            check(child.FindRegisteredDevice(client.Id) == null && parent.Read(s => s.Federation.Invitations.Count == 0) &&
                parent.FindRegisteredDevice(child.ServerId) == null, "Pending pairings expose no device directory or file credentials");
            bool replayed = true;
            try { parent.PairServer(client.PublicIdentity, "Other", code); }
            catch (RemoteException ex) when (ex.Code == "LinkDenied") { replayed = false; }
            check(!replayed, "A consumed child invitation cannot pair another identity");
            bool nested = true;
            try { child.InviteServer("Nested", new(null, true, 0, []), 5, false); }
            catch (ArgumentException) { nested = false; }
            check(!nested, "A child cannot invite a grandchild");
            parent.Update(s => s.Federation.Children[0] = s.Federation.Children[0] with { Pending = false });
            await Until(() => child.FindRegisteredDevice(client.Id) != null, "Approval synchronizes the scoped directory");
            var imported = child.Identity(client.Id).GroupIds.Single();
            check(imported != client.GroupIds.Single() && child.Permissions(child.Identity(client.Id), share, "") == Permission.None &&
                child.Read(s => s.Federation.Groups.Count == 1), "Same-name groups do not collide or inherit parent permissions");
            bool rejected = false;
            try { child.Read(s => { StateStore.DemandLocalGroups(s, [imported]); return true; }); }
            catch (ArgumentException) { rejected = true; }
            check(rejected, "Local administrators cannot forge a parent membership");
            child.Update(s =>
            {
                s.Rules.Add(new(Guid.NewGuid(), imported, share, "", Permission.FullControl, 0, true));
                return true;
            });
            await Until(() => primary.Federation.Discover(client)?.Length == 1, "A child grant enables discovery");
            using (var socket = new TcpClient())
            using (var direct = await AuthenticatedClient.ConnectAsync(socket, host, po.Port, client.PublicIdentity, key, kem, parent.ServerId, token))
                check((await Call(direct, "ListNetworkServices")).Children?.Single().Id == child.ServerId, "Authenticated client receives a pinned child");
            parent.Update(s => s.Devices[0] = s.Devices[0] with { GroupIds = [] });
            await Until(() => child.Identity(client.Id).GroupIds.Length == 0, "Parent membership removal withdraws inherited access");
            parent.Update(s => s.Devices[0] = client);
            await Until(() => child.Identity(client.Id).GroupIds.Contains(imported) && primary.Federation.Discover(client)?.Length == 1,
                "Restored membership reuses the child rule");
            child.Update(s =>
            {
                var index = s.Devices.FindIndex(d => d.Id == client.Id);
                var adopted = s.Devices[index];
                return s.Devices[index] = adopted with { GroupIds = StateStore.SetLocalGroups(s, adopted, [s.Rules[0].GroupId]) };
            });
            using (var socket = new TcpClient())
            using (var inner = await FederationStream.ConnectAsync(socket, host, po.Port, parent.ServerId, child.ServerId,
                client.PublicIdentity, client.Name, key, kem, token))
            {
                check(inner.RemoteServerId == child.ServerId && (await Call(inner, "List")).Entries?.Any(e => e.Name == "Team") == true,
                    "Real encrypted relay lists child shares through an independent inner handshake");
                parent.Update(s => s.Devices[0] = s.Devices[0] with { Enabled = false });
                check(primary.Federation.Discover(client)?.Length == 0, "Parent block ends discovery");
                await Until(() => inner.Retired.IsCancellationRequested || socket.Client.Poll(0, SelectMode.SelectRead), "Parent block terminates relays");
            }
            await Until(() => !child.Identity(client.Id).GroupIds.Contains(imported) &&
                child.Permissions(child.Identity(client.Id), share, "") == Permission.FullControl,
                "Parent block withdraws only inherited grants");
            parent.Update(s => s.Devices[0] = client);
            await Until(() => child.Identity(client.Id).GroupIds.Contains(imported), "A re-enabled device synchronizes again");
            await primary.StopAsync(token);
            using (var socket = new TcpClient())
            using (var direct = await AuthenticatedClient.ConnectAsync(socket, host, co.Port, client.PublicIdentity, key, kem, child.ServerId, token))
                check((await Call(direct, "List")).Entries?.Any(e => e.Name == "Team") == true, "Direct child access survives parent shutdown");
            var restored = new StateStore(co);
            check(restored.Identity(client.Id).GroupIds.Contains(imported) &&
                restored.Permissions(restored.Identity(client.Id), share, "") == Permission.FullControl,
                "Adopted grants persist on disk without a parent lease");
            var administrator = new DirectorySnapshot([new(StateStore.AdministratorGroupId, "Administrator")],
                [new(client.Name, client.PublicIdentity, client.ClientPublicKey, client.ClientMlKemPublicKey, [StateStore.AdministratorGroupId])]);
            var link = child.Read(s => s.Federation.Parent!);
            child.Adopt(link, administrator);
            child.Update(s => s.Rules.RemoveAll(r => r.GroupId != imported));
            check(child.Permissions(child.Identity(client.Id), share, "") == Permission.None,
                "Imported administrators have no automatic privileges");
            child.Update(s => s.Federation.Parent = link with { TrustAdministrators = true });
            check(child.Permissions(child.Identity(client.Id), share, "") == Permission.FullControl,
                "The child owner can explicitly trust parent administrators");
            child.Update(s =>
            {
                s.Rules.Add(new(Guid.NewGuid(), s.Federation.Groups.Single(g => g.Value.Source == StateStore.AdministratorGroupId).Key,
                    share, "", Permission.None, Permission.Delete, true));
                return true;
            });
            check(!child.Permissions(child.Identity(client.Id), share, "").HasFlag(Permission.Delete),
                "Local denies still override trusted parent administrators");
            child.Update(s =>
            {
                var i = s.Devices.FindIndex(d => d.Id == client.Id);
                return s.Devices[i] = s.Devices[i] with { Enabled = false };
            });
            parent.Update(s => s.Devices[0] = s.Devices[0] with { Enabled = true });
            child.Adopt(child.Read(s => s.Federation.Parent!), parent.Export(parent.FindChild(child.ServerId)!));
            check(child.FindRegisteredDevice(client.Id)?.Enabled == false, "Re-synchronization respects local blocks");
        }
        finally
        {
            await secondary.StopAsync(CancellationToken.None);
            await primary.StopAsync(CancellationToken.None);
        }
    }
}
