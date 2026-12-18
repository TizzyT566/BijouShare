using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using BijouShare.Shared;
using Microsoft.Extensions.Logging.Abstractions;

namespace BijouShare.Client;

internal static class ClientVpnSelfTests
{
    private sealed class FragmentedStream(byte[] bytes) : MemoryStream(bytes)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default) =>
            base.ReadAsync(buffer[..Math.Min(buffer.Length, 1)], token);
    }

    private static async Task CheckPipeAsync(Action<bool, string> check)
    {
        using var pipe = new MemoryStream();
        byte[] block = new byte[VpnPacket.Mtu + 2];
        foreach (var size in new[] { 28, 135, VpnPacket.Mtu })
        {
            block.AsSpan(2, size).Fill((byte)size);
            await VpnBroker.WritePacketAsync(pipe, block, size, default);
        }
        using var fragments = new FragmentedStream(pipe.ToArray());
        pipe.Position = 0;
        foreach (var stream in new MemoryStream[] { pipe, fragments })
        {
            var reader = new VpnBroker.PacketReader();
            foreach (var size in new[] { 28, 135, VpnPacket.Mtu })
            {
                var part = await reader.ReadAsync(stream, default);
                if (part.Count != size || part.AsSpan().ContainsAnyExcept((byte)size))
                    throw new InvalidDataException("VPN pipe corrupted a packet.");
            }
        }
        check(true, "Coalesced and byte-fragmented Wintun pipe frames preserve exact packet boundaries");
        using var invalid = new MemoryStream([0xff, 0xff]);
        try { await new VpnBroker.PacketReader().ReadAsync(invalid, default); throw new Exception("Invalid length accepted."); }
        catch (InvalidDataException) { check(true, "The Wintun pipe rejects oversized packets before consuming a payload"); }
    }

    private sealed class TestClock : TimeProvider
    {
        public override long TimestampFrequency => 1;
        public long Seconds;
        public override long GetTimestamp() => Seconds;
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        await CheckPipeAsync(check);
        // Hold the handshakes before ServerHello so no test can start an adapter.
        using var pending = new TcpListener(IPAddress.Loopback, 0);
        pending.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = timeout.Token;
        var port = ((IPEndPoint)pending.LocalEndpoint).Port;
        var settings = ClientSettings.Create("VPN tests");
        var first = new string('a', 64);
        var second = new string('b', 64);
        var server = settings.AddServer("127.0.0.1", port, null, trustedServerId: first);
        var other = settings.AddServer("localhost", port, null, trustedServerId: second);
        var a = new VpnDescriptor(Guid.NewGuid(), "Game", "10.91.0.0/24") { GatewayStatus = true };
        var b = new VpnDescriptor(Guid.NewGuid(), "Studio", "10.91.1.0/24");
        var c = new VpnDescriptor(a.Id, "Overlap", "10.91.0.128/25");
        var clock = new TestClock();
        var manager = new ClientVpns(settings, NullLogger<ClientVpns>.Instance, clock);
        const string session = "owner";
        var page = manager.OpenView(session, token)!;
        string Issue(string id, VpnDescriptor vpn) => manager.IssueButton(session, page, id, vpn.Id, vpn.Subnet)!;
        JsonElement[] Rows() => JsonSerializer.SerializeToElement(manager.Snapshot(), Wire.Json)
            .GetProperty("vpns").EnumerateArray().ToArray();
        static bool Denied(Action action)
        {
            try { action(); return false; }
            catch (ArgumentException) { return true; }
        }
        bool Rejected(string id, VpnDescriptor vpn) => Denied(() => Issue(id, vpn));
        void JoinA(string? button) => manager.Join(session, page, button, first, a.Id, a.Subnet);
        try
        {
            manager.Update(server, [a, a], null, false);
            check(Rows().Length == 0 && Rejected(first, a), "Duplicate VPN IDs cannot be joined");
            manager.Update(server, [a, c with { Id = b.Id }], null, false);
            check(Rows().Length == 0, "A server cannot advertise overlapping VPNs");
            manager.Update(server, [a with { Subnet = "8.0.0.0/16" }], null, false);
            check(Rows().Length == 0, "An untrusted catalog cannot publish a public route");
            manager.Update(server, [a, b], null, false);
            manager.Update(other, [c], null, false);
            check(Rows().Length == 3 && !manager.HasMemberships && settings.DriveSnapshot().Length == 0,
                "Discovery alone starts no VPN and needs no drive");
            check(Rows().All(row => row.GetProperty("gateway").ValueKind == JsonValueKind.Null) &&
                Wire.Decode<VpnDescriptor>(Wire.Encode(new { b.Id, b.Name, b.Subnet })).GatewayStatus == false,
                "VPN status stays hidden before Join and older servers do not opt into gateway traffic");
            check(Rejected(first, a with { Subnet = b.Subnet }), "Join requires the exact subnet reviewed by the user");
            var old = Issue(first, a);
            check(old.Length == 64 && !JsonSerializer.Serialize(manager.Snapshot()).Contains(old) &&
                Denied(() => JoinA(null)) && Denied(() => JoinA(new string('0', 64))),
                "Join needs a random token absent from general VPN snapshots");
            clock.Seconds = 14;
            check(manager.ViewActive(session, page, heartbeat: true), "A timely heartbeat keeps the visible VPN page active");
            clock.Seconds += 15;
            check(!manager.ViewActive(session, page, heartbeat: true) && Denied(() => JoinA(old)),
                "A stale tab cannot renew or use an expired Join token");
            using var tab = new CancellationTokenSource();
            page = manager.OpenView(session, tab.Token)!;
            old = Issue(first, a);
            tab.Cancel();
            check(Denied(() => JoinA(old)), "Closing the browser immediately expires the stream's Join tokens");
            page = manager.OpenView(session, token)!;
            old = Issue(first, a);
            manager.CloseView(session, page);
            check(Denied(() => JoinA(old)) && Issue(first, a) == null, "Navigation revokes the entire page and prevents late issuance");
            page = manager.OpenView(session, token)!;
            old = Issue(first, a);
            var fresh = Issue(first, a);
            var otherPage = manager.OpenView(session, token)!;
            check(old != fresh && Denied(() => JoinA(old)) &&
                Denied(() => manager.Join("different", page, fresh, first, a.Id, a.Subnet)) &&
                Denied(() => manager.Join(session, otherPage, fresh, first, a.Id, a.Subnet)) &&
                Denied(() => manager.Join(session, page, fresh, second, c.Id, c.Subnet)) &&
                Denied(() => manager.Join(session, page, fresh, first, b.Id, b.Subnet)),
                "Join tokens bind to the current button, session, view, server and VPN");
            manager.RevokeButton(session, page, fresh);
            check(Denied(() => JoinA(fresh)), "An offscreen button cannot submit its revoked token");
            fresh = Issue(first, a);
            check(Denied(() => manager.Join(session, page, fresh, first, a.Id, b.Subnet)) && Denied(() => JoinA(fresh)),
                "Subnet substitution fails and consumes the presented token");
            old = Issue(first, a);
            manager.Update(server, [b], null, false);
            manager.Update(server, [a, b], null, false);
            check(Denied(() => JoinA(old)), "Losing and regaining VPN access cannot revive an old token");
            fresh = Issue(first, a);
            var sibling = manager.IssueButton(session, otherPage, first, a.Id, a.Subnet);
            var attempts = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(() => Denied(() => JoinA(fresh)))));
            check(attempts.Count(rejected => !rejected) == 1, "Concurrent Join requests can consume a button only once");
            using var one = await pending.AcceptTcpClientAsync(token);
            check(Rejected(second, c) && !Rows().Single(x => x.GetProperty("serverId").GetString() == second)
                .GetProperty("available").GetBoolean(), "A pending Join reserves its range across servers");
            manager.Join(session, page, Issue(first, b), first, b.Id, b.Subnet);
            using var two = await pending.AcceptTcpClientAsync(token);
            check(Rows().All(row => row.GetProperty("gateway").ValueKind == JsonValueKind.Null),
                "Pending memberships do not advertise an unreachable gateway");
            manager.Update(server, null, "Offline", true);
            check(Rows().Count(row => row.GetProperty("joined").GetBoolean()) == 2,
                "A transient discovery failure preserves independent VPN memberships");
            await manager.LeaveAsync(first, a.Id).WaitAsync(token);
            manager.Update(server, [a, b], null, false);
            check(Denied(() => JoinA(fresh)) && Denied(() => manager.Join(session, otherPage, sibling, first, a.Id, a.Subnet)),
                "Leave cannot replay a used token or another tab's pre-join button");
            check(manager.HasMemberships && Rows().Count(row => row.GetProperty("joined").GetBoolean()) == 1 &&
                Rows().Single(x => x.GetProperty("serverId").GetString() == second).GetProperty("available").GetBoolean(),
                "Leaving one VPN preserves the other and releases the conflicting address range");
            manager.Update(server, [b with { Subnet = "10.91.2.0/24" }], null, false);
            while (manager.HasMemberships) await Task.Delay(10, token);
            check(Rejected(first, b), "Changing the subnet requires new consent before reconnecting");
        }
        finally { await manager.StopAsync(token); }

        await SavedJoinsAsync(check);
    }

    private static async Task SavedJoinsAsync(Action<bool, string> check)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var directory = Directory.CreateTempSubdirectory("BijouShare-vpn-");
        var path = Path.Combine(directory.FullName, "client.json");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var token = deadline.Token;
        var pin = new string('c', 64);
        var network = new VpnDescriptor(Guid.NewGuid(), "Game", "10.67.0.0/24");
        var saved = new VpnJoinSetting(pin, network.Id, network.Name, network.Subnet, Guid.NewGuid());
        var profile = ClientSettings.Create("VPN restart");
        profile.AddServer("127.0.0.1", port, null, trustedServerId: pin);
        var manager = new ClientVpns(profile, NullLogger<ClientVpns>.Instance);
        try
        {
            profile.Save(path);
            profile.RememberVpn(saved);
            try
            {
                profile.RememberVpn(saved with { ShareId = Guid.NewGuid(), Subnet = "10.67.0.0/25" });
                throw new InvalidOperationException("Saved overlapping networks.");
            }
            catch (InvalidDataException)
            {
                check(profile.VpnJoinSnapshot().Single() == saved, "An overlapping saved range rolls back atomically");
            }
            profile = ClientSettings.Load(path);
            var endpoint = profile.ServerSnapshot().Single();
            manager = new ClientVpns(profile, NullLogger<ClientVpns>.Instance);
            await manager.StartAsync(token);
            manager.Update(endpoint, null, "Offline", transient: true);
            var snapshot = JsonSerializer.SerializeToElement(manager.Snapshot(), Wire.Json);
            var row = snapshot.GetProperty("vpns").EnumerateArray().Single();
            check(manager.WatchedServers().SequenceEqual([pin]) && row.GetProperty("joined").GetBoolean() &&
                row.GetProperty("remembered").GetBoolean() && !listener.Pending() &&
                !snapshot.ToString().Contains(saved.Grant.ToString(), StringComparison.OrdinalIgnoreCase),
                "A saved VPN is watched with no drives, remains removable offline and never exposes its service grant");
            manager.Update(endpoint, [network with { Name = "Renamed" }], null, false);
            using var pending = await listener.AcceptTcpClientAsync(token);
            manager.Update(endpoint, [network], null, false);
            check(!listener.Pending() && JsonSerializer.Serialize(manager.Snapshot(), Wire.Json).Contains("Restoring"),
                "Fresh discovery restores a renamed VPN once without a web console or explicit Join");
            await manager.StopAsync(token);
            profile = ClientSettings.Load(path);
            check(profile.VpnJoinSnapshot().Single() == saved, "Worker shutdown preserves the exact approved network and grant");
            endpoint = profile.ServerSnapshot().Single();
            manager = new ClientVpns(profile, NullLogger<ClientVpns>.Instance);
            await manager.LeaveAsync(pin, network.Id);
            manager.Update(endpoint, [network], null, false);
            check(!manager.HasMemberships && ClientSettings.Load(path).VpnJoinSnapshot().Length == 0 && !listener.Pending(),
                "Leaving offline clears the next automatic join");
            profile.RememberVpn(saved);
            manager.Update(endpoint, [network with { Subnet = "10.68.0.0/24" }], null, false);
            check(!manager.HasMemberships && !listener.Pending(), "A changed subnet cannot inherit a previous approval");
            profile.RememberVpn(saved);
            manager.Update(endpoint, [], null, false);
            check(!manager.HasMemberships, "An authoritative removal clears saved VPN membership");
            profile.RememberVpn(saved);
            manager.Update(endpoint, null, "Blocked", false, revoked: true);
            check(!manager.HasMemberships, "Server revocation removes saved access even without a live adapter");
            profile.RememberVpn(saved);
            manager.Update(endpoint, [network], null, false);
            using var restoring = await listener.AcceptTcpClientAsync(token);
            using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                try { await manager.LeaveAsync(pin, network.Id); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            }
            check(!manager.HasMemberships && profile.VpnJoinSnapshot().Length == 0,
                "Leave stops an in-progress restoration even when the settings file is locked");
            profile.RememberVpn(saved);
            profile.RemoveServer("127.0.0.1", port);
            check(ClientSettings.Load(path).VpnJoinSnapshot().Length == 0,
                "Disconnecting the last endpoint for a server clears its saved joins");
        }
        finally
        {
            await manager.StopAsync(CancellationToken.None);
            File.Delete(path);
            directory.Delete();
        }
    }
}
