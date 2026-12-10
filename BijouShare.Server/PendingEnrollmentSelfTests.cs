using System.Net;
using System.Text.Json.Nodes;
using BijouShare.Shared;

namespace BijouShare.Server;

internal static class PendingEnrollmentSelfTests
{
    private sealed class Clock : TimeProvider
    {
        private DateTimeOffset now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => now;
        public void Advance(int minutes) => now = now.AddMinutes(minutes);
    }

    private static EnrollmentRequest Request(string name)
    {
        using var key = KeyAgreement.NewKey();
        return TestRegistration.Create(name, Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()));
    }

    internal static void Run(string root, Action<bool, string> check, Action<Action, string> reject)
    {
        const string a = "192.0.2.1", b = "192.0.2.2";
        var options = new ServerOptions { DataDirectory = Path.Combine(root, "pending-policy") };
        var path = Path.Combine(options.DataDirectory, "state.json");
        var clock = new Clock();
        var store = new StateStore(options, clock);
        check(store.Read(s => s.PendingLifetimeMinutes == 1440 && s.MaxPendingPerAddress == 1 && s.InviteOnly),
            "New servers default to invite only, a one-day request lifetime and one pending request per source");
        reject(() => store.SetEnrollmentPolicy(false, 0, 1), "Pending requests must expire after a positive interval");
        reject(() => store.SetEnrollmentPolicy(false, 525601, 1), "Request lifetimes cannot exceed a year");
        reject(() => store.SetEnrollmentPolicy(false, 1, 0), "A source must have at least one pending slot");
        store.SetEnrollmentPolicy(false, 10, 2);
        var blocked = Request("Blocked");
        store.QueueRegistration(blocked, a);
        store.RejectDevice(TestRegistration.RecordId(blocked.DeviceId));
        var first = Request("First");
        var second = Request("Second");
        var third = Request("Third");
        var other = Request("Other address");
        reject(() => store.QueueRegistration(first, "::ffff:192.0.2.1"), "Unnormalized source addresses cannot bypass the quota");
        store.QueueRegistration(first, a);
        store.QueueRegistration(second, a);
        store.QueueRegistration(other, b);
        store = new StateStore(options, clock);
        check(store.Read(s => s.MaxPendingPerAddress == 2 && s.PendingLifetimeMinutes == 10) &&
            store.FindPendingDevice(first.DeviceId)?.SourceKey == a &&
            store.FindPendingDevice(blocked.DeviceId) is { Rejected: true, SourceKey: null },
            "Queue configuration and pending source survive a restart while permanent blocks discard the address");
        clock.Advance(5);
        store.QueueRegistration(first with { DeviceName = "Renamed" }, a);
        var replaced = 0;
        store.QueueRegistration(third, SourceAddress.Key(IPAddress.Parse("::ffff:192.0.2.1")), count => replaced += count);
        check(replaced == 1 && store.FindPendingDevice(first.DeviceId) is null && store.FindPendingDevice(second.DeviceId) is not null &&
            store.FindPendingDevice(third.DeviceId) is not null && store.FindPendingDevice(other.DeviceId)?.SourceKey == b,
            "A new fingerprint replaces only the oldest request for its source, even after a rename and a first-seen tie");
        var revision = store.Revision;
        try { store.QueueRegistration(first, a); }
        catch (RemoteException e) when (e.Code == "EnrollmentReplaced") { replaced++; }
        check(replaced == 2 && store.Revision == revision, "Automatic retries cannot immediately evict a replacement");
        var invite = store.CreateInvite("Recovery", [], 1, null);
        check(store.RedeemInvite(first, invite.Code).Enabled, "A valid invite bypasses automatic replacement suppression");
        store.QueueRegistration(second, b);
        check(store.FindPendingDevice(second.DeviceId)?.SourceKey == b && store.Read(s => s.PendingDevices.Count(d => d.SourceKey == a)) == 1,
            "Changing source address transfers the existing identity without creating a duplicate");
        store.Update(s => s.Devices[0] = s.Devices[0] with { Enabled = false });
        store.RemoveBlockedDevice(TestRegistration.RecordId(first.DeviceId));
        check(!store.QueueRegistration(first, a), "Forgetting a device also forgets any previous temporary replacement");
        store.ApproveDevice(TestRegistration.RecordId(first.DeviceId), [], first.DeviceId, clock.GetUtcNow().UtcDateTime);
        check(store.SetEnrollmentPolicy(false, 10, 1) == 1 && store.FindPendingDevice(other.DeviceId) is null &&
            store.FindPendingDevice(second.DeviceId)?.SourceKey == b, "A lower quota immediately replaces the oldest excess requests per address");
        clock.Advance(5);
        var secondId = TestRegistration.RecordId(second.DeviceId);
        reject(() => store.ApproveDevice(secondId, [], second.DeviceId), "Expired requests cannot be approved between sweeps");
        reject(() => store.RejectDevice(secondId), "Expired requests cannot be converted into permanent blocks");
        check(store.FindPendingDevice(secondId) is null && store.FindPendingDevice(second.DeviceId) is null &&
            store.Read(s => store.ActiveRequests(s).Count()) == 2,
            "Lookups and the console honor the exact original deadline across an address change");
        store.ExpirePendingEnrollments();
        check(Wire.Decode<ServerState>(File.ReadAllBytes(path)).PendingDevices.Count == 2,
            "An idle sweep removes expired requests from disk without touching active requests or manual blocks");
        revision = store.Revision;
        store.ExpirePendingEnrollments();
        check(store.Revision == revision, "An idle sweep with no expired requests does not rewrite state");
        store.SetEnrollmentPolicy(false, 5, 1);
        check(store.FindPendingDevice(third.DeviceId) is null && store.FindPendingDevice(blocked.DeviceId)?.Rejected == true,
            "Shortening the lifetime expires pending records immediately and preserves manual rejections");
        store.QueueRegistration(other, b);
        store.QueueRegistration(second, a);
        clock.Advance(5);
        store = new StateStore(options, clock);
        check(store.Read(s => s.PendingDevices.Count == 1 && s.PendingDevices.Single().Rejected),
            "A restart clears expired requests while keeping administrator blocks");
        store.QueueRegistration(second, a);
        reject(() => store.ApproveDevice(secondId, [], second.DeviceId, clock.GetUtcNow().UtcDateTime.AddMinutes(-5)),
            "A stale console cannot approve a new request from the same device after expiry");
        var legacy = JsonNode.Parse(File.ReadAllBytes(path))!.AsObject();
        legacy.Remove("pendingLifetimeMinutes");
        legacy.Remove("maxPendingPerAddress");
        foreach (var row in legacy["pendingDevices"]!.AsArray())
            row!.AsObject().Remove("sourceKey");
        PrivateStorage.AtomicWrite(path, System.Text.Encoding.UTF8.GetBytes(legacy.ToJsonString()));
        store = new StateStore(options, clock);
        store.QueueRegistration(second, b);
        check(store.FindPendingDevice(second.DeviceId)?.SourceKey == b && store.Read(s => s.PendingLifetimeMinutes == 1440 &&
            s.MaxPendingPerAddress == 1), "Existing queues gain safe defaults and learn an address on the next proven registration");

        store.Update(s =>
        {
            var now = clock.GetUtcNow().UtcDateTime;
            for (var i = 0; i < 256; i++)
            {
                var request = Request("Fixture " + i);
                s.PendingDevices.Add(new(TestRegistration.RecordId(request.DeviceId), request.DeviceName, request.ClientPublicKey,
                    now, now, false, request.DeviceId, request.ClientMlKemPublicKey, $"198.51.100.{i}"));
            }
            return true;
        });
        store.QueueRegistration(third, a);
        check(new StateStore(options, clock).Read(s => s.PendingDevices.Count(d => !d.Rejected) == 258),
            "Independent source addresses can exceed the old global queue limit across reloads");
    }
}
