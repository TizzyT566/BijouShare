using BijouShare.Shared;

namespace BijouShare.Server;

// The state lock encloses authorization + Commit. No registry operation calls the
// state store, takes a lease lock or waits for a socket, cancellation or file I/O.
internal sealed class CryptoSessionRegistry(TimeProvider clock)
{
    private sealed class Generation(Device device, GenerationFence fence)
    {
        internal Device Device { get; } = device;
        internal GenerationFence Fence { get; } = fence;
        internal HashSet<SecureTransport> Members { get; } = [];
    }

    private readonly object gate = new();
    private readonly Dictionary<Guid, Generation> active = [];
    private bool stopped;

    // This challenge is part of both proofs. Proposing never changes live state.
    internal GenerationOffer Propose(Device? device, bool renew, CryptoSessionPolicy policy)
    {
        lock (gate)
        {
            if (device is null || !active.TryGetValue(device.Id, out var current) ||
                !current.Device.HasSameIdentity(device) || current.Fence.Remaining <= TimeSpan.Zero)
                return GenerationOffer.Create(policy);
            var remaining = (int)current.Fence.Remaining.TotalMilliseconds;
            var id = current.Fence.Id;
            if (renew && remaining <= policy.RenewalWindowMs)
                return new(GenerationIntent.Replace, id, Guid.NewGuid(), policy.MaxAgeSeconds * 1000, policy);
            if (remaining < 1) throw new SessionExpiredException();
            return new(GenerationIntent.Attach, id, id, remaining, policy);
        }
    }

    internal IDisposable Commit(Device device, SecureTransport transport, ConnectionAdmission.Ticket? ticket = null)
    {
        var offer = transport.Offer;
        lock (gate)
        {
            if (stopped || !device.Enabled || device.PublicIdentity != transport.DeviceIdentity)
                throw new UnauthorizedAccessException();
            active.TryGetValue(device.Id, out var previous);
            if (previous is not null && !previous.Device.HasSameIdentity(device))
                throw new UnauthorizedAccessException();
            if (offer.Intent == GenerationIntent.Create
                ? previous is not null && previous.Fence.Remaining > TimeSpan.Zero
                : previous is null || previous.Fence.Id != offer.Previous)
                throw new RemoteException("GenerationChanged");

            var next = offer.Intent == GenerationIntent.Attach ? previous! :
                new Generation(device, new GenerationFence(offer.Id, clock, transport.Remaining));
            transport.Bind(next.Fence);
            // Capacity must be secured before adding the member or fencing a
            // previous generation. The registry lock stabilizes its membership.
            if (ticket is not null && !ticket.TryPromote(next != previous && previous?.Members.Count > 0))
                throw new RemoteException("ServerBusy");
            next.Members.Add(transport);
            if (next != previous)
            {
                if (previous is not null) Fence(previous, "Superseded");
                active[device.Id] = next;
            }
            return new Registration(this, next, transport);
        }
    }

    private sealed class Registration(CryptoSessionRegistry registry, Generation generation, SecureTransport member) : IDisposable
    {
        public void Dispose()
        {
            // The captured set belongs only to this generation, even after replacement.
            lock (registry.gate) generation.Members.Remove(member);
        }
    }

    private static void Fence(Generation generation, string cause)
    {
        generation.Fence.Revoke();
        foreach (var member in generation.Members)
            member.Revoke(cause);
    }

    internal void Reconcile(IEnumerable<Device> devices)
    {
        lock (gate)
        {
            if (active.Count == 0) return;
            var enabled = devices.Where(d => d.Enabled).ToDictionary(d => d.Id);
            foreach (var (id, generation) in active.ToArray())
            {
                if (enabled.TryGetValue(id, out var device) && device.HasSameIdentity(generation.Device)) continue;
                Fence(generation, "Enrollment revoked");
                active.Remove(id);
            }
        }
    }

    internal void Shutdown()
    {
        lock (gate)
        {
            stopped = true;
            foreach (var generation in active.Values) Fence(generation, "Shutdown");
            active.Clear();
        }
    }

    // A generation may outlive its last connection. Report only devices with a live transport.
    internal Guid[] ConnectedDeviceIds()
    {
        lock (gate)
            return active.Values.Where(g => g.Fence.Remaining > TimeSpan.Zero &&
                g.Members.Any(t => t.RetirementReason is null)).Select(g => g.Device.Id).ToArray();
    }

    internal object[] Snapshot()
    {
        lock (gate)
            return active.Values.Where(g => g.Fence.Remaining > TimeSpan.Zero).Select(g => new
            {
                g.Device.Id, g.Device.PublicIdentity, Generation = g.Fence.Id,
                RemainingMs = (long)g.Fence.Remaining.TotalMilliseconds,
                Transports = g.Members.Where(t => t.RetirementReason is null).Select(t => new
                {
                    t.Kind, Fingerprint = t.Fingerprint[..Math.Min(16, t.Fingerprint.Length)],
                    AgeMs = (long)t.Age.TotalMilliseconds, t.BytesEncrypted, t.BytesDecrypted,
                    t.FramesEncrypted, t.FramesDecrypted, t.RenewalDue
                }).ToArray()
            }).ToArray();
    }
}
