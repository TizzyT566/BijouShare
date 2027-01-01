using BijouShare.Shared;
using System.Security.Cryptography;

namespace BijouShare.Server;

// A Data Drop has no backing directory. A client export is pinned to the
// enrollment as well as its opaque local share ID, never to a display name.
public sealed record PeerShare(Guid Id, string Name, bool Enabled, Guid DeviceId = default,
    Guid EnrollmentId = default, PublishedShare? Source = null, int? ListenerPort = null)
{
    internal bool SameListener(PeerShare other) => Enabled && other.Enabled && ListenerPort.HasValue &&
        Id == other.Id && DeviceId == other.DeviceId && EnrollmentId == other.EnrollmentId &&
        ListenerPort == other.ListenerPort && Source is { Kind: "Network" } a && other.Source is { Kind: "Network" } b &&
        a.Id == b.Id && a.Port == b.Port && a.Protocol == b.Protocol;
}

public sealed partial class StateStore
{
    private static void ValidatePeerShares(ServerState s)
    {
        if (s.PeerShares == null || s.PeerShares.Count > 1024) throw new ArgumentException("Invalid sharing catalog.");
        var unique = new HashSet<(Guid, Guid, Guid)>();
        var ports = new Dictionary<int, NetworkServiceProtocol>();
        foreach (var share in s.PeerShares)
        {
            if (share == null || share.Id == Guid.Empty || share.Id == AllSharesId || !PeerProtocol.ValidName(share.Name))
                throw new ArgumentException("Use a valid, unique share name.");
            ValidateName(share.Name);
            if (share.ListenerPort is { } port)
            {
                if (share.Source is not { Kind: "Network" } network)
                    throw new ArgumentException("Only a network service published by a device can have a server listener.");
                if (port is < 1 or > 65535)
                    throw new ArgumentException("Enter a server listener port between 1 and 65535.");
                if (share.Enabled)
                {
                    var used = ports.GetValueOrDefault(port);
                    if ((used & network.Protocol) != 0 || port == s.FilePort ||
                        port == s.WebPort && network.Protocol.HasFlag(NetworkServiceProtocol.Tcp))
                        throw new ArgumentException($"Port {port} conflicts with another server listener. Choose another port.");
                    ports[port] = used | network.Protocol;
                }
            }
            if (share.Source is { } source)
            {
                if (!PeerProtocol.Valid(source) || share.DeviceId == Guid.Empty || share.EnrollmentId == Guid.Empty ||
                    !unique.Add((share.DeviceId, share.EnrollmentId, source.Id)))
                    throw new ArgumentException("Invalid or duplicate device share.");
            }
            else if (share.DeviceId != Guid.Empty || share.EnrollmentId != Guid.Empty)
                throw new ArgumentException("A Data Drop cannot have a backing device.");
        }
    }

    internal static bool DropAccess(ServerState state, Device current, PeerShare drop)
    {
        if (!current.Enabled || !drop.Enabled || drop.Source != null) return false;
        var allow = Administrator(state, current);
        foreach (var rule in state.Rules)
        {
            if (!rule.AppliesToShare(drop.Id) || !current.GroupIds.Contains(rule.GroupId)) continue;
            if (rule.DropDeny) return false;
            allow |= rule.DropAllow;
        }
        return allow;
    }

    internal bool Online(ServerState s, PeerShare share) => share.Enabled && share.Source != null &&
        s.Devices.Any(d => d.Id == share.DeviceId && d.Enabled && d.EnrollmentId == share.EnrollmentId) &&
        Publishers.Online(share);

    // Server-local access is an explicit administrator grant. It cannot be
    // requested by a publishing client and grants no access to remote devices.
    internal bool CanUseLocalListener(PeerShare configured, NetworkServiceProtocol protocol) => Read(s =>
        protocol is NetworkServiceProtocol.Tcp or NetworkServiceProtocol.Udp &&
        s.PeerShares.Find(item => item.Id == configured.Id) is { } current && current.SameListener(configured) &&
        (current.Source!.Protocol & protocol) != 0 && Online(s, current));

    internal (PeerShare Share, NetworkServiceAccess Access) AuthorizePublishedService(Device identity, Guid id, NetworkServiceProtocol protocol) =>
        Read(s =>
        {
            var current = CurrentEnrolledDevice(s, identity);
            var share = s.PeerShares.Find(x => x.Id == id);
            if (share?.Source is not { Kind: "Network" } source || !Online(s, share) ||
                protocol is not (NetworkServiceProtocol.Tcp or NetworkServiceProtocol.Udp) || (source.Protocol & protocol) == 0)
                throw new UnauthorizedAccessException();
            var access = NetworkAccess(s, current, id);
            if (access == NetworkServiceAccess.None) throw new UnauthorizedAccessException();
            return (share, access);
        });
}

// The server holds only a bounded window of unacknowledged bytes in memory.
// Offers and presence expire independently. Every block rechecks both parties.
internal sealed class DataDrops(StateStore store, AuditLog audit, Func<long>? ticks = null)
{
    private const int PresenceMs = 25_000, ReceiptMs = 60_000, TransferMs = 120_000;
    private long Now => ticks?.Invoke() ?? Environment.TickCount64;

    private sealed class Transfer(Device from, Device to, DropOffer offer, long now)
    {
        internal readonly Device From = from, To = to;
        internal readonly DropOffer Offer = offer;
        internal readonly Queue<byte[]> Blocks = new();
        internal long Sent, Read, LastProgress = now;
        internal bool Accepted, Complete;
        internal Guid Create, Accept, Put, ReadCommand, Finish, Confirm;
        internal long PutAt;
        internal byte[]? PutDigest;
    }

    private readonly Lock gate = new();
    private readonly Dictionary<Guid, (Device Device, long Seen)> online = [];
    private readonly Dictionary<Guid, Transfer> transfers = [];
    private readonly Dictionary<Guid, Transfer> receipts = [];
    private long sweepAfter = long.MinValue;
    private int buffered;

    private void Forget(Guid id)
    {
        if (!transfers.Remove(id, out var t)) return;
        while (t.Blocks.TryDequeue(out var data)) { buffered -= data.Length; CryptographicOperations.ZeroMemory(data); }
    }

    private void Sweep(long now)
    {
        // Called under gate. A refresh only extends a deadline, and no new
        // record can expire sooner than a presence entry. Explicit withdrawals
        // already remove the recipient's transfers in DropPoll.
        if (now <= sweepAfter) return;
        sweepAfter = now + PresenceMs;
        bool Expired(long last, int lifetime)
        {
            var deadline = last + lifetime;
            if (now > deadline) return true;
            sweepAfter = Math.Min(sweepAfter, deadline);
            return false;
        }

        foreach (var (id, receipt) in receipts)
            if (Expired(receipt.LastProgress, ReceiptMs)) receipts.Remove(id);
        foreach (var (id, presence) in online)
            if (Expired(presence.Seen, PresenceMs)) online.Remove(id);
        foreach (var (id, transfer) in transfers)
            if (Expired(transfer.LastProgress, TransferMs) || !transfer.Accepted && !online.ContainsKey(transfer.To.Id))
                Forget(id);
    }

    internal async Task RunAsync(CancellationToken stop)
    {
        using var clock = new PeriodicTimer(TimeSpan.FromSeconds(10));
        try { while (await clock.WaitForNextTickAsync(stop)) lock (gate) Sweep(Now); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally { lock (gate) { foreach (var id in transfers.Keys.ToArray()) Forget(id); online.Clear(); receipts.Clear(); } }
    }

    internal RpcResponse Execute(Device authenticated, RpcRequest request) => store.Read(state =>
    {
        PeerProtocol.CheckDrop(request);
        Device Current(Device old) => state.Devices.Find(d => d.Enabled && d.HasSameIdentity(old))
            ?? throw new UnauthorizedAccessException();
        var principal = Current(authenticated);
        static DropPeer Label(Device d, PeerShare drop) => new(drop.Id, drop.Name, d.PublicIdentity, d.Name) { RetrySupported = true };
        bool Allowed(Device d, PeerShare drop) => StateStore.DropAccess(state, d, drop);
        bool Authorized(Transfer t) => state.PeerShares.Find(p => p.Id == t.Offer.Sender.DropId) is { } drop &&
            state.Devices.Any(d => d.HasSameIdentity(t.From) && Allowed(d, drop)) &&
            state.Devices.Any(d => d.HasSameIdentity(t.To) && Allowed(d, drop));
        lock (gate)
        {
            var now = Now;
            Sweep(now);
            var id = request.Handle;
            var command = request.DropCommand;
            if (request.Operation == "DropPoll")
            {
                var drops = state.PeerShares.Where(d => Allowed(principal, d)).ToArray();
                if (request.Directory && drops.Length != 0) online[principal.Id] = (principal, now);
                else online.Remove(principal.Id);
                foreach (var item in transfers.Where(e => e.Value.To.Id == principal.Id &&
                    !e.Value.Complete && (!request.Directory || !Authorized(e.Value))).ToArray()) Forget(item.Key);
                var recipients = state.Devices.Where(d => d.Enabled && d.Id != principal.Id &&
                    online.TryGetValue(d.Id, out var active) && active.Device.HasSameIdentity(d)).ToArray();
                var page = (from d in recipients from drop in drops where Allowed(d, drop) select Label(d, drop))
                    .Skip((int)request.Offset).Take(PeerProtocol.PageSize + 1).ToArray();
                bool more = page.Length > PeerProtocol.PageSize;
                var peers = more ? page[..PeerProtocol.PageSize] : page;
                var incoming = transfers.Values.Where(t => t.To.HasSameIdentity(principal) && !t.Accepted).Select(t => t.Offer).ToArray();
                var payload = Wire.Encode(new DropState(peers, incoming));
                if (payload.Length > Wire.MaxChunk) throw new RemoteException("ServerBusy");
                return new RpcResponse { Data = payload, More = more };
            }
            if (request.Operation == "DropCreate")
            {
                var drop = state.PeerShares.Find(p => p.Id == id);
                var target = state.Devices.Find(d => d.PublicIdentity == request.Destination);
                if (drop == null || target == null || target.Id == principal.Id || !Allowed(principal, drop) ||
                    !Allowed(target, drop) || !online.TryGetValue(target.Id, out var active) || !active.Device.HasSameIdentity(target))
                    throw new UnauthorizedAccessException();
                if (command != Guid.Empty)
                {
                    var original = transfers.Values.FirstOrDefault(t => t.Create == command && t.From.HasSameIdentity(principal));
                    if (original != null)
                    {
                        if (!request.RecoveryAttempt || original.Offer.Sender.DropId != id || !original.To.HasSameIdentity(target) ||
                            original.Offer.FileName != request.Path || original.Offer.Size != request.Length)
                            throw new UnauthorizedAccessException();
                        return new RpcResponse { Handle = original.Offer.Id };
                    }
                    // A declined or expired offer must not be recreated after a lost acknowledgement.
                    if (request.RecoveryAttempt) throw new RemoteException("DropExpired");
                }
                if (transfers.Count >= 256 || transfers.Values.Count(t => !t.Complete && t.From.Id == principal.Id) >= 8 ||
                    transfers.Values.Count(t => !t.Complete && t.To.Id == target.Id) >= 32) throw new RemoteException("DropBusy");
                var offer = new DropOffer(Guid.NewGuid(), Label(principal, drop), request.Path, request.Length);
                transfers.Add(offer.Id, new(principal, target, offer, now) { Create = command });
                audit.Write(principal, "DropOffer", drop.Name, detail: $"{offer.Size} bytes to {target.PublicIdentity}");
                return new RpcResponse { Handle = offer.Id };
            }
            if (!transfers.TryGetValue(id, out var t))
            {
                if (request.RecoveryAttempt && receipts.TryGetValue(id, out var done) && Authorized(done))
                {
                    if (request.Operation == "DropWait" && done.From.HasSameIdentity(principal) && done.Confirm == command)
                        return new() { Existed = true };
                    if (request.Operation == "DropFinish" && done.To.HasSameIdentity(principal) && done.Finish == command)
                        return new();
                }
                throw new RemoteException("DropExpired");
            }
            bool sender = t.From.HasSameIdentity(principal);
            if (!sender && !t.To.HasSameIdentity(principal)) throw new UnauthorizedAccessException();
            if (!Authorized(t)) { Forget(id); throw new UnauthorizedAccessException(); }
            if (request.RecoveryAttempt)
            {
                if (!sender && request.Operation == "DropAccept" && t.Accept == command) return new() { Length = t.Offer.Size };
                if (!sender && request.Operation == "DropFinish" && t.Finish == command) return new();
                if (!sender && request.Operation == "DropRead" && t.ReadCommand == command &&
                    t.Blocks.TryPeek(out var previous) && request.Offset == t.Read - previous.Length)
                    return new() { Data = previous.ToArray() };
                if (sender && request.Operation == "DropPut" && t.Put == command && request.Offset == t.PutAt &&
                    t.PutDigest != null && t.PutDigest.AsSpan().SequenceEqual(SHA3_256.HashData(request.Data!.AsSpan(request.DataOffset, request.DataCount))))
                    return new() { Existed = true };
            }
            void ReleaseRead()
            {
                if (t.ReadCommand == Guid.Empty) return;
                var previous = t.Blocks.Dequeue();
                buffered -= previous.Length;
                CryptographicOperations.ZeroMemory(previous);
                t.ReadCommand = Guid.Empty;
            }
            switch (request.Operation)
            {
                case "DropCancel":
                    // The destination has already committed the file. A late
                    // cancellation cannot invalidate the sender's confirmation.
                    if (t.Complete) return new();
                    Forget(id);
                    audit.Write(principal, "DropCancel", id.ToString());
                    return new();
                case "DropWait" when sender:
                    if (t.Complete)
                    {
                        Forget(id);
                        if (command != Guid.Empty || t.Finish != Guid.Empty)
                        {
                            if (receipts.Count >= 512) receipts.Remove(receipts.MinBy(p => p.Value.LastProgress).Key);
                            t.Confirm = command;
                            t.LastProgress = now;
                            receipts[id] = t;
                        }
                    }
                    return new() { More = !t.Accepted, Existed = t.Complete };
                case "DropAccept" when !sender && !t.Accepted:
                    t.Accepted = true;
                    t.Accept = command;
                    t.LastProgress = now;
                    return new() { Length = t.Offer.Size };
                case "DropPut" when sender && t.Accepted && !t.Complete && request.Offset == t.Sent &&
                    request.DataCount == Math.Min(PeerProtocol.Chunk, t.Offer.Size - t.Sent):
                    if (t.Blocks.Count >= 4 || buffered + request.DataCount > 32 * 1024 * 1024) return new() { More = true };
                    var block = request.Data!.AsSpan(request.DataOffset, request.DataCount).ToArray();
                    t.Put = command;
                    t.PutAt = request.Offset;
                    t.PutDigest = command == Guid.Empty ? null : SHA3_256.HashData(block);
                    t.Blocks.Enqueue(block);
                    buffered += request.DataCount;
                    t.Sent += request.DataCount;
                    t.LastProgress = now;
                    return new();
                case "DropRead" when !sender && t.Accepted && !t.Complete && request.Offset == t.Read && t.Read < t.Offer.Size:
                    // The next offset acknowledges the previous block. Until then
                    // keep it inside the same bounded four-block window.
                    ReleaseRead();
                    if (!t.Blocks.TryPeek(out var bytes)) return new() { More = true };
                    t.ReadCommand = command;
                    if (command == Guid.Empty) buffered -= t.Blocks.Dequeue().Length;
                    t.Read += bytes.Length;
                    t.LastProgress = now;
                    return new() { Data = command == Guid.Empty ? bytes : bytes.ToArray() };
                case "DropFinish" when !sender && t.Accepted && !t.Complete && t.Read == t.Offer.Size:
                    ReleaseRead();
                    t.Complete = true;
                    t.Finish = command;
                    t.LastProgress = now;
                    audit.Write(principal, "DropReceived", t.Offer.Sender.DropName, detail: $"{t.Read} bytes from {t.From.PublicIdentity}");
                    return new();
                default: throw new UnauthorizedAccessException();
            }
        }
    });
}
