using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using BijouShare.Shared;

namespace BijouShare.Server;

// Parent control sessions never enter the file RPC dispatcher. Each relayed socket
// belongs to a proven device, a specific pairing and a single-use rendezvous.
internal sealed partial class FederationHub(StateStore store, AuditLog audit, ILogger logger)
{
    private readonly string boot = Guid.NewGuid().ToString("N");
    private string Version => $"{boot}-{store.Revision}";
    private readonly ConcurrentDictionary<Guid, Presence> children = new();
    private readonly ConcurrentDictionary<Guid, Slot> slots = new();
    private sealed class Slot(Guid link, Device device)
    {
        internal readonly Guid Link = link;
        internal readonly Device Device = device;
        internal readonly TaskCompletionSource<SecureTransport> Peer = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Done = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Offered;
    }

    private sealed class Presence
    {
        internal volatile HashSet<string> Visible = [];
        internal readonly SemaphoreSlim Wake = new(0, 1);
        internal long LastSeen, Bytes;
        private long next;
        internal bool Online => LastSeen != 0 && Stopwatch.GetElapsedTime(Volatile.Read(ref LastSeen)).TotalSeconds < 12;
        internal Task ThrottleAsync(int bytes, int mbps, CancellationToken token)
        {
            Interlocked.Add(ref Bytes, bytes);
            if (mbps == 0) return Task.CompletedTask;
            lock (this)
            {
                long now = Stopwatch.GetTimestamp();
                var start = Math.Max(now, next);
                next = start + (long)(bytes * 8.0 * Stopwatch.Frequency / (mbps * 1_000_000.0));
                return Task.Delay(Stopwatch.GetElapsedTime(now, start), token);
            }
        }
    }

    internal object Status(ChildLink child)
    {
        children.TryGetValue(child.LinkId, out var presence);
        return new
        {
            online = presence?.Online == true, visible = presence?.Visible.Count ?? 0,
            bytes = presence == null ? 0 : Interlocked.Read(ref presence.Bytes),
            relays = slots.Values.Count(x => x.Link == child.LinkId && x.Peer.Task.IsCompletedSuccessfully)
        };
    }

    internal FederatedServer[]? Discover(Device device) => store.Read(s =>
    {
        if (s.Federation.Children.Count == 0) return null;
        var current = s.Devices.Find(d => d.HasSameIdentity(device)) ?? throw new UnauthorizedAccessException();
        return s.Federation.Children.Where(c => StateStore.Exports(s, c, current) &&
                children.TryGetValue(c.LinkId, out var p) && p.Visible.Contains(current.PublicIdentity))
            .Select(c => new FederatedServer(c.Id, c.Name, c.Policy.Addresses, c.Policy.Relay)).ToArray();
    });

    private bool Permitted(Guid link, Device device) => store.Read(s =>
        s.Federation.Children.Find(c => c.LinkId == link) is { Policy.Relay: true } child &&
        s.Devices.Find(d => d.HasSameIdentity(device)) is { } current && StateStore.Exports(s, child, current) &&
        children.TryGetValue(link, out var presence) && presence.Visible.Contains(device.PublicIdentity));

    internal async Task ServeLinkAsync(SecureTransport channel, string id, string name, ConnectionAdmission.Ticket ticket,
        CancellationToken handshake, CancellationToken stopping)
    {
        await channel.SendAsync(new RpcResponse { DeviceName = name }, handshake);
        var first = await channel.ReceiveAsync<RpcRequest>(handshake);
        try
        {
            if (first.Data != null) throw new InvalidDataException("Unexpected link payload.");
            if (first.Operation == "Attach")
            {
                if (!slots.TryGetValue(first.Handle, out var slot) || store.FindChild(id)?.LinkId != slot.Link ||
                    !Permitted(slot.Link, slot.Device) || !ticket.TryPromote(false)) throw new UnauthorizedAccessException();
                await channel.SendAsync(new RpcResponse(), handshake);
                if (!slot.Peer.TrySetResult(channel)) return;
                await slot.Done.Task.WaitAsync(stopping);
                return;
            }
            if (first.Operation != "Link") throw new UnauthorizedAccessException();
            var known = store.FindChild(id);
            ChildLink child;
            try { child = known ?? store.PairServer(id, name, first.InviteCode); }
            catch (RemoteException ex)
            {
                await channel.SendAsync(RpcResponse.Fail(ex.Code), handshake);
                return;
            }
            if (!ticket.TryPromote(false)) return;
            if (known == null) audit.WriteProven(name, id, "PairServer", ticket.Source);
            else if (known.Name != name && !known.Suspended)
                store.Update(s =>
                {
                    int index = s.Federation.Children.FindIndex(c => c.LinkId == known.LinkId);
                    if (index >= 0) s.Federation.Children[index] = s.Federation.Children[index] with { Name = name };
                    return true;
                });
            await channel.SendAsync(new RpcResponse(), handshake);
            try { await PollAsync(channel, child, stopping); }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException)
            {
                logger.LogDebug("Server link ended: {Reason}", ex.GetType().Name);
            }
        }
        finally { first.ReleasePayload(); }
    }

    private async Task PollAsync(SecureTransport channel, ChildLink child, CancellationToken token)
    {
        var p = children.GetOrAdd(child.LinkId, _ => new());
        while (!token.IsCancellationRequested)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            var request = await channel.ReceiveAsync<RpcRequest>(timeout.Token);
            LinkPoll poll;
            try
            {
                if (request.Operation != "Sync" || request.Data == null) throw new InvalidDataException();
                poll = Wire.Decode<LinkPoll>(request.Data.AsSpan(request.DataOffset, request.DataCount).ToArray());
            }
            finally { request.ReleasePayload(); }
            if (poll.Version == Version && poll.Visible == null)
                await p.Wake.WaitAsync(1000, timeout.Token);
            var response = store.Read(s =>
            {
                var current = s.Federation.Children.Find(c => c.LinkId == child.LinkId) ?? throw new RemoteException("LinkDenied");
                Volatile.Write(ref p.LastSeen, Stopwatch.GetTimestamp());
                if (current.Pending || current.Suspended)
                {
                    p.Visible = [];
                    return new LinkReply(current.Pending ? "Awaiting approval" : "Suspended", Version, null, []);
                }
                if (poll.Visible != null) p.Visible = poll.Visible.Select(ServerIdentityNaming.ValidateId).ToHashSet();
                var offers = slots.Where(x => x.Value.Link == current.LinkId && Interlocked.Exchange(ref x.Value.Offered, 1) == 0)
                    .Select(x => new RelayOffer(x.Key, x.Value.Device.PublicIdentity)).ToArray();
                return new LinkReply("Connected", Version, poll.Version == Version ? null : store.Export(current), offers);
            });
            var data = Wire.Encode(response);
            for (int offset = 0; offset < data.Length; offset += Wire.MaxChunk)
                await channel.SendAsync(new RpcResponse { Length = data.Length,
                    Data = data.AsSpan(offset, Math.Min(Wire.MaxChunk, data.Length - offset)).ToArray() }, timeout.Token);
        }
    }

    internal async Task RelayAsync(SecureTransport client, Device device, RpcRequest request, CancellationToken token)
    {
        var child = store.FindChild(request.Path);
        if (child == null || !Permitted(child.LinkId, device) ||
            !children.TryGetValue(child.LinkId, out var presence) || !presence.Online)
        {
            await client.SendAsync(new RpcResponse { RequestId = request.RequestId, Error = "RelayUnavailable" }, token);
            return;
        }
        client.Kind = "Federation";
        var id = Guid.NewGuid();
        var slot = new Slot(child.LinkId, device);
        slots[id] = slot;
        try
        {
            try { presence.Wake.Release(); } catch (SemaphoreFullException) { }
            using var ttl = CancellationTokenSource.CreateLinkedTokenSource(token);
            ttl.CancelAfter(TimeSpan.FromSeconds(8));
            var server = await slot.Peer.Task.WaitAsync(ttl.Token);
            if (!Permitted(child.LinkId, device)) return;
            await client.SendAsync(new RpcResponse { RequestId = request.RequestId }, ttl.Token);
            ttl.CancelAfter(Timeout.Infinite);
            audit.Write(device, "RelayStart", child.Id);
            async Task Pump(SecureTransport source, SecureTransport destination)
            {
                while (true)
                {
                    var frame = await source.ReceiveAsync<RelayFrame>(ttl.Token);
                    if (frame.End || frame.Data.Length == 0) return;
                    var policy = store.FindChild(child.Id)?.Policy ?? throw new UnauthorizedAccessException();
                    await presence.ThrottleAsync(frame.Data.Length, policy.Mbps, ttl.Token);
                    if (!Permitted(child.LinkId, device)) return;
                    await destination.SendAsync(frame, ttl.Token);
                }
            }
            async Task Monitor()
            {
                while (Permitted(child.LinkId, device)) await Task.Delay(500, ttl.Token);
            }
            Task[] both = [Pump(server, client), Pump(client, server), Monitor()];
            await Task.WhenAny(both);
            await ttl.CancelAsync();
            await Task.WhenAll(both);
        }
        finally
        {
            slots.TryRemove(id, out _);
            slot.Done.TrySetResult();
        }
    }
}
