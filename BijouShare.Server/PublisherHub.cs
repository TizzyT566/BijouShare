using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using BijouShare.Shared;

namespace BijouShare.Server;

// Publishers dial out. A single control socket per enrollment carries small
// file operations. Network streams and print jobs each get a dedicated socket.
internal sealed partial class PublisherHub
{
    private readonly ConcurrentDictionary<Guid, Publisher> active = new();
    private readonly Lock gate = new();
    private const long GraceMs = 12_000;
    private readonly ConcurrentDictionary<Guid, Pending> waiting = new();
    private sealed record Work(PublisherCall Call, TaskCompletionSource<RpcResponse> Reply);

    internal sealed class Publisher(Device device, PublishedShare[] shares, Guid ticket, byte[] digest)
    {
        internal readonly Guid Ticket = ticket;
        internal readonly byte[] Digest = digest;
        internal long DetachedAt;
        private long sequence;
        private Work? pending;
        private PublisherCall? message;
        private readonly Channel<Work> queue = Channel.CreateBounded<Work>(32);
        internal readonly Device Device = device;
        internal readonly Dictionary<Guid, PublishedShare> Shares = shares.ToDictionary(x => x.Id);
        internal readonly CancellationTokenSource Closed = new();

        internal async Task<RpcResponse> CallAsync(Guid id, RpcRequest request, CancellationToken token)
        {
            var completion = new TaskCompletionSource<RpcResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
            var work = new Work(new(id, request), completion);
            // A disconnect can release hundreds of handles together. Backpressure
            // their closes rather than losing them once the command queue fills.
            if (request.Operation == "Close") await queue.Writer.WriteAsync(work, token);
            else if (!queue.Writer.TryWrite(work)) throw new RemoteException("ServerBusy");
            // Compete for the reply itself, not a separate WaitAsync task. If an
            // Open completes as its deadline fires, exactly one side owns the
            // handle: the caller on success, or ServeAsync for an immediate Close.
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(20));
            using var cancellation = deadline.Token.UnsafeRegister(
                static state => ((TaskCompletionSource<RpcResponse>)state!).TrySetCanceled(), completion);
            RpcResponse result;
            try { result = await completion.Task; }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { throw new RemoteException("Timeout"); }
            if (result.Error != null) throw new RemoteException(result.Error is "NotFound" or "PathNotFound" or
                "IsDirectory" or "NotDirectory" or "InvalidHandle" ? result.Error : "AccessDenied");
            return result;
        }

        internal async Task ServeAsync(SecureTransport link, StateStore store, CancellationToken token)
        {
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(token, Closed.Token);
            Task<RpcResponse>? incoming = null;
            bool Withdrawn(RpcResponse r) => Ticket != Guid.Empty && r.RequestId == 0 &&
                r.Handle == Ticket && r.Error == "PublisherClosed";
            try
            {
                await link.SendAsync(new RpcResponse { RequestId = 1, Handle = Ticket }, stop.Token);
                while (true)
                {
                    // Notice withdrawal or loss even when no reader is active.
                    incoming ??= link.ReceiveAsync<RpcResponse>(stop.Token);
                    // Reissue only the one outstanding command. The publisher holds
                    // its reply until the next command acknowledges delivery.
                    if (message == null)
                    {
                        using var pulse = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                        pulse.CancelAfter(TimeSpan.FromSeconds(6));
                        try
                        {
                            var available = queue.Reader.WaitToReadAsync(pulse.Token).AsTask();
                            if (await Task.WhenAny(incoming, available) == incoming)
                            {
                                pulse.Cancel();
                                if (Withdrawn(await incoming)) return;
                                throw new InvalidDataException("Unexpected publisher response.");
                            }
                            if (!await available) return;
                            if (!queue.Reader.TryRead(out pending)) continue;
                        }
                        catch (OperationCanceledException) when (incoming.IsCompleted) { throw; }
                        catch (OperationCanceledException) when (!stop.IsCancellationRequested) { pending = null; }
                        if (pending?.Reply.Task.IsCompleted == true && pending.Call.Request.Operation != "Close") continue;
                        var call = pending?.Call ?? new PublisherCall(Guid.Empty, new());
                        message = call with { Request = call.Request with { RequestId = ++sequence } };
                    }
                    if (!store.Identity(Device.Id).HasSameIdentity(Device)) throw new UnauthorizedAccessException();
                    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                    deadline.CancelAfter(TimeSpan.FromSeconds(18));
                    await link.SendAsync(new RpcResponse { Data = Wire.Encode(message) }, deadline.Token);
                    var reply = await incoming.WaitAsync(deadline.Token);
                    incoming = null;
                    if (Withdrawn(reply)) return;
                    if (reply.RequestId != sequence) throw new InvalidDataException("Invalid publisher sequence.");
                    link.DemandActive();
                    if (pending != null && !pending.Reply.TrySetResult(reply) && message.Request.Operation == "Open" &&
                        reply.Handle != Guid.Empty)
                    {
                        // Release an abandoned open without disrupting unrelated handles.
                        var close = new RpcRequest { Operation = "Close", Path = message.Request.Path,
                            Handle = reply.Handle, RequestId = ++sequence };
                        message = new(message.Id, close);
                    }
                    else message = null;
                    pending = null;
                }
            }
            finally
            {
                if (incoming != null)
                {
                    await stop.CancelAsync();
                    try { await incoming; } catch (Exception) { }
                }
                if (Closed.IsCancellationRequested) Close();
            }
        }

        internal void Close()
        {
            Closed.Cancel();
            queue.Writer.TryComplete();
            pending?.Reply.TrySetException(new RemoteException("Disconnected"));
            while (queue.Reader.TryRead(out var item)) item.Reply.TrySetException(new RemoteException("Disconnected"));
        }
    }

    internal Publisher? Find(PeerShare share)
    {
        if (share.Source is not { } source || !active.TryGetValue(share.DeviceId, out var owner) ||
            owner.Device.EnrollmentId != share.EnrollmentId || owner.Closed.IsCancellationRequested ||
            !owner.Shares.TryGetValue(source.Id, out var offered) || offered.Kind != source.Kind ||
            offered.Directory != source.Directory || offered.Protocol != source.Protocol || offered.Port != source.Port) return null;
        return owner;
    }

    internal bool Online(PeerShare share) => Find(share) != null;
    internal PublishedShare[] Offered(Device device) => device.Enabled && active.TryGetValue(device.Id, out var publisher)
        && publisher.Device.HasSameIdentity(device) && !publisher.Closed.IsCancellationRequested
        ? publisher.Shares.Values.ToArray() : [];

    internal async Task ServeAsync(StateStore store, Device device, SecureTransport link, RpcRequest request, CancellationToken token)
    {
        if (request.Operation == "AttachPublisher" && request.RelayVersion == RelayChannel.Version)
        {
            await ReturnAsync(store, device, request, link, token);
            return;
        }
        var header = request with { Data = null, DataOffset = 0, BorrowedCount = -1, OwnsFrame = false };
        if (request.PublisherVersion is not (0 or 1) ||
            header != new RpcRequest { Operation = request.Operation, RequestId = 1, Handle = request.Handle, PublisherVersion = request.PublisherVersion } ||
            !store.Identity(device.Id).HasSameIdentity(device))
            throw new UnauthorizedAccessException();
        if (request.Operation == "AttachPublisher")
        {
            if (request.Data != null || !waiting.TryGetValue(request.Handle, out var slot) ||
                !slot.Owner.Device.HasSameIdentity(device) || !waiting.TryRemove(new(request.Handle, slot)))
                throw new UnauthorizedAccessException();
            await link.SendAsync(new RpcResponse { RequestId = 1, Handle = slot.Share }, token);
            if (slot.Ready.TrySetResult(link)) await slot.Finished.Task.WaitAsync(token);
            return;
        }
        if (request.Operation != "OpenPublisher" || request.Handle != Guid.Empty && request.PublisherVersion == 0 ||
            request.Data == null || request.DataCount is < 1 or > Wire.MaxChunk) throw new InvalidDataException();
        var catalog = request.Data.AsSpan(request.DataOffset, request.DataCount).ToArray();
        var shares = Wire.Decode<PublishedShare[]>(catalog);
        if (shares.Length is 0 or > PeerProtocol.MaxPublished || shares.Any(s => !PeerProtocol.Valid(s)) ||
            shares.Select(s => s.Id).Distinct().Count() != shares.Length) throw new InvalidDataException();
        var digest = SHA3_256.HashData(catalog);
        Publisher? publisher = null;
        Publisher? replaced = null;
        var error = "PublisherExpired";
        lock (gate)
        {
            active.TryGetValue(device.Id, out var previous);
            if (request.Handle == Guid.Empty)
            {
                replaced = previous;
                publisher = new(device, shares, request.PublisherVersion == 1 ? Guid.NewGuid() : Guid.Empty, digest);
                active[device.Id] = publisher;
            }
            else if (previous != null && previous.Ticket == request.Handle && previous.Device.HasSameIdentity(device) &&
                !previous.Closed.IsCancellationRequested && previous.Digest.AsSpan().SequenceEqual(digest))
            {
                if (previous.DetachedAt == 0) error = "ServerBusy";
                else if (Environment.TickCount64 - previous.DetachedAt < GraceMs)
                {
                    previous.DetachedAt = 0;
                    publisher = previous;
                }
            }
        }
        replaced?.Close();
        if (publisher == null)
        {
            await link.SendAsync(RpcResponse.Fail(error) with { RequestId = 1 }, token);
            return;
        }
        bool resume = false;
        try { await publisher.ServeAsync(link, store, token); }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or SocketException or ObjectDisposedException)
        {
            resume = publisher.Ticket != Guid.Empty && ex is not InvalidDataException;
            throw;
        }
        finally
        {
            lock (gate)
            {
                if (resume && !publisher.Closed.IsCancellationRequested && active.GetValueOrDefault(device.Id) == publisher)
                    publisher.DetachedAt = Environment.TickCount64;
                else
                {
                    active.TryRemove(new(device.Id, publisher));
                    resume = false;
                }
            }
            if (!resume) publisher.Close();
        }
    }

    internal async Task RunAsync(StateStore store, CancellationToken token)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        try
        {
            while (await timer.WaitForNextTickAsync(token))
            {
                SweepBridges(store);
                foreach (var entry in active)
                {
                    var publisher = entry.Value;
                    var enabled = store.Read(s => s.Devices.Any(d => d.Enabled && d.HasSameIdentity(publisher.Device)));
                    lock (gate)
                    {
                        if (enabled && (publisher.DetachedAt == 0 || Environment.TickCount64 - publisher.DetachedAt < GraceMs))
                            continue;
                        if (!active.TryRemove(entry)) continue;
                    }
                    publisher.Close();
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally
        {
            SweepBridges(store, shutdown: true);
            foreach (var entry in active) if (active.TryRemove(entry)) entry.Value.Close();
        }
    }

    private sealed class Pending(Publisher owner, Guid share, Guid id) : IDisposable
    {
        internal readonly Guid Id = id;
        internal long Received;
        internal readonly Publisher Owner = owner;
        internal readonly Guid Share = share;
        internal readonly TaskCompletionSource<SecureTransport> Ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Finished = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public void Dispose() { Ready.TrySetCanceled(); Finished.TrySetResult(); }
    }

    private async Task<Pending> ConnectAsync(PeerShare share, RpcRequest command, CancellationToken token)
    {
        var owner = Find(share) ?? throw new RemoteException("Disconnected");
        var id = Guid.NewGuid();
        var slot = new Pending(owner, share.Source!.Id, id);
        if (!waiting.TryAdd(id, slot)) throw new IOException();
        try
        {
            using var open = CancellationTokenSource.CreateLinkedTokenSource(token, owner.Closed.Token);
            open.CancelAfter(TimeSpan.FromSeconds(18));
            await owner.CallAsync(slot.Share, command with { Handle = id }, open.Token);
            await slot.Ready.Task.WaitAsync(open.Token);
            return slot;
        }
        catch { slot.Dispose(); throw; }
        finally { waiting.TryRemove(id, out _); }
    }

    internal async Task PrintAsync(PeerShare share, Stream input, RasterPage[] pages, CancellationToken token)
    {
        using var slot = await ConnectAsync(share, new() { Operation = "ConnectPrinter" }, token);
        var remote = await slot.Ready.Task;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token, slot.Owner.Closed.Token, remote.Retired);
        var job = PrinterProtocol.CreateRequest(slot.Share, pages);
        await remote.SendAsync(job, stop.Token);
        var block = new byte[PrinterProtocol.ChunkSize];
        try
        {
            for (long left = job.Length; left > 0; left -= block.Length)
            {
                if (left < block.Length) { CryptographicOperations.ZeroMemory(block); block = new byte[(int)left]; }
                await input.ReadExactlyAsync(block, stop.Token);
                await remote.SendAsync(new RelayFrame(block), stop.Token);
            }
        }
        finally { CryptographicOperations.ZeroMemory(block); }
        await remote.SendAsync(new RelayFrame([], true), stop.Token);
        var result = await remote.ReceiveAsync<RpcResponse>(stop.Token);
        if (result.RequestId != 1 || result.Error != null) throw new IOException("Print failed.");
    }

    // A return ticket identifies the original publisher and source across key
    // renewals. The endpoint RelayChannels retain unacknowledged TCP records.
    private abstract class PublisherRoute(PeerShare share, NetworkServiceProtocol protocol, Pending initial)
    {
        internal readonly Guid ReturnId = initial.Id;
        internal readonly Publisher Owner = initial.Owner;
        internal readonly PeerShare Configured = share;
        internal readonly Guid Source = initial.Share;
        internal Guid Share => Configured.Id;
        internal readonly NetworkServiceProtocol Protocol = protocol;
        internal readonly CancellationTokenSource Closed = new();
        internal TaskCompletionSource<Pending>? Next;
        internal long DetachedAt;
    }

    private sealed class Bridge(Device consumer, PeerShare share, NetworkServiceProtocol protocol,
        NetworkServiceAccess access, Pending initial, IDisposable slot) : PublisherRoute(share, protocol, initial)
    {
        internal readonly Guid Id = Guid.NewGuid();
        internal readonly Device Consumer = consumer;
        internal readonly NetworkServiceAccess Access = access;
        internal readonly IDisposable Slot = slot;
        internal bool Busy = true;
    }

    // Only remote consumers can present a consumer ticket. Local listeners
    // never enter this table and cannot be claimed by a remote client.
    private readonly Dictionary<Guid, Bridge> consumers = [];
    private readonly Dictionary<Guid, PublisherRoute> returns = [];

    private void DemandBridge(StateStore store, PublisherRoute route)
    {
        if (route is not Bridge bridge)
        {
            if (route is not LocalRoute || Find(route.Configured) != route.Owner ||
                !store.CanUseLocalListener(route.Configured, route.Protocol))
                throw new UnauthorizedAccessException();
            return;
        }
        var (current, grant) = store.AuthorizePublishedService(bridge.Consumer, bridge.Share, bridge.Protocol);
        if (Find(current) != bridge.Owner || current.Source?.Id != bridge.Source || (grant & bridge.Access) != bridge.Access)
            throw new UnauthorizedAccessException();
    }

    private void Release(PublisherRoute route)
    {
        lock (gate)
        {
            if (returns.GetValueOrDefault(route.ReturnId) != route) return;
            returns.Remove(route.ReturnId);
            if (route is Bridge bridge) consumers.Remove(bridge.Id);
        }
        route.Closed.Cancel();
        if (route is Bridge remote) remote.Slot.Dispose();
    }

    private void SweepBridges(StateStore store, bool shutdown = false)
    {
        PublisherRoute[] snapshot;
        lock (gate) snapshot = returns.Values.ToArray();
        foreach (var bridge in snapshot)
        {
            bool expired;
            lock (gate) expired = bridge.DetachedAt != 0 && Environment.TickCount64 - bridge.DetachedAt >= GraceMs;
            if (!shutdown && !expired)
            {
                try { DemandBridge(store, bridge); continue; }
                catch (UnauthorizedAccessException) { }
            }
            Release(bridge);
        }
    }

    private async Task ReturnAsync(StateStore store, Device owner, RpcRequest request, SecureTransport wire, CancellationToken token)
    {
        if (request != new RpcRequest { Operation = "AttachPublisher", RequestId = 1,
            RelayVersion = RelayChannel.Version, Handle = request.Handle, RelayReceived = request.RelayReceived } ||
            request.RelayReceived < 0) throw new UnauthorizedAccessException();
        PublisherRoute? bridge;
        lock (gate) returns.TryGetValue(request.Handle, out bridge);
        if (bridge == null || !bridge.Owner.Device.HasSameIdentity(owner) ||
            bridge.Protocol == NetworkServiceProtocol.Udp && request.RelayReceived != 0)
        {
            await wire.SendAsync(RpcResponse.Fail("NetworkServiceExpired") with { RequestId = 1 }, token);
            return;
        }
        DemandBridge(store, bridge);
        using var attachment = new Pending(bridge.Owner, bridge.Source, request.Handle) { Received = request.RelayReceived };
        attachment.Ready.SetResult(wire);
        bool claimed;
        lock (gate)
            claimed = bridge.DetachedAt != 0 && Environment.TickCount64 - bridge.DetachedAt < GraceMs &&
                bridge.Next?.TrySetResult(attachment) == true;
        if (!claimed)
        {
            await wire.SendAsync(RpcResponse.Fail("ServerBusy") with { RequestId = 1 }, token);
            return;
        }
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token, bridge.Closed.Token, bridge.Owner.Closed.Token);
        await attachment.Finished.Task.WaitAsync(stop.Token);
    }

    internal async Task RelayAsync(StateStore store, Device consumer, RpcRequest request, SecureTransport client,
        ConnectionAdmission.Ticket admission, AuditLog audit, CancellationToken token)
    {
        Bridge? bridge = null;
        Pending? attachment = null;
        var responded = false;
        var resume = request.RelayTicket != Guid.Empty;
        try
        {
            if (request.RequestId != 1 || request.RelayVersion != RelayChannel.Version || request.Data != null ||
                request.RelayReceived < 0 || (!resume || request.NetworkProtocol == NetworkServiceProtocol.Udp) && request.RelayReceived != 0)
                throw new RemoteException("InvalidParameter");
            var (share, access) = store.AuthorizePublishedService(consumer, request.Handle, request.NetworkProtocol);
            if (!resume)
            {
                attachment = await ConnectAsync(share, new() { Operation = "ConnectNetwork", RelayVersion = RelayChannel.Version,
                    NetworkProtocol = request.NetworkProtocol, Access = (uint)access }, token);
                var initial = await attachment.Ready.Task;
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token, initial.Retired, attachment.Owner.Closed.Token);
                timeout.CancelAfter(TimeSpan.FromSeconds(15));
                var connected = await initial.ReceiveAsync<RpcResponse>(timeout.Token);
                if (connected.RequestId != 1 || connected.Error != null) throw new IOException();
                bridge = new(consumer, share, request.NetworkProtocol, access, attachment, admission.TransferRelaySlot());
                lock (gate)
                {
                    consumers.Add(bridge.Id, bridge);
                    returns.Add(bridge.ReturnId, bridge);
                }
                audit.Write(consumer, "OpenNetworkService", share.Name, detail: $"Device {bridge.Owner.Device.PublicIdentity}");
            }
            else
            {
                Task<Pending> next;
                lock (gate)
                {
                    if (!consumers.TryGetValue(request.RelayTicket, out var candidate) ||
                        !candidate.Consumer.HasSameIdentity(consumer) || candidate.Share != share.Id ||
                        candidate.Protocol != request.NetworkProtocol)
                        throw new RemoteException("NetworkServiceExpired");
                    if (candidate.Busy || candidate.Next == null) throw new RemoteException("NetworkServiceBusy");
                    if (Environment.TickCount64 - candidate.DetachedAt >= GraceMs)
                        throw new RemoteException("NetworkServiceExpired");
                    bridge = candidate;
                    bridge.Busy = true;
                    next = bridge.Next.Task;
                }
                using var reconnect = CancellationTokenSource.CreateLinkedTokenSource(token, bridge.Closed.Token);
                reconnect.CancelAfter(TimeSpan.FromSeconds(2));
                attachment = await next.WaitAsync(reconnect.Token);
            }

            var remote = await attachment.Ready.Task;
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(token, remote.Retired, bridge.Owner.Closed.Token, bridge.Closed.Token);
            stop.CancelAfter(TimeSpan.FromSeconds(5));
            DemandBridge(store, bridge);
            if (resume)
                await remote.SendAsync(new RpcResponse { RequestId = 1, Handle = bridge.Source,
                    RelayTicket = bridge.ReturnId, RelayVersion = RelayChannel.Version, RelayReceived = request.RelayReceived }, stop.Token);
            await client.SendAsync(new RpcResponse { RequestId = 1, NetworkAccess = bridge.Access, RelayTicket = bridge.Id,
                RelayVersion = RelayChannel.Version, RelayReceived = attachment.Received }, stop.Token);
            responded = true;
            lock (gate)
            {
                bridge.DetachedAt = 0;
                bridge.Next = null;
            }
            var idle = TimeSpan.FromSeconds(bridge.Protocol == NetworkServiceProtocol.Tcp ? 7200 : 120);
            stop.CancelAfter(idle);
            async Task Pump(SecureTransport from, SecureTransport to, NetworkServiceAccess direction)
            {
                while (true)
                {
                    using var frame = await from.ReceiveAsync<RelayRecord>(stop.Token);
                    if (frame.Kind == RelayKind.Data && (bridge.Access & direction) == 0) throw new UnauthorizedAccessException();
                    DemandBridge(store, bridge);
                    stop.CancelAfter(idle);
                    await to.SendAsync(frame, stop.Token);
                }
            }
            var send = Pump(client, remote, NetworkServiceAccess.Send);
            var receive = Pump(remote, client, NetworkServiceAccess.Receive);
            await Task.WhenAny(send, receive);
            await stop.CancelAsync();
            await Task.WhenAll(send, receive);
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or
            UnauthorizedAccessException or ObjectDisposedException or CryptographicException or InvalidDataException)
        {
            if (bridge != null && (ex is UnauthorizedAccessException or InvalidDataException or CryptographicException ||
                !responded && !resume)) Release(bridge);
            if (!responded && !token.IsCancellationRequested)
                await client.SendAsync(RpcResponse.Fail(ex is UnauthorizedAccessException ? "AccessDenied" :
                    ex is RemoteException e ? e.Code : resume ? "RelayUnavailable" : "NetworkServiceUnavailable") with { RequestId = 1 }, token);
        }
        finally
        {
            if (bridge != null)
            {
                lock (gate)
                {
                    if (attachment != null)
                    {
                        if (bridge.DetachedAt == 0) bridge.DetachedAt = Environment.TickCount64;
                        bridge.Next = new(TaskCreationOptions.RunContinuationsAsynchronously);
                    }
                    bridge.Busy = false;
                }
            }
            attachment?.Dispose();
        }
    }
}
