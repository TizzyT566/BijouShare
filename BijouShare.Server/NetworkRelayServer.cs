using System.Net;
using System.Net.Sockets;
using BijouShare.Shared;

namespace BijouShare.Server;

// A resumable lease owns the target socket independently of the short-lived
// authenticated transport. No generation, key material or client socket is kept
// while detached. Only one transport can drive the channel at a time.
internal sealed class NetworkRelayServer(StateStore store, AuditLog audit)
{
    private readonly Lock gate = new();
    private readonly Dictionary<Guid, Lease> leases = [];
    private const long GraceMs = 12_000;

    // A transport handover is not activity on the application socket.
    internal static long IdleRemaining(NetworkServiceProtocol protocol, long lastActive, long now) =>
        Math.Max(0, (protocol == NetworkServiceProtocol.Tcp ? 7_200_000L : 120_000L) - (now - lastActive));

    private sealed class Lease(Device device, Guid share, NetworkServiceProtocol protocol, NetworkServiceTarget target,
        Socket socket, RelayChannel channel, Action check, IDisposable slot, SecureTransport owner)
    {
        internal readonly Guid Ticket = Guid.NewGuid();
        internal readonly Device Device = device;
        internal readonly Guid Share = share;
        internal readonly NetworkServiceProtocol Protocol = protocol;
        internal readonly NetworkServiceAccess Access = target.Permissions;
        internal readonly bool Compression = target.Compression;
        internal readonly Socket Socket = socket;
        internal readonly RelayChannel Channel = channel;
        internal readonly Action CheckPolicy = check;
        internal readonly IDisposable Slot = slot;
        internal SecureTransport? Owner = owner;
        internal long DetachedAt;
        internal string? Closing;
        internal bool Idle => IdleRemaining(Protocol, Channel.LastActive, Environment.TickCount64) == 0;
        internal bool Expired => Owner == null && Environment.TickCount64 - DetachedAt >= GraceMs;
    }

    private Action Policy(Device device, Guid id, NetworkServiceProtocol protocol, out NetworkServiceTarget target)
    {
        // Capture the revision before authorization so that a concurrent edit always forces a recheck.
        long checkedRevision = store.Revision;
        var original = target = store.AuthorizeNetworkService(device, id, protocol);
        return () =>
        {
            var revision = store.Revision;
            if (Interlocked.Read(ref checkedRevision) == revision) return;
            var current = store.AuthorizeNetworkService(device, id, protocol);
            if (!StringComparer.OrdinalIgnoreCase.Equals(current.Host, original.Host) || current.Port != original.Port ||
                (current.Permissions & original.Permissions) != original.Permissions)
                throw new UnauthorizedAccessException();
            Interlocked.Exchange(ref checkedRevision, revision);
        };
    }

    internal async Task ServeAsync(SecureTransport transport, RpcRequest request, Device device,
        ConnectionAdmission.Ticket admission, CancellationToken token)
    {
        var id = request.Handle;
        var protocol = request.NetworkProtocol;
        if (id == Guid.Empty || protocol is not (NetworkServiceProtocol.Tcp or NetworkServiceProtocol.Udp) ||
            request.Path != "\\" || request.Destination != null || request.Data != null || request.InviteCode != null ||
            request.OutcomeId != 0 || request.RecoveryAttempt || request.RelayVersion is not (0 or RelayChannel.Version) ||
            request.RelayVersion == 0 && request.RelayTicket != Guid.Empty || request.RelayReceived < 0 ||
            (request.RelayTicket == Guid.Empty || protocol == NetworkServiceProtocol.Udp) && request.RelayReceived != 0)
        {
            await Reject("InvalidParameter");
            return;
        }
        try
        {
            if (request.RelayTicket != Guid.Empty)
            {
                var lease = Attach(request, device, transport, out var failure);
                if (lease == null) await Reject(failure!);
                else await ServeLeaseAsync(lease, transport, request, token);
                return;
            }
            var policy = Policy(device, id, protocol, out var target);
            void CheckPolicy()
            {
                transport.DemandActive();
                policy();
            }

            Socket remote;
            using (var opening = CancellationTokenSource.CreateLinkedTokenSource(token))
            {
                opening.CancelAfter(TimeSpan.FromSeconds(10));
                try { remote = await ConnectTargetAsync(target, protocol, CheckPolicy, opening.Token); }
                catch (Exception e) when (e is SocketException or IOException || e is OperationCanceledException && !token.IsCancellationRequested)
                {
                    await Reject("NetworkServiceUnavailable");
                    return;
                }
            }
            bool transferred = false;
            try
            {
                CheckPolicy();
                audit.Write(device, "OpenNetworkService", id.ToString(), detail: $"{protocol} to {remote.RemoteEndPoint} · {target.Permissions}");
                if (request.RelayVersion == RelayChannel.Version)
                {
                    var channel = new RelayChannel(remote, protocol, target.Permissions, server: true, policy);
                    var lease = new Lease(device, id, protocol, target, remote, channel, policy, admission.TransferRelaySlot(), transport);
                    lock (gate) leases.Add(lease.Ticket, lease);
                    transferred = true;
                    await ServeLeaseAsync(lease, transport, request, token);
                    return;
                }
                transport.CompressRelay = request.AcceptCompression && target.Compression;
                await transport.SendAsync(new RpcResponse { RequestId = request.RequestId, NetworkAccess = target.Permissions,
                    Compression = transport.CompressRelay }, token);
                var totals = new RelayTotals();
                var result = "Interrupted";
                try
                {
                    await PumpAsync(remote, transport, protocol, target.Permissions, CheckPolicy, totals, token);
                    result = "OK";
                }
                catch (UnauthorizedAccessException)
                {
                    result = "AccessDenied";
                    // After switching frame types an authorization change terminates the channel.
                    audit.Write(device, "NetworkServiceAccess", id.ToString(), "AccessDenied");
                }
                finally
                {
                    if (result != "OK" && protocol == NetworkServiceProtocol.Tcp) RelaySockets.Abort(remote);
                    audit.WriteFrequent(device, "CloseNetworkService", id.ToString(), result,
                        $"{protocol} · To service {totals.Sent} bytes · To client {totals.Received} bytes");
                }
            }
            finally { if (!transferred) remote.Dispose(); }
        }
        catch (UnauthorizedAccessException) { await Reject("AccessDenied"); }

        async Task Reject(string code)
        {
            audit.Write(device, "OpenNetworkService", id.ToString(), code);
            await transport.SendAsync(RpcResponse.Fail(code) with { RequestId = request.RequestId }, token);
        }
    }

    private Lease? Attach(RpcRequest request, Device device, SecureTransport transport, out string? failure)
    {
        lock (gate)
        {
            failure = "NetworkServiceExpired";
            if (!leases.TryGetValue(request.RelayTicket, out var lease) || !lease.Device.HasSameIdentity(device) ||
                request.Handle != lease.Share || request.NetworkProtocol != lease.Protocol || lease.Closing != null ||
                lease.Expired || lease.Idle) return null;
            if (lease.Owner != null)
            {
                failure = "NetworkServiceBusy";
                return null;
            }
            lease.Owner = transport;
            failure = null;
            return lease;
        }
    }

    private async Task ServeLeaseAsync(Lease lease, SecureTransport transport, RpcRequest request, CancellationToken token)
    {
        var channel = lease.Channel;
        string? end = "Interrupted";
        bool switched = false;
        try
        {
            lease.CheckPolicy();
            try { channel.Acknowledge(request.RelayReceived); }
            catch (InvalidDataException)
            {
                end = "InvalidParameter";
                await transport.SendAsync(RpcResponse.Fail(end) with { RequestId = request.RequestId }, token);
                return;
            }
            try
            {
                transport.CompressRelay = request.AcceptCompression && lease.Compression;
                await transport.SendAsync(new RpcResponse
                {
                    Compression = transport.CompressRelay,
                    RequestId = request.RequestId, NetworkAccess = lease.Access, RelayVersion = RelayChannel.Version,
                    RelayTicket = lease.Ticket, RelayReceived = channel.Received
                }, token);
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException or SocketException)
            {
                // The peer may not have seen our acknowledgement. A fresh authenticated
                // attachment will negotiate counters again against this same socket.
                end = null;
                return;
            }
            switched = true;
            end = await channel.PumpAsync(transport, token) ? "OK" : null;
        }
        catch (UnauthorizedAccessException)
        {
            end = "AccessDenied";
            if (!switched) throw;
            audit.Write(lease.Device, "NetworkServiceAccess", lease.Share.ToString(), end);
        }
        finally
        {
            lock (gate)
            {
                end = lease.Closing ?? end;
                if (end == null)
                {
                    lease.Owner = null;
                    // Failed resume replies cannot renew a detached socket indefinitely.
                    if (switched || request.RelayTicket == Guid.Empty) lease.DetachedAt = Environment.TickCount64;
                }
                else leases.Remove(lease.Ticket);
            }
            if (end != null) Close(lease, end);
        }
    }

    internal async Task RunAsync(CancellationToken token)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        try { while (await timer.WaitForNextTickAsync(token)) Sweep(); }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally { Sweep(shutdown: true); }
    }

    internal void Sweep(bool shutdown = false)
    {
        Lease[] snapshot;
        lock (gate) snapshot = leases.Values.ToArray();
        foreach (var lease in snapshot)
        {
            string? reason = shutdown ? "Shutdown" : null;
            if (!shutdown)
            {
                try { lease.CheckPolicy(); }
                catch (UnauthorizedAccessException) { reason = "AccessDenied"; }
            }
            SecureTransport? owner;
            lock (gate)
            {
                if (!leases.ContainsKey(lease.Ticket) || lease.Closing != null) continue;
                if (reason == null && lease.Expired) reason = "ResumeTimeout";
                if (reason == null && lease.Idle) reason = "IdleTimeout";
                if (reason == null) continue;
                lease.Closing = reason;
                owner = lease.Owner;
                if (owner == null) leases.Remove(lease.Ticket);
            }
            if (owner == null) Close(lease, reason);
            else
            {
                // Only the active pump may dispose the channel and its retained
                // frames. Interrupt both sockets so a blocked operation drains.
                if (lease.Protocol == NetworkServiceProtocol.Tcp) RelaySockets.Abort(lease.Socket);
                owner.Revoke(reason);
                lease.Socket.Dispose();
            }
        }
    }

    private void Close(Lease lease, string reason)
    {
        using (lease.Slot)
        using (lease.Socket)
        using (lease.Channel)
        {
            if (reason != "OK" && lease.Protocol == NetworkServiceProtocol.Tcp)
                RelaySockets.Abort(lease.Socket);
            audit.WriteFrequent(lease.Device, "CloseNetworkService", lease.Share.ToString(), reason,
                $"{lease.Protocol} · To service {lease.Channel.BytesReceived} bytes · To client {lease.Channel.BytesSent} bytes");
        }
    }

    private static async Task<Socket> ConnectTargetAsync(NetworkServiceTarget target, NetworkServiceProtocol protocol,
        Action checkPolicy, CancellationToken token)
    {
        var addresses = IPAddress.TryParse(target.Host, out var literal) ? [literal] :
            await Dns.GetHostAddressesAsync(target.Host, token);
        SocketException? lastError = null;
        foreach (var address in addresses.Where(StateStore.IsUnicastServiceAddress))
        {
            token.ThrowIfCancellationRequested();
            checkPolicy();
            bool tcp = protocol == NetworkServiceProtocol.Tcp;
            var socket = new Socket(address.AddressFamily, tcp ? SocketType.Stream : SocketType.Dgram,
                tcp ? ProtocolType.Tcp : ProtocolType.Udp);
            try
            {
                if (tcp) socket.NoDelay = true;
                else socket.ReceiveBufferSize = 1024 * 1024;
                // Connect to this verified address directly. UDP accepts replies only from this target.
                await socket.ConnectAsync(new IPEndPoint(address, target.Port), token);
                return socket;
            }
            catch (SocketException ex) { socket.Dispose(); lastError = ex; }
            catch { socket.Dispose(); throw; }
        }
        throw lastError ?? new SocketException((int)SocketError.HostUnreachable);
    }

    private sealed class RelayTotals
    {
        public long Sent;
        public long Received;
    }

    private static async Task PumpAsync(Socket remote, SecureTransport transport, NetworkServiceProtocol protocol,
        NetworkServiceAccess access, Action checkPolicy, RelayTotals totals, CancellationToken token)
    {
        bool tcp = protocol == NetworkServiceProtocol.Tcp;
        int maxPayload = tcp ? RelayFrame.MaxStreamPayload : RelayFrame.MaxDatagramPayload;
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
        var stop = lifetime.Token;
        long lastActive = Environment.TickCount64;
        var inbound = FromClientAsync();
        var outbound = ToClientAsync();
        var watcher = WatchPolicyAsync();
        Task? afterFin = null;
        try
        {
            // A TCP FIN ends one direction. A UDP association ends as a unit.
            var first = await Task.WhenAny(inbound, outbound, watcher);
            await first;
            if (tcp)
            {
                if (first == inbound && !outbound.IsCompleted)
                {
                    // The local app may disconnect while the target still has its send side open.
                    afterFin = ObservePeerAfterFinAsync();
                    await Task.WhenAny(outbound, watcher, afterFin).Unwrap();
                }
                else await Task.WhenAny(first == inbound ? outbound : inbound, watcher).Unwrap();
            }
            else if (first == outbound && !access.HasFlag(NetworkServiceAccess.Receive))
                await Task.WhenAny(inbound, watcher).Unwrap();
        }
        finally
        {
            await lifetime.CancelAsync();
            // A blocked sender or receiver must drain before the authenticated transport is disposed.
            try { await Task.WhenAll(inbound, outbound, watcher, afterFin ?? Task.CompletedTask); }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException or
                SocketException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException) { }
        }

        async Task ObservePeerAfterFinAsync()
        {
            await transport.ReceiveAsync<RelayFrame>(stop);
            throw new InvalidDataException("Unexpected data after the end of a TCP direction.");
        }

        async Task FromClientAsync()
        {
            while (true)
            {
                var frame = await transport.ReceiveAsync<RelayFrame>(stop);
                checkPolicy();
                if (frame.Data.Length > maxPayload || frame.End && frame.Data.Length != 0 || tcp && !frame.End && frame.Data.Length == 0)
                    throw new InvalidDataException("Invalid network service payload.");
                if (frame.End)
                {
                    if (tcp) remote.Shutdown(SocketShutdown.Send);
                    return;
                }
                if (!access.HasFlag(NetworkServiceAccess.Send)) throw new UnauthorizedAccessException();
                Interlocked.Exchange(ref lastActive, Environment.TickCount64);
                if (tcp)
                {
                    for (var sent = 0; sent < frame.Data.Length;)
                    {
                        checkPolicy();
                        var count = await remote.SendAsync(frame.Data.AsMemory(sent), SocketFlags.None, stop);
                        if (count == 0) throw new EndOfStreamException();
                        sent += count;
                        totals.Sent += count;
                    }
                }
                else
                {
                    var sent = await remote.SendAsync(frame.Data.AsMemory(), SocketFlags.None, stop);
                    totals.Sent += sent;
                    if (sent != frame.Data.Length) throw new IOException("Incomplete UDP datagram.");
                }
            }
        }

        async Task ToClientAsync()
        {
            if (access.HasFlag(NetworkServiceAccess.Receive))
            {
                var buffer = new byte[maxPayload];
                while (true)
                {
                    var count = await remote.ReceiveAsync(buffer.AsMemory(), SocketFlags.None, stop);
                    checkPolicy();
                    if (tcp && count == 0) break;
                    Interlocked.Exchange(ref lastActive, Environment.TickCount64);
                    await transport.SendAsync(new RelayFrame(count == buffer.Length ? buffer : buffer[..count]), stop);
                    totals.Received += count;
                }
            }
            if (tcp) await transport.SendAsync(new RelayFrame([], End: true), stop);
        }

        async Task WatchPolicyAsync()
        {
            var idleLimit = tcp ? TimeSpan.FromHours(2) : TimeSpan.FromMinutes(2);
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
            while (await timer.WaitForNextTickAsync(stop))
            {
                checkPolicy();
                if (Environment.TickCount64 - Interlocked.Read(ref lastActive) >= idleLimit.TotalMilliseconds)
                    throw new IOException("Idle network service connection.");
            }
        }
    }
}
