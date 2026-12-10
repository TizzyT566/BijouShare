using System.Net;
using System.Net.Sockets;
using BijouShare.Shared;

namespace BijouShare.Server;

// One dedicated authenticated transport carries one TCP stream or one UDP peer association.
internal sealed class NetworkRelayServer(StateStore store, AuditLog audit)
{
    internal async Task ServeAsync(SecureTransport transport, RpcRequest request, Device device, CancellationToken token)
    {
        var id = request.Handle;
        var protocol = request.NetworkProtocol;
        if (id == Guid.Empty || protocol is not (NetworkServiceProtocol.Tcp or NetworkServiceProtocol.Udp) ||
            request.Path != "\\" || request.Destination != null || request.Data != null || request.InviteCode != null ||
            request.OutcomeId != 0 || request.RecoveryAttempt)
        {
            await Reject("InvalidParameter");
            return;
        }
        try
        {
            // Capture the revision before authorization so that a concurrent edit always forces a recheck.
            long checkedRevision = store.Revision;
            var target = store.AuthorizeNetworkService(device, id, protocol);
            void CheckPolicy()
            {
                transport.DemandActive();
                var revision = store.Revision;
                if (Interlocked.Read(ref checkedRevision) == revision) return;
                var current = store.AuthorizeNetworkService(device, id, protocol);
                if (!StringComparer.OrdinalIgnoreCase.Equals(current.Host, target.Host) || current.Port != target.Port ||
                    (current.Permissions & target.Permissions) != target.Permissions)
                    throw new UnauthorizedAccessException();
                Interlocked.Exchange(ref checkedRevision, revision);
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
            using (remote)
            {
                CheckPolicy();
                audit.Write(device, "OpenNetworkService", id.ToString(), detail: $"{protocol} to {remote.RemoteEndPoint} · {target.Permissions}");
                await transport.SendAsync(new RpcResponse { RequestId = request.RequestId, NetworkAccess = target.Permissions }, token);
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
                    audit.WriteFrequent(device, "CloseNetworkService", id.ToString(), result,
                        $"{protocol} · To service {totals.Sent} bytes · To client {totals.Received} bytes");
                }
            }
        }
        catch (UnauthorizedAccessException) { await Reject("AccessDenied"); }

        async Task Reject(string code)
        {
            audit.Write(device, "OpenNetworkService", id.ToString(), code);
            await transport.SendAsync(RpcResponse.Fail(code) with { RequestId = request.RequestId }, token);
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
        catch
        {
            if (tcp) remote.LingerState = new LingerOption(true, 0);
            throw;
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
