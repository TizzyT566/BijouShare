using System.Net.Sockets;
using BijouShare.Shared;

namespace BijouShare.Server;

internal sealed partial class PublisherHub
{
    private sealed class LocalRoute(PeerShare share, NetworkServiceProtocol protocol, Pending initial)
        : PublisherRoute(share, protocol, initial);

    // The listener owns the local socket, channel, per-frame authorization and
    // idle deadline. This method owns just the publisher attachment and ticket.
    internal async Task ServeLocalAsync(StateStore store, PeerShare share, NetworkServiceProtocol protocol,
        RelayChannel channel, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (protocol is not (NetworkServiceProtocol.Tcp or NetworkServiceProtocol.Udp) ||
            !store.CanUseLocalListener(share, protocol))
            throw new UnauthorizedAccessException();

        var attachment = await ConnectAsync(share, new()
        {
            Operation = "ConnectNetwork", RelayVersion = RelayChannel.Version,
            NetworkProtocol = protocol, Access = (uint)NetworkServiceAccess.Both
        }, token);
        var route = new LocalRoute(share, protocol, attachment);
        try
        {
            using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token, route.Owner.Closed.Token, route.Closed.Token);
            lock (gate) returns.Add(route.ReturnId, route);
            var resume = false;
            while (true)
            {
                lifetime.Token.ThrowIfCancellationRequested();
                DemandBridge(store, route);
                var wire = await attachment.Ready.Task;
                if (await ReadyAsync(wire, resume, lifetime.Token))
                {
                    lock (gate)
                    {
                        route.Next = null;
                        route.DetachedAt = 0;
                    }
                    DemandBridge(store, route);
                    if (await channel.PumpAsync(wire, lifetime.Token)) return;
                }

                // A new authenticated connection must return to this exact
                // ticket. Never ask the device to open the target a second time.
                lifetime.Token.ThrowIfCancellationRequested();
                var next = new TaskCompletionSource<Pending>(TaskCreationOptions.RunContinuationsAsynchronously);
                long remaining;
                lock (gate)
                {
                    var now = Environment.TickCount64;
                    if (route.DetachedAt == 0) route.DetachedAt = now;
                    remaining = GraceMs - (now - route.DetachedAt);
                    route.Next = next;
                }
                attachment.Dispose();
                if (remaining <= 0) throw new RemoteException("NetworkServiceExpired");
                using var wait = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
                wait.CancelAfter(TimeSpan.FromMilliseconds(remaining));
                attachment = await next.Task.WaitAsync(wait.Token);
                resume = true;
            }
        }
        finally
        {
            Release(route);
            attachment.Dispose();
        }

        async Task<bool> ReadyAsync(SecureTransport wire, bool resume, CancellationToken stop)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop, wire.Retired);
            timeout.CancelAfter(TimeSpan.FromSeconds(resume ? 3 : 15));
            try
            {
                if (resume)
                {
                    // Both endpoints keep their own unacknowledged TCP records.
                    // UDP reattaches to the same socket without replaying packets.
                    channel.Acknowledge(attachment.Received);
                    await wire.SendAsync(new RpcResponse
                    {
                        RequestId = 1, Handle = route.Source, RelayTicket = route.ReturnId,
                        RelayVersion = RelayChannel.Version, RelayReceived = channel.Received
                    }, timeout.Token);
                }
                else
                {
                    var response = await wire.ReceiveAsync<RpcResponse>(timeout.Token);
                    if (response.RequestId != 1 || response.Error != null)
                        throw new RemoteException("NetworkServiceUnavailable");
                }
                return true;
            }
            catch (Exception error) when (!stop.IsCancellationRequested &&
                (resume || wire.RetirementReason is "Expired" or "Superseded") &&
                error is not (InvalidDataException or RemoteException) &&
                error is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
            {
                // A generation can retire during the handshake itself. A failed
                // reattachment does not extend the original grace deadline.
                return false;
            }
        }
    }
}
