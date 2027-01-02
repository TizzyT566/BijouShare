using System.Net;
using System.Net.Sockets;

namespace BijouShare.Shared;

internal sealed class RelaySockets
{
    // Keep local admission large enough for a server with a custom limit.
    internal const int DefaultPerDevice = 128;
    internal const int MaximumPerDevice = 256;

    // A browser opens several connections at once. The server admits four
    // pending handshakes per address by default, and the publisher and
    // consumer can share that address. Never throttle an established stream.
    private readonly SemaphoreSlim openings = new(2, 2);

    internal async Task<(TcpClient Socket, SecureTransport Transport)> OpenAsync(
        Func<CancellationToken, Task<(TcpClient, SecureTransport)>> connect, CancellationTokenSource attempt, bool resume = false)
    {
        await openings.WaitAsync(attempt.Token);
        try
        {
            // All streams may renew together. Queue time counts toward the
            // overall deadline, but not the individual handshake timeout.
            if (resume) attempt.CancelAfter(TimeSpan.FromSeconds(3));
            var connection = await connect(attempt.Token);
            // The peer may still be authenticating on the other side of the
            // server. Give pairing its own timeout inside the original
            // nine-second recovery deadline.
            if (resume) attempt.CancelAfter(TimeSpan.FromSeconds(6));
            return connection;
        }
        finally { openings.Release(); }
    }

    internal static bool IsClientAbort(SocketError error) =>
        error is SocketError.ConnectionAborted or SocketError.ConnectionReset;

    // Use before disposing a failed TCP endpoint. A normal close could tell
    // an EOF-framed protocol that a partial upload or response was complete.
    internal static void Abort(Socket socket)
    {
        try { socket.LingerState = new LingerOption(true, 0); }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException) { }
    }

    internal static async ValueTask<Socket> AcceptLoopbackAsync(Socket listener, CancellationToken token)
    {
        while (true)
        {
            token.ThrowIfCancellationRequested();
            Socket? peer = null;
            try
            {
                peer = await listener.AcceptAsync(token);
                if (peer.RemoteEndPoint is IPEndPoint remote && IPAddress.IsLoopback(remote.Address))
                    return peer;
            }
            catch (SocketException ex) when (IsClientAbort(ex.SocketErrorCode) ||
                peer != null && ex.SocketErrorCode == SocketError.NotConnected)
            {
                // A browser can abandon a speculative socket during accept or
                // endpoint lookup. Keep the listener and its other peers alive.
            }
            catch { peer?.Dispose(); throw; }
            peer?.Dispose();
        }
    }
}
