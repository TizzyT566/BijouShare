using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;

internal sealed partial class PeerChecks
{
    // Windows can hand out a whole sequence of ephemeral UDP ports reserved
    // for TCP. Try independent candidates and bind both before choosing one.
    internal static IPEndPoint AvailableEndpoint(params int[] excluded)
    {
        for (int attempt = 0; attempt < 32; attempt++)
        {
            var endpoint = new IPEndPoint(IPAddress.Loopback, Random.Shared.Next(16000, 49152));
            if (excluded.Contains(endpoint.Port)) continue;
            try
            {
                using var udp = new UdpClient(endpoint);
                using var tcp = new TcpListener(endpoint);
                tcp.Start();
                return endpoint;
            }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied) { }
        }
        throw new IOException("Could not allocate a loopback port for both TCP and UDP.");
    }

    private void CheckServerBindings(Action<bool, string> check)
    {
        // An echo would also work with a wildcard bind. Verify the exact
        // loopback endpoints Windows reports for both protocols.
        var host = IPGlobalProperties.GetIPGlobalProperties();
        check(host.GetActiveTcpListeners().Contains(serverListener) &&
              host.GetActiveUdpListeners().Contains(serverListener),
            "Windows reports the server TCP and UDP listeners bound to 127.0.0.1");
    }

    private static async Task CheckEchoAsync(IPEndPoint endpoint, string route, TcpListener target, UdpClient datagrams,
        Action<bool, string> check, CancellationToken token)
    {
        using var sender = new TcpClient(AddressFamily.InterNetwork);
        await sender.ConnectAsync(endpoint.Address, endpoint.Port, token);
        var sample = RandomNumberGenerator.GetBytes(65_537);
        var request = new byte[sample.Length];
        var reply = new byte[sample.Length];
        using var receiver = await target.AcceptTcpClientAsync(token);
        var outgoing = sender.GetStream();
        var incoming = receiver.GetStream();
        await outgoing.WriteAsync(sample, token);
        sender.Client.Shutdown(SocketShutdown.Send);
        await incoming.ReadExactlyAsync(request, token);
        check(await incoming.ReadAsync(new byte[1], token) == 0,
            $"The {route} forwards a TCP half-close before the response");
        await incoming.WriteAsync(request, token);
        receiver.Client.Shutdown(SocketShutdown.Send);
        await outgoing.ReadExactlyAsync(reply, token);
        check(await outgoing.ReadAsync(new byte[1], token) == 0 &&
            sample.SequenceEqual(request) && sample.SequenceEqual(reply), $"TCP echo through the {route} and device publisher");

        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        // Start with an empty packet to exercise channel creation and follow
        // with data to verify that it was not mistaken for end-of-stream.
        foreach (int length in new[] { 0, 1, 8193 })
        {
            var payload = RandomNumberGenerator.GetBytes(length);
            await udp.SendAsync(payload, endpoint, token);
            var received = await datagrams.ReceiveAsync(token);
            await datagrams.SendAsync(received.Buffer, received.RemoteEndPoint, token);
            var echoed = await udp.ReceiveAsync(token);
            check(echoed.RemoteEndPoint.Equals(endpoint) && received.Buffer.SequenceEqual(payload) &&
                echoed.Buffer.SequenceEqual(payload), $"UDP echo of {length} bytes through the {route} and device publisher");
        }
    }

    private async Task CheckOfflineListenerAsync(Action<bool, string> check, CancellationToken token)
    {
        // The configured listener stays bound after withdrawal. A local TCP
        // connect must still succeed, then close without forwarding anything.
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(4));
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(serverListener, timeout.Token);
        bool dropped;
        try { dropped = await socket.ReceiveAsync(new byte[1], SocketFlags.None, timeout.Token) == 0; }
        catch (SocketException e) when (e.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionAborted)
        { dropped = true; }
        check(dropped, "The server listener stays bound but drops connections to an offline publisher");
    }
}
