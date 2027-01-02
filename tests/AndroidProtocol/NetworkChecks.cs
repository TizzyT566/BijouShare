using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using BijouShare.Client;
using BijouShare.Shared;

internal sealed class NetworkChecks : IDisposable
{
    private readonly TcpListener target = new(PeerChecks.AvailableEndpoint());
    private readonly UdpClient datagrams;
    private readonly Guid share = Guid.NewGuid();

    internal NetworkChecks(JsonNode state)
    {
        target.Start();
        var endpoint = (IPEndPoint)target.LocalEndpoint;
        datagrams = new(endpoint);
        state["networkServices"]!.AsArray().Add(new JsonObject
        {
            ["id"] = share, ["name"] = "Android echo", ["host"] = "127.0.0.1", ["port"] = endpoint.Port,
            ["protocol"] = "Both", ["enabled"] = true, ["compression"] = true
        });
        state["rules"]!.AsArray().Add(new JsonObject
        {
            ["id"] = Guid.NewGuid(), ["groupId"] = state["devices"]![0]!["groupIds"]![0]!.DeepClone(),
            ["shareId"] = share, ["path"] = "", ["allow"] = "None", ["deny"] = "None",
            ["inherit"] = false, ["networkAllow"] = "Both"
        });
    }

    internal async Task CheckAsync(DirectoryClient phone, Guid site, CancellationToken token)
    {
        var service = phone.Catalogs[site].Services.Single(s => s.Id == share);
        using var probe = new TcpListener(PeerChecks.AvailableEndpoint());
        probe.Start();
        var endpoint = (IPEndPoint)probe.LocalEndpoint;
        var setting = new RelaySetting(site, share, service.Name, service.Protocol, endpoint.Port);
        try
        {
            using var collision = new PortRelay(phone, setting, _ => { });
            throw new IOException("Port collision accepted");
        }
        catch (ArgumentException ex) when (ex.Message.Contains(endpoint.Port.ToString()))
        { Console.WriteLine("PASS Busy Android listener port reported"); }
        probe.Stop();
        using var old = new CancellationTokenSource();
        using var resumed = new SemaphoreSlim(0);
        using var relay = new PortRelay(phone, setting, status =>
        {
            if (old.IsCancellationRequested && status == endpoint.ToString()) resumed.Release();
        }, () => old.IsCancellationRequested ? default : old.Token);
        relay.Start();
        using var sender = new TcpClient();
        await sender.ConnectAsync(endpoint.Address, endpoint.Port, token);
        using var receiver = await target.AcceptTcpClientAsync(token);
        var data = new byte[8192];
        data.AsSpan().Fill(0x42);
        var copy = new byte[data.Length];
        await sender.GetStream().WriteAsync(data, token);
        await receiver.GetStream().ReadExactlyAsync(copy, token);
        if (!data.SequenceEqual(copy)) throw new IOException("TCP mismatch");
        // Simulate an Android default network handover with unacknowledged data.
        await old.CancelAsync();
        await resumed.WaitAsync(token);
        data[0]++;
        await sender.GetStream().WriteAsync(data, token);
        await receiver.GetStream().ReadExactlyAsync(copy, token);
        if (!data.SequenceEqual(copy) || target.Pending()) throw new IOException("TCP stream lost or replayed during handover");
        await receiver.GetStream().WriteAsync(data, token);
        await sender.GetStream().ReadExactlyAsync(copy, token);
        if (!data.SequenceEqual(copy)) throw new IOException("TCP reply mismatch");
        Console.WriteLine("PASS Android TCP handover resumes the same service stream without duplicate delivery");
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        foreach (var bytes in new[] { data, Array.Empty<byte>() })
        {
            await udp.SendAsync(bytes, endpoint, token);
            var incoming = await datagrams.ReceiveAsync(token);
            await datagrams.SendAsync(incoming.Buffer, incoming.RemoteEndPoint, token);
            var echo = await udp.ReceiveAsync(token);
            if (!echo.RemoteEndPoint.Equals(endpoint) || !bytes.SequenceEqual(echo.Buffer))
                throw new IOException("UDP reply mismatch");
        }
        Console.WriteLine("PASS Android UDP relay preserves compressed and empty datagrams");
        await CheckUdpPeersAsync(endpoint, token);
    }

    private async Task CheckUdpPeersAsync(IPEndPoint endpoint, CancellationToken token)
    {
        using var first = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var second = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        var stop = timeout.Token;
        UdpClient[] senders = [first, second];
        datagrams.Client.ReceiveBufferSize = RelayDatagramQueue.MaxBytes;
        // Send both bursts before waiting for the first authenticated reply.
        // Losing the opening packet makes some UDP protocols unusable.
        const int burst = 80;
        for (byte i = 0; i < burst; i++)
            for (byte id = 0; id < senders.Length; id++)
                await senders[id].SendAsync(new byte[] { id, i }, endpoint, stop);

        var addresses = new IPEndPoint?[senders.Length];
        var seen = new bool[senders.Length, burst];
        for (int i = 0; i < senders.Length * burst; i++)
        {
            var received = await datagrams.ReceiveAsync(stop);
            if (received.Buffer is not [var id, var index] || id >= senders.Length || index >= burst || seen[id, index])
                throw new IOException("Unexpected or duplicated UDP packet");
            seen[id, index] = true;
            addresses[id] ??= received.RemoteEndPoint;
            if (!received.RemoteEndPoint.Equals(addresses[id])) throw new IOException("UDP association changed during burst");
        }
        if (Equals(addresses[0], addresses[1])) throw new IOException("Local UDP senders shared a remote socket");
        for (byte index = 0; index < burst; index++)
            for (byte id = 0; id < senders.Length; id++)
                await datagrams.SendAsync(new byte[] { id, index }, addresses[id]!, stop);
        for (byte id = 0; id < senders.Length; id++)
        {
            for (int i = 0; i < burst; i++)
            {
                var echo = await senders[id].ReceiveAsync(stop);
                if (!endpoint.Equals(echo.RemoteEndPoint) || echo.Buffer is not [var value, var index] ||
                    value != id || index >= burst || !seen[id, index])
                    throw new IOException("Duplicated UDP reply or reply delivered to the wrong source");
                seen[id, index] = false;
            }
        }
        Console.WriteLine("PASS Two simultaneous UDP sources retain opening bursts and isolated reply paths");

        // A late reply to a closed app can cause a socket error on the
        // listener's next receive. The other association must remain usable.
        second.Close();
        await datagrams.SendAsync(new byte[] { 1, burst }, addresses[1]!, stop);
        await Task.Delay(100, stop);
        await first.SendAsync(new byte[] { 0, burst }, endpoint, stop);
        var remaining = await datagrams.ReceiveAsync(stop);
        if (remaining.Buffer is not [0, burst] || !remaining.RemoteEndPoint.Equals(addresses[0]))
            throw new IOException("The other UDP association changed after a late reply");
        await datagrams.SendAsync(remaining.Buffer, remaining.RemoteEndPoint, stop);
        var last = await first.ReceiveAsync(stop);
        if (!last.RemoteEndPoint.Equals(endpoint) || last.Buffer is not [0, burst])
            throw new IOException("The remaining UDP association could not receive a reply");
        Console.WriteLine("PASS A late reply to a closed UDP sender leaves the other association intact");
    }

    public void Dispose()
    {
        datagrams.Dispose();
        target.Stop();
    }
}
