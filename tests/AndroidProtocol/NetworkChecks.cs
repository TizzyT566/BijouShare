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
    }

    public void Dispose()
    {
        datagrams.Dispose();
        target.Stop();
    }
}
