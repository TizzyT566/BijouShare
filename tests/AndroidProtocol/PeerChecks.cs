using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using BijouShare.Client;
using BijouShare.Shared;

internal sealed partial class PeerChecks
{
    // Lose each kind of reply after the real server has committed it.
    private sealed class Interrupt(IRemoteConnection inner) : IRemoteConnection
    {
        internal readonly HashSet<string> Lost = [];
        public RemoteReply Call(RpcRequest request, long? expectedGeneration = null) => throw new NotSupportedException();
        public async Task<RemoteReply> CallAsync(RpcRequest request, long? expectedGeneration = null, CancellationToken token = default)
        {
            var reply = await inner.CallAsync(request, expectedGeneration, token);
            if (request.DropCommand != Guid.Empty && !reply.Response.More &&
                (request.Operation != "DropWait" || reply.Response.Existed) && Lost.Add(request.Operation))
                throw new RemoteException("Disconnected");
            return reply;
        }
    }
    private readonly PublishedShare files = new(Guid.NewGuid(), "Device folder", "File") { Directory = true };
    private readonly PublishedShare privateFiles = new(Guid.NewGuid(), "Unassigned folder", "File") { Directory = true };
    private readonly PublishedShare network = new(Guid.NewGuid(), "Device echo", "Network") { Port = 4000, Protocol = NetworkServiceProtocol.Both };
    private readonly PublishedShare plainNetwork = new(Guid.NewGuid(), "Device without listener", "Network") { Port = 4001, Protocol = NetworkServiceProtocol.Tcp };
    private readonly PublishedShare printer;
    private readonly Guid networkId, printerId;
    private readonly IPEndPoint serverListener;

    internal PeerChecks(JsonNode state, string second, int filePort, int webPort)
    {
        serverListener = AvailableEndpoint(filePort, webPort);
        var queue = Guid.NewGuid();
        printer = new(queue, "Device printer", "Printer")
        {
            Printer = new(queue, "Device printer") { Resolutions = [new(300, 300)], DefaultResolution = new(300, 300) }
        };
        var owner = JsonNode.Parse(File.ReadAllBytes(Path.Combine(second, "state", "state.json")))!["devices"]![0]!.DeepClone();
        owner["groupIds"] = state["devices"]![0]!["groupIds"]!.DeepClone();
        state["devices"]!.AsArray().Add(owner);
        state["peerShares"] = new JsonArray();
        Guid Add(PublishedShare? source)
        {
            var id = Guid.NewGuid();
            var share = new JsonObject { ["id"] = id, ["name"] = source?.Name ?? "Lab Drop", ["enabled"] = true };
            if (source != null)
            {
                share["deviceId"] = owner["id"]!.DeepClone();
                share["enrollmentId"] = (owner["enrollmentId"] ?? owner["id"])!.DeepClone();
                share["source"] = JsonNode.Parse(Wire.Encode(source));
                if (source == network) share["listenerPort"] = serverListener.Port;
            }
            state["peerShares"]!.AsArray().Add(share);
            if (source == privateFiles) return id;
            state["rules"]!.AsArray().Add(new JsonObject
            {
                ["id"] = Guid.NewGuid(), ["groupId"] = owner["groupIds"]![0]!.DeepClone(), ["shareId"] = id,
                ["path"] = "", ["allow"] = source == files ? "FullControl" : "None", ["deny"] = "None",
                ["inherit"] = source == files, ["dropAllow"] = source == null,
                ["printAllow"] = source == printer, ["networkAllow"] = source?.Kind == "Network" ? "Both" : "None"
            });
            return id;
        }
        Add(null);
        Add(files);
        Add(privateFiles);
        networkId = Add(network);
        Add(plainNetwork);
        printerId = Add(printer);
    }

    internal async Task CheckAsync(DirectoryClient phone, Guid id, DirectoryClient peer, WadUri server,
        Action<bool, string> check, CancellationToken stop)
    {
        var drive = Guid.NewGuid();
        peer.SaveDrive(drive, "Peer");
        var other = peer.Connect(drive, server);
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(stop);
            limit.CancelAfter(TimeSpan.FromSeconds(35));
            var token = limit.Token;
            var sender = phone.For(id).Rpc;
            var target = peer.For(other).Rpc;
            await PeerClient.PollAsync(target, false, token);
            check((await PeerClient.PollAsync(sender, false, token)).Peers.Length == 0, "Data Drop is opt-in");
            await PeerClient.PollAsync(target, true, token);
            var recipient = (await PeerClient.PollAsync(sender, false, token)).Peers.Single();
            async Task<DropOffer> OfferAsync(Task sending)
            {
                while (true)
                {
                    if ((await PeerClient.PollAsync(target, true, token)).Incoming.SingleOrDefault() is { } incoming)
                        return incoming;
                    if (sending.IsCompleted) await sending;
                    await Task.Delay(30, token);
                }
            }
            using (var rejected = new MemoryStream([1]))
            {
                var declined = PeerClient.SendAsync(sender, recipient, "decline.txt", rejected.Length, rejected, token);
                await PeerClient.DeclineAsync(target, (await OfferAsync(declined)).Id, token);
                try { await declined; throw new IOException("Declined transfer reported as delivered."); }
                catch (RemoteException ex) when (ex.Code == "DropExpired")
                {
                    check(rejected.Position == 0, "A declined transfer never reads the source data");
                }
            }
            var interruptedSender = new Interrupt(sender);
            var interruptedTarget = new Interrupt(target);
            foreach (var size in new[] { 0, 6 * PeerProtocol.Chunk + 17 })
            {
                var payload = RandomNumberGenerator.GetBytes(size);
                using var input = new MemoryStream(payload);
                using var output = new MemoryStream();
                var sending = PeerClient.SendAsync(interruptedSender, recipient, "demo.txt", size, input, token);
                var incoming = await OfferAsync(sending);
                check(input.Position == 0 && incoming.Sender.Fingerprint != recipient.Fingerprint &&
                    incoming.Sender.DropId == recipient.DropId, "Consent precedes reading the source file");
                await PeerClient.ReceiveAsync(interruptedTarget, incoming, output, token, () =>
                {
                    check(!sending.IsCompleted && payload.SequenceEqual(output.ToArray()), "Exact delivery before confirmation");
                    return Task.CompletedTask;
                });
                await sending;
            }
            check(interruptedTarget.Lost.SetEquals(["DropAccept", "DropFinish", "DropRead"]) &&
                interruptedSender.Lost.SetEquals(["DropCreate", "DropPut", "DropWait"]),
                "A lost offer, acceptance, block or completion reply recovers without duplicate delivery");
            await CheckBatchAsync(sender, target, recipient, check, token);
            await CheckPublisherBindingAsync(phone, id, peer, other, check, token);
            await PeerClient.PollAsync(target, false, token);
            check((await PeerClient.PollAsync(sender, false, token)).Peers.Length == 0, "Receiving can be withdrawn immediately");
            using var listener = new TcpListener(AvailableEndpoint(serverListener.Port));
            listener.Start();
            var address = (IPEndPoint)listener.LocalEndpoint;
            using var datagrams = new UdpClient(address);
            var sample = RandomNumberGenerator.GetBytes(16);
            var doc = Guid.NewGuid();
            var now = DateTime.UtcNow;
            var entry = new RemoteEntry("test.bin", FileAttributes.Normal, sample.Length, now, now, now, Permission.None);
            var folder = entry with { Name = "Device folder", Attributes = FileAttributes.Directory, Length = 0 };
            var printed = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var publish = CancellationTokenSource.CreateLinkedTokenSource(token);
            int refuseNextHandshake = 0, tcpOpens = 0;
            Task<(TcpClient, SecureTransport)> ConnectAsync(CancellationToken ct)
            {
                if (Interlocked.Exchange(ref refuseNextHandshake, 0) != 0)
                    throw new SocketException((int)SocketError.ConnectionReset);
                return peer.For(other).AuxiliaryAsync(ct);
            }
            var publisher = PeerClient.PublishAsync(ConnectAsync, [files, privateFiles, network, plainNetwork, printer],
                (source, r, _) => Task.FromResult<RpcResponse>(source != files.Id && source != privateFiles.Id ? throw new IOException() : r.Operation switch
                {
                    "Stat" => new() { Entry = r.Path == "" ? folder : entry },
                    "List" => new() { Entries = [entry] },
                    "Open" when r.Path == entry.Name => new() { Handle = doc, Entry = entry },
                    "Read" when r.Handle == doc => new() { Data = sample.Skip((int)r.Offset).Take(r.Count).ToArray() },
                    "Close" when r.Handle == doc => new(),
                    _ => throw new IOException()
                }), publish.Token, async (source, protocol, ct) =>
                {
                    if (source != network.Id) throw new IOException();
                    if (protocol == NetworkServiceProtocol.Tcp) Interlocked.Increment(ref tcpOpens);
                    var socket = protocol == NetworkServiceProtocol.Tcp ? new Socket(SocketType.Stream, ProtocolType.Tcp) :
                        new Socket(SocketType.Dgram, ProtocolType.Udp);
                    await socket.ConnectAsync(address, ct);
                    return socket;
                }, async (source, pixels, pages, ct) =>
                {
                    if (source != printer.Id || pages.Single() != new RasterPage(2, 2, 300, 300)) throw new IOException();
                    byte[] data = new byte[16];
                    await pixels.ReadExactlyAsync(data, ct);
                    printed.SetResult(data);
                });
            try
            {
                do
                {
                    if (publisher.IsCompleted) await publisher;
                    await Task.Delay(80, token);
                    await phone.RefreshAsync(id, token);
                } while (!phone.Catalogs[id].Services.Any(s => s.Id == networkId));
                var services = phone.Catalogs[id].Services;
                check(services.Single(s => s.Id == networkId).Port == serverListener.Port && serverListener.Port != network.Port,
                    "A published service advertises the server listener port to clients");
                check(services.Single(s => s.Name == plainNetwork.Name).Port == plainNetwork.Port,
                    "A published service without a server listener advertises its original port");
                async Task<RpcResponse> Call(RpcRequest r) => (await sender.CallAsync(r, token: token)).Response;
                var roots = await Call(new() { Operation = "List", Path = "/" });
                check(roots.Entries!.Any(e => e.Name == files.Name) && roots.Entries!.All(e => e.Name != "Lab Drop"),
                    "Only published files appear on a drive");
                var list = await Call(new() { Operation = "List", Path = files.Name });
                check(list.Entries!.Single().Name == entry.Name, "Published folder enumeration");
                string path = files.Name + "/" + entry.Name;
                var open = await Call(new() { Operation = "Open", Path = path, Access = AccessMask.GenericRead });
                var read = await Call(new() { Operation = "Read", Handle = open.Handle, Count = 32, Offset = 2 });
                check(read.Data!.SequenceEqual(sample.Skip(2)), "Seek and read through an enrollment-bound proxy handle");
                await Call(new() { Operation = "Close", Handle = open.Handle });
                try
                {
                    var write = await Call(new() { Operation = "Open", Path = path, Access = AccessMask.GenericWrite });
                    check(write.Error == "AccessDenied", "Read-only cap on client-hosted files");
                }
                catch (RemoteException ex) when (ex.Code == "AccessDenied") { check(true, "Read-only cap on client-hosted files"); }

                await CheckFileRootsAsync(phone, id, peer, entry.Name, sample, check, token);
                var local = AvailableEndpoint(serverListener.Port);
                using var relay = new PortRelay(phone, new(id, networkId, network.Name, network.Protocol, local.Port), _ => { });
                relay.Start();
                CheckServerBindings(check);
                Interlocked.Exchange(ref refuseNextHandshake, 1);
                await CheckEchoAsync(serverListener, "server loopback listener", listener, datagrams, check, token);
                check(refuseNextHandshake == 0 && tcpOpens == 1,
                    "A reset publisher handshake is retried before opening the target exactly once");
                await CheckEchoAsync(local, "client listener", listener, datagrams, check, token);
                await CheckHttpAsync(serverListener, "server loopback listener", listener, check, token);
                await CheckHttpAsync(local, "client listener", listener, check, token);
                var (socket, wire) = await phone.For(id).AuxiliaryAsync(token);
                using (socket)
                using (wire)
                    await PrintUpload.SendRasterAsync(wire, PrinterProtocol.CreateRequest(printerId, [new(2, 2, 300, 300)]),
                        new MemoryStream(sample), () => { }, token);
                check((await printed.Task.WaitAsync(token)).SequenceEqual(sample), "Raster delivery to a simulated device printer");
            }
            finally
            {
                publish.Cancel();
                try { await publisher; } catch (OperationCanceledException) when (publish.IsCancellationRequested) { }
            }
            do
            {
                await Task.Delay(100, token);
                await phone.RefreshAsync(id, token);
            } while (phone.Catalogs[id].Services.Any(s => s.Id == networkId));
            var remaining = (await sender.CallAsync(new() { Operation = "List", Path = "/" }, token: token)).Response;
            check(remaining.Entries!.All(e => e.Name != files.Name) && phone.Catalogs[id].Failure == null &&
                phone.Catalogs[id].PublishedRoots.Length == 0 &&
                phone.Locations(phone.Find(id).Drive) is [{ Device: null }],
                "Withdrawn device shares disappear without affecting the server connection");
            await CheckOfflineListenerAsync(check, token);
        }
        finally { peer.Disconnect(other); }
    }

    private async Task CheckPublisherBindingAsync(DirectoryClient consumer, Guid id, DirectoryClient owner, Guid other,
        Action<bool, string> check, CancellationToken token)
    {
        static RpcRequest Announce(PublishedShare item, Guid ticket = default) => new()
        {
            Operation = "OpenPublisher", RequestId = 1, PublisherVersion = 1, Handle = ticket,
            Data = Wire.Encode(new[] { item })
        };
        var (socket, wire) = await owner.For(other).AuxiliaryAsync(token);
        using var client = socket;
        using var publisher = wire;
        await publisher.SendAsync(Announce(privateFiles), token);
        var ticket = (await publisher.ReceiveAsync<RpcResponse>(token)).Handle;
        check(ticket != Guid.Empty, "New publisher can negotiate resumption");
        var rpc = consumer.For(id).Rpc;
        var ping = await rpc.CallAsync(new() { Operation = "Ping" }, token: token);
        var services = await rpc.CallAsync(new() { Operation = "ListNetworkServices" }, token: token);
        check(ping.Response.PublishedRoots is not { Length: > 0 } && services.Response.PublishedRoots is not { Length: > 0 },
            "A publisher with only unassigned folders is omitted from both discovery responses");
        try
        {
            await rpc.CallAsync(new() { Operation = "List", Path = "/", FileRoot = owner.Current.Fingerprint }, token: token);
            throw new InvalidOperationException("An unassigned publisher root was visible.");
        }
        catch (RemoteException ex) when (ex.Code == "NotFound")
        { check(true, "Knowing the full fingerprint does not reveal an unassigned publisher root"); }
        async Task<string?> Probe(DirectoryClient from, Guid site, PublishedShare source)
        {
            var (connection, transport) = await from.For(site).AuxiliaryAsync(token);
            using (connection)
            using (transport)
            {
                await transport.SendAsync(Announce(source, ticket), token);
                return (await transport.ReceiveAsync<RpcResponse>(token)).Error;
            }
        }
        check(await Probe(consumer, id, privateFiles) == "PublisherExpired", "A different enrolled device cannot resume a publication");
        check(await Probe(owner, other, files) == "PublisherExpired",
            "A different catalog cannot inherit the previous publication’s handles");
        check(await Probe(owner, other, privateFiles) == "ServerBusy", "A second connection cannot displace a live publication using its ticket");
    }

    private static async Task CheckBatchAsync(IRemoteConnection sender, IRemoteConnection target, DropPeer recipient,
        Action<bool, string> check, CancellationToken token)
    {
        byte[][] originals = [RandomNumberGenerator.GetBytes(7 * PeerProtocol.Chunk + 3), [4, 5], [],
            RandomNumberGenerator.GetBytes(5 * PeerProtocol.Chunk + 7)];
        async Task<bool> Send(int index)
        {
            using var input = new MemoryStream(originals[index]);
            try
            {
                await PeerClient.SendAsync(sender, recipient, $"item-{index}.bin", input.Length, input, token);
                return true;
            }
            catch (RemoteException e) when (index == 1 && e.Code == "DropExpired" && input.Position == 0) { return false; }
        }
        var tasks = Enumerable.Range(0, originals.Length).Select(Send).ToArray();
        DropOffer[] incoming;
        while ((incoming = (await PeerClient.PollAsync(target, true, token)).Incoming).Length < originals.Length)
        {
            foreach (var failed in tasks.Where(t => t.IsFaulted)) await failed;
            await Task.Delay(20, token);
        }
        check(incoming.Select(i => i.Id).Distinct().Count() == originals.Length, "Concurrent offers have unique transfer IDs");
        await Task.WhenAll(Enumerable.Range(0, originals.Length).Select(async i =>
        {
            var offer = incoming.Single(o => o.FileName == $"item-{i}.bin");
            if (i == 1) { await PeerClient.DeclineAsync(target, offer.Id, token); return; }
            using var output = new MemoryStream();
            await PeerClient.ReceiveAsync(target, offer, output, token);
            if (!output.ToArray().SequenceEqual(originals[i])) throw new IOException("Mismatched concurrent transfer.");
        }));
        check((await Task.WhenAll(tasks)).SequenceEqual([true, false, true, true]) &&
            (await PeerClient.PollAsync(target, true, token)).Incoming.Length == 0,
            "Declining one item leaves all concurrent files intact, including an empty file");
    }
}
