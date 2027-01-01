using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BijouShare.Client;
using BijouShare.Shared;

internal sealed partial class PeerChecks
{
    // Run separately so the short policy never affects unrelated protocol checks.
    // dotnet AndroidProtocol.dll <path-to-BijouShare.Server.exe> --publisher-renewal[=5..60]
    internal async Task CheckRenewalAsync(DirectoryClient phone, Guid id, DirectoryClient peer, WadUri server,
        int renewalAge, Action<bool, string> check, CancellationToken stop)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(stop);
        limit.CancelAfter(TimeSpan.FromSeconds(Math.Min(renewalAge * 2, 90) + 20));
        var token = limit.Token;
        var drive = Guid.NewGuid();
        peer.SaveDrive(drive, "Publishing drive");
        var other = peer.Connect(drive, server);
        var consumer = phone.For(id).Rpc;
        var source = peer.For(other);
        var fingerprint = peer.Current.Fingerprint;
        var sessions = new ConcurrentDictionary<Guid, int>();
        var sample = RandomNumberGenerator.GetBytes(256);
        using var input = new MemoryStream(sample, writable: false);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int targetConnections = 0, publisherReady = 0;
        var file = Guid.NewGuid();
        var now = DateTime.UtcNow;
        var entry = new RemoteEntry("sample.bin", FileAttributes.Normal, sample.Length, now, now, now, Permission.None);
        var opens = 0;
        var closed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        async Task<(TcpClient, SecureTransport)> Connect(CancellationToken cancel)
        {
            var connection = await source.AuxiliaryAsync(cancel);
            var offer = connection.Transport.Offer;
            sessions.TryAdd(offer.Id, offer.Policy.MaxAgeSeconds);
            return connection;
        }

        async Task<Socket> ConnectTarget(Guid publication, NetworkServiceProtocol protocol, CancellationToken cancel)
        {
            if (publication != network.Id || protocol != NetworkServiceProtocol.Tcp)
                throw new IOException("Unexpected network attachment.");
            Interlocked.Increment(ref targetConnections);
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(listener.LocalEndpoint, cancel);
                return socket;
            }
            catch { socket.Dispose(); throw; }
        }

        async Task ExchangeAsync(NetworkStream from, NetworkStream to, int length)
        {
            var bytes = RandomNumberGenerator.GetBytes(length);
            var received = new byte[bytes.Length];
            await from.WriteAsync(bytes, token);
            await to.ReadExactlyAsync(received, token);
            if (!bytes.SequenceEqual(received)) throw new IOException("TCP relay lost, repeated or reordered data.");
        }

        Task<RpcResponse> Serve(Guid publication, RpcRequest request, CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();
            if (publication != files.Id || request.Path != entry.Name) throw new IOException("Unexpected publisher path.");
            if (request.Operation == "Open") Interlocked.Increment(ref opens);
            if (request.Operation == "Close" && request.Handle == file) closed.TrySetResult();
            return Task.FromResult<RpcResponse>(request.Operation switch
            {
                "Stat" => new() { Entry = entry },
                "Open" => new() { Handle = file, Entry = entry },
                "Read" when request.Handle == file => new() { Data = sample.AsSpan((int)request.Offset, request.Count).ToArray() },
                "Close" when request.Handle == file => new(),
                _ => throw new IOException("Unknown publisher operation.")
            });
        }

        Task? publisher = null, delivery = null;
        var elapsed = Stopwatch.StartNew();
        try
        {
            // Both primary connections renew automatically while the publishing socket is active.
            await PeerClient.PollAsync(source.Rpc, true, token);
            var recipient = (await PeerClient.PollAsync(consumer, false, token)).Peers.Single();
            publisher = PeerClient.PublishAsync(Connect, [files, network], Serve, token, ConnectTarget,
                ready: () => Interlocked.Increment(ref publisherReady));
            while (true)
            {
                if (publisher.IsCompleted) await publisher;
                var ping = await consumer.CallAsync(new() { Operation = "Ping" }, token: token);
                if (ping.Response.PublishedRoots?.Any(root => root.Fingerprint == fingerprint) == true) break;
                await Task.Delay(50, token);
            }
            check(sessions.Values.Single() == renewalAge, $"Publisher uses the {renewalAge}-second test policy");
            var opened = await consumer.CallAsync(new()
            {
                Operation = "Open", FileRoot = fingerprint, Path = files.Name + "/" + entry.Name, Access = AccessMask.GenericRead
            }, token: token);
            check(opened.Response.Handle != Guid.Empty && opens == 1, "Consumer opens the published file once");
            var endpoint = AvailableEndpoint(serverListener.Port);
            using var relay = new PortRelay(phone, new(id, networkId, network.Name, NetworkServiceProtocol.Tcp, endpoint.Port),
                status => { if (status != endpoint.ToString()) Console.WriteLine($"TCP relay: {status}"); });
            relay.Start();
            using var consumerSocket = new TcpClient { NoDelay = true };
            await consumerSocket.ConnectAsync(endpoint.Address, endpoint.Port, token);
            using var targetSocket = await listener.AcceptTcpClientAsync(token);
            targetSocket.NoDelay = true;
            var local = consumerSocket.GetStream();
            var remote = targetSocket.GetStream();
            using var serverSocket = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
            await serverSocket.ConnectAsync(serverListener.Address, serverListener.Port, token);
            using var serverTarget = await listener.AcceptTcpClientAsync(token);
            serverTarget.NoDelay = true;
            var serverLocal = serverSocket.GetStream();
            var serverRemote = serverTarget.GetStream();
            delivery = PeerClient.SendAsync(consumer, recipient, entry.Name, input.Length, input, token);
            DropOffer? offer = null;
            int reads = 0;
            int[] sizes = [1, 8193, 65537, 253];
            do
            {
                if (publisher.IsCompleted)
                {
                    await publisher;
                    throw new IOException("Publisher exited during renewal.");
                }
                if (delivery.IsCompleted) await delivery;
                var inbox = await PeerClient.PollAsync(source.Rpc, true, token);
                var current = inbox.Incoming.SingleOrDefault();
                if (offer == null && current != null)
                {
                    check(sessions.Count == 1 && current.Size == sample.Length && current.FileName == entry.Name,
                        "The Data Drop offer is pending before the first publisher renewal");
                    offer = current;
                }
                if (offer != current || input.Position != 0) throw new IOException("Pending Data Drop changed before consent.");
                var offset = reads % 192;
                var reply = await consumer.CallAsync(new()
                {
                    Operation = "Read", FileRoot = fingerprint, Handle = opened.Response.Handle, Offset = offset, Count = 64
                }, opened.Generation, token);
                if (reply.Response.Data == null || !sample.AsSpan(offset, 64).SequenceEqual(reply.Response.Data))
                    throw new IOException("Wrong bytes returned through held publisher handle.");
                reads++;
                await Task.WhenAll(ExchangeAsync(local, remote, sizes[reads % sizes.Length]),
                    ExchangeAsync(remote, local, sizes[(reads + 2) % sizes.Length]),
                    ExchangeAsync(serverLocal, serverRemote, sizes[(reads + 1) % sizes.Length]),
                    ExchangeAsync(serverRemote, serverLocal, sizes[(reads + 3) % sizes.Length]));
                await Task.Delay(140, token);
            } while (sessions.Count < 3 || elapsed.Elapsed < TimeSpan.FromSeconds(Math.Min(renewalAge * 2, 90)));
            check(opens == 1 && !closed.Task.IsCompleted && reads > 2 && !publisher.IsCompleted && publisherReady >= 3,
                $"One publisher handle served {reads} reads across {sessions.Count} authenticated generations");
            check(targetConnections == 2 && !listener.Pending(),
                "Both client and server TCP listeners kept their original target sockets across two publisher renewals");
            if (offer == null) throw new IOException("Data Drop never reached the recipient.");
            using var output = new MemoryStream();
            await PeerClient.ReceiveAsync(source.Rpc, offer, output, token);
            await delivery;
            check(sample.SequenceEqual(output.ToArray()), "The pending Data Drop completes after two publisher renewals");
            await consumer.CallAsync(new() { Operation = "Close", FileRoot = fingerprint, Handle = opened.Response.Handle },
                opened.Generation, token);
            await closed.Task.WaitAsync(token);
            check(true, "Close releases the original device handle after renewal");
        }
        catch (Exception error)
        {
            throw new IOException($"Publisher renewal failed after {elapsed.Elapsed.TotalSeconds:F1}s. Distinct generations observed: {sessions.Count}.", error);
        }
        finally
        {
            await limit.CancelAsync();
            if (delivery != null) await delivery.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            if (publisher != null) await publisher.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            peer.Disconnect(other);
            phone.Disconnect(id);
        }
    }
}
