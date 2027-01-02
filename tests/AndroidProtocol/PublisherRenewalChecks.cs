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
        TcpClient? firstAttachment = null;

        async Task<(TcpClient, SecureTransport)> Connect(CancellationToken cancel)
        {
            var connection = await source.AuxiliaryAsync(cancel);
            if (Volatile.Read(ref publisherReady) == 1)
                Interlocked.CompareExchange(ref firstAttachment, connection.Item1, null);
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
            await Task.WhenAll(from.WriteAsync(bytes, token).AsTask(), to.ReadExactlyAsync(received, token).AsTask());
            if (!bytes.SequenceEqual(received)) throw new IOException("TCP relay lost, repeated or reordered data.");
        }

        async Task SendAndFinishAsync(NetworkStream outgoing, NetworkStream incoming, int length)
        {
            await ExchangeAsync(outgoing, incoming, length);
            outgoing.Socket.Shutdown(SocketShutdown.Send);
            if (await incoming.ReadAsync(new byte[1], token) != 0)
                throw new IOException("Unexpected bytes after TCP half-close.");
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
        using var publishing = CancellationTokenSource.CreateLinkedTokenSource(token);
        var elapsed = Stopwatch.StartNew();
        try
        {
            // Both primary connections renew automatically while the publishing socket is active.
            await PeerClient.PollAsync(source.Rpc, true, token);
            var recipient = (await PeerClient.PollAsync(consumer, false, token)).Peers.Single();
            publisher = PeerClient.PublishAsync(Connect, [files, network], Serve, publishing.Token, ConnectTarget,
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
            // Interrupt the publisher data transport while a larger transfer
            // is in flight. The small request in the other direction is still
            // below the ACK interval and must not be delivered twice.
            await Task.WhenAll(ExchangeAsync(local, remote, 101), ExchangeAsync(remote, local, 137));
            var burst = RandomNumberGenerator.GetBytes(24 * 1024 * 1024 + 1);
            var copy = new byte[burst.Length];
            var sending = remote.WriteAsync(burst, token);
            const int prefix = 1024 * 1024;
            await local.ReadExactlyAsync(copy.AsMemory(0, prefix), token);
            (firstAttachment ?? throw new IOException("Missing publisher data transport.")).Dispose();
            await local.ReadExactlyAsync(copy.AsMemory(prefix), token);
            await sending;
            if (!copy.AsSpan().SequenceEqual(burst)) throw new IOException("Interrupted TCP burst was corrupted.");
            await Task.WhenAll(ExchangeAsync(local, remote, 131073), ExchangeAsync(remote, local, 131079));
            check(targetConnections == 1 && !listener.Pending(),
                "An abrupt publisher transport loss recovers with no duplicated bytes or second target connection");
            using var serverSocket = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
            await serverSocket.ConnectAsync(serverListener.Address, serverListener.Port, token);
            using var serverTarget = await listener.AcceptTcpClientAsync(token);
            serverTarget.NoDelay = true;
            var serverLocal = serverSocket.GetStream();
            var serverRemote = serverTarget.GetStream();
            // Some protocols finish a request with FIN before the other side
            // generates a response. Hold both orientations across key changes.
            using var requestClient = new TcpClient(AddressFamily.InterNetwork);
            await requestClient.ConnectAsync(endpoint, token);
            using var requestTarget = await listener.AcceptTcpClientAsync(token);
            using var greetingClient = new TcpClient(AddressFamily.InterNetwork);
            await greetingClient.ConnectAsync(endpoint, token);
            using var greetingTarget = await listener.AcceptTcpClientAsync(token);
            var request = requestClient.GetStream();
            var response = requestTarget.GetStream();
            var greeting = greetingTarget.GetStream();
            var answer = greetingClient.GetStream();
            await Task.WhenAll(SendAndFinishAsync(request, response, 8193),
                SendAndFinishAsync(greeting, answer, 253));
            var generationsAtFin = sessions.Count;
            check(generationsAtFin == 1, "Both TCP half-closes reached their peers before renewal");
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
            await Task.WhenAll(SendAndFinishAsync(response, request, 512 * 1024 + 1),
                SendAndFinishAsync(answer, greeting, 512 * 1024 + 7));
            check(sessions.Count >= generationsAtFin + 2,
                "Half-closed TCP streams return complete replies and EOF in both directions after two publisher renewals");
            check(targetConnections == 4 && !listener.Pending(),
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

            // The consumer never sent FIN. Withdrawal must not signal a
            // successful upload to an application that uses EOF for framing.
            await ExchangeAsync(local, remote, 4097);
            await publishing.CancelAsync();
            var reset = false;
            try { if (await remote.ReadAsync(new byte[1], token) != 0) throw new InvalidDataException("Unexpected upload data."); }
            catch (IOException ex) when (ex.InnerException is SocketException
                { SocketErrorCode: SocketError.ConnectionReset or SocketError.ConnectionAborted }) { reset = true; }
            check(reset, "Withdrawing an incomplete TCP upload resets the target instead of reporting clean EOF");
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
