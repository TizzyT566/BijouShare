using BijouShare.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace BijouShare.Server;

internal static class PeerSelfTests
{
    internal static void Run(string root, Action<bool, string> check)
    {
        var (store, _, sender, _, _) = ServerSelfTests.CreateFixture(Path.Combine(root, "peer-shares"));
        using var audit = new AuditLog(store, NullLogger<AuditLog>.Instance);
        long now = 0;
        var relay = new DataDrops(store, audit, () => now);

        Device Enroll(Guid[] groups)
        {
            using var key = KeyAgreement.NewKey();
            var registration = TestRegistration.Create(sender.Name, Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()));
            return store.Enroll(registration, groups);
        }

        var receiver = Enroll(sender.GroupIds);
        var stranger = Enroll([]);
        var deviceRoot = new PublishedFileRoot("José’s work PC", sender.PublicIdentity);
        var suffix = "_" + sender.PublicIdentity[..8];
        check(deviceRoot.FolderName == deviceRoot.Name + suffix &&
            (deviceRoot with { Name = "CON.txt" }).FolderName == "_CON.txt" + suffix &&
            (deviceRoot with { Name = "Lab/PC:1\u202e" }).FolderName == "Lab-PC-1-" + suffix,
            "Publisher folder names keep ordinary Unicode and cannot introduce separators, reserved paths or bidi overrides");
        var outcomes = new OperationReceipts();
        var open = new RpcRequest { Operation = "Open", OutcomeId = 1, FileRoot = sender.PublicIdentity };
        var outcome = outcomes.Execute(open, store.Revision, () => new() { Handle = Guid.NewGuid() });
        var recover = open with { Operation = "GetOutcome" };
        check(outcomes.Execute(recover with { FileRoot = receiver.PublicIdentity }, store.Revision, () => throw new Exception()).Error == "InvalidParameter" &&
            outcomes.Execute(recover, store.Revision, () => throw new Exception()) == outcome,
            "An operation receipt cannot cross file roots");
        var drop = new PeerShare(Guid.NewGuid(), "Team drop", true);
        var grant = new AccessRule(Guid.NewGuid(), sender.GroupIds.Single(), drop.Id, "", 0, 0, false) { DropAllow = true };
        var denyGroup = Guid.NewGuid();
        store.Update(s =>
        {
            s.PeerShares.Add(drop);
            s.Groups.Add(new(denyGroup, "Excluded"));
            s.Rules.Add(grant);
            s.Rules.Add(new(Guid.NewGuid(), denyGroup, StateStore.AllSharesId, "", 0, 0, false) { DropDeny = true });
            return true;
        });

        DropState Poll(Device device, bool receiving = false) =>
            Wire.Decode<DropState>(relay.Execute(device, new() { Operation = "DropPoll", Directory = receiving }).Data!);
        var offer = new RpcRequest { Operation = "DropCreate", Handle = drop.Id,
            Destination = receiver.PublicIdentity, Path = "photo.png", Length = 3 };
        Guid Create(long size = 3) => relay.Execute(sender, offer with { Length = size }).Handle;
        static RpcRequest Request(string operation, Guid id) => new() { Operation = operation, Handle = id };
        void Reject<T>(Device device, RpcRequest request, string reason, string? code = null) where T : Exception
        {
            try { relay.Execute(device, request); }
            catch (T ex) when (code == null || ex is RemoteException e && e.Code == code)
            {
                check(true, "Data Drop rejects " + reason);
                return;
            }
            throw new InvalidOperationException("Data Drop accepted " + reason);
        }

        Poll(receiver);
        check(Poll(sender).Peers.Length == 0, "Data Drop receiving starts off");
        Reject<UnauthorizedAccessException>(sender, offer, "offers before the recipient enables receiving");
        Poll(stranger, true);
        Poll(receiver, true);
        check(Poll(sender).Peers is [var peer] && peer.Fingerprint == receiver.PublicIdentity && peer.DropId == drop.Id &&
            Poll(stranger, true).Peers.Length == 0 && Poll(receiver, true).Peers.Length == 0,
            "Data Drop discovery includes only other receivers with shared membership, even with identical names");
        Reject<UnauthorizedAccessException>(stranger, offer, "a sender outside the group");
        Reject<UnauthorizedAccessException>(receiver, offer, "offers to the sender's own fingerprint");
        Reject<ArgumentException>(sender, offer with { Path = "../escape" }, "path traversal");
        Reject<ArgumentException>(sender, offer with { Path = "photo.png:stream" }, "alternate streams");
        Reject<ArgumentException>(sender, offer with { Length = PeerProtocol.MaxFileSize + 1 }, "oversized offers");

        var id = Create();
        var put = Request("DropPut", id) with { Data = [1, 2, 3] };
        var read = Request("DropRead", id);
        var accept = Request("DropAccept", id);
        var wait = Request("DropWait", id);
        var finish = Request("DropFinish", id);
        check(Poll(receiver, true).Incoming is [var incoming] && incoming.Id == id &&
            incoming.Sender.Fingerprint == sender.PublicIdentity && incoming.FileName == offer.Path &&
            relay.Execute(sender, wait).More, "Data Drop waits for the recipient to accept the identified sender's offer");
        Reject<UnauthorizedAccessException>(sender, put, "bytes before acceptance");
        Reject<UnauthorizedAccessException>(sender, accept, "the sender accepting its own offer");
        Reject<UnauthorizedAccessException>(stranger, Request("DropCancel", id), "third-party cancellation");
        check(relay.Execute(receiver, accept).Length == offer.Length && !relay.Execute(sender, wait).More &&
            relay.Execute(receiver, read).More, "Data Drop acceptance permits the sender to start streaming");
        Reject<UnauthorizedAccessException>(receiver, accept, "duplicate acceptance");
        Reject<ArgumentException>(sender, put with { Data = [] }, "empty blocks");
        Reject<ArgumentException>(sender, put with { Data = new byte[PeerProtocol.Chunk + 1] }, "oversized blocks");
        Reject<ArgumentException>(sender, put with { DataOffset = 2, BorrowedCount = 3 }, "invalid block bounds");
        Reject<UnauthorizedAccessException>(sender, put with { Offset = 1 }, "out-of-order blocks");
        Reject<UnauthorizedAccessException>(sender, put with { Data = [1, 2] }, "a truncated final block");
        Reject<UnauthorizedAccessException>(receiver, put, "recipient writing a block");
        relay.Execute(sender, put);
        Reject<UnauthorizedAccessException>(sender, put, "duplicate writes");
        Reject<UnauthorizedAccessException>(receiver, finish, "completion before consuming the queued bytes");
        Reject<UnauthorizedAccessException>(stranger, read, "third-party reads");
        Reject<UnauthorizedAccessException>(sender, read, "sender reading queued data");
        check(relay.Execute(receiver, read).Data is [1, 2, 3], "Data Drop delivers the exact bytes after invalid attempts");
        Reject<UnauthorizedAccessException>(receiver, read, "duplicate reads");
        relay.Execute(receiver, finish);
        check(relay.Execute(sender, wait).Existed, "Data Drop acknowledges completion to the sender");
        Reject<RemoteException>(sender, wait, "reusing a completed transfer", "DropExpired");

        var empty = Create(0);
        relay.Execute(receiver, accept with { Handle = empty });
        relay.Execute(receiver, finish with { Handle = empty });
        var confirm = wait with { Handle = empty, DropCommand = Guid.NewGuid() };
        relay.Execute(receiver, Request("DropCancel", empty));
        relay.Execute(sender, Request("DropCancel", empty));
        check(relay.Execute(sender, confirm).Existed, "A late cancellation cannot undo a completed zero-byte Data Drop");

        Guid Buffered()
        {
            var transfer = Create();
            relay.Execute(receiver, accept with { Handle = transfer });
            relay.Execute(sender, put with { Handle = transfer });
            return transfer;
        }

        var pending = Create();
        now += 25_000;
        check(Poll(sender).Peers.Length == 1 && relay.Execute(sender, wait with { Handle = pending }).More,
            "Data Drop presence and pending offers remain valid through the last millisecond");
        now++;
        check(Poll(sender).Peers.Length == 0, "Expired Data Drop presence disappears before the next periodic sweep");
        Reject<RemoteException>(sender, wait with { Handle = pending }, "waiting for an offline recipient", "DropExpired");
        Poll(receiver, true);
        var idle = Buffered();
        var lastProgress = now;
        var retry = confirm with { RecoveryAttempt = true };
        now = 60_000;
        check(relay.Execute(sender, retry).Existed, "Data Drop completion receipts last a full minute");
        now++;
        Reject<RemoteException>(sender, retry, "using a receipt after its deadline", "DropExpired");
        now = lastProgress + 120_000;
        check(!relay.Execute(sender, wait with { Handle = idle }).More,
            "Accepted transfers survive presence expiry through two minutes without progress");
        now++;
        Reject<RemoteException>(sender, wait with { Handle = idle }, "waiting beyond the idle deadline", "DropExpired");
        Poll(receiver, true);
        var stopped = Buffered();
        Poll(receiver);
        Reject<RemoteException>(sender, wait with { Handle = stopped }, "continuing after receiving is switched off", "DropExpired");
        Poll(receiver, true);
        var denied = Buffered();
        store.Update(s => s.Devices[s.Devices.FindIndex(d => d.Id == receiver.Id)] = receiver with
            { GroupIds = [.. receiver.GroupIds, StateStore.AdministratorGroupId, denyGroup] });
        check(Poll(sender).Peers.Length == 0, "Explicit Data Drop deny on All overrides both group and Administrator access");
        Reject<UnauthorizedAccessException>(receiver, read with { Handle = denied }, "reading buffered bytes after permission revocation");
        Reject<RemoteException>(sender, wait with { Handle = denied }, "resuming a revoked transfer", "DropExpired");
        store.Update(s => s.Devices[s.Devices.FindIndex(d => d.Id == receiver.Id)] = receiver);
        CheckPublisherAsync(store, audit, receiver, sender, check).GetAwaiter().GetResult();
        Poll(receiver, true);
        var blocked = Buffered();
        store.Update(s => s.Devices[s.Devices.FindIndex(d => d.Id == sender.Id)] = sender with { Enabled = false });
        Reject<UnauthorizedAccessException>(receiver, read with { Handle = blocked }, "reading buffered bytes after the sender is blocked");
    }

    private static async Task CheckPublisherAsync(StateStore store, AuditLog audit, Device owner, Device consumer,
        Action<bool, string> check)
    {
        var source = new PublishedShare(Guid.NewGuid(), "Folder", "File") { Directory = true };
        var tcp = new PublishedShare(Guid.NewGuid(), "Service", "Network") { Protocol = NetworkServiceProtocol.Tcp, Port = 9100 };
        var alternate = tcp with { Id = Guid.NewGuid(), Name = "Other service" };
        var share = new PeerShare(Guid.NewGuid(), "Documents", true, owner.Id, owner.EnrollmentId, source);
        var network = new PeerShare(Guid.NewGuid(), "Echo", true, owner.Id, owner.EnrollmentId, tcp, ListenerPort: 19100);
        var grant = new AccessRule(Guid.NewGuid(), consumer.GroupIds.Single(), network.Id, "", 0, 0, false)
            { NetworkAllow = NetworkServiceAccess.Both };
        store.Update(s =>
        {
            s.PeerShares.Add(share);
            s.PeerShares.Add(network);
            s.Rules.Add(new(Guid.NewGuid(), consumer.GroupIds.Single(), share.Id, "", Permission.FullControl, 0, true));
            s.Rules.Add(grant);
            return true;
        });
        using var files = new FileService(store, audit);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = deadline.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var outbound = new TcpClient();
        await outbound.ConnectAsync((IPEndPoint)listener.LocalEndpoint, token);
        using var inbound = await listener.AcceptTcpClientAsync(token);
        var secret = RandomNumberGenerator.GetBytes(72);
        using var server = new SecureTransport(inbound.GetStream(), secret, true, true);
        using var client = new SecureTransport(outbound.GetStream(), secret, false, true);
        CryptographicOperations.ZeroMemory(secret);
        Task PublishAsync() => store.Publishers.ServeAsync(store, owner, server, new()
        {
            Operation = "OpenPublisher", RequestId = 1, PublisherVersion = 1, Data = Wire.Encode(new[] { source, tcp, alternate })
        }, token);
        var serving = PublishAsync();

        async Task<long> ExpectAsync(string operation, Guid handle = default)
        {
            var reply = await client.ReceiveAsync<RpcResponse>(token);
            var call = Wire.Decode<PublisherCall>(reply.Data ?? throw new InvalidDataException());
            if (call.Id != source.Id || call.Request.Operation != operation || call.Request.Path != "example.txt" ||
                call.Request.Handle != handle) throw new InvalidDataException($"Expected {operation} on the original handle.");
            return call.Request.RequestId;
        }
        try
        {
            var ready = await client.ReceiveAsync<RpcResponse>(token);
            foreach (var retire in new[] { false, true })
            {
                var material = RandomNumberGenerator.GetBytes(72);
                using var transport = new SecureTransport(Stream.Null, material, true);
                CryptographicOperations.ZeroMemory(material);
                var open = Task.Run(() => files.Execute(Guid.NewGuid(), consumer.Id, new()
                {
                    Operation = "Open", FileRoot = owner.PublicIdentity, Path = "/Documents/example.txt",
                    Access = AccessMask.ReadData
                }, consumer, null, transport: transport), token);
                var now = DateTime.UtcNow;
                await client.SendAsync(new RpcResponse
                {
                    RequestId = await ExpectAsync("Stat"),
                    Entry = new("example.txt", FileAttributes.Normal, 3, now, now, now, Permission.None)
                }, token);
                var sequence = await ExpectAsync("Open");
                if (retire) transport.Retire("Superseded");
                else store.Update(s => s.InviteOnly = !s.InviteOnly);
                var originalHandle = Guid.NewGuid();
                await client.SendAsync(new RpcResponse { RequestId = sequence, Handle = originalHandle }, token);
                try
                {
                    await open.WaitAsync(token);
                    throw new InvalidOperationException("A stale publisher open was accepted.");
                }
                catch (Exception e) when (retire ? e is SessionExpiredException : e is UnauthorizedAccessException) { }
                var close = await ExpectAsync("Close", originalHandle);
                await client.SendAsync(new RpcResponse { RequestId = close }, token);
                check(close > sequence, retire ? "A retired consumer session releases its in-flight publisher open" :
                    "A policy change releases the exact handle returned by the original publisher");
            }
            var publisher = store.Publishers.Find(share) ?? throw new InvalidOperationException("Publisher went offline.");
            using var cutoff = CancellationTokenSource.CreateLinkedTokenSource(token);
            var canceled = publisher.CallAsync(source.Id, new() { Operation = "Open", Path = "example.txt" }, cutoff.Token);
            var abandoned = await ExpectAsync("Open");
            cutoff.Cancel();
            var lateHandle = Guid.NewGuid();
            await client.SendAsync(new RpcResponse { RequestId = abandoned, Handle = lateHandle }, token);
            try
            {
                await canceled.WaitAsync(token);
                throw new InvalidOperationException("A cancelled Open returned an unowned handle.");
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
            var released = await ExpectAsync("Close", lateHandle);
            await client.SendAsync(new RpcResponse { RequestId = released }, token);
            check(released > abandoned, "A late Open reply after cancellation releases its exact publisher handle");

            PublisherHub.RoutePolicy Warm(Device? device)
            {
                var current = store.Publishers.Find(network) ?? throw new InvalidOperationException("Missing TCP publisher.");
                var policy = new PublisherHub.RoutePolicy(store, current, network, NetworkServiceProtocol.Tcp,
                    device, NetworkServiceAccess.Both);
                policy.Demand();
                policy.Demand();
                return policy;
            }
            static bool Denied(PublisherHub.RoutePolicy policy)
            {
                try { policy.Demand(); return false; }
                catch (UnauthorizedAccessException) { return true; }
            }

            var remote = Warm(consumer);
            var local = Warm(null);
            store.Update(s => s.Rules[s.Rules.FindIndex(r => r.Id == grant.Id)] = grant with
                { NetworkAllow = NetworkServiceAccess.Receive, NetworkDeny = NetworkServiceAccess.Send });
            check(Denied(remote), "A new send deny immediately revokes an established two-way TCP grant");
            local.Demand(); // Server-local access is independent of the consumer's groups.
            store.Update(s => s.Rules[s.Rules.FindIndex(r => r.Id == grant.Id)] = grant);
            remote = Warm(consumer);
            local.Demand();
            // Both sources are online under the same publisher, protocol and port.
            store.Update(s => s.PeerShares[s.PeerShares.FindIndex(p => p.Id == network.Id)] = network with { Source = alternate });
            check(Denied(remote) && Denied(local), "Changing the published source invalidates both TCP routes on the next check");
            store.Update(s => s.PeerShares[s.PeerShares.FindIndex(p => p.Id == network.Id)] = network);
            remote = Warm(consumer);
            local = Warm(null);
            var revision = store.Revision;
            await client.SendAsync(new RpcResponse { Handle = ready.Handle, Error = "PublisherClosed" }, token);
            await serving.WaitAsync(token);
            // Publish the identical catalog again without editing server configuration.
            serving = PublishAsync();
            var replacement = await client.ReceiveAsync<RpcResponse>(token);
            check(store.Revision == revision && store.Publishers.Find(network) is { } fresh && fresh != publisher &&
                Denied(remote) && Denied(local), "A replacement publisher cannot inherit either cached TCP grant at the same revision");
            Warm(consumer);
            Warm(null);
            await client.SendAsync(new RpcResponse { Handle = replacement.Handle, Error = "PublisherClosed" }, token);
            await serving.WaitAsync(token);
        }
        finally
        {
            await deadline.CancelAsync();
            await serving.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }
}
