using System.Net;
using System.Net.Sockets;
using BijouShare.Shared;

namespace BijouShare.Server;

internal static class NetworkRelaySelfTests
{
    internal static async Task RunAsync(ServerOptions options, StateStore store, Device device, byte[] privateKey,
        HybridKem kem, Action<bool, string> check, CancellationToken token)
    {
        using var target = new TcpListener(IPAddress.Loopback, 0);
        target.Start();
        var port = ((IPEndPoint)target.LocalEndpoint).Port;
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
        var share = new NetworkServiceShare(Guid.NewGuid(), "Fixture service", "127.0.0.1", port, NetworkServiceProtocol.Both, true, Compression: true);
        var rule = new AccessRule(Guid.NewGuid(), device.GroupIds[0], share.Id, "", Permission.None, Permission.None, false)
            { NetworkAllow = NetworkServiceAccess.Both };
        store.Update(s => { s.NetworkServices.Add(share); s.Rules.Add(rule); return true; });

        async Task<SecureTransport> Connect() {
            var client = new TcpClient();
            try { return await AuthenticatedClient.ConnectAsync(client, "127.0.0.1", options.Port, device.PublicIdentity,
                privateKey, kem, store.ServerId, token); }
            catch { client.Dispose(); throw; }
        }
        async Task<RpcResponse> Open(SecureTransport encrypted, NetworkServiceProtocol protocol)
        {
            await encrypted.SendAsync(new RpcRequest { Operation = "OpenNetworkService", RequestId = 1,
                Handle = share.Id, NetworkProtocol = protocol }, token);
            return await encrypted.ReceiveAsync<RpcResponse>(token);
        }
        void ChangeAccess(NetworkServiceAccess access) => store.Update(s =>
        {
            var index = s.Rules.FindIndex(r => r.Id == rule.Id);
            return s.Rules[index] = rule with { NetworkAllow = access };
        });
        async Task<bool> Closed(SecureTransport encrypted)
        {
            try { await encrypted.ReceiveAsync<RelayFrame>(token); return false; }
            catch (IOException) { return true; }
        }

        using (var encrypted = await Connect())
        using (var rpc = new RpcClientSession(encrypted))
        {
            var catalog = await rpc.CallAsync(new() { Operation = "ListNetworkServices" }, token);
            var files = await rpc.CallAsync(new() { Operation = "List" }, token);
            check(catalog.NetworkServices?.Any(n => n.Id == share.Id && n.Access == NetworkServiceAccess.Both && n.Port == port) == true
                && files.Entries!.All(n => n.Name != share.Name), "Authenticated service discovery is separate from the mounted file namespace");
        }
        await PrinterTransportSelfTests.CheckRoutingAsync(store, device, Connect, check, token);
        // Exercise a real v7 replacement leg. Arrange for acknowledgements to
        // be missing on both sides, then resume without duplicating any bytes.
        async Task<(SecureTransport Link, RpcResponse Reply)> Attach(NetworkServiceProtocol protocol,
            Guid ticket = default, long received = 0, bool waitForDetach = true)
        {
            for (int i = 0; ; i++)
            {
                var link = await Connect();
                try
                {
                    if (!link.SupportsRelayResume) throw new InvalidOperationException("Missing relay resume capability.");
                    await link.SendAsync(new RpcRequest { Operation = "OpenNetworkService", RequestId = 1, Handle = share.Id,
                        AcceptCompression = link.SupportsCompression,
                        NetworkProtocol = protocol, RelayVersion = RelayChannel.Version, RelayTicket = ticket, RelayReceived = received }, token);
                    var reply = await link.ReceiveAsync<RpcResponse>(token);
                    link.CompressRelay = reply.Compression;
                    if (reply.Error != "NetworkServiceBusy" || !waitForDetach || i >= 10) return (link, reply);
                }
                catch { link.Dispose(); throw; }
                link.Dispose();
                await Task.Delay(20, token);
            }
        }

        async Task CheckResumeAsync()
        {
            var (first, opened) = await Attach(NetworkServiceProtocol.Tcp);
            check(first.CompressRelay, "A network service opts in to compression on the authenticated attachment");
            using var initial = first;
            using var targetSocket = await target.AcceptTcpClientAsync(token);
            var stream = targetSocket.GetStream();
            var ticket = opened.RelayTicket;
            check(ticket != Guid.Empty && opened.RelayVersion == RelayChannel.Version && opened.RelayReceived == 0,
                "A resumable TCP relay issues a fresh ticket with no prior deliveries");
            var (racing, conflict) = await Attach(NetworkServiceProtocol.Tcp, ticket, waitForDetach: false);
            using (racing) check(conflict.Error == "NetworkServiceBusy", "Concurrent relay attachment cannot take over an active socket");
            await first.SendAsync(new RelayRecord(RelayKind.Data, 1, new byte[] { 21 }), token);
            var input = new byte[1];
            await stream.ReadExactlyAsync(input, token);
            await stream.WriteAsync(new byte[] { 31 }, token);
            using (var frame = await first.ReceiveAsync<RelayRecord>(token))
                check(frame is { Kind: RelayKind.Data, Number: 1 } && frame.Data.Span.SequenceEqual(new byte[] { 31 }) && input[0] == 21,
                    "Both directions deliver independently before retirement");
            first.Dispose();
            var (wrong, denied) = await Attach(NetworkServiceProtocol.Udp, ticket);
            using (wrong) check(denied.Error == "NetworkServiceExpired", "A TCP ticket cannot be rebound to a UDP target");
            var (second, resumed) = await Attach(NetworkServiceProtocol.Tcp, ticket);
            using var replacement = second;
            check(resumed.RelayReceived == 1 && resumed.RelayTicket == ticket && !target.Pending(),
                "An encrypted replacement keeps the original target and reports committed application writes");
            using (var replay = await second.ReceiveAsync<RelayRecord>(token))
                check(replay.Number == 1 && replay.Data.Span.SequenceEqual(new byte[] { 31 }),
                    "Uncommitted TCP data is available again on the fresh encrypted transport");
            second.Dispose();
            var (third, last) = await Attach(NetworkServiceProtocol.Tcp, ticket, 1);
            using var final = third;
            await third.SendAsync(new RelayRecord(RelayKind.Fin, 2, default), token);
            check(last.Error == null && await stream.ReadAsync(input, token) == 0, "Resumed TCP sends FIN after exactly the committed bytes");
            using (var ack = await third.ReceiveAsync<RelayRecord>(token))
                check(ack is { Kind: RelayKind.Ack, Number: 2 }, "Resume suppresses previously delivered data and acknowledges half-close");
            await stream.WriteAsync(new byte[] { 68 }, token);
            using (var after = await third.ReceiveAsync<RelayRecord>(token))
                check(after.Number == 2 && after.Data.Span.SequenceEqual(new byte[] { 68 }), "The return stream continues after half-close");
            targetSocket.Client.Shutdown(SocketShutdown.Send);
            using (var end = await third.ReceiveAsync<RelayRecord>(token))
                check(end is { Kind: RelayKind.Fin, Number: 3 }, "Only a numbered FIN completes the return direction");
            await third.SendAsync(new RelayRecord(RelayKind.Ack, 3, default), token);
        }

        await CheckResumeAsync();
        var (udpFirst, udpOpen) = await Attach(NetworkServiceProtocol.Udp);
        using (udpFirst)
        {
            await udpFirst.SendAsync(new RelayRecord(RelayKind.Data, 0, default), token);
            var before = await udp.ReceiveAsync(token);
            udpFirst.Dispose();
            var (udpSecond, udpResume) = await Attach(NetworkServiceProtocol.Udp, udpOpen.RelayTicket);
            using (udpSecond)
            {
                await udpSecond.SendAsync(new RelayRecord(RelayKind.Data, 0, new byte[] { 17 }), token);
                var after = await udp.ReceiveAsync(token);
                check(udpResume.RelayTicket == udpOpen.RelayTicket && before.RemoteEndPoint.Equals(after.RemoteEndPoint) &&
                    before.Buffer.Length == 0 && after.Buffer is [17], "UDP renewal preserves the target-facing source port without replaying datagrams");
                var largest = new byte[RelayFrame.MaxDatagramPayload];
                largest.AsSpan().Fill(0x6d);
                bool exact = true;
                foreach (byte[] payload in new byte[][] { largest, [], [4, 7], largest })
                {
                    await udp.SendAsync(payload, after.RemoteEndPoint, token);
                    using var reply = await udpSecond.ReceiveAsync<RelayRecord>(token);
                    exact &= reply is { Kind: RelayKind.Data, Number: 0 } && reply.Data.Span.SequenceEqual(payload);
                }
                check(exact, "A reused UDP reply buffer forwards maximum, empty and short packets without stale bytes");
            }
        }
        var (bad, badOpen) = await Attach(NetworkServiceProtocol.Tcp);
        using (bad)
        using (var extra = await target.AcceptTcpClientAsync(token))
        {
            bad.Dispose();
            var (forged, result) = await Attach(NetworkServiceProtocol.Tcp, badOpen.RelayTicket, 1);
            using (forged) check(result.Error == "InvalidParameter", "A resume cannot acknowledge TCP data that was never sent");
        }
        var (abandoned, revoked) = await Attach(NetworkServiceProtocol.Tcp);
        using (abandoned)
        using (var extra = await target.AcceptTcpClientAsync(token))
        {
            abandoned.Dispose();
            ChangeAccess(NetworkServiceAccess.Receive);
            var (attempt, result) = await Attach(NetworkServiceProtocol.Tcp, revoked.RelayTicket);
            using (attempt) check(result.Error is "AccessDenied" or "NetworkServiceExpired",
                "A detached relay cannot bypass a reduction in permissions");
            ChangeAccess(NetworkServiceAccess.Both);
        }

        using (var encrypted = await Connect())
        {
            check((await Open(encrypted, NetworkServiceProtocol.Tcp)).NetworkAccess == NetworkServiceAccess.Both,
                "Opening a dedicated encrypted TCP relay negotiates the effective directions");
            using var peer = await target.AcceptTcpClientAsync(token);
            var stream = peer.GetStream();
            await encrypted.SendAsync(new RelayFrame([1, 2]), token);
            await encrypted.SendAsync(new RelayFrame([3, 4, 5]), token);
            await encrypted.SendAsync(new RelayFrame([], true), token);
            var bytes = new byte[5];
            await stream.ReadExactlyAsync(bytes, token);
            check(bytes.SequenceEqual(new byte[] { 1, 2, 3, 4, 5 }) && await stream.ReadAsync(new byte[1], token) == 0,
                "TCP preserves stream order and propagates a client half-close to the service");
            await stream.WriteAsync(new byte[] { 8 }, token);
            peer.Client.Shutdown(SocketShutdown.Send);
            check((await encrypted.ReceiveAsync<RelayFrame>(token)) is { Data: [8], End: false } &&
                (await encrypted.ReceiveAsync<RelayFrame>(token)).End, "TCP forwards the service response after client EOF and signals its final EOF");
        }
        using (var a = await Connect())
        using (var b = await Connect())
        {
            await Open(a, NetworkServiceProtocol.Udp);
            await Open(b, NetworkServiceProtocol.Udp);
            await a.SendAsync(new RelayFrame([]), token);
            var empty = await udp.ReceiveAsync(token);
            await b.SendAsync(new RelayFrame([4, 5]), token);
            var other = await udp.ReceiveAsync(token);
            await udp.SendAsync(other.Buffer, other.RemoteEndPoint, token);
            await udp.SendAsync(empty.Buffer, empty.RemoteEndPoint, token);
            check(!empty.RemoteEndPoint.Equals(other.RemoteEndPoint) && (await a.ReceiveAsync<RelayFrame>(token)) is { Data.Length: 0, End: false } &&
                (await b.ReceiveAsync<RelayFrame>(token)) is { Data: [4, 5], End: false },
                "UDP preserves empty datagrams, message boundaries, and independent client peer associations");
            ChangeAccess(NetworkServiceAccess.Receive);
            check(await Closed(a) && await Closed(b), "Reducing permissions closes even idle network service associations");
        }
        using (var encrypted = await Connect())
        {
            check((await Open(encrypted, NetworkServiceProtocol.Tcp)).NetworkAccess == NetworkServiceAccess.Receive,
                "A new connection reflects the current receive-only rule");
            using var peer = await target.AcceptTcpClientAsync(token);
            await peer.GetStream().WriteAsync(new byte[] { 7 }, token);
            check((await encrypted.ReceiveAsync<RelayFrame>(token)).Data is [7], "Receive-only access forwards service responses");
            await encrypted.SendAsync(new RelayFrame([99]), token);
            var closed = await Closed(encrypted);
            bool noData;
            try { noData = await peer.GetStream().ReadAsync(new byte[1], token) == 0; }
            catch (IOException e) when (e.InnerException is SocketException { SocketErrorCode: SocketError.ConnectionReset })
            { noData = true; }
            check(closed && noData, "A receive-only device cannot send a payload even if it bypasses the client listener");
        }
        ChangeAccess(NetworkServiceAccess.Send);
        using (var encrypted = await Connect())
        {
            await Open(encrypted, NetworkServiceProtocol.Tcp);
            using var peer = await target.AcceptTcpClientAsync(token);
            await peer.GetStream().WriteAsync(new byte[] { 99 }, token);
            check((await encrypted.ReceiveAsync<RelayFrame>(token)) is { End: true, Data.Length: 0 },
                "Send-only permission closes the return stream without forwarding a byte");
            await encrypted.SendAsync(new RelayFrame([17]), token);
            var value = new byte[1];
            await peer.GetStream().ReadExactlyAsync(value, token);
            check(value[0] == 17, "A send-only device can still deliver payloads after the return stream closes");
        }
        store.Update(s =>
        {
            s.NetworkServices.Remove(share);
            s.Rules.RemoveAll(r => r.Id == rule.Id);
            return true;
        });
        using (var encrypted = await Connect())
            check((await Open(encrypted, NetworkServiceProtocol.Tcp)).Error == "AccessDenied",
                "A deleted network service cannot be opened by a previously authorized device");
    }
}
