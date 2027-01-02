using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;

namespace BijouShare.Shared;

internal static class RpcSessionSelfTests
{
    public static async Task RunAsync(byte[] material, Action<bool, string> check)
    {
        await CheckDuplexRelayAsync(material, check);
        await CheckPausedReaderAsync(material, check);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using (var stream = new MemoryStream())
        using (var transport = new SecureTransport(stream, material, false))
        using (var session = new RpcClientSession(transport))
        {
            transport.RemoteServerId = new string('a', 64);
            try
            {
                await session.CallAsync(new() { Operation = "Stat", FileRoot = new string('b', 64), Path = "/Projects" }, deadline.Token);
                throw new InvalidOperationException("An older server received a publisher path.");
            }
            catch (RemoteException ex) when (ex.Code == "ServerUpgradeRequired")
            {
                check(stream.Length == 0 && !session.IsClosed, "A device path stays private when a server lacks file root support");
            }
            try
            {
                await session.CallAsync(new(), deadline.Token);
                throw new InvalidOperationException("Accepted a missing legacy response.");
            }
            catch (EndOfStreamException)
            {
                check(session.IsClosed, "A failed legacy RPC marks its session closed");
            }
        }

        var (clientStream, serverStream) = DuplexStream.Pair();
        using (clientStream)
        using (serverStream)
        using (var receiver = new SecureTransport(serverStream, material, true, true))
        using (var sender = new SecureTransport(clientStream, material, false, true))
        {
            var data = new byte[RelayFrame.MaxStreamPayload];
            await sender.SendAsync(new RelayFrame(data), deadline.Token);
            var basic = await receiver.ReceiveAsync<RelayFrame>(deadline.Token);
            check(sender.BytesEncrypted == data.Length + 2 && basic.Data.SequenceEqual(data), "Ordinary relay frames default to uncompressed");
            var baseline = sender.BytesEncrypted;
            receiver.CompressRelay = sender.CompressRelay = true;
            await sender.SendAsync(new RelayFrame(data), deadline.Token);
            var frame = await receiver.ReceiveAsync<RelayFrame>(deadline.Token);
            using var record = RelayRecord.CopyDatagram(data.AsSpan(0, 1024));
            await sender.SendAsync(record, deadline.Token);
            using var received = await receiver.ReceiveAsync<RelayRecord>(deadline.Token);
            check(frame.Data.SequenceEqual(data) && !frame.End && received.Data.Span.SequenceEqual(record.Data.Span)
                && sender.BytesEncrypted - baseline < 1024, "Compressed relay and print frames survive AES-GCM, including borrowed UDP buffers");
            var packed = new byte[1280];
            var raw = new byte[1280];
            raw[0] = 0x45;
            var size = FilePayload.Pack(raw, packed);
            check(size > 0 && FilePayload.Unpack(packed.AsSpan(0, size), raw) == 1280 && raw[0] == 0x45,
                "VPN block encoding preserves IPv4 data");
            foreach (var invalid in new[] { size - 1, size + 1 })
            {
                try { FilePayload.Unpack(packed.AsSpan(0, invalid), raw); throw new InvalidOperationException("Invalid Brotli length accepted"); }
                catch (InvalidDataException) { }
            }
            try { FilePayload.Unpack(packed.AsSpan(0, size), raw.AsSpan(0, 100)); throw new InvalidOperationException("Oversized Brotli result accepted"); }
            catch (InvalidDataException) { check(true, "Truncated, trailing and oversized compressed records are rejected"); }
        }
        (clientStream, serverStream) = DuplexStream.Pair();
        using (clientStream)
        using (serverStream)
        using (var server = new SecureTransport(serverStream, material, true, true))
        using (var transport = new SecureTransport(clientStream, material, false, true) { SupportsReadOptions = true })
        using (var session = new RpcClientSession(transport))
        {
            var conditional = new RpcRequest { Operation = "Read", Count = 4096, IfReadHash = new byte[32] };
            foreach (var read in new[] { conditional with { PagingIo = true, BypassReadCache = true },
                conditional with { BypassReadCache = true }, conditional with { ArchiveReadAhead = true, PrefetchBytes = 8192 },
                conditional })
            {
                var pending = session.CallAsync(read, deadline.Token);
                var received = await server.ReceiveAsync<RpcRequest>(deadline.Token);
                check((received.IfReadHash == null) == read.ExtendedRead && received.PagingIo == read.PagingIo &&
                    received.BypassReadCache == read.BypassReadCache && received.ArchiveReadAhead == read.ArchiveReadAhead,
                    "Older peers receive conditional hashes only on ordinary reads");
                await server.SendAsync(new RpcResponse { RequestId = received.RequestId, Data = [1] }, deadline.Token);
                await pending;
            }
        }
        foreach (var test in new[] { "unrequested confirmation", "confirmation with payload", "oversized prefetch",
            "oversized compressed prefetch", "oversized prefetch confirmation", "prefetch confirmation without grant" })
        {
            (clientStream, serverStream) = DuplexStream.Pair();
            using var clientSide = clientStream;
            using var serverSide = serverStream;
            using var server = new SecureTransport(serverSide, material, true, true);
            using var transport = new SecureTransport(clientSide, material, false, true)
                { SupportsCompression = true, SupportsReadOptions = true, SupportsExtendedReadHash = true };
            using var session = new RpcClientSession(transport);
            bool ahead = test.Contains("prefetch"), compress = test.Contains("compressed");
            bool cachedWindow = test.Contains("prefetch confirmation");
            var request = session.CallAsync(new()
            {
                Operation = "Read", Count = 4096, ArchiveReadAhead = ahead, PrefetchBytes = ahead ? 8192 : 0,
                IfReadHash = test == "confirmation with payload" || cachedWindow ? new byte[32] : null, FileCompression = compress
            }, deadline.Token);
            var received = await server.ReceiveAsync<RpcRequest>(deadline.Token);
            await server.SendAsync(new RpcResponse
            {
                RequestId = received.RequestId, ReadUnchanged = !ahead || cachedWindow,
                Length = test == "oversized prefetch confirmation" ? 8193 : 4096,
                ArchiveReadAhead = ahead && !test.EndsWith("without grant", StringComparison.Ordinal),
                Data = cachedWindow ? null : ahead ? compress ? FilePayload.Compress(new byte[16384]) : new byte[16384] :
                    received.IfReadHash != null ? [1] : null,
                BrotliLength = compress ? 16384 : 0
            }, deadline.Token);
            try { await request; throw new InvalidOperationException("Unexpected file reply accepted."); }
            catch (InvalidDataException) { check(session.IsClosed, "Rejected " + test); }
        }
        (clientStream, serverStream) = DuplexStream.Pair();
        using (clientStream)
        using (serverStream)
        using (var server = new SecureTransport(serverStream, material, true, true))
        using (var transport = new SecureTransport(clientStream, material, false, true))
        using (var session = new RpcClientSession(transport))
        {
            clientStream.PauseWrites = new(TaskCreationOptions.RunContinuationsAsynchronously);
            var first = session.CallAsync(new()
            {
                Offset = 7
            }, deadline.Token);
            await clientStream.WriteStarted.Task.WaitAsync(deadline.Token);
            using var cancel = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
            var queued = session.CallAsync(new()
            {
                Offset = 8
            }, cancel.Token);
            await cancel.CancelAsync();
            try
            {
                await queued;
                throw new InvalidOperationException("A canceled queued RPC completed successfully.");
            }
            catch (OperationCanceledException)
            {
                check(!session.IsClosed, "Canceling an unsent queued RPC preserves other in-flight requests");
            }
            clientStream.PauseWrites.TrySetResult();
            var request = await server.ReceiveAsync<RpcRequest>(deadline.Token);
            await server.SendAsync(new RpcResponse { RequestId = request.RequestId, Length = request.Offset }, deadline.Token);
            request.ReleasePayload();
            check((await first).Length == 7, "An in-flight request completes after another queued request is canceled");
            var followup = session.CallAsync(new()
            {
                Offset = 9
            }, deadline.Token);
            request = await server.ReceiveAsync<RpcRequest>(deadline.Token);
            await server.SendAsync(new RpcResponse { RequestId = request.RequestId, Length = request.Offset }, deadline.Token);
            request.ReleasePayload();
            check((await followup).Length == 9 && !session.IsClosed, "A connection remains reusable after unsent cancellation");
        }

        (clientStream, serverStream) = DuplexStream.Pair();
        using (clientStream)
        using (serverStream)
        using (var server = new SecureTransport(serverStream, material, true, true))
        using (var transport = new SecureTransport(clientStream, material, false, true))
        using (var session = new RpcClientSession(transport))
        {
            async Task ReverseReplies()
            {
                long previous = 0;
                for (var batch = 0; batch < 4; batch++)
                {
                    var requests = new List<RpcRequest>();
                    for (var index = 0; index < 16; index++)
                    {
                        var request = await server.ReceiveAsync<RpcRequest>(deadline.Token);
                        if (request.RequestId <= previous)
                            throw new InvalidOperationException("Requests arrived outside ID order.");
                        previous = request.RequestId;
                        requests.Add(request);
                    }
                    foreach (var request in requests.AsEnumerable().Reverse())
                    {
                        try
                        {
                            await server.SendAsync(new RpcResponse { RequestId = request.RequestId, Length = request.Offset }, deadline.Token);
                        }
                        finally { request.ReleasePayload(); }
                    }
                }
            }
            var peer = ReverseReplies();
            var calls = Enumerable.Range(0, 64).Select(index => session.CallAsync(new() { Offset = index }, deadline.Token)).ToArray();
            var replies = await Task.WhenAll(calls).WaitAsync(deadline.Token);
            await peer;
            check(replies.Select((reply, index) => reply.Length == index).All(x => x),
                "Reversed responses correlate correctly across four full request windows");

            byte[] destination = [77, 77, 77, 77, 77, 77];
            var read = new RpcRequest { Operation = "Read", Count = 4, ReadDestination = destination.AsMemory(1, 4) };
            var direct = session.CallAsync(read, deadline.Token);
            var other = session.CallAsync(new() { Operation = "Read", Count = 2 }, deadline.Token);
            var firstRead = await server.ReceiveAsync<RpcRequest>(deadline.Token);
            var secondRead = await server.ReceiveAsync<RpcRequest>(deadline.Token);
            check(firstRead.ReadDestination.IsEmpty && firstRead.Data == null, "Client read buffers stay local");
            await server.SendAsync(new RpcResponse { RequestId = secondRead.RequestId, Data = [9, 8] }, deadline.Token);
            await server.SendAsync(new RpcResponse { RequestId = firstRead.RequestId, Data = [1, 2, 3] }, deadline.Token);
            check(await direct is { Data: null, DirectReadCount: 3, ReceivedPayload.Array: null } &&
                destination is [77, 1, 2, 3, 77, 77] && await other is { Data: [9, 8], ReceivedPayload.Array: null },
                "Out-of-order replies preserve short-read tails and never expose pooled response frames");
            var eof = session.CallAsync(read, deadline.Token);
            var eofRequest = await server.ReceiveAsync<RpcRequest>(deadline.Token);
            await server.SendAsync(new RpcResponse { RequestId = eofRequest.RequestId, Data = [] }, deadline.Token);
            check((await eof).DirectReadCount == 0 && destination is [77, 1, 2, 3, 77, 77], "EOF leaves the entire destination intact");

            var denied = session.CallAsync(read, deadline.Token);
            var deniedRequest = await server.ReceiveAsync<RpcRequest>(deadline.Token);
            await server.SendAsync(new RpcResponse { RequestId = deniedRequest.RequestId, Error = "AccessDenied", Data = [42] }, deadline.Token);
            deniedRequest.ReleasePayload();
            try
            {
                await denied;
                throw new InvalidOperationException("An RPC ignored its remote error.");
            }
            catch (RemoteException ex) when (ex.Code == "AccessDenied")
            {
                check(!session.IsClosed && destination is [77, 1, 2, 3, 77, 77],
                    "A permission error leaves the destination untouched and the RPC session usable");
            }
            var invalid = session.CallAsync(read, deadline.Token);
            var invalidRequest = await server.ReceiveAsync<RpcRequest>(deadline.Token);
            await server.SendAsync(new RpcResponse { RequestId = invalidRequest.RequestId, Data = [7, 7, 7, 7, 7] }, deadline.Token);
            try { await invalid; throw new InvalidOperationException("An oversized reply was accepted."); }
            catch (InvalidDataException)
            {
                check(session.Failure is InvalidDataException && destination is [77, 1, 2, 3, 77, 77],
                    "Oversized authenticated reads fail before changing any destination byte");
            }
        }

        (clientStream, serverStream) = DuplexStream.Pair();
        using (clientStream)
        using (serverStream)
        using (var server = new SecureTransport(serverStream, material, true, true))
        using (var transport = new SecureTransport(clientStream, material, false, true))
        using (var session = new RpcClientSession(transport))
        {
            var calls = Enumerable.Range(0, 32).Select(_ => session.CallAsync(new(), deadline.Token)).ToArray();
            var request = await server.ReceiveAsync<RpcRequest>(deadline.Token);
            request.ReleasePayload();
            server.Dispose();
            try
            {
                await Task.WhenAll(calls).WaitAsync(deadline.Token);
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException) { }
            check(session.IsClosed && calls.All(call => call.IsCompleted && !call.IsCompletedSuccessfully),
                "Connection loss promptly fails every outstanding and queued RPC");
        }

        (clientStream, serverStream) = DuplexStream.Pair();
        using (clientStream)
        using (serverStream)
        using (var server = new SecureTransport(serverStream, material, true, true))
        using (var transport = new SecureTransport(clientStream, material, false, true))
        using (var session = new RpcClientSession(transport))
        using (var cancel = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token))
        {
            var call = session.CallAsync(new()
            {
                Operation = "Write",
                Data = [1, 2, 3]
            }, cancel.Token);
            var request = await server.ReceiveAsync<RpcRequest>(deadline.Token);
            request.ReleasePayload();
            await cancel.CancelAsync();
            try
            {
                await call;
                throw new InvalidOperationException("An uncertain write completed after cancellation.");
            }
            catch (OperationCanceledException)
            {
                check(session.IsClosed, "Cancellation after sending closes the session instead of replaying an uncertain write");
            }
        }
    }

    private static async Task CheckDuplexRelayAsync(byte[] material, Action<bool, string> check)
    {
        // Only one encrypted frame fits in each direction. A reader waiting
        // on a synchronous ACK would stop draining the other side's writes.
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var token = deadline.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var app = new TcpClient(AddressFamily.InterNetwork);
        await app.ConnectAsync((IPEndPoint)listener.LocalEndpoint, token);
        using var socket = await listener.AcceptSocketAsync(token);
        var (outbound, inbound) = DuplexStream.Pair(bounded: true);
        using var client = new SecureTransport(outbound, material, false, true);
        using var server = new SecureTransport(inbound, material, true, true);
        using var relay = new RelayChannel(socket, NetworkServiceProtocol.Tcp, NetworkServiceAccess.Both, false);
        var stream = app.GetStream();
        var upload = new byte[256 * 1024 + 1];
        var download = new byte[24 * 1024];
        Random.Shared.NextBytes(upload);
        Random.Shared.NextBytes(download);
        async Task ApplicationAsync()
        {
            var received = new byte[download.Length];
            await stream.WriteAsync(upload, token);
            app.Client.Shutdown(SocketShutdown.Send);
            await stream.ReadExactlyAsync(received, token);
            if (!received.AsSpan().SequenceEqual(download) || await stream.ReadAsync(received.AsMemory(0, 1), token) != 0)
                throw new IOException("Unexpected data in bidirectional relay.");
        }
        async Task PeerAsync()
        {
            // Send a burst within the replay window before draining the
            // opposite direction. The first ACK must not block our next write.
            for (int n = 1; n <= 24; n++)
                await server.SendAsync(new RelayRecord(RelayKind.Data, n, download.AsMemory((n - 1) * 1024, 1024)), token);
            await server.SendAsync(new RelayRecord(RelayKind.Fin, 25, default), token);
            bool ended = false, acknowledged = false;
            int offset = 0;
            while (!ended || !acknowledged)
            {
                using var frame = await server.ReceiveAsync<RelayRecord>(token);
                if (frame.Kind == RelayKind.Ack) { acknowledged = frame.Number == 25; continue; }
                if (ended || !frame.Data.Span.SequenceEqual(upload.AsSpan(offset, frame.Data.Length)))
                    throw new IOException("Unexpected TCP upload bytes.");
                offset += frame.Data.Length;
                ended = frame.Kind == RelayKind.Fin;
                if (ended || frame.Number % 8 == 0)
                    await server.SendAsync(new RelayRecord(RelayKind.Ack, frame.Number, default), token);
            }
            if (offset != upload.Length) throw new IOException("Incomplete TCP upload.");
        }
        var pump = relay.PumpAsync(client, token);
        // With no new local reads, an ACK must still release the completed
        // payload. A following burst uses the same open application socket.
        await stream.WriteAsync(new byte[] { 42 }, token);
        using (var probe = await server.ReceiveAsync<RelayRecord>(token))
        {
            if (probe.Data.Span is not [42] || relay.RetainedBytes == 0)
                throw new IOException("Unacknowledged TCP delivery was not retained.");
            await server.SendAsync(new RelayRecord(RelayKind.Ack, probe.Number, default), token);
        }
        while (relay.RetainedBytes != 0) await Task.Delay(1, token);
        check(!pump.IsCompleted, "A TCP acknowledgement releases idle replay storage without waiting for more application data");
        await Task.WhenAll(pump, ApplicationAsync(), PeerAsync());
        check(await pump, "Concurrent TCP data and FINs drain even when the peer defers reading acknowledgements");
    }

    private static async Task CheckPausedReaderAsync(byte[] material, Action<bool, string> check)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = deadline.Token;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var app = new TcpClient(AddressFamily.InterNetwork) { ReceiveBufferSize = 32768 };
        await app.ConnectAsync((IPEndPoint)listener.LocalEndpoint, token);
        using var socket = await listener.AcceptSocketAsync(token);
        socket.SendBufferSize = 32768;
        var (outbound, inbound) = DuplexStream.Pair();
        using var client = new SecureTransport(outbound, material, false, true);
        using var server = new SecureTransport(inbound, material, true, true);
        using var relay = new RelayChannel(socket, NetworkServiceProtocol.Tcp, NetworkServiceAccess.Both, false);
        var pump = relay.PumpAsync(client, token);
        var stream = app.GetStream();
        await stream.WriteAsync(new byte[] { 42 }, token);
        using var probe = await server.ReceiveAsync<RelayRecord>(token);
        if (probe.Data.Span is not [42] || relay.RetainedBytes == 0)
            throw new IOException("Missing unacknowledged TCP probe.");

        // The local app will not read until the peer confirms its request.
        // Put that ACK behind a response larger than both socket buffers.
        const int blocks = 32, size = 32768;
        var data = new byte[blocks * size];
        Random.Shared.NextBytes(data);
        for (var n = 0; n < blocks; n++)
            await server.SendAsync(new RelayRecord(RelayKind.Data, n + 1, data.AsMemory(n * size, size)), token);
        await server.SendAsync(new RelayRecord(RelayKind.Fin, blocks + 1, default), token);
        await server.SendAsync(new RelayRecord(RelayKind.Ack, probe.Number, default), token);
        while (relay.RetainedBytes != 0 && !pump.IsCompleted) await Task.Delay(1, token);
        check(!pump.IsCompleted && relay.Received < blocks,
            "A paused TCP reader can still receive a delivery acknowledgement behind queued data");

        var copy = new byte[data.Length];
        await stream.ReadExactlyAsync(copy, token);
        if (!copy.AsSpan().SequenceEqual(data) || await stream.ReadAsync(copy.AsMemory(0, 1), token) != 0)
            throw new IOException("Unexpected data after resuming the TCP reader.");
        while (true)
        {
            using var ack = await server.ReceiveAsync<RelayRecord>(token);
            if (ack.Kind != RelayKind.Ack) throw new IOException("Expected a delivery acknowledgement.");
            if (ack.Number == blocks + 1) break;
        }
        app.Client.Shutdown(SocketShutdown.Send);
        using var fin = await server.ReceiveAsync<RelayRecord>(token);
        if (fin.Kind != RelayKind.Fin) throw new IOException("Expected TCP half-close.");
        await server.SendAsync(new RelayRecord(RelayKind.Ack, fin.Number, default), token);
        check(await pump && relay.Received == blocks + 1,
            "Resuming a paused TCP reader drains queued data and FIN in order");
    }

    private sealed class DuplexStream(Channel<byte[]> input, Channel<byte[]> output) : Stream
    {
        private byte[]? current;
        private int position;
        private int disposed;
        public TaskCompletionSource? PauseWrites
        {
            get; set;
        }
        public TaskCompletionSource WriteStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public static (DuplexStream Client, DuplexStream Server) Pair(bool bounded = false)
        {
            var left = bounded ? Channel.CreateBounded<byte[]>(1) : Channel.CreateUnbounded<byte[]>();
            var right = bounded ? Channel.CreateBounded<byte[]>(1) : Channel.CreateUnbounded<byte[]>();
            return (new(left, right), new(right, left));
        }
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException(); set => throw new NotSupportedException();
        }
        public override void Flush()
        {
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (buffer.Length == 0)
                return 0;
            if (current is null || position == current.Length)
            {
                try
                {
                    current = await input.Reader.ReadAsync(cancellationToken);
                }
                catch (ChannelClosedException) { return 0; }
                position = 0;
            }
            var count = Math.Min(buffer.Length, current.Length - position);
            current.AsMemory(position, count).CopyTo(buffer);
            position += count;
            return count;
        }
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
            WriteStarted.TrySetResult();
            if (PauseWrites is not null)
                await PauseWrites.Task.WaitAsync(cancellationToken);
            try { await output.Writer.WriteAsync(buffer.ToArray(), cancellationToken); }
            catch (ChannelClosedException ex) { throw new IOException("Peer closed.", ex); }
        }
        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref disposed, 1) == 0)
            {
                input.Writer.TryComplete();
                output.Writer.TryComplete();
            }
            base.Dispose(disposing);
        }
    }
}
