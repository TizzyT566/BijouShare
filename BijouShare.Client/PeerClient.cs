using System.Net.Sockets;
using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Client;

internal static class PeerClient
{
    private static bool Transient(Exception ex) => ex switch
    {
        RemoteException remote => remote.Code is "GenerationChanged" or "Disconnected" or "ServerBusy" or "Timeout",
        _ => ex is IOException or SocketException or ObjectDisposedException or OperationCanceledException
    };

    private static async Task<RpcResponse> Call(IRemoteConnection rpc, RpcRequest request, CancellationToken token,
        bool canRecover = false)
    {
        if (canRecover) request = request with { DropCommand = Guid.NewGuid() };
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                var response = (await rpc.CallAsync(request, token: token)).Response;
                if (response.Error != null) throw new RemoteException(response.Error);
                return response;
            }
            catch (Exception ex) when (attempt < 3 && !token.IsCancellationRequested && Transient(ex) &&
                (canRecover || request.Operation == "DropPoll"))
            {
                await Task.Delay(100 << attempt, token);
                if (canRecover) request = request with { RecoveryAttempt = true };
            }
        }
    }

    internal static async Task<DropState> PollAsync(IRemoteConnection rpc, bool receiving, CancellationToken token)
    {
        static bool Valid(DropPeer p) => p != null && p.DropId != Guid.Empty && p.Fingerprint is { Length: 64 } &&
            p.Fingerprint.All(c => char.IsAsciiHexDigit(c) && !char.IsUpper(c)) && p.Name is { Length: > 0 and <= 100 } &&
            !p.Name.Any(char.IsControl) && PeerProtocol.ValidName(p.DropName);
        var peers = new List<DropPeer>();
        while (true)
        {
            var reply = await Call(rpc, new() { Operation = "DropPoll", Directory = receiving, Offset = peers.Count }, token);
            var state = Wire.Decode<DropState>(reply.Data ?? throw new InvalidDataException());
            if (state.Peers is not { Length: <= PeerProtocol.PageSize } || reply.More && state.Peers.Length != PeerProtocol.PageSize ||
                state.Incoming is not { Length: <= 32 } || state.Peers.Any(p => !Valid(p)) ||
                state.Incoming.Any(o => o == null || o.Id == Guid.Empty || !Valid(o.Sender) ||
                    !PeerProtocol.ValidName(o.FileName) || o.Size is < 0 or > PeerProtocol.MaxFileSize))
                throw new InvalidDataException("Invalid Data Drop listing.");
            peers.AddRange(state.Peers);
            if (!reply.More) return new(peers.DistinctBy(p => (p.DropId, p.Fingerprint)).ToArray(), state.Incoming);
            if (peers.Count >= 65536) throw new InvalidDataException("Too many Data Drop recipients.");
        }
    }

    internal static Task DeclineAsync(IRemoteConnection rpc, Guid id, CancellationToken token) =>
        Call(rpc, new() { Operation = "DropCancel", Handle = id }, token);

    private static async Task CancelAsync(IRemoteConnection rpc, Guid id)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        try { await DeclineAsync(rpc, id, timeout.Token); } catch (Exception) { /* Server expires abandoned offers. */ }
    }

    internal static async Task SendAsync(IRemoteConnection rpc, DropPeer target, string fileName, long size,
        Stream input, CancellationToken token, TransferMeter? meter = null)
    {
        if (!PeerProtocol.ValidName(fileName) || size is < 0 or > PeerProtocol.MaxFileSize)
            throw new ArgumentException("Choose a file with a Windows-compatible name up to 1 TiB.");
        var opened = await Call(rpc, new() { Operation = "DropCreate", Handle = target.DropId,
            Destination = target.Fingerprint, Path = fileName, Length = size }, token, target.RetrySupported);
        var id = opened.Handle;
        if (id == Guid.Empty) throw new InvalidDataException();
        var buffer = new byte[(int)Math.Min(PeerProtocol.Chunk, size)];
        try
        {
            async Task Wait(bool done)
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(TimeSpan.FromMinutes(3));
                while (true)
                {
                    var status = await Call(rpc, new() { Operation = "DropWait", Handle = id }, timeout.Token, target.RetrySupported);
                    if (done ? status.Existed : !status.More) return;
                    await Task.Delay(done ? 150 : 600, timeout.Token);
                }
            }
            // The first acknowledgement for an empty file can already be the final one.
            if (size != 0) await Wait(false);
            for (long offset = 0; offset < size;)
            {
                int count = (int)Math.Min(buffer.Length, size - offset);
                await input.ReadExactlyAsync(buffer.AsMemory(0, count), token);
                var block = new RpcRequest { Operation = "DropPut", Handle = id, Offset = offset, Data = buffer, BorrowedCount = count };
                while ((await Call(rpc, block, token, target.RetrySupported)).More) await Task.Delay(70, token);
                meter?.AddWrite(count);
                offset += count;
            }
            await Wait(true);
        }
        catch { await CancelAsync(rpc, id); throw; }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    internal static async Task ReceiveAsync(IRemoteConnection rpc, DropOffer offer, Stream output, CancellationToken token,
        Func<Task>? commit = null, TransferMeter? meter = null)
    {
        if (!PeerProtocol.ValidName(offer.FileName) || offer.Size is < 0 or > PeerProtocol.MaxFileSize)
            throw new InvalidDataException();
        try
        {
            bool recover = offer.Sender.RetrySupported;
            var accepted = await Call(rpc, new() { Operation = "DropAccept", Handle = offer.Id }, token, recover);
            if (accepted.Length != offer.Size) throw new InvalidDataException();
            for (long offset = 0; offset < offer.Size;)
            {
                var block = await Call(rpc, new() { Operation = "DropRead", Handle = offer.Id, Offset = offset }, token, recover);
                if (block.More) { await Task.Delay(60, token); continue; }
                if (block.Data is not { } data || data.Length != Math.Min(PeerProtocol.Chunk, offer.Size - offset))
                    throw new InvalidDataException("Invalid Data Drop block.");
                try { await output.WriteAsync(data, token); }
                finally { CryptographicOperations.ZeroMemory(data); }
                meter?.AddRead(data.Length);
                offset += data.Length;
            }
            await output.FlushAsync(token);
            if (commit != null) await commit();
            await Call(rpc, new() { Operation = "DropFinish", Handle = offer.Id }, token, recover);
        }
        catch { await CancelAsync(rpc, offer.Id); throw; }
    }

    internal static async Task PublishAsync(Func<CancellationToken, Task<(TcpClient Socket, SecureTransport Transport)>> connect,
        PublishedShare[] shares, Func<Guid, RpcRequest, CancellationToken, Task<RpcResponse>> files, CancellationToken token,
        Func<Guid, NetworkServiceProtocol, CancellationToken, Task<Socket>>? network = null,
        Func<Guid, Stream, IReadOnlyList<RasterPage>, CancellationToken, Task>? print = null, Action? ready = null)
    {
        if (shares.Length is 0 or > PeerProtocol.MaxPublished || shares.Any(s => !PeerProtocol.Valid(s)))
            throw new ArgumentException("Invalid published share.");
        var known = shares.ToDictionary(s => s.Id);
        var catalog = Wire.Encode(shares);
        var ticket = Guid.Empty;
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
        var attachments = new RelaySockets();
        var running = new List<(Task Work, bool Print)>();
        PublisherCall? lastCall = null;
        RpcResponse? lastReply = null;
        long retryUntil = 0;
        int delay = 75;
        try
        {
            while (true)
            {
                token.ThrowIfCancellationRequested();
                try { await ServeConnectionAsync(); }
                catch (Exception ex) when (!token.IsCancellationRequested && ticket != Guid.Empty && Transient(ex))
                {
                    if (retryUntil == 0) retryUntil = Environment.TickCount64 + 9_000;
                    if (Environment.TickCount64 + delay > retryUntil) throw;
                    await Task.Delay(delay, token);
                    delay = Math.Min(750, delay * 2);
                }
            }
        }
        finally
        {
            if (lastReply?.Data is { } data) CryptographicOperations.ZeroMemory(data);
            await lifetime.CancelAsync();
            await Task.WhenAll(running.Select(item => item.Work));
        }

        async Task ServeConnectionAsync()
        {
            using var opening = CancellationTokenSource.CreateLinkedTokenSource(token);
            opening.CancelAfter(TimeSpan.FromMilliseconds(ticket == Guid.Empty ? 30_000 :
                Math.Clamp(retryUntil - Environment.TickCount64, 1, 3_000)));
            var (socket, transport) = await connect(opening.Token);
            using var client = socket;
            using var link = transport;
            await link.SendAsync(new RpcRequest { Operation = "OpenPublisher", RequestId = 1, Handle = ticket,
                PublisherVersion = 1, Data = catalog }, opening.Token);
            var ack = await link.ReceiveAsync<RpcResponse>(opening.Token);
            if (ack.Error != null) throw new RemoteException(ack.Error);
            if (ack.RequestId != 1 || ticket != Guid.Empty && ack.Handle != ticket) throw new InvalidDataException();
            ticket = ack.Handle;
            retryUntil = 0;
            delay = 75;
            ready?.Invoke();
            while (true)
            {
                using var receive = new CancellationTokenSource(TimeSpan.FromSeconds(45));
                var next = link.ReceiveAsync<RpcResponse>(receive.Token);
                RpcResponse command;
                try { command = await next.WaitAsync(token); }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    // An intentional stop should not leave the catalog visible
                    // for the recovery grace used after a broken connection.
                    using var close = new CancellationTokenSource(TimeSpan.FromMilliseconds(750));
                    if (ticket != Guid.Empty)
                        try { await link.SendAsync(new RpcResponse { Handle = ticket, Error = "PublisherClosed" }, close.Token); }
                        catch (Exception) { }
                    await receive.CancelAsync();
                    try { await next; } catch (Exception) { }
                    throw;
                }
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(token);
                idle.CancelAfter(TimeSpan.FromSeconds(18));
                token.ThrowIfCancellationRequested();
                var call = Wire.Decode<PublisherCall>(command.Data ?? throw new InvalidDataException());
                var r = call.Request ?? throw new InvalidDataException();
                if (lastCall != null && lastCall.Request.RequestId == r.RequestId)
                {
                    if (call != lastCall || lastReply == null) throw new InvalidDataException("Invalid repeated publisher command.");
                    await link.SendAsync(lastReply, idle.Token);
                    continue;
                }
                if (r.RequestId != (lastCall?.Request.RequestId ?? 0) + 1) throw new InvalidDataException("Invalid publisher sequence.");
                if (lastReply?.Data is { } previous) CryptographicOperations.ZeroMemory(previous);
                link.DemandActive();
                RpcResponse reply;
                try
                {
                    if (r.Operation == "Ping") reply = new();
                    else if (!known.TryGetValue(call.Id, out var share)) throw new UnauthorizedAccessException();
                    else if (share.Kind == "File")
                    {
                        if (r.Operation is not ("Stat" or "List" or "Open" or "Read" or "Close") ||
                            r.Path == null || r.Path.Length > 2048 || r.Path != "" && (!share.Directory ||
                            !r.Path.Split('/').All(PeerProtocol.ValidName)) || r.Mode != FileMode.Open || r.DeleteOnClose ||
                            r.Data != null || r.Destination != null || r.Offset < 0 || r.Count is < 0 or > Wire.MaxChunk ||
                            r.Operation == "List" && r.Count > 256 || r.Operation == "Read" && r.Handle == Guid.Empty)
                            throw new UnauthorizedAccessException();
                        reply = await files(call.Id, r, idle.Token);
                    }
                    else
                    {
                        running.RemoveAll(item => item.Work.IsCompleted);
                        bool printing = share.Kind == "Printer";
                        if (running.Count >= RelaySockets.MaximumPerDevice || printing && running.Count(item => item.Print) >= 16 ||
                            r.Handle == Guid.Empty ||
                            !(share.Kind == "Network" && network != null && r.Operation == "ConnectNetwork" &&
                            r.NetworkProtocol is NetworkServiceProtocol.Tcp or NetworkServiceProtocol.Udp &&
                            (share.Protocol & r.NetworkProtocol) != 0 && r.Access is >= 1 and <= 3 ||
                            share.Kind == "Printer" && print != null && r.Operation == "ConnectPrinter"))
                            throw new UnauthorizedAccessException();
                        running.Add((AttachAsync(share, r, lifetime.Token), printing));
                        reply = new();
                    }
                }
                catch (Exception ex)
                {
                    reply = RpcResponse.Fail(ex switch
                    {
                        FileNotFoundException or DirectoryNotFoundException => "NotFound",
                        RemoteException e => e.Code,
                        _ => "AccessDenied"
                    });
                }
                // Keep one response for a lost acknowledgement at a key boundary.
                // Never open the same file, socket or print job twice.
                lastCall = call;
                lastReply = reply with { RequestId = r.RequestId };
                await link.SendAsync(lastReply, idle.Token);
            }
        }

        async Task<(TcpClient, SecureTransport)> OpenAttachmentAsync(CancellationTokenSource deadline)
        {
            var stop = deadline.Token;
            for (int delayMs = 75; ; delayMs *= 2)
            {
                try { return await attachments.OpenAsync(connect, deadline); }
                catch (Exception ex) when (!stop.IsCancellationRequested && delayMs <= 600 && Transient(ex))
                {
                    // Only retry before sending AttachPublisher. The target or
                    // print job must never be opened twice after a lost reply.
                }
                await Task.Delay(Random.Shared.Next(delayMs, delayMs * 2), stop);
            }
        }

        async Task AttachAsync(PublishedShare share, RpcRequest r, CancellationToken stop)
        {
            try
            {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
                deadline.CancelAfter(TimeSpan.FromSeconds(20));
                var (tcp, secure) = await OpenAttachmentAsync(deadline);
                using var attached = tcp;
                using var wire = secure;
                await wire.SendAsync(new RpcRequest { Operation = "AttachPublisher", Handle = r.Handle, RequestId = 1 }, deadline.Token);
                var reply = await wire.ReceiveAsync<RpcResponse>(deadline.Token);
                if (reply.Error != null || reply.Handle != share.Id) return;
                if (share.Kind == "Network")
                {
                    using var service = await network!(share.Id, r.NetworkProtocol, deadline.Token);
                    var complete = false;
                    try
                    {
                        using var channel = new RelayChannel(service, r.NetworkProtocol, (NetworkServiceAccess)r.Access, server: true);
                        await wire.SendAsync(new RpcResponse { RequestId = 1 }, deadline.Token);
                        complete = await channel.PumpAsync(wire, stop);
                        wire.Dispose();
                        while (!complete && !stop.IsCancellationRequested && r.RelayVersion == RelayChannel.Version)
                        {
                            var (replacement, fresh, through) = await ReattachAsync(share.Id, r.Handle, channel.Received, stop);
                            using (replacement)
                            using (fresh)
                            {
                                channel.Acknowledge(through);
                                complete = await channel.PumpAsync(fresh, stop);
                            }
                        }
                    }
                    finally
                    {
                        if (!complete && r.NetworkProtocol == NetworkServiceProtocol.Tcp) RelaySockets.Abort(service);
                    }
                }
                else
                {
                    deadline.CancelAfter(TimeSpan.FromMinutes(5));
                    var job = await wire.ReceiveAsync<RpcRequest>(deadline.Token);
                    RasterPage[] pages;
                    try { pages = PrinterProtocol.ParseRequest(job); }
                    finally { job.ReleasePayload(); }
                    if (job.Handle != share.Id || !share.Printer!.Resolutions!.Contains(pages[0].Resolution))
                        throw new InvalidDataException();
                    using var document = new FileStream(Path.Combine(Path.GetTempPath(), Path.GetRandomFileName()),
                        FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 65536, FileOptions.DeleteOnClose | FileOptions.Asynchronous);
                    while (document.Position < job.Length)
                    {
                        var frame = await wire.ReceiveAsync<RelayFrame>(deadline.Token);
                        if (frame.End || frame.Data.Length != Math.Min(PrinterProtocol.ChunkSize, job.Length - document.Position))
                            throw new InvalidDataException();
                        try { await document.WriteAsync(frame.Data, deadline.Token); }
                        finally { CryptographicOperations.ZeroMemory(frame.Data); }
                    }
                    if (!(await wire.ReceiveAsync<RelayFrame>(deadline.Token)).End) throw new InvalidDataException();
                    document.Position = 0;
                    wire.DemandActive();
                    await print!(share.Id, document, pages, deadline.Token);
                    await wire.SendAsync(new RpcResponse { RequestId = 1 }, deadline.Token);
                }

                async Task<(TcpClient, SecureTransport, long)> ReattachAsync(Guid source, Guid handle, long received,
                    CancellationToken cancel)
                {
                    using var recovery = CancellationTokenSource.CreateLinkedTokenSource(cancel);
                    recovery.CancelAfter(TimeSpan.FromSeconds(9));
                    for (int wait = 75; ; wait = Math.Min(500, wait * 2))
                    {
                        using var opening = CancellationTokenSource.CreateLinkedTokenSource(recovery.Token);
                        try
                        {
                            var (socket, link) = await attachments.OpenAsync(connect, opening, resume: true);
                            try
                            {
                                await link.SendAsync(new RpcRequest { RequestId = 1, Operation = "AttachPublisher",
                                    Handle = handle, RelayVersion = RelayChannel.Version, RelayReceived = received }, opening.Token);
                                var response = await link.ReceiveAsync<RpcResponse>(opening.Token);
                                if (response.Error != null) throw new RemoteException(response.Error);
                                if (response.RequestId != 1 || response.Handle != source || response.RelayTicket != handle ||
                                    response.RelayVersion != RelayChannel.Version) throw new InvalidDataException("Invalid relay reply.");
                                return (socket, link, response.RelayReceived);
                            }
                            catch { link.Dispose(); socket.Dispose(); throw; }
                        }
                        catch (Exception ex) when (!recovery.IsCancellationRequested && Transient(ex))
                        {
                            await Task.Delay(Random.Shared.Next(wait, wait * 2), recovery.Token);
                        }
                    }
                }
            }
            catch (Exception) { /* Closing the private data connection reports failure to the requester. */ }
        }
    }
}
