using System.Diagnostics;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Client;

public sealed record RemoteReply(RpcResponse Response, long Generation);
public interface IRemoteConnection
{
    int MaxTransferSize => Wire.LegacyMaxChunk;
    bool IsHandleCurrent(Guid handle, long generation) => false;
    int MaxTransferSizeFor(string path) => MaxTransferSize;
    RemoteReply Call(RpcRequest request, long? expectedGeneration = null);
    Task<RemoteReply> CallAsync(RpcRequest request, long? expectedGeneration = null, CancellationToken token = default);
}

public sealed class RemoteConnection(ClientSettings settings, ILogger<RemoteConnection> logger) : IRemoteConnection, IDisposable
{
    private sealed record Connection(TcpClient Socket, RpcClientSession Session, string ServerId, long Generation, Guid Ticket,
        UnclaimedOpens? Unclaimed) : IDisposable
    {
        private readonly TaskCompletionSource drained = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int users;
        private bool draining;

        internal bool TryEnter()
        {
            lock (drained)
            {
                if (draining) return false;
                users++;
                return true;
            }
        }

        internal void Leave()
        {
            lock (drained)
                if (--users == 0 && draining) drained.TrySetResult();
        }

        internal Task DrainAsync(CancellationToken token)
        {
            lock (drained)
            {
                draining = true;
                if (users == 0) drained.TrySetResult();
            }
            return drained.Task.WaitAsync(token);
        }

        public void Dispose()
        {
            Session.Dispose();
            Socket.Dispose();
        }
    }
    // One instance per logical lease, shared across its authenticated sockets.
    private sealed class UnclaimedOpens
    {
        private readonly HashSet<(long Id, string? FileRoot)> abandoned = [];
        private readonly SemaphoreSlim drain = new(1, 1);
        private int reserved;

        internal void Reserve()
        {
            lock (abandoned)
            {
                // Reserve space before dispatch: even a full queue cannot strand a newly opened writer.
                if (reserved >= 512 + 16) // Per-session handle limit plus the transport's in-flight window.
                    throw new RemoteException("TooManyOpenFiles");
                reserved++;
            }
        }

        internal void Finish(long outcomeId, string? fileRoot, bool abandon)
        {
            lock (abandoned)
            {
                if (abandon) abandoned.Add((outcomeId, fileRoot));
                else reserved--;
            }
        }

        internal async Task DrainAsync(RpcClientSession session, CancellationToken token)
        {
            lock (abandoned) { if (abandoned.Count == 0) return; }
            await drain.WaitAsync(token);
            try
            {
                (long Id, string? FileRoot)[] pending;
                lock (abandoned) pending = [.. abandoned];
                foreach (var item in pending)
                {
                    // Idempotent by original Open ID. A lost acknowledgement stays queued.
                    await session.CallAsync(new() { Operation = "AbandonOpen", OutcomeId = item.Id, FileRoot = item.FileRoot }, token);
                    lock (abandoned) { abandoned.Remove(item); reserved--; }
                }
            }
            finally { drain.Release(); }
        }
    }
    private readonly SemaphoreSlim connectGate = new(1, 1);
    private readonly object activityGate = new();
    private readonly CancellationTokenSource lifetime = CancellationTokenSource.CreateLinkedTokenSource(settings.VerificationToken);
    private Connection? connection;
    // Both fields are updated under connectGate, only after the authenticated server confirms the lease.
    private Guid ticket;
    private long generation;
    private UnclaimedOpens? unclaimed;
    private long nextOutcomeId;
    private int callers;
    private int disposed;
    public string DeviceName { get; private set; } = "";
    public bool IsHandleCurrent(Guid handle, long expectedGeneration) =>
        !settings.VerificationToken.IsCancellationRequested && Volatile.Read(ref connection)?.Generation == expectedGeneration;
    public int MaxTransferSize => Volatile.Read(ref connection)?.Session.BinaryPayloads == true ? Wire.MaxChunk : Wire.LegacyMaxChunk;
    public RemoteReply Call(RpcRequest request, long? expectedGeneration = null) =>
        CallAsync(request, expectedGeneration).GetAwaiter().GetResult();

    public Task<RemoteReply> CallAsync(RpcRequest request, long? expectedGeneration = null, CancellationToken token = default) =>
        CallForIdentityAsync(request, expectedGeneration, null, token);

    internal async Task<RemoteReply> CallForIdentityAsync(RpcRequest request, long? expectedGeneration, string? routeIdentity, CancellationToken token)
    {
        CancellationToken shutdown;
        lock (activityGate)
        {
            ObjectDisposedException.ThrowIf(disposed != 0, this);
            shutdown = lifetime.Token;
            callers++;
        }
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token, shutdown);
        var budget = TimeSpan.FromSeconds(Math.Clamp(settings.RequestTimeoutSeconds, 5, 45));
        var started = Stopwatch.GetTimestamp();
        long awakeStart = -1;
        if (OperatingSystem.IsWindows() && !QueryUnbiasedInterruptTime(out awakeStart)) awakeStart = -1;
        timeout.CancelAfter(budget);
        Connection? active = null;
        UnclaimedOpens? openReservation = null;
        var abandon = true;
        var recovering = false;
        try
        {
            active = await GetConnectionAsync(expectedGeneration, routeIdentity, timeout.Token);
#if !BIJOU_MOBILE
            var cache = request is { Operation: "Read", Count: > 0, SkipDiskCache: false, IfReadHash: null }
                // Published files lack server-side block validation and may reuse a host-relative path.
                && (request.FileRoot == null || request.FileRoot == active.ServerId)
                && (request.ArchiveReadAhead || request.ReadDestination.Length == request.Count)
                && active.Session.SupportsReadOptions && (!request.ExtendedRead || active.Session.SupportsExtendedReadHash)
                ? settings.Cache : null;
            var range = new ClientBlockCache.Range(active.ServerId, request.Path, request.Offset, request.ReadLimit);
            var candidate = cache?.Find(range);
            if (candidate is { } known) request = request with { IfReadHash = known.Hash };
#endif
            if (request.Operation == "ListNetworkServices" && !active.Session.SupportsNetworkServices)
                throw new RemoteException("Unsupported");
            if (active.Unclaimed is { } opens && request.Operation is "Ping" or "Open")
            {
                await opens.DrainAsync(active.Session, timeout.Token);
                if (request.Operation == "Open")
                {
                    opens.Reserve();
                    openReservation = opens;
                }
            }
            if (active.Ticket != Guid.Empty && request.TracksOutcome)
                request = request with { OutcomeId = Interlocked.Increment(ref nextOutcomeId) };
            RpcResponse response;
            try
            {
                // Windows cancellation timers pause while suspended. Keep the sub-deadline on the same clock.
                var elapsed = awakeStart >= 0 && QueryUnbiasedInterruptTime(out var now) && now >= awakeStart
                    ? TimeSpan.FromTicks(now - awakeStart)
                    : Stopwatch.GetElapsedTime(started);
                response = await DispatchAsync(active, request, budget - elapsed, timeout.Token);
            }
            catch (Exception ex) when (!timeout.IsCancellationRequested && ex is not RemoteException &&
                (IsTransportLoss(ex) || active.Session.Expired || active.Session.IsClosed && ex is ObjectDisposedException or OperationCanceledException || active.Session.Failure is { } failure && (IsTransportLoss(failure) || failure is OperationCanceledException)))
            {
                recovering = true;
                // Acknowledgements can be lost after a write commits. Resolve tracked operations
                // on their original lease before considering another execution.
                var sameLease = expectedGeneration.HasValue || request.Handle != Guid.Empty ||
                    request.OutcomeId != 0 || request.Operation == "List" && request.Offset != 0;
                if (sameLease && active.Ticket == Guid.Empty)
                    throw;
                if (request.OutcomeId == 0 && request.Update == null && request.Operation is not
                    ("Ping" or "Space" or "Stat" or "Security" or "List" or "Read" or "CanDelete" or "ListNetworkServices"))
                    throw;

                var requiredGeneration = sameLease ? active.Generation : (long?)null;
                active.Leave();
                Disconnect(active);
                active = null;
                try { active = await GetConnectionAsync(requiredGeneration, routeIdentity, timeout.Token); }
                catch (RemoteException unavailable) when (request.OutcomeId != 0 && unavailable.Code == "InvalidHandle")
                {
                    // A fresh lease cannot say whether a mutation completed on the expired one.
                    throw new RemoteException("OutcomeUnknown");
                }
                response = request.OutcomeId == 0
                    ? await active.Session.CallAsync(request, timeout.Token)
                    : await RecoverOutcomeAsync(active, request, timeout.Token);
            }
#if !BIJOU_MOBILE
            if (response.ReadUnchanged && (cache == null || candidate is not { } validated ||
                validated.Length != response.Length || active.ServerId != range.ServerId))
                throw new InvalidDataException("Unexpected cache confirmation.");
            if (cache != null)
            {
                // Disk I/O must not hold up a session renewal. Release this
                // reservation before touching the disk or requesting a retry.
                var readGeneration = active.Generation;
                active.Leave();
                active = null;
                if (response.ReadUnchanged)
                {
                    var confirmed = candidate!.Value;
                    // A confirmed window is a fresh grant on this handle. Keep
                    // the same expiry, invalidation and copy rules as a download.
                    if (response.ArchiveReadAhead)
                    {
                        var data = new byte[confirmed.Length];
                        if (cache.TryCopy(range, confirmed, data))
                            return new(response with { Data = data, FromDiskCache = true }, readGeneration);
                    }
                    else if (cache.TryCopy(range, confirmed, request.ReadDestination.Span))
                        return new(response with { DirectReadCount = confirmed.Length, FromDiskCache = true }, readGeneration);

                    // Contention, eviction or failed local I/O. Go through normal
                    // transport recovery once, pinned to the same open and deadline.
                    return await CallForIdentityAsync(request with { IfReadHash = null, SkipDiskCache = true },
                        readGeneration, range.ServerId, timeout.Token);
                }
                if (response.DirectReadCount >= 0)
                    cache.Remember(range, request.ReadDestination.Span[..response.DirectReadCount]);
                else if (request.ArchiveReadAhead && response.Data != null)
                    cache.Remember(response.ArchiveReadAhead ? range : range with { Count = request.Count }, response.Data);
                return new(response, readGeneration);
            }
#endif
            abandon = false;
            return new(response, active.Generation);
        }
        catch (RemoteException ex)
        {
            abandon = recovering || ex.Code is "Timeout" or "Disconnected" or "OutcomeUnknown";
            throw;
        }
        catch (ServerIdentityMismatchException) { throw; }
        catch (PlatformNotSupportedException) { throw new RemoteException("HybridUnavailable"); }
        catch (CryptographicException ex) when (active is null)
        {
            logger.LogWarning("Authentication failed for {Host}:{Port}: {Reason}", settings.Host, settings.Port, ex.Message);
            throw;
        }
        catch (OperationCanceledException) when (!shutdown.IsCancellationRequested && settings.IsVerificationCurrent &&
            (token.IsCancellationRequested || active is { Session.IsClosed: false }))
        {
            // An unsent request can expire in a busy session without invalidating other file handles.
            // An expired reconnect deadline with no live session falls through to Disconnected.
            logger.LogDebug("File request canceled or timed out");
            throw new RemoteException("Timeout");
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or CryptographicException or
            InvalidDataException or System.Text.Json.JsonException or ObjectDisposedException)
        {
            if (active is not null)
                Disconnect(active);
            if (!shutdown.IsCancellationRequested)
                logger.LogWarning("File connection failed: {Reason}", ex.Message);
            throw new RemoteException("Disconnected"); // An uncertain write is never replayed.
        }
        finally
        {
            // Only the callback which will never hand its result to Dokan can release the Open.
            active?.Leave();
            openReservation?.Finish(request.OutcomeId, request.FileRoot, abandon);
            lock (activityGate) callers--;
        }
    }

    private static async Task<RpcResponse> RecoverOutcomeAsync(Connection active, RpcRequest original, CancellationToken token)
    {
        try
        {
            return await active.Session.CallAsync(new() { Operation = "GetOutcome", OutcomeId = original.OutcomeId,
                FileRoot = original.FileRoot }, token);
        }
        catch (RemoteException ex) when (ex.Code == "OutcomeNotExecuted")
        {
            // The server rechecks this ID atomically if the original is admitted in the meantime.
            return await active.Session.CallAsync(original with { RecoveryAttempt = true }, token);
        }
    }

    private static async Task<RpcResponse> DispatchAsync(Connection active, RpcRequest request, TimeSpan remaining, CancellationToken token)
    {
        if (remaining <= TimeSpan.Zero)
            throw new OperationCanceledException(token);
        if (active.Ticket == Guid.Empty)
            return await active.Session.CallAsync(request, token);
        // Leave time to reauthenticate and recover a receipt if this socket silently drops packets.
        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(token);
        attempt.CancelAfter(remaining * (2.0 / 3.0));
        try { return await active.Session.CallAsync(request, attempt.Token); }
        catch (OperationCanceledException) when (attempt.IsCancellationRequested && !token.IsCancellationRequested && !active.Session.IsClosed)
        {
            // A queued request canceled before getting an ID never went on the wire.
            return await active.Session.CallAsync(request, token);
        }
    }

    private static bool IsTransportLoss(Exception error) => error.GetBaseException() is SocketException or EndOfStreamException or
        SessionExpiredException or RemoteException { Code: "RelayUnavailable" };

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryUnbiasedInterruptTime(out long ticks);

    private async Task<Connection> GetConnectionAsync(long? expectedGeneration, string? routeIdentity, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var active = Volatile.Read(ref connection);
        if (active is not null && !active.Session.IsClosed && !active.Session.RenewalDue &&
            CheckIdentityAndGeneration(active).TryEnter())
            return active;
        await connectGate.WaitAsync(token);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
            active = Volatile.Read(ref connection);
            if (active?.Session.IsClosed == true)
            {
                Disconnect(active);
                active = null;
            }
            if (active is null || active.Session.RenewalDue)
            {
                if (expectedGeneration.HasValue && (expectedGeneration != generation || ticket == Guid.Empty))
                    throw new RemoteException("InvalidHandle");
                // A fresh handshake must succeed before we publish a new owner. The server
                // drains the old owner on ResumeSession, preserving its mutation receipts.
                var previous = active;
                if (previous is not null) await previous.DrainAsync(token);
                active = generation == 0 ? await ConnectAsync(token) : await ReconnectAsync(token);
                Volatile.Write(ref connection, active);
                previous?.Dispose();
                _ = RenewWhenIdleAsync(active);
            }
            if (!CheckIdentityAndGeneration(active).TryEnter()) throw new SessionExpiredException();
            return active;
        }
        finally { connectGate.Release(); }

        Connection CheckIdentityAndGeneration(Connection established)
        {
            if (!settings.IsVerificationCurrent || routeIdentity is not null && routeIdentity != established.ServerId ||
                expectedGeneration.HasValue && expectedGeneration != established.Generation)
                throw new RemoteException("InvalidHandle");
            return established;
        }
    }

    private async Task RenewWhenIdleAsync(Connection current)
    {
        try
        {
            await current.Session.WaitForRenewalAsync();
            if (!ReferenceEquals(current, Volatile.Read(ref connection)) || current.Session.IsClosed) return;
            // Use the same single-flight, timeout, pin verification and lease path as active I/O.
            await CallAsync(new() { Operation = "Ping" }, current.Generation);
        }
        catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException) { }
        catch (Exception e) when (e is IOException or SocketException or CryptographicException or InvalidDataException or
            ArgumentException or InvalidOperationException or PlatformNotSupportedException or System.Text.Json.JsonException)
        {
            // No grace extension. The next application call or heartbeat can try again.
            logger.LogDebug("CryptoRenewalFailed: {Reason}", e.GetType().Name);
        }
    }

    private async Task<Connection> ReconnectAsync(CancellationToken token)
    {
        // The adapter and routing table can take a few seconds to return after Windows wakes.
        // Serialize attempts under connectGate; other callbacks keep their own original deadlines.
        var delayMs = 150;
        while (true)
        {
            token.ThrowIfCancellationRequested();
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(token);
            attempt.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(settings.RequestTimeoutSeconds / 3, 2, 8)));
            try { return await ConnectAsync(attempt.Token); }
            catch (Exception ex) when (!token.IsCancellationRequested && (IsTransportLoss(ex) ||
                ex is OperationCanceledException && attempt.IsCancellationRequested))
            {
                await Task.Delay(delayMs, token);
                delayMs = Math.Min(1000, delayMs * 2);
            }
        }
    }

    private async Task<Connection> ConnectAsync(CancellationToken token)
    {
        if (settings.TrustedServerId is null)
            throw new RemoteException("ServerLinkRequired");
        var privateKey = settings.OpenPrivateKey();
        try
        {
            using var identityKem = settings.OpenIdentityKem();
            var inviteCode = settings.GetInviteCode();
            var (socket, transport) = await settings.OpenRoutedAsync(privateKey, identityKem, token, primary: true, invite: inviteCode);
            try
            {
                try
                {
                    settings.RememberServerIdentity(transport.RemoteServerId, transport.RemoteServerName,
                        transport.RemoteServerIdentityPublicKey, transport.RemoteServerMlKemPublicKey);
                    settings.ClearInviteCode(inviteCode);
#if BIJOU_MOBILE
                    settings.AndroidUpdateBuild = transport.AndroidUpdateBuild.GetValueOrDefault();
#elif BIJOU_WIN10
                    settings.ObserveRelease(transport.Win10ClientUpdateVersion);
#else
                    settings.ObserveRelease(transport.ClientUpdateVersion);
#endif
                }
                catch { transport.Dispose(); throw; }
                var session = new RpcClientSession(transport);
                Guid confirmed = Guid.Empty;
                try
                {
                    DeviceName = session.DeviceName ?? throw new InvalidDataException("Server did not identify this device.");
                    if (transport.SupportsSessionResume)
                    {
                        var lease = await session.CallAsync(new() { Operation = "ResumeSession", Handle = ticket }, token);
                        confirmed = lease.Handle;
                        if (confirmed == Guid.Empty)
                            throw new InvalidDataException("Server did not confirm the file session.");
                    }
                }
                catch { session.Dispose(); throw; }
                if (confirmed == Guid.Empty || confirmed != ticket)
                {
                    ++generation;
                    unclaimed = confirmed == Guid.Empty ? null : new();
                }
                ticket = confirmed;
                try
                {
                    if (unclaimed is not null)
                        await unclaimed.DrainAsync(session, token);
                }
                catch { session.Dispose(); throw; }
                logger.LogDebug("Authenticated device {Device} and server {Server} using P-256 ECDH and ML-KEM-768 ({Provider}). Transfer mode {Mode}",
                    DeviceName, transport.RemoteServerName, HybridKem.ProviderName, session.BinaryPayloads ? "pipelined AES-GCM binary" : "AES-GCM JSON");
                return new(socket, session, transport.RemoteServerId!, generation, confirmed, unclaimed);
            }
            catch { socket.Dispose(); throw; }
        }
        finally { CryptographicOperations.ZeroMemory(privateKey); }
    }

    private void Disconnect(Connection active)
    {
        if (Interlocked.CompareExchange(ref connection, null, active) == active)
            active.Dispose();
    }

    internal void PrepareAfterWake()
    {
        lock (activityGate)
        {
            if (callers == 0 && Volatile.Read(ref connection) is { Ticket: var current } active && current != Guid.Empty)
                Disconnect(active);
        }
    }

    public void Dispose()
    {
        lock (activityGate)
        {
            if (disposed != 0) return;
            Volatile.Write(ref disposed, 1);
        }
        lifetime.Cancel();
        connectGate.Wait();
        try
        {
            using var active = Interlocked.Exchange(ref connection, null);
            ticket = Guid.Empty;
            unclaimed = null;
            if (active is not null && active.Ticket != Guid.Empty && !active.Session.IsClosed)
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
                try { active.Session.CallAsync(new() { Operation = "EndSession" }, cleanup.Token).GetAwaiter().GetResult(); }
                catch (Exception error) when (error is IOException or SocketException or OperationCanceledException or
                    CryptographicException or ObjectDisposedException or InvalidDataException or System.Text.Json.JsonException)
                { logger.LogDebug("The disconnected server will expire the file session."); }
            }
        }
        finally
        {
            connectGate.Release();
            lifetime.Dispose();
        }
    }
}
