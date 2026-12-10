using System.Collections.Concurrent;

namespace BijouShare.Shared;

/// <summary>Bounds and correlates concurrent RPCs over one authenticated symmetric-encryption session.</summary>
public sealed class RpcClientSession : IDisposable
{
    private readonly SecureTransport transport;
    private readonly SemaphoreSlim legacyGate = new(1, 1);
    private readonly SemaphoreSlim window = new(16, 16);
    private readonly SemaphoreSlim sendOrder = new(1, 1);
    private readonly CancellationTokenSource shutdown = new();
    private readonly ConcurrentDictionary<long, TaskCompletionSource<RpcResponse>> pending = new();
    private readonly Task receiver;
    private long nextId;
    private int disposed;
    private Exception? failure;
    internal Exception? Failure => Volatile.Read(ref failure);
    public bool BinaryPayloads => transport.BinaryPayloads;
    public bool SupportsNetworkServices => transport.SupportsNetworkServices;
    internal bool RenewalDue => transport.RenewalDue;
    internal async Task WaitForRenewalAsync()
    {
        // A short minimum delay also bounds retries if an attachment was negotiated
        // just before the server's renewal window opened.
        do
        {
            var ms = transport.Remaining.TotalMilliseconds - transport.Offer.Policy.RenewalWindowMs;
            await Task.Delay(TimeSpan.FromMilliseconds(Math.Max(100, Math.Ceiling(ms))), transport.Retired);
        } while (!RenewalDue);
    }
    internal bool Expired => transport.RetirementReason == "Expired";
    public bool IsClosed => Volatile.Read(ref disposed) != 0;
    public string? UserName => transport.RemoteUserName;
    public string? DeviceName => transport.RemoteDeviceName;

    public RpcClientSession(SecureTransport transport)
    {
        this.transport = transport;
        receiver = transport.BinaryPayloads ? ReceiveRepliesAsync() : Task.CompletedTask;
    }

    public async Task<RpcResponse> CallAsync(RpcRequest request, CancellationToken token)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, shutdown.Token);
        if (!transport.BinaryPayloads)
        {
            await legacyGate.WaitAsync(linked.Token);
            try
            {
                await transport.SendAsync(request, linked.Token);
                var response = await transport.ReceiveAsync<RpcResponse>(linked.Token);
                if (response.Error is not null)
                    throw new RemoteException(response.Error);
                return response;
            }
            catch (RemoteException) { throw; }
            catch (Exception ex) { Fail(ex); throw; }
            finally { legacyGate.Release(); }
        }
        var target = request is { Operation: "Read", ArchiveReadAhead: false } ? request.ReadDestination : default;
        if (!target.IsEmpty && target.Length != request.Count)
            throw new ArgumentException("Read destination must match the requested length.", nameof(request));
        await window.WaitAsync(linked.Token);
        long id = 0;
        var completion = new TaskCompletionSource<RpcResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            await sendOrder.WaitAsync(linked.Token);
            try
            {
                id = Interlocked.Increment(ref nextId);
                if (id <= 0 || !pending.TryAdd(id, completion))
                    throw new IOException("RPC sequence exhausted.");
                await transport.SendAsync(request with
                {
                    RequestId = id
                }, linked.Token);
            }
            finally { sendOrder.Release(); }
            var response = await completion.Task.WaitAsync(linked.Token);
            if (response.Error is not null)
                throw new RemoteException(response.Error);
            // Each caller copies and clears its own frame while the receive loop
            // continues decrypting other replies. Never expose pooled memory.
            var payload = response.ReceivedPayload;
            if (payload.Array is null) return response;
            if (target.IsEmpty)
                return response with { Data = payload.AsSpan().ToArray(), ReceivedPayload = default };
            if (payload.Count > target.Length) throw new InvalidDataException("Server returned more bytes than requested.");
            payload.AsSpan().CopyTo(target.Span);
            return response with { DirectReadCount = payload.Count, ReceivedPayload = default };
        }
        catch (RemoteException) { throw; }
        catch (Exception ex)
        {
            // A request canceled while waiting to send has no remote outcome to resolve.
            // Once assigned an ID, never keep or retry a potentially partially sent request.
            if (id != 0)
                Fail(ex);
            throw;
        }
        finally
        {
            pending.TryRemove(id, out _);
            // A cancellation can race delivery. Seal the completion first. A
            // rejected reply stays with the receiver, an accepted one is ours.
            if (!completion.Task.IsCompleted) completion.TrySetCanceled();
            if (completion.Task.IsCompletedSuccessfully) completion.Task.Result.ReleaseReceivedPayload();
            window.Release();
        }
    }

    private async Task ReceiveRepliesAsync()
    {
        try
        {
            while (!shutdown.IsCancellationRequested)
            {
                var response = await transport.ReceiveAsync<RpcResponse>(shutdown.Token, borrowResponse: true);
                if (response.RequestId <= 0 || !pending.TryGetValue(response.RequestId, out var completion) ||
                    !completion.TrySetResult(response))
                {
                    response.ReleaseReceivedPayload();
                    throw new InvalidDataException("Unexpected or duplicate RPC response.");
                }
            }
        }
        catch (Exception ex)
        {
            Interlocked.CompareExchange(ref failure, ex, null);
            foreach (var item in pending.Values)
                item.TrySetException(new IOException("File connection ended.", ex));
            Dispose();
        }
    }

    private void Fail(Exception error)
    {
        Interlocked.CompareExchange(ref failure, error, null);
        Dispose();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
            return;
        shutdown.Cancel();
        transport.Dispose();
        foreach (var item in pending.Values)
            item.TrySetException(new EndOfStreamException("File connection closed."));
    }
}
