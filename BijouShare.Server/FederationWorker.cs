using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using BijouShare.Shared;

namespace BijouShare.Server;

internal sealed partial class FederationHub
{
    internal sealed record ParentStatus(string Status, string? Name = null, long? LatencyMs = null, DateTime? LastSync = null);
    internal volatile ParentStatus Parent = new("Disconnected");
    private readonly ConcurrentDictionary<Guid, Task> tunnels = new();
    internal delegate Task AcceptTunnel(TcpClient socket, SecureTransport outer, string expected, CancellationToken token);

    internal async Task RunAsync(AcceptTunnel serve, CancellationToken stopping)
    {
        try
        {
            while (!stopping.IsCancellationRequested)
            {
                var link = store.Read(s => s.Federation.Parent);
                foreach (var id in children.Keys)
                    if (!store.Read(s => s.Federation.Children.Any(c => c.LinkId == id))) children.TryRemove(id, out _);
                if (link == null || !store.IsInitialized)
                {
                    await Task.Delay(500, stopping);
                    continue;
                }
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(stopping);
                Parent = new("Connecting");
                var worker = SynchronizeAsync(link, serve, linked.Token);
                try
                {
                    while (!worker.IsCompleted && store.Read(s => s.Federation.Parent?.LinkId) == link.LinkId)
                        await Task.Delay(250, stopping);
                }
                finally
                {
                    await linked.CancelAsync();
                    await worker;
                    await Task.WhenAll(tunnels.Values);
                    tunnels.Clear();
                    Parent = new("Disconnected");
                }
            }
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested) { }
    }

    private async Task<SecureTransport> DialAsync(TcpClient socket, ParentLink link, CancellationToken token)
    {
        var keys = store.Read(s => (s.ProtectedServerPrivateKey, s.ProtectedServerMlKemSeed, s.ServerName, s.ServerId));
        var privateKey = PrivateStorage.Unprotect(keys.ProtectedServerPrivateKey);
        try
        {
            var seed = PrivateStorage.Unprotect(keys.ProtectedServerMlKemSeed);
            try
            {
                using var kem = HybridKem.ImportPrivateSeed(seed);
                return await AuthenticatedClient.ConnectCoreAsync(socket, link.Address.Host, link.Address.Port, keys.ServerId,
                    keys.ServerName, privateKey, kem, token, link.Id, null, true, serverLink: true);
            }
            finally { CryptographicOperations.ZeroMemory(seed); }
        }
        finally { CryptographicOperations.ZeroMemory(privateKey); }
    }

    private async Task SynchronizeAsync(ParentLink initial, AcceptTunnel serve, CancellationToken token)
    {
        string? version = null;
        int failures = 0;
        while (!token.IsCancellationRequested)
        {
            try
            {
                var link = store.Read(s => s.Federation.Parent);
                if (link?.LinkId != initial.LinkId) return;
                using var socket = new TcpClient();
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(TimeSpan.FromSeconds(12));
                using var channel = await DialAsync(socket, link, timeout.Token);
                var code = link.Invitation == null ? null : Encoding.ASCII.GetString(PrivateStorage.Unprotect(link.Invitation));
                var started = Stopwatch.GetTimestamp();
                await channel.SendAsync(new RpcRequest { Operation = "Link", InviteCode = code }, timeout.Token);
                var reply = await channel.ReceiveAsync<RpcResponse>(timeout.Token);
                if (reply.Error == "LinkDenied") store.Withdraw(link);
                if (reply.Error != null) throw new RemoteException(reply.Error);
                long latency = (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                if (code != null) store.Update(s =>
                {
                    if (s.Federation.Parent?.LinkId != link.LinkId) throw new RemoteException("LinkChanged");
                    s.Federation.Parent = s.Federation.Parent with { Invitation = null };
                    return true;
                });
                long sent = -1;
                while (channel.Remaining > TimeSpan.FromSeconds(1.5))
                {
                    timeout.CancelAfter(TimeSpan.FromSeconds(15));
                    long revision = store.Revision;
                    string[]? visible = sent == revision ? null : store.VisibleOnChild();
                    sent = revision;
                    await channel.SendAsync(new RpcRequest { Operation = "Sync", Data = Wire.Encode(new LinkPoll(version, visible)) }, timeout.Token);
                    var response = await ReceiveDirectoryAsync(channel, timeout.Token);
                    if (store.Read(s => s.Federation.Parent?.LinkId) != link.LinkId) return;
                    if (response.Status == "Suspended") store.Withdraw(link);
                    if (response.Directory != null)
                    {
                        var count = store.Adopt(link, response.Directory);
                        audit.WriteProven(channel.RemoteServerName!, link.Id, "AdoptDirectory", $"{count} devices");
                    }
                    failures = 0;
                    version = response.Version;
                    Parent = new(response.Status, channel.RemoteServerName, latency,
                        response.Directory == null ? Parent.LastSync : DateTime.UtcNow);
                    foreach (var pair in tunnels)
                        if (pair.Value.IsCompleted) tunnels.TryRemove(pair.Key, out _);
                    foreach (var offer in response.Relays)
                    {
                        if (tunnels.Count >= 128 || tunnels.ContainsKey(offer.Id) ||
                            !(visible ??= store.VisibleOnChild()).Contains(offer.Device)) continue;
                        tunnels[offer.Id] = AttachAsync(link, offer, serve, token);
                    }
                }
                continue;
            }
            catch (Exception ex) when (!token.IsCancellationRequested)
            {
                Parent = Parent with { Status = ex switch
                {
                    RemoteException { Code: "LinkDenied" } => "Invitation expired or link revoked",
                    CryptographicException => "Parent authentication failed",
                    ArgumentException or System.Text.Json.JsonException => "Directory rejected",
                    _ => "Offline · retrying"
                }};
                logger.LogDebug("Parent connection ended: {Reason}", ex.GetType().Name);
            }
            catch (Exception) when (token.IsCancellationRequested) { return; }
            // Keep offline retry bounded, without expiring the last directory.
            var delay = Math.Min(30000, 1500 << Math.Min(failures++, 5));
            if (!token.IsCancellationRequested)
                await Task.Delay(delay + Random.Shared.Next(500), token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    private static async Task<LinkReply> ReceiveDirectoryAsync(SecureTransport channel, CancellationToken token)
    {
        byte[]? data = null;
        int read = 0;
        do
        {
            var part = await channel.ReceiveAsync<RpcResponse>(token);
            if (part.Length is < 1 or > 32 * 1024 * 1024 || part.Data is not { Length: > 0 })
                throw new InvalidDataException("Invalid directory frame.");
            data ??= new byte[(int)part.Length];
            if (part.Length != data.Length || part.Data.Length > data.Length - read)
                throw new InvalidDataException("Inconsistent directory length.");
            part.Data.CopyTo(data, read);
            read += part.Data.Length;
        } while (read < data.Length);
        return Wire.Decode<LinkReply>(data);
    }

    private async Task AttachAsync(ParentLink link, RelayOffer offer, AcceptTunnel serve, CancellationToken token)
    {
        try
        {
            using var socket = new TcpClient();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(8));
            using var channel = await DialAsync(socket, link, timeout.Token);
            await channel.SendAsync(new RpcRequest { Operation = "Attach", Handle = offer.Id }, timeout.Token);
            var reply = await channel.ReceiveAsync<RpcResponse>(timeout.Token);
            if (reply.Error == null && store.Read(s => s.Federation.Parent?.LinkId) == link.LinkId)
                await serve(socket, channel, offer.Device, token);
        }
        catch (Exception ex) { logger.LogDebug("Child relay ended: {Reason}", ex.GetType().Name); }
    }
}
