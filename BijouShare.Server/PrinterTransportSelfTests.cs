using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Server;

internal static class PrinterTransportSelfTests
{
    internal static async Task RunAsync(StateStore store, AuditLog audit, Device device, Action<bool, string> check)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var token = timeout.Token;
        var printer = new PrinterShare(Guid.NewGuid(), "Test printer", "Test sink", true);
        var grant = new AccessRule(Guid.NewGuid(), device.GroupIds.Single(), printer.Id, "", 0, 0, false) { PrintAllow = true };
        store.Update(s => { s.Printers.Add(printer); s.Rules.Add(grant); return true; });
        var pdf = "%PDF-1.7\nsample\n%%EOF"u8.ToArray();
        var request = new RpcRequest { RequestId = 1, Operation = "OpenPrintJob", Handle = printer.Id, Length = pdf.Length };
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int submitted = 0;
        var server = new PrinterJobServer(store, audit, async (queue, document, _, cancellation) =>
        {
            using var copy = new MemoryStream();
            await document.CopyToAsync(copy, cancellation);
            check(queue == printer.QueueName && copy.ToArray().SequenceEqual(pdf), "Print submission uses the selected server queue and the complete document");
            if (++submitted >= 2)
            {
                started.SetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellation);
            }
        });
        void Enable(bool enabled) => store.Update(s => s.Printers[s.Printers.FindIndex(p => p.Id == printer.Id)] = printer with { Enabled = enabled });
        async Task Session(Func<SecureTransport, Task> exchange, bool expireAfterExchange = false)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            using var outbound = new TcpClient();
            await outbound.ConnectAsync((IPEndPoint)listener.LocalEndpoint, token);
            using var inbound = await listener.AcceptTcpClientAsync(token);
            var material = RandomNumberGenerator.GetBytes(72);
            using var remote = new SecureTransport(inbound.GetStream(), material, true, true);
            using var client = new SecureTransport(outbound.GetStream(), material, false, true);
            CryptographicOperations.ZeroMemory(material);
            using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token, remote.Retired);
            var serving = server.ServeAsync(remote, request, device, lifetime.Token);
            await exchange(client);
            if (expireAfterExchange) remote.Retire("Expired");
            try { await serving.WaitAsync(token); }
            catch (Exception e) when (expireAfterExchange && !token.IsCancellationRequested &&
                e is IOException or OperationCanceledException or ObjectDisposedException) { }
        }
        async Task Upload(SecureTransport client)
        {
            var ready = await client.ReceiveAsync<RpcResponse>(token);
            if (ready is not { RequestId: 1, Error: null }) throw new InvalidDataException("Print setup failed.");
            await client.SendAsync(new RelayFrame(pdf), token);
            var received = await client.ReceiveAsync<RpcResponse>(token);
            if (received is not { RequestId: 2, Error: null }) throw new InvalidDataException("Print upload failed.");
        }
        try
        {
            await Session(Upload, expireAfterExchange: true);
            check(submitted == 0, "Expiration after upload but before commitment never reaches the spooler");
            await Session(async client =>
            {
                await Upload(client);
                check(submitted == 0, "Receiving a complete print document has no spooler side effect before commit");
                await client.SendAsync(new RelayFrame([], true), token);
                check(await client.ReceiveAsync<RpcResponse>(token) is { RequestId: 3, Error: null } && submitted == 1,
                    "Confirmation follows exactly one spooler submission");
            });
            await Session(async client =>
            {
                await Upload(client);
                Enable(false);
                await client.SendAsync(new RelayFrame([], true), token);
                check((await client.ReceiveAsync<RpcResponse>(token)).Error == "AccessDenied" && submitted == 1,
                    "Disabling a printer after upload prevents the pending commit from printing");
            });
            Enable(true);
            await Session(async client =>
            {
                await Upload(client);
                await client.SendAsync(new RelayFrame([], true), token);
                await started.Task.WaitAsync(token);
                Enable(false);
                check((await client.ReceiveAsync<RpcResponse>(token)).Error == "AccessDenied" && submitted == 2,
                    "Revoking access during rendering cancels the driver operation");
            });
            Enable(true);
            started = new(TaskCreationOptions.RunContinuationsAsynchronously);
            await Session(async client =>
            {
                await Upload(client);
                await client.SendAsync(new RelayFrame([], true), token);
                await started.Task.WaitAsync(token);
            }, expireAfterExchange: true);
            check(submitted == 3, "Expiration during a committed print cancels rendering without a second submission");
        }
        finally
        {
            store.Update(s => { s.Rules.RemoveAll(r => r.Id == grant.Id); s.Printers.RemoveAll(p => p.Id == printer.Id); return true; });
        }
    }
}
