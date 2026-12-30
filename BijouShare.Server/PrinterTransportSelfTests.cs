using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Server;

internal static class PrinterTransportSelfTests
{
    // Use the real server dispatch path but never issue a commit to a Windows queue.
    internal static async Task CheckRoutingAsync(StateStore store, Device device, Func<Task<SecureTransport>> connect,
        Action<bool, string> check, CancellationToken token)
    {
        var printer = new PrinterShare(Guid.NewGuid(), "Raster discovery", "Fixture only", true);
        var grant = new AccessRule(Guid.NewGuid(), device.GroupIds[0], printer.Id, "", 0, 0, false) { PrintAllow = true };
        store.Update(s => { s.Printers.Add(printer); s.Rules.Add(grant); return true; });
        try
        {
            using (var encrypted = await connect())
            using (var rpc = new RpcClientSession(encrypted))
            {
                var legacy = await rpc.CallAsync(new() { Operation = "ListNetworkServices" }, token);
                var current = await rpc.CallAsync(new() { Operation = "ListNetworkServices", RasterPrintVersion = PrinterProtocol.Version }, token);
                check(legacy.Printers is not { Length: > 0 } && current.RasterPrintVersion == PrinterProtocol.Version &&
                    current.Printers?.Contains(new PrinterDescriptor(printer.Id, printer.Name)) == true,
                    "Only a client requesting the supported raster protocol can discover the shared printer");
            }
            using (var encrypted = await connect())
            {
                await encrypted.SendAsync(new RpcRequest { Operation = "OpenPrintJob", RequestId = 1, Handle = printer.Id, Length = 128 }, token);
                check(await encrypted.ReceiveAsync<RpcResponse>(token) is { RequestId: 1, Error: "Unsupported" },
                    "The file server refuses legacy PDF print sessions without accepting uploads");
            }
            using (var encrypted = await connect())
            {
                await encrypted.SendAsync(PrinterProtocol.CreateRequest(printer.Id, [new(1, 1, 300, 300)]), token);
                check(await encrypted.ReceiveAsync<RpcResponse>(token) is { RequestId: 1, Error: "PrinterUnavailable" },
                    "A missing Windows printer cannot accept a raster upload or advertise fabricated DPI options");
            }
        }
        finally
        {
            store.Update(s => { s.Rules.RemoveAll(r => r.Id == grant.Id); s.Printers.RemoveAll(p => p.Id == printer.Id); return true; });
        }
    }

    internal static async Task RunAsync(StateStore store, AuditLog audit, Device device, Action<bool, string> check)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var token = timeout.Token;
        var printer = new PrinterShare(Guid.NewGuid(), "Test printer", "Test sink", true, Compression: true);
        var grant = new AccessRule(Guid.NewGuid(), device.GroupIds.Single(), printer.Id, "", 0, 0, false) { PrintAllow = true };
        store.Update(s => { s.Printers.Add(printer); s.Rules.Add(grant); return true; });
        RasterPage[] pages = [new(3, 2, 600, 1200), new(128, 128, 600, 1200)];
        var request = PrinterProtocol.CreateRequest(printer.Id, pages) with { AcceptCompression = true };
        var pixels = new byte[checked((int)request.Length)];
        for (var i = 0; i < pixels.Length; i += 4)
        {
            pixels[i] = (byte)(i >> 2);
            pixels[i + 1] = (byte)(i >> 10);
            pixels[i + 2] = (byte)(i >> 18);
            pixels[i + 3] = 255;
        }
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int submitted = 0, queries = 0;
        var server = new PrinterJobServer(store, audit, async (queue, document, layout, _, cancellation) =>
        {
            using var copy = new MemoryStream();
            await document.CopyToAsync(copy, cancellation);
            check(queue == printer.QueueName && layout.SequenceEqual(pages) && copy.ToArray().SequenceEqual(pixels),
                "Only the original ordered pixels and validated page dimensions reach the selected print queue");
            if (++submitted >= 2)
            {
                started.SetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellation);
            }
        }, queue =>
        {
            queries++;
            return (new PrinterResolution(300, 300), [new(300, 300), new(600, 1200)]);
        });
        var listed = server.ListPrinters(device).Single(p => p.Id == printer.Id);
        check(listed.HasValidResolutions() && listed.DefaultResolution == new PrinterResolution(300, 300) &&
            listed.Resolutions!.SequenceEqual([new PrinterResolution(300, 300), new(600, 1200)]) &&
            server.ListPrinters(device).Contains(listed) && queries == 1,
            "The authorized catalog reports and caches exact driver DPI pairs and the queue default");
        void Enable(bool enabled) => store.Update(s => s.Printers[s.Printers.FindIndex(p => p.Id == printer.Id)] = printer with { Enabled = enabled });
        async Task Session(Func<SecureTransport, Task> exchange, bool expireAfterExchange = false, RpcRequest? opening = null)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            using var outbound = new TcpClient();
            await outbound.ConnectAsync((IPEndPoint)listener.LocalEndpoint, token);
            using var inbound = await listener.AcceptTcpClientAsync(token);
            var material = RandomNumberGenerator.GetBytes(72);
            var offer = GenerationOffer.Create(new() { MaxBytes = 4 << 20 });
            using var remote = new SecureTransport(inbound.GetStream(), material, true, true, offer);
            using var client = new SecureTransport(outbound.GetStream(), material, false, true, offer);
            CryptographicOperations.ZeroMemory(material);
            using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token, remote.Retired);
            await client.SendAsync(opening ?? request, token);
            var decoded = await remote.ReceiveAsync<RpcRequest>(token);
            try
            {
                var serving = server.ServeAsync(remote, decoded, device, lifetime.Token);
                await exchange(client);
                if (expireAfterExchange) remote.Retire("Expired");
                try { await serving.WaitAsync(token); }
                catch (Exception e) when (expireAfterExchange && !token.IsCancellationRequested &&
                    e is IOException or OperationCanceledException or ObjectDisposedException) { }
            }
            finally { decoded.ReleasePayload(); }
        }
        async Task Ready(SecureTransport client)
        {
            var ready = await client.ReceiveAsync<RpcResponse>(token);
            if (ready is not { RequestId: 1, Error: null }) throw new InvalidDataException("Print setup failed.");
            check(ready.Compression, "An enabled printer negotiates raster compression");
            client.CompressRelay = ready.Compression;
        }
        async Task Upload(SecureTransport client)
        {
            await Ready(client);
            await client.SendAsync(new RelayFrame(pixels[..PrinterProtocol.ChunkSize]), token);
            await client.SendAsync(new RelayFrame(pixels[PrinterProtocol.ChunkSize..]), token);
            var received = await client.ReceiveAsync<RpcResponse>(token);
            if (received is not { RequestId: 2, Error: null }) throw new InvalidDataException("Print upload failed.");
        }
        try
        {
            foreach (var (invalid, reason) in new[]
            {
                (request with { Operation = "OpenPrintJob", Data = null, RasterPrintVersion = 0 }, "legacy PDF operation"),
                (request with { Data = "%PDF-1.7\nsample\n%%EOF"u8.ToArray() }, "PDF disguised as a raster manifest"),
                (request with { RasterPrintVersion = 3 }, "unknown raster version"),
                (request with { Length = long.MaxValue }, "oversized job")
            })
                await Session(async client =>
                {
                    check(await client.ReceiveAsync<RpcResponse>(token) is { RequestId: 1, Error: "InvalidPrintDocument" },
                        $"The printer rejects the {reason} before accepting image data");
                }, opening: invalid);
            await Session(async client =>
            {
                check(await client.ReceiveAsync<RpcResponse>(token) is { RequestId: 1, Error: "PrintBudgetExceeded" },
                    "The upload must fit its encrypted session including all headers and confirmation frames");
            }, opening: PrinterProtocol.CreateRequest(printer.Id, [new(1024, 1024, 300, 300)]));
            await Session(async client =>
            {
                check(await client.ReceiveAsync<RpcResponse>(token) is { RequestId: 1, Error: "ResolutionUnavailable" },
                    "The server rejects an unadvertised combination of two valid DPI axes before upload");
            }, opening: PrinterProtocol.CreateRequest(printer.Id, [new(1, 1, 600, 300)]));
            await Session(async client =>
            {
                await Ready(client);
                await client.SendAsync(new RelayFrame([], true), token);
                check(await client.ReceiveAsync<RpcResponse>(token) is { RequestId: 2, Error: "InvalidPrintDocument" },
                    "An early commit cannot print an incomplete document");
            });
            await Session(async client =>
            {
                await Ready(client);
                await client.SendAsync(new RelayFrame(pixels[..4]), token);
                check(await client.ReceiveAsync<RpcResponse>(token) is { RequestId: 2, Error: "InvalidPrintDocument" },
                    "A short non-final raster chunk cannot hold an upload open");
            });
            await Session(async client =>
            {
                await Ready(client);
                await client.SendAsync(new RelayFrame(pixels[..PrinterProtocol.ChunkSize]), token);
                await client.SendAsync(new RelayFrame(pixels[(PrinterProtocol.ChunkSize - 4)..]), token);
                check(await client.ReceiveAsync<RpcResponse>(token) is { RequestId: 2, Error: "InvalidPrintDocument" },
                    "The final raster chunk cannot exceed the declared pixel count");
            });
            await Session(async client =>
            {
                await Upload(client);
                await client.SendAsync(new RelayFrame([1, 2, 3, 4]), token);
                check(await client.ReceiveAsync<RpcResponse>(token) is { RequestId: 3, Error: "InvalidPrintDocument" } && submitted == 0,
                    "Extra raster data after the complete body is never interpreted as a print confirmation");
            });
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
            check(audit.Recent().Any(entry => entry is { Action: "Print", ActorType: "Device", Result: "OK" } &&
                entry.Actor == device.Name && entry.Fingerprint == device.PublicIdentity && entry.Target == printer.Name),
                "A completed print records the authenticated device fingerprint alongside its display name and printer");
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
                    "Revoking access during delivery cancels the driver operation");
            });
            Enable(true);
            started = new(TaskCreationOptions.RunContinuationsAsynchronously);
            await Session(async client =>
            {
                await Upload(client);
                await client.SendAsync(new RelayFrame([], true), token);
                await started.Task.WaitAsync(token);
            }, expireAfterExchange: true);
            check(submitted == 3 && audit.Recent().Any(entry => entry is { Action: "Print", Result: "OutcomeUnknown" } &&
                entry.Fingerprint == device.PublicIdentity && entry.Target == printer.Name),
                "Expiration during a committed print records an uncertain outcome without a second submission");
            check(!Directory.EnumerateFiles(store.DataDirectory, "print-*.tmp").Any(),
                "Completed, rejected and interrupted jobs remove their private raster staging files");
        }
        finally
        {
            store.Update(s => { s.Rules.RemoveAll(r => r.Id == grant.Id); s.Printers.RemoveAll(p => p.Id == printer.Id); return true; });
        }
    }
}
