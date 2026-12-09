using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using BijouShare.Shared;

namespace BijouShare.Server;

internal sealed class PrinterJobServer(StateStore store, AuditLog audit,
    Func<string, Stream, string, CancellationToken, Task> print)
{
    private readonly SemaphoreSlim slots = new(4);
    private readonly ConcurrentDictionary<Guid, byte> activeDevices = new();

    internal async Task ServeAsync(SecureTransport transport, RpcRequest request, Device device, CancellationToken shutdown)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
        deadline.CancelAfter(TimeSpan.FromMinutes(5));
        var token = deadline.Token;
        long stage = 1;
        string targetName = request.Handle.ToString();
        Task Reply(string? error = null) => transport.SendAsync(new RpcResponse { RequestId = stage, Error = error }, token);
        if (request.RequestId != 1 || request.Handle == Guid.Empty || request.Length is < 8 or > PrinterProtocol.MaxBytes ||
            request.Path != "\\" || request.Data is not null || request.Destination is not null || request.InviteCode is not null ||
            request.NetworkProtocol != 0 || request.OutcomeId != 0 || request.RecoveryAttempt)
        {
            await Reply("InvalidParameter");
            return;
        }
        if (!slots.Wait(0)) { await Reply("PrinterBusy"); return; }
        try
        {
            if (!activeDevices.TryAdd(device.Id, 0)) { await Reply("PrinterBusy"); return; }
            try
            {
                long revision = store.Revision;
                var target = store.AuthorizePrinter(device, request.Handle);
                targetName = target.Name;
                void Demand()
                {
                    transport.DemandActive();
                    var current = store.Revision;
                    if (current == Interlocked.Read(ref revision)) return;
                    var authorized = store.AuthorizePrinter(device, request.Handle);
                    if (!StringComparer.OrdinalIgnoreCase.Equals(authorized.QueueName, target.QueueName))
                        throw new UnauthorizedAccessException();
                    Interlocked.Exchange(ref revision, current);
                }
                await Reply();
                stage = 2;
                using var document = new MemoryStream((int)request.Length);
                while (document.Length < request.Length)
                {
                    var frame = await transport.ReceiveAsync<RelayFrame>(token);
                    if (frame.End || frame.Data.Length == 0 || frame.Data.Length > request.Length - document.Length)
                        throw new InvalidDataException("Invalid print document length.");
                    Demand();
                    document.Write(frame.Data);
                }
                if (!PrinterProtocol.IsPdf(document.GetBuffer().AsSpan(0, (int)document.Length)))
                    throw new InvalidDataException("Incomplete PDF print job.");
                Demand();
                await Reply();
                stage = 3;
                if (!(await transport.ReceiveAsync<RelayFrame>(token)).End)
                    throw new InvalidDataException("Missing print confirmation.");
                Demand();
                document.Position = 0;
                // A disconnected upload has no side effects. Only this explicit confirmation can submit paper.
                using var rendering = CancellationTokenSource.CreateLinkedTokenSource(token);
                async Task WatchAccess()
                {
                    try
                    {
                        while (true)
                        {
                            await Task.Delay(250, rendering.Token);
                            Demand();
                        }
                    }
                    catch (OperationCanceledException) when (rendering.IsCancellationRequested) { }
                    catch (UnauthorizedAccessException) { await rendering.CancelAsync(); throw; }
                }
                var watcher = WatchAccess();
                try { await print(target.QueueName, document, $"BijouShare - {device.Name}", rendering.Token); }
                finally { await rendering.CancelAsync(); await watcher; }
                audit.Write(device.Name, "Print", targetName, "OK");
                await Reply();
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or InvalidDataException or IOException or
                ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception or COMException or NotSupportedException)
            {
                var error = ex switch { UnauthorizedAccessException => "AccessDenied", InvalidDataException => "InvalidPrintDocument", _ => "PrintFailed" };
                var detail = ex is UnauthorizedAccessException ? null : ex.InnerException is System.ComponentModel.Win32Exception windows
                    ? $"{ex.Message} {windows.Message} ({windows.NativeErrorCode})" : ex.Message;
                audit.Write(device.Name, "Print", targetName, error, detail);
                await Reply(error);
            }
            finally { activeDevices.TryRemove(device.Id, out _); }
        }
        finally { slots.Release(); }
    }
}
