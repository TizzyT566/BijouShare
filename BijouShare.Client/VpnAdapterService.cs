using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security;
using System.Security.Principal;

namespace BijouShare.Client;

// Only a verified session worker may open a lease. It consumes the browser's
// one-use Join token before contacting the VPN server or requesting a new grant.
// A restore can only use an existing grant for the identical owner and network.
internal sealed class VpnAdapterService(ILogger<VpnAdapterService> logger) : BackgroundService
{
    private static string PipeName(int pid) => $"BijouShare.Client.VpnAdapter.v2.{pid}";

    internal static async Task<NamedPipeClientStream> ConnectAsync(VpnAdapterRequest request, CancellationToken token)
    {
        if (!MountAliasPipe.IsInstalledClient)
            throw new IOException("VPNs require the installed BijouShare Client service. Open the console from its tray icon.");
        var message = request.Encode();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(45));
        var pipe = await ElevatedDriveRestoreService.OpenVerifiedPipeAsync(PipeName, timeout.Token);
        try
        {
            await pipe.WriteAsync(message, timeout.Token);
            var status = new byte[1];
            await pipe.ReadExactlyAsync(status, timeout.Token);
            if (status[0] != VpnBroker.Ready) throw VpnBroker.Failure(status[0]);
            timeout.Token.ThrowIfCancellationRequested();
            if (request.Operation == VpnAdapterOperation.Join)
                await pipe.WriteAsync(status, timeout.Token);
            return pipe;
        }
        catch { pipe.Dispose(); throw; }
    }

    protected override async Task ExecuteAsync(CancellationToken stop)
    {
        using var identity = WindowsIdentity.GetCurrent();
        using var self = Process.GetCurrentProcess();
        if (!identity.IsSystem || self.SessionId != 0 || !MountAliasPipe.IsInstalledClient) return;
        var active = new HashSet<Task>();
        try
        {
            while (!stop.IsCancellationRequested)
            {
                active.RemoveWhere(task => task.IsCompleted);
                if (active.Count >= 127)
                {
                    await Task.WhenAny(active).WaitAsync(stop);
                    continue;
                }
                NamedPipeServerStream? listener = null;
                try
                {
                    listener = ElevatedDriveRestoreService.CreatePipe(PipeName(Environment.ProcessId), 16 * 1024);
                    await listener.WaitForConnectionAsync(stop);
                    var connected = listener;
                    active.Add(Task.Run(() => ServeAsync(connected, stop)));
                    listener = null;
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    logger.LogDebug(e, "The VPN adapter endpoint is unavailable.");
                    await Task.Delay(1000, stop);
                }
                finally { listener?.Dispose(); }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        finally { await Task.WhenAll(active); }
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken stop)
    {
        using var client = pipe;
        using var startup = CancellationTokenSource.CreateLinkedTokenSource(stop);
        startup.CancelAfter(TimeSpan.FromSeconds(10));
        var verified = false;
        var running = false;
        try
        {
            var message = new byte[VpnAdapterRequest.Size];
            await pipe.ReadExactlyAsync(message, startup.Token);
            if (!ElevatedDriveRestoreService.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out var pid) || pid <= 0) return;
            using var worker = Process.GetProcessById(pid);
            if (!ElevatedDriveRestoreService.IsInstalledWorker(worker.SafeHandle) || worker.SessionId == 0) return;
            SecurityIdentifier? owner = null;
            pipe.RunAsClient(() =>
            {
                using var caller = WindowsIdentity.GetCurrent(ifImpersonating: true);
                if (caller is { IsSystem: false, ImpersonationLevel: TokenImpersonationLevel.Identification })
                    owner = caller.User;
            });
            if (owner is null || worker.HasExited) return;
            verified = true;
            if (!UserSessionLauncher.IsLaunchedWorker(worker.SessionId, pid, owner))
            {
                await pipe.WriteAsync(new byte[] { VpnBroker.Unregistered }, startup.Token);
                return;
            }

            var request = VpnAdapterRequest.Decode(message);
            var joining = request.Operation == VpnAdapterOperation.Join;
            if (!joining && !VpnConsent.IsApproved(owner, request))
            {
                await pipe.WriteAsync(new byte[] { VpnBroker.Denied }, startup.Token);
                return;
            }

            // The first Wintun setup can take longer than a local pipe handshake.
            startup.CancelAfter(TimeSpan.FromSeconds(35));
            using var adapter = new VpnAdapterNative(request.Subnet, request.Address, request.Server);
            startup.Token.ThrowIfCancellationRequested();
            if (worker.HasExited) return;
            try
            {
                if (joining) VpnConsent.Approve(owner, request);
                if (!VpnConsent.IsApproved(owner, request)) return;
                await pipe.WriteAsync(new byte[] { VpnBroker.Ready }, startup.Token);
                if (joining)
                {
                    var ack = new byte[1];
                    await pipe.ReadExactlyAsync(ack, startup.Token);
                    if (ack[0] != VpnBroker.Ready) return;
                }
                running = true;
            }
            finally
            {
                // Never keep a grant after a canceled join or failed handoff.
                if (joining && !running)
                    VpnConsent.Revoke(owner, request.ServerId, request.ShareId, request.Subnet, request.Grant);
            }
            await VpnBroker.PumpAsync(pipe, adapter, request, owner, stop, worker);
        }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or SecurityException or
            ArgumentException or OperationCanceledException or InvalidOperationException or Win32Exception or
            EntryPointNotFoundException or DllNotFoundException or BadImageFormatException)
        {
            logger.LogDebug(e, "VPN adapter connection ended.");
            if (!verified || running || startup.IsCancellationRequested) return;
            try { await pipe.WriteAsync(new[] { VpnBroker.ErrorCode(e) }, startup.Token); }
            catch (Exception write) when (write is IOException or OperationCanceledException or ObjectDisposedException) { }
        }
    }
}
