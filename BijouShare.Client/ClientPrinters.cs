using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Client;

internal sealed class ClientPrinters(ClientSettings settings, ILogger<ClientPrinters> log) : BackgroundService
{
    private sealed record Catalog(ServerEndpoint Endpoint, PrinterDescriptor[] Printers, string? Error);
    private sealed record Running(PrinterListener Listener, Task Task, CancellationTokenSource Stop)
    {
        internal long NextCheck = Environment.TickCount64 + 30_000;
    }
    private readonly ConcurrentDictionary<string, Catalog> catalogs = new();
    private readonly ConcurrentDictionary<(string ServerId, Guid ShareId), Running> workers = new();
    private readonly ConcurrentDictionary<(string ServerId, Guid ShareId), string> errors = new();
    private readonly SemaphoreSlim changes = new(1, 1);

    internal void Update(ServerEndpoint endpoint, PrinterDescriptor[]? printers, string? error)
    {
        if (!settings.ServerSnapshot().Contains(endpoint)) return;
        if (printers != null && (printers.Length > 1024 || printers.Any(p => p is null || p.Id == Guid.Empty ||
            string.IsNullOrWhiteSpace(p.Name) || p.Name.Length > 100 || p.Name.Any(char.IsControl) ||
            ((p.DefaultResolution != null || p.Resolutions is { Length: > 0 }) && !p.HasValidResolutions())) ||
            printers.DistinctBy(p => p.Id).Count() != printers.Length))
            error = "The server returned an invalid printer list.";
        catalogs[endpoint.TrustedServerId!] = new(endpoint, error == null ? printers ?? [] : [],
            error ?? (printers == null ? "Update the server to enable printer sharing." : null));
    }

    internal object Snapshot()
    {
        var saved = settings.PrinterSnapshot();
        var endpoints = settings.ServerSnapshot();
        var online = catalogs.Values.Where(c => endpoints.Contains(c.Endpoint)).ToArray();
        var entries = online.SelectMany(c => c.Printers.Select(p =>
            (ServerId: c.Endpoint.TrustedServerId!, ShareId: p.Id, ServerName: c.Endpoint.PresentedServerName ?? c.Endpoint.Name, Name: p.Name)));
        var rows = entries.Concat(saved.Select(p => (p.ServerId, p.ShareId, p.ServerName, p.Name)))
            .DistinctBy(p => (p.ServerId, p.ShareId)).OrderBy(p => p.ServerName).ThenBy(p => p.Name).Select(p =>
            {
                var pref = saved.FirstOrDefault(s => s.ServerId == p.ServerId && s.ShareId == p.ShareId);
                var printer = online.FirstOrDefault(c => c.Endpoint.TrustedServerId == p.ServerId)?.Printers.FirstOrDefault(s => s.Id == p.ShareId);
                string? error = null;
                bool listening = false;
                int queued = 0, attention = 0;
                if (pref != null)
                {
                    workers.TryGetValue(pref.Key, out var worker);
                    listening = worker is { Task.IsCompleted: false };
                    error = errors.GetValueOrDefault(pref.Key) ?? worker?.Listener.Error;
                    var dir = PrinterListener.SpoolDirectory(settings, pref);
                    if (Directory.Exists(dir))
                        foreach (var file in Directory.EnumerateFiles(dir))
                            switch (Path.GetExtension(file))
                            {
                                case ".ready": queued++; break;
                                case ".failed": case ".unknown": attention++; break;
                            }
                }
                return new { p.ServerId, p.ShareId, p.Name, p.ServerName, windowsName = pref == null ? null : WindowsPrinterQueue.DisplayName(pref),
                    added = pref != null, available = printer != null, listening, queued, attention, error,
                    defaultResolution = printer?.DefaultResolution, resolutions = printer?.Resolutions ?? [], selectedResolution = pref?.Resolution };
            }).ToArray();
        return new { printers = rows, checking = endpoints.Any(e => !catalogs.ContainsKey(e.TrustedServerId!)), warnings = online.Where(c => c.Error != null)
            .Select(c => (c.Endpoint.PresentedServerName ?? c.Endpoint.Name) + " · " + c.Error).ToArray() };
    }

    internal async Task ChangeAsync(string serverId, Guid shareId, string action, CancellationToken token,
        PrinterResolution? resolution = null)
    {
        ServerIdentityNaming.ValidateId(serverId);
        await changes.WaitAsync(token);
        try
        {
            var saved = settings.PrinterSnapshot();
            var pref = saved.FirstOrDefault(p => p.ServerId == serverId && p.ShareId == shareId);
            if (action == "add" || (action == "resolution" && pref != null))
            {
                if (!catalogs.TryGetValue(serverId, out var catalog) || !settings.ServerSnapshot().Contains(catalog.Endpoint) ||
                    catalog.Printers.FirstOrDefault(p => p.Id == shareId) is not { } printer)
                    throw new ArgumentException("This printer is unavailable. Refresh the printer list and check its Print permission.");
                if (printer.Resolutions is not { Length: > 0 } choices || printer.DefaultResolution == null)
                    throw new ArgumentException("The server did not report any usable printer resolutions. Check the printer driver on the server.");
                // Repair keeps the existing choice. Only a deliberate preference change can clear it.
                if (action == "add" && pref != null) resolution = pref.Resolution;
                if (resolution is { } dpi && !choices.Contains(dpi))
                    throw new ArgumentException("This resolution is unavailable. Select one currently offered by the printer.");
                if (action == "resolution" && pref != null)
                {
                    if (pref.Resolution != resolution) settings.ChangePrinter(pref with { Resolution = resolution }, true);
                    return;
                }
                if (!MountAliasPipe.IsInstalledClient)
                    throw new InvalidOperationException("Install BijouShare Client to add a Windows printer.");
                bool newSelection = pref == null;
                if (pref == null)
                {
                    var port = FindPort(saved);
                    pref = new(serverId, shareId, catalog.Endpoint.PresentedServerName ?? catalog.Endpoint.Name, printer.Name, port, resolution);
                    // Persist intent first so a crash following UAC leaves a recoverable entry.
                    settings.ChangePrinter(pref, true);
                }
                if (!WindowsPrinterQueue.IsProtected(serverId, shareId, pref.Port))
                {
                    await StopAsync(pref.Key);
                    try { await WindowsPrinterQueue.ConfigureAsync(true, serverId, shareId, pref.Name, pref.Port, token); }
                    catch (System.ComponentModel.Win32Exception ex) when (newSelection && ex.NativeErrorCode == 1223)
                    {
                        settings.ChangePrinter(pref, false);
                        throw;
                    }
                }
                await StartAsync(pref, token);
            }
            else if (action == "remove" && pref != null)
            {
                await StopAsync(pref.Key);
                await WindowsPrinterQueue.ConfigureAsync(false, serverId, shareId, pref.Name, pref.Port, token);
                ClearJobs(pref, removeAll: true);
                settings.ChangePrinter(pref, false);
                errors.TryRemove(pref.Key, out _);
            }
            else if (action == "clear" && pref != null)
            {
                ClearJobs(pref, removeAll: false);
                if (workers.TryGetValue(pref.Key, out var active)) active.Listener.ClearFinishedError();
            }
            else throw new ArgumentException("Select a printer and a supported action.");
        }
        finally { changes.Release(); }
    }

    private static int FindPort(PrinterSetting[] existing)
    {
        for (var attempt = 0; attempt < 64; attempt++)
        {
            int port = RandomNumberGenerator.GetInt32(49152, 65536);
            if (existing.Any(p => p.Port == port)) continue;
            try { using var reservation = LocalListenerGuard.Reserve(port, NetworkServiceProtocol.Tcp); return port; }
            catch (SocketException) { }
        }
        throw new IOException("Windows could not allocate a local printer port.");
    }

    private void ClearJobs(PrinterSetting pref, bool removeAll)
    {
        var dir = PrinterListener.SpoolDirectory(settings, pref);
        if (!Directory.Exists(dir)) return;
        foreach (var path in Directory.EnumerateFiles(dir))
            if (Path.GetExtension(path) is ".failed" or ".unknown" ||
                removeAll && Path.GetExtension(path) is ".ready" or ".part" or ".committing")
                File.Delete(path);
    }

    private async Task StartAsync(PrinterSetting pref, CancellationToken token)
    {
        if (workers.TryGetValue(pref.Key, out var current))
        {
            if (!current.Task.IsCompleted)
            {
                var now = Environment.TickCount64;
                if (now < current.NextCheck) return;
                current.NextCheck = now + 30_000;
                if (WindowsPrinterQueue.IsProtected(pref.ServerId, pref.ShareId, pref.Port)) return;
            }
            await StopAsync(pref.Key);
        }
        if (!WindowsPrinterQueue.IsProtected(pref.ServerId, pref.ShareId, pref.Port))
            throw new IOException("Windows printer setup is incomplete. Choose Repair printer.");
        var socket = await WindowsPrinterQueue.OpenListenerAsync(pref.ServerId, pref.ShareId, pref.Port, token);
        var stop = new CancellationTokenSource();
        var worker = new PrinterListener(pref, socket, settings, PrinterListener.SpoolDirectory(settings, pref))
        {
            SelectedResolution = () => settings.PrinterSnapshot().FirstOrDefault(p => p.Key == pref.Key)?.Resolution,
            CurrentPrinter = () => catalogs.TryGetValue(pref.ServerId, out var currentCatalog) &&
                settings.ServerSnapshot().Contains(currentCatalog.Endpoint)
                ? currentCatalog.Printers.FirstOrDefault(p => p.Id == pref.ShareId) : null,
            // Keep the local queue available offline. Wait for a compatible
            // server catalog before spending CPU and disk on rasterization.
            CanUpload = endpoint => catalogs.TryGetValue(pref.ServerId, out var catalog) &&
                catalog.Error == null && settings.ServerSnapshot().Contains(catalog.Endpoint) &&
                catalog.Endpoint.TrustedServerId == endpoint.TrustedServerId
        };
        workers[pref.Key] = new(worker, worker.RunAsync(stop.Token), stop);
        errors.TryRemove(pref.Key, out _);
    }

    private async Task StopAsync((string ServerId, Guid ShareId) key)
    {
        if (!workers.TryRemove(key, out var running)) return;
        using var stop = running.Stop;
        await stop.CancelAsync();
        try { await running.Task; }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (Exception ex) { log.LogWarning(ex, "Printer listener stopped for {Printer}", key.ShareId); }
    }

    protected override async Task ExecuteAsync(CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                await changes.WaitAsync(token);
                try
                {
                    foreach (var pref in settings.PrinterSnapshot())
                    {
                        try { await StartAsync(pref, token); }
                        catch (Exception ex) when (!token.IsCancellationRequested)
                        {
                            errors[pref.Key] = ex.Message;
                        }
                    }
                    var endpoints = settings.ServerSnapshot();
                    foreach (var (key, catalog) in catalogs)
                        if (!endpoints.Contains(catalog.Endpoint)) catalogs.TryRemove(key, out _);
                }
                finally { changes.Release(); }
                await Task.Delay(3000, token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally
        {
            await changes.WaitAsync();
            try { foreach (var pref in workers.Keys) await StopAsync(pref); }
            finally { changes.Release(); }
        }
    }
}
