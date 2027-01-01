using BijouShare.Shared;
using Microsoft.AspNetCore.DataProtection;

namespace BijouShare.Client;

internal static class ClientWorkerHost
{
    internal static async Task<int> RunAsync(ClientSettings settings, string directory, ClientCommandLine commandLine,
        CancellationToken cancellationToken = default)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [], ContentRootPath = AppContext.BaseDirectory });
        builder.WebHost.UseUrls($"http://127.0.0.1:{settings.ManagementPort}");
        builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = 8192);
        var access = new ClientManagementAccess();
        builder.Services.AddSingleton(access);
        builder.Services.AddSingleton(settings);
        settings.StartCache();
        builder.Services.AddSingleton(services => new TransferLedger(Path.Combine(directory, "transfer-stats.json"),
            services.GetRequiredService<ILogger<TransferLedger>>()));
        builder.Services.AddSingleton(services => services.GetRequiredService<TransferLedger>().For("client"));
        builder.Services.AddHostedService<TransferCheckpointService>();
        builder.Services.AddDataProtection().PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(directory, "web-keys")))
            .ProtectKeysWithDpapi(false).SetApplicationName("BijouShare.Client");
        builder.Services.AddSingleton<DriveConnections>();
        builder.Services.AddHostedService<DriveWorker>();
        ClientManagementWeb.AddServices(builder.Services);
        await using var host = builder.Build();
        using var shutdownCache = host.Lifetime.ApplicationStopped.Register(settings.CloseCache);
        access.RequireOwner(host);
        ClientManagementWeb.Map(host);
        using var tray = commandLine.NoBrowser ? null : ClientTray.StartForSession(directory, Environment.ProcessId,
            access.LaunchUrl, commandLine.SessionWorker ? null : host.Lifetime.StopApplication);
        if (!commandLine.NoBrowser)
            host.Services.GetRequiredService<ClientManagement>().PendingLinks.ReviewRequested += openConsole =>
            {
                tray?.ShowWarning("A server link is waiting for review. Check the address and fingerprint in the client console before connecting.");
                if (openConsole)
                    _ = OpenReviewAsync(access, host.Lifetime.ApplicationStopping);
            };
        if (tray is not null)
        {
            host.Services.GetRequiredService<LocalSharing>().Notify += tray.ShowNotice;
            host.Services.GetRequiredService<DriveConnections>().InviteRequired += (drive, address) =>
                tray.ShowWarning(ClientTray.InviteRequiredNotice(drive, address));
        }

        await host.StartAsync(cancellationToken);
        var address = host.Urls.Single();
        access.Listen(address);
        Console.WriteLine($"Client management: {address}");
        WadProtocol.RegisterOnLaunch(commandLine);
        if (tray is not null)
            WindowsTrayIcon.DetachPrivateConsole();
        if (commandLine.Command == ClientCommand.OpenManagement)
            ClientTray.OpenFromShortcut(await access.LaunchUrl(cancellationToken));
        await host.WaitForShutdownAsync(cancellationToken);
        return Environment.ExitCode;
    }

    private static async Task OpenReviewAsync(ClientManagementAccess access, CancellationToken stopping)
    {
        // A cold launch can reach the activation pipe before Kestrel publishes its URL.
        // Do not wait on the shell while acknowledging the link or holding the settings lock.
        await Task.Yield();
        try { ClientTray.OpenBrowser(await access.LaunchUrl(stopping)); }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested) { }
        catch (IOException) { Console.Error.WriteLine("Open the client console from the tray to review the pending server link."); }
    }
}
