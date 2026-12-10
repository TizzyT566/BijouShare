using System.Net;
using BijouShare.Shared;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace BijouShare.Client;

public static class ClientManagementWeb
{
    public sealed record DeviceUpdate(string DeviceName);
    public sealed record DriveRequest(string MountPoint, string? Name = null);
    public sealed record ElevatedAccessRequest(string MountPoint, bool? Enabled);
    public sealed record ServerRequest(string Uri, string? MountPoint = null);
    public sealed record PendingLinkRequest(Guid Id);
    public sealed record ServerRemoval(string Host, int Port, string? MountPoint = null);
    public sealed record NetworkServiceUpdate(string ServerId, Guid ShareId, bool? Enabled, int? LocalPort);
    public sealed record PrinterUpdate(string ServerId, Guid ShareId, string Action, PrinterResolution? Resolution = null);

    public static void AddServices(IServiceCollection services)
    {
        services.AddSingleton<ClientDriveState>();
        services.AddSingleton<ClientManagement>();
        services.AddSingleton<ClientPrinters>();
        services.AddHostedService(provider => provider.GetRequiredService<ClientPrinters>());
        services.AddSingleton<NetworkServices>();
        services.AddHostedService(provider => provider.GetRequiredService<NetworkServices>());
        services.AddHostedService<ClientActivation>();
        services.AddAntiforgery(options =>
        {
            options.HeaderName = "X-CSRF-TOKEN";
            options.Cookie.Name = "BijouShare.Client.Csrf";
            options.Cookie.HttpOnly = true;
            options.Cookie.SameSite = SameSiteMode.Strict;
            options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
        });
    }

    public static void Map(WebApplication app)
    {
        app.Use(async (context, next) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers["X-Content-Type-Options"] = "nosniff";
            context.Response.Headers["X-Frame-Options"] = "DENY";
            context.Response.Headers.ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'";
            var remote = context.Connection.RemoteIpAddress;
            var host = context.Request.Host.Host;
            var localHost = host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                IPAddress.TryParse(host.Trim('[', ']'), out var hostIp) && IPAddress.IsLoopback(hostIp);
            var expectedOrigin = context.Request.Scheme + "://" + context.Request.Host;
            var origin = context.Request.Headers.Origin.ToString();
            if (remote is null || !IPAddress.IsLoopback(remote.IsIPv4MappedToIPv6 ? remote.MapToIPv4() : remote) || !localHost ||
                origin.Length > 0 && !origin.Equals(expectedOrigin, StringComparison.OrdinalIgnoreCase) ||
                context.Request.Headers["Sec-Fetch-Site"] == "cross-site")
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                await context.Response.WriteAsJsonAsync(new
                {
                    error = "Client management is available from this computer only."
                });
                return;
            }
            if (context.Request.Path.StartsWithSegments("/api") && !HttpMethods.IsGet(context.Request.Method))
            {
                try
                {
                    await context.RequestServices.GetRequiredService<IAntiforgery>().ValidateRequestAsync(context);
                }
                catch (AntiforgeryValidationException)
                {
                    context.Response.StatusCode = StatusCodes.Status400BadRequest;
                    await context.Response.WriteAsJsonAsync(new
                    {
                        error = "Refresh the page before making changes."
                    });
                    return;
                }
            }
            await next();
        });
        app.UseDefaultFiles();
        app.UseStaticFiles();
        app.MapGet("/api/session", (HttpContext context, IAntiforgery antiforgery) => Results.Ok(new
        {
            version = typeof(ClientManagementWeb).Assembly.GetName().Version!.ToString(3),
            csrfToken = antiforgery.GetAndStoreTokens(context).RequestToken
        }));
        app.MapGet("/api/state", (ClientManagement management) =>
        {
            management.PendingLinks.ConsoleActive();
            return Results.Ok(management.Snapshot());
        });
        app.MapGet("/api/pending-links", (ClientManagement management) => Results.Ok(management.PendingLinks.Snapshot()));
        app.MapPost("/api/pending-links/confirm", (PendingLinkRequest request, ClientManagement management,
            NetworkServices discovery, CancellationToken token) => Change(async () =>
        {
            await management.ConfirmLinkAsync(request.Id, token);
            discovery.RequestCatalog();
        }, management));
        app.MapPost("/api/pending-links/dismiss", (PendingLinkRequest request, ClientManagement management) =>
            Change(() =>
            {
                management.PendingLinks.Take(request.Id);
                return Task.CompletedTask;
            }, management));
        app.MapGet("/api/transfers", (TransferMeter transfers) => Results.Ok(transfers.Snapshot()));
        app.MapGet("/api/printers", (NetworkServices discovery, ClientPrinters printers) =>
        {
            discovery.RequestCatalog();
            return Results.Ok(printers.Snapshot());
        });
        app.MapPost("/api/printers", async (PrinterUpdate update, ClientPrinters printers, IHostApplicationLifetime appLifetime) =>
        {
            try
            {
                await printers.ChangeAsync(update.ServerId, update.ShareId, update.Action, appLifetime.ApplicationStopping, update.Resolution);
                return Results.Ok(printers.Snapshot());
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or InvalidDataException or
                InvalidOperationException or System.ComponentModel.Win32Exception or UnauthorizedAccessException)
            { return Results.BadRequest(new { error = ex.Message }); }
        });
        app.MapGet("/api/network-services", (NetworkServices services) => Results.Ok(services.Snapshot()));
        app.MapPost("/api/network-services", async (NetworkServiceUpdate request, NetworkServices services) =>
        {
            try
            {
                await services.SetEnabledAsync(request.ServerId, request.ShareId, request.Enabled ??
                    throw new ArgumentException("Specify whether to enable this network service."), request.LocalPort);
                return Results.Ok(services.Snapshot());
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidDataException)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
            {
                return Results.BadRequest(new { error = "Cannot save this network service setting in your Windows profile." });
            }
        });
        app.MapPut("/api/device", (DeviceUpdate update, ClientManagement management, CancellationToken token) =>
            Change(() => management.UpdateDeviceAsync(update.DeviceName, token), management));
        app.MapPost("/api/drives", (DriveRequest request, ClientManagement management, CancellationToken token) =>
            Change(() => management.ChangeDriveAsync(request.MountPoint, ClientManagement.DriveChange.Add, request.Name, token), management));
        app.MapPut("/api/drives", (DriveRequest request, ClientManagement management, CancellationToken token) =>
            Change(() => management.ChangeDriveAsync(request.MountPoint, ClientManagement.DriveChange.Rename, request.Name, token), management));
        app.MapPost("/api/drives/remove", (DriveRequest request, ClientManagement management, CancellationToken token) =>
            Change(() => management.ChangeDriveAsync(request.MountPoint, ClientManagement.DriveChange.Remove, null, token), management));
        app.MapPost("/api/drives/elevated-access", (ElevatedAccessRequest request, ClientManagement management, CancellationToken token) =>
            Change(() => management.SetElevatedAccessAsync(request.MountPoint, request.Enabled ??
                throw new ArgumentException("Specify whether elevated apps can access this drive."), token), management));
        app.MapPost("/api/servers", (ServerRequest request, ClientManagement management, CancellationToken token) =>
            Change(() => management.AddServerAsync(WadUri.Parse(request.Uri), request.MountPoint, token), management));
        app.MapPost("/api/servers/remove", (ServerRemoval request, ClientManagement management, CancellationToken token) =>
            Change(async () => await management.RemoveServerAsync(request.Host, request.Port, request.MountPoint, token), management));
        app.MapPost("/api/refresh", (ClientManagement management, CancellationToken token) =>
            Change(async () => { await management.RefreshAsync(token); }, management));
    }

    private static async Task<IResult> Change(Func<Task> change, ClientManagement management)
    {
        try
        {
            await change();
            return Results.Ok(management.Snapshot());
        }
        catch (Exception exception) when (exception is ArgumentException or FormatException or InvalidDataException)
        {
            return Results.BadRequest(new
            {
                error = exception.Message
            });
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            return Results.BadRequest(new
            {
                error = "Cannot save the client configuration. Check the service account and data directory."
            });
        }
    }
}
