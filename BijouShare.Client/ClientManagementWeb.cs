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
    public sealed record VpnUpdate(string ServerId, Guid ShareId, bool? Join, string? Subnet, string? ViewId = null, string? Token = null);
    public sealed record VpnView(string? ViewId, string? Token = null);
    public sealed record VpnTarget(string? ViewId, string ServerId, Guid ShareId, string? Subnet);

    public static void AddServices(IServiceCollection services)
    {
        services.AddSingleton<ClientDriveState>();
        services.AddSingleton<ClientManagement>();
        services.AddSingleton<ClientUpdates>();
        services.AddHostedService(provider => provider.GetRequiredService<ClientUpdates>());
        services.AddSingleton<ClientVpns>();
        services.AddHostedService(provider => provider.GetRequiredService<ClientVpns>());
        services.AddSingleton<ClientPrinters>();
        services.AddHostedService(provider => provider.GetRequiredService<ClientPrinters>());
        services.AddSingleton<NetworkServices>();
        services.AddHostedService(provider => provider.GetRequiredService<NetworkServices>());
        services.AddSingleton<LocalSharing>();
        services.AddHostedService(provider => provider.GetRequiredService<LocalSharing>());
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
        SharingWeb.Map(app);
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
        app.MapGet("/api/updates", (ClientUpdates updates) => Results.Ok(updates.Snapshot()));
        app.MapPost("/api/updates/{action}", async (string action, string? version, ClientUpdates updates, CancellationToken token) =>
        {
            try
            {
                if (await UpdatePolicy.RequestAsync(action, version, token)) return Results.Ok(updates.Snapshot());
                if (action == "install" && !UpdatePolicy.ValidAction(action, version, UpdatePolicy.Pending))
                    return Results.Conflict(new { error = "The update changed. Review the latest version before installing." });
            }
            catch (IOException) when (action == "install")
            {
                return Results.BadRequest(new { error = "The update service is busy or unavailable. Try again or restart Windows to apply the queued update." });
            }
            catch (Exception e) when (e is IOException or System.ComponentModel.Win32Exception or UnauthorizedAccessException)
            { /* Elevation can be declined. Leave the machine policy unchanged. */ }
            return Results.BadRequest(new { error = "The update request was canceled or could not be approved." });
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
        app.MapGet("/api/vpns", (NetworkServices discovery, ClientVpns vpns) =>
        {
            discovery.RequestCatalog();
            return Results.Ok(vpns.Snapshot());
        });
        // The owner bearer and antiforgery token have already been validated.
        // Bind each stream to the specific console session that opened it.
        static string Session(HttpContext context) => context.Request.Headers["X-CSRF-TOKEN"].ToString();
        static IResult Gone() => Results.Json(new { error = "Return to VPNs to refresh this page." }, statusCode: 410);
        app.MapPost("/api/vpns/view", async (HttpContext context, ClientVpns vpns, IHostApplicationLifetime lifetime) =>
        {
            var session = Session(context);
            using var done = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted, lifetime.ApplicationStopping);
            var viewId = vpns.OpenView(session, done.Token);
            if (viewId == null)
            {
                context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                await context.Response.WriteAsJsonAsync(new { error = "Close an unused VPN page and try again." });
                return;
            }
            try
            {
                context.Response.ContentType = "application/x-ndjson";
                await context.Response.WriteAsync(System.Text.Json.JsonSerializer.Serialize(new { viewId }) + "\n", done.Token);
                await context.Response.Body.FlushAsync(done.Token);
                using var timer = new PeriodicTimer(TimeSpan.FromSeconds(3));
                while (await timer.WaitForNextTickAsync(done.Token) && vpns.ViewActive(session, viewId))
                {
                    // Writing detects dead connections. Only a browser heartbeat extends the lease.
                    await context.Response.WriteAsync("\n", done.Token);
                    await context.Response.Body.FlushAsync(done.Token);
                }
            }
            catch (OperationCanceledException) when (done.IsCancellationRequested) { }
            catch (IOException) { /* Browser closed the stream. */ }
            finally { vpns.CloseView(session, viewId); }
        });
        app.MapPost("/api/vpns/heartbeat", (HttpContext context, VpnView page, ClientVpns vpns) =>
            vpns.ViewActive(Session(context), page.ViewId, heartbeat: true) ? Results.NoContent() : Gone());
        app.MapPost("/api/vpns/close-view", (HttpContext context, VpnView page, ClientVpns vpns) =>
        {
            vpns.CloseView(Session(context), page.ViewId);
            return Results.NoContent();
        });
        app.MapPost("/api/vpns/token", (HttpContext context, VpnTarget target, ClientVpns vpns) =>
        {
            try
            {
                var token = vpns.IssueButton(Session(context), target.ViewId, target.ServerId, target.ShareId, target.Subnet);
                return token == null ? Gone() : Results.Ok(new { token });
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        });
        app.MapPost("/api/vpns/revoke-token", (HttpContext context, VpnView page, ClientVpns vpns) =>
        {
            vpns.RevokeButton(Session(context), page.ViewId, page.Token);
            return Results.NoContent();
        });
        app.MapPost("/api/vpns", async (HttpContext context, VpnUpdate update, ClientVpns vpns) =>
        {
            try
            {
                if (update.Join == true) vpns.Join(Session(context), update.ViewId, update.Token, update.ServerId, update.ShareId, update.Subnet);
                else if (update.Join == false) await vpns.LeaveAsync(update.ServerId, update.ShareId);
                else throw new ArgumentException("Choose Join or Leave.");
                return Results.Ok(vpns.Snapshot());
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or InvalidDataException or
                InvalidOperationException or UnauthorizedAccessException or System.Security.SecurityException or
                System.Security.Cryptography.CryptographicException)
            { return Results.BadRequest(new { error = ex.Message }); }
        });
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
        app.MapPut("/api/performance", (ClientPerformance options, ClientSettings settings, ClientManagement management) =>
            Change(() =>
            {
                settings.ConfigurePerformance(options);
                return Task.CompletedTask;
            }, management));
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
        app.MapPost("/api/servers/restore-children", (ServerRemoval request, ClientManagement management, ClientSettings settings) =>
            Change(() =>
            {
                settings.RestoreChildren(request.Host, request.Port, request.MountPoint);
                return Task.CompletedTask;
            }, management));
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
