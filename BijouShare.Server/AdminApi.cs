using System.Diagnostics;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.RateLimiting;
using BijouShare.Shared;

namespace BijouShare.Server;

public static partial class AdminApi
{
    public sealed record ServerNameUpdate(string Name);
    public sealed record LinkHostUpdate(string LinkHost);
    public sealed record EnrollmentSettings(bool InviteOnly, int? PendingLifetimeMinutes = null,
        int? MaxPendingPerAddress = null);
    public sealed record Login(string Name, string Password);
    public sealed record PasswordChange(string CurrentPassword, string NewPassword);
    public sealed record DeviceApproval(Guid[] GroupIds, string Fingerprint, DateTime? FirstSeenUtc = null);
    public sealed record DeviceUpdate(bool Enabled, Guid[] GroupIds);
    public sealed record InviteCreation(string Name, Guid[] GroupIds, int? MaxUses, DateTimeOffset? ExpiresUtc);
    private sealed record ShareSummary(Guid Id, string Name, string? LocalPath, bool Enabled, bool IsAggregate,
        string Kind = "filesystem", string? Host = null, int? Port = null, NetworkServiceProtocol? Protocol = null,
        string? QueueName = null, string? Subnet = null, bool Compression = false, bool Prefetch = false,
        string? Publisher = null, bool Online = false, int? ListenerPort = null, string? ListenerStatus = null);
    public sealed record PeerSelection(string Name, bool Enabled, Guid? DeviceId = null, Guid? EnrollmentId = null,
        Guid? SourceId = null, int? ListenerPort = null);
    public sealed record PermissionRuleUpdate(Guid Id, Guid GroupId, Guid ShareId, string Path,
        Permission Allow, Permission Deny, bool Inherit, AccessScope[]? AdditionalScopes = null,
        NetworkServiceAccess? NetworkAllow = null, NetworkServiceAccess? NetworkDeny = null,
        bool? PrintAllow = null, bool? PrintDeny = null, VpnPortRule[]? VpnRules = null,
        bool? DropAllow = null, bool? DropDeny = null);
    public sealed record Setup(string ServerName, string AdminName, string Password, string ConfirmPassword, string LinkHost);
    public static string CredentialVersion(AdminCredential admin) => Convert.ToHexString(SHA3_256.HashData(admin.Hash));
    public static void MapAdminApi(this WebApplication app)
    {
        var started = Stopwatch.GetTimestamp();
        var listeners = app.Services.GetRequiredService<PublishedServiceListeners>();
        app.MapGet("/api/session", (HttpContext context, IAntiforgery antiforgery, StateStore store) => Results.Ok(new
        {
            version = typeof(AdminApi).Assembly.GetName().Version!.ToString(3),
            setupRequired = !store.IsInitialized,
            cryptoSuite = Wire.CryptoSuite,
            cryptoProvider = HybridKem.ProviderName,
            cryptoSupported = HybridKem.IsSupported && SHA3_256.IsSupported,
            authenticated = context.User.Identity?.IsAuthenticated == true,
            name = context.User.Identity?.Name,
            csrfToken = antiforgery.GetAndStoreTokens(context).RequestToken
        }));
        app.MapPost("/api/setup", (Setup setup, HttpContext context, StateStore store, AuditLog audit) =>
        {
            if (!ServerSetupSecurity.IsLocalRequest(context))
                return Results.Json(new
                {
                    error = "Complete server setup from a browser on this computer."
                }, statusCode: StatusCodes.Status403Forbidden);
            if (store.IsInitialized)
                return Results.Conflict(new
                {
                    error = "Server setup is already complete. Sign in to manage it."
                });
            try
            {
                if (!store.TryCompleteSetup(setup.ServerName, setup.AdminName, setup.Password, setup.ConfirmPassword, setup.LinkHost))
                    return Results.Conflict(new
                    {
                        error = "Server setup is already complete. Sign in to manage it."
                    });
                audit.WriteAdmin(setup.AdminName, "ServerSetup", setup.ServerName);
                return Results.Ok();
            }
            catch (ArgumentException exception) { return Results.BadRequest(new { error = exception.Message }); }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
            {
                return Results.BadRequest(new
                {
                    error = "Cannot save server setup. Check the service account and data directory."
                });
            }
        }).RequireRateLimiting("setup");
        app.MapPost("/api/login", async (Login login, HttpContext context, StateStore store, AuditLog audit) =>
        {
            var verified = store.AuthenticateAdmin(login.Name, login.Password);
            if (verified is null)
            {
                audit.WriteUnverified(login.Name, "AdminLogin", "Web UI", "Denied");
                return Results.Unauthorized();
            }
            // Bind the cookie to the credential actually verified, not a later password-reset snapshot.
            var version = CredentialVersion(verified);
            await context.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme,
                new ClaimsPrincipal(new ClaimsIdentity([new(ClaimTypes.Name, login.Name), new("credential", version)],
                    CookieAuthenticationDefaults.AuthenticationScheme)));
            audit.WriteAdmin(login.Name, "AdminLogin", "Web UI");
            return Results.Ok();
        }).RequireRateLimiting("login");
        var api = app.MapGroup("/api").RequireAuthorization();
        MapFederation(api);
        MapApplications(api);
        api.MapPost("/server/name", (ServerNameUpdate update, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "RenameServer", update.Name, () => { store.RenameServer(update.Name); return true; }));
        api.MapPost("/server/link-host", (LinkHostUpdate update, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "ChangeLinkHost", update.LinkHost, () =>
                store.Update(s => new { linkHost = s.LinkHost = StateStore.NormalizeLinkHost(update.LinkHost) })));
        api.MapPost("/server/ports", (PortUpdate update, ServerPortSettings ports, HttpContext context) =>
            ports.SaveAsync(update, context));
        api.MapGet("/server/cache-usage", (StateStore store) => Results.Ok(new
        {
            usedBytes = store.ReadCache.Bytes, store.ReadCache.Hits
        }));
        api.MapPost("/server/performance", (ServerPerformance settings, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "ChangeRamCache", settings.RamCache ? $"{settings.LimitMiB} MiB" : "Disabled",
                () => store.Update(s => s.Performance = settings)));
        api.MapPost("/server/enrollment", (EnrollmentSettings settings, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "ChangeEnrollment", settings.InviteOnly ? "Invite only" : "Manual approval and invites", () =>
            {
                // An older console can still change the mode without resetting queue policy.
                if (settings is { PendingLifetimeMinutes: null, MaxPendingPerAddress: null })
                {
                    store.SetInviteOnly(settings.InviteOnly);
                    return new { settings.InviteOnly, replaced = 0 };
                }
                if (settings.PendingLifetimeMinutes is not int lifetime || settings.MaxPendingPerAddress is not int limit)
                    throw new ArgumentException("Specify both the request lifetime and pending requests per address.");
                var replaced = store.SetEnrollmentPolicy(settings.InviteOnly, lifetime, limit);
                return new { settings.InviteOnly, replaced };
            }));
        api.MapPost("/logout", async (HttpContext context) => { await context.SignOutAsync(); return Results.Ok(); });
        api.MapPost("/server/audit-retention", (AuditRetention settings, AuditLog audit, HttpContext context) =>
            Save(context, audit, "ChangeAuditRetention", $"{settings.Count} {settings.Unit}", () => audit.SetRetention(settings)));
        api.MapGet("/activity/recent", (StateStore store, AuditLog audit) =>
        {
            var now = DateTime.UtcNow;
            return Results.Ok(new
            {
                events = audit.Recent(),
                activityFrom = store.Read(s => DateOnly.FromDateTime(s.AuditRetention.Cutoff(now))),
                activityThrough = DateOnly.FromDateTime(now)
            });
        });
        api.MapGet("/activity", (DateOnly day, long? before, AuditLog audit) =>
        {
            try { return Results.Ok(audit.ReadDay(day, before)); }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return Results.Problem("Cannot read activity history.", statusCode: StatusCodes.Status503ServiceUnavailable);
            }
        });
        api.MapGet("/crypto-sessions", (StateStore store) => Results.Ok(store.Sessions.Snapshot()));
        api.MapGet("/transfers", (StateStore store, ServerTransfers transfers, FileServer server) =>
        {
            var traffic = transfers.Snapshot(store);
            return Results.Ok(new
            {
                traffic.Aggregate, traffic.Devices, vpns = server.VpnOverview(),
                connectedIds = store.Sessions.ConnectedDeviceIds(),
                uptimeSeconds = (long)Stopwatch.GetElapsedTime(started).TotalSeconds
            });
        });
        static object Offers(ServerState s, StateStore store) =>
            s.Devices.SelectMany(d => store.Publishers.Offered(d)
                .Where(item => !s.PeerShares.Any(p => p.EnrollmentId == d.EnrollmentId && p.DeviceId == d.Id && p.Source?.Id == item.Id))
                .Select(item => new { deviceId = d.Id, d.EnrollmentId, device = d.Name, fingerprint = d.PublicIdentity,
                    sourceId = item.Id, item.Name, item.Kind, item.Directory, item.Protocol, item.Port })).ToArray();

        ShareSummary[] Shares(ServerState s, StateStore store) =>
            s.Shares.Select(share => new ShareSummary(share.Id, share.Name, share.LocalPath, share.Enabled, false,
                    Compression: share.Compression, Prefetch: share.Prefetch))
                .Concat(s.NetworkServices.Select(share => new ShareSummary(share.Id, share.Name, null, share.Enabled, false,
                    "network", share.Host, share.Port, share.Protocol, Compression: share.Compression)))
                .Concat(s.Printers.Select(share => new ShareSummary(share.Id, share.Name, null, share.Enabled, false,
                    "printer", QueueName: share.QueueName, Compression: share.Compression)))
                .Concat(s.Vpns.Select(share => new ShareSummary(share.Id, share.Name, null, share.Enabled, false,
                    "vpn", Subnet: share.Subnet, Compression: share.Compression)))
                .Concat(s.PeerShares.Select(p => new ShareSummary(p.Id, p.Name, null, p.Enabled, false,
                    p.Source?.Kind switch { "File" => "filesystem", "Printer" => "printer", "Network" => "network", _ => "drop" },
                    Port: p.Source?.Port, Protocol: p.Source?.Protocol,
                    Publisher: p.Source == null ? null : (s.Devices.Find(d => d.Id == p.DeviceId && d.EnrollmentId == p.EnrollmentId)?.Name ??
                        "Unavailable device") + " / " + p.Source.Name, Online: store.Online(s, p),
                    ListenerPort: p.ListenerPort, ListenerStatus: listeners.Status(s, p))))
                .Prepend(new(StateStore.AllSharesId, StateStore.AllSharesName, null, true, true, "all")).ToArray();

        // Polling for device publications and listener status doesn't need rules, invites or activity.
        api.MapGet("/share-directory", (StateStore store) => store.Read(s => Results.Ok(new
        {
            offers = Offers(s, store),
            shares = Shares(s, store)
        })));
        api.MapGet("/state", (StateStore store, AuditLog audit, ServerOptions options, WebPortListener web, HttpContext context, bool? summary) => store.Read(s => Results.Ok(new
        {
            s.ServerName,
            linkHost = s.LinkHost ?? Environment.MachineName,
            s.ServerId,
            ServerIdentityNaming.FolderIdLength,
            s.InviteOnly,
            s.PendingLifetimeMinutes,
            s.MaxPendingPerAddress,
            s.AuditRetention,
            s.Performance,
            activityFrom = DateOnly.FromDateTime(s.AuditRetention.Cutoff(DateTime.UtcNow)),
            activityThrough = DateOnly.FromDateTime(DateTime.UtcNow),
            s.ServerPublicKey,
            s.ServerMlKemPublicKey,
            filePort = options.Port,
            webPort = web.CurrentPort,
            webPortEditable = ServerPortSettings.IsDirectWebEndpoint(context, web.CurrentPort),
            storageAccount = FileService.StorageAccount,
            cryptoSuite = Wire.CryptoSuite,
            cryptoProvider = HybridKem.ProviderName,
            cryptoSupported = HybridKem.IsSupported && SHA3_256.IsSupported,
            groups = s.Groups.Select(group => new
            {
                group.Id,
                inherited = s.Federation.Groups.GetValueOrDefault(group.Id),
                group.Name,
                isAdministrator = group.Id == StateStore.AdministratorGroupId
            }),
            offers = Offers(s, store),
            shares = Shares(s, store),
            s.Rules,
            connectedIds = store.Sessions.ConnectedDeviceIds(),
            devices = s.Devices.Select(d => new
            {
                d.Id,
                d.Name,
                d.GroupIds,
                adopted = s.Federation.Devices.Contains(d.Id),
                d.Enabled,
                d.PublicIdentity,
                fingerprint = d.PublicIdentity
            }),
            pendingDevices = store.ActiveRequests(s).Select(d => new
            {
                d.Id,
                d.Name,
                d.FirstSeenUtc,
                d.LastSeenUtc,
                d.Rejected,
                d.PublicIdentity,
                fingerprint = d.PublicIdentity
            }).ToArray(),
            invites = s.Invites.Select(invite => new
            {
                invite.Id,
                invite.Name,
                invite.GroupIds,
                invite.MaxUses,
                invite.Uses,
                invite.CreatedUtc,
                invite.ExpiresUtc,
                invite.Revoked
            }),
            permissions = Enum.GetValues<Permission>().Where(p => p != Permission.None && p != Permission.FullControl)
                .Select(p => new { name = p.ToString(), value = (int)p }),
            // Background device and invite refreshes only need the overview preview.
            activity = audit.Recent(summary == true ? 3 : 200)
        })));
        api.MapPut("/groups/{id:guid}", (Guid id, AppGroup group, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "Group", group.Name, () => store.Update(s =>
            {
                if (id != group.Id)
                    throw new ArgumentException("ID mismatch.");
                if (id == StateStore.AdministratorGroupId)
                    throw new ArgumentException("The built-in Administrator group cannot be edited.");
                if (s.Federation.Groups.ContainsKey(id)) throw new ArgumentException("Inherited groups cannot be renamed here.");
                Upsert(s.Groups, group, x => x.Id == id);
                return true;
            })));
        api.MapDelete("/groups/{id:guid}", (Guid id, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "DeleteGroup", id.ToString(), () => store.Update(s =>
            {
                if (id == StateStore.AdministratorGroupId)
                    throw new ArgumentException("The built-in Administrator group cannot be deleted.");
                StateStore.RemoveExportGroup(s, id);
                s.Groups.RemoveAll(x => x.Id == id);
                s.Rules.RemoveAll(x => x.GroupId == id);
                s.Devices = s.Devices.Select(d => d with { GroupIds = d.GroupIds.Where(g => g != id).ToArray() }).ToList();
                s.Invites = s.Invites.Select(invite => invite with { GroupIds = invite.GroupIds.Where(group => group != id).ToArray() }).ToList();
                return true;
            })));
        api.MapPost("/invites", (InviteCreation request, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "CreateInvite", request.Name, () =>
            {
                var created = store.CreateInvite(request.Name, request.GroupIds, request.MaxUses, request.ExpiresUtc?.UtcDateTime);
                var invite = created.Invite;
                context.Response.Headers.CacheControl = "no-store";
                return new
                {
                    invite.Id,
                    code = created.Code,
                    invite.Name,
                    invite.GroupIds,
                    invite.MaxUses,
                    invite.Uses,
                    invite.CreatedUtc,
                    invite.ExpiresUtc,
                    invite.Revoked
                };
            }));
        api.MapDelete("/invites/{id:guid}", (Guid id, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "RevokeInvite", id.ToString(), () => { store.RevokeInvite(id); return true; }));
        api.MapDelete("/invites/{id:guid}/record", (Guid id, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "RemoveInvite", id.ToString(), () => store.RemoveInviteRecord(id)));
        api.MapPut("/peer-shares/{id:guid}", (Guid id, PeerSelection selection, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "PeerShare", selection.ListenerPort is { } port ? $"{selection.Name} · 127.0.0.1:{port}" : selection.Name,
                () => listeners.Save(id, s =>
            {
                var existing = s.PeerShares.Find(x => x.Id == id);
                PeerShare item;
                if (selection.DeviceId == null && selection.EnrollmentId == null && selection.SourceId == null)
                    item = existing == null ? new(id, selection.Name, selection.Enabled) :
                        existing with { Name = selection.Name, Enabled = selection.Enabled };
                else
                {
                    var device = s.Devices.Find(d => d.Id == selection.DeviceId && d.EnrollmentId == selection.EnrollmentId && d.Enabled);
                    var source = device == null ? null : store.Publishers.Offered(device).SingleOrDefault(x => x.Id == selection.SourceId);
                    if (existing != null || device == null || source == null)
                        throw new ArgumentException("Choose an available device share. Refresh the list and try again.");
                    item = new(id, selection.Name, selection.Enabled, device.Id, device.EnrollmentId, source);
                }
                item = item with { ListenerPort = selection.ListenerPort };
                Upsert(s.PeerShares, item, x => x.Id == id);
                return item;
            })));
        api.MapPut("/shares/{id:guid}", (Guid id, ExportShare share, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "Share", share.Name, () => store.Update(s =>
            {
                if (id == StateStore.AllSharesId)
                    throw new ArgumentException("The built-in All share cannot be edited.");
                if (id != share.Id)
                    throw new ArgumentException("ID mismatch.");
                var localPath = ValidateExportPath(share.LocalPath, store.DataDirectory);
                Upsert(s.Shares, share with
                {
                    LocalPath = localPath
                }, x => x.Id == id);
                return true;
            })));
        api.MapPut("/network-services/{id:guid}", (Guid id, NetworkServiceShare service, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "NetworkService", service.Name, () => store.Update(s =>
            {
                if (id != service.Id)
                    throw new ArgumentException("ID mismatch.");
                Upsert(s.NetworkServices, service, x => x.Id == id);
                return true;
            })));
        api.MapPut("/vpns/{id:guid}", (Guid id, VpnShare vpn, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "VpnShare", vpn.Name, () => store.Update(s =>
            {
                if (id != vpn.Id)
                    throw new ArgumentException("ID mismatch.");
                Upsert(s.Vpns, vpn, x => x.Id == id);
                return true;
            })));
        api.MapGet("/printer-queues", () =>
        {
            try { return Results.Ok(InstalledPrinterQueues()); }
            catch (ArgumentException ex) { return Results.Json(new { error = ex.Message }, statusCode: 503); }
        });
        api.MapPut("/printers/{id:guid}", (Guid id, PrinterShare printer, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "PrinterShare", printer.Name, () =>
            {
                if (id != printer.Id) throw new ArgumentException("ID mismatch.");
                // Disabling a saved printer still works when the spooler or queue is offline.
                var disableExisting = !printer.Enabled && store.Read(s => s.Printers.Any(p => p.Id == id && p.QueueName == printer.QueueName));
                var queue = disableExisting ? printer.QueueName :
                    InstalledPrinterQueues().FirstOrDefault(q => q.Equals(printer.QueueName, StringComparison.OrdinalIgnoreCase))
                    ?? throw new ArgumentException("Choose a printer queue currently installed on this server.");
                return store.Update(s =>
                {
                    if (disableExisting && !s.Printers.Any(p => p.Id == id && p.QueueName == queue))
                        throw new ArgumentException("The shared printer changed. Refresh the page and try again.");
                    Upsert(s.Printers, printer with { QueueName = queue }, p => p.Id == id);
                    return true;
                });
            }));
        api.MapDelete("/shares/{id:guid}", (Guid id, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "DeleteShare", id.ToString(), () => listeners.Save(id, s =>
            {
                if (id == StateStore.AllSharesId)
                    throw new ArgumentException("The built-in All share cannot be deleted.");
                s.Shares.RemoveAll(x => x.Id == id);
                s.NetworkServices.RemoveAll(x => x.Id == id);
                s.Printers.RemoveAll(x => x.Id == id);
                s.Vpns.RemoveAll(x => x.Id == id);
                s.PeerShares.RemoveAll(x => x.Id == id);
                s.Rules.RemoveAll(x => x.ShareId == id);
                return null;
            })));
        api.MapPut("/rules/{id:guid}", (Guid id, PermissionRuleUpdate rule, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "PermissionRule", rule.Path, () => store.Update(s =>
            {
                if (id != rule.Id)
                    throw new ArgumentException("ID mismatch.");
                var existing = s.Rules.Find(entry => entry.Id == id);
                if (rule.AdditionalScopes is null && existing is { AdditionalScopes.Length: > 0 } &&
                    (existing.GroupId != rule.GroupId || existing.ShareId != rule.ShareId))
                    throw new ArgumentException("Include the additional permission paths when moving this rule to another group or share.");
                if (rule.VpnRules is null && existing is { VpnRules.Length: > 0 } &&
                    (existing.GroupId != rule.GroupId || existing.ShareId != rule.ShareId))
                    throw new ArgumentException("Include VPN permissions when moving this rule to another group or share.");
                var scopes = rule.AdditionalScopes ?? existing?.AdditionalScopes ?? [];
                var updated = new AccessRule(id, rule.GroupId, rule.ShareId, StateStore.CanonicalRulePath(s, rule.ShareId, rule.Path),
                    rule.Allow, rule.Deny, rule.Inherit)
                {
                    NetworkAllow = rule.NetworkAllow ?? (existing?.ShareId == rule.ShareId ? existing.NetworkAllow : NetworkServiceAccess.None),
                    NetworkDeny = rule.NetworkDeny ?? (existing?.ShareId == rule.ShareId ? existing.NetworkDeny : NetworkServiceAccess.None),
                    PrintAllow = rule.PrintAllow ?? (existing?.ShareId == rule.ShareId && existing.PrintAllow),
                    PrintDeny = rule.PrintDeny ?? (existing?.ShareId == rule.ShareId && existing.PrintDeny),
                    DropAllow = rule.DropAllow ?? (existing?.ShareId == rule.ShareId && existing.DropAllow),
                    DropDeny = rule.DropDeny ?? (existing?.ShareId == rule.ShareId && existing.DropDeny),
                    VpnRules = rule.VpnRules ?? existing?.VpnRules ?? [],
                    AdditionalScopes = scopes.Select(scope =>
                    {
                        ArgumentNullException.ThrowIfNull(scope);
                        return scope with { Path = StateStore.CanonicalRulePath(s, rule.ShareId, scope.Path) };
                    }).ToArray()
                };
                Upsert(s.Rules, updated, x => x.Id == id);
                return true;
            })));
        api.MapDelete("/rules/{id:guid}", (Guid id, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "DeletePermissionRule", id.ToString(), () => store.Update(s => { s.Rules.RemoveAll(x => x.Id == id); return true; })));
        api.MapPost("/pending-devices/{id:guid}/approve", (Guid id, DeviceApproval approval, StateStore store,
            AuditLog audit, HttpContext context) => Save(context, audit, "ApproveDevice", DeviceTarget(store, id), () =>
            {
                store.ApproveDevice(id, approval.GroupIds, approval.Fingerprint, approval.FirstSeenUtc);
                return true;
            }));
        api.MapDelete("/pending-devices/{id:guid}", (Guid id, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "RejectDevice", DeviceTarget(store, id), () => { store.RejectDevice(id); return true; }));
        api.MapDelete("/pending-devices/{id:guid}/record", (Guid id, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "RemoveRejectedRequest", DeviceTarget(store, id), () => store.RemoveRejectedRequest(id)));
        api.MapDelete("/devices/{id:guid}/record", (Guid id, StateStore store, ServerTransfers transfers, AuditLog audit, HttpContext context) =>
            Save(context, audit, "RemoveBlockedDevice", DeviceTarget(store, id), () => store.RemoveBlockedDevice(id, transfers.Forget)));
        api.MapPut("/devices/{id:guid}", (Guid id, DeviceUpdate update, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "Device", DeviceTarget(store, id), () => store.Update(s =>
            {
                var device = s.Devices.SingleOrDefault(x => x.Id == id) ?? throw new ArgumentException("Unknown device.");
                Upsert(s.Devices, device with
                {
                    Enabled = update.Enabled,
                    GroupIds = StateStore.SetLocalGroups(s, device, update.GroupIds)
                }, x => x.Id == id);
                return true;
            })));
        api.MapDelete("/devices/{id:guid}", (Guid id, StateStore store, AuditLog audit, HttpContext context) =>
            Save(context, audit, "BlockDevice", DeviceTarget(store, id), () => store.Update(s =>
            {
                var device = s.Devices.SingleOrDefault(x => x.Id == id) ?? throw new ArgumentException("Unknown device.");
                Upsert(s.Devices, device with
                {
                    Enabled = false
                }, x => x.Id == id);
                return true;
            })));
        api.MapPost("/admin/password", (PasswordChange change, StateStore store, HttpContext context, AuditLog audit) =>
            Save(context, audit, "ChangeAdminPassword", "Administrator", () =>
            {
                store.ChangeAdminPassword(context.User.Identity!.Name!, change.CurrentPassword, change.NewPassword);
                return true;
            }));
    }
    private static void Upsert<T>(List<T> list, T value, Predicate<T> match)
    {
        var index = list.FindIndex(match);
        if (index < 0)
            list.Add(value);
        else
            list[index] = value;
    }
    private static string ValidateExportPath(string path, string dataDirectory)
    {
        var local = StateStore.NormalizeLocalSharePath(path);
        var canonical = Path.TrimEndingDirectorySeparator(local);
        try
        {
            using var pathGuard = ExportPathGuard.Acquire(canonical);
            if (!pathGuard.Exists) throw new ArgumentException("The local path does not exist.");
        }
        catch (UnauthorizedAccessException)
        {
            throw new ArgumentException("Choose an accessible local path. Hard links, reparse points, symbolic links and junctions cannot be exported.");
        }
        if (FileService.IsProtectedExportPath(canonical, FileService.ProtectedRoots(dataDirectory)))
            throw new ArgumentException("BijouShare data, client profiles and executable directories cannot be exported.");
        return canonical;
    }
    private static string[] InstalledPrinterQueues()
    {
        try { return WindowsPrinters.ListQueues(); }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or UnauthorizedAccessException)
        {
            throw new ArgumentException("Windows could not list printers. Check the server’s Print Spooler and service account.", ex);
        }
    }

    // Administrative actions keep the administrator as actor, including when the target is forgotten.
    private static string DeviceTarget(StateStore store, Guid id) => store.Read(s =>
    {
        if (s.Devices.FirstOrDefault(d => d.Id == id) is { } device)
            return $"{device.Name} [{device.PublicIdentity}]";
        var request = store.ActiveRequests(s).FirstOrDefault(d => d.Id == id);
        return request is null ? id.ToString() : $"{request.Name} [{request.PublicIdentity}]";
    });

    private static IResult Save<T>(HttpContext context, AuditLog audit, string action, string target, Func<T> save)
    {
        try
        {
            var result = save();
            audit.WriteAdmin(context.User.Identity!.Name!, action, target);
            return Results.Ok(result);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or System.Security.Cryptography.CryptographicException)
        {
            return Results.BadRequest(new
            {
                error = ex.Message
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Results.BadRequest(new
            {
                error = "Cannot access or persist the server configuration. Check the service account and paths."
            });
        }
    }
}
