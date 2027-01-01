using System.ComponentModel;
using BijouShare.Server;
using BijouShare.Shared;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;

namespace BijouShare.Client;

internal static class SharingWeb
{
    internal sealed record PublishRequest(string ServerId, string Kind, string Name, string Source, string? Protocol = null, int Port = 0);
    internal sealed record RemoveRequest(Guid Id);
    internal sealed record DropSettings(string Destination, bool Receiving, bool AcceptAll);
    internal sealed record SenderRequest(string ServerId, string Fingerprint, bool Trusted);
    internal sealed record Decision(string ServerId, DropOffer Offer, bool Accept);

    internal static void Map(WebApplication app)
    {
        app.MapGet("/api/sharing/pending", (LocalSharing sharing) => Results.Ok(new { count = sharing.PendingCount }));
        app.MapGet("/api/sharing", (LocalSharing sharing) => Results.Ok(sharing.Snapshot()));
        app.MapGet("/api/sharing/printers", IResult () =>
        {
            try { return Results.Ok(WindowsPrinters.ListQueues()); }
            catch (Exception ex) when (ex is Win32Exception or IOException or UnauthorizedAccessException)
            { return Results.BadRequest(new { error = "Could not list local printers. Check the Windows print spooler." }); }
        });
        app.MapPost("/api/sharing/publish", (PublishRequest request, ClientSettings settings, LocalSharing sharing) =>
            Change(sharing, () =>
            {
                var protocol = request.Protocol switch
                {
                    "TCP" => NetworkServiceProtocol.Tcp, "UDP" => NetworkServiceProtocol.Udp,
                    "Both" => NetworkServiceProtocol.Both, _ => (NetworkServiceProtocol)0
                };
                var item = LocalPublisher.Prepare(request.ServerId, request.Kind, request.Name, request.Source, protocol, request.Port);
                if (item.Kind == "File" && settings.DriveSnapshot().Contains(Path.GetPathRoot(item.Source), StringComparer.OrdinalIgnoreCase))
                    throw new ArgumentException("Choose a local file or drive outside BijouShare mounts.");
                settings.ChangeSharing(o => o with { Publications = [..o.Publications, item] });
            }));
        app.MapPost("/api/sharing/remove", (RemoveRequest request, ClientSettings settings, LocalSharing sharing) =>
            Change(sharing, () => settings.ChangeSharing(o => o with
            {
                Publications = o.Publications.Where(i => i.Id != request.Id).ToArray()
            })));
        app.MapPost("/api/sharing/settings", (DropSettings request, ClientSettings settings, LocalSharing sharing) =>
            Change(sharing, () =>
            {
                string? folder = null;
                if (request.Receiving || !string.IsNullOrWhiteSpace(request.Destination))
                {
                    folder = SharingPaths.Normalize(request.Destination?.Trim() ?? "");
                    if (request.Receiving)
                    {
                        if (settings.DriveSnapshot().Contains(Path.GetPathRoot(folder), StringComparer.OrdinalIgnoreCase))
                            throw new ArgumentException("Choose a local folder outside BijouShare mounts.");
                        using var pin = SharingPaths.Destination(folder);
                        var path = Path.Join(folder, $".bijoushare-{Guid.NewGuid():N}.test");
                        using var test = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose);
                    }
                }
                settings.ChangeSharing(o => o with
                {
                    Destination = folder, Receiving = request.Receiving, AcceptAll = request.AcceptAll
                });
            }));
        app.MapPost("/api/sharing/trust", (SenderRequest request, ClientSettings settings, LocalSharing sharing) =>
            Change(sharing, () =>
            {
                var sender = request.Trusted ? sharing.FindSender(request.ServerId, request.Fingerprint) : null;
                settings.ChangeSharing(o =>
                {
                    var list = o.Trusted.Where(t => t.ServerId != request.ServerId || t.Fingerprint != request.Fingerprint).ToList();
                    if (sender != null) list.Add(sender);
                    return o with { Trusted = list.ToArray() };
                });
            }));
        app.MapPost("/api/sharing/respond", (Decision decision, LocalSharing sharing) =>
            Change(sharing, () => sharing.Decide(decision.ServerId, decision.Offer, decision.Accept)));
        // Explorer can launch more than one process for a selection. Bound the
        // combined number of outstanding offers across those processes and tabs.
        var uploads = new SemaphoreSlim(4);
        app.MapPost("/api/sharing/send", async (HttpContext context, string target, string name, LocalSharing sharing) =>
        {
            if (context.Request.ContentLength is not { } length || length is < 0 or > PeerProtocol.MaxFileSize ||
                !PeerProtocol.ValidName(name) || !string.Equals(context.Request.ContentType, "application/octet-stream", StringComparison.OrdinalIgnoreCase))
                return Results.BadRequest(new { error = "Choose a supported file up to 1 TiB." });
            if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
                limit.MaxRequestBodySize = length;
            // The owner-authenticated local POST intentionally waits for approval
            // and relay capacity before reading. Keep normal Kestrel limits elsewhere.
            if (context.Features.Get<IHttpMinRequestBodyDataRateFeature>() is { } rate)
                rate.MinDataRate = null;
            await uploads.WaitAsync(context.RequestAborted);
            try
            {
                await sharing.SendAsync(target, name, length, context.Request.Body, context.RequestAborted);
                return Results.NoContent();
            }
            catch (RemoteException ex) when (ex.Code == "DropExpired")
            { return Results.BadRequest(new { error = "Declined, canceled or expired." }); }
            catch (RemoteException ex) when (ex.Code == "DropBusy")
            { return Results.BadRequest(new { error = "The recipient or server is busy. Try again later." }); }
            catch (ArgumentException)
            { return Results.BadRequest(new { error = "Check the file name and choose an online recipient." }); }
            catch (Exception ex) when (ex is IOException or InvalidDataException or InvalidOperationException or
                OperationCanceledException or System.Net.Sockets.SocketException or System.Security.Cryptography.CryptographicException)
            { return Results.BadRequest(new { error = "Delivery was interrupted. Check the receiver and connection." }); }
            finally { uploads.Release(); }
        });
    }

    private static IResult Change(LocalSharing sharing, Action change)
    {
        try
        {
            change();
            sharing.Changed();
            return Results.Ok(sharing.Snapshot());
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or InvalidDataException)
        { return Results.BadRequest(new { error = ex.Message }); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or NotSupportedException)
        { return Results.BadRequest(new { error = "Check the local path, permissions or printer. Linked paths are not supported." }); }
    }
}
