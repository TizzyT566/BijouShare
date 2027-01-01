namespace BijouShare.Server;

public static partial class AdminApi
{
    private sealed record InspectApplication(string Executable);
    private sealed record SaveApplication(Guid Id, Guid Revision, ApplicationSettings Settings, string Mode);

    private static void MapApplications(RouteGroupBuilder api)
    {
        // Local administration console only. No control operation exists in the device protocol.
        var applications = api.MapGroup("/applications");
        applications.MapGet("", (ApplicationSupervisor supervisor) =>
        {
            try { return Results.Ok(supervisor.Snapshot()); }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        });
        applications.MapPost("/inspect", (InspectApplication input) =>
        {
            try
            {
                var path = ApplicationSettings.Normalize(input.Executable);
                using var image = new ApplicationImage(path);
                return Results.Ok(new { executable = path, image.Hash });
            }
            catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return Results.BadRequest(new { error = "Cannot open this executable. Check Windows permissions and choose a local file without links or junctions." });
            }
        }).RequireRateLimiting("setup");
        applications.MapPost("", (SaveApplication input, ApplicationSupervisor supervisor, AuditLog audit, HttpContext context) =>
            Save(context, audit, "ApplicationConfigured", input.Settings?.Name ?? "",
                () => supervisor.Save(input.Id, input.Revision, input.Settings!, input.Mode))).RequireRateLimiting("setup");
        applications.MapPost("/{id:guid}", (Guid id, ApplicationCommand command, ApplicationSupervisor supervisor,
            AuditLog audit, HttpContext context) => Save(context, audit, "ApplicationControl", $"{id} ({command.Action})",
                () => supervisor.Control(id, command)));
    }
}
