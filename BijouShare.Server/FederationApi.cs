namespace BijouShare.Server;

public static partial class AdminApi
{
    public sealed record NewServerInvite(string Name, ChildPolicy Policy, int Minutes, bool Approval);
    public sealed record ConnectParent(string Link, bool TrustAdministrators);
    public sealed record ParentTrust(bool TrustAdministrators);
    public sealed record ChangeChild(string Action, ChildPolicy? Policy = null);

    private static void MapFederation(RouteGroupBuilder api)
    {
        var routes = api.MapGroup("/federation");
        routes.MapGet("", (StateStore store, FileServer server) => store.Read(s =>
        {
            var f = s.Federation;
            var hub = server.Federation;
            return Results.Ok(new
            {
                parent = f.Parent is { } p ? new { p.Id, p.LinkId, p.Address, p.TrustAdministrators, connection = hub.Parent } : null,
                groups = f.Groups.Count(g => g.Value.Parent == f.Parent?.Id), devices = f.Active.Count,
                children = f.Children.Select(c => new { c.Name, c.Id, c.LinkId, c.Pending, c.Suspended, c.Policy, connection = hub.Status(c) }).ToArray(),
                invitations = f.Invitations.Select(i => new { i.Name, i.Id, i.ExpiresUtc, i.Approval }).ToArray()
            });
        }));
        routes.MapPost("/invitations", (NewServerInvite input, StateStore store, HttpContext context, AuditLog audit) =>
            Save(context, audit, "InviteServer", input.Name, () => new
            {
                code = store.InviteServer(input.Name, input.Policy, input.Minutes, input.Approval)
            }));
        routes.MapDelete("/invitations/{id:guid}", (Guid id, StateStore store, HttpContext context, AuditLog audit) =>
            Save(context, audit, "RevokeServerInvite", id.ToString(), () => store.Update(s =>
                s.Federation.Invitations.RemoveAll(i => i.Id == id) == 1)));
        routes.MapPost("/parent", (ConnectParent input, StateStore store, HttpContext context, AuditLog audit) =>
            Save(context, audit, "ConnectParent", "Federation", () => store.SetParent(input.Link, input.TrustAdministrators)));
        routes.MapPut("/parent/{id:guid}", (Guid id, ParentTrust input, StateStore store, HttpContext context, AuditLog audit) =>
            Save(context, audit, "ChangeParentTrust", $"{id} administrator access {input.TrustAdministrators}", () => store.Update(s =>
            {
                var parent = s.Federation.Parent;
                if (parent?.LinkId != id) throw new ArgumentException("Parent link changed. Refresh the page.");
                s.Federation.Parent = parent with { TrustAdministrators = input.TrustAdministrators };
                return true;
            })));
        routes.MapDelete("/parent/{id:guid}", (Guid id, StateStore store, HttpContext context, AuditLog audit) =>
            Save(context, audit, "DisconnectParent", id.ToString(), () => store.Update(s =>
            {
                if (s.Federation.Parent?.LinkId != id) throw new ArgumentException("Parent link changed. Refresh the page.");
                StateStore.WithdrawMemberships(s, s.Federation.Parent.Id);
                s.Federation.Parent = null;
                return true;
            })));
        routes.MapPut("/children/{id:guid}", (Guid id, ChangeChild input, StateStore store, HttpContext context, AuditLog audit) =>
            Save(context, audit, "ChangeChild", $"{id} {input.Action}", () => store.Update(s =>
            {
                var children = s.Federation.Children;
                int index = children.FindIndex(c => c.LinkId == id);
                if (index < 0) throw new ArgumentException("Child link changed. Refresh the page.");
                var child = children[index];
                if (input.Action == "revoke") children.RemoveAt(index);
                else children[index] = input.Action switch
                {
                    "approve" when child.Pending => child with { Pending = false },
                    "suspend" when !child.Pending => child with { Suspended = true },
                    "resume" when !child.Pending => child with { Suspended = false },
                    "policy" when input.Policy != null => child with { Policy = input.Policy },
                    _ => throw new ArgumentException("Invalid link action.")
                };
                return true;
            })));
    }
}
