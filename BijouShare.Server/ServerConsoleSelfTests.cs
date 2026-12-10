using System.Net;
using System.Security.Principal;
using System.Text.Json;

namespace BijouShare.Server;

internal static class ServerConsoleSelfTests
{
    internal static async Task RunAsync(ServerConsoleAccess access, Uri launch, Action<bool, string> check)
    {
        using var identity = WindowsIdentity.GetCurrent();
        check(ServerConsoleAccess.ParseOwner(identity.User!.Value) == identity.User &&
            ServerConsoleAccess.ParseOwner("S-1-5-18") == null && ServerConsoleAccess.ParseOwner("invalid") == null &&
            ServerConsoleAccess.ParseOwner(null) == null, "Installed account validation fails closed for SYSTEM and absent or malformed owner records");
        using var handler = new HttpClientHandler { UseProxy = false };
        using var client = new HttpClient(handler) { BaseAddress = launch, Timeout = TimeSpan.FromSeconds(5) };
        var ticket = launch.Fragment[1..];
        async Task<HttpResponseMessage> Send(HttpMethod method, string path, string? key = null, string? forwarded = null)
        {
            using var request = new HttpRequestMessage(method, path);
            if (key != null) request.Headers.Add("X-BijouShare-Console", key);
            if (forwarded != null) request.Headers.Add(forwarded, "127.0.0.1");
            return await client.SendAsync(request);
        }
        using var first = await Send(HttpMethod.Get, "/api/session");
        using var setup = await Send(HttpMethod.Post, "/api/setup");
        using var assets = await Send(HttpMethod.Get, "/index.html");
        using var bypass = await Send(HttpMethod.Post, "/launch", new string('F', 64));
        check(new[] { first, setup, assets, bypass }.All(r => r.StatusCode == HttpStatusCode.Forbidden),
            "Unverified local callers cannot obtain session state, set up the server, fetch the console or redeem a forged ticket");
        using var exchange = await Send(HttpMethod.Post, "/launch", ticket);
        exchange.EnsureSuccessStatusCode();
        using var body = JsonDocument.Parse(await exchange.Content.ReadAsStringAsync());
        var secret = body.RootElement.GetProperty("secret").GetString()!;
        using var replay = await Send(HttpMethod.Post, "/launch", ticket);
        using var cookiesOnly = await Send(HttpMethod.Get, "/api/session");
        using var valid = await Send(HttpMethod.Get, "/api/session", secret);
        check(secret.Length == 64 && replay.StatusCode == HttpStatusCode.Forbidden &&
            cookiesOnly.StatusCode == HttpStatusCode.Forbidden && valid.IsSuccessStatusCode,
            "A valid tray ticket is single-use and API calls require a per-tab secret as well as cookies");
        foreach (var header in new[] { "X-Forwarded-For", "Forwarded", "X-Original-Host" })
        {
            using var proxied = await Send(HttpMethod.Get, "/api/session", secret, header);
            check(proxied.StatusCode == HttpStatusCode.Forbidden, $"The console rejects {header} even with a valid ticket");
        }
        var cookie = handler.CookieContainer.GetCookieHeader(launch);
        var context = Context(launch.Port, secret, cookie);
        var accepted = false;
        await access.GuardApiAsync(context, _ => { accepted = true; return Task.CompletedTask; });
        var changedPort = launch.Port == 5080 ? 5081 : 5080;
        var newTicket = access.ChangePort(context, changedPort);
        var target = Context(changedPort, newTicket, cookie, "/launch");
        await access.GuardAsync(target, _ => throw new InvalidOperationException("Bypassed handoff"));
        var crossPort = Context(changedPort, secret, cookie);
        await access.GuardApiAsync(crossPort, _ => throw new InvalidOperationException("Accepted a different port"));
        check(accepted && target.Response.StatusCode == 200 && crossPort.Response.StatusCode == 403,
            "Changing the web port uses a fresh handoff and rejects the previous port’s session secret");

        long now = 0;
        var timed = new ServerConsoleAccess(identity.User, () => now);
        var oldLaunch = timed.LaunchForHost(launch);
        now = 60_000;
        var expired = Context(launch.Port, oldLaunch.Fragment[1..], "", "/launch");
        await timed.GuardAsync(expired, _ => throw new InvalidOperationException("Accepted expired handoff"));
        var stale = Context(launch.Port, secret, cookie);
        await timed.GuardApiAsync(stale, _ => throw new InvalidOperationException("Accepted an old server session"));
        check(expired.Response.StatusCode == 403 && stale.Response.StatusCode == 403,
            "The console rejects expired tickets and pre-restart secrets");
    }
    private static DefaultHttpContext Context(int port, string key, string cookie, string path = "/api/session")
    {
        var context = new DefaultHttpContext();
        context.Connection.LocalIpAddress = context.Connection.RemoteIpAddress = IPAddress.Loopback;
        context.Connection.LocalPort = port;
        context.Request.Host = new HostString("127.0.0.1", port);
        context.Request.Scheme = "http";
        context.Request.Path = path;
        context.Request.Method = "POST";
        context.Request.Headers.Cookie = cookie;
        context.Request.Headers["X-BijouShare-Console"] = key;
        context.Response.Body = new MemoryStream();
        return context;
    }
}
