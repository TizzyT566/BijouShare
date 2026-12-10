using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text.Json;
using BijouShare.Shared;
using Microsoft.AspNetCore.DataProtection;

namespace BijouShare.Client;

internal static class PendingServerLinkSelfTests
{
    private sealed class Clock : TimeProvider
    {
        internal TimeSpan Elapsed;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch + Elapsed;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Elapsed.Ticks;
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        var clock = new Clock();
        var queue = new PendingServerLinks(clock);
        var notices = new List<bool>();
        queue.ReviewRequested += notices.Add;
        var link = new WadUri("127.0.0.1", 7443, new string('a', 64), new string('b', 32));
        queue.Queue(link, null);
        var original = queue.Snapshot().Single();
        clock.Elapsed += TimeSpan.FromSeconds(31);
        queue.ConsoleActive();
        queue.Queue(link, null);
        check(queue.Snapshot().Single() == original, "Repeated links do not refresh confirmation IDs or expiry");
        queue.Queue(link with { InviteCode = new string('c', 32) }, null);
        var changed = queue.Snapshot().Single();
        check(changed.Id != original.Id && notices is [true, false], "Invite changes invalidate old IDs and active consoles suppress new browser windows");
        try { queue.Take(original.Id); throw new InvalidOperationException("An old ID accepted a changed invitation."); }
        catch (ArgumentException) { }
        var winners = 0;
        Parallel.For(0, 16, _ =>
        {
            try { queue.Take(changed.Id); Interlocked.Increment(ref winners); }
            catch (ArgumentException) { }
        });
        check(winners == 1, "Only one concurrent confirmation or dismissal consumes a pending link");
        for (int port = 1; port <= 9; port++) queue.Queue(link with { Port = port }, "N:\\");
        check(queue.Snapshot().Select(entry => entry.Port).SequenceEqual(Enumerable.Range(2, 8)) && notices.Count == 2,
            "Activation floods evict the oldest link and throttle notifications");
        var expired = queue.Snapshot()[0];
        clock.Elapsed += TimeSpan.FromMinutes(10);
        try { queue.Take(expired.Id); throw new InvalidOperationException("An expired link remained actionable."); }
        catch (ArgumentException) { }
        check(queue.Snapshot().Length == 0, "An expired link is unavailable even before scheduled cleanup");

        var directory = Directory.CreateTempSubdirectory("BijouShare-links-");
        var path = Path.Combine(directory.FullName, "client.json");
        try
        {
            var settings = ClientSettings.Create("Link test");
            settings.AttachPath(path);
            settings.Save(path);
            var before = File.ReadAllText(path);
            using var target = new TcpListener(IPAddress.Loopback, 0);
            target.Start();
            link = link with { Port = ((IPEndPoint)target.LocalEndpoint).Port };
            var access = new ClientManagementAccess();
            var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [], ContentRootPath = AppContext.BaseDirectory });
            builder.Logging.ClearProviders();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
            builder.Services.AddSingleton(settings);
            builder.Services.AddSingleton(access);
            builder.Services.AddSingleton<DriveConnections>();
            builder.Services.AddSingleton(new TransferMeter());
            ClientManagementWeb.AddServices(builder.Services);
            await using var app = builder.Build();
            access.RequireOwner(app);
            ClientManagementWeb.Map(app);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            await app.StartAsync(deadline.Token);
            try
            {
                access.Listen(app.Urls.Single());
                var url = new Uri(await access.LaunchUrl(deadline.Token));
                using var http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = url };
                const string api = "/api/pending-links";
                await ClientActivation.DeliverProtocolLinkAsync(directory.FullName, link,
                    _ => throw new InvalidOperationException("Missing activation listener."), deadline.Token);
                check((await http.GetAsync(api)).StatusCode == HttpStatusCode.Forbidden, "Pending confirmations require the console owner");
                http.DefaultRequestHeaders.Authorization = new("Bearer", url.Fragment[8..]);
                var session = await http.GetFromJsonAsync<JsonElement>("/api/session");
                var response = await http.GetStringAsync(api);
                var summary = JsonSerializer.Deserialize<PendingLinkSummary[]>(response, JsonSerializerOptions.Web)!.Single();
                check(summary.Host == link.Host && summary.Port == link.Port && summary.Fingerprint == link.TrustedServerId &&
                    summary.HasInvite && !response.Contains(link.InviteCode!) && !(await http.GetStringAsync("/api/state")).Contains(link.InviteCode!),
                    "The owner sees the exact target and full fingerprint without the invite secret");
                async Task<HttpStatusCode> Post(string action, Guid id) =>
                    (await http.PostAsJsonAsync(api + "/" + action, new { id }, deadline.Token)).StatusCode;
                check(await Post("confirm", summary.Id) == HttpStatusCode.BadRequest && await Post("dismiss", summary.Id) == HttpStatusCode.BadRequest,
                    "Both link decisions require antiforgery validation");
                http.DefaultRequestHeaders.Add("X-CSRF-TOKEN", session.GetProperty("csrfToken").GetString());
                check(await Post("dismiss", summary.Id) == HttpStatusCode.OK && await Post("confirm", summary.Id) == HttpStatusCode.BadRequest &&
                    before == File.ReadAllText(path) && !target.Pending(), "Dismissal prevents replay without saving settings or contacting the target");
                var management = app.Services.GetRequiredService<ClientManagement>();
                async Task<HttpStatusCode> Confirm(WadUri next)
                {
                    await management.QueueLinkAsync(next, deadline.Token);
                    return await Post("confirm", management.PendingLinks.Snapshot().Single().Id);
                }
                check(await Confirm(link) == HttpStatusCode.OK, "An authenticated confirmation accepts the exact pending link");
                using var contacted = await target.AcceptTcpClientAsync(deadline.Token);
                check(await Confirm(link with { InviteCode = null }) == HttpStatusCode.OK &&
                    await Confirm(link with { TrustedServerId = new string('d', 64) }) == HttpStatusCode.BadRequest,
                    "Confirmation starts a connection and cannot override a pinned fingerprint");
                var saved = ClientSettings.Load(path);
                var endpoint = saved.Servers.Single();
                check(endpoint.TrustedServerId == link.TrustedServerId && saved.ForServer(endpoint).GetInviteCode() == link.InviteCode &&
                    !File.ReadAllText(path).Contains(link.InviteCode!), "A confirmed bare link preserves the protected invite and pin");
            }
            finally { await app.StopAsync(); }
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
            directory.Delete();
        }
    }
}
