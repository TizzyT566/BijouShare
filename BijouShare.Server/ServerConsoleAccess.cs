using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using BijouShare.Shared;
using Microsoft.Win32.SafeHandles;

namespace BijouShare.Server;

// Loopback is shared by all local Windows accounts. Only a verified Windows
// caller can create a launch ticket. The browser never supplies a SID.
internal sealed class ServerConsoleAccess(SecurityIdentifier? owner, Func<long>? clock = null)
{
    private const string Cookie = "BijouShare.Console";
    private const string SecretHeader = "X-BijouShare-Console";
    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private readonly Lock gate = new();
    private readonly Dictionary<string, Ticket> tickets = [];
    private readonly Dictionary<string, Session> sessions = [];
    private sealed record Ticket(SecurityIdentifier User, int Port, long Expires);
    private sealed record Session(SecurityIdentifier User, int Port, string Browser, long Expires);
    private long Now => clock?.Invoke() ?? Environment.TickCount64;

    internal static ServerConsoleAccess Create(bool installed)
    {
        if (!installed)
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new(identity.User);
        }
        string? value = null;
        try { value = ConsoleOwnerRegistry.Read(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or SecurityException) { }
        return new(ParseOwner(value));
    }

    internal static SecurityIdentifier? ParseOwner(string? value)
    {
        // A missing value or unattended SYSTEM installation permits administrators only.
        if (value is null || !value.StartsWith("S-1-", StringComparison.Ordinal)) return null;
        try
        {
            var sid = new SecurityIdentifier(value);
            return sid.IsAccountSid() && sid.Value == value ? sid : null;
        }
        catch (ArgumentException) { return null; }
    }

    private bool Permitted(WindowsIdentity caller)
    {
        if (caller.User is not { } user || caller.IsAnonymous || caller.IsSystem) return false;
        if (user == owner || caller.Groups?.Contains(Administrators) == true) return true;
        // A split-token administrator's ordinary desktop has the Administrators
        // SID marked deny-only. Require the UAC-limited token type as well.
        return GetTokenInformation(caller.AccessToken, 18 /* TokenElevationType */, out var type, sizeof(int), out _) &&
            type == 3 /* TokenElevationTypeLimited */ &&
            HasFilteredAdministratorGroup(caller.AccessToken);
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int informationClass,
        out int value, int length, out int returned);

    // Query the token directly. Expanding WindowsIdentity claims can perform
    // name lookups under impersonation, which an identification-only pipe
    // token deliberately cannot do.
    private static bool HasFilteredAdministratorGroup(SafeAccessTokenHandle token)
    {
        const int groups = 2, denyOnly = 0x10;
        GetTokenInformation(token, groups, 0, 0, out int length);
        if (length < IntPtr.Size || length > 1024 * 1024) return false;
        var data = Marshal.AllocHGlobal(length);
        try
        {
            if (!GetTokenInformation(token, groups, data, length, out var size) || size > length || size < IntPtr.Size)
                return false;
            int count = Marshal.ReadInt32(data);
            // TOKEN_GROUPS contains a DWORD followed by pointer-aligned SID_AND_ATTRIBUTES entries.
            int stride = 2 * IntPtr.Size;
            if (count < 0 || count > (size - IntPtr.Size) / stride) return false;
            for (int i = 0; i < count; i++)
            {
                int offset = IntPtr.Size + i * stride;
                if ((Marshal.ReadInt32(data, offset + IntPtr.Size) & denyOnly) != 0 &&
                    new SecurityIdentifier(Marshal.ReadIntPtr(data, offset)) == Administrators) return true;
            }
            return false;
        }
        finally { Marshal.FreeHGlobal(data); }
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int informationClass,
        nint buffer, int length, out int returned);

    internal Uri? LaunchForPipe(NamedPipeServerStream pipe, Uri address)
    {
        SecurityIdentifier? authorized = null;
        pipe.RunAsClient(() =>
        {
            using var caller = WindowsIdentity.GetCurrent(ifImpersonating: true);
            if (caller != null && Permitted(caller)) authorized = caller.User;
        });
        return authorized == null ? null : NewLaunch(address, authorized);
    }

    internal Uri LaunchForHost(Uri address)
    {
        using var caller = WindowsIdentity.GetCurrent();
        if (!Permitted(caller)) throw new UnauthorizedAccessException();
        return NewLaunch(address, caller.User!);
    }

    private Uri NewLaunch(Uri address, SecurityIdentifier user) =>
        new UriBuilder(address) { Path = "/launch", Fragment = Issue(user, address.Port) }.Uri;

    private string Issue(SecurityIdentifier user, int port)
    {
        lock (gate)
        {
            var now = Now;
            foreach (var expired in tickets.Where(p => p.Value.Expires <= now).Select(p => p.Key).ToArray())
                tickets.Remove(expired);
            if (tickets.Count >= 64) tickets.Remove(tickets.MinBy(p => p.Value.Expires).Key);
            var ticket = RandomNumberGenerator.GetHexString(64);
            tickets.Add(ticket, new(user, port, now + 60_000));
            return ticket;
        }
    }

    // Only the authenticated port-change handler can issue a cross-port handoff.
    internal string ChangePort(HttpContext context, int port) =>
        Issue(((Session)context.Items[this]!).User, port);

    private string? Redeem(HttpContext context)
    {
        var key = context.Request.Headers[SecretHeader].ToString();
        if (key.Length != 64) return null;
        lock (gate)
        {
            var now = Now;
            if (!tickets.Remove(key, out var ticket) || ticket.Expires <= now || ticket.Port != context.Connection.LocalPort)
                return null;
            foreach (var expired in sessions.Where(p => p.Value.Expires <= now).Select(p => p.Key).ToArray())
                sessions.Remove(expired);
            if (sessions.Count >= 64) sessions.Remove(sessions.MinBy(p => p.Value.Expires).Key);
            var browser = context.Request.Cookies[Cookie];
            if (browser is null || !sessions.Values.Any(s => s.User == ticket.User && s.Browser == browser))
                browser = RandomNumberGenerator.GetHexString(64);
            var secret = RandomNumberGenerator.GetHexString(64);
            sessions.Add(secret, new(ticket.User, ticket.Port, browser, now + 4 * 60 * 60_000));
            context.Response.Cookies.Append(Cookie, browser, new CookieOptions
            {
                HttpOnly = true, Secure = context.Request.IsHttps, SameSite = SameSiteMode.Strict, Path = "/"
            });
            return secret;
        }
    }

    internal async Task GuardAsync(HttpContext context, RequestDelegate next)
    {
        var request = context.Request;
        if (!ServerSetupSecurity.IsLocalRequest(context))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }
        if (request.Path == "/launch")
        {
            if (HttpMethods.IsGet(request.Method))
            {
                var nonce = RandomNumberGenerator.GetHexString(32);
                context.Response.Headers.ContentSecurityPolicy = $"default-src 'none'; script-src 'nonce-{nonce}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'";
                context.Response.ContentType = "text/html; charset=utf-8";
                await context.Response.WriteAsync(LaunchPage.Replace("NONCE", nonce, StringComparison.Ordinal));
                return;
            }
            if (HttpMethods.IsPost(request.Method) && Redeem(context) is { } secret)
            {
                await context.Response.WriteAsJsonAsync(new { secret });
                return;
            }
        }
        else if (request.Cookies[Cookie] is { Length: 64 } browser)
        {
            bool allowed;
            lock (gate)
            {
                var now = Now;
                allowed = sessions.Values.Any(s => s.Port == context.Connection.LocalPort &&
                    s.Browser == browser && s.Expires > now);
            }
            if (allowed)
            {
                await next(context);
                return;
            }
        }
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        await context.Response.WriteAsync("Open BijouShare Server from the system tray on this computer.");
    }

    // Cookies are shared across 127.0.0.1 ports. Every non-static request also
    // requires a per-tab, origin-scoped secret unavailable to other local apps.
    internal Task GuardApiAsync(HttpContext context, RequestDelegate next)
    {
        var secret = context.Request.Headers[SecretHeader].ToString();
        lock (gate)
        {
            if (secret.Length != 64 || !sessions.TryGetValue(secret, out var session) ||
                session.Port != context.Connection.LocalPort || session.Expires <= Now ||
                context.Request.Cookies[Cookie] != session.Browser)
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                return Task.CompletedTask;
            }
            context.Items[this] = session;
        }
        return next(context);
    }

    // Only this non-sensitive page is public. The fragment is stripped before
    // the single-use ticket is exchanged, keeping both secrets out of URLs/logs.
    private const string LaunchPage = """
        <!doctype html><meta charset="utf-8"><meta name="color-scheme" content="dark light">
        <title>BijouShare Server</title><p>Opening BijouShare Server…</p>
        <script nonce="NONCE">
        (async () => {
          const [ticket, tab] = location.hash.slice(1).split('.');
          history.replaceState(null, '', '/launch');
          try {
            if (!/^[0-9A-F]{64}$/.test(ticket)) throw new Error();
            const response = await fetch('/launch', { method: 'POST', redirect: 'error',
              headers: { 'X-BijouShare-Console': ticket } });
            if (!response.ok) throw new Error();
            sessionStorage.setItem('BijouShare.Server.Access', (await response.json()).secret);
            location.replace(tab === 'settings' ? '/#settings' : '/');
          } catch {
            document.querySelector('p').textContent = 'Reopen BijouShare Server from the system tray to access this console.';
          }
        })();
        </script>
        """;
}
