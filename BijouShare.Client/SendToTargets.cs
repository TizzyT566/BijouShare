using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Text.Json;
using BijouShare.Shared;

namespace BijouShare.Client;

internal sealed class SendToTargets
{
    private const string Prefix = "BijouShare - ";
    private const string Command = "--send-drop ";
    internal const string LauncherName = "BijouShare.SendTo.exe";
    private string? snapshot;

    internal static bool IsLauncher(string? path) =>
        string.Equals(Path.GetFileName(path), LauncherName, StringComparison.OrdinalIgnoreCase);

    private static string Label(string value) => new(value.Where(c =>
        char.IsLetterOrDigit(c) || c is ' ' or '-' or '_').Take(25).ToArray());

    internal static string FileName(DropTarget target) =>
        $"{Prefix}{Label(target.Peer.Name)} - {Label(target.ServerName)} - {Label(target.Peer.DropName)} ({target.Id[..16]}).lnk";

    internal void Update(DropTarget[] peers, ILogger logger)
    {
        if (Environment.ProcessPath is not { } exe || !Path.GetFileName(exe).Equals("BijouShare.Client.exe", StringComparison.OrdinalIgnoreCase)) return;
        try
        {
            var folder = Environment.GetFolderPath(Environment.SpecialFolder.SendTo);
            if (!Directory.Exists(folder)) return;
            Sync(folder, exe, peers);
        }
        catch (Exception ex)
        {
            logger.LogWarning("Couldn't refresh the current user's Send To menu ({Reason}).", ex.GetType().Name);
            snapshot = null;
        }
    }

    internal void Sync(string folder, string exe, DropTarget[] peers)
    {
        var launcher = Path.Combine(Path.GetDirectoryName(exe)!, LauncherName);
        var targets = peers.ToDictionary(FileName, p => Command + p.Id, StringComparer.OrdinalIgnoreCase);
        var next = string.Join('\n', targets.Keys.Order(StringComparer.Ordinal));
        if (snapshot == next) return;
        var type = Type.GetTypeFromProgID("WScript.Shell");
        if (type == null) return;
        dynamic shell = Activator.CreateInstance(type)!;
        try
        {
            foreach (var file in Directory.EnumerateFiles(folder, Prefix + "*.lnk"))
            {
                // Upgrade existing shortcuts in place, including those left by
                // an interrupted update. Never modify unrelated shortcuts.
                dynamic link = shell.CreateShortcut(file);
                try
                {
                    string args = link.Arguments;
                    string target = link.TargetPath;
                    bool legacy = string.Equals(target, exe, StringComparison.OrdinalIgnoreCase);
                    if ((!legacy && !string.Equals(target, launcher, StringComparison.OrdinalIgnoreCase)) ||
                        args.Length != Command.Length + 64 || !args.StartsWith(Command, StringComparison.Ordinal) ||
                        !args[Command.Length..].All(char.IsAsciiHexDigit) ||
                        !file.EndsWith($"({args.Substring(Command.Length, 16)}).lnk", StringComparison.Ordinal)) continue;
                    if (!targets.TryGetValue(Path.GetFileName(file), out var expected))
                        File.Delete(file);
                    else if (legacy && args == expected)
                    {
                        link.TargetPath = launcher;
                        link.Save();
                    }
                }
                finally { Marshal.FinalReleaseComObject(link); }
            }
            foreach (var (name, args) in targets)
            {
                var path = Path.Combine(folder, name);
                if (File.Exists(path)) continue;
                dynamic link = shell.CreateShortcut(path);
                try
                {
                    link.TargetPath = launcher;
                    link.WorkingDirectory = AppContext.BaseDirectory;
                    link.Arguments = args;
                    link.Description = "Send with BijouShare Data Drop";
                    link.Save();
                }
                finally { Marshal.FinalReleaseComObject(link); }
            }
            snapshot = next;
        }
        finally { Marshal.FinalReleaseComObject(shell); }
    }

    // The launcher opens the user's selection itself. The authenticated web
    // endpoint takes bytes, never a local filename to open on a caller's behalf.
    internal static async Task<int> SendAsync(string[] args)
    {
        try
        {
            if (args.Length < 3 || args[1].Length != 64 || !args[1].All(char.IsAsciiHexDigit))
                throw new ArgumentException("Choose one or more files from Explorer’s Send to menu.");
            var directory = UserProfileStorage.Resolve(null);
            var launch = await ClientActivation.TryGetManagementUrlAsync(directory) ??
                throw new IOException("Open BijouShare Client and try again.");
            var failures = await SendSelectionAsync(new Uri(launch), args[1], args[2..]);
            if (failures.Length == 0) return 0;
            var total = args.Length - 2;
            var extra = failures.Length > 10 ? $"\n… and {failures.Length - 10} more." : "";
            ClientTray.ShowStartupError($"Delivered {total - failures.Length} of {total} files.\n\n" +
                string.Join("\n", failures.Take(10)) + extra);
            return 1;
        }
        catch (Exception ex)
        {
            ClientTray.ShowStartupError(ex is ArgumentException or IOException ? ex.Message :
                "Could not reach Data Drop. Check the client connection and try again.");
            return 1;
        }
    }

    internal static async Task<string[]> SendSelectionAsync(Uri address, string target, string[] paths)
    {
        using var client = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
        {
            BaseAddress = new Uri(address.GetLeftPart(UriPartial.Authority)), Timeout = Timeout.InfiniteTimeSpan
        };
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", address.Fragment[8..]);
        using var startup = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var session = await client.GetFromJsonAsync<JsonElement>("/api/session", startup.Token);
        client.DefaultRequestHeaders.Add("X-CSRF-TOKEN", session.GetProperty("csrfToken").GetString());

        // A declined or inaccessible file should not discard the remaining selection.
        var failures = new string?[paths.Length];
        await Parallel.ForEachAsync(Enumerable.Range(0, paths.Length), new ParallelOptions { MaxDegreeOfParallelism = 3 },
            async (index, token) =>
        {
            var path = paths[index];
            var name = Path.GetFileName(path);
            try
            {
                var file = new FileInfo(path);
                if (!file.Exists || !Path.IsPathFullyQualified(path) || !PeerProtocol.ValidName(file.Name) ||
                    file.Length > PeerProtocol.MaxFileSize || SharingPaths.Private(file.FullName))
                {
                    failures[index] = $"{name} — skipped. Select accessible files up to 1 TiB. Zip folders first.";
                    return;
                }
                await using var source = file.OpenRead();
                using var body = new StreamContent(source);
                body.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                using var response = await client.PostAsync($"/api/sharing/send?target={target}&name={Uri.EscapeDataString(file.Name)}", body, token);
                if (!response.IsSuccessStatusCode)
                {
                    var result = await response.Content.ReadFromJsonAsync<JsonElement>(token);
                    failures[index] = $"{name} — {result.GetProperty("error").GetString()}";
                }
            }
            catch (Exception e) when (e is ArgumentException or IOException or UnauthorizedAccessException or
                HttpRequestException or JsonException or InvalidOperationException or KeyNotFoundException or NotSupportedException or OperationCanceledException)
            { failures[index] = $"{name} — could not read the file or confirm delivery."; }
        });
        return failures.OfType<string>().ToArray();
    }
}
