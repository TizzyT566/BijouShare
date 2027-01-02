using Microsoft.Extensions.Configuration.Json;

namespace BijouShare.Server;

internal static class ServerConnectionDefaults
{
    // The installer preserves appsettings.json on upgrade. Adopt newer limits
    // only for the exact settings shipped by an older release. Never rewrite
    // the file or replace explicit settings from a higher priority provider.
    internal static ServerOptions Load(IConfigurationRoot configuration)
    {
        var options = configuration.GetSection("Server").Get<ServerOptions>() ?? new();
        var file = configuration.Providers.OfType<JsonConfigurationProvider>()
            .FirstOrDefault(p => p.Source.Path == "appsettings.json");
        if (file == null || !IsLegacyStock(file)) return options;

        bool FromFile(string name) => configuration.Providers.LastOrDefault(
            p => p.TryGet("Server:" + name, out _)) == file;

        var defaults = new ServerOptions();
        if (FromFile(nameof(options.MaxConnections))) options.MaxConnections = defaults.MaxConnections;
        if (FromFile(nameof(options.MaxDeviceRelays))) options.MaxDeviceRelays = defaults.MaxDeviceRelays;
        return options;
    }

    private static bool IsLegacyStock(IConfigurationProvider file)
    {
        var expected = new Dictionary<string, string>
        {
            ["Urls"] = "http://127.0.0.1:5080",
            ["Server:ListenAddress"] = "0.0.0.0",
            ["Server:Port"] = "7443",
            ["Server:MaxConnections"] = "128",
            ["Logging:LogLevel:Default"] = "Information",
            ["Logging:LogLevel:Microsoft.AspNetCore"] = "Warning"
        };
        if (file.TryGet("Server:Crypto:MaxAgeSeconds", out _))
        {
            expected["Server:Crypto:MaxAgeSeconds"] = "60";
            expected["Server:Crypto:MaxBytes"] = "1073741824";
            expected["Server:Crypto:MaxFrames"] = "1048576";
            expected["Server:Crypto:RenewalPercent"] = "70";
            if (file.TryGet("Server:MaxDeviceRelays", out _))
            {
                expected["Server:MaxPendingHandshakes"] = "32";
                expected["Server:MaxPendingHandshakesPerAddress"] = "4";
                expected["Server:MaxConcurrentHandshakes"] = "8";
                expected["Server:MaxDeviceRelays"] = "16";
            }
        }
        return Matches(null) && expected.Count == 0;

        bool Matches(string? parent)
        {
            foreach (var child in file.GetChildKeys([], parent).Distinct())
            {
                var key = parent == null ? child : $"{parent}:{child}";
                if (file.TryGet(key, out var value) && (!expected.Remove(key, out var original) || value != original))
                    return false;
                if (!Matches(key)) return false;
            }
            return true;
        }
    }
}
