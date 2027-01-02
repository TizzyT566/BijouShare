using System.Text.Json.Nodes;

namespace BijouShare.Server;

internal static class ServerConnectionDefaultsTests
{
    internal static void Run(Action<bool, string> check)
    {
        const string shipped = """
            {
              "Urls": "http://127.0.0.1:5080",
              "Server": {
                "ListenAddress": "0.0.0.0", "Port": 7443, "MaxConnections": 128,
                "MaxPendingHandshakes": 32, "MaxPendingHandshakesPerAddress": 4,
                "MaxConcurrentHandshakes": 8, "MaxDeviceRelays": 16,
                "Crypto": { "MaxAgeSeconds": 60, "MaxBytes": 1073741824, "MaxFrames": 1048576, "RenewalPercent": 70 }
              },
              "Logging": { "LogLevel": { "Default": "Information", "Microsoft.AspNetCore": "Warning" } }
            }
            """;
        var directory = Directory.CreateTempSubdirectory("BijouShare-defaults-");
        var path = Path.Combine(directory.FullName, "appsettings.json");
        try
        {
            (int Connections, int Relays) Read(string json, Action<IConfigurationBuilder>? configure = null)
            {
                File.WriteAllText(path, json);
                using var configuration = new ConfigurationManager();
                configuration.SetBasePath(directory.FullName).AddJsonFile("appsettings.json");
                configure?.Invoke(configuration);
                var options = ServerConnectionDefaults.Load(configuration);
                return (options.MaxConnections, options.MaxDeviceRelays);
            }

            var defaults = new ServerOptions();
            var current = (defaults.MaxConnections, defaults.MaxDeviceRelays);
            check(Read(shipped) == current && File.ReadAllText(path) == shipped,
                "An upgrade adopts current connection limits without rewriting the original settings");
            check(Read(shipped, c => c.AddCommandLine(["--Server:MaxDeviceRelays", "16"])) ==
                (defaults.MaxConnections, 16), "An explicit command-line limit wins even when equal to the old default");
            check(Read(shipped, c => c.AddInMemoryCollection(new Dictionary<string, string?>
                { ["Server:MaxConnections"] = "128", ["Server:MaxDeviceRelays"] = "12" })) == (128, 12),
                "Higher priority providers retain both connection limits");

            var root = JsonNode.Parse(shipped)!;
            var server = root["Server"]!.AsObject();
            server["Custom"] = true;
            check(Read(root.ToJsonString()) == (128, 16) && Read(shipped.Replace("7443", "7444")) == (128, 16) &&
                Read(shipped.Replace("128", "192")) == (192, 16), "Edited server settings remain authoritative on upgrade");
            server.Remove("Custom");
            server.Remove("MaxDeviceRelays");
            server.Remove("MaxPendingHandshakes");
            server.Remove("MaxPendingHandshakesPerAddress");
            server.Remove("MaxConcurrentHandshakes");
            check(Read(root.ToJsonString()) == current, "Stock settings from before relay quotas adopt current limits");
            server.Remove("Crypto");
            check(Read(root.ToJsonString()) == current, "The original minimal server settings adopt current limits");
        }
        finally { directory.Delete(recursive: true); }
    }
}
