using System.Text.Json;
using BijouShare.Shared;
using Microsoft.Extensions.Logging.Abstractions;

namespace BijouShare.Client;

internal static class ResolutionPreferenceSelfTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var dir = Directory.CreateTempSubdirectory("BijouShare-printer-dpi-");
        try
        {
            var path = Path.Combine(dir.FullName, "client.json");
            var settings = ClientSettings.Create("Resolution tests");
            settings.AttachPath(path);
            var serverId = new string('a', 64);
            var endpoint = settings.AddServer("127.0.0.1", 1, null, trustedServerId: serverId);
            var pref = new PrinterSetting(serverId, Guid.NewGuid(), "Server", "Laser", 55321);
            var standard = new PrinterResolution(600, 600);
            var fine = new PrinterResolution(1200, 600);
            var printer = new PrinterDescriptor(pref.ShareId, pref.Name)
            {
                DefaultResolution = standard, Resolutions = [standard, fine]
            };
            using var printers = new ClientPrinters(settings, NullLogger<ClientPrinters>.Instance);
            JsonElement Snapshot() => JsonSerializer.SerializeToElement(printers.Snapshot(), Wire.Json);
            JsonElement Row() => Snapshot().GetProperty("printers")[0];
            async Task RejectAsync(PrinterResolution? choice, string message, string action = "resolution")
            {
                var before = settings.PrinterSnapshot();
                try { await printers.ChangeAsync(serverId, pref.ShareId, action, default, choice); }
                catch (ArgumentException) { check(settings.PrinterSnapshot().SequenceEqual(before), message); return; }
                throw new Exception(message);
            }

            printers.Update(endpoint, [printer], null);
            var row = Row();
            check(row.GetProperty("defaultResolution").Deserialize<PrinterResolution>(Wire.Json) == standard &&
                row.GetProperty("resolutions").Deserialize<PrinterResolution[]>(Wire.Json)!.SequenceEqual([standard, fine]),
                "Client printer options reflect the server default and supported DPI pairs");
            await RejectAsync(new(600, 1200), "Unadvertised pairs are rejected before Windows printer setup", "add");
            await RejectAsync(fine, "An uninstalled printer cannot have a stored resolution preference");

            settings.ChangePrinter(pref, true);
            await printers.ChangeAsync(serverId, pref.ShareId, "resolution", default, fine);
            var saved = ClientSettings.Load(path).PrinterSnapshot().Single();
            check(saved == (pref with { Resolution = fine }) && saved.Key == pref.Key &&
                Row().GetProperty("selectedResolution").Deserialize<PrinterResolution>(Wire.Json) == fine,
                "An explicit DPI pair survives profile reload without changing the listener or port identity");
            printers.Update(endpoint, [printer with { Resolutions = [standard] }], null);
            row = Row();
            check(row.GetProperty("resolutions").GetArrayLength() == 1 &&
                row.GetProperty("selectedResolution").Deserialize<PrinterResolution>(Wire.Json) == fine,
                "An obsolete printer preference stays visible separately from available resolutions");
            await RejectAsync(fine, "A saved choice must still be supported when it is selected again");
            await printers.ChangeAsync(serverId, pref.ShareId, "resolution", default, null);
            check(ClientSettings.Load(path).PrinterSnapshot().Single() == pref,
                "Selecting Automatic clears only the saved DPI pair");
            printers.Update(endpoint, [new(pref.ShareId, pref.Name)], null);
            check(Row().GetProperty("resolutions").GetArrayLength() == 0,
                "No guessed printer resolutions are offered when the server cannot report its capabilities");
            await RejectAsync(standard, "An unavailable capability list cannot authorize a resolution");
            printers.Update(endpoint, [], null);
            await RejectAsync(standard, "Printer preferences cannot be changed after access is revoked");
            foreach (var malformed in new[]
            {
                printer with { Resolutions = [fine] },
                printer with { Resolutions = [standard, standard] },
                printer with { Resolutions = [standard, new(0, 600)] },
                printer with { Resolutions = [standard, .. Enumerable.Range(1, PrinterProtocol.MaxResolutions).Select(x => new PrinterResolution(x, x))] }
            })
            {
                printers.Update(endpoint, [malformed], null);
                check(!Row().GetProperty("available").GetBoolean() && Snapshot().GetProperty("warnings").GetArrayLength() == 1,
                    "Malformed server resolution data cannot be selected or used for printing");
            }
            try
            {
                settings.ChangePrinter(pref with { Resolution = new(0, 600) }, true);
                throw new Exception("A malformed DPI pair was written to the profile.");
            }
            catch (InvalidDataException)
            {
                check(settings.PrinterSnapshot().Single() == pref, "Invalid profile resolution changes roll back atomically");
            }
        }
        finally { dir.Delete(true); }
    }
}
