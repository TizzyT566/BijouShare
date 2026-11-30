using System.Text.Json;
using BijouShare.Shared;
using Microsoft.Extensions.Logging.Abstractions;

namespace BijouShare.Client;

internal static class PrinterSelfTests
{
    internal static void Run(Action<bool, string> check)
    {
        var dir = Directory.CreateTempSubdirectory("BijouShare-private-print-");
        try
        {
            var path = Path.Combine(dir.FullName, "client.json");
            var settings = ClientSettings.Create("Printer tests");
            settings.AttachPath(path);
            var id = new string('e', 64);
            var endpoint = settings.AddServer("127.0.0.1", 1, null, trustedServerId: id);
            var pref = new PrinterSetting(id, Guid.NewGuid(), "Server", "Office laser", 55123);
            check(WindowsPrinterQueue.QueueName("Office laser", id) == "Office laser (eeeeeeeeeeeeeeee)" &&
                WindowsPrinterQueue.QueueName("BijouShare laser", id) == "BijouShare laser (eeeeeeeeeeeeeeee)",
                "Windows printer labels start with the configured share name and retain their identity suffix");
            using var printers = new ClientPrinters(settings, NullLogger<ClientPrinters>.Instance);
            JsonElement Rows() => JsonSerializer.SerializeToElement(printers.Snapshot(), Wire.Json).GetProperty("printers");
            printers.Update(endpoint, [new(pref.ShareId, pref.Name)], null);
            check(Rows() is var rows && rows.GetArrayLength() == 1 && !rows[0].GetProperty("added").GetBoolean(),
                "Authorized printers are available on a client with no mounted drives");
            settings.ChangePrinter(pref, true);
            check(ClientSettings.Load(path).PrinterSnapshot().SequenceEqual([pref]),
                "A Windows printer selection and its protected port survive a profile reload");
            printers.Update(endpoint, [], null);
            var revoked = Rows()[0];
            check(revoked.GetProperty("added").GetBoolean() && !revoked.GetProperty("available").GetBoolean(),
                "Revoking access removes the grant and preserves the local queue's removal action");
            try { settings.ChangePrinter(pref with { ShareId = Guid.NewGuid() }, true); throw new Exception("Duplicate printer port accepted."); }
            catch (InvalidDataException) { check(settings.PrinterSnapshot().SequenceEqual([pref]), "Conflicting printer ports roll back atomically"); }
            var jobs = PrinterListener.SpoolDirectory(settings, pref);
            Directory.CreateDirectory(jobs);
            foreach (var ext in new[] { ".ready", ".committing", ".unknown", ".failed" })
                File.WriteAllText(Path.Combine(jobs, "test" + ext), "test");
            printers.ChangeAsync(id, pref.ShareId, "clear", default).GetAwaiter().GetResult();
            check(Directory.GetFiles(jobs).Length == 2 && File.Exists(Path.Combine(jobs, "test.ready")) &&
                File.Exists(Path.Combine(jobs, "test.committing")), "Clearing print history preserves queued jobs and live submissions");
            settings.ChangePrinter(pref, false);
            check(ClientSettings.Load(path).PrinterSnapshot().Length == 0, "Removed printer preferences stay removed after restart");
        }
        finally { dir.Delete(true); }
    }
}
