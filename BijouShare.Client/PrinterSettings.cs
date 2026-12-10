using System.Text.Json.Serialization;
using BijouShare.Shared;

namespace BijouShare.Client;

internal sealed record PrinterSetting(string ServerId, Guid ShareId, string ServerName, string Name, int Port,
    PrinterResolution? Resolution = null)
{
    // Changing the print preference must not replace a listener or interrupt a job.
    internal (string ServerId, Guid ShareId) Key => (ServerId, ShareId);
}

public sealed partial class ClientSettings
{
    [JsonInclude] private List<PrinterSetting> Printers { get; set; } = [];
    internal PrinterSetting[] PrinterSnapshot() { lock (persistenceGate) return Printers.ToArray(); }

    internal void ChangePrinter(PrinterSetting setting, bool add)
    {
        lock (persistenceGate)
        {
            var previous = Printers;
            Printers = previous.Where(p => p.ServerId != setting.ServerId || p.ShareId != setting.ShareId).ToList();
            if (add) Printers.Add(setting);
            try { ValidatePrinters(); PersistChange(); }
            catch { Printers = previous; throw; }
        }
    }

    private void ValidatePrinters()
    {
        if (Printers is null || Printers.Count > 16 || Printers.Any(p => p is null || p.ShareId == Guid.Empty ||
            p.Port is < 49152 or > 65535) || Printers.DistinctBy(p => (p.ServerId, p.ShareId)).Count() != Printers.Count ||
            Printers.DistinctBy(p => p.Port).Count() != Printers.Count)
            throw new InvalidDataException("A Windows profile can have up to 16 printers with unique local ports.");
        foreach (var printer in Printers)
        {
            ServerIdentityNaming.ValidateId(printer.ServerId);
            ValidateName(printer.ServerName, "server name");
            ValidateName(printer.Name, "printer name");
            if (printer.Resolution is { IsValid: false })
                throw new InvalidDataException("The saved printer resolution is invalid.");
        }
    }
}
