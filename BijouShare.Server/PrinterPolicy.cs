using BijouShare.Shared;

namespace BijouShare.Server;

public sealed record PrinterShare(Guid Id, string Name, string QueueName, bool Enabled);

public sealed partial class StateStore
{
    private static void ValidatePrinterShare(PrinterShare printer)
    {
        ValidateName(printer.Name);
        if (printer.Id == Guid.Empty || printer.Id == AllSharesId)
            throw new ArgumentException("Choose a unique printer share ID.");
        if (string.IsNullOrWhiteSpace(printer.QueueName) || printer.QueueName.Length > 1024 || printer.QueueName.Any(char.IsControl))
            throw new ArgumentException("Choose an installed Windows printer queue.");
    }

    private static bool CanPrint(ServerState state, Device device, Guid shareId)
    {
        var allowed = device.GroupIds.Contains(AdministratorGroupId);
        foreach (var rule in state.Rules)
        {
            if (!rule.AppliesToShare(shareId) || !device.GroupIds.Contains(rule.GroupId)) continue;
            if (rule.PrintDeny) return false;
            allowed |= rule.PrintAllow;
        }
        return allowed;
    }

    internal PrinterDescriptor[] ListPrinters(Device authenticated) => Read(state =>
    {
        var current = CurrentEnrolledDevice(state, authenticated);
        return state.Printers.Where(p => p.Enabled && CanPrint(state, current, p.Id))
            .Select(p => new PrinterDescriptor(p.Id, p.Name)).ToArray();
    });

    internal PrinterShare AuthorizePrinter(Device authenticated, Guid shareId) => Read(state =>
    {
        var current = CurrentEnrolledDevice(state, authenticated);
        var printer = state.Printers.Find(p => p.Id == shareId && p.Enabled);
        if (printer is null || !CanPrint(state, current, shareId)) throw new UnauthorizedAccessException();
        return printer;
    });
}
