using BijouShare.Shared;

namespace BijouShare.Server;

public sealed record PrinterShare(Guid Id, string Name, string QueueName, bool Enabled, bool Compression = false)
{
    [System.Text.Json.Serialization.JsonIgnore] internal PeerShare? Publisher { get; init; }
}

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
        var allowed = Administrator(state, device);
        foreach (var rule in state.Rules)
        {
            if (!rule.AppliesToShare(shareId) || !device.GroupIds.Contains(rule.GroupId)) continue;
            if (rule.PrintDeny) return false;
            allowed |= rule.PrintAllow;
        }
        return allowed;
    }

    internal PrinterShare[] AuthorizedPrinters(Device authenticated) => Read(state =>
    {
        var current = CurrentEnrolledDevice(state, authenticated);
        return state.Printers.Where(p => p.Enabled && CanPrint(state, current, p.Id))
            .Concat(state.PeerShares.Where(p => p.Source?.Kind == "Printer" && Online(state, p) && CanPrint(state, current, p.Id))
                .Select(PublishedPrinter)).ToArray();
    });

    private static PrinterShare PublishedPrinter(PeerShare p) =>
        new(p.Id, p.Name, $"Device {p.DeviceId:N}/{p.EnrollmentId:N}/{p.Source!.Id:N}", true) { Publisher = p };

    internal PrinterShare AuthorizePrinter(Device authenticated, Guid shareId) => Read(state =>
    {
        var current = CurrentEnrolledDevice(state, authenticated);
        var printer = state.Printers.Find(p => p.Id == shareId && p.Enabled);
        if (printer == null && state.PeerShares.Find(p => p.Id == shareId && p.Source?.Kind == "Printer") is { } share &&
            Online(state, share)) printer = PublishedPrinter(share);
        if (printer is null || !CanPrint(state, current, shareId)) throw new UnauthorizedAccessException();
        return printer;
    });
}
