using System.Text;
using System.Text.Json.Nodes;
using BijouShare.Shared;

namespace BijouShare.Server;

internal static class PrinterPolicySelfTests
{
    internal static void Run(StateStore source, Guid group, Device device, Action<bool, string> check, Action<Action, string> reject)
    {
        check(WindowsPrinters.IsDevicePort("USB001", "Dynamic Print Monitor") &&
            WindowsPrinters.IsDevicePort("IP_10.0.0.2", "TCPMON.DLL") && WindowsPrinters.IsDevicePort("LPT1:", "Local Monitor"),
            "Windows USB, TCP/IP and parallel port provider aliases are recognized");
        check(!WindowsPrinters.IsDevicePort("TS002", "Dynamic Print Monitor") &&
            !WindowsPrinters.IsDevicePort("PORTPROMPT:", "Local Monitor") && !WindowsPrinters.IsDevicePort("report.pdf", "Local Monitor"),
            "Session-redirected and file-output ports stay out of the printer picker");
        var options = new ServerOptions { DataDirectory = Path.Combine(source.DataDirectory, "printer-policy") };
        PrivateStorage.SecureDirectory(options.DataDirectory);
        var path = Path.Combine(options.DataDirectory, "state.json");
        var old = source.Read(s => JsonNode.Parse(Wire.Encode(s))!);
        old["schemaVersion"] = 8;
        old.AsObject().Remove("printers");
        foreach (var rule in old["rules"]!.AsArray())
        {
            rule!.AsObject().Remove("printAllow");
            rule.AsObject().Remove("printDeny");
        }
        void PersistOld() => PrivateStorage.AtomicWrite(path, Encoding.UTF8.GetBytes(old.ToJsonString()));
        PersistOld();
        var store = new StateStore(options);
        check(store.Read(s => s.SchemaVersion == 9 && s.NetworkServices.Count > 0 &&
            s.Rules.Any(r => r.NetworkAllow != NetworkServiceAccess.None) && s.Printers.Count == 0 && s.Rules.All(r => !r.PrintAllow && !r.PrintDeny)),
            "Existing file and network rules survive upgrade without silently granting printer access");
        var printer = new PrinterShare(Guid.NewGuid(), "Office printer", "Fixture physical printer", true);
        void Add(PrinterShare p) => store.Update(s => { s.Printers.Add(p); return true; });
        Add(printer);
        store.Update(s => { s.Devices[0] = device with { GroupIds = [group] }; return true; });
        void Denied(Action operation, string label)
        {
            try { operation(); }
            catch (UnauthorizedAccessException) { check(true, label); return; }
            check(false, label);
        }
        check(store.ListPrinters(device).Length == 0, "File and network All grants do not list a printer");
        Denied(() => store.AuthorizePrinter(device, printer.Id), "A guessed printer ID needs print permission");
        store.Update(s =>
        {
            var index = s.Rules.FindIndex(r => r.ShareId == StateStore.AllSharesId && r.GroupId == group);
            s.Rules[index] = s.Rules[index] with { PrintAllow = true };
            return true;
        });
        var future = printer with { Id = Guid.NewGuid(), Name = "New printer", QueueName = "Another fixture printer" };
        Add(future);
        check(store.AuthorizePrinter(device, future.Id) == future && store.ListPrinters(device).Length == 2,
            "Print permission on All includes future printer shares");
        var deny = new AccessRule(Guid.NewGuid(), group, printer.Id, "", Permission.None, Permission.None, false) { PrintDeny = true };
        store.Update(s =>
        {
            s.Rules.Add(deny);
            s.Devices[0] = device with { GroupIds = [group, StateStore.AdministratorGroupId] };
            return true;
        });
        check(store.ListPrinters(device).Single() == new PrinterDescriptor(future.Id, future.Name),
            "Explicit printer denies apply to an administrator and hide denied printers from discovery");
        Denied(() => store.AuthorizePrinter(device, printer.Id), "A denied printer cannot receive a job");
        Denied(() => store.ListPrinters(device with { EnrollmentId = Guid.NewGuid() }), "Old enrollments cannot discover printers");
        reject(() => Add(printer with { Id = StateStore.AllSharesId, Name = "Fake wildcard" }), "A printer cannot replace the built-in All share");
        reject(() => Add(printer with { Id = Guid.NewGuid(), Name = source.Read(s => s.NetworkServices[0].Name) }), "Printer names are unique across share types");
        reject(() => store.Update(s => s.Rules[^1] = deny with { PrintAllow = true }), "Conflicting allow and deny print flags are rejected");
        reject(() => store.Update(s => s.Rules[^1] = deny with { Allow = Permission.ReadData }), "Printer rules reject file rights");
        reject(() => store.Update(s => s.Rules[^1] = deny with { NetworkAllow = NetworkServiceAccess.Send }), "Printer rules reject network rights");
        reject(() => store.Update(s => s.Rules[^1] = deny with { Path = "file" }), "Printer rules reject file paths");
        reject(() => store.Update(s => s.Rules[^1] = deny with { ShareId = s.Shares[1].Id }), "File shares reject printer permissions");
        store.Update(s => s.Printers[1] = future with { Enabled = false });
        Denied(() => store.AuthorizePrinter(device, future.Id), "Disabling a printer revokes access on an existing session");
        store.Update(s => s.Devices[0] = device with { Enabled = false });
        Denied(() => store.ListPrinters(device), "A blocked enrollment cannot list shared printers");
        old["rules"]![0]!["printAllow"] = true;
        PersistOld();
        reject(() => _ = new StateStore(options), "A legacy wildcard cannot silently acquire print permission during migration");
    }
}
