using System.Runtime.InteropServices;
using System.Text.Json.Serialization;
using BijouShare.Server;
using BijouShare.Shared;

namespace BijouShare.Client;

// Only descriptors leave this Windows profile. A publisher never takes a local
// file path, print queue or network destination from a remote request.
internal sealed record LocalPublication(Guid Id, string ServerId, string Kind, string Name, string Source,
    bool Directory = false, NetworkServiceProtocol Protocol = 0, int Port = 0)
{
    internal void Validate()
    {
        ServerIdentityNaming.ValidateId(ServerId);
        if (Id == Guid.Empty || !PeerProtocol.ValidName(Name) || Name.Length > 80 ||
            string.IsNullOrWhiteSpace(Source) || Source.Length > 2048 || Source.Any(char.IsControl))
            throw new ArgumentException("Use a valid share name of up to 80 characters and select a source.");
        switch (Kind)
        {
            case "File":
                if (SharingPaths.Normalize(Source) != Source) throw new ArgumentException("Select an absolute local path.");
                break;
            case "Network":
                if (!Enum.IsDefined(Protocol) || Port is < 1 or > 65535)
                    throw new ArgumentException("Choose TCP, UDP or both, and a port from 1 to 65535.");
                ClientSettings.ValidateHost(Source);
                break;
            case "Printer": break;
            default: throw new ArgumentException("Choose a supported share type.");
        }
    }

    internal PublishedShare Describe()
    {
        var descriptor = new PublishedShare(Id, Name, Kind) { Directory = Directory, Protocol = Protocol, Port = Port };
        if (Kind != "Printer") return descriptor;
        var (standard, modes) = WindowsPrinters.GetResolutions(Source);
        var printer = new PrinterDescriptor(Id, Name) { DefaultResolution = standard, Resolutions = modes };
        if (!printer.HasValidResolutions()) throw new IOException("The selected printer is unavailable.");
        return descriptor with { Printer = printer };
    }
}

internal sealed record TrustedSender(string ServerId, string Fingerprint, string Name);
internal sealed record SharingOptions
{
    public LocalPublication[] Publications { get; init; } = [];
    public string? Destination { get; init; }
    public bool Receiving { get; init; }
    public bool AcceptAll { get; init; }
    public TrustedSender[] Trusted { get; init; } = [];

    internal bool Accepts(string serverId, string fingerprint) =>
        Receiving && (AcceptAll || Trusted.Any(t => t.ServerId == serverId && t.Fingerprint == fingerprint));

    internal SharingOptions Forget(string id) => this with
    {
        Publications = Publications.Where(p => p.ServerId != id).ToArray(),
        Trusted = Trusted.Where(t => t.ServerId != id).ToArray()
    };

    internal void Validate()
    {
        if (Receiving && string.IsNullOrEmpty(Destination))
            throw new ArgumentException("Set a destination folder before enabling Data Drop.");
        if (Destination != null && SharingPaths.Normalize(Destination) != Destination)
            throw new ArgumentException("Select an absolute local destination folder.");
        if (Publications.Length > 128 || Publications.Select(s => s.Id).Distinct().Count() != Publications.Length ||
            Publications.GroupBy(s => s.ServerId).Any(g => g.Count() > PeerProtocol.MaxPublished ||
                g.Select(p => p.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() != g.Count()))
            throw new ArgumentException($"Choose a unique name on this server. Publish up to {PeerProtocol.MaxPublished} items per server and 128 in total.");
        foreach (var publication in Publications) publication.Validate();
        if (Trusted.Length > 512 || Trusted.DistinctBy(t => (t.ServerId, t.Fingerprint)).Count() != Trusted.Length)
            throw new ArgumentException("Select up to 512 different trusted devices.");
        foreach (var sender in Trusted)
        {
            ServerIdentityNaming.ValidateId(sender.ServerId);
            ServerIdentityNaming.ValidateId(sender.Fingerprint);
            if (string.IsNullOrWhiteSpace(sender.Name) || sender.Name.Length > 100 || sender.Name.Any(char.IsControl))
                throw new ArgumentException("Invalid device name.");
        }
    }
}

public sealed partial class ClientSettings
{
    [JsonInclude] private SharingOptions Sharing { get; set; } = new();

    internal SharingOptions SharingSnapshot()
    {
        lock (persistenceGate) return Sharing;
    }

    internal void ChangeSharing(Func<SharingOptions, SharingOptions> update)
    {
        lock (persistenceGate)
        {
            if (!SetupComplete) throw new InvalidOperationException("Finish device setup first.");
            var old = Sharing;
            var next = update(old);
            if (next.Publications.Except(old.Publications).Any(p => !Servers.Any(s => s.TrustedServerId == p.ServerId)) ||
                next.Trusted.Except(old.Trusted).Any(t => !Servers.Any(s => s.TrustedServerId == t.ServerId)))
                throw new ArgumentException("Reconnect to the server first.");
            Sharing = next;
            try { PersistChange(); }
            catch { Sharing = old; throw; }
        }
    }
}

internal static class SharingPaths
{
    internal static readonly string Downloads = DefaultDownloads();

    private static string DefaultDownloads()
    {
        var id = new Guid("374DE290-123F-4565-9164-39C4925E467B");
        if (SHGetKnownFolderPath(ref id, 0, 0, out var path) == 0)
        {
            try { return Marshal.PtrToStringUni(path)!; }
            finally { Marshal.FreeCoTaskMem(path); }
        }
        return Path.Join(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
    }

    [DllImport("shell32.dll")]
    private static extern int SHGetKnownFolderPath(ref Guid id, uint flags, nint token, out nint path);

    private static readonly string SigningDirectory = Path.Combine(Environment.GetFolderPath(
        Environment.SpecialFolder.LocalApplicationData), "BijouShare", "ReleaseSigning");
    internal static bool Private(string path) => Under(path, UserProfileStorage.ProfileDirectory) ||
        Under(path, SigningDirectory) || path.EndsWith(@"\.bijoushare", StringComparison.OrdinalIgnoreCase) ||
        path.Contains(@"\.bijoushare\", StringComparison.OrdinalIgnoreCase);
    private static bool Under(string path, string root) => root.Length != 0 &&
        (path.Equals(root, StringComparison.OrdinalIgnoreCase) || path.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase));

    internal static string Normalize(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length > 2048 || !Path.IsPathFullyQualified(path) ||
            path.Length < 3 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path.AsSpan(2).Contains(':'))
            throw new ArgumentException(@"Enter a local path such as C:\Shared.");
        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        if (Private(full) || full.Length > 3 && full[3..].Split('\\').Any(segment => !PeerProtocol.ValidName(segment)))
            throw new ArgumentException("Choose a local path outside the BijouShare profile.");
        return full;
    }

    internal static ExportPathGuard Open(string path, bool pinDirectory = false)
    {
        if (Private(path) || new DriveInfo(path[..3]).DriveType is not (DriveType.Fixed or DriveType.Removable or DriveType.CDRom))
            throw new UnauthorizedAccessException();
        return ExportPathGuard.Acquire(path, pinDirectory);
    }

    internal static ExportPathGuard Destination(string path)
    {
        if (Normalize(path) != path || Under(path, Environment.GetFolderPath(Environment.SpecialFolder.Startup)) ||
            Under(path, Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)))
            throw new ArgumentException("Use a local folder outside Windows startup.");
        var guard = Open(path, true);
        if (guard.Directory) return guard;
        guard.Dispose();
        throw new ArgumentException("Choose an existing destination folder.");
    }
}
