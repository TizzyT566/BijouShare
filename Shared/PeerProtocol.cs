namespace BijouShare.Shared;

public sealed record DropPeer(Guid DropId, string DropName, string Fingerprint, string Name)
{
    public bool RetrySupported { get; init; }
}
public sealed record DropOffer(Guid Id, DropPeer Sender, string FileName, long Size);
public sealed record DropState(DropPeer[] Peers, DropOffer[] Incoming);
public sealed record PublishedFileRoot(string Name, string Fingerprint)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public string FolderName
    {
        get
        {
            var suffix = "_" + ServerIdentityNaming.FolderId(Fingerprint);
            if (string.IsNullOrWhiteSpace(Name) || Name.Length > 100)
                throw new ArgumentException("Invalid publishing device name.");
            // Device display names allow spaces and Unicode. Keep the result a single
            // Windows path component on both platforms, including for names like CON.txt.
            var chars = Name.Trim().ToCharArray();
            for (int i = 0; i < chars.Length; i++)
                if (char.IsControl(chars[i]) || "<>:\"/\\|?*".Contains(chars[i]) ||
                    chars[i] is '\u061c' or '\u200e' or '\u200f' or >= '\u202a' and <= '\u202e' or >= '\u2066' and <= '\u2069')
                    chars[i] = '-';
            var folder = new string(chars) + suffix;
            return PeerProtocol.ValidName(folder) ? folder : "_" + folder;
        }
    }
}
public sealed record PublishedShare(Guid Id, string Name, string Kind)
{
    public bool Directory { get; init; }
    public NetworkServiceProtocol Protocol { get; init; }
    public int Port { get; init; }
    public PrinterDescriptor? Printer { get; init; }
}

// Control traffic travels on a dedicated authenticated transport. Only the
// publisher can resolve an opaque share ID to a local path, socket or queue.
internal sealed record PublisherCall(Guid Id, RpcRequest Request);
internal static class PeerProtocol
{
    internal const long MaxFileSize = 1L << 40;
    internal const int Chunk = 256 * 1024;
    internal const int MaxPublished = 64;
    internal const int PageSize = 256;
    internal static bool ValidName(string? name)
    {
        if (name is not { Length: > 0 and <= 255 } || name.EndsWith('.') || name != name.Trim() ||
            name.Any(c => char.IsControl(c) || "<>:\"/\\|?*".Contains(c) || c is >= '\u202a' and <= '\u202e' or >= '\u2066' and <= '\u2069'))
            return false;
        var stem = name.Split('.')[0].TrimEnd().ToUpperInvariant();
        return stem is not ("CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$") &&
            !(stem.Length == 4 && stem[..3] is "COM" or "LPT" && "0123456789¹²³".Contains(stem[3]));
    }

    internal static bool Valid(PublishedShare s) => s != null && s.Id != Guid.Empty && ValidName(s.Name) &&
        s.Name.Length <= 80 && s.Kind switch
        {
            "File" => s.Port == 0 && s.Protocol == 0 && s.Printer == null,
            "Network" => !s.Directory && s.Printer == null && s.Port is >= 1 and <= 65535 &&
                s.Protocol is NetworkServiceProtocol.Tcp or NetworkServiceProtocol.Udp or NetworkServiceProtocol.Both,
            "Printer" => !s.Directory && s.Port == 0 && s.Protocol == 0 && s.Printer is { } printer &&
                printer.Id == s.Id && printer.Name == s.Name && printer.HasValidResolutions(),
            _ => false
        };

    internal static void CheckDrop(RpcRequest r)
    {
        var simple = r with { RequestId = 0, Data = null, DataOffset = 0, BorrowedCount = -1, OwnsFrame = false };
        var expected = new RpcRequest { Operation = r.Operation, Handle = r.Handle };
        if (r.DropCommand != Guid.Empty && r.Operation is not ("DropPoll" or "DropCancel"))
            expected = expected with { DropCommand = r.DropCommand, RecoveryAttempt = r.RecoveryAttempt };
        if (r.Operation == "DropPut")
        {
            if (r.Data == null || r.DataCount is <= 0 or > Chunk || r.DataOffset < 0 || r.DataOffset > r.Data.Length - r.DataCount)
                throw new ArgumentException("Invalid transfer block.");
        }
        else if (r.Data != null) throw new ArgumentException("Unexpected data.");
        expected = r.Operation switch
        {
            "DropPoll" when r.Handle == Guid.Empty && r.Offset is >= 0 and <= int.MaxValue =>
                expected with { Directory = r.Directory, Offset = r.Offset },
            "DropCreate" when ValidName(r.Path) && r.Destination?.Length == 64 && r.Length is >= 0 and <= MaxFileSize =>
                expected with { Path = r.Path, Destination = r.Destination, Length = r.Length },
            "DropPut" or "DropRead" when r.Offset is >= 0 and <= MaxFileSize => expected with { Offset = r.Offset },
            "DropAccept" or "DropCancel" or "DropFinish" or "DropWait" => expected,
            _ => throw new ArgumentException("Invalid Data Drop request.")
        };
        if (simple != expected || r.Operation != "DropPoll" && r.Handle == Guid.Empty)
            throw new ArgumentException("Invalid Data Drop request.");
    }
}
