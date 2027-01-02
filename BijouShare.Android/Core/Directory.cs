using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BijouShare.Shared;
using Microsoft.Extensions.Logging.Abstractions;

namespace BijouShare.Client;

internal sealed record Drive(Guid Id, string Name);
internal sealed record Site(Guid Id, Guid Drive, string Pin, string? Name, FederationAddress[] Addresses,
    Guid? Parent = null, bool Relay = false, string? Invite = null)
{
    public string Folder => ServerIdentityNaming.FolderName(Name ?? "Server", Pin);
    public string Location => Addresses.FirstOrDefault() is { } address
        ? address.Host.Contains(':') ? $"[{address.Host}]:{address.Port}" : $"{address.Host}:{address.Port}"
        : "Relay only";
    public override string ToString() => Folder;
}
internal sealed record RelaySetting(Guid Site, Guid Id, string Name, NetworkServiceProtocol Protocol, int Port);
internal sealed record HostedDocument(Guid Site, Guid Id, string Name, string Uri, bool Directory);
internal sealed record DropDestination(string Name, string? Tree = null);
internal sealed record TrustedSender(string Server, string Fingerprint, string Name);
internal sealed record VpnSetting(Guid Site, Guid Id, string Name, string Subnet)
{
    // Stored only in the encrypted profile, scoped to this specific Join.
    public Guid HandoverId { get; init; }
    internal VpnSetting WithHandoverId() => HandoverId == Guid.Empty
        ? this with { HandoverId = new Guid(RandomNumberGenerator.GetBytes(16)) } : this;
    public override string ToString() => Name;
}
internal sealed record Profile(string Name, string Fingerprint, byte[] ProtectedKeys)
{
    public Drive[] Drives { get; init; } = [];
    public Site[] Servers { get; init; } = [];
    public RelaySetting[] Listeners { get; init; } = [];
    public VpnSetting[] Networks { get; init; } = [];
    public string[] Hidden { get; init; } = [];
    public long Read { get; init; }
    public long Written { get; init; }
    public bool AutoDownloadUpdates { get; init; } = true;
    public HostedDocument[] Hosted { get; init; } = [];
    public DropDestination? Destination { get; init; }
    public bool ReceiveDrops { get; init; }
    public bool AcceptAllDrops { get; init; }
    public TrustedSender[] TrustedSenders { get; init; } = [];

    public string ServerLabel(Site site)
    {
        if (site.Name == null) return site.Location;
        if (!Servers.Any(other => other.Id != site.Id && string.Equals(site.Name, other.Name, StringComparison.OrdinalIgnoreCase)))
            return site.Name;
        var qualifier = Servers.Any(other => other.Id != site.Id && other.Pin == site.Pin)
            ? Drives.First(d => d.Id == site.Drive).Name
            : site.Pin[..ServerIdentityNaming.FolderIdLength];
        return $"{site.Name} ({qualifier})";
    }
}
internal interface IProfileStore
{
    Profile? Load();
    void Save(Profile profile);
    byte[] Wrap(byte[] data);
    byte[] Unwrap(byte[] data);
}

internal sealed record Catalog(NetworkServiceDescriptor[] Services, PrinterDescriptor[] Printers, VpnDescriptor[] Networks,
    string Route, long Milliseconds, string? Failure = null)
{
    public PublishedFileRoot[] PublishedRoots { get; init; } = [];
    internal long CheckedAt { get; } = Environment.TickCount64;
}

// Never look up a remote by its display label. A device can be offered through
// two different servers with entirely different shares and permissions.
internal sealed record DriveLocation(Site Site, string Name, PublishedFileRoot? Device = null)
{
    public Document Document => new(Site.Drive, Site.Id, Publisher: Device?.Fingerprint);
}

internal sealed class DirectoryClient(IProfileStore store)
{
    internal SemaphoreSlim RelaySlots { get; } = new(RelaySockets.DefaultPerDevice, RelaySockets.DefaultPerDevice);
    private readonly object gate = new();
    private Profile? current = Load(store);
    private readonly Dictionary<Guid, ClientSettings> connections = [];
    private TransferMeter? meter;
    public readonly ConcurrentDictionary<Guid, Catalog> Catalogs = new();
    public TransferMeter Meter { get { lock (gate) return meter ??= new(Current.Read, Current.Written); } }
    public bool Configured => Volatile.Read(ref current) != null;
    public Profile Current => Volatile.Read(ref current) ?? throw new InvalidOperationException("Complete device setup first.");
    public event Action? Changed;

    private static Profile? Load(IProfileStore store)
    {
        var saved = store.Load();
        if (saved == null || saved.Networks.All(n => n.HandoverId != Guid.Empty)) return saved;
        // Existing joins need a durable ID before the first new tunnel opens.
        var upgraded = saved with { Networks = saved.Networks.Select(n => n.WithHandoverId()).ToArray() };
        store.Save(upgraded);
        return upgraded;
    }

    public void Initialize(string name)
    {
        CheckName(name);
        lock (gate)
        {
            if (current != null) throw new InvalidOperationException("This profile already exists.");
            using var ec = KeyAgreement.NewKey();
            byte[] seed = RandomNumberGenerator.GetBytes(64);
            var key = ec.ExportPkcs8PrivateKey();
            var bundle = new byte[64 + key.Length];
            try
            {
                using var kem = HybridKem.ImportPrivateSeed(seed);
                seed.CopyTo(bundle, 0);
                key.CopyTo(bundle, 64);
                var id = DeviceIdentity.Id(ec.ExportSubjectPublicKeyInfo(), kem.ExportPublicKey());
                var profile = new Profile(name, id, store.Wrap(bundle));
                store.Save(profile);
                Volatile.Write(ref current, profile);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(seed);
                CryptographicOperations.ZeroMemory(bundle);
            }
        }
    }

    public static void CheckName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 100 || name != name.Trim() || name.Any(char.IsControl))
            throw new ArgumentException("Enter a name with 1 to 100 characters.");
    }

    internal byte[] Secret(bool kem)
    {
        var bytes = store.Unwrap(Current.ProtectedKeys);
        try { return kem ? bytes[..64] : bytes[64..]; }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public void Change(Func<Profile, Profile> update)
    {
        ClientSettings[] stale;
        bool rootsChanged;
        lock (gate)
        {
            var before = Current;
            var next = update(before);
            if (next == before) return;
            var totals = Meter.Totals();
            next = next with { Read = totals.ReadBytes, Written = totals.WriteBytes };
            store.Save(next);
            Volatile.Write(ref current, next);
            rootsChanged = next.Drives != before.Drives || next.Servers != before.Servers;
            // Changing a display name or consuming an invite must not tear down the
            // session which just authenticated. A new destination needs a new socket.
            stale = connections.Values.Where(c => next.Name != before.Name || next.Servers != before.Servers &&
                !SameRoute(before.Servers.First(s => s.Id == c.Id), next.Servers.FirstOrDefault(s => s.Id == c.Id))).ToArray();
            foreach (var c in stale)
            {
                connections.Remove(c.Id);
                Catalogs.TryRemove(c.Id, out _);
            }
        }
        foreach (var c in stale) c.Stop();
        if (rootsChanged) Changed?.Invoke();
    }

    private static bool SameRoute(Site previous, Site? next) =>
        next != null && previous.Pin == next.Pin && previous.Parent == next.Parent &&
        previous.Relay == next.Relay && previous.Addresses.SequenceEqual(next.Addresses);

    public void PrepareAfterWake()
    {
        ClientSettings[] active;
        lock (gate) active = [.. connections.Values];
        // Only idle, resumable connections are retired. In-flight I/O keeps
        // its own recovery deadline and the original server-issued ticket.
        foreach (var client in active) client.Rpc.PrepareAfterWake();
    }

    public void Checkpoint()
    {
        if (!Configured) return;
        Change(p =>
        {
            var t = Meter.Totals();
            return p.Read == t.ReadBytes && p.Written == t.WriteBytes ? p :
                p with { Read = t.ReadBytes, Written = t.WriteBytes };
        });
    }

    public void SaveDrive(Guid id, string name)
    {
        CheckName(name);
        Change(p =>
        {
            if (p.Drives.Any(d => d.Id != id && d.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
                throw new ArgumentException("Choose a unique drive name.");
            var drive = new Drive(id, name);
            return p with { Drives = p.Drives.Any(d => d.Id == id)
                ? p.Drives.Select(d => d.Id == id ? drive : d).ToArray() : [..p.Drives, drive] };
        });
    }

    public Site Find(Guid id) => Current.Servers.FirstOrDefault(s => s.Id == id) ?? throw new FileNotFoundException("Server disconnected.");

    internal DriveLocation[] Locations(Guid drive, bool includePending = false)
    {
        var sites = Current.Servers.Where(s => s.Drive == drive && (includePending || s.Name != null)).ToArray();
        var rows = sites.Select(s => new DriveLocation(s, s.Name == null ? s.Location : s.Folder)).ToList();
        foreach (var site in sites)
            foreach (var device in Catalogs.GetValueOrDefault(site.Id)?.PublishedRoots ?? [])
                rows.Add(new(site, device.FolderName, device));

        var repeats = rows.GroupBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (repeats.Count == 0) return rows.ToArray();
        var labels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        return rows.Select(row =>
        {
            var name = row.Device != null && repeats.Contains(row.Name) ? $"{row.Name} (via {row.Site.Folder})" : row.Name;
            var unique = name;
            for (int i = 2; !labels.Add(unique); i++) unique = $"{name} ({i})";
            return row with { Name = unique };
        }).ToArray();
    }

    internal async Task DiscoverLocations(Guid drive, CancellationToken token)
    {
        // DocumentsUI can start the provider without ever opening the app.
        // Coalesce discovery with the app and print service on each connection.
        var sites = Current.Servers.Where(s => s.Drive == drive &&
            (Catalogs.GetValueOrDefault(s.Id) is not { } c || Environment.TickCount64 - c.CheckedAt >= 10_000));
        await Parallel.ForEachAsync(sites, new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = token },
            async (site, ct) => await RefreshAsync(site.Id, ct));
    }
    internal (int Build, IRemoteConnection Rpc)[] UpdateSources()
    {
        lock (gate)
            return connections.Values.Where(c => c.AndroidUpdateBuild > 0 &&
                Catalogs.GetValueOrDefault(c.Id) is { Failure: null })
                .Select(c => (c.AndroidUpdateBuild, (IRemoteConnection)c.Rpc)).ToArray();
    }

    public ClientSettings For(Guid id)
    {
        lock (gate)
        {
            _ = Find(id);
            if (!connections.TryGetValue(id, out var connection)) connections.Add(id, connection = new(this, id));
            return connection;
        }
    }

    public Guid Connect(Guid drive, WadUri link)
    {
        var id = Guid.NewGuid();
        Change(p =>
        {
            if (!p.Drives.Any(d => d.Id == drive)) throw new ArgumentException("Select a drive.");
            var address = new FederationAddress(link.Host, link.Port);
            address.Validate();
            if (p.Servers.Any(s => s.Parent == null && s.Addresses.Any(a => a.Port == link.Port &&
                a.Host.Equals(link.Host, StringComparison.OrdinalIgnoreCase)) && s.Pin != link.TrustedServerId))
                throw new ServerIdentityMismatchException();
            var known = p.Servers.FirstOrDefault(s => s.Drive == drive && s.Pin == link.TrustedServerId);
            if (known != null) id = known.Id;
            if (known == null && p.Servers.Length >= 64) throw new ArgumentException("Remove a server before adding another one.");
            var site = new Site(id, drive, link.TrustedServerId, known?.Name, [address], Invite: link.InviteCode ?? known?.Invite);
            return p with { Servers = [..p.Servers.Where(s => s.Id != id), site] };
        });
        return id;
    }

    public void Disconnect(Guid id) => Change(p =>
    {
        var removed = p.Servers.Single(s => s.Id == id);
        return p with
        {
            Servers = p.Servers.Where(s => s.Id != id).ToArray(),
            Hosted = p.Hosted.Where(h => h.Site != id).ToArray(),
            TrustedSenders = p.Servers.Any(s => s.Id != id && s.Pin == removed.Pin) ? p.TrustedSenders :
                p.TrustedSenders.Where(t => t.Server != removed.Pin).ToArray(),
            Networks = p.Networks.Where(n => n.Site != id).ToArray(),
            Listeners = p.Listeners.Where(n => n.Site != id).ToArray(),
            Hidden = removed.Parent == null ? p.Hidden.Where(h => !h.StartsWith(id.ToString("N"), StringComparison.Ordinal)).ToArray()
                : [..p.Hidden, $"{removed.Parent:N}/{removed.Pin}"]
        };
    });

    private void Adopt(ClientSettings source, FederatedServer[] children)
    {
        if (children.Length > 128) return;
        Change(p =>
        {
            if (connections.GetValueOrDefault(source.Id) != source ||
                p.Servers.FirstOrDefault(s => s.Id == source.Id) is not { Parent: null } parent) return p;
            var all = p.Servers.ToList();
            var changed = false;
            foreach (var child in children)
            {
                if (child == null || child.Id == parent.Pin || child.Addresses is not { Length: <= 2 } ||
                    child.Addresses.Length == 0 && !child.Relay || p.Hidden.Contains($"{parent.Id:N}/{child.Id}")) continue;
                ServerIdentityNaming.ValidateId(child.Id);
                ServerIdentityNaming.ValidateName(child.Name);
                foreach (var a in child.Addresses) { ArgumentNullException.ThrowIfNull(a); a.Validate(); }
                var old = all.Find(s => s.Drive == parent.Drive && s.Pin == child.Id);
                if (old != null)
                {
                    if (old.Parent != parent.Id || old.Relay == child.Relay && old.Addresses.SequenceEqual(child.Addresses)) continue;
                    all.Remove(old);
                }
                if (all.Count == 64) break;
                all.Add(new(old?.Id ?? Guid.NewGuid(), parent.Drive, child.Id, old?.Name, child.Addresses, parent.Id, child.Relay));
                changed = true;
            }
            return changed ? p with { Servers = all.ToArray() } : p;
        });
    }

    public async Task RefreshAsync(CancellationToken token, Action? progress = null)
    {
        for (int pass = 0; pass < 2; pass++)
        {
            var sites = Current.Servers.Where(s => (s.Parent == null) == (pass == 0));
            await Parallel.ForEachAsync(sites, new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = token },
                async (s, ct) =>
                {
                    await RefreshAsync(s.Id, ct);
                    progress?.Invoke();
                });
        }
        Checkpoint();
    }

    public async Task RefreshAsync(Guid id, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        ClientSettings client;
        lock (gate)
        {
            if (!Current.Servers.Any(s => s.Id == id)) return;
            client = For(id);
        }
        // The print service and the dashboard can discover the same server at
        // once. Share the result, while keeping cancellation local to each caller.
        var previous = Catalogs.GetValueOrDefault(id);
        await client.Discovery.WaitAsync(token);
        try
        {
            if (!client.IsVerificationCurrent || !ReferenceEquals(previous, Catalogs.GetValueOrDefault(id))) return;
            var start = Stopwatch.GetTimestamp();
            var result = (await client.Rpc.CallAsync(new() { Operation = "ListNetworkServices",
                RasterPrintVersion = PrinterProtocol.Version, VpnVersion = VpnDhcp.Version }, token: token)).Response;
            token.ThrowIfCancellationRequested();
            var elapsed = (long)Stopwatch.GetElapsedTime(start).TotalMilliseconds;
            var printers = result.RasterPrintVersion == PrinterProtocol.Version
                ? result.Printers?.Where(x => x.HasValidResolutions()).ToArray() : null;
            if (result.Children is { Length: > 0 } children) Adopt(client, children);
            var roots = result.PublishedRoots ?? [];
            if (roots.Length > 1024 || roots.Any(r => r == null || r.Fingerprint == client.TrustedServerId ||
                !PeerProtocol.ValidName(r.FolderName)) ||
                roots.Select(r => r.Fingerprint).Distinct(StringComparer.Ordinal).Count() != roots.Length)
                throw new InvalidDataException("Invalid published file locations.");
            Publish(new(result.NetworkServices ?? [], printers ?? [],
                result.VpnVersion == VpnDhcp.Version ? result.Vpns ?? [] : [], client.Route, elapsed) { PublishedRoots = roots });
        }
        catch (Exception ex)
        {
            token.ThrowIfCancellationRequested();
            Publish(new([], [], [], "", 0, Describe(ex)));
        }
        finally { client.Discovery.Release(); }

        void Publish(Catalog catalog)
        {
            lock (gate)
            {
                if (connections.GetValueOrDefault(id) != client) return;
                Catalogs[id] = catalog;
            }
            if (!(previous?.PublishedRoots ?? []).SequenceEqual(catalog.PublishedRoots)) Changed?.Invoke();
        }
    }

    public static string Describe(Exception e) => e switch
    {
        ServerIdentityMismatchException => "Server fingerprint mismatch. Connection refused.",
        CryptographicException => "Authentication failed. Verify the server fingerprint.",
        RemoteException r => r.Code switch
        {
            "InviteRequired" => "Invite only. Paste a valid invitation.",
            "InvalidInvite" => "This invitation is invalid or has expired.",
            "DeviceBlocked" or "DeviceRejected" => "This device is blocked.",
            "PendingApproval" => "Awaiting approval",
            "Disconnected" or "Timeout" => "Server unreachable",
            "RelayUnavailable" => "No direct or relayed connection is available.",
            "AccessDenied" => "You don’t have permission for this action.",
            "NotFound" or "PathNotFound" => "The file or folder could not be found.",
            "AlreadyExists" => "A file or folder with this name already exists.",
            "SharingViolation" => "The file is in use. Close it and try again.",
            "DropBusy" => "Too many transfers are in progress. Try again shortly.",
            "DropExpired" => "The transfer expired or was declined.",
            "ServerBusy" => "The server is busy. Try again shortly.",
            "VpnAlreadyJoined" => "Waiting for the previous VPN connection to close.",
            "VpnFull" => "No VPN addresses are available. Retrying…",
            "InvalidHandle" => "The file session ended. Reopen the file and try again.",
            "OutcomeUnknown" => "Transfer interrupted. Check the destination before retrying.",
            _ => r.Code
        },
        OperationCanceledException => "Connection timed out.",
        _ => e.Message
    };
}

public sealed class ClientSettings
{
    internal RelaySockets RelayOpenings { get; } = new();
    private readonly DirectoryClient owner;
    private readonly CancellationTokenSource stopped = new();
    internal Guid Id { get; }
    internal SemaphoreSlim Discovery { get; } = new(1, 1);
    internal RemoteConnection Rpc { get; }
    internal string Route { get; private set; } = "Direct";
    private Site Site => owner.Find(Id);
    internal CancellationToken VerificationToken => stopped.Token;
    internal bool IsVerificationCurrent => !stopped.IsCancellationRequested;
    internal string TrustedServerId => Site.Pin;
    internal string DeviceId => owner.Current.Fingerprint;
    internal string Host => Site.Addresses.FirstOrDefault()?.Host ?? "relay";
    internal int Port => Site.Addresses.FirstOrDefault()?.Port ?? 0;
    internal int RequestTimeoutSeconds => 25;
    internal ClientSettings(DirectoryClient owner, Guid id)
    {
        this.owner = owner;
        Id = id;
        Rpc = new(this, NullLogger<RemoteConnection>.Instance);
    }
    internal void Stop()
    {
        stopped.Cancel();
        // EndSession can block on a network acknowledgement. Keep it off the Android UI thread.
        if (SynchronizationContext.Current != null) _ = Task.Run(Rpc.Dispose);
        else Rpc.Dispose();
    }
    internal byte[] OpenPrivateKey() => owner.Secret(false);
    internal HybridKem OpenIdentityKem()
    {
        var seed = owner.Secret(true);
        try { return HybridKem.ImportPrivateSeed(seed); }
        finally { CryptographicOperations.ZeroMemory(seed); }
    }
    internal string? GetInviteCode() => Site.Invite;
    internal void ClearInviteCode(string? invite)
    {
        if (invite != null) owner.Change(p => p with { Servers = p.Servers.Select(s =>
            s.Id == Id && s.Invite == invite ? s with { Invite = null } : s).ToArray() });
    }
    internal volatile int AndroidUpdateBuild;
    internal void RememberServerIdentity(string? id, string? name, byte[]? ec, byte[]? kem)
    {
        if (ec == null || kem == null || Site.Pin != id || id != ServerIdentityNaming.Id(ec, kem))
            throw new ServerIdentityMismatchException();
        ServerIdentityNaming.ValidateName(name);
        if (Site.Name != name)
            owner.Change(p => p with { Servers = p.Servers.Select(s => s.Id == Id ? s with { Name = name } : s).ToArray() });
    }

    internal async Task<(TcpClient Socket, SecureTransport Transport)> AuxiliaryAsync(CancellationToken token)
    {
        var key = OpenPrivateKey();
        try
        {
            using var kem = OpenIdentityKem();
            return await OpenRoutedAsync(key, kem, token, false, null);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal async Task<(TcpClient Socket, SecureTransport Transport)> OpenRoutedAsync(byte[] key, HybridKem kem,
        CancellationToken token, bool primary, string? invite)
    {
        var site = Site;
        var name = primary ? owner.Current.Name : null;
        if (site.Parent == null)
            return await AuthenticatedClient.OpenAsync(s => AuthenticatedClient.ConnectCoreAsync(s, Host, Port, DeviceId,
                name, key, kem, token, site.Pin, invite, true), token);
        foreach (var address in site.Addresses)
        {
            bool reached = false;
            try
            {
                var direct = await AuthenticatedClient.OpenAsync(async socket =>
                {
                    using var attempt = CancellationTokenSource.CreateLinkedTokenSource(token);
                    attempt.CancelAfter(TimeSpan.FromMilliseconds(1000));
                    var ips = (await Dns.GetHostAddressesAsync(address.Host, attempt.Token)).Where(IsUnicast).ToArray();
                    if (ips.Length == 0) throw new SocketException((int)SocketError.HostUnreachable);
                    await socket.ConnectAsync(ips, address.Port, attempt.Token);
                    reached = true;
                    return await AuthenticatedClient.ConnectCoreAsync(socket, address.Host, address.Port, DeviceId,
                        name, key, kem, token, site.Pin, null, true, socket.GetStream());
                }, token);
                if (primary) Route = "Direct";
                return direct;
            }
            catch (Exception e) when (!reached && !token.IsCancellationRequested && e is SocketException or OperationCanceledException) { }
        }
        if (!site.Relay || owner.Current.Servers.FirstOrDefault(s => s.Id == site.Parent && s.Parent == null) is not { } parent)
            throw new RemoteException("RelayUnavailable");
        var a = parent.Addresses[0];
        var tunnel = await AuthenticatedClient.OpenAsync(s => FederationStream.ConnectAsync(s, a.Host, a.Port,
            parent.Pin, site.Pin, DeviceId, name, key, kem, token), token);
        if (primary) Route = "Relayed";
        return tunnel;
    }

    private static bool IsUnicast(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.IPv6Any) || ip.IsIPv6LinkLocal || ip.IsIPv6Multicast) return false;
        if (ip.AddressFamily == AddressFamily.InterNetworkV6) return true;
        var bytes = ip.GetAddressBytes();
        return bytes[0] is > 0 and < 224 && !(bytes[0] == 169 && bytes[1] == 254);
    }
}
