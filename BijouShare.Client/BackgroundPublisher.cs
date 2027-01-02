using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using BijouShare.Shared;

namespace BijouShare.Client;

public sealed partial class ClientSettings
{
    // Batch logons cannot unlock the desktop DPAPI key ring. Seal a second
    // envelope only while publishing, under both machine DPAPI and the
    // service-provisioned 256-bit secret readable by this account alone.
    private sealed record PublisherEnvelope(byte[] Ec, byte[] Kem, byte[] KeyTag);
    [JsonInclude, JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    private PublisherEnvelope? PublisherKeys { get; set; }
    private byte[]? publisherEntropy;

    private byte[] OpenSecret(byte[] userBlob, byte[]? publisherBlob) =>
        (parent ?? this).publisherEntropy is { } entropy
            ? ProtectedData.Unprotect(publisherBlob ?? throw new CryptographicException("Publisher unavailable."),
                entropy, DataProtectionScope.LocalMachine)
            : UserSecrets.Unprotect(userBlob);

    internal void PreparePublishing(byte[] entropy)
    {
        if (entropy.Length != 32) throw new CryptographicException();
        lock (persistenceGate)
        {
            if (Sharing.Publications.Length == 0 || SettingsPath == null || !SetupComplete || publisherEntropy != null) return;
            byte[] tag = SHA3_256.HashData(entropy);
            if (PublisherKeys != null && CryptographicOperations.FixedTimeEquals(PublisherKeys.KeyTag, tag)) return;
            byte[] Seal(byte[] value)
            {
                try { return ProtectedData.Protect(value, entropy, DataProtectionScope.LocalMachine); }
                finally { CryptographicOperations.ZeroMemory(value); }
            }
            var old = PublisherKeys;
            PublisherKeys = new(Seal(OpenPrivateKey()), Seal(UserSecrets.Unprotect(ProtectedMlKemPrivateSeed)), tag);
            try { Save(SettingsPath); }
            catch { PublisherKeys = old; throw; }
        }
    }

    internal static ClientSettings? LoadPublications(string path, byte[] entropy)
    {
        // Read the live atomically committed file, never a stale copy of the
        // publication list. Don't attach a settings path or write from session 0.
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        RequireCurrentFormat(input);
        input.Position = 0;
        var profile = JsonSerializer.Deserialize<ClientSettings>(input, Wire.Json);
        if (profile is not { SetupComplete: true, PublisherKeys: not null } ||
            profile.Sharing.Publications.Length == 0) return null;
        if (entropy.Length != 32 || !CryptographicOperations.FixedTimeEquals(SHA3_256.HashData(entropy), profile.PublisherKeys.KeyTag))
            throw new CryptographicException("The background key was retired.");
        profile.publisherEntropy = entropy;
        profile.Validate();
        return profile;
    }
}

// The installed desktop worker provisions the account. The service never
// opens user-controlled files, access tokens, network endpoints or printers.
internal sealed class BackgroundPublisher(ClientSettings settings, ILogger logger)
{
    private static readonly string Home = UserProfileStorage.ProfileDirectory;
    private static string Ready => Path.Combine(Home, "publisher.live");
    private static string Report => Path.Combine(Home, "publisher.json");
    private readonly bool installed = MountAliasPipe.IsInstalledClient &&
        string.Equals(settings.SettingsPath, Path.Combine(Home, "client.json"), StringComparison.OrdinalIgnoreCase);
    private volatile Dictionary<string, PublicationReport>? reports;
    private bool? provisioned, requested;
    private long nextAttempt, startingUntil;
    private Task? change;
    internal IReadOnlyDictionary<string, PublicationReport>? Reports => reports;
    internal bool Starting => installed && Environment.TickCount64 < Volatile.Read(ref startingUntil);

    internal void Refresh(bool wanted, CancellationToken token)
    {
        if (!installed) return;
        reports = wanted ? ReadStatus() : null;
        if (reports != null || !wanted) Volatile.Write(ref startingUntil, 0);
        if (change is { IsCompleted: false }) return;
        if (wanted != requested)
        {
            requested = wanted;
            provisioned = null;
            nextAttempt = 0;
            if (wanted && reports == null) Volatile.Write(ref startingUntil, Environment.TickCount64 + 20_000);
        }
        if (provisioned == wanted && (!wanted || reports != null)) return;
        if (Environment.TickCount64 < nextAttempt) return;
        nextAttempt = Environment.TickCount64 + 30_000;
        change = Task.Run(async () =>
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                if (!wanted)
                {
                    var old = PublicationBroker.GetEntropy(identity.User!);
                    if (old == null) { provisioned = false; return; }
                    CryptographicOperations.ZeroMemory(old);
                }
                if (!await PublicationBroker.SetEnabledAsync(wanted, token)) return;
                if (wanted)
                {
                    var entropy = PublicationBroker.GetEntropy(identity.User!) ?? throw new CryptographicException();
                    try { settings.PreparePublishing(entropy); }
                    finally { CryptographicOperations.ZeroMemory(entropy); }
                }
                provisioned = wanted;
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                logger.LogDebug("Background sharing configuration failed ({Reason})", e.GetType().Name);
            }
        }, token);
    }

    private static Dictionary<string, PublicationReport>? ReadStatus()
    {
        try
        {
            using var probe = OpenLease(Ready);
            if (probe != null) return null;
            using var stream = new FileStream(Report, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            if (stream.Length > 64 * 1024) return null;
            return JsonSerializer.Deserialize<Dictionary<string, PublicationReport>>(stream, Wire.Json);
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException) { return null; }
    }

    // Exclusive writer, shared readers. No PID reuse, cross-user named
    // objects or stale flags when Windows terminates a process abruptly.
    private static FileStream? OpenLease(string path)
    {
        try { return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read); }
        catch (IOException ex) when ((ex.HResult & 0xffff) == 32) { return null; }
    }

    internal static FileStream? Claim(string serverId) =>
        OpenLease(Path.Combine(Home, $"publication-{serverId}.lock"));

    // A drive label, display name, invite or hidden child does not change a
    // publisher connection. Keep outstanding remote handles alive on those edits.
    internal static string RouteKey(ClientSettings profile, ServerEndpoint endpoint)
    {
        var relay = endpoint.ParentId == null ? null : profile.ServerSnapshot(endpoint.MountPoint ?? profile.MountPoint)
            .FirstOrDefault(s => s.ParentId == null && s.TrustedServerId == endpoint.ParentId);
        return JsonSerializer.Serialize(new
        {
            endpoint.TrustedServerId, endpoint.Host, endpoint.Port, endpoint.ParentId,
            addresses = endpoint.Federation?.Addresses, allowRelay = endpoint.Federation?.Relay,
            relayHost = relay?.Host, relayPort = relay?.Port
        }, Wire.Json);
    }

    internal static async Task<int> RunAsync(string sid)
    {
        if (!PublicationBroker.TryVerifyPublisher(sid, out int servicePid)) return 1;
        var user = new SecurityIdentifier(sid);
        UserProfileStorage.RequireHomeDirectory(Home);
        using var root = UserProfileStorage.OpenPrivateDirectory(Home, user);
        var key = PublicationBroker.GetEntropy(user);
        if (key == null) return 1;
        try
        {
            await MonitorAsync(key, () => PublicationBroker.TryVerifyPublisher(sid, out int pid) && servicePid == pid,
                Path.Combine(Home, "client.json"), Ready, Report);
            return 0;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal static async Task MonitorAsync(byte[] key, Func<bool> alive, string path, string ready, string report)
    {
        var tasks = new Dictionary<string, (byte[] Version, CancellationTokenSource Stop, Task Worker)>();
        var status = new System.Collections.Concurrent.ConcurrentDictionary<string, PublicationReport>();
        FileStream? lease = null;
        int statusChanged = 1;
        DateTime modified = default;
        long waitingSince = Environment.TickCount64;
        async Task RemoveAsync(string id)
        {
            var old = tasks[id];
            tasks.Remove(id);
            await old.Stop.CancelAsync();
            try { await old.Worker; }
            catch (OperationCanceledException) { }
            finally
            {
                old.Stop.Dispose();
                status.TryRemove(id, out _);
                Interlocked.Exchange(ref statusChanged, 1);
            }
        }
        try
        {
            while (alive())
            {
                var stamp = File.GetLastWriteTimeUtc(path);
                if (stamp != modified || lease == null || tasks.Values.Any(t => t.Worker.IsCompleted))
                {
                    ClientSettings? profile;
                    try { profile = ClientSettings.LoadPublications(path, key); }
                    catch (CryptographicException) when (lease == null &&
                        Environment.TickCount64 - waitingSince <= 20_000)
                    {
                        // After reinstall, allow the desktop worker to replace an old envelope.
                        await Task.Delay(250);
                        continue;
                    }
                    if (profile == null)
                    {
                        // The scheduler can start before the desktop commits the envelope.
                        if (lease != null || Environment.TickCount64 - waitingSince > 20_000) break;
                        await Task.Delay(250);
                        continue;
                    }
                    modified = stamp;
                    var items = profile.SharingSnapshot().Publications;
                    var targets = profile.Servers.Where(s => s.ServerId != null && s.ServerId == s.TrustedServerId &&
                        items.Any(p => p.ServerId == s.ServerId)).GroupBy(s => s.ServerId!)
                        .ToDictionary(g => g.Key, g => g.GroupBy(s => RouteKey(profile, s)).ToArray());
                    foreach (var id in tasks.Keys.Except(targets.Keys).ToArray()) await RemoveAsync(id);
                    foreach (var (id, routes) in targets)
                    {
                        var list = items.Where(p => p.ServerId == id).ToArray();
                        byte[] version = SHA3_256.HashData(Wire.Encode(new { profile.DeviceId, list,
                            routes = routes.Select(group => group.Key).ToArray() }));
                        if (tasks.TryGetValue(id, out var old))
                        {
                            if (!old.Worker.IsCompleted && version.AsSpan().SequenceEqual(old.Version)) continue;
                            await RemoveAsync(id);
                        }
                        var stop = new CancellationTokenSource();
                        var views = routes.Select(group => profile.ForServer(group.First())).ToArray();
                        tasks.Add(id, (version, stop, Task.Run(() => LocalSharing.PublishAsync(views, list,
                            progress =>
                            {
                                if (status.TryGetValue(id, out var current) && current == progress) return;
                                status[id] = progress;
                                Interlocked.Exchange(ref statusChanged, 1);
                            }, null, stop.Token), stop.Token)));
                    }
                }
                if (Interlocked.Exchange(ref statusChanged, 0) != 0)
                    PrivateStorage.AtomicWrite(report, Wire.Encode(status));
                lease ??= OpenLease(ready) ?? throw new IOException("Publisher already active.");
                await Task.Delay(500);
            }
        }
        finally
        {
            foreach (var id in tasks.Keys.ToArray()) await RemoveAsync(id);
            lease?.Dispose();
        }
    }
}
