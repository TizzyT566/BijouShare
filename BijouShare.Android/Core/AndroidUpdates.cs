using System.IO.Compression;
using BijouShare.Shared;

namespace BijouShare.Client;

internal sealed record AndroidChanges(string Version, string[] Changes);
internal sealed record AndroidOffer(AndroidRelease Release, byte[] Manifest)
{
    public bool Matches(AndroidOffer other) => Release.Build == other.Release.Build &&
        Release.Version == other.Release.Version && Release.Size == other.Release.Size &&
        Release.Digest.AsSpan().SequenceEqual(other.Release.Digest);
}

internal sealed record UpdateStatus(AndroidOffer? Offer = null, AndroidChanges[]? Notes = null,
    bool Downloading = false, string? Error = null)
{
    public bool Ready => Notes != null;
}

// App-private, fixed filenames only. A signed manifest identifies even a partial
// download. No server can supply a URL, a signing key or installation arguments.
internal sealed class AndroidUpdates(string directory, byte[] publisher, Version current, long build,
    Action<string, string, int> validateArchive)
{
    private readonly string package = Path.Combine(directory, "update.apk");
    private readonly string metadata = Path.Combine(directory, "update.sig");
    private readonly SemaphoreSlim gate = new(1, 1);
    private volatile UpdateStatus status = new();
    private bool restored;
    private int received;
    public int Received => Volatile.Read(ref received);
    public UpdateStatus Status => status;
    public event Action? Changed;

    private void Report(UpdateStatus next)
    {
        status = next;
        Changed?.Invoke();
    }

    private AndroidOffer Verify(byte[] manifest)
    {
        var release = AndroidRelease.Verify(manifest, publisher);
        if (release.Build <= build || release.Version < current)
            throw new InvalidDataException("Obsolete Android release.");
        return new(release, manifest);
    }

    private void Clear()
    {
        File.Delete(package);
        File.Delete(metadata);
        Volatile.Write(ref received, 0);
    }

    private AndroidOffer ReadManifest()
    {
        using var input = File.OpenRead(metadata);
        if (input.Length != AndroidRelease.ManifestSize) throw new InvalidDataException();
        var manifest = new byte[AndroidRelease.ManifestSize];
        input.ReadExactly(manifest);
        return Verify(manifest);
    }

    private static byte[] Asset(ZipArchive apk, string name, int limit)
    {
        var entry = apk.GetEntry("assets/" + name);
        if (entry == null || entry.Length <= 0 || entry.Length > limit) throw new InvalidDataException();
        using var input = entry.Open();
        var data = new byte[(int)entry.Length];
        input.ReadExactly(data);
        if (input.ReadByte() != -1) throw new InvalidDataException();
        return data;
    }

    private UpdateStatus Inspect(AndroidOffer offer)
    {
        var release = offer.Release;
        using var input = File.OpenRead(package);
        if (!release.Matches(input)) throw new InvalidDataException("Incorrect APK digest.");
        validateArchive(package, release.Version.ToString(), release.Build);
        using var apk = new ZipArchive(input, ZipArchiveMode.Read);
        if (!Asset(apk, "ClientUpdate.pub", publisher.Length).AsSpan().SequenceEqual(publisher))
            throw new InvalidDataException("The APK changes the release key.");
        var entries = Wire.Decode<AndroidChanges[]>(Asset(apk, "AndroidChangelog.json", 128 * 1024));
        if (entries.Length == 0 || entries[0].Version != release.Version.ToString())
            throw new InvalidDataException("Missing Android release notes.");
        var notes = new List<AndroidChanges>();
        Version? previous = null;
        foreach (var entry in entries)
        {
            if (!Version.TryParse(entry.Version, out var version) || version.Build < 0 || version.Revision >= 0 ||
                previous != null && version >= previous || entry.Changes is not { Length: > 0 } ||
                entry.Changes.Any(string.IsNullOrWhiteSpace)) throw new InvalidDataException();
            if (notes.Count > 0 && version <= current) break;
            notes.Add(entry);
            previous = version;
        }
        return new(offer, [..notes]);
    }

    private void Restore()
    {
        if (restored) return;
        Directory.CreateDirectory(directory);
        if (File.Exists(metadata))
        {
            try
            {
                var offer = ReadManifest();
                long length = File.Exists(package) ? new FileInfo(package).Length : 0;
                if (length > offer.Release.Size) throw new InvalidDataException();
                Volatile.Write(ref received, (int)length);
                Report(length == offer.Release.Size ? Inspect(offer) : new(offer));
                restored = true;
                return;
            }
            catch (Exception) { /* An installed, stale or damaged package must never be offered. */ }
        }
        Clear();
        restored = true;
    }

    // Called off the UI thread. The gate serializes checks, file replacement and
    // the final handoff to the system installer, including across activity restarts.
    public async Task CheckAsync(IEnumerable<(int Build, IRemoteConnection Rpc)> sources, Func<bool> enabled,
        AndroidOffer? requested = null)
    {
        await gate.WaitAsync();
        try
        {
            Restore();
            var initial = status;
            if (requested != null && (initial.Offer == null || !requested.Matches(initial.Offer))) return;
            bool CanDownload() => requested != null || enabled();
            var best = initial.Offer;
            var mirrors = new List<IRemoteConnection>();
            bool rejected = false;
            foreach (var source in sources.OrderByDescending(s => s.Build))
            {
                if (source.Build <= build || source.Build < best?.Release.Build ||
                    source.Build == best?.Release.Build && (initial.Ready && best == initial.Offer || !CanDownload())) continue;
                try
                {
                    var response = await source.Rpc.CallAsync(new() { Operation = "GetAndroidUpdate" });
                    var candidate = Verify(response.Response.Data ?? []);
                    if (candidate.Release.Build != source.Build) throw new InvalidDataException();
                    if (best == null || candidate.Release.Build > best.Release.Build && candidate.Release.Version >= best.Release.Version)
                    {
                        best = candidate;
                        mirrors.Clear();
                    }
                    if (candidate.Matches(best)) mirrors.Add(source.Rpc);
                }
                catch (Exception) { rejected = true; }
            }
            if (mirrors.Count == 0 || best == null)
            {
                if (!initial.Ready && (requested != null || rejected))
                    Report(initial with { Error = rejected ? "Couldn’t verify a server’s update. Refresh to try again."
                        : "Reconnect to a server offering this version, then try again." });
                return;
            }
            if (initial.Offer == null || !best.Matches(initial.Offer))
            {
                Clear();
                File.WriteAllBytes(metadata + ".tmp", best.Manifest);
                File.Move(metadata + ".tmp", metadata, true);
                Report(new(best));
                // A manual request is only consent to download that exact release.
                if (requested != null && !best.Matches(requested)) return;
            }
            if (!CanDownload()) return;
            Report(new(best, Downloading: true));
            foreach (var rpc in mirrors)
            {
                try
                {
                    if (!await DownloadAsync(best.Release, rpc, CanDownload)) { Report(new(best)); return; }
                    try { Report(Inspect(best)); return; }
                    catch (Exception)
                    {
                        File.Delete(package);
                        Volatile.Write(ref received, 0);
                        if (rpc == mirrors[^1])
                        {
                            Report(new(best, Error: "The Android package failed verification. The download was discarded."));
                            return;
                        }
                    }
                }
                catch (Exception) { /* Keep partial bytes for another authenticated connection. */ }
            }
            Report(new(best, Error: "Download interrupted. Check your connection and available space, then retry."));
        }
        catch (Exception)
        {
            restored = false;
            Report(new(Error: "Couldn’t prepare the update. Check available storage and refresh."));
        }
        finally { gate.Release(); }
    }

    private async Task<bool> DownloadAsync(AndroidRelease release, IRemoteConnection rpc, Func<bool> enabled)
    {
        using var output = new FileStream(package, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None);
        output.Position = output.Length;
        while (output.Position < release.Size)
        {
            if (!enabled()) return false;
            int amount = Math.Min(Wire.MaxChunk, release.Size - (int)output.Position);
            var reply = await rpc.CallAsync(new() { Operation = "ReadAndroidUpdate", Offset = output.Position, Count = amount });
            if (reply.Response.Data is not { } bytes || bytes.Length != amount) throw new InvalidDataException();
            output.Write(bytes);
            Volatile.Write(ref received, (int)output.Position);
        }
        output.Flush(true);
        return true;
    }

    public async Task InstallAsync(AndroidOffer reviewed, Func<string, Task> install)
    {
        if (!await gate.WaitAsync(0)) throw new InvalidOperationException("An update check is in progress. Try again shortly.");
        try
        {
            if (!status.Ready || status.Offer == null || !reviewed.Matches(status.Offer))
                throw new InvalidOperationException("The available update changed. Review the new version before installing.");
            try
            {
                await Task.Run(() =>
                {
                    var staged = ReadManifest();
                    using var input = File.OpenRead(package);
                    if (!reviewed.Matches(staged) || !staged.Release.Matches(input)) throw new InvalidDataException();
                });
            }
            catch (Exception)
            {
                restored = false;
                Report(new(Error: "The saved update failed verification. Refresh to download a new copy."));
                throw new InvalidDataException("The saved update failed verification.");
            }
            await install(package);
        }
        finally { gate.Release(); }
    }
}
