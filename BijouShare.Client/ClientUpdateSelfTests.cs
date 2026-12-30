using System.Security.Cryptography;
using BijouShare.Shared;
using Microsoft.Win32;

namespace BijouShare.Client;

internal static class ClientUpdateSelfTests
{
    private sealed class Source(byte[] package) : IRemoteConnection
    {
        public RemoteReply Call(RpcRequest request, long? expectedGeneration = null) =>
            new(new RpcResponse { Data = package.AsSpan((int)request.Offset, request.Count).ToArray() }, 1);
        public Task<RemoteReply> CallAsync(RpcRequest request, long? expectedGeneration = null, CancellationToken token = default) =>
            Task.FromResult(Call(request));
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        var sample = new ClientReleaseFixture();
        var metadata = sample.Manifest;
        var key = sample.PublicKey;
        var release = ClientRelease.Verify(metadata, key);
        var testKey = @"Software\BijouShare-BootTest-" + Guid.NewGuid().ToString("N");
        using (var test = Registry.CurrentUser.CreateSubKey(testKey, true, RegistryOptions.Volatile))
        {
            try
            {
                check(UpdatePolicy.BeginBoot(test) && !UpdatePolicy.BeginBoot(test),
                    "A service restart in the same Windows boot does not trigger automatic installation");
                test.DeleteSubKey("Boot");
                check(UpdatePolicy.BeginBoot(test), "Losing the volatile marker at Windows restart admits a new attempt");
            }
            finally { test.DeleteSubKey("Boot", false); }
        }
        Registry.CurrentUser.DeleteSubKey(testKey);
        var current = release.Version.ToString();
        check(UpdatePolicy.ValidAction("install", current, release.Version) &&
            !UpdatePolicy.ValidAction("install", null, release.Version) &&
            !UpdatePolicy.ValidAction("install", "1.0.0", release.Version) &&
            !UpdatePolicy.ValidAction("install", current, null) &&
            !UpdatePolicy.ValidAction("enable", current, release.Version) &&
            UpdatePolicy.ValidAction("disable", null, release.Version),
            "Install now requires the exact version reviewed, even after an elevation delay");
        var history = new ClientChangelog[]
        {
            new(new Version(4, 0, 0), [new("New", "The newest changes.")]),
            new(new Version(3, 10, 0), [new("Earlier", "Skipped a release.")]),
            new(new Version(3, 9, 0), [new("Old", "Already installed.")])
        };
        var encoded = Wire.Encode(history);
        var changes = ClientChangelog.Parse(encoded, history[2].Version, history[0].Version);
        check(changes.Length == 2 && changes[0].Version == history[0].Version &&
            changes[1].Changes[0] == history[1].Changes[0] &&
            ClientChangelog.Parse(encoded, history[0].Version, history[0].Version).Length == 0,
            "The changelog includes skipped releases in order and omits changes already installed");
        check(ClientUpdateService.ShouldInstall(true, true, null, release.Version) &&
            !ClientUpdateService.ShouldInstall(true, false, null, release.Version) &&
            ClientUpdateService.ShouldInstall(true, false, current, release.Version) &&
            !ClientUpdateService.ShouldInstall(true, false, "0.0.1", release.Version) &&
            !ClientUpdateService.ShouldInstall(false, true, current, release.Version),
            "Only a new boot or explicit approval of this pending version can install while updates are enabled");
        var older = new Version(1, 0, 0);
        var root = Directory.CreateTempSubdirectory("BijouShare-update-test-");
        try
        {
            var cache = new ClientUpdateCache(root.FullName, key);
            cache.Prepare();
            async Task Reject(Func<Task> test, string reason)
            {
                try { await test(); throw new Exception("Accepted invalid release."); }
                catch (Exception e) when (e is CryptographicException or InvalidDataException or EndOfStreamException)
                { check(true, reason); }
            }
            var altered = metadata.ToArray();
            await Reject(() => Task.FromResult(ClientChangelog.Parse(encoded, older, history[1].Version)),
                "The changelog must start with the signed release version");
            await Reject(() => Task.FromResult(ClientChangelog.Parse(Wire.Encode(history.Append(history[1])), older, history[0].Version)),
                "Duplicate or out-of-order changes are refused");
            await Reject(() => Task.FromResult(ClientChangelog.Parse(new byte[256 * 1024 + 1], older, release.Version)),
                "The client bounds release notes before decoding");
            altered[13] ^= 1;
            await Reject(() => Task.FromResult(ClientRelease.Verify(altered, key)), "Version tampering invalidates the signature");
            using var foreign = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
            await Reject(() => Task.FromResult(ClientRelease.Verify(metadata, foreign.ExportMLDsaPublicKey())),
                "A connected server cannot substitute its own update key");
            using var wire = new MemoryStream();
            await ClientUpdates.CopyAsync(new Source(sample.Package), release, wire, _ => { }, default);
            check(wire.ToArray().SequenceEqual(sample.Package), "The worker verifies all update blocks including the final short block");
            await Reject(() => cache.StageAsync(metadata, wire, release.Version, () => true, default), "No same-version replacement");
            await Reject(() => cache.StageAsync(metadata, wire, new Version(255, 255, 65535), () => true, default), "No update downgrade");
            await Reject(() => cache.StageAsync(metadata, wire, older, () => false, default), "Disabled updates refuse staging");
            wire.Position = 4;
            await Reject(() => cache.StageAsync(metadata, wire, older, () => true, default), "An incomplete transfer never becomes installable");
            wire.Position = 0;
            await cache.StageAsync(metadata, wire, older, () => true, default);
            check(cache.Pending(older)?.Version == release.Version && cache.Pending(release.Version) == null,
                "A verified package survives restart and expires on successful install");
            sample.Package[17] ^= 1;
            await Reject(() => ClientUpdates.CopyAsync(new Source(sample.Package), release, Stream.Null, _ => { }, default),
                "The worker rejects modified package bytes");
            using var changed = new MemoryStream(sample.Package);
            await Reject(() => cache.StageAsync(metadata, changed, older, () => true, default),
                "Independent service verification rejects a modified package");
            check(cache.Pending(older) != null, "A failed transfer preserves a staged update");
            File.WriteAllBytes(cache.Package, sample.Package);
            await Reject(() => Task.FromResult(cache.ReadChangelog(older, release.Version)),
                "The client verifies the staged package before it can read its release notes");
            await Reject(() => Task.FromResult(cache.Pending(older)), "The service detects corruption after staging");
            var plan = ClientUpdateService.InstallCommand(cache.Package);
            check(plan.FileName == Path.Combine(Environment.SystemDirectory, "msiexec.exe") &&
                !plan.UseShellExecute && plan.ArgumentList.SequenceEqual(["/i", cache.Package, "/quiet", "/norestart"]),
                "The updater uses a fixed silent MSI command and never forces a system restart");
        }
        finally { root.Delete(true); }
    }
}
