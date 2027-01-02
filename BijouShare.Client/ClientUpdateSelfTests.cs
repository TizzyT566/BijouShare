using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BijouShare.Shared;
using Microsoft.Win32;

namespace BijouShare.Client;

internal static class ClientUpdateSelfTests
{
    private sealed class Source(byte[] package) : IRemoteConnection
    {
        public RemoteReply Call(RpcRequest request, long? expectedGeneration = null)
        {
            request.Validate();
            if (request.Update != (ClientRelease.InstalledTarget, true)) throw new Exception("Wrong update operation.");
            return new(new RpcResponse { Data = package.AsSpan((int)request.Offset, request.Count).ToArray() }, 1);
        }
        public Task<RemoteReply> CallAsync(RpcRequest request, long? expectedGeneration = null, CancellationToken token = default) =>
            Task.FromResult(Call(request));
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        var sample = new ClientReleaseFixture();
#if BIJOU_WIN10
        var (metadata, package, otherManifest, otherPackage) = (sample.Win10Manifest, sample.Win10Package, sample.Manifest, sample.Package);
#else
        var (metadata, package, otherManifest, otherPackage) = (sample.Manifest, sample.Package, sample.Win10Manifest, sample.Win10Package);
#endif
        var key = sample.PublicKey;
        var release = ClientRelease.Verify(metadata, key);
        check(new RpcRequest { Operation = ClientRelease.GetOperation }.Update == (ClientRelease.InstalledTarget, false),
            "The downloader requests the installed Windows edition's manifest");
        static string? Issue(UpdateTarget target, int build) => UpdatePolicy.EditionIssue(target, build, Architecture.X64);
        check(Issue(UpdateTarget.Windows10, 17762) != null && Issue(UpdateTarget.Windows10, 17763) == null &&
            Issue(UpdateTarget.Windows10, 19045) == null && Issue(UpdateTarget.Windows10, 20348) == null &&
            Issue(UpdateTarget.Windows10, 22000) != null && Issue(UpdateTarget.Windows11, 26099) != null &&
            Issue(UpdateTarget.Windows11, 26100) == null && Issue(UpdateTarget.Windows11, 26200) == null,
            "Automatic updates match installer build boundaries, including Windows Server 2022 and 2025");
        check(Issue(UpdateTarget.Windows10, 26100)?.Contains("win11", StringComparison.Ordinal) == true &&
            Issue(UpdateTarget.Windows11, 19045)?.Contains("win10", StringComparison.Ordinal) == true,
            "After a Windows edition change the updater directs users to the matching installer");
        check(UpdatePolicy.EditionIssue(UpdateTarget.Windows10, 19045, Architecture.Arm64) != null &&
            UpdatePolicy.EditionIssue(UpdateTarget.Windows11, 26100, Architecture.Arm64) != null,
            "Automatic updates refuse emulated x64 installations on ARM64");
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
            "Install now requires the exact version reviewed, even after an approval delay");
        var maximum = new Version(255, 255, 65535);
        var request = ClientUpdateService.InstallRequest(maximum);
        check(request.Length == 5 && request[0] == (byte)ClientUpdateService.Request.Install &&
            request[0] != (byte)ClientUpdateService.Request.Stage &&
            ClientUpdateService.ReadVersion(request.AsSpan(1)) == maximum &&
            ClientUpdateService.ReadVersion(ClientUpdateService.InstallRequest(release.Version).AsSpan(1)) == release.Version,
            "The service install request carries only a command and the exact reviewed release version");
        check(ClientUpdateService.ReviewInstall(true, release.Version, release.Version, true) == ClientUpdateService.InstallReply.Accepted &&
            ClientUpdateService.ReviewInstall(true, release.Version, release.Version, false) == ClientUpdateService.InstallReply.AdministratorRequired,
            "Only a sole client session can request early installation without interrupting another user");
        check(ClientUpdateService.ReviewInstall(false, release.Version, release.Version, true) == ClientUpdateService.InstallReply.Refused &&
            ClientUpdateService.ReviewInstall(true, release.Version, null, true) == ClientUpdateService.InstallReply.Refused &&
            ClientUpdateService.ReviewInstall(true, release.Version, new Version(1, 0, 0), true) == ClientUpdateService.InstallReply.Refused &&
            ClientUpdateService.ReviewInstall(true, release.Version, new Version(1, 0, 0), false) == ClientUpdateService.InstallReply.Refused,
            "The service refuses disabled, missing and changed updates before considering administrator approval");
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
            await Reject(() => Task.FromResult(ClientRelease.Verify(otherManifest, key)),
                "An authentic update for the other Windows edition is refused even under the same signing key");
            var relabeled = otherManifest.ToArray();
            metadata.AsSpan(0, 8).CopyTo(relabeled);
            await Reject(() => Task.FromResult(ClientRelease.Verify(relabeled, key)),
                "Changing the signed Windows edition invalidates the update");
            using var wrong = new MemoryStream(otherPackage);
            await Reject(() => cache.StageAsync(otherManifest, wrong, older, () => true, default),
                "The service rejects a complete update for the wrong Windows edition");
            wrong.Position = 0;
            await Reject(() => cache.StageAsync(metadata, wrong, older, () => true, default),
                "Swapping only the same-size installer cannot pass service verification");
            File.WriteAllBytes(cache.Package, otherPackage);
            File.WriteAllBytes(Path.Combine(root.FullName, ClientRelease.ManifestFile), otherManifest);
            await Reject(() => Task.FromResult(cache.Pending(older)), "Restart rejects a wrong-edition pending update");
            cache.Clear();
            await Reject(() => Task.FromResult(ClientChangelog.Parse(encoded, older, history[1].Version)),
                "The changelog must start with the signed release version");
            await Reject(() => Task.FromResult(ClientChangelog.Parse(Wire.Encode(history.Append(history[1])), older, history[0].Version)),
                "Duplicate or out-of-order changes are refused");
            await Reject(() => Task.FromResult(ClientChangelog.Parse(new byte[256 * 1024 + 1], older, release.Version)),
                "The client bounds release notes before decoding");
            altered[13] ^= 1;
            await Reject(() => Task.FromResult(ClientRelease.Verify(altered, key)), "Version tampering invalidates the signature");
            var foreign = new ClientReleaseFixture().PublicKey;
            await Reject(() => Task.FromResult(ClientRelease.Verify(metadata, foreign)),
                "A connected server cannot substitute its own update key");
            using var wire = new MemoryStream();
            await ClientUpdates.CopyAsync(new Source(package), release, wire, _ => { }, default);
            check(wire.ToArray().SequenceEqual(package), "The worker verifies all update blocks including the final short block");
            await Reject(() => cache.StageAsync(metadata, wire, release.Version, () => true, default), "No same-version replacement");
            await Reject(() => cache.StageAsync(metadata, wire, new Version(255, 255, 65535), () => true, default), "No update downgrade");
            await Reject(() => cache.StageAsync(metadata, wire, older, () => false, default), "Disabled updates refuse staging");
            wire.Position = 4;
            await Reject(() => cache.StageAsync(metadata, wire, older, () => true, default), "An incomplete transfer never becomes installable");
            wire.Position = 0;
            await cache.StageAsync(metadata, wire, older, () => true, default);
            check(cache.Pending(older)?.Version == release.Version && cache.Pending(release.Version) == null,
                "A verified package survives restart and expires on successful install");
            package[17] ^= 1;
            await Reject(() => ClientUpdates.CopyAsync(new Source(package), release, Stream.Null, _ => { }, default),
                "The worker rejects modified package bytes");
            using var changed = new MemoryStream(package);
            await Reject(() => cache.StageAsync(metadata, changed, older, () => true, default),
                "Independent service verification rejects a modified package");
            check(cache.Pending(older) != null, "A failed transfer preserves a staged update");
            File.WriteAllBytes(cache.Package, package);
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
