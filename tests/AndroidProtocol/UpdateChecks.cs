using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using BijouShare.Client;
using BijouShare.Shared;

internal static class UpdateChecks
{
    // These fixtures use a disposable Windows signing key and the real mobile verifier.
    // PackageManager and the system installation prompt are replaced by callbacks.
    private sealed class Source(byte[] manifest, byte[] apk) : IRemoteConnection
    {
        internal readonly List<long> Reads = [];
        internal bool Interrupt;
        public RemoteReply Call(RpcRequest request, long? expectedGeneration = null)
        {
            request.Validate();
            if (request.Operation == "GetAndroidUpdate") return new(new() { Data = manifest }, 1);
            if (request.Operation != "ReadAndroidUpdate") throw new InvalidOperationException();
            Reads.Add(request.Offset);
            if (Interrupt && request.Offset > 0) throw new IOException("Connection lost");
            return new(new() { Data = apk.AsSpan((int)request.Offset, request.Count).ToArray() }, 1);
        }

        public Task<RemoteReply> CallAsync(RpcRequest request, long? expectedGeneration = null, CancellationToken token = default)
            => Task.FromResult(Call(request));
    }

    private static byte[] Archive(byte[] key, string version = "1.2.0", bool multiBlock = false)
    {
        using var bytes = new MemoryStream();
        using (var zip = new ZipArchive(bytes, ZipArchiveMode.Create, leaveOpen: true))
        {
            void Entry(string name, byte[] data)
            {
                using var entry = zip.CreateEntry(name, CompressionLevel.NoCompression).Open();
                entry.Write(data);
            }
            Entry("assets/ClientUpdate.pub", key);
            Entry("assets/AndroidChangelog.json", Wire.Encode<AndroidChanges[]>([
                new(version, ["New version"]), new("1.1.0", ["Intermediate"]), new("1.0.0", ["Installed"])]));
            if (multiBlock) Entry("classes.dex", new byte[Wire.MaxChunk]);
        }
        return bytes.ToArray();
    }

    private static byte[] Sign(MLDsa signer, byte[] apk, int build = 102, string version = "1.2.0")
    {
        var manifest = new byte[AndroidRelease.ManifestSize];
        "BSAU0001"u8.CopyTo(manifest);
        var v = Version.Parse(version);
        BinaryPrimitives.WriteUInt16BigEndian(manifest.AsSpan(8), (ushort)v.Major);
        BinaryPrimitives.WriteUInt16BigEndian(manifest.AsSpan(10), (ushort)v.Minor);
        BinaryPrimitives.WriteUInt16BigEndian(manifest.AsSpan(12), (ushort)v.Build);
        BinaryPrimitives.WriteInt32BigEndian(manifest.AsSpan(14), apk.Length);
        SHA3_256.HashData(apk).CopyTo(manifest, 18);
        BinaryPrimitives.WriteInt32BigEndian(manifest.AsSpan(50), build);
        signer.SignData(manifest.AsSpan(0, AndroidRelease.HeaderSize), manifest.AsSpan(AndroidRelease.HeaderSize));
        return manifest;
    }

    internal static async Task RunAsync(string root, string exe, DirectoryClient phone, Action<bool, string> check, CancellationToken token)
    {
        var server = Path.GetDirectoryName(exe)!;
        var signature = Path.Combine(server, AndroidRelease.ManifestFile);
        if (File.Exists(signature))
        {
            var (build, rpc) = phone.UpdateSources().Single();
            var manifest = (await rpc.CallAsync(new() { Operation = "GetAndroidUpdate" }, token: token)).Response.Data!;
            var release = AndroidRelease.Verify(manifest, File.ReadAllBytes(Path.Combine(server, "ClientUpdate.pub")));
            using var apk = File.OpenRead(Path.Combine(server, AndroidRelease.PackageFile));
            var head = (await rpc.CallAsync(new() { Operation = "ReadAndroidUpdate", Count = 256 }, token: token)).Response.Data!;
            var bytes = new byte[256];
            apk.ReadExactly(bytes);
            check(release.Build == build && manifest.SequenceEqual(File.ReadAllBytes(signature)) && head.SequenceEqual(bytes),
                "Encrypted phone discovery, signed update manifest and APK bytes match the bundled Android release");
        }

        using var signer = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        using var stranger = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var key = signer.ExportMLDsaPublicKey();
        int inspections = 0;
        AndroidUpdates Open(string name, int installed = 100) => new(Path.Combine(root, name), key, new(1, 0, 0), installed,
            (_, version, code) =>
            {
                if (version != "1.2.0" || code is not (102 or 103)) throw new InvalidDataException();
                inspections++;
            });
        var small = Archive(key);
        var untrusted = new Source(Sign(stranger, small), small);
        var rollback = new Source(Sign(signer, small, 101, "0.9.0"), small);
        var wrongHint = new Source(Sign(signer, small), small);
        var refused = Open("refused");
        await refused.CheckAsync([(103, wrongHint), (102, untrusted), (101, rollback)], () => true);
        check(refused.Status is { Offer: null, Error: not null } && untrusted.Reads.Count + rollback.Reads.Count + wrongHint.Reads.Count == 0,
            "Untrusted signature, inflated build hint and version rollback are refused before downloading");

        var damaged = Open("damaged");
        var badDigest = new Source(Sign(signer, small), new byte[small.Length]);
        await damaged.CheckAsync([(102, badDigest)], () => true);
        check(inspections == 0 && damaged.Received == 0 && damaged.Status is { Ready: false, Error: not null } && badDigest.Reads.Count == 1,
            "A damaged APK is discarded before package inspection");
        foreach (var (name, invalid) in new[] { ("wrong-key", Archive(stranger.ExportMLDsaPublicKey())), ("wrong-notes", Archive(key, "1.1.0")) })
        {
            damaged = Open(name);
            var before = inspections;
            await damaged.CheckAsync([(102, new Source(Sign(signer, invalid), invalid))], () => true);
            check(inspections == before + 1 && !damaged.Status.Ready && damaged.Received == 0 && damaged.Status.Error != null,
                $"APK metadata rejected after package inspection ({name})");
        }

        var large = Archive(key, multiBlock: true);
        var source = new Source(Sign(signer, large), large) { Interrupt = true };
        var staged = Open("staged");
        await staged.CheckAsync([(102, source)], () => false);
        var offered = staged.Status.Offer ?? throw new InvalidOperationException("No Android release discovered");
        check(!staged.Status.Ready && source.Reads.Count == 0,
            "Disabling automatic downloads still discovers signed versions without fetching APK bytes");
        await staged.CheckAsync([(102, source)], () => false, offered);
        check(staged.Received == Wire.MaxChunk && !staged.Status.Ready && staged.Status.Error != null,
            "Manual download preserves a complete block after interruption");
        source.Interrupt = false;
        source.Reads.Clear();
        staged = Open("staged");
        await staged.CheckAsync([(102, source)], () => true);
        check(source.Reads is [Wire.MaxChunk] && staged.Received == large.Length && staged.Status.Ready,
            "A restarted phone resumes from the saved offset and verifies the complete APK");
        var offline = Open("staged");
        await offline.CheckAsync([], () => false);
        check(offline.Status.Notes is [{ Version: "1.2.0" }, { Version: "1.1.0" }],
            "Offline review shows only changes since the installed version");
        string? handedOff = null;
        Task Install(string path) { handedOff = path; return Task.CompletedTask; }
        await offline.InstallAsync(offered, Install);
        check(handedOff != null && File.ReadAllBytes(handedOff).SequenceEqual(large), "Offline install hands off exactly the reviewed APK");
        using (var file = File.OpenWrite(handedOff!)) file.WriteByte(0);
        handedOff = null;
        try { await offline.InstallAsync(offered, Install); }
        catch (InvalidDataException) { }
        check(handedOff == null && !offline.Status.Ready, "The final integrity check blocks a modified APK");
        var mirrors = Open("mirrors");
        await mirrors.CheckAsync([(102, new Source(Sign(signer, small), small))], () => true);
        var previous = mirrors.Status.Offer ?? throw new InvalidOperationException("No previous release");
        var newer = Sign(signer, small, 103);
        var corrupt = new Source(newer, new byte[small.Length]);
        var good = new Source(newer, small);
        await mirrors.CheckAsync([(103, corrupt), (103, good)], () => true);
        check(corrupt.Reads is [0] && good.Reads is [0] && mirrors.Status.Ready && mirrors.Status.Offer?.Release.Build == 103,
            "A newer release retries a healthy mirror even when an earlier APK was already ready");
        try { await mirrors.InstallAsync(previous, Install); }
        catch (InvalidOperationException) { }
        check(handedOff == null, "Stale consent cannot install a replacement");
        var updated = Open("mirrors", installed: 103);
        await updated.CheckAsync([], () => true);
        check(updated.Status.Offer == null && updated.Received == 0, "Installed versions are dropped at next startup");
    }
}
