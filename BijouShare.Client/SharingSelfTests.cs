using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using BijouShare.Shared;
using Microsoft.Win32;

namespace BijouShare.Client;

internal static class SharingSelfTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var root = Directory.CreateTempSubdirectory("BijouShare-publish-").FullName;
        try
        {
            var data = Directory.CreateDirectory(Path.Combine(root, "items")).FullName;
            var profile = ClientSettings.Create("Sharing tests");
            var path = Path.Join(root, "client.json");
            profile.AttachPath(path);
            const string host = "127.0.0.1";
            string server = new('a', 64), other = new('b', 64), fingerprint = new('c', 64);
            profile.AddServer(host, 47820, null, trustedServerId: server);
            var sender = new TrustedSender(server, fingerprint, "Desk");
            check(!profile.SharingSnapshot().Receiving && !profile.SharingSnapshot().Accepts(server, fingerprint),
                "Data Drop starts disabled with confirmation required");
            try { profile.ChangeSharing(o => o with { Receiving = true }); }
            catch (ArgumentException) { }
            check(!profile.SharingSnapshot().Receiving, "Cannot enable Data Drop without a destination");
            var network = LocalPublisher.Prepare(server, "Network", "Echo", host, NetworkServiceProtocol.Both, 4747);
            var share = LocalPublisher.Prepare(server, "File", "Team", data, 0, 0);
            var catalog = new PublicationReport([share.Id, network.Id], null);
            check(PublicationReport.Problem(null, share.Id) != null &&
                PublicationReport.Problem(catalog, Guid.NewGuid()) != null &&
                PublicationReport.Problem(catalog with { Error = "Retrying" }, share.Id) == "Retrying" &&
                PublicationReport.Problem(catalog, share.Id) == null,
                "Only the server's acknowledged catalog shows a published item");
            var printer = Guid.NewGuid();
            var partial = new PublicationReport([share.Id, printer], null, [printer]);
            check(PublicationReport.Problem(partial, share.Id) == null && PublicationReport.Problem(partial, printer) != null,
                "An unavailable printer does not change the status of other shared items");
            check(LocalSharing.CanTryAnotherRoute(new System.Net.Sockets.SocketException()) &&
                LocalSharing.CanTryAnotherRoute(new TimeoutException()) &&
                !LocalSharing.CanTryAnotherRoute(new ServerIdentityMismatchException()) &&
                !LocalSharing.CanTryAnotherRoute(new RemoteException("AccessDenied")) &&
                !LocalSharing.CanTryAnotherRoute(new RemoteException("DeviceBlocked")),
                "Alternate addresses are for connection failures, never identity or access failures");
            var route = new ServerEndpoint { Host = host, Port = 7443, TrustedServerId = server };
            var originalRoute = BackgroundPublisher.RouteKey(profile, route);
            route.HiddenChildren.Add(other);
            route.MountPoint = @"X:\";
            route.Name = "Changed";
            check(BackgroundPublisher.RouteKey(profile, route) == originalRoute,
                "Unrelated drive and display changes keep the publishing session open");
            route.Port++;
            check(BackgroundPublisher.RouteKey(profile, route) != originalRoute,
                "Changing the server address refreshes the publishing session");
            check(PeerProtocol.Valid(share.Describe()) && PeerProtocol.Valid(network.Describe()) &&
                !System.Text.Encoding.UTF8.GetString(Wire.Encode(share.Describe())).Contains("BijouShare-publish-"),
                "File and network descriptions carry no local path");
            profile.ChangeSharing(o => o with { Publications = [share, network], Destination = data, Receiving = true, Trusted = [sender] });
            var saved = ClientSettings.Load(path);
            var entropy = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
            check(ClientSettings.LoadPublications(path, entropy) == null,
                "A desktop profile alone cannot start unattended publishing");
            saved.PreparePublishing(entropy);
            var unattended = ClientSettings.LoadPublications(path, entropy)!;
            using (var kem = unattended.ForServer(unattended.Servers.Single()).OpenIdentityKem())
                check(unattended.SettingsPath == null && unattended.SharingSnapshot().Publications.SequenceEqual([share, network]) &&
                    unattended.DeviceId == saved.DeviceId && Convert.ToBase64String(kem.ExportPublicKey()) == saved.MlKemPublicKey,
                    "The publisher restores its owner's hybrid identity and live share list without a desktop");
            bool refused = false;
            try { _ = ClientSettings.LoadPublications(path, new byte[32]); }
            catch (System.Security.Cryptography.CryptographicException) { refused = true; }
            check(refused, "A different account's publication secret cannot unlock a copied profile");
            var user = new System.Security.Principal.SecurityIdentifier("S-1-5-21-918230-819181-172061-1234");
            string taskXml = PublicationBroker.Definition(user);
            check(PublicationBroker.Matches(taskXml, user) &&
                !PublicationBroker.Matches(taskXml.Replace("LeastPrivilege", "HighestAvailable"), user) &&
                !PublicationBroker.Matches(taskXml.Replace("S4U", "Password"), user) &&
                !PublicationBroker.Matches(taskXml.Replace("--publish-shares", "--session-worker"), user),
                "Only the account-bound, non-elevated publication task is accepted");
            var keyName = @"Software\BijouShare-PublicationTest-" + Guid.NewGuid().ToString("N");
            try
            {
                using var test = Registry.CurrentUser.CreateSubKey(keyName, true, RegistryOptions.Volatile);
                check(!PublicationBroker.HasEntropy(test) && test.ValueCount == 0,
                    "A missing publishing secret is never generated by the startup check");
                test.SetValue("Entropy", new byte[31]);
                check(!PublicationBroker.HasEntropy(test) && test.GetValue("Entropy") is byte[] { Length: 31 },
                    "Startup rejects a malformed secret without overwriting it");
                test.SetValue("Entropy", entropy);
                check(PublicationBroker.HasEntropy(test) && test.GetValue("Entropy") is byte[] bytes && bytes.SequenceEqual(entropy),
                    "A registered publisher keeps its original protection key");
            }
            finally { Registry.CurrentUser.DeleteSubKey(keyName, false); }
            var live = Path.Join(root, "test.live");
            var status = Path.Join(root, "test.json");
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            var monitor = BackgroundPublisher.MonitorAsync(entropy, () => !timeout.IsCancellationRequested, path, live, status);
            while (!File.Exists(live) && !monitor.IsCompleted) await Task.Delay(50, timeout.Token);
            check(!monitor.IsCompleted && File.Exists(status), "Publishing starts without a drive or UI and reports its state");
            var config = saved.SharingSnapshot();
            check(config.Publications.SequenceEqual([share, network]) && config.Accepts(server, fingerprint) &&
                !config.Accepts(other, fingerprint) && !config.Accepts(server, other), "Saved trust requires the correct server and device fingerprint");
            try { saved.ChangeSharing(o => o with { Publications = [share, share with { Id = Guid.NewGuid() }] }); }
            catch (ArgumentException) { }
            check(saved.SharingSnapshot() == config, "Duplicate publications roll back before saving");
            saved.RemoveServer(host, 47820);
            await monitor.WaitAsync(TimeSpan.FromSeconds(4));
            check(ClientSettings.LoadPublications(path, entropy) == null &&
                !File.ReadAllText(path).Contains("publisherKeys", StringComparison.OrdinalIgnoreCase),
                "Removing the last source stops the worker and removes supplemental key material");
            check(ClientSettings.Load(path).SharingSnapshot() is { Publications.Length: 0, Trusted.Length: 0 },
                "Removing a server withdraws its publications and its trusted receivers");

            var file = Path.Combine(data, "hello.bin");
            File.WriteAllBytes(file, [1,2,3]);
            var single = LocalPublisher.Prepare(server, "File", "Single", file, 0, 0);
            using var publisher = new LocalPublisher([share, single]);
            Task<RpcResponse> Call(RpcRequest request) => publisher.FilesAsync(share.Id, request, default);
            var list = await Call(new() { Operation = "List", Path = "" });
            check(list.Entries is [{ Name: "hello.bin", Length: 3 }], "Read-only publication lists the configured folder");
            var open = await Call(new() { Operation = "Open", Path = "hello.bin" });
            var read = new RpcRequest { Operation = "Read", Handle = open.Handle, Path = "", Count = 8, Offset = 1 };
            check(open.Handle != Guid.Empty && (await Call(read)).Data is [2,3] &&
                (await publisher.FilesAsync(single.Id, read, default)).Error == "InvalidHandle",
                "A published read stops at EOF and cannot cross shares");
            await Call(new() { Operation = "Close", Handle = open.Handle, Path = "" });
            check((await Call(read)).Error == "InvalidHandle", "A published file handle stops working after close");
            foreach (var invalid in new[] { "../client.json", "/hello.bin", "hello.bin:secret", "C:/Windows", @"a\b", "NUL" })
                check((await Call(new() { Operation = "Stat", Path = invalid })).Error == "AccessDenied",
                    "Publication rejects unsafe relative paths");
            check((await Call(new() { Operation = "Write", Path = "hello.bin" })).Error == "AccessDenied",
                "A publication never processes a remote write");
            check((await publisher.FilesAsync(single.Id, new() { Operation = "Stat", Path = "other" }, default)).Error == "AccessDenied",
                "A published file cannot be addressed as a folder");
            var name = await DropInbox.SaveAsync(data, "hello.bin", 3, async (stream, commit) =>
            {
                await stream.WriteAsync(new byte[] { 4,5,6 });
                await commit();
            }, default);
            var output = Path.Join(data, name);
            check(name == "hello (1).bin" && File.ReadAllBytes(output) is [4,5,6] && File.ReadAllBytes(file) is [1,2,3],
                "A received file cannot overwrite an existing file");
            if (new DriveInfo(data[..3]).DriveFormat == "NTFS")
                check(File.ReadAllText(output + ":Zone.Identifier").Contains("ZoneId=3"), "Data Drop marks downloaded files on NTFS");
            try { await DropInbox.SaveAsync(data, "short.bin", 3, (_, commit) => commit(), default); }
            catch (InvalidDataException) { }
            check(Directory.GetFiles(data).Length == 2, "An incomplete receive leaves no target or partial file");

            // Release all four commits together, including an empty file, to exercise
            // duplicate names from different source folders arriving concurrently.
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var ready = 0;
            var batch = Enumerable.Range(0, 4).Select(index =>
                DropInbox.SaveAsync(data, "same.txt", index, async (stream, commit) =>
                {
                    if (Interlocked.Increment(ref ready) == 4) start.TrySetResult();
                    await start.Task.WaitAsync(TimeSpan.FromSeconds(5));
                    await stream.WriteAsync(new byte[index]);
                    await commit();
                }, default)).ToArray();
            var savedNames = await Task.WhenAll(batch);
            check(savedNames.Distinct().Count() == batch.Length &&
                savedNames.Select((n,i) => new FileInfo(Path.Join(data,n)).Length == i).All(ok => ok) &&
                !Directory.EnumerateFiles(data, "*.partial").Any(),
                "Concurrent Data Drop receives preserve all identically named files including empty files");
            var peer = new DropPeer(Guid.NewGuid(), "Friends", fingerprint, "Phone");
            await CheckInboxAsync(profile, peer, server, data, check);
            var a = new DropTarget(server, "Office", peer);
            var b = new DropTarget(server, "Office", peer with { Fingerprint = other });
            check(SendToTargets.FileName(a) != SendToTargets.FileName(b) && a.Id != b.Id &&
                a.Id == new DropTarget(server, "Rename", peer with { Name = "Changed" }).Id,
                "Send To identifies devices by fingerprint rather than editable labels");
            var exe = Path.Combine(AppContext.BaseDirectory, "BijouShare.Client.exe");
            var launcher = Path.Combine(AppContext.BaseDirectory, SendToTargets.LauncherName);
            if (File.Exists(exe))
            {
                using var image = new PEReader(File.OpenRead(launcher));
                check(image.PEHeaders.PEHeader?.Subsystem == Subsystem.WindowsGui,
                    "Explorer starts Data Drop without allocating a console window");
            }
            if (Type.GetTypeFromProgID("WScript.Shell") != null)
            {
                var links = new SendToTargets();
                links.Sync(data, exe, [a,b]);
                check(Directory.GetFiles(data, "*.lnk").Length == 2, "Send To creates one shortcut for each available target");
                var pathA = Path.Combine(data, SendToTargets.FileName(a));
                var pathB = Path.Combine(data, SendToTargets.FileName(b));
                check(Shortcut(pathA) == (launcher, "--send-drop " + a.Id),
                    "New shortcuts launch the background sender with the exact recipient ID");
                Shortcut(pathA, exe);
                var otherApp = Path.Combine(data, "Unrelated.exe");
                Shortcut(pathB, otherApp);
                links = new SendToTargets();
                links.Sync(data, exe, [a]);
                check(Shortcut(pathA) == (launcher, "--send-drop " + a.Id) && Shortcut(pathB).Target == otherApp,
                    "Send To upgrades old console shortcuts and leaves unrelated shortcuts untouched");
                Shortcut(pathB, exe);
                links = new SendToTargets();
                links.Sync(data, exe, [a]);
                check(Directory.GetFiles(data, "*.lnk").Length == 1 && File.Exists(Path.Combine(data, SendToTargets.FileName(a))),
                    "Send To removes stale destinations in a disposable directory");
                links.Sync(data, exe, []);
                check(Directory.GetFiles(data, "*.lnk").Length == 0, "No shortcuts remain after Data Drop shutdown");
            }
        }
        finally { Directory.Delete(root, true); }
    }

    private static async Task CheckInboxAsync(ClientSettings settings, DropPeer sender, string server,
        string folder, Action<bool, string> check)
    {
        var inbox = new LocalSharing.ReceiveSettings(settings);
        var current = inbox.Current();
        var offer = new DropOffer(Guid.NewGuid(), sender, "hello.bin", 3);
        // Hold all four slots until the automatic acceptance has actually queued.
        for (var i = 0; i < 4; i++)
            if (!await inbox.TryEnterAsync(server, offer, true, current.Changed))
                throw new InvalidOperationException("Expected a trusted sender.");
        var queued = inbox.TryEnterAsync(server, offer, true, current.Changed);
        check(!queued.IsCompleted, "An automatic acceptance waits when all four receipt slots are in use");
        settings.ChangeSharing(o => o with { Trusted = [] });
        inbox.Exit();
        check(!await queued.WaitAsync(TimeSpan.FromSeconds(2)) && !current.Changed.IsCancellationRequested,
            "Removing trust leaves a queued offer available for review without stopping active receives");
        check(await inbox.TryEnterAsync(server, offer, false, current.Changed).WaitAsync(TimeSpan.FromSeconds(2)),
            "A manual decision can accept the previously trusted sender");
        for (var i = 0; i < 4; i++) inbox.Exit();
        var moved = Directory.CreateDirectory(Path.Join(folder, "new inbox")).FullName;
        settings.ChangeSharing(o => o with { Destination = moved });
        var next = inbox.Current();
        check(current.Changed.IsCancellationRequested && next.Folder == moved && !next.Changed.IsCancellationRequested,
            "Changing the destination retires outstanding writes to the old folder");
        settings.ChangeSharing(o => o with { Receiving = false });
        check(inbox.Current().Folder == null && next.Changed.IsCancellationRequested,
            "Disabling receiving retires the current inbox");

        string? saved = null;
        try
        {
            await DropInbox.SaveAsync(folder, offer.FileName, offer.Size, async (stream, commit) =>
            {
                await stream.WriteAsync(new byte[] { 7,8,9 });
                await commit();
                throw new IOException("Simulated loss of the final acknowledgement.");
            }, default);
        }
        catch (DropInbox.ConfirmationFailed ex) { saved = ex.FileName; }
        check(saved == "hello (2).bin" && File.ReadAllBytes(Path.Join(folder, saved)) is [7,8,9] &&
            !Directory.EnumerateFiles(folder, "*.partial").Any(),
            "Missing final acknowledgement reports the actual saved filename and preserves the committed file");
    }

    private static (string Target, string Arguments) Shortcut(string path, string? setTarget = null)
    {
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!)!;
        try
        {
            dynamic link = shell.CreateShortcut(path);
            try
            {
                if (setTarget != null)
                {
                    link.TargetPath = setTarget;
                    link.Save();
                }
                return ((string)link.TargetPath, (string)link.Arguments);
            }
            finally { Marshal.FinalReleaseComObject(link); }
        }
        finally { Marshal.FinalReleaseComObject(shell); }
    }
}
