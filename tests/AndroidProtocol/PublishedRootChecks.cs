using BijouShare.Client;
using BijouShare.Shared;

internal sealed partial class PeerChecks
{
    private async Task CheckFileRootsAsync(DirectoryClient phone, Guid id, DirectoryClient peer, string name, byte[] sample,
        Action<bool, string> check, CancellationToken token)
    {
        var rpc = phone.For(id).Rpc;
        var host = phone.Find(id);
        var owner = peer.Current.Fingerprint;
        var expected = new PublishedFileRoot(peer.Current.Name, owner);
        var published = "/" + files.Name + "/" + name;
        async Task<RpcResponse> Call(RpcRequest request) => (await rpc.CallAsync(request, token: token)).Response;
        async Task Reject(RpcRequest request, string label, string? expectedCode = null)
        {
            try { await Call(request); }
            catch (RemoteException e) when (expectedCode != null ? e.Code == expectedCode :
                e.Code is "NotFound" or "PathNotFound" or "InvalidHandle" or "AccessDenied" or "InvalidParameter" or "InvalidRequest")
            {
                check(true, label);
                return;
            }
            throw new InvalidOperationException($"Unexpected success for {label}");
        }

        var ping = await Call(new() { Operation = "Ping" });
        var services = await Call(new() { Operation = "ListNetworkServices" });
        check(ping.PublishedRoots is [var advertised] && advertised == expected &&
            services.PublishedRoots is [var discovered] && discovered == expected &&
            phone.Catalogs[id].PublishedRoots is [var cached] && cached == expected,
            "Ping and service discovery advertise the same file publisher by full fingerprint");
        var list = new RpcRequest { Operation = "List", Path = "/" };
        var local = await Call(list with { FileRoot = host.Pin });
        var remote = await Call(list with { FileRoot = owner });
        check(local.Entries!.Select(e => e.Name).ToHashSet().SetEquals(["Team", "sample.bin"]) &&
            remote.Entries is [var publishedFolder] && publishedFolder.Name == files.Name && publishedFolder.IsDirectory,
            "The host and device roots list only their own file shares");
        var hostFile = new RpcRequest { Operation = "Stat", FileRoot = host.Pin, Path = "/Team/example.txt" };
        var deviceFile = new RpcRequest { Operation = "Stat", FileRoot = owner, Path = published };
        check((await Call(hostFile)).Entry?.Name == "example.txt" && (await Call(deviceFile)).Entry?.Length == sample.Length,
            "Each root resolves nested paths in its own namespace");
        await Reject(hostFile with { FileRoot = owner }, "A publisher path cannot fall back to the host filesystem");
        await Reject(deviceFile with { FileRoot = host.Pin }, "The host scope cannot look up a client-hosted file");
        await Reject(list with { FileRoot = owner, Path = "/Team" }, "Publisher listings cannot enumerate host folders");
        await Reject(list with { FileRoot = host.Pin, Path = "/" + files.Name }, "Host listings cannot enumerate device folders");
        await Reject(list with { FileRoot = owner, Path = "/" + privateFiles.Name },
            "A visible device root does not grant access to other folders from the same device");

        // Change the first character that isn't part of the visible folder suffix.
        const int suffixLength = ServerIdentityNaming.FolderIdLength;
        static string Collision(string pin) =>
            pin[..suffixLength] + (pin[suffixLength] == '0' ? "1" : "0") + pin[(suffixLength + 1)..];
        var unknown = Collision(owner);
        var otherHost = Collision(host.Pin);
        await Reject(list with { FileRoot = unknown }, "An unknown root with the same visible suffix stays hidden", "NotFound");
        await Reject(list with { Operation = "Stat", FileRoot = unknown }, "Unknown root metadata stays hidden", "NotFound");
        await Reject(list with { FileRoot = otherHost }, "A colliding prefix cannot select the host root", "NotFound");
        await Reject(list with { FileRoot = owner[..suffixLength] }, "A device folder suffix cannot replace the full fingerprint");
        await Reject(list with { FileRoot = host.Pin[..suffixLength] }, "A server folder suffix cannot replace the full fingerprint");

        async Task CheckHandleAsync(string root, string wrongRoot, string path, byte[] expectedBytes)
        {
            var open = await Call(new() { Operation = "Open", FileRoot = root, Path = path, Access = AccessMask.ReadData });
            var read = new RpcRequest { Operation = "Read", Handle = open.Handle, FileRoot = root, Count = expectedBytes.Length };
            try
            {
                await Reject(read with { FileRoot = wrongRoot }, $"A handle for {path} cannot be read through another root");
                check((await Call(read)).Data?.SequenceEqual(expectedBytes) == true,
                    $"The original scope still reads the correct bytes from {path}");
            }
            finally { await Call(new() { Operation = "Close", FileRoot = root, Handle = open.Handle }); }
        }
        await CheckHandleAsync(host.Pin, owner, "/sample.bin", [7, 8, 9]);
        await CheckHandleAsync(owner, host.Pin, published, sample);

        var browser = new RemoteFiles(phone);
        var drive = new Document(host.Drive);
        var roots = await browser.List(drive, token);
        var hostRoot = roots.Single(r => r.Doc.Publisher == null);
        var deviceRoot = roots.Single(r => r.Doc.Publisher == owner);
        check(roots.Count == 2 && suffixLength == 8 && hostRoot.Name == host.Name + "_" + host.Pin[..suffixLength] &&
            deviceRoot.Name == peer.Current.Name + "_" + owner[..suffixLength] &&
            deviceRoot.Doc == new Document(host.Drive, host.Id, Publisher: owner) && deviceRoot.Doc.Parent == drive &&
            (await browser.Stat(deviceRoot.Doc, token)).Name == deviceRoot.Name,
            "Android displays server and device folders with the first eight fingerprint characters");
        var alternate = host with { Id = Guid.NewGuid(), Pin = otherHost };
        var fixture = new FixtureStore();
        fixture.Save(phone.Current with { Servers = [host, alternate] });
        var collisions = new DirectoryClient(fixture);
        collisions.Catalogs[id] = phone.Catalogs[id] with
        {
            PublishedRoots = [expected, expected with { Fingerprint = unknown }]
        };
        var locations = collisions.Locations(host.Drive);
        check(host.Folder == alternate.Folder && locations.Length == 4 &&
            locations.Select(l => l.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() == 4 &&
            locations.Select(l => l.Document).ToHashSet().SetEquals([hostRoot.Doc, new(host.Drive, alternate.Id),
                deviceRoot.Doc, deviceRoot.Doc with { Publisher = unknown }]),
            "Matching server and device suffixes have distinct labels without merging Android document grants");
        var deviceShare = (await browser.List(deviceRoot.Doc, token)).Single();
        var leaf = (await browser.List(deviceShare.Doc, token)).Single();
        check(deviceShare.Name == files.Name && leaf.Doc == deviceRoot.Doc.Child(files.Name).Child(name) &&
            leaf.CanCopy && !leaf.CanRename && !leaf.CanDelete && (await browser.Stat(leaf.Doc, token)).Size == sample.Length &&
            (await browser.List(hostRoot.Doc, token)).All(item => item.Name != files.Name),
            "Android browses the read-only device tree separately from host shares");
        check(Document.Parse(leaf.Doc.ToString()) == leaf.Doc && leaf.Doc.Parent == deviceShare.Doc &&
            drive.Contains(leaf.Doc) && deviceRoot.Doc.Contains(leaf.Doc) && !hostRoot.Doc.Contains(leaf.Doc) &&
            !deviceRoot.Doc.Contains(leaf.Doc with { Publisher = unknown }) &&
            !deviceRoot.Doc.Contains(leaf.Doc with { Site = Guid.NewGuid() }),
            "Document IDs retain the full publisher and server route and isolate tree grants");
        var before = phone.Meter.Totals();
        await using (var open = await browser.OpenDocument(leaf.Doc, "r"))
        {
            var bytes = new byte[sample.Length];
            check(await open.Read(0, bytes, token) == bytes.Length && bytes.SequenceEqual(sample) &&
                phone.Meter.Totals() == before with { ReadBytes = before.ReadBytes + sample.Length },
                "Android reads and counts exactly the bytes supplied by the published device");
        }
        try
        {
            await using var write = await browser.OpenDocument(leaf.Doc, "wt");
            throw new InvalidOperationException("Android allowed a write to a published file.");
        }
        catch (UnauthorizedAccessException) { check(true, "Android rejects truncation of a device file locally"); }
        try
        {
            await browser.Move(leaf.Doc, hostRoot.Doc.Child("Team").Child(name), token);
            throw new InvalidOperationException("Android allowed a cross-location move.");
        }
        catch (UnauthorizedAccessException) { check(true, "Android rejects moves between publisher and server"); }
    }
}
