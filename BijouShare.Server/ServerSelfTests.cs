using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;
using BijouShare.Shared;

namespace BijouShare.Server;

// Built into the server so the solution remains exactly two projects.
public static class ServerSelfTests
{
    private static AccessRule AddScope(StateStore store, Guid group, Guid share, AccessScope scope) => store.Update(state =>
    {
        var index = state.Rules.FindIndex(rule => rule.GroupId == group && rule.ShareId == share);
        var original = state.Rules[index];
        state.Rules[index] = original with { AdditionalScopes = [.. original.AdditionalScopes ?? [], scope] };
        return original;
    });

    public static async Task<int> RunAsync()
    {
        await ProtocolSelfTests.RunAsync();
        await HybridSelfTests.RunAsync();
        await HybridNetworkSelfTests.RunAsync();
        await CryptoSessionSelfTests.RunAsync();
        await AdmissionSelfTests.RunAsync();
        BackendSelfTests.Run();
        await ServerSetupSelfTests.RunAsync();
        await DeviceApprovalSelfTests.RunAsync();
        await InviteSelfTests.RunAsync();
        var root = Path.GetFullPath(Path.Combine("artifacts", "self-tests", Guid.NewGuid().ToString("N")));
        using var identityKem = HybridKem.Generate();
        var fixture = CreateFixture(root, identityKem);
        var (store, options, device, key, publicKey) = fixture;
        using var audit = new AuditLog(store, NullLogger<AuditLog>.Instance);
        using var files = new FileService(store, audit);
        var count = 0;
        void Check(bool ok, string label)
        {
            if (!ok)
                throw new InvalidOperationException("FAIL: " + label);
            count++;
            Console.WriteLine("PASS: " + label);
        }
        await FederationSelfTests.RunAsync(Path.Combine(root, "federation"), Check);
        PrinterResolutionSelfTests.Run(Check);
        ApplicationSupervisorTests.Run(root, audit, Check);
        PeerSelfTests.Run(root, Check);
        await PublishedServiceListenerTests.RunAsync(root, Check);
        VpnPolicySelfTests.Run(root, Check);
        Check(SourceAddress.Key(IPAddress.Parse("::ffff:192.0.2.1")) == "192.0.2.1" &&
            SourceAddress.Key(IPAddress.Parse("2001:db8:ab:cd::1%5")) == "2001:db8:ab:cd::" &&
            SourceAddress.Key(IPAddress.Parse("2001:db8:ab:cd:ffff::2")) == "2001:db8:ab:cd::" &&
            SourceAddress.Key(IPAddress.Parse("2001:db8:ab:ce::1")) != "2001:db8:ab:cd::" &&
            !SourceAddress.IsCanonical("::ffff:192.0.2.1") && !SourceAddress.IsCanonical("2001:db8::1"),
            "Handshake and enrollment limits use canonical IPv4 and IPv6 /64 sources");
        await TransferMeterSelfTests.RunAsync(root, Check);
        await PrinterTransportSelfTests.RunAsync(store, audit, device, Check);
        AdministratorFileSelfTests.Run(root, store, files, Check);
        FileConfinementSelfTests.Run(store, files, device, root, Check);
        var session = Guid.NewGuid();
        var second = Guid.NewGuid();
        RpcResponse Call(RpcRequest r, Guid? s = null) => files.Execute(s ?? session, device.Id, r);
        void Fails(string code, RpcRequest r, Guid? s = null)
        {
            try
            {
                Call(r, s);
                throw new InvalidOperationException("Expected " + code + " from " + r.Operation);
            }
            catch (Exception e) when (FileService.ErrorCode(e) == code) { Check(true, r.Operation + " rejects " + code); }
        }
        var full = (uint)(AccessMask.GenericRead | AccessMask.GenericWrite | AccessMask.Delete);
        RpcResponse Open(string path, uint access, Guid? s = null, FileMode mode = FileMode.Open) => Call(new()
        {
            Operation = "Open",
            Path = path,
            Access = access,
            Share = FileShare.ReadWrite | FileShare.Delete,
            Mode = mode
        }, s);
        var group = device.GroupIds.Single();
        var share = store.Read(s => s.Shares.Single(s => s.Name == "Team"));
        using var secondDeviceKey = KeyAgreement.NewKey();
        var secondDevice = store.Enroll(TestRegistration.Create("Second device", Convert.ToBase64String(secondDeviceKey.ExportSubjectPublicKeyInfo())), device.GroupIds);
        Check(secondDevice.PublicIdentity != device.PublicIdentity, "Each device retains its own hybrid identity");
        Check(Call(new()
        {
            Operation = "List"
        }).Entries!.Any(x => x.Name == "Team"), "Authorized shares appear under one virtual root");
        var writer = Open("/Team/example.txt", full);
        var reader = Open("/Team/example.txt", AccessMask.GenericRead, second);
        Fails("SharingViolation", new()
        {
            Operation = "Open",
            Path = "/Team/example.txt",
            Access = full,
            Share = FileShare.ReadWrite
        }, second);
        Call(new()
        {
            Operation = "Write",
            Handle = writer.Handle,
            Data = "updated"u8.ToArray()
        });
        Check(System.Text.Encoding.UTF8.GetString(Call(new()
        {
            Operation = "Read",
            Handle = reader.Handle,
            Count = 7
        }, second).Data!) == "updated", "Concurrent reader sees the single writer's bytes");
        Fails("AccessDenied", new()
        {
            Operation = "Write",
            Handle = reader.Handle,
            Data = [0]
        }, second);
        Fails("InvalidHandle", new()
        {
            Operation = "Read",
            Handle = writer.Handle,
            Count = 1
        }, second);
        Call(new()
        {
            Operation = "Lock",
            Handle = writer.Handle,
            Offset = 1,
            Length = 2
        });
        Fails("LockViolation", new()
        {
            Operation = "Read",
            Handle = reader.Handle,
            Offset = 1,
            Count = 1
        }, second);
        Call(new()
        {
            Operation = "Unlock",
            Handle = writer.Handle,
            Offset = 1,
            Length = 2
        });
        Check(Call(new()
        {
            Operation = "Read",
            Handle = reader.Handle,
            Offset = 1,
            Count = 1
        }, second).Data!.Length == 1, "Unlock releases a byte-range lock");
        Fails("RangeNotLocked", new() { Operation = "Unlock", Handle = writer.Handle, Offset = 1, Length = 2 });
        Call(new()
        {
            Operation = "Resize",
            Handle = writer.Handle,
            Length = 3
        });
        Check(new FileInfo(Path.Combine(root, "share", "example.txt")).Length == 3, "Truncation changes the physical file length");
        store.Update(s => { var index = s.Devices.FindIndex(x => x.Id == device.Id); s.Devices[index] = s.Devices[index] with { GroupIds = [] }; return true; });
        Fails("AccessDenied", new()
        {
            Operation = "Write",
            Handle = writer.Handle,
            Data = [0]
        });
        Check(Call(new()
        {
            Operation = "List"
        }).Entries!.Count == 0, "Removing group membership hides shares immediately");
        store.Update(s => { s.Devices[s.Devices.FindIndex(x => x.Id == device.Id)] = device; return true; });
        Open("/Team/example.txt", full);
        files.ReleaseSession(session);
        files.ReleaseSession(second);
        writer = Open("/Team/example.txt", full, second);
        Check(writer.Handle != Guid.Empty, "Disconnect releases writer ownership and file handles");
        files.ReleaseSession(second);
        AddScope(store, group, share.Id, new("restricted", Permission.None, Permission.FullControl, true));
        Check(Call(new()
        {
            Operation = "List",
            Path = "/Team"
        }).Entries!.All(x => x.Name != "restricted"), "Explicit denies hide restricted folder metadata");
        Fails("AccessDenied", new()
        {
            Operation = "Stat",
            Path = "/Team/restricted/secret.txt"
        });
        Fails("AccessDenied", new()
        {
            Operation = "Move",
            Path = "/Team/restricted",
            Destination = "/Team/public"
        });
        File.WriteAllText(Path.Combine(root, "share", "scoped.txt"), "scoped");
        AddScope(store, group, share.Id, new("scoped.txt", 0, Permission.WriteData, false));
        Fails("AccessDenied", new()
        {
            Operation = "Move",
            Path = "/Team/scoped.txt",
            Destination = "/Team/looser.txt"
        });
        Check(File.Exists(Path.Combine(root, "share", "scoped.txt")), "Rename cannot bypass a file-specific restriction");
        foreach (var path in new[] { "/Team/../state/state.json", "/Team/a:stream", "/Team/CON", "/Team/a.", "/Team//escape" })
            Fails("InvalidParameter", new()
            {
                Operation = "Stat",
                Path = path
            });
        store.Update(s => { s.Shares.Add(new(Guid.NewGuid(), "Private", store.DataDirectory, true)); var id = s.Shares[^1].Id; s.Rules.Add(new(Guid.NewGuid(), group, id, "", Permission.FullControl, 0, true)); return true; });
        Fails("AccessDenied", new()
        {
            Operation = "Stat",
            Path = "/Private/state.json"
        });
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var commonDataShare = new ExportShare(Guid.NewGuid(), "CommonData", programData, true);
        store.Update(state =>
        {
            state.Shares.Add(commonDataShare);
            state.Rules.Add(new(Guid.NewGuid(), group, commonDataShare.Id, "", Permission.ReadAttributes, Permission.None, true));
            return true;
        });
        foreach (var product in new[] { "BijouShare", "NetworkDrive" })
            Fails("AccessDenied", new() { Operation = "Stat", Path = $"/CommonData/{product}/self-test-absent" });
        const string profileSid = "S-1-5-21-1-2-3-1001";
        var customBase = Path.Combine(root, "share", "client-profiles");
        var privateDir = Directory.CreateDirectory(Path.Combine(customBase, profileSid));
        File.WriteAllText(Path.Combine(privateDir.FullName, "client.json"), "{}");
        Directory.CreateDirectory(Path.Combine(customBase, ".BijouShare", "web-keys"));
        Fails("AccessDenied", new() { Operation = "Stat", Path = "/Team/client-profiles/.BIJOUSHARE/web-keys" });
        File.WriteAllText(Path.Combine(customBase, "ordinary.txt"), "visible");
        var visibleChildren = Call(new() { Operation = "List", Path = "/Team/client-profiles" }).Entries!;
        Check(visibleChildren.Count == 1 && visibleChildren[0].Name == "ordinary.txt",
            "An enclosing share lists ordinary files and hides custom per-user client profiles");
        Fails("AccessDenied", new() { Operation = "Open", Path = $"/Team/client-profiles/{profileSid}/client.json", Mode = FileMode.Open, Access = AccessMask.GenericRead });
        Fails("AccessDenied", new() { Operation = "Move", Path = "/Team/client-profiles", Destination = "/Team/relocated-profiles" });
        Fails("AccessDenied", new() { Operation = "Stat", Path = $"/Team/AppData/Local/BijouShare/Client/{profileSid}/web-keys" });
        store.Update(state =>
        {
            state.Rules.RemoveAll(rule => rule.ShareId == commonDataShare.Id);
            state.Shares.Remove(commonDataShare);
            return true;
        });
        var created = Open("/Team/new.txt", full, mode: FileMode.CreateNew);
        Call(new()
        {
            Operation = "Write",
            Handle = created.Handle,
            Data = "hello"u8.ToArray()
        });
        Call(new()
        {
            Operation = "Times",
            Handle = created.Handle,
            LastWriteTime = new(2025, 2, 3, 4, 5, 6, DateTimeKind.Utc)
        });
        Call(new()
        {
            Operation = "Attributes",
            Handle = created.Handle,
            Attributes = FileAttributes.Archive
        });
        Call(new()
        {
            Operation = "Move",
            Handle = created.Handle,
            Destination = "/Team/renamed.txt"
        });
        Check(Call(new()
        {
            Operation = "Stat",
            Handle = created.Handle
        }).Entry!.Name == "renamed.txt", "Rename updates the open handle's path");
        Call(new()
        {
            Operation = "CanDelete",
            Handle = created.Handle
        });
        Call(new()
        {
            Operation = "Close",
            Handle = created.Handle,
            DeleteOnClose = true
        });
        Check(!File.Exists(Path.Combine(root, "share", "renamed.txt")), "Delete is committed on handle cleanup");
        var directory = Call(new()
        {
            Operation = "Open",
            Path = "/Team/new-folder",
            Directory = true,
            Mode = FileMode.CreateNew,
            Access = full,
            Share = FileShare.ReadWrite | FileShare.Delete
        });
        Call(new()
        {
            Operation = "Close",
            Handle = directory.Handle
        });
        Check(Directory.Exists(Path.Combine(root, "share", "new-folder")), "Folder creation is implemented");
        DirectorySharingRegressions(root, files, device, Check);
        Fails("PathNotFound", new()
        {
            Operation = "Open",
            Path = "/Team/missing-parent/child",
            Directory = true,
            Mode = FileMode.CreateNew,
            Access = full
        });
        Check(!Directory.Exists(Path.Combine(root, "share", "missing-parent")), "Creating a folder cannot implicitly create unchecked ancestors");
        Call(new()
        {
            Operation = "Move",
            Path = "/Team/new-folder",
            Destination = "/Team/NEW-FOLDER"
        });
        Check(Directory.EnumerateDirectories(Path.Combine(root, "share")).Any(x => Path.GetFileName(x) == "NEW-FOLDER"), "Case-only folder renames preserve the requested spelling");
        Fails("AccessDenied", new()
        {
            Operation = "CanDelete",
            Path = "/Team/restricted"
        });
        Directory.CreateDirectory(Path.Combine(root, "share", "nonempty"));
        File.WriteAllText(Path.Combine(root, "share", "nonempty", "child.txt"), "child");
        Fails("NotEmpty", new()
        {
            Operation = "CanDelete",
            Path = "/Team/nonempty"
        });
        Directory.CreateDirectory(Path.Combine(root, "share", "paged"));
        for (var i = 0; i < 300; i++)
            File.WriteAllText(Path.Combine(root, "share", "paged", $"file-{i:D3}.txt"), "");
        var firstPage = Call(new()
        {
            Operation = "List",
            Path = "/Team/paged",
            Count = 256
        });
        var lastPage = Call(new()
        {
            Operation = "List",
            Path = "/Team/paged",
            Offset = firstPage.Length,
            Count = 256
        });
        Check(firstPage.More && !lastPage.More && firstPage.Entries!.Count + lastPage.Entries!.Count == 300, "Large directories use bounded, complete pages");
        var fastList = new RpcRequest { Operation = "List", Path = "/Team/paged", SearchPattern = "*" };
        var all = Call(fastList);
        Check(!all.More && all.Entries!.Count == 300, "An Explorer directory search can return more than 256 entries in one trip");
        var matches = Call(fastList with { SearchPattern = "FILE-01?.TXT" });
        Check(!matches.More && matches.Entries!.Count == 10 &&
            matches.Entries.All(entry => entry.Name.StartsWith("file-01", StringComparison.Ordinal)), "Directory searches match Windows filename patterns on the server");
        DirectoryCursorRegressions(root, store, files, device, group, share.Id, Check);
        var wideDirectory = Directory.CreateDirectory(Path.Combine(root, "share", "wide")).FullName;
        var wideNames = new HashSet<string>(StringComparer.Ordinal);
        var prefix = new string('\u754c', 190);
        for (var index = 0; index < 1150; index++)
        {
            var name = $"{prefix}-{index:D4}.txt";
            wideNames.Add(name);
            File.Create(Path.Combine(wideDirectory, name)).Dispose();
        }
        var wideRequest = fastList with { Path = "/Team/wide" };
        var widePage = Call(wideRequest);
        Check(widePage.More, "Long names split an adaptive listing before the encrypted frame limit");
        while (true)
        {
            Check(Wire.Encode(widePage).Length + 9 + 16 <= Wire.MaxFrame &&
                widePage.Entries!.All(entry => wideNames.Remove(entry.Name)), "Long-name directory pages fit the wire frame and contain unique names");
            if (!widePage.More) break;
            if (widePage.Length <= wideRequest.Offset) throw new InvalidDataException("Directory cursor did not advance.");
            wideRequest = wideRequest with { Offset = widePage.Length };
            widePage = Call(wideRequest);
        }
        Check(wideNames.Count == 0, "Long-name directory pagination returns every authorized entry");
        var retained = Open("/Team/retained.bin", full, mode: FileMode.CreateNew);
        Call(new()
        {
            Operation = "Resize",
            Handle = retained.Handle,
            Length = 4
        });
        Call(new()
        {
            Operation = "Lock",
            Handle = retained.Handle,
            Offset = 0,
            Length = 1
        });
        Call(new()
        {
            Operation = "Cleanup",
            Handle = retained.Handle
        });
        Fails("InvalidHandle", new()
        {
            Operation = "Write",
            Handle = retained.Handle,
            Data = [1]
        });
        Call(new()
        {
            Operation = "Write",
            Handle = retained.Handle,
            PagingIo = true,
            Data = [42]
        });
        Check(Call(new()
        {
            Operation = "Read",
            Handle = retained.Handle,
            PagingIo = true,
            Count = 1
        }).Data![0] == 42,
            "Paging I/O survives cleanup until the final file-object close");
        var retainedReader = Call(new()
        {
            Operation = "Open",
            Path = "/Team/retained.bin",
            Access = AccessMask.GenericRead,
            Share = FileShare.Read
        }, second);
        Check(Call(new()
        {
            Operation = "Read",
            Handle = retainedReader.Handle,
            Count = 1
        }, second).Data![0] == 42,
            "Cleanup releases byte-range locks while keeping the mapped file alive");
        Fails("SharingViolation", new()
        {
            Operation = "Open",
            Path = "/Team/retained.bin",
            Access = full,
            Share = FileShare.ReadWrite
        }, second);
        Call(new()
        {
            Operation = "Close",
            Handle = retainedReader.Handle
        }, second);
        Call(new()
        {
            Operation = "Close",
            Handle = retained.Handle
        });
        retained = Open("/Team/retained.bin", full);
        Check(retained.Handle != Guid.Empty, "Final close releases a retained mapped writer lease");
        var survivor = Open("/Team/retained.bin", AccessMask.GenericRead, second);
        Call(new()
        {
            Operation = "Cleanup",
            Handle = retained.Handle,
            DeleteOnClose = true
        });
        Check(!File.Exists(Path.Combine(root, "share", "retained.bin")), "Delete disposition unlinks a file during cleanup");
        var reused = Open("/Team/retained.bin", full, second, FileMode.CreateNew);
        Call(new() { Operation = "Write", Handle = reused.Handle, Data = [17] }, second);
        Call(new() { Operation = "Lock", Handle = reused.Handle, Length = 1 }, second);
        Check(Call(new() { Operation = "Read", Handle = survivor.Handle, Count = 1 }, second).Data![0] == 42,
            "An active reader sharing delete access continues reading the original file after name reuse");
        Call(new() { Operation = "Close", Handle = survivor.Handle }, second);
        Fails("InvalidHandle", new() { Operation = "Read", Handle = retained.Handle, Count = 1 });
        Check(Call(new()
        {
            Operation = "Read",
            Handle = retained.Handle,
            PagingIo = true,
            Count = 1
        }).Data![0] == 42,
            "Unlinked mapped files read the original bytes independently of locks on a replacement");
        Call(new()
        {
            Operation = "Close",
            Handle = retained.Handle
        });
        Check(Call(new() { Operation = "Read", Handle = reused.Handle, Count = 1 }, second).Data![0] == 17,
            "Closing the deleted file leaves a replacement with the same name intact");
        Call(new() { Operation = "Close", Handle = reused.Handle }, second);
        FileSystemRegressions(root, store, files, device, secondDevice, share, Check);
        ExportVisibilityRegressions(root, store, files, device, group, Check);
        await NetworkTests(options, store, files, audit, device, key, publicKey, identityKem, Check);
        CryptographicOperations.ZeroMemory(key);
        Console.WriteLine($"Server: {count} checks passed. Fixture: {root}");
        return 0;
    }

    private static void DirectorySharingRegressions(string root, FileService files, Device device, Action<bool, string> check)
    {
        const string parent = "/Team/rename-sharing";
        const string source = parent + "/New folder";
        const string destination = parent + "/Test";
        const FileShare all = FileShare.ReadWrite | FileShare.Delete;
        const uint metadata = AccessMask.ReadAttributes | 0x00100000; // FILE_READ_ATTRIBUTES | SYNCHRONIZE
        var physical = Path.Combine(root, "share", "rename-sharing");
        Directory.CreateDirectory(Path.Combine(physical, "New folder", "Child"));
        var shell = Guid.NewGuid();
        var observer = Guid.NewGuid();
        RpcResponse Send(Guid session, RpcRequest request) => files.Execute(session, device.Id, request);
        RpcRequest Open(string path, uint access, FileShare share) => new()
        {
            Operation = "Open", Path = path, Access = access, Share = share, Directory = true
        };
        void Conflict(RpcRequest request, string label)
        {
            try { Send(shell, request); }
            catch (IOException ex) when (FileService.ErrorCode(ex) == "SharingViolation") { check(true, label); return; }
            throw new InvalidOperationException("Expected SharingViolation: " + label);
        }
        try
        {
            var firstProbe = Send(observer, Open(parent, metadata, FileShare.None)).Handle;
            var addingFolder = Send(shell, Open(parent, AccessMask.AppendData, all)).Handle;
            Send(observer, new() { Operation = "Close", Handle = firstProbe });
            var secondProbe = Send(observer, Open(parent, metadata, FileShare.None)).Handle;
            check(addingFolder != Guid.Empty && secondProbe != Guid.Empty,
                "An attributes-only parent probe with no share flags coexists with FILE_ADD_SUBDIRECTORY in either open order");
            Send(shell, new() { Operation = "Close", Handle = addingFolder });
            var parentReader = Send(observer, Open(parent, AccessMask.ReadData, FileShare.Read)).Handle;
            Conflict(Open(parent, AccessMask.AppendData, all), "An active parent directory reader that denies sharing writes blocks FILE_ADD_SUBDIRECTORY");
            Send(observer, new() { Operation = "Close", Handle = parentReader });

            Send(observer, Open(source + "/Child", metadata, FileShare.None));
            var childReader = Send(observer, Open(source + "/Child", AccessMask.ReadData, FileShare.ReadWrite)).Handle;
            var move = new RpcRequest { Operation = "Move", Path = source, Destination = destination };
            Conflict(move, "An active descendant directory reader without delete sharing blocks rename");
            Conflict(new() { Operation = "CanDelete", Path = source + "/Child" }, "An active directory reader without delete sharing blocks deletion");
            check(Directory.Exists(Path.Combine(physical, "New folder", "Child")) && !Directory.Exists(Path.Combine(physical, "Test")),
                "A sharing violation preserves the original directory tree");

            Send(observer, new() { Operation = "Cleanup", Handle = childReader });
            Send(observer, Open(source + "/Child", AccessMask.ReadData, all));
            Send(shell, move);
            check(Directory.Exists(Path.Combine(physical, "Test", "Child")) && !Directory.Exists(Path.Combine(physical, "New folder")),
                "Directory rename succeeds with metadata-only, cleaned, and delete-sharing descendant handles");
            var delete = Send(shell, Open(destination + "/Child", AccessMask.Delete, all)).Handle;
            Send(shell, new() { Operation = "CanDelete", Handle = delete });
            Send(shell, new() { Operation = "Cleanup", Handle = delete, DeleteOnClose = true });
            check(!Directory.Exists(Path.Combine(physical, "Test", "Child")),
                "Directory deletion succeeds with metadata-only, cleaned, and delete-sharing handles");
        }
        finally
        {
            files.ReleaseSession(observer);
            files.ReleaseSession(shell);
        }
    }

    private static void DirectoryCursorRegressions(string root, StateStore store, FileService files,
        Device device, Guid group, Guid share, Action<bool, string> check)
    {
        var session = Guid.NewGuid();
        RpcResponse Call(RpcRequest request) => files.Execute(session, device.Id, request);
        var directory = Path.Combine(root, "share", "cursor-before");
        Directory.CreateDirectory(directory);
        for (var index = 0; index < 12; index++)
            File.WriteAllText(Path.Combine(directory, $"original-{index:D2}.txt"), "original");
        var first = Call(new()
        {
            Operation = "List",
            Path = "/Team/cursor-before",
            Count = 1
        });
        Call(new()
        {
            Operation = "Move",
            Path = "/Team/cursor-before",
            Destination = "/Team/cursor-after"
        });
        Directory.CreateDirectory(directory);
        for (var index = 0; index < 12; index++)
            File.WriteAllText(Path.Combine(directory, $"replacement-{index:D2}.txt"), "replacement");
        var next = Call(new()
        {
            Operation = "List",
            Path = "/Team/cursor-before",
            Offset = first.Length,
            Count = 256
        });
        check(first.More && !next.More && next.Entries is { Count: 11 } &&
            next.Entries.All(entry => entry.Name.StartsWith("replacement-", StringComparison.Ordinal)),
            "Directory pagination never reuses a moved directory's entries when its old path is recreated");

        var page = Call(new()
        {
            Operation = "List",
            Path = "/Team/paged",
            Count = 7
        });
        var originalRule = AddScope(store, group, share, new("paged", Permission.None, Permission.ReadAttributes, true));
        try
        {
            var hidden = true;
            var offset = page.Length;
            do
            {
                page = Call(new()
                {
                    Operation = "List",
                    Path = "/Team/paged",
                    Offset = offset,
                    SearchPattern = "*.txt"
                });
                hidden &= page.Entries is { Count: 0 };
                if (!page.More)
                    break;
                if (page.Length <= offset)
                    throw new InvalidOperationException("Directory revocation enumeration made no progress.");
                offset = page.Length;
            } while (true);
            check(hidden, "A group permission edit hides remaining directory pages immediately");
        }
        finally
        {
            store.Update(state => state.Rules[state.Rules.FindIndex(rule => rule.Id == originalRule.Id)] = originalRule);
            files.ReleaseSession(session);
        }
        check(Call(new() { Operation = "List", Path = "/Team/paged", Count = 1 }).Entries is { Count: 1 },
            "Restored group permissions invalidate cached directory denials");
        files.ReleaseSession(session);
    }

    private static void ExportVisibilityRegressions(string root, StateStore store, FileService files,
        Device device, Guid groupId, Action<bool, string> check)
    {
        var directory = Path.Combine(root, "hidden-export");
        Directory.CreateDirectory(directory);
        var child = Path.Combine(directory, "hidden-child.txt");
        File.WriteAllText(child, "hidden child");
        var rootAttributes = File.GetAttributes(directory);
        File.SetAttributes(directory, rootAttributes | FileAttributes.Hidden | FileAttributes.System);
        File.SetAttributes(child, FileAttributes.Hidden | FileAttributes.System);
        var exportId = Guid.NewGuid();
        var driveId = Guid.NewGuid();
        var driveRoot = Path.GetPathRoot(root)!;
        store.Update(state =>
        {
            state.Shares.Add(new(exportId, "VisibleExport", directory, true));
            state.Rules.Add(new(Guid.NewGuid(), groupId, exportId, "", Permission.FullControl, Permission.None, true));
            state.Shares.Add(new(driveId, "VisibleDrive", driveRoot, true));
            state.Rules.Add(new(Guid.NewGuid(), groupId, driveId, "", Permission.ReadAttributes, Permission.None, true));
            return true;
        });
        var session = Guid.NewGuid();
        RpcResponse Call(RpcRequest request) => files.Execute(session, device.Id, request);
        static bool Visible(RemoteEntry entry) => (entry.Attributes & (FileAttributes.Hidden | FileAttributes.System)) == 0;
        try
        {
            var listing = Call(new()
            {
                Operation = "List"
            }).Entries!;
            check(Visible(listing.Single(entry => entry.Name == "VisibleExport")), "Explicit exports do not inherit physical Hidden/System root flags");
            check(Visible(listing.Single(entry => entry.Name == "VisibleDrive")), "A whole drive appears as a visible virtual share");
            var unusedDrive = Enumerable.Range('D', 'Z' - 'D' + 1).Select(letter => $"{(char)letter}:\\")
                .Except(Environment.GetLogicalDrives(), StringComparer.OrdinalIgnoreCase).FirstOrDefault();
            if (unusedDrive is not null)
            {
                var healthy = Call(new() { Operation = "Space" });
                var offlineId = Guid.NewGuid();
                store.Update(state =>
                {
                    state.Shares.Add(new(offlineId, "OfflineVolume", unusedDrive, true));
                    state.Rules.Add(new(Guid.NewGuid(), groupId, offlineId, "", Permission.ReadAttributes, Permission.None, true));
                    return true;
                });
                try
                {
                    var space = Call(new() { Operation = "Space" });
                    check(space.TotalBytes > 0 && space.TotalBytes == healthy.TotalBytes,
                        "An unavailable exported volume leaves healthy drive capacity available to client probes");
                }
                finally
                {
                    store.Update(state =>
                    {
                        state.Rules.RemoveAll(rule => rule.ShareId == offlineId);
                        state.Shares.RemoveAll(share => share.Id == offlineId);
                        return true;
                    });
                }
            }
            check(Visible(Call(new()
            {
                Operation = "Stat",
                Path = "/VisibleExport"
            }).Entry!), "Share-root stat returns visible attributes consistently");
            var opened = Call(new()
            {
                Operation = "Open",
                Path = "/VisibleExport",
                Access = AccessMask.ReadAttributes,
                Share = FileShare.ReadWrite | FileShare.Delete
            });
            check(Visible(opened.Entry!), "Opening a share root preserves its visible virtual attributes");
            Call(new()
            {
                Operation = "Close",
                Handle = opened.Handle
            });
            var fileExport = Guid.NewGuid();
            store.Update(state =>
            {
                state.Shares.Add(new(fileExport, "VisibleFile", child, true));
                state.Rules.Add(new(Guid.NewGuid(), groupId, fileExport, "", Permission.FullControl, Permission.None, true));
                return true;
            });
            var file = Call(new()
            {
                Operation = "Open",
                Path = "/VisibleFile",
                Access = AccessMask.GenericRead,
                Share = FileShare.ReadWrite | FileShare.Delete
            });
            check(Visible(Call(new()
            {
                Operation = "Stat",
                Handle = file.Handle
            }).Entry!), "Open file-share handle metadata also normalizes root flags");
            Call(new()
            {
                Operation = "Close",
                Handle = file.Handle
            });
            var descendant = Call(new()
            {
                Operation = "Stat",
                Path = "/VisibleExport/hidden-child.txt"
            }).Entry!;
            check((descendant.Attributes & (FileAttributes.Hidden | FileAttributes.System)) == (FileAttributes.Hidden | FileAttributes.System),
                "Hidden/system attributes of descendants are preserved");
            check((File.GetAttributes(directory) & (FileAttributes.Hidden | FileAttributes.System)) == (FileAttributes.Hidden | FileAttributes.System),
                "Virtual share visibility never changes physical directory attributes");
        }
        finally
        {
            files.ReleaseSession(session);
            File.SetAttributes(child, FileAttributes.Normal);
            File.SetAttributes(directory, rootAttributes);
        }
    }

    private static void FileSystemRegressions(string root, StateStore store, FileService files, Device device,
        Device secondDevice, ExportShare share, Action<bool, string> check)
    {
        var session = Guid.NewGuid();
        var readerSession = Guid.NewGuid();
        const uint full = AccessMask.GenericRead | AccessMask.GenericWrite | AccessMask.Delete;
        const FileShare sharing = FileShare.ReadWrite | FileShare.Delete;
        const Permission readOnly = Permission.ListDirectory | Permission.ReadData | Permission.ReadAttributes | Permission.ReadPermissions;
        RpcResponse Call(RpcRequest request, Guid? owner = null) => files.Execute(owner ?? session, device.Id, request);
        void Reject(string code, RpcRequest request, string label)
        {
            try
            {
                Call(request);
                throw new InvalidOperationException("Expected " + code + ": " + label);
            }
            catch (Exception exception) when (FileService.ErrorCode(exception) == code) { check(true, label); }
        }
        RpcResponse Open(string path, uint access = full, Guid? owner = null, FileMode mode = FileMode.Open) =>
            Call(new()
            {
                Operation = "Open",
                Path = path,
                Access = access,
                Share = sharing,
                Mode = mode
            }, owner);

        Reject("AccessDenied", new()
        {
            Operation = "Open",
            Access = AccessMask.GenericWrite
        }, "The virtual root rejects writable opens");
        Reject("Exists", new()
        {
            Operation = "Open",
            Mode = FileMode.CreateNew
        }, "Creating the existing virtual root reports a collision");
        Reject("Unsupported", new()
        {
            Operation = "Open",
            Path = "/Team/unsupported.txt",
            Mode = FileMode.CreateNew,
            Access = full,
            Attributes = FileAttributes.Encrypted
        }, "Unsupported create attributes fail before file creation");
        check(!File.Exists(Path.Combine(root, "share", "unsupported.txt")), "Rejected attributes leave no empty file behind");

        const string document = "/Team/document.txt", temporary = "/Team/document.tmp";
        string originalPath = Path.Combine(root, "share", "document.txt");
        File.WriteAllText(originalPath, "old");
        File.WriteAllText(Path.Combine(root, "share", "document.tmp"), "updated");
        var save = new RpcRequest { Operation = "Move", Path = temporary, Destination = document, Replace = true };
        Reject("Exists", save with { Replace = false }, "A rename without replacement preserves the existing file");
        var exclusive = Call(new() { Operation = "Open", Path = document, Access = AccessMask.ReadData, Share = FileShare.Read });
        Reject("SharingViolation", save, "An open destination without delete sharing prevents replacement");
        Call(new() { Operation = "Close", Handle = exclusive.Handle });
        check(File.ReadAllText(originalPath) == "old", "A failed replacement keeps the original data");
        Call(save);
        check(File.ReadAllText(originalPath) == "updated" && !File.Exists(Path.Combine(root, "share", "document.tmp")),
            "An application can save by renaming a temporary file over its destination");

        var editing = Open(document);
        var properties = Open(document, AccessMask.WriteAttributes, readerSession);
        var stamp = new DateTime(2020, 8, 9, 10, 11, 12, DateTimeKind.Utc);
        Call(new() { Operation = "Times", Handle = properties.Handle, LastWriteTime = stamp }, readerSession);
        var flags = new RpcRequest { Operation = "Attributes", Handle = properties.Handle, Attributes = FileAttributes.Hidden | FileAttributes.ReadOnly };
        Call(flags, readerSession);
        Call(flags with { Attributes = 0 }, readerSession);
        check(File.GetAttributes(originalPath) == flags.Attributes && File.GetLastWriteTimeUtc(originalPath) == stamp,
            "A separate metadata handle works alongside a writer and zero flags preserve the attributes");
        Call(flags with { Attributes = FileAttributes.Normal }, readerSession);
        check(File.GetAttributes(originalPath) == FileAttributes.Normal, "Normal clears the last mutable attribute");
        Call(new() { Operation = "Close", Handle = properties.Handle }, readerSession);
        Call(new() { Operation = "Close", Handle = editing.Handle });
        foreach (var attribute in new[] { FileAttributes.Hidden, FileAttributes.System })
        {
            File.SetAttributes(originalPath, attribute);
            Reject("AccessDenied", new() { Operation = "Open", Path = document, Mode = FileMode.Create, Access = full },
                $"An ordinary overwrite cannot truncate a {attribute} file");
            File.SetAttributes(originalPath, FileAttributes.Normal);
        }
        check(File.ReadAllText(originalPath) == "updated", "Rejected overwrites preserve the contents");
        File.SetLastWriteTimeUtc(originalPath, stamp);
        var documentInfo = Open(document, AccessMask.ReadAttributes);
        var stat = Call(new() { Operation = "Stat", Path = document }).Entry!;
        var listed = Call(new() { Operation = "List", Path = "/Team", SearchPattern = "document.txt" }).Entries!.Single();
        check(documentInfo.Entry is { Length: 7 } opened && opened.CreationTime == File.GetCreationTimeUtc(originalPath) &&
            opened.LastWriteTime == stamp && opened.LastWriteTime.Kind == DateTimeKind.Utc &&
            stat.Length == opened.Length && stat.LastWriteTime == stamp && listed.Length == opened.Length && listed.LastWriteTime == stamp,
            "Metadata-only opens, path queries and directory listings report the verified file size and UTC timestamps");
        Call(new() { Operation = "Close", Handle = documentInfo.Handle });
        var beforeMetadataDeny = AddScope(store, device.GroupIds[0], share.Id,
            new("document.txt", Permission.None, Permission.ReadAttributes, false));
        try
        {
            var restricted = Open(document, AccessMask.WriteAttributes);
            var virtualRoot = Call(new() { Operation = "Stat" }).Entry!;
            check(restricted.Entry is { Length: 0 } hidden && hidden.CreationTime == virtualRoot.CreationTime &&
                hidden.LastAccessTime == virtualRoot.LastAccessTime && hidden.LastWriteTime == virtualRoot.LastWriteTime,
                "A metadata writer without ReadAttributes receives no size or file timestamps");
            Reject("AccessDenied", new() { Operation = "Stat", Handle = restricted.Handle },
                "Stat on a metadata writer still requires ReadAttributes");
            Call(new() { Operation = "Close", Handle = restricted.Handle });
        }
        finally { store.Update(state => state.Rules[state.Rules.FindIndex(rule => rule.Id == beforeMetadataDeny.Id)] = beforeMetadataDeny); }

        var truncated = Open(document, mode: FileMode.Truncate);
        check(truncated.Entry is { Length: 0 }, "A truncating open returns the new file length");
        Call(new() { Operation = "Write", Handle = truncated.Handle, Data = "updated"u8.ToArray() });
        check(Call(new() { Operation = "Stat", Handle = truncated.Handle }).Entry is { Length: 7 },
            "A stream query sees writes made after opening");
        Call(new() { Operation = "Close", Handle = truncated.Handle });
        Reject("AccessDenied", new() { Operation = "Open", Path = document, Access = full | AccessMask.WriteDac },
            "Remote handles cannot acquire Windows ACL modification rights");
        Reject("AccessDenied", new() { Operation = "Open", Path = document, Access = full | AccessMask.WriteOwner },
            "Remote handles cannot acquire Windows owner modification rights");
        Reject("NotFound", new() { Operation = "Open", Path = temporary, Access = full }, "A missing filename reports name not found");
        Reject("PathNotFound", new() { Operation = "Open", Path = document + "/file", Access = full },
            "A regular file used as a directory reports path not found");

        var cloudCopy = new RpcRequest
        {
            Operation = "Open", Path = "/Team/cloud-copy.zip", Mode = FileMode.CreateNew,
            Access = full, Share = sharing,
            Attributes = FileAttributes.Archive | FileAttributes.ReparsePoint | FileAttributes.SparseFile
        };
        var copyHandle = Call(cloudCopy).Handle;
        byte[] content = [0x50, 0x4b, 0x03, 0x04];
        Call(new() { Operation = "Write", Handle = copyHandle, Data = content });
        Call(new() { Operation = "Attributes", Handle = copyHandle, Attributes = FileAttributes.Archive |
            FileAttributes.NotContentIndexed | FileAttributes.ReparsePoint | (FileAttributes)0x00100000 });
        Call(new() { Operation = "Close", Handle = copyHandle });
        var copyPath = Path.Combine(root, "share", "cloud-copy.zip");
        check(File.ReadAllBytes(copyPath).SequenceEqual(content) &&
            (File.GetAttributes(copyPath) & (FileAttributes.NotContentIndexed | FileAttributes.ReparsePoint |
                (FileAttributes)0x00100000)) == FileAttributes.NotContentIndexed,
            "Explorer can copy cloud-file contents and ordinary metadata to a regular file");

        var archivePath = Path.Combine(root, "share", "archive-read.zip");
        var archiveData = RandomNumberGenerator.GetBytes(Wire.ArchiveReadSize + 10);
        File.WriteAllBytes(archivePath, archiveData);
        var standard = Call(new()
        {
            Operation = "Open", Path = "/Team/archive-read.zip", Access = AccessMask.GenericRead,
            Share = sharing, Mode = FileMode.Open, ArchiveReadAhead = true
        });
        check(!standard.ArchiveReadAhead && !standard.Compression && !store.Read(s => s.Performance.RamCache),
            "File performance options default off, even for clients requesting prefetch");
        Call(new() { Operation = "Close", Handle = standard.Handle });
        store.Update(s => s.Performance = new(true, 16));
        var hot = Open("/Team/archive-read.zip", AccessMask.GenericRead);
        var range = new RpcRequest { Operation = "Read", Handle = hot.Handle, Count = 8192 };
        var original = Call(range).Data!;
        Call(range);
        check(store.ReadCache.Bytes == 0, "Single-client RAM promotion requires three reads");
        Call(range);
        var hash = SHA3_256.HashData(original);
        var conditional = range with { IfReadHash = hash };
        check(Call(conditional) is { ReadUnchanged: true, Data: null, Length: 8192 } &&
            store.ReadCache.Hits == 1 && store.ReadCache.Bytes == original.Length,
            "Guarded hot block serves an authorized conditional read without a file payload");
        check(Call(range with { BypassReadCache = true }).Data!.SequenceEqual(original) &&
            Call(range with { PagingIo = true }).Data!.SequenceEqual(original) && store.ReadCache.Hits == 1,
            "Paging and no-cache reads never consume server RAM hits");
        var pagingCheck = conditional with { BypassReadCache = true, PagingIo = true };
        check(Call(pagingCheck) is { ReadUnchanged: true, Length: 8192, Data: null } && store.ReadCache.Hits == 1,
            "Paging validation checks the original bytes without a RAM hit");
        var other = files.Execute(readerSession, secondDevice.Id, new()
        {
            Operation = "Open", Path = "/Team/archive-read.zip", Access = AccessMask.GenericRead,
            Share = sharing, Mode = FileMode.Open
        });
        var shared = range with { Offset = 123 };
        Call(shared);
        var otherRead = files.Execute(readerSession, secondDevice.Id, shared with { Handle = other.Handle });
        check(Call(shared).Data!.SequenceEqual(otherRead.Data!) && store.ReadCache.Hits == 2,
            "A second authorized device promotes the same range immediately and another reader can reuse it");
        check(Call(conditional) is { ReadUnchanged: true, Data: null } &&
            Call(conditional with { IfReadHash = new byte[32] }).Data!.SequenceEqual(original),
            "Reused RAM digests confirm a match and return full bytes for a different candidate");
        files.Execute(readerSession, secondDevice.Id, new() { Operation = "Close", Handle = other.Handle });
        var metadataOnly = Open("/Team/archive-read.zip", AccessMask.ReadAttributes);
        Reject("AccessDenied", conditional with { Handle = metadataOnly.Handle },
            "A cached hash cannot grant data access to a metadata-only handle");
        Reject("AccessDenied", pagingCheck with { Handle = metadataOnly.Handle },
            "A conditional paging read still requires read permission");
        Call(new() { Operation = "Close", Handle = metadataOnly.Handle });
        using (var local = File.Open(archivePath, FileMode.Open, FileAccess.Write, sharing))
            local.WriteByte(++archiveData[0]);
        check(Call(conditional) is { ReadUnchanged: false, Data: { } fresh } && fresh[0] == archiveData[0],
            "External writes invalidate cached bytes and reject an obsolete client digest");
        check(Call(pagingCheck) is { ReadUnchanged: false, Data: { } changedPage } &&
            changedPage.AsSpan().SequenceEqual(archiveData.AsSpan(0, 8192)),
            "Same-size external updates replace the client's cached page");
        check(store.ReadCache.Bytes == 0, "An observed oplock break discards all blocks owned by the guard");
        Call(new() { Operation = "Close", Handle = hot.Handle });
        store.Update(s =>
        {
            return s.Shares[s.Shares.FindIndex(x => x.Id == share.Id)] = share with { Prefetch = true };
        });
        var archiveHandle = Call(new()
        {
            Operation = "Open", Path = "/Team/archive-read.zip", Access = AccessMask.GenericRead,
            Share = sharing, Mode = FileMode.Open, ArchiveReadAhead = true
        });
        var readArchive = new RpcRequest { Operation = "Read", Handle = archiveHandle.Handle, Offset = 3, Count = 4, ArchiveReadAhead = true };
        for (int i = 0; i < 3; i++) Call(readArchive with { ArchiveReadAhead = false });
        check(store.ReadCache.Bytes == 4, "RAM caching can warm up before sequential reads start");
        check(Call(readArchive with { ArchiveReadAhead = false }).Data!.Length == 4,
            "An ordinary ZIP read returns only the requested bytes");
        check(Call(readArchive) is { ArchiveReadAhead: false, Data.Length: 4 },
            "A prefetched read falls back to the requested range on a handle with a shared RAM lock");
        check(Call(readArchive with { IfReadHash = SHA3_256.HashData(archiveData.AsSpan(3, 4)) })
            is { ArchiveReadAhead: false, ReadUnchanged: false, Data.Length: 4 },
            "A declined prefetch cannot authorize a disk window even if the requested prefix matches");
        Call(new() { Operation = "Cleanup", Handle = archiveHandle.Handle });
        check(store.ReadCache.Bytes == 0 && Call(readArchive with { ArchiveReadAhead = false, PagingIo = true }).Data!.Length == 4,
            "Cleanup drops cached ranges and leaves the original file available to late paging reads");
        Call(new() { Operation = "Close", Handle = archiveHandle.Handle });
        archiveHandle = Call(new()
        {
            Operation = "Open", Path = "/Team/archive-read.zip", Access = AccessMask.GenericRead,
            Share = sharing, Mode = FileMode.Open, ArchiveReadAhead = true
        });
        readArchive = readArchive with { Handle = archiveHandle.Handle };
        var requestedAt = Environment.TickCount64;
        var window = Call(readArchive);
        check(archiveHandle.ArchiveReadAhead && window.ArchiveReadAhead &&
            window.Data!.AsSpan().SequenceEqual(archiveData.AsSpan(3, Wire.ArchiveReadSize)),
            "A fresh read-ahead handle returns only the authorized window");
        var cachedWindow = readArchive with { IfReadHash = SHA3_256.HashData(window.Data!) };
        check(Call(cachedWindow) is { ArchiveReadAhead: true, ReadUnchanged: true, Length: Wire.ArchiveReadSize, Data: null },
            "A fresh read-ahead grant confirms the entire disk window without resending it");
        var backingWrite = Task.Run(() =>
        {
            using var external = File.Open(archivePath, FileMode.Open, FileAccess.Write, sharing);
            external.Position = 3;
            external.WriteByte((byte)~archiveData[3]);
        });
        check(backingWrite.Wait(TimeSpan.FromSeconds(5)) && Environment.TickCount64 - requestedAt >= Wire.ArchiveReadMilliseconds,
            "A backing file writer waits for the outstanding archive window to expire");
        var changedArchive = Call(cachedWindow);
        check(!changedArchive.ArchiveReadAhead && changedArchive.Data!.Length == 4 &&
            changedArchive.Data[0] == (byte)~archiveData[3], "After an oplock break, reads see the updated archive data");
        Call(new() { Operation = "Close", Handle = archiveHandle.Handle });
        var imageHandle = Call(new()
        {
            Operation = "Open", Path = "/Team/archive-read.zip", Access = AccessMask.GenericRead | AccessMask.Execute,
            Share = sharing, Mode = FileMode.Open, ArchiveReadAhead = true
        });
        var imageRead = readArchive with { Handle = imageHandle.Handle };
        for (int i = 0; i < 4; i++) Call(imageRead);
        check(!imageHandle.ArchiveReadAhead && !Call(imageRead).ArchiveReadAhead && store.ReadCache.Bytes == 0,
            "Execute-access handles use neither speculative reads nor server RAM caching");
        var imageCheck = imageRead with { ArchiveReadAhead = false, BypassReadCache = true,
            IfReadHash = SHA3_256.HashData(changedArchive.Data!) };
        check(Call(imageCheck) is { ReadUnchanged: true, Length: 4, Data: null },
            "An executable range is freshly confirmed without resending the bytes");
        Call(new() { Operation = "Cleanup", Handle = imageHandle.Handle });
        check(Call(imageCheck with { PagingIo = true }) is { ReadUnchanged: true, Length: 4, Data: null },
            "Late mapped reads validate through the same executable handle after cleanup");
        Call(new() { Operation = "Close", Handle = imageHandle.Handle });
        store.Update(s => s.Performance = new());
        check(store.ReadCache.Bytes == 0 && store.ReadCache.Hits == 0, "Disabling the server cache clears usage and hit counts");

        var policyHandle = Call(new()
        {
            Operation = "Open", Path = "/Team/archive-read.zip", Access = AccessMask.GenericRead,
            Share = sharing, Mode = FileMode.Open, ArchiveReadAhead = true
        }).Handle;
        var policyRead = readArchive with { Handle = policyHandle };
        var started = Environment.TickCount64;
        check(Call(policyRead).ArchiveReadAhead, "A fresh archive open can negotiate a new window");
        var beforeDeny = AddScope(store, device.GroupIds[0], share.Id,
            new("archive-read.zip", Permission.None, Permission.ReadData, false));
        try
        {
            check(Environment.TickCount64 - started >= Wire.ArchiveReadMilliseconds,
                "A permission change waits until previously authorized archive bytes expire");
            Reject("AccessDenied", imageCheck with { Handle = policyHandle, PagingIo = true },
                "Revocation denies a conditional paging read even with the correct digest");
            Reject("InvalidHandle", policyRead, "The revoked handle is retired before any further read-ahead");
        }
        finally { store.Update(state => state.Rules[state.Rules.FindIndex(rule => rule.Id == beforeDeny.Id)] = beforeDeny); }

        store.Update(s => s.Shares[s.Shares.FindIndex(x => x.Id == share.Id)] = share);
        var physical = Path.Combine(root, "share", "regression.txt");
        File.WriteAllText(physical, "abcde");
        Reject("AccessDenied", new()
        {
            Operation = "Open",
            Path = "/Team/regression.txt",
            Access = AccessMask.ReadAttributes,
            Mode = FileMode.Create
        }, "Destructive modes require a writable handle");
        check(File.ReadAllText(physical) == "abcde", "A rejected destructive open preserves the file data");
        var writer = Open("/Team/regression.txt");
        var reader = Open("/Team/regression.txt", AccessMask.GenericRead, readerSession);
        Call(new()
        {
            Operation = "Lock",
            Handle = writer.Handle,
            Offset = 0,
            Length = 5
        });
        check(Call(new()
        {
            Operation = "Read",
            Handle = reader.Handle,
            Count = 0
        }, readerSession).Data!.Length == 0,
            "Zero-length reads do not conflict with byte-range locks");
        Call(new()
        {
            Operation = "Unlock",
            Handle = writer.Handle,
            Offset = 0,
            Length = 5
        });
        check(Call(new()
        {
            Operation = "Write",
            Handle = writer.Handle,
            Offset = 3,
            Data = [1, 2, 3, 4],
            PagingIo = true,
            WriteThrough = true
        }).Length == 2 &&
            new FileInfo(physical).Length == 5, "Paging writes are clamped to EOF instead of extending a file");
        check(Call(new()
        {
            Operation = "Write",
            Handle = writer.Handle,
            Offset = 20,
            Data = [1],
            PagingIo = true
        }).Length == 0 &&
            new FileInfo(physical).Length == 5, "Paging writes beyond EOF report zero bytes without extending the file");
        Call(new()
        {
            Operation = "Close",
            Handle = reader.Handle
        }, readerSession);
        Call(new()
        {
            Operation = "Move",
            Handle = writer.Handle,
            Destination = "/Team/REGRESSION.txt"
        });
        check(Directory.EnumerateFiles(Path.Combine(root, "share")).Any(x => Path.GetFileName(x) == "REGRESSION.txt"),
            "A case-only rename does not conflict with its own writable handle");
        Call(new()
        {
            Operation = "Close",
            Handle = writer.Handle
        });

        File.WriteAllText(Path.Combine(root, "share", "append.txt"), "A");
        foreach (var mode in new[] { FileMode.Create, FileMode.Truncate })
            Reject("AccessDenied", new() { Operation = "Open", Path = "/Team/append.txt", Access = AccessMask.AppendData, Mode = mode },
                $"Append-only access cannot erase a file with {mode}");
        var append = Open("/Team/append.txt", AccessMask.WriteData, mode: FileMode.Append);
        Call(new()
        {
            Operation = "Write",
            Handle = append.Handle,
            Offset = 0,
            Data = "B"u8.ToArray()
        });
        Reject("AccessDenied", new()
        {
            Operation = "Resize",
            Handle = append.Handle,
            Length = 0
        }, "Append-only handles cannot truncate files");
        Call(new()
        {
            Operation = "Close",
            Handle = append.Handle
        });
        check(File.ReadAllText(Path.Combine(root, "share", "append.txt")) == "AB", "FileMode.Append remains append-only on later write RPCs");

        var createGroup = Guid.NewGuid();
        var renameGroup = Guid.NewGuid();
        var aliasId = Guid.NewGuid();
        var aliasReaders = Guid.NewGuid();
        store.Update(state =>
        {
            state.Groups.Add(new(createGroup, "Create files only"));
            state.Groups.Add(new(renameGroup, "Rename only"));
            state.Groups.Add(new(aliasReaders, "Alias readers"));
            state.Rules.Add(new(Guid.NewGuid(), createGroup, share.Id, "", Permission.CreateFiles, Permission.None, true));
            state.Rules.Add(new(Guid.NewGuid(), renameGroup, share.Id, "", readOnly | Permission.Rename | Permission.CreateFiles, Permission.None, true));
            state.Shares.Add(new(aliasId, "Alias", share.LocalPath, true));
            state.Rules.Add(new(Guid.NewGuid(), device.GroupIds[0], aliasId, "", readOnly, Permission.None, true));
            state.Rules.Add(new(Guid.NewGuid(), aliasReaders, aliasId, "", readOnly, Permission.None, true));
            return true;
        });
        using var creatorKey = KeyAgreement.NewKey();
        using var renamerKey = KeyAgreement.NewKey();
        var creatorDevice = store.Enroll(TestRegistration.Create("Creator device", Convert.ToBase64String(creatorKey.ExportSubjectPublicKeyInfo())), [createGroup]);
        var renamerDevice = store.Enroll(TestRegistration.Create("Renamer device", Convert.ToBase64String(renamerKey.ExportSubjectPublicKeyInfo())), [renameGroup]);
        var creatorSession = Guid.NewGuid();
        var creator = files.Execute(creatorSession, creatorDevice.Id, new()
        {
            Operation = "Open",
            Path = "/Team",
            Directory = true,
            Access = AccessMask.WriteData,
            Share = sharing
        });
        check(creator.Handle != Guid.Empty, "Directory FILE_ADD_FILE admission requires only CreateFiles");
        try
        {
            files.Execute(creatorSession, creatorDevice.Id, new()
            {
                Operation = "Open",
                Path = "/Team",
                Directory = true,
                Access = AccessMask.AppendData,
                Share = sharing
            });
            throw new InvalidOperationException("CreateDirectories was granted by CreateFiles.");
        }
        catch (UnauthorizedAccessException) { check(true, "CreateFiles does not implicitly grant CreateDirectories"); }
        const uint synchronize = 0x00100000;
        var emptyFile = files.Execute(creatorSession, creatorDevice.Id, new()
        {
            Operation = "Open", Path = "/Team/empty-from-creator", Access = synchronize,
            Mode = FileMode.CreateNew, Share = sharing, Attributes = FileAttributes.Temporary
        });
        var createdPath = Path.Combine(root, "share", "empty-from-creator");
        check(!emptyFile.Existed && new FileInfo(createdPath).Length == 0 &&
            File.GetAttributes(createdPath).HasFlag(FileAttributes.Temporary),
            "CreateFiles allows creating an empty temporary file with a metadata-only handle");
        try
        {
            files.Execute(creatorSession, creatorDevice.Id, new() { Operation = "Write", Handle = emptyFile.Handle, Data = [42] });
            throw new InvalidOperationException("CreateFiles allowed writing file data.");
        }
        catch (UnauthorizedAccessException)
        {
            check(new FileInfo(createdPath).Length == 0, "Creating an empty file does not grant WriteData");
        }
        try
        {
            files.Execute(creatorSession, creatorDevice.Id, new()
            {
                Operation = "Open", Directory = true, Path = "/Team/denied-new-directory",
                Access = synchronize, Mode = FileMode.CreateNew, Share = sharing
            });
            throw new InvalidOperationException("File-only creator created a directory.");
        }
        catch (UnauthorizedAccessException)
        {
            check(!Directory.Exists(Path.Combine(root, "share", "denied-new-directory")),
                "A missing CreateDirectories grant denies folder creation without changing storage");
        }
        files.ReleaseSession(creatorSession);

        var readCreator = Open("/Team/created-read-handle.txt", AccessMask.ReadData, mode: FileMode.CreateNew);
        check(Call(new() { Operation = "Read", Handle = readCreator.Handle, Count = 1 }).Data is { Length: 0 },
            "CreateNew can return an ordinary readable file handle");
        Reject("AccessDenied", new() { Operation = "Write", Handle = readCreator.Handle, Data = [1] },
            "A read-only CreateNew handle cannot write even for an authorized writer");
        Call(new() { Operation = "Close", Handle = readCreator.Handle });

        File.WriteAllText(Path.Combine(root, "share", "rename-only.txt"), "rename");
        var renameSession = Guid.NewGuid();
        RpcResponse Renamer(RpcRequest request) => files.Execute(renameSession, renamerDevice.Id, request);
        try
        {
            Renamer(new()
            {
                Operation = "Open", Path = "/Team/delete-on-close.txt", Mode = FileMode.CreateNew,
                Access = AccessMask.Delete | AccessMask.ReadAttributes, Share = sharing, DeleteOnClose = true
            });
            throw new InvalidOperationException("Rename permission alone allowed a delete-on-close create.");
        }
        catch (UnauthorizedAccessException)
        {
            check(!File.Exists(Path.Combine(root, "share", "delete-on-close.txt")),
                "A denied delete-on-close request leaves no file behind");
        }
        var rename = Renamer(new()
        {
            Operation = "Open",
            Path = "/Team/rename-only.txt",
            Access = AccessMask.Delete | AccessMask.ReadAttributes,
            Share = sharing
        });
        Renamer(new()
        {
            Operation = "Move",
            Handle = rename.Handle,
            Destination = "/Team/renamed-only.txt"
        });
        check(File.Exists(Path.Combine(root, "share", "renamed-only.txt")), "Rename-only devices can admit Windows DELETE handles for a rename");
        try
        {
            Renamer(new()
            {
                Operation = "CanDelete",
                Handle = rename.Handle
            });
            throw new InvalidOperationException("Rename granted deletion.");
        }
        catch (UnauthorizedAccessException) { check(true, "DELETE handle admission does not grant the Delete operation"); }
        Renamer(new()
        {
            Operation = "Close",
            Handle = rename.Handle
        });

        File.WriteAllText(Path.Combine(root, "share", "alias-source.txt"), "alias");
        var aliasReader = Open("/Alias/alias-source.txt", AccessMask.GenericRead, readerSession);
        writer = Open("/Team/alias-source.txt");
        Call(new()
        {
            Operation = "Move",
            Handle = writer.Handle,
            Destination = "/Team/alias-renamed.txt"
        });
        check(Call(new()
        {
            Operation = "Stat",
            Handle = aliasReader.Handle
        }, readerSession).Entry!.Permissions == readOnly,
            "Renamed overlapping-share handles retain their original share permissions");
        Call(new()
        {
            Operation = "Close",
            Handle = writer.Handle
        });
        Call(new()
        {
            Operation = "Close",
            Handle = aliasReader.Handle
        }, readerSession);
        File.WriteAllText(Path.Combine(root, "share", "alias-policy.txt"), "policy");
        AddScope(store, aliasReaders, aliasId, new("alias-policy.txt", Permission.None, Permission.ReadData, false));
        Reject("AccessDenied", new()
        {
            Operation = "Move",
            Path = "/Team/alias-policy.txt",
            Destination = "/Team/exposed-alias.txt"
        },
            "Rename cannot loosen permissions through a different overlapping export");

        File.WriteAllText(Path.Combine(root, "share", "binding.txt"), "binding");
        writer = Open("/Team/binding.txt");
        store.Update(state => { var current = state.Devices.Single(x => x.Id == device.Id); state.Devices[state.Devices.IndexOf(current)] = current with { GroupIds = [] }; return true; });
        try
        {
            files.Execute(session, device.Id, new()
            {
                Operation = "Write",
                Handle = writer.Handle,
                Data = [42]
            }, device);
            throw new InvalidOperationException("Accepted a revoked device group membership.");
        }
        catch (UnauthorizedAccessException) { check(true, "Existing sessions immediately enforce device group membership changes"); }
        var freshSession = Guid.NewGuid();
        var freshWriter = files.Execute(freshSession, secondDevice.Id, new()
        {
            Operation = "Open",
            Path = "/Team/binding.txt",
            Access = full,
            Share = sharing
        });
        check(freshWriter.Handle != Guid.Empty, "Removing device group access releases its retained writer lease");
        files.ReleaseSession(freshSession);
        store.Update(state => { var current = state.Devices.Single(x => x.Id == device.Id); state.Devices[state.Devices.IndexOf(current)] = current with { GroupIds = device.GroupIds }; return true; });

        var outside = Path.Combine(root, "outside-created.txt");
        var link = Path.Combine(root, "share", "dangling-link.txt");
        try
        {
            File.CreateSymbolicLink(link, outside);
            Reject("AccessDenied", new()
            {
                Operation = "Open",
                Path = "/Team/dangling-link.txt",
                Access = full,
                Share = sharing,
                Mode = FileMode.OpenOrCreate
            },
                "Dangling file links cannot redirect creation outside an export");
            check(!File.Exists(outside), "A blocked dangling link never creates its external target");
            File.Delete(link);
        }
        catch (Exception exception) when (exception is UnauthorizedAccessException ||
            exception is IOException && (exception.HResult & 0xffff) == 1314)
        {
            Console.WriteLine("SKIP: File-symlink regression requires Windows developer mode or administrator link privileges.");
        }
        finally
        {
            if (WindowsPaths.TryGetAttributes(link, out var attributes) && (attributes & FileAttributes.ReparsePoint) != 0)
                File.Delete(link);
        }
        var outsideDirectory = Path.Combine(root, "outside-directory");
        var directoryLink = Path.Combine(root, "share", "dangling-directory");
        try
        {
            Directory.CreateDirectory(outsideDirectory);
            CreateTestJunction(directoryLink, outsideDirectory);
            var secret = Path.Combine(outsideDirectory, "secret.txt");
            File.WriteAllText(secret, "protected");
            foreach (var name in new[] { "secret.txt", "absent.txt" })
            {
                var path = "/Team/dangling-directory/" + name;
                Reject("AccessDenied", new() { Operation = "Stat", Path = path },
                    "A live junction cannot reveal whether an external file exists");
                Reject("AccessDenied", new() { Operation = "Open", Path = path, Mode = FileMode.Create, Access = full, Share = sharing },
                    "A live junction cannot redirect a create or truncate request");
            }
            check(File.ReadAllText(secret) == "protected" && !File.Exists(Path.Combine(outsideDirectory, "absent.txt")),
                "Junction probes leave external storage unchanged");
            File.Delete(secret);
            Directory.Delete(outsideDirectory);
            Reject("AccessDenied", new()
            {
                Operation = "Open",
                Path = "/Team/dangling-directory/child.txt",
                Access = full,
                Share = sharing,
                Mode = FileMode.OpenOrCreate
            },
                "Dangling directory junctions cannot redirect child creation outside an export");
            check(!Directory.Exists(outsideDirectory), "Blocked junctions leave no outside directory behind");
        }
        finally
        {
            if (WindowsPaths.TryGetAttributes(directoryLink, out var attributes) && (attributes & FileAttributes.ReparsePoint) != 0)
                Directory.Delete(directoryLink);
            files.ReleaseSession(session);
            files.ReleaseSession(readerSession);
            files.ReleaseSession(renameSession);
        }
    }

    private static void CreateTestJunction(string link, string target)
    {
        Directory.CreateDirectory(link);
        using var directory = OpenJunctionDirectory(link, 0x40000000, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
        if (directory.IsInvalid)
            throw new IOException("Cannot open the test junction directory.", new Win32Exception(Marshal.GetLastPInvokeError()));
        var substitute = Encoding.Unicode.GetBytes(@"\??\" + Path.GetFullPath(target));
        var display = Encoding.Unicode.GetBytes(Path.GetFullPath(target));
        var data = new byte[20 + substitute.Length + display.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(data, 0xA0000003);
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(4), checked((ushort)(data.Length - 8)));
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(10), checked((ushort)substitute.Length));
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(12), checked((ushort)(substitute.Length + 2)));
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(14), checked((ushort)display.Length));
        substitute.CopyTo(data, 16);
        display.CopyTo(data, 18 + substitute.Length);
        if (!SetJunction(directory, 0x000900A4, data, data.Length, IntPtr.Zero, 0, out _, IntPtr.Zero))
            throw new IOException("Cannot create the test junction.", new Win32Exception(Marshal.GetLastPInvokeError()));
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateFileW")]
    private static extern SafeFileHandle OpenJunctionDirectory(string path, uint access, uint share, IntPtr security,
        uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "DeviceIoControl")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetJunction(SafeFileHandle directory, uint code, byte[] data, int dataSize,
        IntPtr output, int outputSize, out int returned, IntPtr overlapped);

    public static (StateStore Store, ServerOptions Options, Device Device, byte[] Key, byte[] ServerPublicKey) CreateFixture(string root, HybridKem? identityKem = null, TimeProvider? cryptoClock = null)
    {
        Directory.CreateDirectory(Path.Combine(root, "share", "restricted"));
        File.WriteAllText(Path.Combine(root, "share", "example.txt"), "example data");
        File.WriteAllText(Path.Combine(root, "share", "restricted", "secret.txt"), "restricted data");
        var options = new ServerOptions { DataDirectory = Path.Combine(root, "state"), ListenAddress = "127.0.0.1", Port = FreePort(), CryptoClock = cryptoClock ?? TimeProvider.System };
        var store = new StateStore(options);
        store.InitializeAdmin("admin", "Test-only-password-42!");
        var group = Guid.NewGuid();
        var share = Guid.NewGuid();
        store.Update(s =>
        {
            s.Groups.Add(new(group, "Team members"));
            s.Shares.Add(new(share, "Team", Path.Combine(root, "share"), true));
            s.Rules.Add(new(Guid.NewGuid(), group, share, "", Permission.FullControl, 0, true));
            return true;
        });
        using var client = KeyAgreement.NewKey();
        var key = client.ExportPkcs8PrivateKey();
        var publicKey = Convert.ToBase64String(client.ExportSubjectPublicKeyInfo());
        var device = store.Enroll(TestRegistration.Create("Test workstation", publicKey, identityKem), [group]);
        return (store, options, device, key, Convert.FromBase64String(store.ServerPublicKey));
    }
    public static void WriteAcceptanceFixture(string root)
    {
        root = Path.GetFullPath(root);
        if (Directory.Exists(root))
            throw new ArgumentException("Use a new, empty fixture path.");
        using var identityKem = HybridKem.Generate();
        var (store, _, device, key, _) = CreateFixture(root, identityKem);
        store.InitializeAdmin("admin", "Test-only-password-42!", "Fixture");
        var clientDirectory = Path.Combine(root, "client");
        PrivateStorage.SecureDirectory(clientDirectory);
        PrivateStorage.AtomicWrite(Path.Combine(clientDirectory, "client.json"), Wire.Encode(new
        {
            identityFormat = 6,
            setupComplete = true,
            deviceId = device.PublicIdentity,
            mlKemPublicKey = device.ClientMlKemPublicKey,
            protectedMlKemPrivateSeed = ProtectFixtureKey(identityKem.ExportPrivateSeed()),
            deviceName = device.Name,
            protectedPrivateKey = ProtectFixtureKey(key),
            publicKey = device.ClientPublicKey,
            servers = new[] { new { name = "Fixture", host = "127.0.0.1", port = 17443,
                trustedServerId = store.ServerId } },
            mountPoint = "N:\\",
            requestTimeoutSeconds = 15
        }));
        PrivateStorage.AtomicWrite(Path.Combine(root, "share", ".bijoushare-acceptance.json"), Wire.Encode(new
        {
            schema = 1,
            fixtureId = Guid.NewGuid()
        }));
        Console.WriteLine($"Fixture created at {root}. Admin: admin / Test-only-password-42!");
    }
    private static byte[] ProtectFixtureKey(byte[] secret)
    {
        try { return ProtectedData.Protect(secret, "BijouShare.Client.UserProfile.v1"u8.ToArray(), DataProtectionScope.CurrentUser); }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }

    private static int FreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var p = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return p;
    }
    private static async Task CheckFilePortChange(FileServer service, StateStore store, ServerOptions options,
        SecureTransport transport, Action<bool, string> check, CancellationToken token)
    {
        var original = options.Port;
        using var occupied = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
        occupied.Start();
        var occupiedPort = ((IPEndPoint)occupied.LocalEndpoint).Port;
        try
        {
            using var change = service.PreparePort(occupiedPort);
            throw new InvalidOperationException("A file port already owned by another listener was accepted.");
        }
        catch (SocketException)
        {
            check(options.Port == original, "An occupied file port leaves the current listener unchanged");
        }

        var newPort = FreePort();
        var revision = store.Revision;
        using (var candidate = service.PreparePort(newPort))
        {
            try
            {
                store.SavePorts(newPort, newPort);
                throw new InvalidOperationException("Conflicting file and web ports were saved.");
            }
            catch (ArgumentException)
            {
                check(store.Revision == revision && options.Port == original, "Failed port validation preserves the saved settings");
            }
        }
        using (var change = service.PreparePort(newPort))
        {
            store.SavePorts(newPort, occupiedPort);
            change.Commit();
        }
        var reloadedOptions = new ServerOptions { DataDirectory = options.DataDirectory, Port = original };
        var reloaded = new StateStore(reloadedOptions);
        check(options.Port == newPort && reloadedOptions.Port == newPort && reloaded.Read(s => s.WebPort) == occupiedPort,
            "A rolled-back file port reservation is reusable and committed ports survive reload");

        await transport.SendAsync(new RpcRequest { Operation = "Ping" }, token);
        check((await transport.ReceiveAsync<RpcResponse>(token)).Error is null,
            "An authenticated file session on the old port remains usable after the port change");
        using var retired = new TcpClient();
        try
        {
            await retired.ConnectAsync(IPAddress.Loopback, original, token);
            throw new InvalidOperationException("The retired listener accepted a new file connection.");
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused)
        {
            check(true, "The retired file port refuses new connections");
        }
    }
    private static async Task NetworkTests(ServerOptions options, StateStore store, FileService files, AuditLog audit, Device device,
        byte[] privateKey, byte[] serverPublic, HybridKem identityKem, Action<bool, string> check)
    {
        var totalsPath = Path.Combine(store.DataDirectory, "transfer-totals.json");
        var ledger = new TransferLedger(totalsPath, NullLogger.Instance);
        var transfers = new ServerTransfers(ledger);
        var update = new ClientReleaseFixture();
        var updateDir = Directory.CreateDirectory(Path.Combine(store.DataDirectory, "update-test")).FullName;
        File.WriteAllBytes(Path.Combine(updateDir, ClientRelease.KeyFile), update.PublicKey);
        File.WriteAllBytes(Path.Combine(updateDir, ClientRelease.ManifestFile), update.Manifest);
        File.WriteAllBytes(Path.Combine(updateDir, ClientRelease.PackageFile), update.Package);
        var androidManifest = Path.Combine(updateDir, AndroidRelease.ManifestFile);
        var androidPackage = Path.Combine(updateDir, AndroidRelease.PackageFile);
        ClientUpdateSource? LoadAndroid() => ClientUpdateSource.Load(updateDir, NullLogger.Instance, UpdateTarget.Android);
        ClientUpdateSource? LoadWin11() => ClientUpdateSource.Load(updateDir, NullLogger.Instance, UpdateTarget.Windows11);
        ClientUpdateSource? LoadWin10() => ClientUpdateSource.Load(updateDir, NullLogger.Instance, UpdateTarget.Windows10);
        var win10Manifest = Path.Combine(updateDir, ClientRelease.Win10ManifestFile);
        var win10Package = Path.Combine(updateDir, ClientRelease.Win10PackageFile);
        check(LoadWin10() is null, "A missing Windows 10 package is never substituted with the Windows 11 release");
        File.WriteAllBytes(win10Manifest, update.Manifest);
        File.WriteAllBytes(win10Package, update.Package);
        check(LoadWin10() is null, "A Windows 11 package and signature renamed to Windows 10 are rejected");
        File.WriteAllBytes(win10Manifest, update.Win10Manifest);
        check(LoadWin10() is null && LoadWin11() is not null, "A mismatched Windows 10 installer disables only that edition");
        File.WriteAllBytes(win10Package, update.Win10Package);
        check(LoadAndroid() is null, "A Windows-only installation does not advertise an Android update");
        var tampered = update.AndroidManifest.ToArray();
        tampered[53] ^= 1;
        File.WriteAllBytes(androidManifest, tampered);
        File.WriteAllBytes(androidPackage, update.AndroidPackage);
        check(LoadAndroid() is null, "A modified Android versionCode invalidates the release signature");
        File.WriteAllBytes(androidManifest, update.AndroidManifest);
        File.WriteAllBytes(androidPackage, update.Package.AsSpan(0, update.AndroidPackage.Length));
        check(LoadAndroid() is null && LoadWin11() is not null,
            "A mismatched APK disables only Android updates");
        File.WriteAllBytes(androidPackage, update.AndroidPackage);
        using var service = new FileServer(options, store, files, audit, NullLogger<FileServer>.Instance, transfers)
        {
            Updates = new(LoadWin11),
            Win10Updates = new(LoadWin10),
            AndroidUpdates = new(LoadAndroid)
        };
        await service.StartAsync(CancellationToken.None);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            await FileSessionSelfTests.RunAsync(options, store, files, device, privateKey, identityKem, check, deadline.Token);
            check(transfers.Snapshot(store).Aggregate is { ReadBytes: 7, WriteBytes: 5 },
                "Resuming file sessions counts successful reads and counts a replayed append only once");
            using var socket = new TcpClient();
            using var transport = await AuthenticatedClient.ConnectAsync(socket, "127.0.0.1", options.Port, device.PublicIdentity!, privateKey,
                identityKem, store.ServerId, deadline.Token, binaryPayloads: false);
            await transport.SendAsync(new RpcRequest { Operation = "GetAndroidUpdate" }, deadline.Token);
            check(transport.AndroidUpdateBuild is null && (await transport.ReceiveAsync<RpcResponse>(deadline.Token)).Error == "AccessDenied",
                "Legacy transports cannot request Android packages");
            await transport.SendAsync(new RpcRequest { Operation = "List" }, deadline.Token);
            check((await transport.ReceiveAsync<RpcResponse>(deadline.Token)).Entries!.Any(e => e.Name == "Team"), "Real TCP handshake and encrypted file listing succeed");
            await CheckFilePortChange(service, store, options, transport, check, deadline.Token);
            const string deniedPath = "/Team/restricted/secret.txt";
            await transport.SendAsync(new RpcRequest { Operation = "Stat", Path = deniedPath }, deadline.Token);
            var denied = await transport.ReceiveAsync<RpcResponse>(deadline.Token);
            check(denied.Error == "AccessDenied" && audit.Recent().Any(entry => entry.Target == deniedPath &&
                entry.Result == denied.Error && entry.Detail?.Contains(nameof(Permission.ReadAttributes), StringComparison.Ordinal) == true),
                "A denied RPC returns AccessDenied and names the missing group permission in the server activity log");
            foreach (var path in new[] { "/Team/restricted/not-present.txt", "/UnknownShare/secret.txt" })
            {
                await transport.SendAsync(new RpcRequest { Operation = "Stat", Path = path }, deadline.Token);
                var hidden = await transport.ReceiveAsync<RpcResponse>(deadline.Token);
                check(Wire.Encode(hidden).SequenceEqual(Wire.Encode(denied)),
                    "Encrypted RPCs disclose identical response fields for unavailable and forbidden paths");
            }
            using var other = KeyAgreement.NewKey();
            using var badSocket = new TcpClient();
            try
            {
                using var invalid = await AuthenticatedClient.ConnectAsync(badSocket, "127.0.0.1", options.Port, device.PublicIdentity!, privateKey,
                    identityKem, new string('0', 64), deadline.Token);
                throw new InvalidOperationException("Accepted untrusted server key");
            }
            catch (CryptographicException) { check(true, "Incorrect pinned server identity is rejected"); }
            using var wrongDevice = new TcpClient();
            try
            {
                using var invalid = await AuthenticatedClient.ConnectAsync(wrongDevice, "127.0.0.1", options.Port, device.PublicIdentity!,
                    other.ExportPkcs8PrivateKey(), identityKem, store.ServerId, deadline.Token);
                throw new InvalidOperationException("Accepted wrong device key");
            }
            catch (CryptographicException) { check(true, "Possession of a device ID without its private key is insufficient"); }
            using (var binarySocket = new TcpClient())
            using (var binary = await AuthenticatedClient.ConnectAsync(binarySocket, "127.0.0.1", options.Port,
                device.PublicIdentity!, privateKey, identityKem, store.ServerId, deadline.Token))
            using (var rpc = new RpcClientSession(binary))
            {
                check(binary.BinaryPayloads, "Modern peers authenticate the optimized binary transfer mode");
                Task<RpcResponse> Call(RpcRequest request) => rpc.CallAsync(request, deadline.Token);
                async Task CheckWindows(UpdateTarget target, string? advertised, string get, string read, byte[] expected)
                {
                    var metadata = (await Call(new() { Operation = get })).Data;
                    var release = ClientRelease.VerifyFor(metadata, update.PublicKey, target);
                    check(advertised == ClientRelease.Current.ToString() && release.Version == ClientRelease.Current,
                        $"Encrypted Ready and signed {target} client update match the server version");
                    using var received = new MemoryStream();
                    while (received.Length < release.Size)
                    {
                        var amount = Math.Min(Wire.MaxChunk, release.Size - (int)received.Length);
                        var data = (await Call(new() { Operation = read, Offset = received.Length, Count = amount })).Data;
                        if (data?.Length != amount) throw new InvalidDataException();
                        received.Write(data);
                    }
                    received.Position = 0;
                    check(release.Matches(received) && received.ToArray().SequenceEqual(expected),
                        $"Authenticated {target} transfer preserves every block of the correct installer");
                }
                await CheckWindows(UpdateTarget.Windows11, binary.ClientUpdateVersion, "GetClientUpdate", "ReadClientUpdate", update.Package);
                await CheckWindows(UpdateTarget.Windows10, binary.Win10ClientUpdateVersion, "GetWin10ClientUpdate", "ReadWin10ClientUpdate", update.Win10Package);
                var android = AndroidRelease.Verify((await Call(new() { Operation = "GetAndroidUpdate" })).Data!, update.PublicKey);
                check(binary.AndroidUpdateBuild == ClientReleaseFixture.AndroidBuild && android.Build == binary.AndroidUpdateBuild &&
                    android.Version == ClientRelease.Current, "Android and Windows updates advertise distinct signed release identities");
                using (var received = new MemoryStream())
                {
                    while (received.Length < android.Size)
                    {
                        int count = Math.Min(Wire.MaxChunk, android.Size - (int)received.Length);
                        var data = (await Call(new() { Operation = "ReadAndroidUpdate", Offset = received.Length, Count = count })).Data;
                        if (data?.Length != count) throw new InvalidDataException();
                        received.Write(data);
                    }
                    received.Position = 0;
                    check(android.Matches(received), "An encrypted multi-block APK download matches the signed Android package");
                }
                foreach (var invalid in new RpcRequest[] {
                    new() { Operation = "GetAndroidUpdate", Path = "/Team/private" },
                    new() { Operation = "GetAndroidUpdate", Count = 1 },
                    new() { Operation = "ReadAndroidUpdate", Offset = android.Size - 1, Count = 2 },
                    new() { Operation = "ReadAndroidUpdate", Offset = long.MaxValue, Count = 10 },
                    new() { Operation = "ReadAndroidUpdate", Count = Wire.MaxChunk + 1 },
                    new() { Operation = "ReadAndroidUpdate", Count = 1, Data = [1] },
                    new() { Operation = "GetClientUpdate", Path = "/Team/private" },
                    new() { Operation = "ReadClientUpdate", Offset = update.Package.Length, Count = 1 },
                    new() { Operation = "ReadClientUpdate", Offset = long.MaxValue, Count = 10 },
                    new() { Operation = "ReadClientUpdate", Count = 1, Data = [1] },
                    new() { Operation = "GetWin10ClientUpdate", Path = "/Team/private" },
                    new() { Operation = "GetWin10ClientUpdate", Count = 1 },
                    new() { Operation = "ReadWin10ClientUpdate", Offset = update.Win10Package.Length, Count = 1 },
                    new() { Operation = "ReadWin10ClientUpdate", Offset = long.MaxValue, Count = 10 },
                    new() { Operation = "ReadWin10ClientUpdate", Count = 1, Data = [1] } })
                {
                    try { await Call(invalid); throw new Exception("Accepted invalid client update request."); }
                    catch (RemoteException e) when (e.Code == "InvalidParameter") { }
                }
                check(true, "Update RPCs reject alternate paths, payloads and invalid ranges");
                store.Update(s =>
                {
                    int index = s.Shares.FindIndex(x => x.Name == "Team");
                    return s.Shares[index] = s.Shares[index] with { Compression = true };
                });
                var handle = (await Call(new()
                {
                    Operation = "Open",
                    Path = "/Team/pipeline.bin",
                    Mode = FileMode.CreateNew,
                    Access = AccessMask.GenericRead | AccessMask.GenericWrite,
                    Share = FileShare.ReadWrite | FileShare.Delete
                })).Handle;
                await transport.SendAsync(new RpcRequest
                {
                    Operation = "Open", Path = "/Team/pipeline.bin", Access = AccessMask.WriteData,
                    Share = FileShare.ReadWrite | FileShare.Delete
                }, deadline.Token);
                check((await transport.ReceiveAsync<RpcResponse>(deadline.Token)).Error == "SharingViolation" &&
                    audit.Recent().Any(entry => entry.Result == "SharingViolation" && entry.Target == "/Team/pipeline.bin" &&
                        entry.Detail?.Contains(device.Name, StringComparison.Ordinal) == true),
                    "A conflicting writer receives SharingViolation and the server audit identifies the device holding the file");
                var payload = RandomNumberGenerator.GetBytes(Wire.MaxChunk);
                payload.AsSpan(0, Wire.MaxChunk / 2).Clear();
                var sentBefore = binary.BytesEncrypted;
                await Call(new()
                {
                    Operation = "Write",
                    FileCompression = true,
                    Handle = handle,
                    Data = payload
                });
                check(binary.SupportsCompression && binary.BytesEncrypted - sentBefore < Wire.MaxChunk * 3 / 4,
                    "Compressed file write reduces authenticated bytes on the wire");
                var concurrent = await Task.WhenAll(Enumerable.Range(0, 64).Select(async index =>
                {
                    var offset = index * 7919 % (payload.Length - 4096);
                    var response = await Call(new()
                    {
                        Operation = "Read",
                        Handle = handle,
                        Offset = offset,
                        FileCompression = true,
                        Count = 4096
                    });
                    return response.Data!.AsSpan().SequenceEqual(payload.AsSpan(offset, 4096));
                }));
                check(concurrent.All(x => x), "64 concurrent encrypted reads correlate correctly across the bounded request window");
                var shortRead = await Call(new()
                {
                    Operation = "Read",
                    Handle = handle,
                    Offset = payload.Length - 7,
                    Count = 4096
                });
                check(shortRead.Data!.Length == 7 && shortRead.Data.AsSpan().SequenceEqual(payload.AsSpan(payload.Length - 7)),
                    "Pooled server reads return exactly the available data at EOF");
                var eof = await Call(new()
                {
                    Operation = "Read",
                    Handle = handle,
                    Offset = payload.Length,
                    Count = 4096
                });
                check(eof.Data is { Length: 0 }, "Pooled EOF responses contain no stale buffer data");
                var write = Call(new()
                {
                    Operation = "Write",
                    Handle = handle,
                    Data = "abcde"u8.ToArray()
                });
                var beforeResize = Call(new()
                {
                    Operation = "Read",
                    Handle = handle,
                    Count = 5
                });
                var resize = Call(new()
                {
                    Operation = "Resize",
                    Handle = handle,
                    Length = 3
                });
                var afterResize = Call(new()
                {
                    Operation = "Read",
                    Handle = handle,
                    Count = 5
                });
                await Task.WhenAll(write, beforeResize, resize, afterResize);
                check(beforeResize.Result.Data!.AsSpan().SequenceEqual("abcde"u8) && afterResize.Result.Data!.AsSpan().SequenceEqual("abc"u8),
                    "Pipelined mutations preserve write/read/resize ordering");
                await Call(new()
                {
                    Operation = "Close",
                    Handle = handle
                });
                var parallelPings = await Task.WhenAll(Enumerable.Range(0, 32).Select(_ => Call(new() { Operation = "Ping" })));
                check(parallelPings.All(x => x.Error is null), "The request window remains usable after concurrent IO and close");
            }
            var summary = transfers.Snapshot(store);
            check(summary.Aggregate.ReadBytes == 7 + 64 * 4096 + 7 + 5 + 3 &&
                summary.Aggregate.WriteBytes == 5 + Wire.MaxChunk + 5 &&
                summary.Devices.Single(d => d.Id == device.Id).Traffic.ReadBytes == summary.Aggregate.ReadBytes &&
                summary.Devices.Where(d => d.Id != device.Id).All(d => d.Traffic is { ReadBytes: 0, WriteBytes: 0 }),
                "Concurrent binary replies count actual file bytes, including a short read and zero-byte EOF");
            await ServerTransferSelfTests.CheckDeviceAccountingAsync(options, store, device, transfers, ledger, totalsPath, check, deadline.Token);
            await NetworkRelaySelfTests.RunAsync(options, store, device, privateKey, identityKem, check, deadline.Token);
            await VpnRouterSelfTests.RunAsync(options, store, service, check, deadline.Token);
            store.Update(s => { var d = s.Devices.Single(x => x.Id == device.Id); s.Devices[s.Devices.IndexOf(d)] = d with { Enabled = false }; return true; });
            try
            {
                await transport.ReceiveAsync<RpcResponse>(deadline.Token);
                throw new InvalidOperationException("A blocked device retained a live transport.");
            }
            catch (IOException) { check(true, "Revocation closes an idle authenticated connection without another request"); }
        }
        finally { await service.StopAsync(CancellationToken.None); }
    }
}
