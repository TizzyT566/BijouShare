using System.ComponentModel;
using System.Runtime.InteropServices;
using BijouShare.Shared;

namespace BijouShare.Server;

internal static class FileConfinementSelfTests
{
    internal static void Run(StateStore store, FileService files, Device device, string root, Action<bool, string> check)
    {
        const string path = "/Team/confinement";
        const FileShare sharing = FileShare.ReadWrite | FileShare.Delete;
        var session = Guid.NewGuid();
        RpcResponse Call(RpcRequest request) => files.Execute(session, device.Id, request, device);
        void Denied(RpcRequest request)
        {
            try { Call(request); }
            catch (Exception ex) when (FileService.ErrorCode(ex) == "AccessDenied") { return; }
            catch (Exception ex)
            {
                throw new InvalidOperationException($"{request.Operation} {request.Mode} on {request.Path} disclosed {FileService.ErrorCode(ex)}.", ex);
            }
            throw new InvalidOperationException($"Unauthorized {request.Operation} {request.Mode} succeeded on {request.Path}.");
        }

        var local = Directory.CreateDirectory(Path.Combine(root, "share", "confinement")).FullName;
        var restricted = Directory.CreateDirectory(Path.Combine(local, "private")).FullName;
        var outside = Directory.CreateDirectory(Path.Combine(root, "outside-export")).FullName;
        var externalFile = Path.Combine(outside, "secret.txt");
        File.WriteAllText(externalFile, "outside");
        File.WriteAllText(Path.Combine(restricted, "secret.txt"), "hidden");
        File.WriteAllText(Path.Combine(local, "visible.txt"), "visible");
        var hiddenShare = new ExportShare(Guid.NewGuid(), "Unlisted", outside, true);
        var original = store.Update(state =>
        {
            var team = state.Shares.Single(s => s.Name == "Team");
            var index = state.Rules.FindIndex(r => r.ShareId == team.Id && r.GroupId == device.GroupIds.Single());
            var rule = state.Rules[index];
            state.Rules[index] = rule with
            {
                AdditionalScopes = [.. rule.AdditionalScopes, new("confinement/private", 0, Permission.FullControl, true)]
            };
            state.Shares.Add(hiddenShare);
            return rule;
        });
        try
        {
            foreach (var parent in new[] { "/Unlisted", "/NoSuchShare", path + "/private" })
            {
                foreach (var target in new[] { parent, parent + "/secret.txt", parent + "/absent.txt" })
                {
                    foreach (var op in new[] { "Stat", "Security", "List", "CanDelete" })
                        Denied(new() { Operation = op, Path = target });
                    foreach (var mode in new[] { FileMode.Open, FileMode.CreateNew, FileMode.OpenOrCreate })
                        Denied(new() { Operation = "Open", Path = target, Access = AccessMask.GenericRead, Mode = mode });
                    // SYNCHRONIZE requests otherwise require no file data rights.
                    Denied(new() { Operation = "Open", Path = target, Access = 0x00100000 });
                }
                foreach (var leaf in new[] { "secret.txt", "absent.txt" })
                    Denied(new() { Operation = "Move", Path = path + "/visible.txt", Destination = parent + "/" + leaf });
            }
            check(true, "Unauthorized shares and subtrees return the same denial for existing and missing targets, including rename destinations");
            CheckShortName(store, device.GroupIds.Single(), Denied, check);

            var link = Path.Combine(local, "alias.txt");
            if (!CreateHardLinkW(link, externalFile, 0)) throw new Win32Exception(Marshal.GetLastPInvokeError());
            try
            {
                var alias = path + "/alias.txt";
                foreach (var op in new[] { "Stat", "Security", "CanDelete", "Attributes", "Times" })
                    Denied(new() { Operation = op, Path = alias, Attributes = FileAttributes.Hidden, LastWriteTime = DateTime.UnixEpoch });
                foreach (var mode in new[] { FileMode.Open, FileMode.Create, FileMode.Truncate, FileMode.CreateNew })
                    Denied(new() { Operation = "Open", Path = alias, Access = AccessMask.GenericRead | AccessMask.GenericWrite, Mode = mode });
                Denied(new() { Operation = "Move", Path = alias, Destination = path + "/renamed.txt" });
                Denied(new() { Operation = "Move", Path = path + "/visible.txt", Destination = alias, Replace = true });
                check(File.Exists(link) && File.ReadAllText(externalFile) == "outside" &&
                    !File.GetAttributes(externalFile).HasFlag(FileAttributes.Hidden),
                    "A hard link to an unpermitted file cannot disclose metadata, truncate, overwrite or move the file");
                var page = Call(new() { Operation = "List", Path = path, Count = 1 });
                var pastEnd = Call(new() { Operation = "List", Path = path, Count = 1, Offset = 1 });
                check(page.Entries is [{ Name: "visible.txt" }] && page.Length == 1 && !page.More &&
                    pastEnd.Entries is { Count: 0 } && pastEnd.Length == 1 && !pastEnd.More,
                    "Directory pagination excludes denied children and hard links from names, offsets and continuation flags");
            }
            finally { File.Delete(link); }

            // A successful open must not grant permanent access if another
            // program later gives that same file a second name outside the share.
            var read = Call(new() { Operation = "Open", Path = path + "/visible.txt",
                Access = AccessMask.GenericRead, Share = sharing }).Handle;
            var secondName = Path.Combine(outside, "second-name.txt");
            if (!CreateHardLinkW(secondName, Path.Combine(local, "visible.txt"), 0))
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            try { Denied(new() { Operation = "Read", Handle = read, Count = 1 }); }
            finally
            {
                files.ReleaseSession(session);
                File.Delete(secondName);
            }
            check(true, "Adding an external hard link after a successful open revokes reads through the original handle");

            // An independently renamed file can leave the share while its old
            // name still resolves to a perfectly permissible replacement.
            foreach (var operation in new[] { "Read", "Write", "Resize", "Stat", "Cleanup", "Close" })
            {
                var name = $"relocated-{operation}.txt";
                var source = Path.Combine(local, name);
                var moved = Path.Combine(outside, name);
                File.WriteAllText(source, "original");
                var handle = Call(new() { Operation = "Open", Path = path + "/" + name,
                    Access = operation is "Cleanup" or "Close" ? AccessMask.Delete : AccessMask.GenericRead | AccessMask.GenericWrite,
                    Share = sharing }).Handle;
                try
                {
                    try { File.Move(source, moved); }
                    catch (IOException ex) when ((ex.HResult & 0xffff) == 32) { continue; }
                    File.WriteAllText(source, "replacement");
                    Denied(new() { Operation = operation, Handle = handle, Count = 1, Data = operation == "Write" ? [42] : null,
                        DeleteOnClose = operation is "Cleanup" or "Close" });
                }
                finally { files.ReleaseSession(session); }
                check(File.ReadAllText(moved) == "original" && File.ReadAllText(source) == "replacement",
                    $"{operation} cannot follow an existing handle outside the export or confuse it with a replacement");
            }
        }
        finally
        {
            files.ReleaseSession(session);
            store.Update(state =>
            {
                state.Shares.RemoveAll(s => s.Id == hiddenShare.Id);
                state.Rules[state.Rules.FindIndex(r => r.Id == original.Id)] = original;
                return true;
            });
        }
    }

    private static void CheckShortName(StateStore store, Guid group, Action<RpcRequest> denied, Action<bool, string> check)
    {
        // The user's temporary volume can support 8.3 names even if the test
        // checkout lives on a volume where short-name creation is disabled.
        var temporary = Directory.CreateTempSubdirectory("BijouShare-alias-");
        const string folder = "Private directory with a long name";
        var directory = Directory.CreateDirectory(Path.Combine(temporary.FullName, folder));
        var file = Path.Combine(directory.FullName, "secret.txt");
        var id = Guid.NewGuid();
        try
        {
            File.WriteAllText(file, "hidden");
            var buffer = new char[32768];
            uint count = GetShortPathNameW(directory.FullName, buffer, (uint)buffer.Length);
            if (count == 0 || count >= buffer.Length) throw new Win32Exception(Marshal.GetLastPInvokeError());
            var alias = Path.GetFileName(new string(buffer, 0, (int)count));
            if (alias.Equals(folder, StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine("SKIP: The temporary volume does not generate 8.3 names.");
                return;
            }
            store.Update(s =>
            {
                s.Shares.Add(new(id, "AliasFixture", WindowsPaths.Canonical(temporary.FullName), true));
                s.Rules.Add(new AccessRule(Guid.NewGuid(), group, id, "", Permission.FullControl, 0, true)
                {
                    AdditionalScopes = [new(folder, 0, Permission.FullControl, true)]
                });
                return true;
            });
            denied(new() { Operation = "Stat", Path = $"/AliasFixture/{alias}/secret.txt" });
            denied(new() { Operation = "Open", Path = $"/AliasFixture/{alias}/missing.txt", Mode = FileMode.CreateNew, Access = AccessMask.GenericWrite });
            check(!File.Exists(Path.Combine(directory.FullName, "missing.txt")),
                "A short directory alias cannot bypass a canonical denial for existing or missing children");
        }
        finally
        {
            store.Update(s =>
            {
                s.Rules.RemoveAll(r => r.ShareId == id);
                s.Shares.RemoveAll(p => p.Id == id);
                return true;
            });
            temporary.Delete(true);
        }
    }

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateHardLinkW(string name, string existing, nint securityAttributes);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetShortPathNameW(string path, [Out] char[] buffer, uint length);
}
