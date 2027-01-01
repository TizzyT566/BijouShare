using Android.App;
using Android.Content;
using Android.Database;
using Android.OS;
using Android.OS.Storage;
using Android.Provider;
using Android.Systems;
using Android.Webkit;
using BijouShare.Client;
using BijouShare.Shared;
using Permission = BijouShare.Shared.Permission;
using Handler = Android.OS.Handler;

namespace BijouShare.Mobile;

[ContentProvider([Phone.Authority], Exported = true, GrantUriPermissions = true,
    Permission = "android.permission.MANAGE_DOCUMENTS")]
[IntentFilter(["android.content.action.DOCUMENTS_PROVIDER"])]
public sealed class DriveProvider : DocumentsProvider
{
    private static readonly string[] RootColumns = ["root_id", "document_id", "title", "flags", "icon", "mime_types"];
    private static readonly string[] Columns = ["document_id", "_display_name", "mime_type", "_size", "last_modified", "flags"];
    public override bool OnCreate() => true;

    internal static string Mime(string name, Dictionary<string, string>? known = null)
    {
        var extension = Path.GetExtension(name).TrimStart('.');
        if (known != null && known.TryGetValue(extension, out var cached)) return cached;
        var mime = MimeTypeMap.Singleton?.GetMimeTypeFromExtension(extension.ToLowerInvariant()) ?? "application/octet-stream";
        if (known != null && known.Count < 128) known[extension] = mime;
        return mime;
    }

    private static T Call<T>(Func<T> action)
    {
        try
        {
            // Local provider calls may arrive on the activity's synchronization context.
            return SynchronizationContext.Current == null ? action() : Task.Run(action).GetAwaiter().GetResult();
        }
        catch (Exception e) { throw new Java.IO.FileNotFoundException(DirectoryClient.Describe(e)); }
    }

    public override ICursor QueryRoots(string[]? projection) => Call(() =>
    {
        var fields = projection ?? RootColumns;
        var cursor = new MatrixCursor(fields);
        if (Phone.Client.Configured)
            foreach (var drive in Phone.Client.Current.Drives)
            {
                using var row = cursor.NewRow()!;
                foreach (var key in fields)
                    row.Add(key switch
                    {
                        "root_id" or "document_id" => new Java.Lang.String(drive.Id.ToString("N")),
                        "title" => new Java.Lang.String(drive.Name),
                        "summary" => new Java.Lang.String("BijouShare"),
                        "mime_types" => new Java.Lang.String("*/*"),
                        "flags" => Java.Lang.Integer.ValueOf((int)(DocumentRootFlags.SupportsCreate | DocumentRootFlags.SupportsIsChild)),
                        "icon" => Java.Lang.Integer.ValueOf(Resource.Drawable.diamond),
                        _ => null
                    });
            }
        return cursor;
    });

    private MatrixCursor Rows(string[]? projection, IReadOnlyList<Item> items)
    {
        var fields = projection ?? Columns;
        var cursor = new MatrixCursor(fields, items.Count);
        var types = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in items)
        {
            DocumentContractFlags flags = 0;
            if (!item.Doc.Root)
            {
                if (item.Directory && (item.Rights & (Permission.CreateFiles | Permission.CreateDirectories)) != 0)
                    flags |= DocumentContractFlags.DirSupportsCreate;
                if (!item.Directory && item.Has(Permission.WriteData)) flags |= DocumentContractFlags.SupportsWrite;
                if (item.CanRename) flags |= DocumentContractFlags.SupportsRename | DocumentContractFlags.SupportsMove;
                if (item.CanDelete) flags |= DocumentContractFlags.SupportsDelete;
            }
            using var row = cursor.NewRow()!;
            foreach (var key in fields)
            {
                Java.Lang.Object? value = key switch
                {
                    "document_id" => new Java.Lang.String(item.Doc.ToString()),
                    "_display_name" => new Java.Lang.String(item.Name),
                    "mime_type" => new Java.Lang.String(item.Directory ? DocumentsContract.Document.MimeTypeDir! : Mime(item.Name, types)),
                    "_size" when !item.Directory => Java.Lang.Long.ValueOf(item.Size),
                    "last_modified" when item.Modified > 0 => Java.Lang.Long.ValueOf(item.Modified),
                    "flags" => Java.Lang.Integer.ValueOf((int)flags),
                    _ => null
                };
                row.Add(value);
                // MatrixCursor now owns the Java reference. Release each new
                // string's managed peer immediately for large media folders.
                if (value is Java.Lang.String text) text.Dispose();
            }
        }
        cursor.SetNotificationUri(Context!.ContentResolver!, Android.Net.Uri.Parse("content://" + Phone.Authority + "/document")!);
        return cursor;
    }

    public override ICursor QueryDocument(string? documentId, string[]? projection) =>
        Call(() => Rows(projection, [Phone.Files.Stat(Document.Parse(documentId)).GetAwaiter().GetResult()]));

    public override ICursor QueryChildDocuments(string? parentDocumentId, string[]? projection, string? sortOrder) =>
        Call(() =>
        {
            var parent = Document.Parse(parentDocumentId);
            var files = Phone.Files;
            var list = files.List(parent);
            if (parent.Site != null || list.IsCompleted || Task.WhenAny(list, Task.Delay(800)).GetAwaiter().GetResult() == list)
                return Rows(projection, list.GetAwaiter().GetResult());

            // Don't hold a picker thread for an offline server. Return the
            // connected locations now and refresh as discovery completes.
            var partial = Rows(projection, files.Locations(parent.Drive));
            var extras = new Bundle();
            extras.PutBoolean(DocumentsContract.ExtraLoading, true);
            partial.Extras = extras;
            _ = FinishDiscovery(list);
            return partial;
        });

    private static async Task FinishDiscovery(Task<List<Item>> list)
    {
        try { await list; }
        catch (Exception) { /* A drive or connection can disappear during discovery. */ }
        Phone.NotifyFiles();
    }

    public override bool IsChildDocument(string? parentDocumentId, string? documentId)
    {
        try { return Document.Parse(parentDocumentId).Contains(Document.Parse(documentId)); }
        catch (Exception) { return false; }
    }

    public override string CreateDocument(string? parentDocumentId, string? mimeType, string? displayName) => Call(() =>
    {
        var doc = Document.Parse(parentDocumentId).Child(displayName!);
        Phone.Files.Create(doc, mimeType == DocumentsContract.Document.MimeTypeDir).GetAwaiter().GetResult();
        Phone.NotifyFiles();
        return doc.ToString();
    });

    public override void DeleteDocument(string? documentId) => Call(() =>
    {
        var doc = Document.Parse(documentId);
        var info = Phone.Files.Stat(doc).GetAwaiter().GetResult();
        Phone.Files.Remove(doc, info.Directory).GetAwaiter().GetResult();
        RevokeDocumentPermission(documentId!);
        Phone.NotifyFiles();
        return true;
    });

    public override string RenameDocument(string? documentId, string? displayName) => Call(() =>
    {
        var doc = Document.Parse(documentId);
        return Move(doc, doc.Parent!.Value.Child(displayName!));
    });

    public override string MoveDocument(string? sourceDocumentId, string? sourceParentDocumentId, string? targetParentDocumentId) => Call(() =>
    {
        var from = Document.Parse(sourceDocumentId);
        if (from.Parent != Document.Parse(sourceParentDocumentId)) throw new UnauthorizedAccessException();
        return Move(from, Document.Parse(targetParentDocumentId).Child(from.Path.Split('/')[^1]));
    });

    private string Move(Document from, Document to)
    {
        Phone.Files.Move(from, to).GetAwaiter().GetResult();
        RevokeDocumentPermission(from.ToString());
        Phone.NotifyFiles();
        return to.ToString();
    }

    public override ParcelFileDescriptor OpenDocument(string? documentId, string? mode, CancellationSignal? signal) => Call(() =>
    {
        signal?.ThrowIfCanceled();
        var doc = Document.Parse(documentId);
        var worker = new HandlerThread("BijouShare file");
        var file = Phone.Files.OpenDocument(doc, mode).GetAwaiter().GetResult();
        try
        {
            worker.Start();
            signal?.ThrowIfCanceled();
            var storage = (StorageManager)Context!.GetSystemService(Context.StorageService)!;
            var access = mode == "r" ? ParcelFileMode.ReadOnly :
                mode is "rw" or "rwt" ? ParcelFileMode.ReadWrite : ParcelFileMode.WriteOnly;
            var proxy = new Proxy(file, worker, mode is "w" or "wt" or "rwt");
            return storage.OpenProxyFileDescriptor(access, proxy, new Handler(worker.Looper!))
                ?? throw new IOException("Could not create a file descriptor.");
        }
        catch
        {
            worker.QuitSafely();
            file.DisposeAsync().AsTask().GetAwaiter().GetResult();
            throw;
        }
    });

    // One serialized Android handler per file. Open once, preserve the authenticated
    // handle across seeks and use the same generation checks as the desktop client.
    private sealed class Proxy(RemoteFile file, HandlerThread thread, bool truncated) : ProxyFileDescriptorCallback
    {
        private bool dirty = truncated;
        public override long OnGetSize() => Io(() => file.Size().GetAwaiter().GetResult());
        public override int OnRead(long offset, int size, byte[]? data) =>
            Io(() => file.Read(offset, data.AsMemory(0, size)).GetAwaiter().GetResult());
        public override int OnWrite(long offset, int size, byte[]? data) => Io(() =>
        {
            file.Write(offset, data!, size).GetAwaiter().GetResult();
            dirty = true;
            return size;
        });
        public override void OnFsync() => Io(() => file.Command(new() { Operation = "Flush" }).GetAwaiter().GetResult());
        private static T Io<T>(Func<T> work)
        {
            try { return work(); }
            catch (BijouShare.Shared.RemoteException error)
            {
                throw new ErrnoException("BijouShare", error.Code switch
                {
                    "AccessDenied" => OsConstants.Eacces,
                    "InvalidHandle" => OsConstants.Ebadf,
                    "DiskFull" => OsConstants.Enospc,
                    "LockViolation" or "SharingViolation" => OsConstants.Ebusy,
                    "Timeout" => OsConstants.Etimedout,
                    _ => OsConstants.Eio
                });
            }
            catch (Exception) { throw new ErrnoException("BijouShare", OsConstants.Eio); }
        }
        public override void OnRelease()
        {
            try { file.DisposeAsync().AsTask().GetAwaiter().GetResult(); }
            catch (Exception) { /* Android has already closed this descriptor. */ }
            finally
            {
                thread.QuitSafely();
                try
                {
                    if (dirty) Phone.NotifyFiles();
                    Phone.Client.Checkpoint();
                }
                catch (Exception) { Android.Util.Log.Warn("BijouShare", "Could not persist the latest transfer totals."); }
            }
        }
    }
}
