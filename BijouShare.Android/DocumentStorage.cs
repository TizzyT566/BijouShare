using Android.Content;
using Android.Provider;
using BijouShare.Client;
using BijouShare.Shared;
using Uri = Android.Net.Uri;

namespace BijouShare.Mobile;

// Persist only grants selected through Android's picker. A raw filesystem
// path or an opaque provider document ID is never sent to a server.
internal static class DocumentStorage
{
    internal const int MaxSelection = 100;
    private static ContentResolver Resolver => Android.App.Application.Context.ContentResolver!;
    private const ActivityFlags Read = ActivityFlags.GrantReadUriPermission;
    private const ActivityFlags Write = ActivityFlags.GrantWriteUriPermission;

    internal static Uri Local(Uri uri)
    {
        if (uri.Scheme != "content" || string.IsNullOrEmpty(uri.Authority) || uri.Authority.Contains('@') ||
            string.Equals(uri.Authority, Phone.Authority, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Choose a file or folder outside BijouShare.");
        return uri;
    }

    internal static Uri Root(Uri tree) =>
        DocumentsContract.BuildDocumentUriUsingTree(Local(tree), DocumentsContract.GetTreeDocumentId(tree)) ??
        throw new IOException("This folder is unavailable.");

    internal static string Label(Uri uri, bool file)
    {
        using var row = Resolver.Query(uri, ["_display_name", "_size"], null, null, null);
        if (row?.MoveToFirst() != true || row.GetString(0) is not { Length: > 0 } name)
            throw new IOException("Android couldn’t open the selected item.");
        if (file && (row.IsNull(1) || row.GetLong(1) < 0))
            throw new IOException("This provider doesn’t report the file size. Choose a local copy to share.");
        return name;
    }

    internal static void Keep(Uri uri, bool write)
    {
        Resolver.TakePersistableUriPermission(Local(uri), write ? Read | Write : Read);
    }

    // The same tree may be used by multiple servers and as the inbox. Remove
    // only the access no longer needed once the protected profile has changed.
    internal static void ReleaseUnused(string? address)
    {
        if (address == null) return;
        var profile = Phone.Client.Current;
        // A cancelled receive may still need this grant to close its stream
        // and delete a partial document. The last worker retries the release.
        if (profile.Destination?.Tree == address || DataDrops.UsesFolder(address)) return;
        var uri = Uri.Parse(address)!;
        var existing = Resolver.PersistedUriPermissions?.FirstOrDefault(p => uri.Equals(p.Uri));
        if (existing == null) return;
        ActivityFlags flags = existing.IsWritePermission ? Write : 0;
        if (existing.IsReadPermission && !profile.Hosted.Any(h => h.Uri == address)) flags |= Read;
        if (flags != 0)
        {
            try { Resolver.ReleasePersistableUriPermission(uri, flags); }
            catch (Java.Lang.SecurityException) { } // Already revoked by Android.
        }
    }

    internal sealed record Source(Uri Uri, string Name, long Size);

    internal static Source Inspect(Uri uri)
    {
        using var row = Resolver.Query(Local(uri), ["_display_name", "_size"], null, null, null);
        if (row?.MoveToFirst() != true || !PeerProtocol.ValidName(row.GetString(0)))
            throw new ArgumentException("Choose a file with a Windows-compatible name.");
        long size = row.IsNull(1) ? -1 : row.GetLong(1);
        if (size < 0)
        {
            using var fd = Resolver.OpenAssetFileDescriptor(uri, "r");
            size = fd?.Length ?? -1;
        }
        if (size is < 0 or > PeerProtocol.MaxFileSize) throw new IOException("Data Drop needs a known file size of up to 1 TiB.");
        return new(uri, row.GetString(0)!, size);
    }

    internal sealed record ReceivedFile(Uri Uri, string Name, string Mime, bool Confirmed);

    internal static async Task<ReceivedFile> ReceiveAsync(DropDestination target, DropOffer offer, IRemoteConnection rpc, CancellationToken token)
    {
        if (!PeerProtocol.ValidName(offer.FileName) || offer.Size is < 0 or > PeerProtocol.MaxFileSize)
            throw new InvalidDataException("Invalid incoming file.");
        var resolver = Resolver;
        var mime = DriveProvider.Mime(offer.FileName);
        Uri? file = null;
        bool saved = false, confirmed = false;
        void CheckDestination()
        {
            token.ThrowIfCancellationRequested();
            var profile = Phone.Client.Current;
            if (!profile.ReceiveDrops || profile.Destination != target) throw new OperationCanceledException();
        }
        try
        {
            CheckDestination();
            if (target.Tree is { } path)
            {
                // CreateDocument allocates a new child even when the name is
                // taken. Never resolve and open an existing child for writing.
                var root = Root(Uri.Parse(path)!);
                file = DocumentsContract.CreateDocument(resolver, root, mime, offer.FileName);
            }
            else
            {
                using var values = new ContentValues();
                values.Put("_display_name", offer.FileName);
                values.Put("mime_type", mime);
                values.Put("relative_path", Android.OS.Environment.DirectoryDownloads);
                values.Put("is_pending", 1);
                file = resolver.Insert(MediaStore.Downloads.ExternalContentUri!, values);
            }
            if (file == null) throw new IOException("Cannot create the destination file.");
            Local(file);
            using var output = resolver.OpenOutputStream(file, "w") ?? throw new IOException("Cannot open the new file.");
            await PeerClient.ReceiveAsync(rpc, offer, output, token, () =>
            {
                // Close the provider stream and publish the completed item
                // before acknowledging receipt to the sender.
                output.Close();
                CheckDestination();
                if (target.Tree == null)
                {
                    using var values = new ContentValues();
                    values.Put("is_pending", 0);
                    if (resolver.Update(file, values, null, null) != 1) throw new IOException("Couldn’t finish saving the download.");
                }
                saved = true;
                return Task.CompletedTask;
            }, Phone.Client.Meter);
            confirmed = true;
        }
        catch (Exception) when (saved)
        {
            // The local file was committed before DropFinish. A lost reply
            // must not hide it or prompt the user to download another copy.
        }
        finally
        {
            if (!saved && file != null)
            {
                try
                {
                    if (target.Tree == null) resolver.Delete(file, null, null);
                    else DocumentsContract.DeleteDocument(resolver, file);
                }
                catch (Exception) { /* A removed drive may no longer be accessible. */ }
            }
        }
        // Keep the provider's exact document, even if it renamed a duplicate.
        var name = offer.FileName;
        try { name = Label(file!, false); }
        catch (Exception) { /* A provider may not expose a display name. */ }
        return new(file!, name, mime, confirmed);
    }
}
