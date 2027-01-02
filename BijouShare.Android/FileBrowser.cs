using Android.App;
using Android.Content;
using Android.Provider;
using Android.Views;
using Android.Widget;
using Icons = BijouShare.Mobile.Resource.Drawable;
using BijouShare.Client;
using BijouShare.Shared;
using Uri = Android.Net.Uri;

namespace BijouShare.Mobile;

public sealed partial class MainActivity
{
    private ListView fileList = null!;
    private LinearLayout fileHeader = null!;
    private CancellationTokenSource? listing;
    private readonly Dictionary<Document, (int First, int Top)> parents = [];

    private void StopBrowsing()
    {
        listing?.Cancel();
        listing = null;
        if (folder == null) parents.Clear();
    }

    private void BuildFileList(LinearLayout root)
    {
        // Keep the header in the same scroll surface so the list can recycle offscreen rows.
        fileList = new ListView(this) { Divider = null, DividerHeight = 0, ItemsCanFocus = true };
        fileList.SetBackgroundColor(Dark);
        fileList.SetPadding(Dp(16), 0, Dp(16), Dp(26));
        fileList.SetClipToPadding(false);
        fileHeader = Stack();
        fileHeader.SetPadding(0, Dp(10), 0, Dp(6));
        fileList.AddHeaderView(fileHeader, null, false);
        root.AddView(fileList, new LinearLayout.LayoutParams(Fill, 0, 1));
    }

    private async void Browse(Document doc, int currentPage, bool keep)
    {
        parents.Remove(doc, out var saved);
        int first = keep ? fileList.FirstVisiblePosition : saved.First;
        int offset = keep ? fileList.GetChildAt(0)?.Top ?? 0 : saved.Top;
        fileList.Adapter = new FileAdapter(this, []);
        var header = Stack(fileHeader, true);
        BackButton(header, "Up one folder", OnBackPressed);
        var title = Label(header, "Shares", Compact ? 19 : 23, true, true);
        title.SetMaxLines(2);
        title.Ellipsize = Android.Text.TextUtils.TruncateAt.End;
        var trail = Label(fileHeader, "", 12);
        var actions = Stack(fileHeader, true);
        actions.SetMinimumHeight(Dp(38));
        var status = Label(actions, "Reading folder…", 13, flex: true);
        using var view = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        listing = view;
        try
        {
            void ShowLocation()
            {
                var client = Phone.Client;
                var drive = client.Current.Drives.First(d => d.Id == doc.Drive);
                var root = client.Locations(doc.Drive, includePending: true)
                    .FirstOrDefault(l => l.Document == (doc with { Path = "" }));
                var name = root?.Name ?? "Shared files";
                title.Text = doc.Root ? name : doc.Path[(doc.Path.LastIndexOf('/') + 1)..];
                var parent = doc.Root ? "" : doc.Path[..doc.Path.LastIndexOf('/')].Replace("/", "  ›  ");
                trail.Text = doc.Root ? drive.Name : $"{drive.Name}  ›  {name}{parent}";
            }
            ShowLocation();
            var (info, rows) = await Task.Run(async () =>
            {
                var files = Phone.Files;
                var parent = files.Stat(doc);
                var children = files.List(doc, stopAfterPage: view.Token);
                await Task.WhenAll(parent, children);
                view.Token.ThrowIfCancellationRequested();
                var items = await children;
                var names = StringComparer.CurrentCultureIgnoreCase;
                items.Sort((a, b) => a.Directory == b.Directory
                    ? names.Compare(a.Name, b.Name) : b.Directory.CompareTo(a.Directory));
                return (await parent, items);
            }, view.Token);
            if (page != currentPage || lifetime.IsCancellationRequested) return;
            ShowLocation();
            if (!doc.Root)
            {
                if (info.Has(Permission.CreateDirectories))
                    ActionButton(Narrow ? fileHeader : actions, "New folder", () => Ask("New folder", "", "Folder name",
                        name => Modify(doc, ct => Phone.Files.Create(doc.Child(name), true, ct)), submit: "Create"), icon: Icons.bs_plus);
                if (info.Has(Permission.CreateFiles))
                    ActionButton(Compact ? fileHeader : header, "Upload", () =>
                    {
                        if (busy) throw new IOException("Wait for the current operation to finish.");
                        pendingUpload = doc;
                        Launch(new Intent(Intent.ActionOpenDocument).AddCategory(Intent.CategoryOpenable)!
                            .SetType("*/*")!, PickUpload);
                    }, true, icon: Icons.bs_upload);
            }
            status.Text = rows.Count == 0 ? "This folder is empty." : rows.Count == 1 ? "1 item" : $"{rows.Count:N0} items";
            if (rows.Count == 0) return;
            fileList.Adapter = new FileAdapter(this, rows);
            if (first > 0 || offset != 0)
                fileList.SetSelectionFromTop(Math.Clamp(first, 0, rows.Count), offset);
        }
        catch (Exception ex)
        {
            if (!view.IsCancellationRequested && page == currentPage)
            {
                status.Text = DirectoryClient.Describe(ex);
                ActionButton(fileHeader, "Try again", Reload, icon: Icons.bs_refresh);
            }
        }
        finally { if (listing == view) listing = null; }
    }

    private sealed class FileAdapter(MainActivity owner, List<Item> rows) : BaseAdapter<Item>
    {
        public override int Count => rows.Count;
        public override Item this[int position] => rows[position];
        public override long GetItemId(int position) => position;

        public override View GetView(int position, View? convertView, ViewGroup? parent)
        {
            var row = convertView as FileRow ?? new FileRow(owner);
            row.Bind(rows[position], position == 0, position == rows.Count - 1);
            return row;
        }
    }

    private sealed class FileRow : LinearLayout
    {
        private readonly LinearLayout open;
        private readonly ImageView icon, next;
        private readonly ImageButton options;
        private readonly TextView title, detail;
        private readonly View separator;
        private readonly int radius;
        private Item item = null!;

        public FileRow(MainActivity owner) : base(owner)
        {
            Orientation = Android.Widget.Orientation.Vertical;
            radius = owner.Dp(15);
            int side = owner.Dp(owner.Compact ? 11 : 14);
            SetPadding(side, 0, side, 0);
            Background = owner.Tile(Panel, 0);
            owner.Divider(this, 0);
            separator = GetChildAt(0)!;
            var row = owner.Stack(this, true);
            open = owner.Expand(row, true);
            open.SetMinimumHeight(owner.Dp(57));
            icon = owner.Icon(open, Icons.bs_file, 35, 11, true);
            var text = owner.Expand(open);
            title = owner.Label(text, "", 14, true);
            detail = owner.Label(text, "", 12);
            next = owner.Icon(open, Icons.bs_next, 17, tint: Muted);
            // Install handlers once. Both actions must target the currently bound item.
            owner.Tappable(open, "", () => owner.OpenItem(item));
            options = owner.IconAction(row, Icons.bs_options, "", () => owner.Options(item));
        }

        public void Bind(Item value, bool first, bool last)
        {
            item = value;
            float top = first ? radius : 0, bottom = last ? radius : 0;
            ((Android.Graphics.Drawables.GradientDrawable)Background!).SetCornerRadii(
                [top, top, top, top, bottom, bottom, bottom, bottom]);
            separator.Visibility = first ? ViewStates.Gone : ViewStates.Visible;
            var (symbol, tone) = FileIcon(item.Name, item.Directory);
            icon.SetImageResource(symbol);
            icon.SetColorFilter(tone);
            ((Android.Graphics.Drawables.GradientDrawable)icon.Background!).SetColor(Wash(tone));
            title.Text = item.Name;
            detail.Text = item.Directory ? item.Doc.Share ? "Shared folder" : "Folder" : Bytes(item.Size);
            next.Visibility = item.Directory ? ViewStates.Visible : ViewStates.Gone;
            open.ContentDescription = "Open " + item.Name;
            options.Visibility = item.CanCopy || item.CanRename || item.CanDelete ? ViewStates.Visible : ViewStates.Gone;
            options.ContentDescription = options.TooltipText = "Options for " + item.Name;
        }
    }

    private static (int Symbol, Android.Graphics.Color Tone) FileIcon(string name, bool directory) =>
        directory ? (Icons.bs_folder, Amber) : Path.GetExtension(name).ToLowerInvariant() switch
        {
            ".mp4" or ".avi" or ".mkv" or ".mov" or ".webm" or ".m4v" => (Icons.bs_video, Violet),
            ".wav" or ".mp3" or ".m4a" or ".ogg" or ".flac" or ".aac" => (Icons.bs_audio, Violet),
            ".png" or ".jpg" or ".jpeg" or ".webp" or ".gif" or ".heic" or ".avif" => (Icons.bs_picture, Mint),
            ".zip" or ".rar" or ".7z" or ".tar" or ".gz" => (Icons.bs_archive, Amber),
            _ => (Icons.bs_file, Blue)
        };

    private void OpenItem(Item item)
    {
        if (item.Directory)
        {
            if (folder is { } parent) parents[parent] = (fileList.FirstVisiblePosition, fileList.GetChildAt(0)?.Top ?? 0);
            folder = item.Doc;
            Render();
            return;
        }
        if (!item.CanCopy) throw new UnauthorizedAccessException("You don't have permission to read this file.");
        var uri = DocumentsContract.BuildDocumentUri(Phone.Authority, item.Doc.ToString());
        var view = new Intent(Intent.ActionView).SetDataAndType(uri, DriveProvider.Mime(item.Name))!
            .AddFlags(ActivityFlags.GrantReadUriPermission);
        try { StartActivity(view); }
        catch (ActivityNotFoundException) { Options(item); }
    }

    private void Options(Item item)
    {
        var options = new Dictionary<string, Action>();
        if (item.CanCopy)
            options["Save a copy"] = () =>
            {
                if (busy) throw new IOException("Wait for the current operation to finish.");
                pendingDownload = item;
                Launch(new Intent(Intent.ActionCreateDocument).AddCategory(Intent.CategoryOpenable)!
                    .SetType(DriveProvider.Mime(item.Name))!.PutExtra(Intent.ExtraTitle, item.Name)!, PickDownload);
            };
        if (item.CanRename)
            options["Rename"] = () => Ask("Rename", item.Name, "New name",
                name =>
                {
                    if (name == item.Name) return;
                    var target = item.Doc.Parent!.Value.Child(name);
                    Modify(item.Doc.Parent!.Value, ct => Phone.Files.Move(item.Doc, target, ct), item.Doc);
                });
        if (item.CanDelete)
            options["Delete"] = () => Confirm(item.Directory ? "Delete folder?" : "Delete file?", $"{item.Name}\n\nThis removes it from the server for everyone.",
                "Delete", () => Modify(item.Doc.Parent!.Value, ct => Phone.Files.Remove(item.Doc, item.Directory, ct), item.Doc));
        if (options.Count == 0) { Toast.MakeText(this, "No actions available", ToastLength.Short)!.Show(); return; }
        Choose(item.Name, options.Keys.ToArray(), i => options.Values.ElementAt(i)());
    }

    private void Modify(Document parent, Func<CancellationToken, Task> work, Document? removed = null) => Work(async ct =>
    {
        await work(ct);
        if (removed is { } old)
        {
            // In-app changes bypass DocumentsProvider's grant revocation. An
            // old URI should not open a new file created later at the same path.
            const ActivityFlags access = ActivityFlags.GrantReadUriPermission | ActivityFlags.GrantWriteUriPermission;
            var context = Android.App.Application.Context;
            context.RevokeUriPermission(DocumentsContract.BuildDocumentUri(Phone.Authority, old.ToString())!, access);
            context.RevokeUriPermission(DocumentsContract.BuildTreeDocumentUri(Phone.Authority, old.ToString())!, access);
        }
        Phone.NotifyFiles();
    }, () =>
    {
        // Refresh only the affected directory. A transfer can complete after
        // the user opens another folder or leaves the file browser.
        if (folder == parent) Render(true);
    });

    private void Upload(Document parent, Uri uri)
    {
        Work(async ct =>
        {
            using var cursor = ContentResolver!.Query(uri, ["_display_name"], null, null, null);
            var name = cursor?.MoveToFirst() == true ? cursor.GetString(0) : null;
            var dest = parent.Child(name ?? throw new IOException("The selected file has no name."));
            using var input = ContentResolver.OpenInputStream(uri) ?? throw new IOException("Cannot open this file.");
            // CreateNew protects existing data, including a file selected from the same folder.
            await using var output = await Phone.Files.Open(dest, false, true, FileMode.CreateNew, token: ct);
            await output.CopyFrom(input, ct);
            Phone.Client.Checkpoint();
        }, () =>
        {
            Phone.NotifyFiles();
            if (folder == parent) Render(true);
            Toast.MakeText(this, "Upload complete", ToastLength.Short)!.Show();
        }, "Uploading…");
    }

    private void Download(Item source, Uri destination)
    {
        Work(async ct =>
        {
            // The system picker may point back at this file through another URI.
            // Deny writes to the source until the copy closes to prevent truncation.
            await using var input = await Phone.Files.Open(source.Doc, true, false, FileMode.Open,
                token: ct, share: FileShare.Read | FileShare.Delete);
            using var output = ContentResolver!.OpenOutputStream(destination, "wt") ?? throw new IOException("Cannot open the destination.");
            await input.CopyTo(output, ct);
            Phone.Client.Checkpoint();
        }, () => Toast.MakeText(this, "Copy saved", ToastLength.Short)!.Show(), "Saving…");
    }
}
