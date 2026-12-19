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

    private void BuildFileList(LinearLayout root)
    {
        // Keep the header in the same scroll surface so the list can recycle offscreen rows.
        fileList = new ListView(this) { Divider = null, DividerHeight = 0, ItemsCanFocus = true };
        fileList.SetPadding(Dp(16), 0, Dp(16), Dp(26));
        fileList.SetClipToPadding(false);
        fileHeader = Stack();
        fileHeader.SetPadding(0, Dp(14), 0, Dp(13));
        fileList.AddHeaderView(fileHeader, null, false);
        root.AddView(fileList, new LinearLayout.LayoutParams(Fill, 0, 1));
    }

    private async void Browse(Document doc, int currentPage, bool keep)
    {
        int first = keep ? fileList.FirstVisiblePosition : 0;
        int offset = keep ? fileList.GetChildAt(0)?.Top ?? 0 : 0;
        fileList.Adapter = new FileAdapter(this, []);
        var header = Stack(fileHeader, true);
        IconAction(header, Icons.bs_back, "Up one folder", OnBackPressed);
        Label(header, Phone.Client.Find(doc.Site!.Value).Name ?? "Shares", 21, true, true);
        if (!doc.Root) Label(fileHeader, doc.Path.Replace("/", "  /  "));
        var status = Label(fileHeader, "Reading folder…");
        try
        {
            var (info, rows) = await Task.Run(async () =>
            {
                var parent = await Phone.Files.Stat(doc, lifetime.Token);
                var children = await Phone.Files.List(doc, lifetime.Token);
                return (parent, children.OrderByDescending(i => i.Directory)
                    .ThenBy(i => i.Name, StringComparer.CurrentCultureIgnoreCase).ToArray());
            });
            if (page != currentPage || lifetime.IsCancellationRequested) return;
            if (!doc.Root)
            {
                var actions = Stack(fileHeader, true);
                if (info.Has(Permission.CreateDirectories))
                    ActionButton(actions, "New folder", () => Ask("New folder", "", "Folder name",
                        name => Modify(ct => Phone.Files.Create(doc.Child(name), true, ct)), submit: "Create"), icon: Icons.bs_plus);
                if (info.Has(Permission.CreateFiles))
                    ActionButton(actions, "Upload", () =>
                    {
                        if (busy) throw new IOException("Wait for the current operation to finish.");
                        pendingUpload = doc;
                        Launch(new Intent(Intent.ActionOpenDocument).AddCategory(Intent.CategoryOpenable)!
                            .SetType("*/*")!, PickUpload);
                    }, true, icon: Icons.bs_upload);
            }
            status.Text = rows.Length == 0 ? "This folder is empty." : rows.Length == 1 ? "1 item" : $"{rows.Length:N0} items";
            if (rows.Length == 0) return;
            fileList.Adapter = new FileAdapter(this, rows);
            if (first > 0 || offset != 0)
                fileList.SetSelectionFromTop(Math.Clamp(first, 0, rows.Length), offset);
        }
        catch (Exception ex)
        {
            if (!lifetime.IsCancellationRequested && page == currentPage) status.Text = DirectoryClient.Describe(ex);
        }
    }

    private sealed class FileAdapter(MainActivity owner, Item[] rows) : BaseAdapter<Item>
    {
        public override int Count => rows.Length;
        public override Item this[int position] => rows[position];
        public override long GetItemId(int position) => position;

        public override View GetView(int position, View? convertView, ViewGroup? parent)
        {
            var row = convertView as FileRow ?? new FileRow(owner);
            row.Bind(rows[position], position == 0, position == rows.Length - 1);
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
            radius = owner.Dp(16);
            int side = owner.Dp(owner.Compact ? 12 : 15);
            SetPadding(side, 0, side, 0);
            Background = owner.Tile(Panel, 0);
            owner.Divider(this, 0, 46);
            separator = GetChildAt(0)!;
            var row = owner.Stack(this, true);
            open = owner.Expand(row, true);
            open.SetMinimumHeight(owner.Dp(63));
            icon = owner.Icon(open, Icons.bs_file, 36, 10, true);
            var text = owner.Expand(open);
            title = owner.Label(text, "", 15, true);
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
            icon.SetImageResource(item.Directory ? Icons.bs_folder : Icons.bs_file);
            title.Text = item.Name;
            detail.Text = item.Directory ? item.Doc.Share ? "Shared folder" : "Folder" : Bytes(item.Size);
            next.Visibility = item.Directory ? ViewStates.Visible : ViewStates.Gone;
            open.ContentDescription = "Open " + item.Name;
            options.Visibility = item.Doc.Share ? ViewStates.Gone : ViewStates.Visible;
            options.ContentDescription = options.TooltipText = "Options for " + item.Name;
        }
    }

    private void OpenItem(Item item)
    {
        if (item.Directory) { folder = item.Doc; Render(); return; }
        var uri = DocumentsContract.BuildDocumentUri(Phone.Authority, item.Doc.ToString());
        var view = new Intent(Intent.ActionView).SetDataAndType(uri, DriveProvider.Mime(item.Name))!
            .AddFlags(ActivityFlags.GrantReadUriPermission);
        try { StartActivity(view); }
        catch (ActivityNotFoundException) { Options(item); }
    }

    private void Options(Item item)
    {
        var options = new Dictionary<string, Action>();
        if (!item.Directory && item.Has(Permission.ReadData))
            options["Save a copy"] = () =>
            {
                if (busy) throw new IOException("Wait for the current operation to finish.");
                pendingDownload = item;
                Launch(new Intent(Intent.ActionCreateDocument).AddCategory(Intent.CategoryOpenable)!
                    .SetType(DriveProvider.Mime(item.Name))!.PutExtra(Intent.ExtraTitle, item.Name)!, PickDownload);
            };
        if (item.Has(Permission.Rename))
            options["Rename"] = () => Ask("Rename", item.Name, "New name",
                name => Modify(ct => Phone.Files.Move(item.Doc, item.Doc.Parent!.Value.Child(name), ct)));
        if (item.Has(Permission.Delete))
            options["Delete"] = () => Confirm("Delete " + item.Name + "?", "This removes it from the server for everyone.",
                "Delete", () => Modify(ct => Phone.Files.Remove(item.Doc, item.Directory, ct)));
        if (options.Count == 0) { Toast.MakeText(this, "No actions available", ToastLength.Short)!.Show(); return; }
        new AlertDialog.Builder(this)!.SetTitle(item.Name)!.SetItems(options.Keys.ToArray(),
            (_, e) => Guard(options.Values.ElementAt(e.Which)))!.Show();
    }

    private void Modify(Func<CancellationToken, Task> work) => Work(work, () =>
    {
        Phone.NotifyFiles();
        Render(true);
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
            var buffer = new byte[Wire.MaxChunk];
            long position = 0;
            while (await input.ReadAsync(buffer, ct) is > 0 and var n)
            {
                await output.Write(position, buffer, n, ct);
                position += n;
            }
            await output.Command(new() { Operation = "Flush" }, ct);
            Phone.Client.Checkpoint();
        }, () =>
        {
            Phone.NotifyFiles();
            Render(true);
            Toast.MakeText(this, "Upload complete", ToastLength.Short)!.Show();
        }, "Uploading…");
    }

    private void Download(Item source, Uri destination)
    {
        Work(async ct =>
        {
            await using var input = await Phone.Files.Open(source.Doc, true, false, FileMode.Open, token: ct);
            using var output = ContentResolver!.OpenOutputStream(destination, "wt") ?? throw new IOException("Cannot open the destination.");
            var buffer = new byte[Wire.MaxChunk];
            long position = 0;
            while (await input.Read(position, buffer, ct) is > 0 and var n)
            {
                await output.WriteAsync(buffer.AsMemory(0, n), ct);
                position += n;
            }
            await output.FlushAsync(ct);
            Phone.Client.Checkpoint();
        }, () => Toast.MakeText(this, "Copy saved", ToastLength.Short)!.Show(), "Saving…");
    }
}
