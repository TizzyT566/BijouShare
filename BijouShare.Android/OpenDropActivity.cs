using Android.App;
using Android.Content;
using Android.OS;
using Android.Widget;

namespace BijouShare.Mobile;

// Only a tap on a completed download should hand the document to a viewer.
// Keep this private and separate from the exported link and sharing handlers.
[Activity(Exported = false, Theme = "@android:style/Theme.NoDisplay", NoHistory = true,
    ExcludeFromRecents = true, TaskAffinity = "")]
public sealed class OpenDropActivity : Activity
{
    protected override void OnCreate(Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
        try
        {
            if (Intent?.Data is not { } file || Intent.Type is not { } mime) return;
            using var view = new Intent(Intent.ActionView).SetDataAndType(DocumentStorage.Local(file), mime)!
                .AddFlags(ActivityFlags.GrantReadUriPermission | ActivityFlags.NewTask);
            StartActivity(view);
        }
        catch (ActivityNotFoundException)
        {
            Toast.MakeText(this, "No app is installed that can open this file.", ToastLength.Long)!.Show();
        }
        catch (Exception e) when (e is Java.Lang.SecurityException or ArgumentException or Java.Lang.IllegalArgumentException)
        {
            Toast.MakeText(this, "This file is no longer available. Check the folder where you saved it.", ToastLength.Long)!.Show();
        }
        finally { Finish(); }
    }
}
