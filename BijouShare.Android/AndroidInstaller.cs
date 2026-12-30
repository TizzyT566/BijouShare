using System.Collections.Concurrent;
using Android.App;
using Android.Content;
using Android.Content.PM;
using Android.OS;
using Android.Widget;

namespace BijouShare.Mobile;

internal static class AndroidInstaller
{
    // Only an explicit tap on Install can create a pending confirmation. A callback
    // after process death must never launch an activity on its own.
    private static readonly ConcurrentDictionary<int, TaskCompletionSource<Intent>> Pending = new();

    internal static void ValidateArchive(Context context, string path, string version, int build)
    {
        var packages = context.PackageManager!;
        const PackageInfoFlags flags = PackageInfoFlags.SigningCertificates;
        using var installed = packages.GetPackageInfo(context.PackageName!, flags)!;
        using var candidate = packages.GetPackageArchiveInfo(path, flags);
        if (candidate == null || candidate.PackageName != context.PackageName ||
            candidate.VersionName != version || candidate.LongVersionCode != build ||
            candidate.LongVersionCode <= installed.LongVersionCode ||
            candidate.SplitNames is { Count: > 0 } || candidate.ApplicationInfo is not { } app ||
            app.MinSdkVersion > (int)Build.VERSION.SdkInt)
            throw new InvalidDataException("This update isn’t compatible with the installed version of BijouShare.");

        // Pin the complete current signer set. A historical certificate in a
        // signing lineage isn't enough to authorize an update.
        var trusted = CurrentSigners(installed);
        var offered = CurrentSigners(candidate);
        if (trusted.Count == 0 || !trusted.SetEquals(offered))
            throw new InvalidDataException("This update was signed by a different Android publisher.");
    }

    private static HashSet<string> CurrentSigners(PackageInfo package)
    {
        using var info = package.SigningInfo;
        if (info == null) return [];
        var signers = info.HasMultipleSigners ? info.GetApkContentsSigners() :
            info.GetSigningCertificateHistory() is { Length: > 0 } history ? [history[^1]] : null;
        return signers?.Select(s => Convert.ToHexString(s.ToByteArray()!)).ToHashSet() ?? [];
    }

    // Await on the UI thread. The caller keeps the authenticated private file
    // stable until Android has its own sealed copy and owns the confirmation UI.
    internal static async Task InstallAsync(Activity activity, string path, string version, int build,
        CancellationToken cancellationToken = default)
    {
        var context = activity.ApplicationContext!;
        var installer = context.PackageManager!.PackageInstaller!;
        using var options = new PackageInstaller.SessionParams(PackageInstallMode.FullInstall);
        options.SetAppPackageName(context.PackageName);
        options.SetSize(new FileInfo(path).Length);
        if (OperatingSystem.IsAndroidVersionAtLeast(31))
            options.SetRequireUserAction((int)PackageInstallUserAction.Required);

        var id = installer.CreateSession(options);
        var callback = Pending[id] = new(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            await Task.Run(async () =>
            {
                ValidateArchive(context, path, version, build);
                using var session = installer.OpenSession(id)!;
                try
                {
                    using (var input = File.OpenRead(path))
                    using (var output = session.OpenWrite("base.apk", 0, input.Length)!)
                    {
                        await input.CopyToAsync(output, cancellationToken);
                        session.Fsync(output);
                    }
                    cancellationToken.ThrowIfCancellationRequested();
                    // Android must be able to fill in the result fields. Restrict
                    // the mutable PendingIntent to our private receiver and session.
                    using var result = new Intent(context, typeof(InstallResultReceiver));
                    var flags = PendingIntentFlags.CancelCurrent;
                    if (OperatingSystem.IsAndroidVersionAtLeast(31)) flags |= PendingIntentFlags.Mutable;
                    using var reply = PendingIntent.GetBroadcast(context, id, result, flags)!;
                    session.Commit(reply.IntentSender!);
                }
                finally { session.Close(); }
            }, cancellationToken);

            var intent = await callback.Task.WaitAsync(TimeSpan.FromMinutes(1), cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            if (activity.IsDestroyed || activity.IsFinishing || !activity.HasWindowFocus)
                throw new InvalidOperationException("Keep BijouShare open and tap Install now again.");
            activity.StartActivity(intent);
        }
        catch
        {
            try { installer.AbandonSession(id); }
            catch (Java.Lang.SecurityException) { } // Android already finished this session.
            throw;
        }
        finally { Pending.TryRemove(id, out _); }
    }

    internal static void Receive(Context context, Intent result)
    {
        var id = result.GetIntExtra(PackageInstaller.ExtraSessionId, -1);
        var status = (PackageInstallStatus)result.GetIntExtra(PackageInstaller.ExtraStatus, (int)PackageInstallStatus.Failure);
        Pending.TryGetValue(id, out var callback);
        if (status == PackageInstallStatus.PendingUserAction)
        {
            if (callback == null) return;
#pragma warning disable CS0618, CA1422 // Support Android 10–12.
            if (result.GetParcelableExtra(Intent.ExtraIntent) is Intent confirm)
#pragma warning restore CS0618, CA1422
                callback.TrySetResult(confirm);
            else callback.TrySetException(new InvalidDataException("Android couldn’t open the update confirmation."));
            return;
        }
        if (status == PackageInstallStatus.Success) return;
        var message = status switch
        {
            PackageInstallStatus.FailureStorage => "Free up storage space and try the update again.",
            PackageInstallStatus.FailureBlocked => "Android blocked the update. Check Install unknown apps for BijouShare.",
            PackageInstallStatus.FailureAborted => "Update canceled.",
            PackageInstallStatus.FailureIncompatible => "This update isn’t compatible with your device.",
            _ => "Android couldn’t install the update. Your current version is unchanged."
        };
        if (callback?.TrySetException(new InvalidOperationException(message)) == true) return;
        if (status != PackageInstallStatus.FailureAborted)
            Toast.MakeText(context, message, ToastLength.Long)?.Show();
    }
}

[BroadcastReceiver(Exported = false)]
public sealed class InstallResultReceiver : BroadcastReceiver
{
    public override void OnReceive(Context? context, Intent? intent)
    {
        if (context != null && intent != null) AndroidInstaller.Receive(context, intent);
    }
}
