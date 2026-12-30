using Android.Views;
using Android.Widget;
using BijouShare.Client;
using Icons = BijouShare.Mobile.Resource.Drawable;

namespace BijouShare.Mobile;

public sealed partial class MainActivity
{
    private bool revealUpdate;

    private void UpdateChanged() => RunOnUiThread(() =>
    {
        if (foreground && ready && !IsFinishing && !IsDestroyed && tab is Tab.Overview or Tab.Device)
            Guard(() => Render(true));
    });

    private void UpdateNotice()
    {
        if (Phone.Updates?.Status is not { Offer: { } offer } state) return;
        var card = Card();
        var line = Stack(card, true);
        Icon(line, Icons.bs_info, 20, 10, tint: White);
        var copy = Expand(line);
        Label(copy, $"BijouShare {offer.Release.Version}", 16, true);
        if (state.Downloading) UpdateProgress(copy, offer);
        else Label(copy, state.Ready ? "Ready to install" : state.Error != null ? "Download needs attention" : "Update available", 13);
        ActionButton(line, state.Ready ? "Review changes" : "Details", () =>
        {
            revealUpdate = true;
            Navigate(Tab.Device);
        }, outlined: true);
    }

    private void UpdateProgress(LinearLayout parent, AndroidOffer offer)
    {
        var progressLabel = Label(parent, "", 13);
        void RefreshProgress()
        {
            var received = Phone.Updates!.Received;
            progressLabel.Text = received == offer.Release.Size ? "Verifying update…" :
                $"Downloading   {received * 100L / offer.Release.Size}%";
        }
        RefreshProgress();
        onTick += RefreshProgress;
    }

    private void UpdateSettings(Profile profile)
    {
        var card = Card(vertical: 14);
        if (revealUpdate)
        {
            revealUpdate = false;
            var rendered = page;
            card.Post(() => { if (rendered == page) scroll.ScrollTo(0, Math.Max(0, card.Top - Dp(12))); });
        }
        Label(card, "App updates", 18, true);
        if (Phone.Updates is not { } updates)
        {
            Label(card, "This build requires manual updates.");
            return;
        }
        var line = Stack(card, true);
        Label(line, "Download automatically", 15, true, true);
        var toggle = new Switch(this) { Checked = profile.AutoDownloadUpdates, ContentDescription = "Download updates automatically" };
        line.AddView(toggle, Fit, Dp(48));
        toggle.CheckedChange += (_, e) => Guard(() =>
        {
            try { Phone.Client.Change(p => p with { AutoDownloadUpdates = e.IsChecked }); }
            finally { Render(true); }
            if (e.IsChecked) Phone.CheckUpdates();
        });
        Label(card, profile.AutoDownloadUpdates
            ? "Download over Wi-Fi or mobile data. You choose when to install."
            : "Check connected servers for updates. Download only when you choose.", 13);
        Divider(card, 12);
        var state = updates.Status;
        if (state.Offer is not { } offer)
        {
            Label(card, state.Error ?? (profile.Servers.Length == 0 ? "Connect to a server to check for updates." :
                checking ? "Checking servers…" : !Phone.Client.Catalogs.Values.Any(c => c.Failure == null) ?
                "No servers online. Refresh to check again." : "No newer version offered by your servers."));
            return;
        }
        var release = offer.Release;
        Label(card, $"BijouShare {release.Version}   ·   {Bytes(release.Size)}", 16, true);
        if (state.Downloading) { UpdateProgress(card, offer); return; }
        if (state.Error != null) Label(card, state.Error);
        if (state.Notes is not { } notes)
        {
            var action = state.Error != null ? "Retry download" : updates.Received > 0 ? "Resume download" : "Download";
            ActionButton(card, action, () => Phone.CheckUpdates(offer), true);
            return;
        }
        Label(card, $"Verified update   ·   Android build {release.Build}", 13);
        for (int i = 0; i < notes.Length; ++i)
        {
            Label(card, i == 0 ? "What’s new" : $"Version {notes[i].Version}", 16, true).SetPadding(0, Dp(14), 0, Dp(4));
            foreach (var change in notes[i].Changes) Label(card, change).SetPadding(0, Dp(2), 0, Dp(6));
        }
        Divider(card, 10);
        Label(card, "Finish active transfers first. Android will ask you to confirm the update and may ask for permission to install apps.", 13);
        ActionButton(card, "Install now", () => InstallUpdate(updates, offer), true);
    }

    private async void InstallUpdate(AndroidUpdates updates, AndroidOffer offer)
    {
        if (busy) return;
        busy = true;
        UpdateRefresh("Preparing update…");
        try
        {
            await Task.Run(Phone.Client.Checkpoint, lifetime.Token);
            await updates.InstallAsync(offer, path =>
            {
                if (!foreground || lifetime.IsCancellationRequested) throw new OperationCanceledException();
                return AndroidInstaller.InstallAsync(this, path, offer.Release.Version.ToString(), offer.Release.Build, lifetime.Token);
            });
        }
        catch (Exception e) { if (foreground && !lifetime.IsCancellationRequested) Fail(e); }
        finally
        {
            busy = false;
            if (!lifetime.IsCancellationRequested) UpdateRefresh();
        }
    }
}
