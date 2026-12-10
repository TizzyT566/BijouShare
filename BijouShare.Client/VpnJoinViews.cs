using System.Security.Cryptography;
using BijouShare.Shared;

namespace BijouShare.Client;

internal sealed partial class ClientVpns
{
    // All view operations use the membership lock. Consuming a button, checking
    // current access and reserving the network are one atomic operation.
    private sealed record Button(string Token, VpnDescriptor Share, CancellationToken Verification);
    private sealed class JoinView(string session, CancellationToken disconnected, long now)
    {
        internal readonly string Session = session;
        internal readonly CancellationToken Disconnected = disconnected;
        internal long LastSeen = now;
        internal readonly Dictionary<Key, Button> Buttons = [];
    }

    private readonly Dictionary<string, JoinView> views = [];
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private static string NewSecret() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

    private bool Expired(JoinView view) => view.Disconnected.IsCancellationRequested ||
        time.GetElapsedTime(view.LastSeen) >= TimeSpan.FromSeconds(15);

    private JoinView? FindView(string session, string? viewId)
    {
        if (viewId is not { Length: 64 } || !views.TryGetValue(viewId, out var view) || view.Session != session)
            return null;
        if (!Expired(view)) return view;
        views.Remove(viewId);
        return null;
    }

    internal string? OpenView(string session, CancellationToken disconnected)
    {
        lock (gate)
        {
            if (stopping || string.IsNullOrEmpty(session) || disconnected.IsCancellationRequested) return null;
            foreach (var pair in views.Where(p => Expired(p.Value)).ToArray()) views.Remove(pair.Key);
            if (views.Count >= 16) return null;
            var id = NewSecret();
            views.Add(id, new(session, disconnected, time.GetTimestamp()));
            return id;
        }
    }

    internal bool ViewActive(string session, string? viewId, bool heartbeat = false)
    {
        lock (gate)
        {
            if (FindView(session, viewId) is not { } view) return false;
            if (heartbeat) view.LastSeen = time.GetTimestamp();
            return true;
        }
    }

    internal void CloseView(string session, string? viewId)
    {
        lock (gate)
            if (FindView(session, viewId) != null) views.Remove(viewId!);
    }

    internal string? IssueButton(string session, string? viewId, string serverId, Guid shareId, string? subnet)
    {
        lock (gate)
        {
            if (FindView(session, viewId) is not { } view) return null;
            var key = new Key(serverId, shareId);
            var (endpoint, share) = JoinTarget(key, subnet);
            var button = new Button(NewSecret(), share, endpoint.VerificationToken);
            view.Buttons[key] = button;
            return button.Token;
        }
    }

    internal void RevokeButton(string session, string? viewId, string? token)
    {
        lock (gate)
        {
            if (FindView(session, viewId) is not { } view || token is not { Length: 64 }) return;
            foreach (var (key, button) in view.Buttons)
                if (button.Token == token) { view.Buttons.Remove(key); return; }
        }
    }

    private void InvalidateButtons(Func<Key, Button, bool> match)
    {
        foreach (var view in views.Values)
            foreach (var (key, button) in view.Buttons)
                if (match(key, button)) view.Buttons.Remove(key);
    }

    internal void Join(string session, string? viewId, string? token, string serverId, Guid shareId, string? subnet)
    {
        lock (gate)
        {
            var key = new Key(serverId, shareId);
            if (FindView(session, viewId) is not { } view || token is not { Length: 64 } ||
                !view.Buttons.TryGetValue(key, out var button) || button.Token != token)
                throw new ArgumentException("This Join button has expired. Return to VPNs and try again.");
            view.Buttons.Remove(key);
            var (endpoint, share) = JoinTarget(key, subnet);
            if (button.Verification != endpoint.VerificationToken || button.Share != share)
                throw new ArgumentException("This VPN has changed. Refresh the list and try again.");
            Start(endpoint, key, new(serverId, shareId, share.Name, share.Subnet, Guid.NewGuid()), share.GatewayStatus, restore: false);
        }
    }
}
