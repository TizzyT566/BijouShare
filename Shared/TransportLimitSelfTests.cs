using System.Security.Cryptography;

namespace BijouShare.Shared;

internal static class TransportLimitSelfTests
{
    private sealed class TestClock : TimeProvider
    {
        internal long Now { get; set; }
        public override long TimestampFrequency => 1000;
        public override long GetTimestamp() => Now;
    }

    private sealed class Stall : MemoryStream
    {
        internal TaskCompletionSource Resume { get; private set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal void Reset() => Resume = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default) =>
            new(Resume.Task.WaitAsync(token));
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var token = timeout.Token;
        using var secrets = new HandshakeSecrets();
        var old = secrets.Keep(RandomNumberGenerator.GetBytes(72));
        var fresh = secrets.Keep(RandomNumberGenerator.GetBytes(72));
        var frame = new RelayFrame(new byte[65534]);
        var policy = new CryptoSessionPolicy { MaxBytes = 4 << 20 };
        var bytes = GenerationOffer.Create(policy);
        var frames = GenerationOffer.Create(new() { MaxFrames = 64 });
        var clock = new TestClock();
        using var timed = new SecureTransport(Stream.Null, old, true, offer: frames, timeProvider: clock);
        clock.Now = 41999;
        check(!timed.RenewalDue, "Renewal is not requested ahead of its configured threshold");
        clock.Now++;
        check(timed.RenewalDue, "Renewal is due at exactly 70 percent of the generation age");
        clock.Now = 59999;
        timed.DemandActive();
        clock.Now++;
        try { timed.DemandActive(); throw new InvalidOperationException("Accepted expired operation"); }
        catch (SessionExpiredException) { check(true, "The deadline rejects work with zero grace even before the timer fires"); }
        try { (policy with { MaxBytes = long.MaxValue }).Validate(); throw new InvalidOperationException("Budget overflow accepted"); }
        catch (InvalidDataException) { check(true, "Configuration cannot weaken mandatory usage ceilings"); }
        using var wire = new MemoryStream();
        using var sender = new SecureTransport(wire, old, false, true, bytes);
        for (int i = 0; i < 63; i++) await sender.SendAsync(frame, token);
        check(sender.RenewalDue && !sender.Retired.IsCancellationRequested, "A soft byte threshold leaves headroom for renewal");
        await sender.SendAsync(frame, token);
        check(sender.BytesEncrypted == policy.MaxBytes && sender.FramesEncrypted == 64 && sender.Retired.IsCancellationRequested,
            "The final legal byte seals the sender without counter rollover");
        using var receiver = new SecureTransport(new MemoryStream(wire.ToArray()), old, true, true, bytes);
        for (int i = 0; i < 64; i++) await receiver.ReceiveAsync<RelayFrame>(token);
        check(receiver.BytesDecrypted == policy.MaxBytes && receiver.BytesEncrypted == 0 && receiver.Retired.IsCancellationRequested,
            "Inbound byte exhaustion is independent of outgoing counters");
        using var over = new SecureTransport(Stream.Null, secrets.Keep(RandomNumberGenerator.GetBytes(72)), false, true, bytes);
        for (int i = 0; i < 63; i++) await over.SendAsync(frame, token);
        try { await over.SendAsync(new RelayFrame(new byte[65535]), token); throw new InvalidOperationException("Over-budget send"); }
        catch (SessionExpiredException) { check(over.FramesEncrypted == 63, "One byte over budget is rejected before encryption"); }

        using var stalled = new Stall();
        using var last = new SecureTransport(stalled, fresh, false, true, frames);
        stalled.Resume.SetResult();
        for (int i = 0; i < 63; i++) await last.SendAsync(new RelayFrame([]), token);
        stalled.Reset();
        var pending = last.SendAsync(new RelayFrame([]), token);
        try { last.DemandActive(); throw new InvalidOperationException("Admitted work during blocked final write"); }
        catch (SessionExpiredException) { check(!pending.IsCompleted, "The exact frame boundary closes admission even during a stalled final write"); }
        var contenders = Enumerable.Range(0, 12).Select(async _ =>
        {
            try { await last.SendAsync(new RelayFrame([]), token); return false; }
            catch (ObjectDisposedException) { return true; }
        }).ToArray();
        stalled.Resume.SetResult();
        await pending;
        check((await Task.WhenAll(contenders)).All(x => x) && last.FramesEncrypted == 64, "Contending senders cannot exceed the frame ceiling");

        using var replacement = new SecureTransport(new MemoryStream(wire.ToArray()), fresh, true, true);
        try { await replacement.ReceiveAsync<RelayFrame>(token); throw new InvalidOperationException("Accepted old key"); }
        catch (CryptographicException) { check(replacement.Retired.IsCancellationRequested, "A valid old-key record at sequence zero cannot authenticate a replacement"); }
        using var idle = new SecureTransport(Stream.Null, fresh, true, offer: frames with { RemainingMs = 30 });
        await Task.Delay(Timeout.Infinite, idle.Retired).WaitAsync(token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        check(idle.RetirementReason == "Expired", "An idle socket expires without waiting for another frame");
    }
}
