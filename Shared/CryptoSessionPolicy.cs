namespace BijouShare.Shared;

public sealed record CryptoSessionPolicy
{
    public int MaxAgeSeconds { get; init; } = 60;
    public long MaxBytes { get; init; } = 1L << 30;
    public int MaxFrames { get; init; } = 1 << 20;

    public int RenewalPercent { get; init; } = 70;
    internal int RenewalWindowMs => MaxAgeSeconds * (100 - RenewalPercent) * 10;

    internal void Validate()
    {
        if (RenewalPercent is < 50 or > 90 || MaxAgeSeconds is < 5 or > 3600 || MaxBytes is < 4194304 or > 1073741824 ||
            MaxFrames is < 64 or > 1048576)
            throw new InvalidDataException("Invalid cryptographic session limits.");
    }
}

public enum GenerationIntent { Create, Attach, Replace }

public sealed record GenerationOffer(GenerationIntent Intent, Guid Previous, Guid Id, int RemainingMs, CryptoSessionPolicy Policy)
{
    internal static GenerationOffer Create(CryptoSessionPolicy policy) =>
        new(GenerationIntent.Create, Guid.Empty, Guid.NewGuid(), policy.MaxAgeSeconds * 1000, policy);

    internal void Validate(bool allowReplacement)
    {
        ArgumentNullException.ThrowIfNull(Policy);
        Policy.Validate();
        bool valid = Intent switch
        {
            GenerationIntent.Create => Previous == Guid.Empty,
            GenerationIntent.Attach => Previous == Id,
            GenerationIntent.Replace => allowReplacement && Previous != Guid.Empty && Previous != Id,
            _ => false
        };
        if (!valid || Id == Guid.Empty || RemainingMs <= 0 || RemainingMs > Policy.MaxAgeSeconds * 1000)
            throw new InvalidDataException("Invalid cryptographic generation offer.");
    }
}

// Shared by a generation on the server. Only immutable metadata and one atomic fence
// are read by the data path. Publication and retirement are serialized by the registry.
internal sealed class GenerationFence(Guid id, TimeProvider clock, TimeSpan duration)
{
    private readonly long start = clock.GetTimestamp();
    private int revoked;
    internal Guid Id => id;
    internal TimeSpan Remaining => duration - clock.GetElapsedTime(start);
    internal bool Revoked => Volatile.Read(ref revoked) != 0;
    internal void Revoke() => Interlocked.Exchange(ref revoked, 1);
}

internal sealed class SessionExpiredException() : IOException("The cryptographic session has ended.");
