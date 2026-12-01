using System.Diagnostics;

namespace NineSTriage.Engine.Probes;

/// <summary>
/// Live time budget for one collector run. Created once from the <c>remainingMs</c> a collector receives and
/// passed down by reference, so every check sees the current remaining time (a <c>long</c> parameter is a
/// snapshot that never changes inside loops).
/// </summary>
/// <remarks>
/// ScanRunner hard-cancels the collector's token when the budget runs out, which discards the collector's
/// status. <see cref="IsNear"/> keeps a soft margin before that point so loops can stop and return Partial.
/// </remarks>
public sealed class CollectorDeadline
{
    private const long MinSoftMarginMs = 250;
    private const long MaxSoftMarginMs = 3000;

    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private readonly long _budgetMs;
    private readonly long _softMarginMs;

    private CollectorDeadline(long budgetMs)
    {
        _budgetMs = budgetMs;
        _softMarginMs = budgetMs < 0 ? 0 : Math.Clamp(budgetMs / 20, MinSoftMarginMs, MaxSoftMarginMs);
    }

    /// <summary>Start a deadline; a negative budget means unlimited (ICollector contract).</summary>
    public static CollectorDeadline Start(long remainingMs) => new(remainingMs);

    public static CollectorDeadline Unlimited { get; } = new(-1);

    public bool IsUnlimited => _budgetMs < 0;

    /// <summary>Milliseconds left, or -1 when unlimited. Never negative otherwise.</summary>
    public long RemainingMs => IsUnlimited ? -1 : Math.Max(0, _budgetMs - _clock.ElapsedMilliseconds);

    public long ElapsedMs => _clock.ElapsedMilliseconds;

    /// <summary>True once the given fraction of the budget has been used (never true when unlimited).</summary>
    public bool HasUsedFraction(double fraction) =>
        !IsUnlimited && _clock.ElapsedMilliseconds >= (long)(_budgetMs * fraction);

    public bool IsExpired => !IsUnlimited && RemainingMs == 0;

    /// <summary>True when less than <paramref name="minRemainingMs"/> (or the soft margin, whichever is larger) is left.</summary>
    public bool IsNear(long minRemainingMs = 0) =>
        !IsUnlimited && RemainingMs < Math.Max(minRemainingMs, _softMarginMs);
}
