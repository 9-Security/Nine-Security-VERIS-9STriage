namespace NineSTriage.Engine.Probes;

/// <summary>
/// Pure total wall-clock budget math shared by Program, ScanRunner, EvidenceEmitter, and the test harness.
/// Profile totals cover collection + observation only; writing the package afterwards is not counted
/// (product decision 2026-12-01: fast 60 s / observe 180 s is the collect-and-monitor run time).
/// </summary>
internal static class ScanBudget
{
    public const int FastTotalSec = 60;
    public const int ObserveTotalSec = 180;
    public const int EscalatedTotalSec = 600;

    public const int MinObservationWindowSec = 15;
    public const long MinObservationDelayMs = 1000L;
    public const double NetworkEnrichmentBudgetFraction = 0.40;

    private static readonly Dictionary<string, int> CollectorWeights = new(StringComparer.OrdinalIgnoreCase)
    {
        ["process"] = 3,
        ["network"] = 2,
        ["memory"] = 3,
        ["persistence"] = 3,
        ["driver"] = 1,
        ["consistency"] = 1,
        ["artefact"] = 2,
        ["integrity"] = 1,
    };

    /// <summary>Total wall-clock budget in seconds for a collection profile (fast=60, observe=180, escalated=600).</summary>
    public static int TotalBudgetSec(string? profile)
    {
        var p = (profile ?? "fast").Trim().ToLowerInvariant();
        return p switch
        {
            "escalated" => EscalatedTotalSec,
            "observe" => ObserveTotalSec,
            _ => FastTotalSec,
        };
    }

    /// <summary>Total wall-clock budget in milliseconds for a collection profile.</summary>
    public static long TotalBudgetMs(string? profile) => TotalBudgetSec(profile) * 1000L;

    /// <summary>Budget available for collection + observation (the whole profile total; packaging is extra).</summary>
    public static long WorkBudgetMs(long totalBudgetMs) => Math.Max(0L, totalBudgetMs);

    /// <summary>Weight for a Windows collector (defaults to 1 for any unknown name).</summary>
    public static int WeightFor(string collectorName) =>
        !string.IsNullOrWhiteSpace(collectorName) && CollectorWeights.TryGetValue(collectorName, out var w) && w > 0 ? w : 1;

    /// <summary>
    /// Computes the wall-clock share (ms) for the collector at <paramref name="index"/> from the remaining
    /// collection budget, rolling forward any time unused by earlier collectors:
    /// <c>remainingCollectionMs * weight / sum(weights from index to end)</c>.
    /// </summary>
    public static long ComputeCollectorShareMs(long remainingCollectionMs, IReadOnlyList<string> collectorNames, int index)
    {
        if (remainingCollectionMs <= 0 || index < 0 || index >= collectorNames.Count)
            return 0L;

        var weight = WeightFor(collectorNames[index]);
        long remainingWeightSum = 0;
        for (var i = index; i < collectorNames.Count; i++)
            remainingWeightSum += WeightFor(collectorNames[i]);

        if (remainingWeightSum <= 0)
            return remainingCollectionMs;

        var share = remainingCollectionMs * weight / remainingWeightSum;
        return Math.Clamp(share, 1L, remainingCollectionMs);
    }

    /// <summary>
    /// Computes the effective observation window in seconds:
    /// <c>min(signedWindowSec, floor(remainingWorkMs / 1000))</c>,
    /// returning 0 when observation was not requested or when less than 15 s remains.
    /// </summary>
    public static int ComputeEffectiveObservationWindowSec(int signedWindowSec, long remainingWorkMs)
    {
        if (signedWindowSec <= 0 || remainingWorkMs <= 0)
            return 0;

        var availableSec = (int)Math.Min(int.MaxValue, remainingWorkMs / 1000L);
        var effective = Math.Min(signedWindowSec, availableSec);
        return effective < MinObservationWindowSec ? 0 : effective;
    }

    /// <summary>
    /// Computes a sane upper bound on observation rounds for a window/interval pair, covering the initial
    /// sample at t=0, every full interval, and a possible final partial interval.
    /// </summary>
    public static int MaxObservationRounds(int windowSeconds, int intervalSeconds)
    {
        if (windowSeconds <= 0 || intervalSeconds <= 0)
            return 0;

        var intervals = (windowSeconds + intervalSeconds - 1) / intervalSeconds;
        return Math.Clamp(intervals + 2, 2, 240);
    }

    /// <summary>
    /// Computes the delay (ms) before the next observation round, or -1 if no further round can finish
    /// before the observation deadline (or the round cap is reached).
    /// Reserves <paramref name="lastSampleDurationMs"/> so the next round completes on or before the deadline.
    /// </summary>
    public static long ComputeNextObservationDelayMs(
        long remainingObsMs,
        long intervalMs,
        long lastSampleDurationMs,
        int roundsExecuted,
        int maxRounds)
    {
        if (roundsExecuted >= maxRounds || intervalMs <= 0)
            return -1L;

        var sampleMs = Math.Max(0L, lastSampleDurationMs);
        if (remainingObsMs < sampleMs)
            return -1L;

        var availableDelayMs = remainingObsMs - sampleMs;
        if (availableDelayMs < MinObservationDelayMs)
            return -1L;

        return Math.Min(intervalMs, availableDelayMs);
    }

    /// <summary>
    /// Computes the wall-clock budget (ms) allowed for expensive per-process enrichment inside the network
    /// collector (at most 40% of the collector's share so socket tables always run). Returns -1 when unlimited.
    /// </summary>
    public static long ComputeNetworkEnrichmentBudgetMs(long collectorBudgetMs)
    {
        if (collectorBudgetMs < 0)
            return -1L;
        if (collectorBudgetMs == 0)
            return 0L;
        return Math.Max(1L, (long)(collectorBudgetMs * NetworkEnrichmentBudgetFraction));
    }

    /// <summary>
    /// Returns true while network process enrichment is within its share of the collector's budget.
    /// Unlimited budgets (&lt; 0) always allow enrichment.
    /// </summary>
    public static bool ShouldContinueNetworkEnrichment(long elapsedMs, long collectorBudgetMs)
    {
        var limitMs = ComputeNetworkEnrichmentBudgetMs(collectorBudgetMs);
        return limitMs < 0 || elapsedMs < limitMs;
    }

    /// <summary>
    /// Resolves <c>failure_reason_class</c> for a collector result. Returns null on <see cref="CollectStatus.Ok"/>.
    /// If the collector's budget CTS expired (not the outer token) and the result is not Ok, records
    /// <c>"timeout"</c> even if the collector returned <c>"unknown"</c> or no reason class.
    /// </summary>
    public static string? ResolveCollectorFailureReasonClass(
        CollectResult result,
        bool budgetCancelled,
        bool outerCancelled)
    {
        if (result.Status == CollectStatus.Ok)
            return null;

        var own = result.FailureReasonClass ?? CollectResult.ClassifyMessage(result.Message);
        if (!budgetCancelled || outerCancelled)
            return own;
        // Keep a more informative class the collector chose (e.g. access_denied outranks timeout).
        return CollectResult.Severity(own) > CollectResult.Severity("timeout") ? own : "timeout";
    }
}
