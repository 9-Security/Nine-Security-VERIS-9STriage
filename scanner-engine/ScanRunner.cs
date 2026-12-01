using System.Diagnostics;
using System.Linq;
using System.Net.NetworkInformation;
using System.Text.Json;
using NineSTriage.Engine.Probes;
using NineSTriage.Engine.Evidence;
using NineSTriage.Engine.License;

namespace NineSTriage.Engine;

public sealed class ScanRunnerOptions
{
    public string OutputDir { get; set; } = "";
    public string? ZipPath { get; set; }
    public bool CreateZip { get; set; }
    public bool ZipOnlyOutput { get; set; }
    public long? TimeBudgetMsPerModule { get; set; }
    internal long? TotalBudgetMs { get; set; }
    public string? LicensePath { get; set; }
    /// <summary>Bounded triage profile: fast, observe, or escalated.</summary>
    public string CollectionProfile { get; set; } = "fast";
    public int ObservationWindowSeconds { get; set; }
    public int ObservationIntervalSeconds { get; set; } = 15;
    /// <summary>Per-request manifest HMAC key from the signed token (null for tokens that carry none).</summary>
    public byte[]? ManifestHmacKey { get; set; }
}

public sealed class ScanRunnerResult
{
    public int ExitCode { get; init; }
    public int EvidenceCount { get; init; }
    public List<string> Diagnostics { get; init; } = new();
    public string? ErrorMessage { get; init; }
    public string? EvidencePath { get; init; }
    public string? ManifestPath { get; init; }
    public string? ReportPath { get; init; }
    public string? ZipPath { get; init; }
}

public static class ScanRunner
{
    private const int MaxObservationWindowSeconds = 600;
    private const int MinObservationIntervalSeconds = 5;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    public static async Task<ScanRunnerResult> RunAsync(ScanRunnerOptions options, CancellationToken cancellationToken = default)
    {
        var startUtc = DateTime.UtcNow;
        var emitter = new EvidenceEmitter();
        var diagnostics = new List<string>();
        var failureReasons = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var partialScan = false;

        try
        {
            Directory.CreateDirectory(options.OutputDir);
            emitter.SetCollectionTimeUtc(startUtc.ToString("yyyy-MM-ddTHH:mm:ssZ"));
            emitter.SetHost(
                Environment.MachineName ?? "unknown",
                Environment.OSVersion.Platform.ToString(),
                Environment.OSVersion.Version.ToString(),
                Environment.Is64BitOperatingSystem ? "x64" : "x86");
            var privilegeLevel = GetPrivilegeLevel();
            emitter.SetPrivilegeLevel(privilegeLevel);
            if (OperatingSystem.IsWindows() && privilegeLevel != "elevated")
            {
                // The scanner must run elevated (docs/RUN_FIRST_VERSION.md). The run continues so evidence is not lost,
                // but Central marks the package insufficient; say so up front instead of only in the report.
                Console.Error.WriteLine(
                    "WARNING: 9STriage is not running elevated (privilege_level=" + privilegeLevel + "). Signature checks, " +
                    "catalog lookups and several collectors will be degraded and Central will mark this package as " +
                    "insufficient evidence. Re-run from an administrator PowerShell or as SYSTEM.");
                diagnostics.Add("privilege: not elevated; package will be marked insufficient by Central (re-run elevated)");
            }

            var collectors = new ICollector[]
            {
                new ProcessCollector(),
                new NetworkCollector(),
                new MemoryCollector(),
                new PersistenceCollector(),
                new DriverCollector(),
                new ConsistencyCollector(),
                new ArtefactCollector(),
                new IntegrityCollector()
            };
            var collectorNames = collectors.Select(c => c.Name).ToArray();
            var totalBudgetMs = options.TotalBudgetMs is > 0
                ? options.TotalBudgetMs.Value
                : ScanBudget.TotalBudgetMs(options.CollectionProfile);
            var totalBudgetSec = (int)Math.Max(1L, totalBudgetMs / 1000L);
            var workBudgetMs = ScanBudget.WorkBudgetMs(totalBudgetMs);
            var runSw = Stopwatch.StartNew();
            var execRows = new List<CollectorExecutionEntry>();

            for (var ci = 0; ci < collectors.Length; ci++)
            {
                var collector = collectors[ci];
                cancellationToken.ThrowIfCancellationRequested();
                var remainingMs = Math.Max(0L, workBudgetMs - runSw.ElapsedMilliseconds);
                if (remainingMs <= 0)
                {
                    // Record every collector that will not run, not just the first one.
                    foreach (var skipped in collectors.Skip(ci))
                    {
                        diagnostics.Add($"{skipped.Name}: timeout (global budget exhausted; not run)");
                        execRows.Add(new CollectorExecutionEntry
                        {
                            Collector = skipped.Name,
                            Status = "error",
                            FailureReasonClass = "timeout",
                        });
                        failureReasons[skipped.Name] = "timeout";
                    }
                    partialScan = true;
                    break;
                }
                var collectorStartMs = runSw.ElapsedMilliseconds;
                var evidenceCountBefore = emitter.Evidence.Count;
                try
                {
                    var collectorTimeoutMs = ScanBudget.ComputeCollectorShareMs(remainingMs, collectorNames, ci);
                    using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    linkedCts.CancelAfter(TimeSpan.FromMilliseconds(collectorTimeoutMs));
                    var result = await Task.Run(
                        () => collector.Collect(emitter, collectorTimeoutMs, linkedCts.Token),
                        linkedCts.Token
                    ).ConfigureAwait(false);
                    var statusText = result.Status == CollectStatus.Ok ? "ok" : result.Status == CollectStatus.Partial ? "partial" : "error";
                    diagnostics.Add(string.IsNullOrWhiteSpace(result.Message)
                        ? $"{collector.Name}: {statusText}"
                        : $"{collector.Name}: {statusText} ({result.Message})");

                    var stExec = result.Status switch
                    {
                        CollectStatus.Ok => "ok",
                        CollectStatus.Partial => "partial",
                        _ => "error"
                    };
                    var budgetCancelled = linkedCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested;
                    var reasonClass = ScanBudget.ResolveCollectorFailureReasonClass(
                        result,
                        budgetCancelled,
                        cancellationToken.IsCancellationRequested);
                    execRows.Add(new CollectorExecutionEntry
                    {
                        Collector = collector.Name,
                        Status = stExec,
                        FailureReasonClass = reasonClass,
                        DurationMs = (int)Math.Max(0L, runSw.ElapsedMilliseconds - collectorStartMs),
                        EvidenceEmittedCount = Math.Max(0, emitter.Evidence.Count - evidenceCountBefore),
                    });

                    if (result.Status != CollectStatus.Ok)
                    {
                        partialScan = true;
                        failureReasons[collector.Name] = reasonClass ?? "unknown";
                    }
                }
                catch (OperationCanceledException)
                {
                    diagnostics.Add($"{collector.Name}: cancelled");
                    failureReasons[collector.Name] = "timeout";
                    partialScan = true;
                    execRows.Add(new CollectorExecutionEntry
                    {
                        Collector = collector.Name,
                        Status = "error",
                        FailureReasonClass = "timeout",
                        // Evidence emitted before the hard cancel stays in the package; report it honestly.
                        DurationMs = (int)Math.Max(0L, runSw.ElapsedMilliseconds - collectorStartMs),
                        EvidenceEmittedCount = Math.Max(0, emitter.Evidence.Count - evidenceCountBefore),
                    });
                }
            }

            emitter.SetCollectorExecutionRecords(execRows);
            emitter.SetCollectionProfile(options.CollectionProfile);
            emitter.SetDurationBudgetSecMax(totalBudgetSec);
            if (string.Equals(options.CollectionProfile, "escalated", StringComparison.OrdinalIgnoreCase))
            {
                emitter.AddEvidence(
                    "EV-ESC-TX-1",
                    "artefact",
                    "scanner",
                    null,
                    "veris",
                    null,
                    "extended_triage_context",
                    new Dictionary<string, object?>
                    {
                        ["escalated_profile_marker"] = true,
                        ["note"] = "Escalated triage profile: enriched bounded linkage context (facts still evidence-bound).",
                    },
                    0.45,
                    "low",
                    "Escalated profile emitted extra bounded artefact linkage marker.",
                    null);
            }

            // Collection is over: stop holding write-excluding handles on analysed files, so updaters can replace them
            // during the observation window and report writing (nothing is enriched after this point).
            NineSTriage.Engine.Probes.LocalFile.ReleasePins();

            var baselinePids = CollectBaselinePids(emitter);
            var signedWindow = Math.Clamp(options.ObservationWindowSeconds, 0, MaxObservationWindowSeconds);
            var normalizedInterval = Math.Max(MinObservationIntervalSeconds, options.ObservationIntervalSeconds);
            var remainingWorkMs = Math.Max(0L, workBudgetMs - runSw.ElapsedMilliseconds);
            var effectiveWindow = ScanBudget.ComputeEffectiveObservationWindowSec(signedWindow, remainingWorkMs);
            if (signedWindow > 0 && effectiveWindow == 0)
            {
                diagnostics.Add("observation: skipped (total budget left <15s after collection)");
            }
            else if (effectiveWindow > 0 && effectiveWindow < signedWindow)
            {
                diagnostics.Add($"observation: window reduced from {signedWindow}s to {effectiveWindow}s (total budget remaining)");
            }

            var observedNetworkActivity = emitter.Evidence.Any(e => e.Category == "network");
            var obsResult = await RunBoundedObservationAsync(
                effectiveWindow, normalizedInterval, runSw, workBudgetMs, baselinePids, diagnostics, cancellationToken).ConfigureAwait(false);

            if (effectiveWindow > 0)
            {
                if (!string.IsNullOrWhiteSpace(obsResult.ChurnScore))
                    emitter.SetConnectionChurnScore(obsResult.ChurnScore);
                observedNetworkActivity = observedNetworkActivity || obsResult.TcpPeak > 0;
                emitter.SetObservationMachineMetadata(
                    effectiveWindow,
                    normalizedInterval,
                    obsResult.Rounds,
                    obsResult.ProcessUnionCount,
                    obsResult.ProcessPeakSample,
                    obsResult.ProcessChurn,
                    obsResult.TcpPeak,
                    obsResult.TcpDelta,
                    obsResult.ShortLivedProcessSuspected,
                    obsResult.ShortLivedNetworkSuspected);
                ApplyObservationEvidenceEnrichment(emitter, obsResult, baselinePids, startUtc, normalizedInterval);
                EmitProcessObservationSummary(emitter, obsResult, baselinePids);
            }

            ApplyProcessContextToMemoryEvidence(emitter);

            var endUtc = DateTime.UtcNow;
            var durationMs = (long)(endUtc - startUtc).TotalMilliseconds;
            var interferenceReasons = AssessInterference(emitter);
            if (interferenceReasons.Count > 0)
                diagnostics.Add($"interference_suspected: {string.Join(", ", interferenceReasons)}");
            emitter.SetCollectionMetadata(durationMs, partialScan, interferenceReasons.Count > 0);
            emitter.SetDurationBudgetConsumedSec((int)Math.Round(durationMs / 1000.0, MidpointRounding.AwayFromZero));
            emitter.SetCollectionEndTimeUtc(endUtc.ToString("yyyy-MM-ddTHH:mm:ssZ"));
            emitter.SetDiagnostics(diagnostics);
            emitter.SetNetworkActivityPresent(observedNetworkActivity);
            if (failureReasons.Count > 0)
                emitter.SetFailureReasonClass(failureReasons);

            var package = emitter.BuildPackage();
            var evidencePath = Path.Combine(options.OutputDir, "evidence.json");
            await File.WriteAllTextAsync(evidencePath, JsonSerializer.Serialize(package, JsonOptions), cancellationToken).ConfigureAwait(false);

            var reportPath = Path.Combine(options.OutputDir, "endpoint_report.md");
            await ReportWriter.WriteReportAsync(
                reportPath,
                package,
                "full report",
                Array.Empty<string>(),
                cancellationToken).ConfigureAwait(false);

            await ManifestWriter.WriteManifestAsync(options.OutputDir, evidencePath, reportPath, options.ManifestHmacKey, cancellationToken).ConfigureAwait(false);
            var manifestPath = Path.Combine(options.OutputDir, "manifest.json");

            if (options.CreateZip && !string.IsNullOrEmpty(options.ZipPath))
            {
                await ZipWriter.CreateEvidenceZipAsync(options.ZipPath, options.OutputDir, cancellationToken: cancellationToken).ConfigureAwait(false);
                if (options.ZipOnlyOutput)
                    CleanupIntermediateFiles(options.OutputDir, evidencePath, reportPath, manifestPath);
            }

            return new ScanRunnerResult
            {
                ExitCode = 0,
                EvidenceCount = package.Evidence.Count,
                Diagnostics = diagnostics,
                EvidencePath = evidencePath,
                ManifestPath = manifestPath,
                ReportPath = reportPath,
                ZipPath = options.CreateZip ? options.ZipPath : null
            };
        }
        catch (Exception ex)
        {
            diagnostics.Add($"fatal: {ex.Message}");
            return new ScanRunnerResult
            {
                ExitCode = 1,
                EvidenceCount = emitter.Evidence.Count,
                Diagnostics = diagnostics,
                ErrorMessage = ex.Message
            };
        }
    }

    private const int InterferenceMinProcessDelta = 5;
    private const double InterferenceProcessDeltaFraction = 0.03;
    private const int InterferenceMinOrphanSocketOwners = 2;

    /// <summary>
    /// Cross-source visibility check from the consistency summary. Conservative by design: the three process
    /// sources are sampled seconds apart, so small deltas are normal churn and only larger ones count; sockets owned
    /// by PIDs that no process source shows are the stronger hint (a process hidden from user-mode enumeration).
    /// Reasons go to diagnostics (report-only); the metadata carries the boolean only.
    /// </summary>
    internal static List<string> AssessInterference(EvidenceEmitter emitter)
    {
        var reasons = new List<string>();
        var summary = emitter.Evidence.FirstOrDefault(e => e.Signal == "consistency_summary");
        if (summary == null)
            return reasons;
        static int Num(Dictionary<string, object?>? d, string key) =>
            d != null && d.TryGetValue(key, out var v) && v is int i ? i : 0;
        var sources = summary.Details.TryGetValue("process_sources", out var s) ? s as Dictionary<string, object?> : null;
        var deltas = summary.Details.TryGetValue("deltas", out var dl) ? dl as Dictionary<string, object?> : null;
        var network = summary.Details.TryGetValue("network_sources", out var ns) ? ns as Dictionary<string, object?> : null;

        int toolhelp = Num(sources, "toolhelp_snapshot"), wmi = Num(sources, "wmi_win32_process"), tasklist = Num(sources, "tasklist");
        var processCount = Math.Max(toolhelp, Math.Max(wmi, tasklist));
        var threshold = Math.Max(InterferenceMinProcessDelta, (int)Math.Ceiling(processCount * InterferenceProcessDeltaFraction));
        // A source that returned nothing failed (service stopped, timeout); its "delta" is not a disagreement.
        var deltasToUse = new List<int>();
        if (toolhelp > 0 && wmi > 0)
        {
            deltasToUse.Add(Num(deltas, "toolhelp_only_count"));
            deltasToUse.Add(Num(deltas, "wmi_only_count"));
        }
        if (toolhelp > 0 && tasklist > 0)
            deltasToUse.Add(Num(deltas, "tasklist_only_count"));
        var worstDelta = deltasToUse.Count > 0 ? deltasToUse.Max() : 0;
        if (worstDelta > threshold)
            reasons.Add($"process_source_mismatch({worstDelta}>{threshold})");

        // Distinct owner PIDs (older summaries without the field fall back to the larger per-protocol count).
        var orphanOwners = network != null && network.ContainsKey("socket_owner_without_process_count")
            ? Num(network, "socket_owner_without_process_count")
            : Math.Max(Num(network, "tcp_owner_without_process_count"), Num(network, "udp_owner_without_process_count"));
        if (toolhelp > 0 && orphanOwners >= InterferenceMinOrphanSocketOwners)
            reasons.Add($"socket_owner_without_process({orphanOwners})");
        return reasons;
    }

    private static void ApplyProcessContextToMemoryEvidence(EvidenceEmitter emitter)
    {
        var contextByPid = new Dictionary<int, Dictionary<string, object?>>();
        foreach (var e in emitter.Evidence)
        {
            if (e.Category != "process" || e.Signal != "process_enumerated" || e.Target.Pid is not int pid)
                continue;
            var context = new Dictionary<string, object?>();
            if (e.Details.TryGetValue("process_enrichment", out var enrichmentObj) &&
                enrichmentObj is Dictionary<string, object?> enrichment &&
                enrichment.Count > 0)
            {
                foreach (var kv in enrichment)
                    context[kv.Key] = kv.Value;
            }
            if (e.Details.TryGetValue("process_identity", out var identityObj) &&
                identityObj is Dictionary<string, object?> identity &&
                identity.Count > 0)
            {
                context["identity"] = new Dictionary<string, object?>(identity);
            }
            if (context.Count > 0)
                contextByPid[pid] = context;
        }

        foreach (var e in emitter.Evidence)
        {
            if (e.Category != "memory" || e.Target.Pid is not int pid)
                continue;
            if (!contextByPid.TryGetValue(pid, out var context))
                continue;
            e.Details["process_context"] = new Dictionary<string, object?>(context);
        }
    }

    private static HashSet<int> CollectBaselinePids(EvidenceEmitter emitter)
    {
        var pids = new HashSet<int>();
        foreach (var e in emitter.Evidence)
        {
            if (e.Category == "process" && e.Signal == "process_enumerated" && e.Target.Pid is { } pp)
                pids.Add(pp);
            if (e.Category == "network" && e.Target.Pid is { } np)
                pids.Add(np);
            if (e.Category == "network" && e.Details.TryGetValue("pid", out var po))
            {
                if (po is long l) pids.Add((int)l);
                else if (po is int ii) pids.Add(ii);
            }
        }
        return pids;
    }

    private sealed class ObservationAccumulator
    {
        public Dictionary<int, PidObservation> PerPid { get; } = new();
        public int ProcessPeakSample { get; set; }
        public int ProcessUnionCount { get; set; }
        public int TcpPeak { get; set; }
        public int TcpDelta { get; set; }
        public string ChurnScore { get; set; } = "low";
        public int RoundsExecuted { get; set; }

        public class PidObservation
        {
            public int FirstRound { get; set; }
            public int LastRound { get; set; }
            public int SeenRounds { get; set; }
            /// <summary>Image name captured while sampling (a later lookup by PID may hit an exited or reused PID).</summary>
            public string? Name { get; set; }
            /// <summary>The PID showed a different image name in a later round: the PID was reused within the window.</summary>
            public bool NameChanged { get; set; }
        }
    }

    private static void ApplyObservationEvidenceEnrichment(
        EvidenceEmitter emitter,
        ObservationResultDto obs,
        HashSet<int> baselinePids,
        DateTime startUtc,
        int intervalSec)
    {
        if (obs.Rounds <= 0) return;

        foreach (var e in emitter.Evidence)
        {
            if (e.Category != "process" || e.Signal != "process_enumerated" || e.Target.Pid is not int pid)
                continue;
            if (!obs.PerPidObservation.TryGetValue(pid, out var ob))
                continue;
            var t0 = RoundTimeUtc(obs, ob.FirstRound, startUtc, intervalSec);
            var t1 = RoundTimeUtc(obs, ob.LastRound, startUtc, intervalSec);
            e.Details["first_seen_utc"] = t0;
            e.Details["last_seen_utc"] = t1;
            e.Details["seen_count"] = ob.SeenRounds;
            e.Details["seen_in_observation_window"] = true;
            e.Details["seen_in_snapshot"] = true;
            // The PID showed another image name during the window: the counts above may mix two processes.
            if (ob.NameChanged)
                e.Details["pid_reused_in_window"] = true;
        }

        foreach (var e in emitter.Evidence)
        {
            if (e.Category != "network") continue;
            if (e.Details.TryGetValue("local_address", out var _) == false) continue;
            var key = NetworkFingerprintFromDetails(e.Details);
            if (string.IsNullOrEmpty(key)) continue;
            if (obs.TcpKeyObservation.TryGetValue(key, out var rounds))
            {
                e.Details["first_seen_utc"] = RoundTimeUtc(obs, rounds.FirstRound, startUtc, intervalSec);
                e.Details["last_seen_utc"] = RoundTimeUtc(obs, rounds.LastRound, startUtc, intervalSec);
                e.Details["seen_count"] = rounds.SeenRounds;
                e.Details["seen_in_observation_window"] = true;
                e.Details["seen_in_snapshot"] = true;
                e.Details["observation_transient"] = rounds.SeenRounds < Math.Max(2, obs.Rounds / 2);
            }
        }

        foreach (var pid in obs.OnlyObservationPids)
        {
            if (baselinePids.Contains(pid)) continue;
            obs.PerPidObservation.TryGetValue(pid, out var ob);
            var name = ob?.Name ?? "unknown";

            var details = new Dictionary<string, object?>
            {
                ["observation_only"] = true,
                ["seen_in_observation_window"] = true,
                ["seen_in_snapshot"] = false
            };
            if (ob != null)
            {
                details["first_seen_utc"] = RoundTimeUtc(obs, ob.FirstRound, startUtc, intervalSec);
                details["last_seen_utc"] = RoundTimeUtc(obs, ob.LastRound, startUtc, intervalSec);
                details["seen_count"] = ob.SeenRounds;
                if (ob.NameChanged)
                    details["pid_reused_in_window"] = true;
            }
            emitter.AddEvidence(
                $"process-obs-{pid}",
                "process",
                "process",
                pid,
                name,
                null,
                "process_enumerated",
                details,
                0.5,
                "low",
                "Process observed only during bounded observation window (may be short-lived).",
                null);
        }
    }

    /// <summary>
    /// Time a round actually ran. Observation starts only after every collector finished, so the former
    /// "scan start + round * interval" placed first/last-seen times minutes too early.
    /// </summary>
    private static string RoundTimeUtc(ObservationResultDto obs, int round, DateTime startUtc, int intervalSec)
    {
        var t = round >= 0 && round < obs.RoundTimesUtc.Count
            ? obs.RoundTimesUtc[round]
            : startUtc.AddSeconds(Math.Max(0, round) * intervalSec); // defensive fallback only
        return t.ToString("yyyy-MM-ddTHH:mm:ssZ");
    }

    private static string? NetworkFingerprintFromDetails(Dictionary<string, object?> d)
    {
        int pid = -1;
        if (d.TryGetValue("pid", out var v))
        {
            if (v is int i) pid = i;
            else if (v is long l) pid = (int)l;
        }

        if (pid < 0) return null;
        var la = d.TryGetValue("local_address", out var a) ? a?.ToString() : null;
        var ra = d.TryGetValue("remote_address", out var r) ? r?.ToString() : null;
        var lp = d.TryGetValue("local_port", out var lpv) ? lpv : null;
        var rp = d.TryGetValue("remote_port", out var rpv) ? rpv : null;
        if (la == null || ra == null) return null;
        return TcpObservationSampler.FormatKey(pid, la, ScopeId(d, "local_scope_id"), lp, ra, ScopeId(d, "remote_scope_id"), rp);
    }

    private static long ScopeId(Dictionary<string, object?> d, string key) =>
        d.TryGetValue(key, out var v) ? v switch { long l => l, int i => i, uint u => u, _ => 0 } : 0;

    private sealed class ObservationResultDto
    {
        public string ChurnScore { get; init; } = "low";
        public int ProcessUnionCount { get; init; }
        public int ProcessChurn { get; init; }
        public int TcpDelta { get; init; }
        public int TcpPeak { get; init; }
        public int Rounds { get; init; }
        public int ProcessPeakSample { get; init; }
        public bool ShortLivedProcessSuspected { get; init; }
        public bool ShortLivedNetworkSuspected { get; init; }
        public Dictionary<int, ObservationAccumulator.PidObservation> PerPidObservation { get; init; } = new();
        public Dictionary<string, TcpObservationStats> TcpKeyObservation { get; init; } = new(StringComparer.Ordinal);
        public HashSet<int> OnlyObservationPids { get; init; } = new();
        public HashSet<int> FinalRoundPids { get; init; } = new();
        public HashSet<int> EarlyExitPids { get; init; } = new();
        /// <summary>Wall-clock UTC start of each observation round (index = round number).</summary>
        public List<DateTime> RoundTimesUtc { get; init; } = new();
    }

    private sealed class TcpObservationStats
    {
        public int FirstRound { get; set; }
        public int LastRound { get; set; }
        public int SeenRounds { get; set; }
    }

    private static async Task<ObservationResultDto> RunBoundedObservationAsync(
        int windowSeconds,
        int intervalSeconds,
        Stopwatch runSw,
        long workBudgetMs,
        HashSet<int> baselinePids,
        List<string> diagnostics,
        CancellationToken cancellationToken)
    {
        if (windowSeconds <= 0 || !OperatingSystem.IsWindows())
        {
            return new ObservationResultDto { Rounds = 0 };
        }

        var acc = new ObservationAccumulator();
        var maxRounds = ScanBudget.MaxObservationRounds(windowSeconds, intervalSeconds);
        var intervalMs = intervalSeconds * 1000L;
        var obsDeadlineMs = Math.Min(workBudgetMs, runSw.ElapsedMilliseconds + windowSeconds * 1000L);
        var processCounts = new List<int>();
        var tcpCounts = new List<int>();
        var pidUnion = new HashSet<int>();
        var tcpGlobalKeys = new Dictionary<string, TcpObservationStats>(StringComparer.Ordinal);
        var roundTimesUtc = new List<DateTime>();

        for (var i = 0; i < maxRounds; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var roundStartMs = runSw.ElapsedMilliseconds;
            roundTimesUtc.Add(DateTime.UtcNow);
            SampleObservationRound(i, acc, pidUnion, processCounts, tcpCounts, tcpGlobalKeys, cancellationToken);

            var lastSampleMs = Math.Max(0L, runSw.ElapsedMilliseconds - roundStartMs);
            var remainingObsMs = obsDeadlineMs - runSw.ElapsedMilliseconds;
            var delayMs = ScanBudget.ComputeNextObservationDelayMs(
                remainingObsMs, intervalMs, lastSampleMs, roundTimesUtc.Count, maxRounds);
            if (delayMs < 0)
                break;
            await Task.Delay(TimeSpan.FromMilliseconds(delayMs), cancellationToken).ConfigureAwait(false);
        }

        return BuildObservationResult(windowSeconds, intervalSeconds, acc, pidUnion, processCounts, tcpCounts, tcpGlobalKeys, roundTimesUtc, baselinePids, diagnostics);
    }

    private static void SampleObservationRound(
        int roundIndex,
        ObservationAccumulator acc,
        HashSet<int> pidUnion,
        List<int> processCounts,
        List<int> tcpCounts,
        Dictionary<string, TcpObservationStats> tcpGlobalKeys,
        CancellationToken cancellationToken)
    {
        var sampledCount = SampleProcessesForRound(roundIndex, acc, pidUnion);
        processCounts.Add(sampledCount);
        if (sampledCount > acc.ProcessPeakSample)
            acc.ProcessPeakSample = sampledCount;

        try
        {
            tcpCounts.Add(IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections().Length);
        }
        catch
        {
            tcpCounts.Add(0);
        }

        foreach (var k in TcpObservationSampler.SnapshotEstablishedKeys(cancellationToken))
        {
            if (!tcpGlobalKeys.TryGetValue(k, out var stat))
                tcpGlobalKeys[k] = new TcpObservationStats { FirstRound = roundIndex, LastRound = roundIndex, SeenRounds = 1 };
            else
            {
                stat.LastRound = roundIndex;
                stat.SeenRounds++;
            }
        }
    }

    private static int SampleProcessesForRound(int roundIndex, ObservationAccumulator acc, HashSet<int> pidUnion)
    {
        var sampledCount = 0;
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                var id = p.Id;
                string? sampledName = null;
                try { sampledName = p.ProcessName; } catch { /* exited between enumeration and read */ }
                pidUnion.Add(id);
                sampledCount++;
                if (!acc.PerPid.TryGetValue(id, out var obs))
                {
                    acc.PerPid[id] = new ObservationAccumulator.PidObservation
                    {
                        FirstRound = roundIndex,
                        LastRound = roundIndex,
                        SeenRounds = 1,
                        Name = sampledName
                    };
                }
                else
                {
                    obs.LastRound = roundIndex;
                    obs.SeenRounds++;
                    if (sampledName != null)
                    {
                        if (obs.Name == null)
                            obs.Name = sampledName;
                        else if (!string.Equals(obs.Name, sampledName, StringComparison.OrdinalIgnoreCase))
                            obs.NameChanged = true;
                    }
                }
            }
            finally { p.Dispose(); }
        }
        return sampledCount;
    }

    private static ObservationResultDto BuildObservationResult(
        int windowSeconds,
        int intervalSeconds,
        ObservationAccumulator acc,
        HashSet<int> pidUnion,
        List<int> processCounts,
        List<int> tcpCounts,
        Dictionary<string, TcpObservationStats> tcpGlobalKeys,
        List<DateTime> roundTimesUtc,
        HashSet<int> baselinePids,
        List<string> diagnostics)
    {
        acc.ProcessUnionCount = pidUnion.Count;
        acc.RoundsExecuted = roundTimesUtc.Count;
        var lastRoundIndex = acc.RoundsExecuted - 1;
        var finalRoundPids = lastRoundIndex >= 0
            ? new HashSet<int>(acc.PerPid.Where(kv => kv.Value.LastRound == lastRoundIndex).Select(kv => kv.Key))
            : new HashSet<int>();
        var processChurn = processCounts.Count > 1 ? Math.Abs(processCounts.Max() - processCounts.Min()) : 0;
        var tcpDelta = tcpCounts.Count > 1 ? Math.Abs(tcpCounts.Max() - tcpCounts.Min()) : 0;
        acc.TcpDelta = tcpDelta;
        acc.TcpPeak = tcpCounts.Count > 0 ? tcpCounts.Max() : 0;
        acc.ChurnScore = tcpDelta >= 80 ? "high" : tcpDelta >= 20 ? "medium" : "low";

        var onlyObs = new HashSet<int>(pidUnion);
        onlyObs.ExceptWith(baselinePids);
        var earlyExitPids = acc.PerPid
            .Where(kv => kv.Value.LastRound < lastRoundIndex)
            .Select(kv => kv.Key)
            .ToHashSet();

        var shortLivedProc = onlyObs.Count > 0;
        var shortLivedNet = tcpDelta >= 20 && tcpGlobalKeys.Values.Any(v => v.SeenRounds < acc.RoundsExecuted);

        diagnostics.Add(
            $"observation_window: ok (bounded={windowSeconds}s, interval={intervalSeconds}s, unique_processes={acc.ProcessUnionCount}, process_churn={processChurn}, tcp_delta={tcpDelta}, tcp_peak={acc.TcpPeak}, churn={acc.ChurnScore})");

        return new ObservationResultDto
        {
            ChurnScore = acc.ChurnScore,
            ProcessUnionCount = acc.ProcessUnionCount,
            ProcessChurn = processChurn,
            TcpDelta = tcpDelta,
            TcpPeak = acc.TcpPeak,
            Rounds = acc.RoundsExecuted,
            ProcessPeakSample = acc.ProcessPeakSample,
            ShortLivedProcessSuspected = shortLivedProc,
            ShortLivedNetworkSuspected = shortLivedNet,
            PerPidObservation = acc.PerPid.ToDictionary(kv => kv.Key, kv => kv.Value),
            TcpKeyObservation = tcpGlobalKeys,
            OnlyObservationPids = onlyObs,
            FinalRoundPids = finalRoundPids,
            EarlyExitPids = earlyExitPids,
            RoundTimesUtc = roundTimesUtc
        };
    }

    private static void EmitProcessObservationSummary(EvidenceEmitter emitter, ObservationResultDto obs, HashSet<int> baselinePids)
    {
        if (obs.Rounds <= 0)
            return;

        const int maxProcessSample = 12;
        var newProcessRows = obs.OnlyObservationPids
            .OrderBy(pid => pid)
            .Take(maxProcessSample)
            .Select(pid => BuildObservationProcessRow(pid, obs))
            .ToList();
        var terminatedRows = obs.EarlyExitPids
            .Where(pid => !obs.FinalRoundPids.Contains(pid) && !baselinePids.Contains(pid))
            .OrderBy(pid => pid)
            .Take(maxProcessSample)
            .Select(pid => BuildObservationProcessRow(pid, obs))
            .ToList();

        emitter.AddEvidence(
            "process-observation-summary-1",
            "artefact",
            "host",
            null,
            "process_observation",
            null,
            "process_observation_summary",
            new Dictionary<string, object?>
            {
                ["rounds"] = obs.Rounds,
                ["process_union_count"] = obs.ProcessUnionCount,
                ["process_peak_count"] = obs.ProcessPeakSample,
                ["process_churn_count"] = obs.ProcessChurn,
                ["new_process_count"] = obs.OnlyObservationPids.Count,
                ["terminated_process_count"] = obs.EarlyExitPids.Count(pid => !obs.FinalRoundPids.Contains(pid) && !baselinePids.Contains(pid)),
                ["new_processes"] = newProcessRows,
                ["terminated_processes"] = terminatedRows,
                ["bounds"] = new Dictionary<string, object?>
                {
                    ["process_sample_max"] = maxProcessSample
                }
            },
            0.85,
            "low",
            "Bounded process observation summary for short-lived lifecycle visibility.",
            null);
    }

    private static Dictionary<string, object?> BuildObservationProcessRow(int pid, ObservationResultDto obs)
    {
        var row = new Dictionary<string, object?>
        {
            ["pid"] = pid
        };
        if (obs.PerPidObservation.TryGetValue(pid, out var ob))
        {
            row["first_round"] = ob.FirstRound;
            row["last_round"] = ob.LastRound;
            row["seen_rounds"] = ob.SeenRounds;
            // Name captured while sampling; a post-window PID lookup could name an unrelated process.
            var name = ProcessCollector.TruncateForEvidence(ob.Name, 80);
            if (name != null)
                row["name"] = name;
            if (ob.NameChanged)
                row["pid_reused_in_window"] = true;
        }
        return row;
    }

    private static void CleanupIntermediateFiles(string outputDir, string evidencePath, string reportPath, string manifestPath)
    {
        TryDelete(evidencePath);
        TryDelete(reportPath);
        TryDelete(manifestPath);
        TryDelete(Path.Combine(outputDir, "manifest.sig"));
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch
        {
            // Best-effort cleanup only; never fail scan output on local delete errors.
        }
    }

    private static string GetPrivilegeLevel()
    {
        if (!OperatingSystem.IsWindows()) return "unknown";
        try
        {
            var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            var principal = new System.Security.Principal.WindowsPrincipal(identity);
            return principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator) ? "elevated" : "normal";
        }
        catch { return "unknown"; }
    }
}
