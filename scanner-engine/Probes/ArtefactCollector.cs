using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using NineSTriage.Engine.Evidence;

namespace NineSTriage.Engine.Probes;

/// <summary>Artefact collector: Prefetch snapshot, Amcache observable, event log indicator, recent executables (Prefetch modified in 24h). Aligned with C++ artefact.cpp. No path in evidence per SECURITY_MODEL §9 where applicable.</summary>
public sealed class ArtefactCollector : ICollector
{
    public string Name => "artefact";

    private const int MaxPrefetchEvidence = 50;
    private const int MaxRecentExecutableEvidence = 30;
    private const long RecentExecutableWindowSeconds = 24 * 60 * 60; // 24h

    private const int EventlogSequentialRead = 0x0004;
    private const int EventlogForwardsRead = 0x0008;

    public CollectResult Collect(IEvidenceSink sink, long remainingMs = -1, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return CollectResult.Fail("Artefact collector is Windows-only.", "api_not_supported");

        var deadline = CollectorDeadline.Start(remainingMs);

        try
        {
            if (deadline.IsNear()) return CollectResult.Partial("time_budget");
            var r1 = CollectPrefetchSnapshot(sink, deadline, cancellationToken);
            if (r1.Status == CollectStatus.Fail) return r1;

            if (deadline.IsNear()) return CollectResult.Partial("time_budget");
            var r2 = CollectAmcacheSnapshot(sink, deadline, cancellationToken);
            if (r2.Status == CollectStatus.Fail) return r2;

            if (deadline.IsNear()) return CollectResult.Partial("time_budget");
            var r3 = CollectEventLogIndicator(sink, deadline, cancellationToken);
            if (r3.Status == CollectStatus.Fail) return r3;

            if (deadline.IsNear()) return CollectResult.Partial("time_budget");
            var r4 = CollectRecentExecutables(sink, deadline, cancellationToken);
            if (r4.Status == CollectStatus.Fail) return r4;

            var partials = new[] { r1, r2, r3, r4 }.Where(r => r.Status == CollectStatus.Partial).ToList();
            if (partials.Count == 0)
                return CollectResult.Ok();
            var reasons = partials.Select(r => r.Message).Where(m => !string.IsNullOrWhiteSpace(m)).ToList();
            return CollectResult.Partial(reasons.Count > 0 ? string.Join("; ", reasons) : null);
        }
        catch (Exception ex)
        {
            return CollectResult.Fail(ex.Message, "unknown");
        }
    }

    private static IEnumerable<string> NewestFirst(string dir, string pattern)
    {
        var files = new List<FileInfo>();
        foreach (var f in new DirectoryInfo(dir).EnumerateFiles(pattern))
        {
            try { _ = f.LastWriteTimeUtc; files.Add(f); }
            catch (IOException) { /* vanished while listing */ }
        }
        return files.OrderByDescending(f => f.LastWriteTimeUtc).Select(f => f.FullName);
    }

    private static CollectResult CollectPrefetchSnapshot(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken ct)
    {
        var sysRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows); // known folder, not the user-controllable %SystemRoot%
        if (string.IsNullOrEmpty(sysRoot)) return CollectResult.Partial();

        var searchDir = Path.Combine(sysRoot, "Prefetch");
        if (!Directory.Exists(searchDir)) return CollectResult.Partial();

        string? partialReason = null;
        int seq = 0;
        try
        {
            // Newest first: with a cap, the most recently run executables matter most for triage.
            foreach (var path in NewestFirst(searchDir, "*.pf"))
            {
                if (deadline.IsNear(50)) { partialReason = "time_budget"; break; }
                ct.ThrowIfCancellationRequested();
                if (seq >= MaxPrefetchEvidence) { partialReason = "prefetch_evidence_cap"; break; }
                var filename = Path.GetFileName(path) ?? "unknown";
                long sizeBytes = 0;
                try
                {
                    sizeBytes = new FileInfo(path).Length;
                }
                catch { }
                seq++;
                var details = new Dictionary<string, object?>
                {
                    ["filename"] = filename,
                    ["size_bytes"] = sizeBytes
                };
                sink.AddEvidence($"EV-A-{seq}", "artefact", "file", null, filename, null,
                    "prefetch_anomaly", details, 0.5, "low", "Prefetch file observed (snapshot)", null);
            }
        }
        catch (UnauthorizedAccessException) { partialReason = "prefetch_access_denied"; }
        return partialReason != null ? CollectResult.Partial(partialReason) : CollectResult.Ok();
    }

    private static CollectResult CollectAmcacheSnapshot(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken ct)
    {
        var sysRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows); // known folder, not the user-controllable %SystemRoot%
        if (string.IsNullOrEmpty(sysRoot)) return CollectResult.Ok();

        var path = Path.Combine(sysRoot, "AppCompat", "Programs", "Amcache.hve");
        try
        {
            if (!File.Exists(path)) return CollectResult.Ok();
            ct.ThrowIfCancellationRequested();
            long sizeBytes = new FileInfo(path).Length;
            var details = new Dictionary<string, object?>
            {
                ["observable"] = true,
                ["size_bytes"] = sizeBytes
            };
            sink.AddEvidence("EV-A-Amcache-1", "artefact", "amcache", null, "amcache", null,
                "amcache_artifact", details, 0.7, "low",
                "Amcache hive observable (no path in evidence)", null);
        }
        catch (UnauthorizedAccessException) { }
        catch (IOException) { }
        return CollectResult.Ok();
    }

    private const int MaxRecentSystemEvents = 8;
    private const int MaxTargetedEventsPerQuery = 5;
    private const string EventlogProvider = "Microsoft-Windows-Eventlog";
    private const string SecurityAuditingProvider = "Microsoft-Windows-Security-Auditing";

    /// <summary>
    /// Targeted lookups for anti-forensic events. 104 (a log was cleared) is written to System; 1100 (event
    /// logging shut down), 1102 (audit log cleared) and 4719 (audit policy changed) live in Security.
    /// </summary>
    private static readonly (string Channel, string XPath)[] TargetedEventQueries =
    {
        ("System", $"*[System[Provider[@Name='{EventlogProvider}'] and (EventID=104)]]"),
        ("Security", $"*[System[(Provider[@Name='{EventlogProvider}'] and (EventID=1100 or EventID=1102)) or (Provider[@Name='{SecurityAuditingProvider}'] and EventID=4719)]]"),
    };

    private static CollectResult CollectEventLogIndicator(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var seen = new HashSet<(string Channel, long RecordId)>();
        var partialReasons = new List<string>();
        var timedOut = new System.Runtime.CompilerServices.StrongBox<bool>();

        int targetedSeq = 0;
        foreach (var (channel, xpath) in TargetedEventQueries)
        {
            ct.ThrowIfCancellationRequested();
            if (deadline.IsNear())
            {
                partialReasons.Add("time_budget");
                return CollectResult.Partial(string.Join(",", partialReasons));
            }
            try
            {
                foreach (var rev in ReadNewestEvents(channel, xpath, MaxTargetedEventsPerQuery, deadline, timedOut))
                {
                    using (rev)
                    {
                        if (rev.RecordId is long rid && !seen.Add((channel, rid)))
                            continue;
                        targetedSeq++;
                        sink.AddEvidence($"EV-A-ELT-{targetedSeq}", "artefact", "event_log", null, channel, null,
                            "event_log_indicator", BuildEventDetails(rev, channel, "targeted"), 0.75, "medium",
                            "Anti-forensic or audit-policy event record found (bounded; no rendered message)", null);
                    }
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or EventLogException)
            {
                // Security channel needs admin (or Event Log Readers); report the gap rather than fabricate rows.
                partialReasons.Add($"{channel.ToLowerInvariant()}_log_unreadable");
            }
        }

        if (deadline.IsNear())
        {
            partialReasons.Add("time_budget");
            return CollectResult.Partial(string.Join(",", partialReasons));
        }
        try
        {
            int seq = 0;
            foreach (var rev in ReadNewestEvents("System", "*", MaxRecentSystemEvents, deadline, timedOut))
            {
                using (rev)
                {
                    ct.ThrowIfCancellationRequested();
                    if (rev.RecordId is long rid && !seen.Add(("System", rid)))
                        continue;
                    seq++;
                    sink.AddEvidence($"EV-A-EL-{seq}", "artefact", "event_log", null, "System", null,
                        "event_log_indicator", BuildEventDetails(rev, "System", "recent_sample"), 0.6, "low",
                        "Windows event record metadata sampled (bounded; no rendered message)", null);
                }
            }

            if (seq == 0 && targetedSeq == 0)
                EmitLegacyEventLogReachability(sink);
        }
        catch (Exception ex)
        {
            partialReasons.Add("system_recent_sample_failed");
            sink.AddEvidence("EV-A-EventLog-err", "artefact", "event_log", null, "System", null,
                "event_log_indicator", new Dictionary<string, object?>
                {
                    ["channel"] = "System",
                    ["indicator_kind"] = "operational_indicator",
                    ["error"] = ex.Message[..Math.Min(120, ex.Message.Length)]
                }, 0.4, "low",
                "Event log sampling constrained (exceptions are observable fact only)", null);
        }

        if ((timedOut.Value || deadline.IsNear()) && !partialReasons.Contains("time_budget"))
            partialReasons.Add("time_budget"); // a read may have stopped on the deadline rather than end-of-log
        return partialReasons.Count > 0 ? CollectResult.Partial(string.Join(",", partialReasons)) : CollectResult.Ok();
    }

    private const long MaxEventReadWaitMs = 10_000;

    /// <summary>
    /// Newest-first, bounded by count and by the deadline: each ReadEvent waits at most the remaining budget
    /// (a filtered query over a large log can otherwise block for a long time). A timed-out read throws
    /// EventLogException(ERROR_TIMEOUT); it ends the sequence and sets <paramref name="timedOut"/>, so callers
    /// report time_budget rather than an unreadable log. Events are yielded undisposed; the caller owns each one.
    /// </summary>
    private static IEnumerable<EventRecord> ReadNewestEvents(string channel, string xpath, int max, CollectorDeadline deadline,
        System.Runtime.CompilerServices.StrongBox<bool> timedOut)
    {
        var query = new EventLogQuery(channel, PathType.LogName, xpath) { ReverseDirection = true };
        using var reader = new EventLogReader(query);
        for (int n = 0; n < max; n++)
        {
            if (deadline.IsNear())
            {
                timedOut.Value = true;
                yield break;
            }
            EventRecord? rev;
            try
            {
                rev = deadline.IsUnlimited
                    ? reader.ReadEvent()
                    : reader.ReadEvent(TimeSpan.FromMilliseconds(Math.Clamp(deadline.RemainingMs / 2, 50, MaxEventReadWaitMs)));
            }
            catch (EventLogException ex) when (IsTimeout(ex))
            {
                timedOut.Value = true;
                yield break;
            }
            if (rev == null)
                yield break;
            yield return rev;
        }
    }

    private const int ErrorTimeout = 1460;

    private static bool IsTimeout(Exception ex) =>
        ex.HResult == ErrorTimeout || (ex.HResult & 0xFFFF) == ErrorTimeout && (ex.HResult & 0x7FFF0000) == 0x00070000;

    private static Dictionary<string, object?> BuildEventDetails(EventRecord rev, string channel, string source)
    {
        var provider = rev.ProviderName ?? "";
        return new Dictionary<string, object?>
        {
            ["channel"] = channel,
            ["provider"] = provider,
            ["event_id"] = rev.Id, // the event ID, not RecordId (the log's sequence number)
            ["record_id"] = rev.RecordId,
            ["record_time_utc"] = rev.TimeCreated?.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") ?? "",
            ["indicator_kind"] = ClassifyEvent(provider, rev.Id),
            ["query"] = source
        };
    }

    internal static string ClassifyEvent(string provider, int eventId)
    {
        if (string.Equals(provider, EventlogProvider, StringComparison.OrdinalIgnoreCase) && eventId is 104 or 1100 or 1102)
            return "log_clear_reset";
        if (string.Equals(provider, SecurityAuditingProvider, StringComparison.OrdinalIgnoreCase) && eventId == 4719)
            return "audit_policy_weakness";
        return "operational_indicator";
    }

    private static void EmitLegacyEventLogReachability(IEvidenceSink sink)
    {
        IntPtr hLog = Native.OpenEventLogW(IntPtr.Zero, "System");
        if (hLog == IntPtr.Zero) return;
        try
        {
            var buf = new byte[8192];
            if (!Native.ReadEventLogW(hLog, EventlogSequentialRead | EventlogForwardsRead, 0, buf, (uint)buf.Length, out uint read, out _)
                || read == 0)
                return;
            sink.AddEvidence("EV-A-EventLog-1", "artefact", "event_log", null, "System", null,
                "event_log_indicator", new Dictionary<string, object?>
                {
                    ["channel"] = "System",
                    ["readable"] = true,
                    ["indicator_kind"] = "operational_indicator",
                    ["provider"] = "unknown",
                    ["event_id"] = null as object,
                    ["record_time_utc"] = null as object,
                }, 0.5, "low",
                "Event log reachable but structured read returned no rows (fallback observable only).", null);
        }
        finally
        {
            Native.CloseEventLog(hLog);
        }
    }

    private static CollectResult CollectRecentExecutables(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken ct)
    {
        var sysRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows); // known folder, not the user-controllable %SystemRoot%
        if (string.IsNullOrEmpty(sysRoot)) return CollectResult.Ok();

        var searchDir = Path.Combine(sysRoot, "Prefetch");
        if (!Directory.Exists(searchDir)) return CollectResult.Ok();

        var cutoffUtc = DateTime.UtcNow.AddSeconds(-RecentExecutableWindowSeconds);
        string? partialReason = null;
        int seq = 0;
        try
        {
            // Newest first: with a cap, the most recently run executables matter most for triage.
            foreach (var path in NewestFirst(searchDir, "*.pf"))
            {
                if (deadline.IsNear(50)) { partialReason = "time_budget"; break; }
                ct.ThrowIfCancellationRequested();
                FileInfo? fi = null;
                try { fi = new FileInfo(path); } catch { continue; }
                if (fi.LastWriteTimeUtc < cutoffUtc) continue;
                if (seq >= MaxRecentExecutableEvidence) { partialReason = "recent_executable_evidence_cap"; break; }
                var filename = fi.Name;
                var modifiedUtc = fi.LastWriteTimeUtc.ToString("yyyy-MM-ddTHH:mm:ssZ");
                seq++;
                var details = new Dictionary<string, object?>
                {
                    ["filename"] = filename,
                    ["size_bytes"] = fi.Length,
                    ["modified_utc"] = modifiedUtc
                };
                sink.AddEvidence($"EV-A-Recent-{seq}", "artefact", "file", null, filename, null,
                    "recent_executable", details, 0.5, "low",
                    "Recently modified executable artefact (Prefetch; basename only, no path)", null);
            }
        }
        catch (UnauthorizedAccessException) { partialReason = "prefetch_access_denied"; }
        return partialReason != null ? CollectResult.Partial(partialReason) : CollectResult.Ok();
    }

    private static class Native
    {
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr OpenEventLogW(IntPtr lpUNCServerName, string lpSourceName);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseEventLog(IntPtr hEventLog);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool ReadEventLogW(IntPtr hEventLog, uint dwReadFlags, uint dwRecordOffset,
            byte[] lpBuffer, uint nNumberOfBytesToRead, out uint pnBytesRead, out uint pnMinNumberOfBytesNeeded);
    }
}
