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
    internal const int MaxNamedPipes = 2000;
    private const int MaxNamedPipeCountScan = 20_000;

    private const int EventlogSequentialRead = 0x0004;
    private const int EventlogForwardsRead = 0x0008;
    private const uint SynchronizeAccess = 0x00100000;
    private const int ErrorFileNotFound = 2;
    private const int ErrorAccessDenied = 5;
    private const int ErrorNoMoreFiles = 18;
    private static readonly IntPtr InvalidHandleValue = new(-1);

    public CollectResult Collect(IEvidenceSink sink, long remainingMs = -1, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return CollectResult.Fail("Artefact collector is Windows-only.", "api_not_supported");

        var deadline = CollectorDeadline.Start(remainingMs);

        try
        {
            // Order by cost: named pipes and known mutexes are sub-10ms read-only probes,
            // so run them before Prefetch/EventLog which can consume the remaining budget.
            if (deadline.IsNear()) return CollectResult.Partial("time_budget");
            var rPipes = CollectNamedPipes(sink, deadline, cancellationToken);
            if (rPipes.Status == CollectStatus.Fail) return rPipes;

            if (deadline.IsNear()) return CollectResult.Partial("time_budget");
            var rMutexes = CollectKnownMutexes(sink, deadline, cancellationToken);
            if (rMutexes.Status == CollectStatus.Fail) return rMutexes;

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

            var partials = new[] { rPipes, rMutexes, r1, r2, r3, r4 }.Where(r => r.Status == CollectStatus.Partial).ToList();
            if (partials.Count == 0)
                return CollectResult.Ok();
            var reasons = partials.Select(r => r.Message).Where(m => !string.IsNullOrWhiteSpace(m)).ToList();
            return CollectResult.Partial(reasons.Count > 0 ? string.Join("; ", reasons) : null);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return CollectResult.Fail(ex.Message, "unknown");
        }
    }

    /// <summary>
    /// Enumerates \\.\pipe\* via FindFirstFileW/FindNextFileW (names only, never opens a pipe).
    /// Emits exactly one named_pipe_inventory item on success; omits and returns Partial on enumeration failure.
    /// </summary>
    internal static CollectResult CollectNamedPipes(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var pipeNames = new List<string>(256);
        int totalSeen = 0;
        bool truncated = false;
        string? partialReason = null;

        IntPtr hFind = Native.FindFirstFileW(@"\\.\pipe\*", out var findData);
        if (hFind == InvalidHandleValue)
        {
            int err = Marshal.GetLastWin32Error();
            if (err is ErrorFileNotFound or ErrorNoMoreFiles)
            {
                EmitNamedPipeInventory(sink, pipeNames, 0, false);
                return CollectResult.Ok();
            }
            if (err == ErrorAccessDenied)
                return CollectResult.Partial("named_pipe_access_denied");
            return CollectResult.Partial($"named_pipe_enum_failed_win32_{err}");
        }

        bool stoppedEarly = false;
        try
        {
            do
            {
                ct.ThrowIfCancellationRequested();
                if (deadline.IsNear(50))
                {
                    truncated = true;
                    partialReason = "time_budget";
                    stoppedEarly = true;
                    break;
                }

                var name = findData.cFileName;
                if (!string.IsNullOrEmpty(name) && name != "." && name != "..")
                {
                    totalSeen++;
                    if (pipeNames.Count < MaxNamedPipes)
                    {
                        pipeNames.Add(name);
                    }
                    else
                    {
                        // The cap is a size bound, not missing coverage: truncated=true says so without marking the collector partial.
                        truncated = true;
                        if (totalSeen >= MaxNamedPipeCountScan)
                        {
                            stoppedEarly = true;
                            break;
                        }
                    }
                }
            }
            while (Native.FindNextFileW(hFind, out findData));

            // FindNextFileW returning false is the end of the list only with ERROR_NO_MORE_FILES; any other error
            // means the inventory is incomplete and must say so.
            if (!stoppedEarly)
            {
                int nextErr = Marshal.GetLastWin32Error();
                if (nextErr != ErrorNoMoreFiles)
                {
                    truncated = true;
                    partialReason = $"named_pipe_enum_failed_win32_{nextErr}";
                }
            }
        }
        finally
        {
            Native.FindClose(hFind);
        }

        EmitNamedPipeInventory(sink, pipeNames, totalSeen, truncated);
        return partialReason != null ? CollectResult.Partial(partialReason) : CollectResult.Ok();
    }

    private static void EmitNamedPipeInventory(IEvidenceSink sink, List<string> pipeNames, int totalSeen, bool truncated)
    {
        var details = new Dictionary<string, object?>
        {
            ["pipe_names"] = pipeNames,
            ["total_count"] = totalSeen,
            ["truncated"] = truncated,
        };
        sink.AddEvidence(
            "EV-A-Pipes-1",
            "artefact",
            "named_pipe_inventory",
            null,
            "named_pipes",
            null,
            "named_pipe_inventory",
            details,
            0.9,
            "low",
            "Bounded inventory of active Windows named pipe names (names only; no pipe opened or read).",
            null);
    }

    /// <summary>
    /// Probes the embedded known-mutex list read-only via OpenMutexW(SYNCHRONIZE, FALSE, ...) in Global\, then Local\
    /// (the scanner's own session), then Session\&lt;id&gt;\ of every other logon session. Malware usually creates an
    /// unprefixed (session-local) mutex in the infected user's session; a scanner running as SYSTEM in session 0 or as
    /// another admin over RDP would not see it through Local\. Session-local hits are reported as namespace "Local".
    /// Never creates a mutex and never enumerates system handles.
    /// </summary>
    internal static CollectResult CollectKnownMutexes(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken ct) =>
        CollectKnownMutexes(sink, KnownMutexList.Entries, KnownMutexList.ListVersion, deadline, ct);

    internal static CollectResult CollectKnownMutexes(
        IEvidenceSink sink,
        IReadOnlyList<KnownMutexList.Entry> entries,
        string listVersion,
        CollectorDeadline deadline,
        CancellationToken ct)
    {
        int limit = Math.Min(entries.Count, KnownMutexList.MaxEntries);
        int seq = 0;
        IReadOnlyList<int> otherSessions = OtherSessionIds();
        for (int i = 0; i < limit; i++)
        {
            ct.ThrowIfCancellationRequested();
            if (deadline.IsNear(50))
                return CollectResult.Partial("time_budget");

            var entry = entries[i];
            if (string.IsNullOrWhiteSpace(entry.Name))
                continue;

            string? matchedNamespace = null;
            if (MutexExists("Global\\" + entry.Name))
                matchedNamespace = "Global";
            else if (MutexExists("Local\\" + entry.Name))
                matchedNamespace = "Local";
            else
            {
                foreach (int sessionId in otherSessions)
                {
                    if (MutexExists($"Session\\{sessionId}\\{entry.Name}"))
                    {
                        matchedNamespace = "Local";
                        break;
                    }
                }
            }

            if (matchedNamespace == null)
                continue;

            seq++;
            bool isSelfTest = string.Equals(entry.Family, "veris_selftest", StringComparison.OrdinalIgnoreCase);
            var details = new Dictionary<string, object?>
            {
                ["mutex_name"] = entry.Name,
                ["namespace"] = matchedNamespace,
                ["family"] = entry.Family,
                ["list_version"] = listVersion,
            };
            sink.AddEvidence(
                $"EV-A-Mutex-{seq}",
                "artefact",
                "mutex",
                null,
                entry.Name,
                null,
                "known_mutex_present",
                details,
                0.95,
                isSelfTest ? "low" : "high",
                isSelfTest
                    ? "Built-in VERIS self-test mutex observed (lab verification only; not malware)."
                    : "Known indicator mutex name observed via read-only OpenMutexW probe.",
                null);
        }

        return CollectResult.Ok();
    }

    private const int MaxProbedSessions = 64;

    /// <summary>Logon session ids other than the scanner's own (bounded). Empty when they cannot be listed.</summary>
    private static IReadOnlyList<int> OtherSessionIds()
    {
        var ids = new List<int>();
        int own;
        try
        {
            own = System.Diagnostics.Process.GetCurrentProcess().SessionId;
        }
        catch (InvalidOperationException)
        {
            own = -1;
        }
        IntPtr info = IntPtr.Zero;
        try
        {
            if (!Native.WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out info, out int count) || info == IntPtr.Zero)
                return ids;
            int size = Marshal.SizeOf<Native.WTS_SESSION_INFOW>();
            for (int i = 0; i < count && ids.Count < MaxProbedSessions; i++)
            {
                var s = Marshal.PtrToStructure<Native.WTS_SESSION_INFOW>(info + i * size);
                if (s.SessionId != own && s.SessionId != 65536)  // 65536: the RDP listener, not a logon session
                    ids.Add(s.SessionId);
            }
        }
        catch (DllNotFoundException)
        {
            // wtsapi32 missing (Server Core variants): own session and Global\ are still probed.
        }
        finally
        {
            if (info != IntPtr.Zero)
                Native.WTSFreeMemory(info);
        }
        return ids;
    }

    private static bool MutexExists(string fullName)
    {
        IntPtr h = Native.OpenMutexW(SynchronizeAccess, false, fullName);
        if (h != IntPtr.Zero)
        {
            Native.CloseHandle(h);
            return true;
        }
        return Marshal.GetLastWin32Error() == ErrorAccessDenied;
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

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WIN32_FIND_DATAW
    {
        public uint dwFileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint dwReserved0;
        public uint dwReserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string cFileName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
        public string cAlternateFileName;
    }

    private static class Native
    {
        [StructLayout(LayoutKind.Sequential)]
        public struct WTS_SESSION_INFOW
        {
            public int SessionId;
            public IntPtr pWinStationName;
            public int State;
        }

        [DllImport("wtsapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WTSEnumerateSessionsW(IntPtr hServer, int reserved, int version, out IntPtr ppSessionInfo, out int pCount);

        [DllImport("wtsapi32.dll")]
        public static extern void WTSFreeMemory(IntPtr pMemory);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr FindFirstFileW(string lpFileName, out WIN32_FIND_DATAW lpFindFileData);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool FindNextFileW(IntPtr hFindFile, out WIN32_FIND_DATAW lpFindFileData);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool FindClose(IntPtr hFindFile);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr OpenMutexW(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(IntPtr hObject);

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
