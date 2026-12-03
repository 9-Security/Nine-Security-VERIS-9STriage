using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Management;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using NineSTriage.Engine.Evidence;

namespace NineSTriage.Engine.Probes;

/// <summary>Persistence collector: Run/RunOnce keys, Winlogon values &amp; Notify DLLs, services, scheduled tasks (TaskCache Tree), startup folders, IFEO, per-user COM registrations, BITS jobs, and WMI event consumers.</summary>
public sealed class PersistenceCollector : ICollector
{
    public string Name => "persistence";

    private const int MaxWmiConsumers = 50;
    private const int MaxScheduledTaskSamples = 256;
    private const int MaxScheduledTaskFallbackSignals = 32;
    private const int MaxStartupEntries = 512; // per Startup folder; real ones hold a handful
    private const int MaxWinlogonEntries = 8;
    private const int MaxWinlogonNotifySubkeys = 128;
    private const int MaxBitsJobs = 50;
    private const int MaxBitsJobFiles = 3;
    private const int MaxComUserClsidsPerView = 512;

    public CollectResult Collect(IEvidenceSink sink, long remainingMs = -1, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return CollectResult.Fail("Persistence collector is Windows-only.", "api_not_supported");

        var deadline = CollectorDeadline.Start(remainingMs);
        var sections = new (string Name, Func<CollectResult> Run)[]
        {
            // Order = cost: the few-row registry/folder sections first, then the large signature-checked inventories
            // (services, tasks), then WMI, the per-user COM classes (many rows, each signature-checked) and BITS
            // (activates its service). On a cold host (first run of a fresh download, Defender scanning) services +
            // tasks can use the whole share; they must not take the cheap, high-signal sections down with them.
            ("run_keys", () => CollectRunKeys(sink, deadline, cancellationToken)),
            ("winlogon", () => CollectWinlogon(sink, deadline, cancellationToken)),
            ("startup_folders", () => CollectStartupFolders(sink, deadline, cancellationToken)),
            ("ifeo", () => CollectIFEO(sink, deadline, cancellationToken)),
            ("services", () => CollectServices(sink, deadline, cancellationToken)),
            ("scheduled_tasks", () => CollectScheduledTasks(sink, deadline, cancellationToken)),
            ("wmi_event_consumers", () => CollectWmiEventConsumers(sink, deadline, cancellationToken)),
            ("com_user_classes", () => CollectComUserClasses(sink, deadline, cancellationToken)),
            ("bits_jobs", () => CollectBitsJobs(sink, deadline, cancellationToken)),
        };

        // Each section stands alone: one unreadable key (e.g. TaskCache for a non-elevated token) used to abort the
        // whole collector and drop every later section. A failed or throwing section now costs only its own evidence.
        var results = new List<(string Name, CollectResult Result)>();
        foreach (var (name, run) in sections)
        {
            if (deadline.IsNear())
            {
                results.Add((name, CollectResult.Partial("time_budget")));
                break;
            }
            results.Add((name, RunSection(name, run)));
        }
        return Aggregate(results, sections.Length);
    }

    private static CollectResult RunSection(string name, Func<CollectResult> run)
    {
        try
        {
            return run();
        }
        catch (OperationCanceledException)
        {
            throw; // cancellation belongs to the scan, not to this section
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            return CollectResult.Fail(ex.Message, "access_denied");
        }
        catch (Exception ex)
        {
            return CollectResult.Fail($"{ex.GetType().Name}: {ex.Message}", "unknown");
        }
    }

    /// <summary>
    /// Ok when every section ran clean; Fail only when every section that ran failed (nothing usable); otherwise Partial,
    /// with "section: reason (message)" so ScanRunner's classifier still sees access_denied / time_budget.
    /// </summary>
    internal static CollectResult Aggregate(IReadOnlyList<(string Name, CollectResult Result)> results, int sectionCount)
    {
        // One class for the whole collector, chosen by severity across sections (a later access_denied must not be hidden
        // behind an earlier unknown, nor behind a time_budget elsewhere in the combined message).
        string ClassOf(CollectResult r) => r.FailureReasonClass ?? CollectResult.ClassifyMessage(r.Message);
        var failed = results.Where(r => r.Result.Status == CollectStatus.Fail).ToList();
        if (results.Count > 0 && failed.Count == results.Count)
        {
            var all = string.Join("; ", failed.Select(f => $"{f.Name}: {f.Result.Message}"));
            return CollectResult.Fail(all, failed.Select(f => ClassOf(f.Result)).OrderByDescending(CollectResult.Severity).First());
        }
        var reasons = new List<string>();
        foreach (var (name, result) in results)
        {
            if (result.Status == CollectStatus.Fail)
                reasons.Add($"{name}: {result.FailureReasonClass ?? "unknown"} ({result.Message})");
            else if (result.Status == CollectStatus.Partial)
                reasons.Add(string.IsNullOrWhiteSpace(result.Message) ? $"{name}: partial" : $"{name}: {result.Message}");
        }
        var stoppedEarly = results.Count < sectionCount;
        if (stoppedEarly && !reasons.Any(r => r.Contains("time_budget", StringComparison.Ordinal)))
            reasons.Add("time_budget");
        if (reasons.Count == 0)
            return CollectResult.Ok();
        var classes = results.Where(r => r.Result.Status != CollectStatus.Ok).Select(r => ClassOf(r.Result)).ToList();
        if (stoppedEarly)
            classes.Add("timeout");
        var cls = classes.OrderByDescending(CollectResult.Severity).FirstOrDefault() ?? "unknown";
        return CollectResult.PartialWithClass(string.Join("; ", reasons.Distinct()), cls);
    }


    /// <summary>Partial with a named reason; adds time_budget when the deadline is what cut the step short.</summary>
    private static CollectResult PartialOrOk(bool partial, string reason, CollectorDeadline deadline) =>
        !partial ? CollectResult.Ok()
            : CollectResult.Partial(deadline.IsNear() ? $"{reason},time_budget" : reason);

    /// <summary>
    /// Emits every Run/RunOnce value. There is deliberately no scanner-side allowlist: substring matches on
    /// name/data (e.g. "\\system32\\") hid LOLBin persistence such as rundll32/powershell. Central scores
    /// benign entries down using publisher, signature and path context.
    /// </summary>
    private static CollectResult CollectRunKeys(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken ct)
    {
        // 64-bit and WOW64 (32-bit) views, plus the Group Policy Run list.
        var keys = new[]
        {
            (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\...\\Run"),
            (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\...\\RunOnce"),
            (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKCU\\...\\Policies\\Explorer\\Run"),
            (Registry.CurrentUser, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKCU\\...\\WOW6432Node\\Run"),
            (Registry.CurrentUser, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\...\\WOW6432Node\\RunOnce"),
            (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\...\\Run"),
            (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\...\\RunOnce"),
            (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKLM\\...\\Policies\\Explorer\\Run"),
            (Registry.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM\\...\\WOW6432Node\\Run"),
            (Registry.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\...\\WOW6432Node\\RunOnce"),
        };
        bool partial = false;
        int seq = 0;

        foreach (var (hive, subKey, keyName) in keys)
        {
            if (deadline.IsNear(50)) { partial = true; break; }
            ct.ThrowIfCancellationRequested();
            try
            {
                using var key = hive.OpenSubKey(subKey, false);
                if (key == null) continue; // absent keys are normal (RunOnce, Policies, WOW6432Node)
                // Key last-write time anchors the run-key entries on the host timeline
                // (Phase 2, VERIS_Timeline_Engine_Feasibility_Spec_260617.md). It is the
                // last time any value under this key changed — coarse but observable.
                var keyWriteUtc = TryGetKeyLastWriteUtc(key);
                foreach (var valueName in key.GetValueNames())
                {
                    if (deadline.IsNear(50)) { partial = true; break; }
                    ct.ThrowIfCancellationRequested();
                    var name = valueName ?? "unknown";
                    var raw = key.GetValue(valueName);
                    string dataStr;
                    if (raw is string s)
                        dataStr = s;
                    else if (raw is string[] multi)
                        dataStr = string.Join("; ", multi);
                    else
                        dataStr = "(non-string)";
                    seq++;
                    var details = new Dictionary<string, object?>
                    {
                        ["persistence_type"] = "run_key",
                        ["key"] = keyName,
                        ["value_name"] = name,
                        ["value_data"] = dataStr,
                    };
                    if (keyWriteUtc != null)
                        details["last_write_time_utc"] = keyWriteUtc;
                    // Same resolution as services: quotes, %VAR%, unquoted spaces, remote paths never opened.
                    AddCommandLineImageDetails(details, dataStr);
                    sink.AddEvidence($"EV-Run-{seq}", "persistence", "registry", null, name, null,
                        "run_key", details, 0.7, "low", "Run/RunOnce registry entry observed", null);
                }
            }
            catch (UnauthorizedAccessException) { partial = true; }
            catch (System.Security.SecurityException) { partial = true; }
        }
        return PartialOrOk(partial, "run_keys_incomplete", deadline);
    }

    private static CollectResult CollectServices(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken ct)
    {
        IntPtr hScm = Native.OpenSCManagerW(null, null, Native.SC_MANAGER_CONNECT | Native.SC_MANAGER_ENUMERATE_SERVICE);
        if (hScm == IntPtr.Zero)
            return CollectResult.Fail("OpenSCManager failed", Marshal.GetLastWin32Error() == 5 ? "access_denied" : "unknown");

        try
        {
            var services = EnumerateWin32Services(hScm, out var enumError, out var enumIncomplete);
            if (services is null)
                return CollectResult.Fail($"EnumServicesStatusEx failed (win32={enumError})", enumError == 5 ? "access_denied" : "unknown");

            bool partial = enumIncomplete;
            for (int i = 0; i < services.Count; i++)
            {
                if (deadline.IsNear(100)) { partial = true; break; }
                ct.ThrowIfCancellationRequested();
                var (svcName, displayName, currentState) = services[i];
                string state = currentState switch
                {
                    1 => "stopped",
                    2 => "start_pending",
                    3 => "stop_pending",
                    4 => "running",
                    5 => "continue_pending",
                    6 => "pause_pending",
                    7 => "paused",
                    _ => "unknown"
                };
                GetServiceConfig(hScm, svcName, out string rawImagePath, out string startTypeStr, out string serviceAccount);
                var details = new Dictionary<string, object?>
                {
                    ["service_name"] = svcName,
                    ["display_name"] = displayName,
                    ["state"] = state,
                    ["start_type"] = startTypeStr
                };
                if (!string.IsNullOrWhiteSpace(serviceAccount))
                    details["service_account"] = serviceAccount;
                if (!string.IsNullOrEmpty(rawImagePath))
                    AddCommandLineImageDetails(details, rawImagePath);
                details["persistence_type"] = "service_install";
                // Service registry key last-write time ~= install/last-config-change time.
                var svcInstallUtc = TryGetServiceInstallUtc(svcName);
                if (svcInstallUtc != null)
                    details["install_time_utc"] = svcInstallUtc;
                sink.AddEvidence($"EV-Svc-{i + 1}", "persistence", "service", null, svcName, null,
                    "service_install", details, 0.7, "low", "Windows service observed (non-driver)", null);
            }
            return PartialOrOk(partial, "services_incomplete", deadline);
        }
        finally
        {
            Native.CloseServiceHandle(hScm);
        }
    }

    private const int MaxServiceEnumPasses = 8;

    /// <summary>
    /// Enumerates Win32 services into unmanaged memory. The API stores string pointers that point back into
    /// the caller's buffer, so the buffer must not move: a managed byte[] would be unpinned after the call.
    /// Returns null on a hard failure (with the Win32 error code). If the service set keeps changing until the
    /// pass limit runs out, returns what was collected with <paramref name="incomplete"/> set.
    /// </summary>
    private static List<(string Name, string DisplayName, uint CurrentState)>? EnumerateWin32Services(IntPtr hScm, out int win32Error, out bool incomplete)
    {
        win32Error = 0;
        incomplete = false;
        var services = new List<(string, string, uint)>();
        // The resume index is positional: services created or deleted between passes can repeat an entry.
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var stride = Marshal.SizeOf<Native.EnumServiceStatusProcess>(); // 56 on x64 (includes alignment padding)
        uint resume = 0;
        uint bufSize = 64 * 1024;

        for (int pass = 0; pass < MaxServiceEnumPasses; pass++)
        {
            IntPtr buf = Marshal.AllocHGlobal((int)bufSize);
            try
            {
                uint bytesNeeded = 0, returned = 0;
                bool ok = Native.EnumServicesStatusExW(hScm, Native.SC_ENUM_PROCESS_INFO, Native.SERVICE_WIN32, Native.SERVICE_STATE_ALL,
                    buf, bufSize, ref bytesNeeded, ref returned, ref resume, IntPtr.Zero);
                int err = ok ? 0 : Marshal.GetLastWin32Error();
                if (!ok && err != Native.ERROR_MORE_DATA)
                {
                    win32Error = err;
                    return null;
                }

                for (int i = 0; i < returned; i++)
                {
                    var entry = Marshal.PtrToStructure<Native.EnumServiceStatusProcess>(buf + i * stride);
                    var name = entry.lpServiceName != IntPtr.Zero ? Marshal.PtrToStringUni(entry.lpServiceName) ?? "unknown" : "unknown";
                    var display = entry.lpDisplayName != IntPtr.Zero ? Marshal.PtrToStringUni(entry.lpDisplayName) ?? "" : "";
                    if (seen.Add(name))
                        services.Add((name, display, entry.ServiceStatusProcess.dwCurrentState));
                }

                if (ok)
                    return services;
                // ERROR_MORE_DATA: resume handle carries the position; grow buffer if the next entry does not fit.
                if (bytesNeeded > bufSize)
                    bufSize = bytesNeeded;
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        win32Error = Native.ERROR_MORE_DATA;
        incomplete = true;
        return services;
    }

    /// <summary>
    /// ImagePath is a command line. Evidence keeps it as <c>command_line</c>; <c>image_path</c> is the resolved
    /// executable, which is also what publisher / signature / hash enrichment opens.
    /// </summary>
    private static void AddCommandLineImageDetails(Dictionary<string, object?> details, string rawImagePath)
    {
        details["command_line"] = ProcessCollector.TruncateForEvidence(rawImagePath, 256);
        AddResolvedImageDetails(details, ImagePathResolver.Resolve(rawImagePath));
    }

    /// <summary>image_path / existence / remote flags, then publisher, signature and hash of the resolved local file.</summary>
    private static void AddResolvedImageDetails(Dictionary<string, object?> details, ImagePathResolver.Result resolved)
    {
        if (string.IsNullOrWhiteSpace(resolved.ExecutablePath))
            return;
        details["image_path"] = ProcessCollector.TruncateForEvidence(resolved.ExecutablePath, 256);
        details["image_path_exists"] = resolved.Exists;
        if (resolved.UnquotedWithSpaces)
            details["image_path_unquoted_with_spaces"] = true;
        if (resolved.Remote)
        {
            details["image_path_remote"] = true; // reported, never opened (LocalPath)
            details["signature_status"] = "remote_path_not_checked"; // signed stays unknown, not "unsigned"
        }
        if (!resolved.Exists)
            return;
        var publisher = ProcessEnrichment.GetPublisher(resolved.ExecutablePath);
        if (!string.IsNullOrWhiteSpace(publisher))
            details["publisher"] = publisher;
        ProcessEnrichment.AddFileSignatureDetails(details, resolved.ExecutablePath);
        var hash = ProcessEnrichment.TryComputeSha256(resolved.ExecutablePath);
        if (!string.IsNullOrWhiteSpace(hash))
            details["hash"] = hash;
    }

    private static void GetServiceConfig(IntPtr hScm, string serviceName, out string imagePath, out string startTypeStr, out string serviceAccount)
    {
        imagePath = "";
        startTypeStr = "unknown";
        serviceAccount = "";
        IntPtr hSvc = Native.OpenServiceW(hScm, serviceName, Native.SERVICE_QUERY_CONFIG);
        if (hSvc == IntPtr.Zero) return;
        IntPtr buf = IntPtr.Zero;
        try
        {
            uint cbNeeded = 0;
            Native.QueryServiceConfigW(hSvc, IntPtr.Zero, 0, ref cbNeeded);
            if (cbNeeded == 0) return;
            // Unmanaged buffer: the returned string pointers point into it (see EnumerateWin32Services).
            buf = Marshal.AllocHGlobal((int)cbNeeded);
            if (!Native.QueryServiceConfigW(hSvc, buf, cbNeeded, ref cbNeeded))
                return;
            var config = Marshal.PtrToStructure<Native.QueryServiceConfig>(buf);
            startTypeStr = config.dwStartType switch
            {
                0 => "boot",
                1 => "system",
                2 => "auto",
                3 => "demand",
                4 => "disabled",
                _ => "unknown"
            };
            if (config.lpBinaryPathName != IntPtr.Zero)
                imagePath = Marshal.PtrToStringUni(config.lpBinaryPathName)?.Trim() ?? ""; // untruncated: resolved before truncation
            if (config.lpServiceStartName != IntPtr.Zero)
                serviceAccount = ProcessCollector.TruncateForEvidence(Marshal.PtrToStringUni(config.lpServiceStartName), 128) ?? "";
        }
        finally
        {
            if (buf != IntPtr.Zero)
                Marshal.FreeHGlobal(buf);
            Native.CloseServiceHandle(hSvc);
        }
    }

    private static CollectResult CollectScheduledTasks(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken ct)
    {
        try
        {
            using var tree = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree", false);
            if (tree == null) return CollectResult.Fail("TaskCache Tree not accessible", "access_denied");
            bool partial = false;
            var taskPaths = new List<string>();
            EnumerateTaskPathsRecurse(tree, "", taskPaths, deadline, ref partial, ct);
            // Registry order puts the large in-box "Microsoft\" tree first, so caps used to hide third-party tasks.
            taskPaths = taskPaths
                .OrderBy(t => t.StartsWith("Microsoft\\", StringComparison.OrdinalIgnoreCase) ? 1 : 0)
                .ThenBy(t => t, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var taskMetadata = TryCollectScheduledTaskMetadata(taskPaths, deadline, ct, out var metadataPartial);
            partial = partial || metadataPartial;

            var sampledTasks = taskMetadata.Count > 0
                ? taskMetadata
                : taskPaths
                    .Take(MaxScheduledTaskSamples)
                    .Select(path => new Dictionary<string, object?> { ["task_path"] = ProcessCollector.TruncateForEvidence(path, 180) ?? path })
                    .ToList();

            sink.AddEvidence(
                "task-inventory-1",
                "persistence",
                "scheduled_task",
                null,
                "task_inventory",
                null,
                "scheduled_task_inventory",
                new Dictionary<string, object?>
                {
                    ["count"] = taskPaths.Count,
                    ["tasks"] = sampledTasks,
                    ["truncated"] = taskPaths.Count > sampledTasks.Count,
                    ["bounds"] = new Dictionary<string, object?>
                    {
                        ["tasks_max"] = MaxScheduledTaskSamples
                    }
                },
                1.0,
                "low",
                "Scheduled task inventory observed.",
                null);

            var fallbackCount = 0;
            foreach (var task in sampledTasks)
            {
                if (fallbackCount >= MaxScheduledTaskFallbackSignals)
                    break;
                if (!task.TryGetValue("task_path", out var taskPathObj))
                    continue;
                var taskPath = taskPathObj?.ToString();
                if (string.IsNullOrWhiteSpace(taskPath))
                    continue;
                fallbackCount++;
                var fallbackDetails = new Dictionary<string, object?> { ["task_path"] = taskPath, ["persistence_type"] = "scheduled_task" };
                // Propagate temporal anchors into the per-task evidence Central parses.
                if (task.TryGetValue("created_utc", out var createdUtcVal))
                    fallbackDetails["created_utc"] = createdUtcVal;
                if (task.TryGetValue("last_run_time_utc", out var lastRunUtcVal))
                    fallbackDetails["last_run_time_utc"] = lastRunUtcVal;
                if (task.TryGetValue("hidden", out var hidden))
                    fallbackDetails["hidden"] = hidden;
                if (task.TryGetValue("enabled", out var enabled))
                    fallbackDetails["enabled"] = enabled;
                if (task.TryGetValue("exec_actions", out var actionsObj) && actionsObj is List<Dictionary<string, object?>> actionRows)
                    AddTaskActionDetails(fallbackDetails, actionRows);
                if (task.TryGetValue("exec_actions_truncated", out var truncatedObj) && truncatedObj is true)
                    fallbackDetails["exec_actions_truncated"] = true;
                sink.AddEvidence($"EV-Task-{fallbackCount}", "persistence", "scheduled_task", null, taskPath, null,
                    "scheduled_task", fallbackDetails, 0.45, "low", "Scheduled task fallback sample observed", null);
            }

            return PartialOrOk(partial, "scheduled_tasks_incomplete", deadline);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            // A non-elevated token cannot open TaskCache\Tree (SecurityException, not UnauthorizedAccessException).
            return CollectResult.Fail("TaskCache access denied", "access_denied");
        }
    }

    private static void EnumerateTaskPathsRecurse(RegistryKey tree, string pathPrefix, List<string> taskPaths, CollectorDeadline deadline, ref bool partial, CancellationToken ct)
    {
        foreach (var subKeyName in tree.GetSubKeyNames())
        {
            if (deadline.IsNear(50)) { partial = true; return; }
            ct.ThrowIfCancellationRequested();
            var path = string.IsNullOrEmpty(pathPrefix) ? subKeyName : pathPrefix + "\\" + subKeyName;
            try
            {
                using var sub = tree.OpenSubKey(subKeyName, false);
                if (sub == null) continue;
                var idVal = sub.GetValue("Id");
                if (idVal is string)
                {
                    taskPaths.Add(path);
                }
                else
                    EnumerateTaskPathsRecurse(sub, path, taskPaths, deadline, ref partial, ct);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
                partial = true; // one unreadable task folder: report incomplete instead of silently skipping it
            }
        }
    }

    private static List<Dictionary<string, object?>> TryCollectScheduledTaskMetadata(List<string> taskPaths, CollectorDeadline deadline, CancellationToken ct, out bool partial)
    {
        partial = false;
        var rows = new List<Dictionary<string, object?>>();
        try
        {
            var schedulerType = Type.GetTypeFromProgID("Schedule.Service");
            if (schedulerType == null)
            {
                partial = true;
                return rows;
            }

            dynamic service = Activator.CreateInstance(schedulerType)!;
            service.Connect();
            foreach (var taskPath in taskPaths.Take(MaxScheduledTaskSamples))
            {
                ct.ThrowIfCancellationRequested();
                if (deadline.IsNear(100)) { partial = true; break; }
                try
                {
                    dynamic task = service.GetFolder(GetFolderPath(taskPath)).GetTask(GetTaskName(taskPath));
                    dynamic definition = task.Definition;
                    var row = new Dictionary<string, object?>();
                    row["task_path"] = ProcessCollector.TruncateForEvidence(taskPath, 180) ?? taskPath;
                    var author = ProcessCollector.TruncateForEvidence(SafeToString(definition?.RegistrationInfo?.Author), 120);
                    if (!string.IsNullOrWhiteSpace(author))
                        row["author"] = author;
                    row["enabled"] = SafeToBool(task.Enabled);
                    row["hidden"] = SafeToBool(definition?.Settings?.Hidden);
                    var runAs = ProcessCollector.TruncateForEvidence(SafeToString(definition?.Principal?.UserId), 120);
                    if (!string.IsNullOrWhiteSpace(runAs))
                        row["run_as"] = runAs;
                    var description = ProcessCollector.TruncateForEvidence(SafeToString(definition?.RegistrationInfo?.Description), 180);
                    if (!string.IsNullOrWhiteSpace(description))
                        row["description"] = description;
                    var runLevel = SafeToRunLevel(definition?.Principal?.RunLevel);
                    if (!string.IsNullOrWhiteSpace(runLevel))
                        row["run_level"] = runLevel;
                    var logonType = SafeToLogonType(definition?.Principal?.LogonType);
                    if (!string.IsNullOrWhiteSpace(logonType))
                        row["logon_type"] = logonType;
                    var lastRunTime = SafeTaskDate(task.LastRunTime);
                    if (!string.IsNullOrWhiteSpace(lastRunTime))
                        row["last_run_time_utc"] = lastRunTime;
                    var nextRunTime = SafeTaskDate(task.NextRunTime);
                    if (!string.IsNullOrWhiteSpace(nextRunTime))
                        row["next_run_time_utc"] = nextRunTime;
                    // Task registration date anchors "persistence_created" on the timeline.
                    var createdUtc = SafeTaskDate(definition?.RegistrationInfo?.Date);
                    if (!string.IsNullOrWhiteSpace(createdUtc))
                        row["created_utc"] = createdUtc;
                    PopulateExecMetadata(row, definition?.Actions);
                    rows.Add(row);
                }
                catch (OperationCanceledException)
                {
                    throw; // cancellation belongs to the scan (see RunSection)
                }
                catch
                {
                    partial = true;
                }
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            partial = true;
        }
        return rows;
    }

    private const int MaxTaskActions = 8;
    private const int MaxTaskActionsInspected = 32;

    /// <summary>Fields copied from the riskiest action to the top level, which is what Central scores.</summary>
    private static readonly string[] TaskActionTopLevelFields =
    {
        "command_line", "image_path", "image_path_exists", "image_path_remote", "image_path_unquoted_with_spaces",
        "publisher", "signed", "signature_status", "signature", "hash",
    };

    /// <summary>
    /// Resolves and signature-checks every exec action. All are listed in <c>exec_actions</c>; the riskiest one
    /// (remote, then unsigned, then unverifiable, then missing, then valid) fills the top-level fields.
    /// </summary>
    private static void AddTaskActionDetails(Dictionary<string, object?> details, List<Dictionary<string, object?>> actionRows)
    {
        var resolved = new List<Dictionary<string, object?>>();
        foreach (var row in actionRows)
        {
            var image = row.TryGetValue("exec_image", out var img) ? img?.ToString() : null;
            if (string.IsNullOrWhiteSpace(image))
                continue;
            var args = row.TryGetValue("exec_args", out var a) ? a?.ToString() : null;
            var action = new Dictionary<string, object?>
            {
                ["command_line"] = ProcessCollector.TruncateForEvidence(string.IsNullOrWhiteSpace(args) ? image : $"{image} {args}", 256),
            };
            // The action path is a single path (may hold %windir% etc.), not a command line.
            AddResolvedImageDetails(action, ImagePathResolver.ResolveSinglePath(image));
            resolved.Add(action);
        }
        if (resolved.Count == 0)
            return;

        var worst = resolved.OrderByDescending(TaskActionRisk).First();
        foreach (var field in TaskActionTopLevelFields)
        {
            if (worst.TryGetValue(field, out var value))
                details[field] = value;
        }
        details["exec_action_count"] = resolved.Count;
        // Always listed: Central scores every action and keeps the highest (file state alone cannot rank a
        // signed LOLBin with a malicious command line).
        details["exec_actions"] = resolved;
    }

    private static int TaskActionRisk(Dictionary<string, object?> action)
    {
        if (action.TryGetValue("image_path_remote", out var remote) && remote is true) return 4;
        if (action.TryGetValue("signed", out var signed) && signed is false) return 3;
        var status = action.TryGetValue("signature_status", out var st) ? st?.ToString() : null;
        if (status != null && (status.StartsWith("indeterminate_", StringComparison.Ordinal) || status == "signature_read_error")) return 2;
        if (!(action.TryGetValue("image_path_exists", out var exists) && exists is true)) return 1;
        return 0;
    }

    private static void PopulateExecMetadata(Dictionary<string, object?> row, dynamic? actions)
    {
        try
        {
            if (actions == null)
                return;
            // Explicit types: with a dynamic argument, `var` stays dynamic and holds a boxed int, so the former
            // `actionCount.HasValue` threw RuntimeBinderException (swallowed below) and no action was ever read.
            int? actionCount = SafeToInt(actions.Count);
            if (!actionCount.HasValue || actionCount.Value <= 0)
                return;
            row["action_count"] = actionCount.Value;
            // Every exec action (TASK_ACTION_EXEC = 0), bounded. Item 1 is often a COM handler, and a benign first
            // action must not hide a malicious second one. exec_image/exec_args keep the first for compatibility.
            var execActions = new List<Dictionary<string, object?>>();
            var truncated = false;
            // Every action is inspected (Task Scheduler allows 32); only the number of collected exec actions is capped.
            for (int i = 1; i <= Math.Min(actionCount.Value, MaxTaskActionsInspected); i++)
            {
                dynamic action = actions.Item(i);
                int? type = SafeToInt(action?.Type);
                if (type != 0)
                    continue;
                if (execActions.Count >= MaxTaskActions)
                {
                    truncated = true;
                    break;
                }
                // Kept near full length: the path is resolved and signature-checked from this value.
                string? execImage = ProcessCollector.TruncateForEvidence(SafeToString(action?.Path), 1024);
                string? execArgs = ProcessCollector.TruncateForEvidence(SafeToString(action?.Arguments), 512);
                if (string.IsNullOrWhiteSpace(execImage))
                    continue;
                var entry = new Dictionary<string, object?> { ["exec_image"] = execImage };
                if (!string.IsNullOrWhiteSpace(execArgs))
                    entry["exec_args"] = execArgs;
                execActions.Add(entry);
            }
            if (execActions.Count > 0)
            {
                row["exec_image"] = execActions[0]["exec_image"];
                if (execActions[0].TryGetValue("exec_args", out var firstArgs))
                    row["exec_args"] = firstArgs;
                row["exec_actions"] = execActions;
            }
            if (truncated || actionCount.Value > MaxTaskActionsInspected)
                row["exec_actions_truncated"] = true;
        }
        catch
        {
            // Keep bounded observable metadata only; action detail is optional.
        }
    }

    private static string GetFolderPath(string taskPath)
    {
        var normalized = taskPath.StartsWith("\\", StringComparison.Ordinal) ? taskPath : "\\" + taskPath;
        var lastSlash = normalized.LastIndexOf('\\');
        if (lastSlash <= 0)
            return "\\";
        return normalized[..lastSlash];
    }

    private static string GetTaskName(string taskPath)
    {
        var normalized = taskPath.StartsWith("\\", StringComparison.Ordinal) ? taskPath : "\\" + taskPath;
        var lastSlash = normalized.LastIndexOf('\\');
        return lastSlash < 0 ? normalized : normalized[(lastSlash + 1)..];
    }

    private static string? SafeToString(dynamic? value)
    {
        try { return value?.ToString(); } catch { return null; }
    }

    private static bool SafeToBool(dynamic? value)
    {
        try
        {
            return value != null && Convert.ToBoolean(value);
        }
        catch
        {
            return false;
        }
    }

    private static int? SafeToInt(dynamic? value)
    {
        try
        {
            return value == null ? null : Convert.ToInt32(value);
        }
        catch
        {
            return null;
        }
    }

    private static string? SafeToRunLevel(dynamic? value)
    {
        return SafeToInt(value) switch
        {
            0 => "limited",
            1 => "highest",
            _ => null
        };
    }

    private static string? SafeToLogonType(dynamic? value)
    {
        return SafeToInt(value) switch
        {
            0 => "none",
            1 => "password",
            2 => "s4u",
            3 => "interactive_token",
            4 => "group",
            5 => "service_account",
            6 => "interactive_token_or_password",
            _ => null
        };
    }

    private static string? SafeTaskDate(dynamic? value)
    {
        try
        {
            if (value == null)
                return null;
            var dt = Convert.ToDateTime(value);
            if (dt.Year < 2000)
                return null;
            return dt.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ");
        }
        catch
        {
            return null;
        }
    }

    private const int FlgMonitorSilentProcessExit = 0x200;
    private const string IfeoKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    private const string IfeoWowKey = @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    private const string SilentProcessExitKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";

    /// <summary>
    /// IFEO hijack vectors with their values: Debugger (runs instead of the image), VerifierDlls (DLLs loaded into
    /// it), GlobalFlag, and SilentProcessExit MonitorProcess (runs when the image exits; needs GlobalFlag 0x200).
    /// Both registry views are read. A GlobalFlag with no hijack value is usually debugging and is reported low.
    /// </summary>
    private static CollectResult CollectIFEO(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken ct)
    {
        var seq = 0;
        string? partialReason = null;
        var silentExit = ReadSilentProcessExitMonitors(ref partialReason);

        foreach (var (keyPath, view) in new[] { (IfeoKey, "native"), (IfeoWowKey, "wow64") })
        {
            try
            {
                using var ifeo = Registry.LocalMachine.OpenSubKey(keyPath, false);
                if (ifeo == null) continue;
                foreach (var imageName in ifeo.GetSubKeyNames())
                {
                    if (deadline.IsNear(50)) { partialReason = "time_budget"; break; }
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        using var sub = ifeo.OpenSubKey(imageName, false);
                        if (sub == null) continue;
                        EmitIfeoEntry(sink, ref seq, imageName, view, sub, silentExit);
                    }
                    catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
                    {
                        partialReason ??= "ifeo_entry_unreadable";
                    }
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
            {
                partialReason ??= "ifeo_access_denied";
            }
        }

        // SilentProcessExit monitors whose image has no IFEO key are still configured persistence (inactive
        // until GlobalFlag is set, but worth surfacing).
        foreach (var (imageName, monitor) in silentExit)
        {
            if (monitor.Reported) continue;
            seq++;
            var details = new Dictionary<string, object?>
            {
                ["persistence_type"] = "ifeo_silent_process_exit",
                ["override"] = "SilentProcessExit",
                ["registry_view"] = "native",
                ["silent_process_exit_active"] = false,
            };
            AddCommandLineImageDetails(details, monitor.Command);
            sink.AddEvidence($"EV-Pers-IFEO-{seq}", "persistence", "ifeo_hijack", null, imageName, null,
                "ifeo_hijack", details, 0.6, "low",
                "SilentProcessExit MonitorProcess configured (inactive without IFEO GlobalFlag 0x200)", null);
        }

        return partialReason != null ? CollectResult.Partial(partialReason) : CollectResult.Ok();
    }

    private sealed class SilentExitMonitor
    {
        public string Command { get; init; } = "";
        public bool Reported { get; set; }
    }

    private static Dictionary<string, SilentExitMonitor> ReadSilentProcessExitMonitors(ref string? partialReason)
    {
        var monitors = new Dictionary<string, SilentExitMonitor>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var root = Registry.LocalMachine.OpenSubKey(SilentProcessExitKey, false);
            if (root == null) return monitors;
            foreach (var imageName in root.GetSubKeyNames())
            {
                using var sub = root.OpenSubKey(imageName, false);
                var command = sub?.GetValue("MonitorProcess")?.ToString();
                if (!string.IsNullOrWhiteSpace(command))
                    monitors[imageName] = new SilentExitMonitor { Command = command };
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            partialReason ??= "silent_process_exit_unreadable";
        }
        return monitors;
    }

    private static void EmitIfeoEntry(IEvidenceSink sink, ref int seq, string imageName, string view,
        RegistryKey sub, Dictionary<string, SilentExitMonitor> silentExit)
    {
        var debugger = sub.GetValue("Debugger")?.ToString();
        var verifierDlls = sub.GetValue("VerifierDlls")?.ToString();
        var globalFlagRaw = sub.GetValue("GlobalFlag");
        int? globalFlag = globalFlagRaw switch
        {
            int i => i,
            string str when str.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
                            int.TryParse(str[2..], System.Globalization.NumberStyles.HexNumber, null, out var h) => h,
            string str when int.TryParse(str, out var d) => d,
            _ => null,
        };
        var monitorsExit = globalFlag is { } gf && (gf & FlgMonitorSilentProcessExit) != 0;
        silentExit.TryGetValue(imageName, out var monitor);
        var silentExitActive = monitorsExit && monitor != null;

        var overrides = new List<string>();
        if (!string.IsNullOrWhiteSpace(debugger)) overrides.Add("Debugger");
        if (!string.IsNullOrWhiteSpace(verifierDlls)) overrides.Add("VerifierDlls");
        if (globalFlagRaw != null) overrides.Add("GlobalFlag");
        if (silentExitActive) overrides.Add("SilentProcessExit");
        if (overrides.Count == 0) return;

        var details = new Dictionary<string, object?>
        {
            ["persistence_type"] = "ifeo",
            ["override"] = string.Join(",", overrides),
            ["registry_view"] = view,
        };
        if (globalFlag.HasValue)
            details["global_flag"] = $"0x{globalFlag.Value:X8}";
        if (!string.IsNullOrWhiteSpace(verifierDlls))
            details["verifier_dlls"] = ProcessCollector.TruncateForEvidence(verifierDlls, 256);
        if (!string.IsNullOrWhiteSpace(debugger))
        {
            details["debugger"] = ProcessCollector.TruncateForEvidence(debugger, 256);
            AddCommandLineImageDetails(details, debugger); // command_line / image_path / signature of what runs instead
        }
        if (monitor != null)
        {
            details["silent_process_exit_monitor"] = ProcessCollector.TruncateForEvidence(monitor.Command, 256);
            details["silent_process_exit_active"] = silentExitActive;
            if (string.IsNullOrWhiteSpace(debugger))
                AddCommandLineImageDetails(details, monitor.Command);
            monitor.Reported = true;
        }

        var hijack = !string.IsNullOrWhiteSpace(debugger) || !string.IsNullOrWhiteSpace(verifierDlls) || silentExitActive;
        seq++;
        sink.AddEvidence($"EV-Pers-IFEO-{seq}", "persistence", "ifeo_hijack", null, imageName, null,
            "ifeo_hijack", details, hijack ? 0.8 : 0.4, hijack ? "medium" : "low",
            hijack
                ? "IFEO hijack value present (Debugger, VerifierDlls or active SilentProcessExit monitor)"
                : "IFEO GlobalFlag set without a hijack value (commonly debugging configuration)", null);
    }

    private static CollectResult CollectStartupFolders(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken ct)
    {
        bool partial = false;
        int seq = 0;
        var specs = new[] { (Environment.SpecialFolder.Startup, "user_startup"), (Environment.SpecialFolder.CommonStartup, "common_startup") };
        foreach (var (folder, folderKind) in specs)
        {
            if (deadline.IsNear(50)) { partial = true; break; }
            ct.ThrowIfCancellationRequested();
            try
            {
                // DoNotVerify: the lookup itself must not touch the folder. A Startup folder redirected to a share
                // (folder redirection, or a planted shell-folder value) is reported, never enumerated (LocalPath).
                var basePath = Environment.GetFolderPath(folder, Environment.SpecialFolderOption.DoNotVerify);
                if (string.IsNullOrEmpty(basePath)) continue;
                if (LocalPath.IsRemote(basePath))
                {
                    partial = true;
                    sink.AddEvidence($"EV-Startup-remote-{folderKind}", "persistence", "file", null, folderKind, null,
                        "startup_folder", new Dictionary<string, object?>
                        {
                            ["persistence_type"] = "startup_folder",
                            ["folder_kind"] = folderKind,
                            ["path"] = ProcessCollector.TruncateForEvidence(basePath, 180),
                            ["image_path_remote"] = true,
                            ["enumerated"] = false,
                        }, 0.6, "medium",
                        "Startup folder resolves to a remote location; not enumerated (remote paths are never opened)", null);
                    continue;
                }
                // Listed through a directory handle from LocalFile: enumerating by name would follow a link swapped
                // in after the classification above.
                List<string> entries;
                var dirStatus = LocalFile.OpenDirectory(basePath, out var dirHandle);
                if (dirStatus == LocalFile.OpenStatus.Missing) continue;
                if (dirStatus != LocalFile.OpenStatus.Opened || dirHandle == null) { dirHandle?.Dispose(); partial = true; continue; }
                List<string>? names;
                using (dirHandle)
                    names = LocalFile.EnumerateNames(dirHandle, MaxStartupEntries);
                if (names == null) { partial = true; continue; } // listing failed: not an empty folder
                entries = names.Select(n => Path.Combine(basePath, n)).ToList();
                foreach (var entry in entries)
                {
                    if (deadline.IsNear(50)) { partial = true; break; }
                    ct.ThrowIfCancellationRequested();
                    var fileName = Path.GetFileName(entry) ?? "unknown";
                    if (fileName.StartsWith('.') && (fileName.Length == 1 || (fileName.Length == 2 && fileName[1] == '.'))) continue;
                    seq++;
                    var details = new Dictionary<string, object?>
                    {
                        ["persistence_type"] = "startup_folder",
                        ["folder_kind"] = folderKind,
                        ["file_name"] = fileName,
                        ["path"] = entry,
                        ["image_path"] = ProcessCollector.TruncateForEvidence(entry, 180),
                    };
                    var publisher = ProcessEnrichment.GetPublisher(entry);
                    if (!string.IsNullOrWhiteSpace(publisher))
                        details["publisher"] = publisher;
                    ProcessEnrichment.AddFileSignatureDetails(details, entry);
                    var hash = ProcessEnrichment.TryComputeSha256(entry);
                    if (!string.IsNullOrWhiteSpace(hash))
                        details["hash"] = hash;
                    sink.AddEvidence($"EV-Startup-{seq}", "persistence", "file", null, fileName, null,
                        "startup_folder", details, 0.7, "low", "Startup folder entry observed", null);
                }
            }
            catch (UnauthorizedAccessException) { partial = true; }
        }
        return PartialOrOk(partial, "startup_folders_incomplete", deadline);
    }

    private static readonly string[] WinlogonValueNames = { "Shell", "Userinit", "Taskman", "AppSetup" };
    private const string WinlogonSubKey = @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon";
    private const string WinlogonWowSubKey = @"Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon";
    private const string WinlogonNotifySubKey = @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify";

    private static CollectResult CollectWinlogon(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken ct)
    {
        var keys = new[]
        {
            (Registry.LocalMachine, WinlogonSubKey, "HKLM\\...\\Winlogon", true),
            (Registry.LocalMachine, WinlogonWowSubKey, "HKLM\\...\\WOW6432Node\\Winlogon", true),
            (Registry.CurrentUser, WinlogonSubKey, "HKCU\\...\\Winlogon", false),
        };
        bool partial = false;
        int seq = 0;

        foreach (var (hive, subKey, keyDisplay, isHklm) in keys)
        {
            if (deadline.IsNear(50)) { partial = true; break; }
            ct.ThrowIfCancellationRequested();
            try
            {
                using var key = hive.OpenSubKey(subKey, false);
                if (key == null) continue;
                var keyWriteUtc = TryGetKeyLastWriteUtc(key);
                foreach (var valueName in WinlogonValueNames)
                {
                    if (deadline.IsNear(50)) { partial = true; break; }
                    ct.ThrowIfCancellationRequested();
                    var raw = key.GetValue(valueName)?.ToString();
                    if (string.IsNullOrWhiteSpace(raw)) continue;

                    var matchesDefault = IsWinlogonWindowsDefault(isHklm, valueName, raw);
                    var details = new Dictionary<string, object?>
                    {
                        ["persistence_type"] = "winlogon",
                        ["key"] = keyDisplay,
                        ["value_name"] = valueName,
                        ["value_data"] = ProcessCollector.TruncateForEvidence(raw, 512),
                        ["matches_windows_default"] = matchesDefault,
                    };
                    if (keyWriteUtc != null)
                        details["last_write_time_utc"] = keyWriteUtc;

                    var entries = SplitWinlogonEntries(raw);
                    if (entries.Count > 0)
                    {
                        AddCommandLineImageDetails(details, entries[0]);
                        if (entries.Count > 1)
                        {
                            var entryList = new List<Dictionary<string, object?>>();
                            foreach (var part in entries.Take(MaxWinlogonEntries))
                            {
                                var item = new Dictionary<string, object?>
                                {
                                    ["command_line"] = ProcessCollector.TruncateForEvidence(part, 256),
                                };
                                var resolved = ImagePathResolver.Resolve(part);
                                if (!string.IsNullOrWhiteSpace(resolved.ExecutablePath))
                                    item["image_path"] = ProcessCollector.TruncateForEvidence(resolved.ExecutablePath, 256);
                                entryList.Add(item);
                            }
                            details["entries"] = entryList;
                        }
                    }

                    seq++;
                    sink.AddEvidence($"EV-Winlogon-{seq}", "persistence", "registry", null, valueName, null,
                        "winlogon_entry", details, 0.75, matchesDefault ? "low" : "medium",
                        matchesDefault
                            ? "Winlogon registry value matches Windows default"
                            : "Winlogon registry value differs from Windows default", null);
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
                partial = true;
            }
        }

        // HKLM\...\Winlogon\Notify\* subkeys with a DllName value
        if (!deadline.IsNear(50))
        {
            try
            {
                using var notifyRoot = Registry.LocalMachine.OpenSubKey(WinlogonNotifySubKey, false);
                if (notifyRoot != null)
                {
                    var subNames = notifyRoot.GetSubKeyNames();
                    int inspected = 0;
                    foreach (var subName in subNames)
                    {
                        if (deadline.IsNear(50)) { partial = true; break; }
                        if (inspected >= MaxWinlogonNotifySubkeys) { partial = true; break; }
                        ct.ThrowIfCancellationRequested();
                        inspected++;
                        try
                        {
                            using var sub = notifyRoot.OpenSubKey(subName, false);
                            var dllName = sub?.GetValue("DllName")?.ToString();
                            if (string.IsNullOrWhiteSpace(dllName)) continue;
                            var valueName = $"Notify\\{subName}";
                            var details = new Dictionary<string, object?>
                            {
                                ["persistence_type"] = "winlogon",
                                ["key"] = "HKLM\\...\\Winlogon\\Notify",
                                ["value_name"] = valueName,
                                ["value_data"] = ProcessCollector.TruncateForEvidence(dllName, 512),
                                ["matches_windows_default"] = false,
                            };
                            var keyWriteUtc = TryGetKeyLastWriteUtc(sub!);
                            if (keyWriteUtc != null)
                                details["last_write_time_utc"] = keyWriteUtc;
                            AddCommandLineImageDetails(details, dllName);
                            seq++;
                            sink.AddEvidence($"EV-Winlogon-{seq}", "persistence", "registry", null, valueName, null,
                                "winlogon_entry", details, 0.75, "medium",
                                "Winlogon Notify DLL registration observed", null);
                        }
                        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
                        {
                            partial = true;
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
                partial = true;
            }
        }
        else
        {
            partial = true;
        }

        return PartialOrOk(partial, "winlogon_incomplete", deadline);
    }

    private static bool IsWinlogonWindowsDefault(bool isHklm, string valueName, string? valueData)
    {
        if (!isHklm || string.IsNullOrWhiteSpace(valueData))
            return false;

        var expanded = Environment.ExpandEnvironmentVariables(valueData.Trim()).Trim();
        if (expanded.EndsWith(','))
            expanded = expanded[..^1].Trim();
        if (string.IsNullOrEmpty(expanded))
            return false;

        if (valueName.Equals("Shell", StringComparison.OrdinalIgnoreCase))
            return expanded.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase);

        if (valueName.Equals("Userinit", StringComparison.OrdinalIgnoreCase))
        {
            var defaultUserinit = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "system32", "userinit.exe");
            return expanded.Equals(defaultUserinit, StringComparison.OrdinalIgnoreCase)
                || expanded.Equals(@"C:\Windows\system32\userinit.exe", StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static List<string> SplitWinlogonEntries(string? valueData)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(valueData))
            return result;
        foreach (var part in valueData.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!string.IsNullOrWhiteSpace(part))
                result.Add(part);
        }
        return result;
    }

    private static readonly string[] ComServerSubKeys = { "InprocServer32", "LocalServer32", "TreatAs" };

    private static CollectResult CollectComUserClasses(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken ct)
    {
        var views = new[]
        {
            (@"Software\Classes\CLSID", @"Software\Classes\CLSID", "native"),
            (@"Software\Classes\Wow6432Node\CLSID", @"Software\Classes\Wow6432Node\CLSID", "wow64"),
        };
        int seq = 0;
        string? partialReason = null;

        foreach (var (hkcuRoot, hklmRoot, view) in views)
        {
            if (deadline.IsNear(200)) { partialReason = "time_budget"; break; }
            ct.ThrowIfCancellationRequested();
            try
            {
                using var clsidRoot = Registry.CurrentUser.OpenSubKey(hkcuRoot, false);
                if (clsidRoot == null) continue;
                var clsidNames = clsidRoot.GetSubKeyNames();
                int inspected = 0;
                foreach (var clsid in clsidNames)
                {
                    if (deadline.IsNear(200)) { partialReason = "time_budget"; break; }
                    if (inspected >= MaxComUserClsidsPerView) { partialReason ??= "com_user_classes_cap"; break; }
                    ct.ThrowIfCancellationRequested();
                    inspected++;
                    try
                    {
                        using var clsidKey = clsidRoot.OpenSubKey(clsid, false);
                        if (clsidKey == null) continue;
                        EmitComUserClassEntry(sink, ref seq, clsid, view, clsidKey, hklmRoot);
                    }
                    catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
                    {
                        partialReason ??= "com_user_classes_unreadable";
                    }
                }
                if (partialReason == "time_budget") break;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
                partialReason ??= "com_user_classes_access_denied";
            }
        }

        return partialReason != null ? CollectResult.Partial(partialReason) : CollectResult.Ok();
    }

    private static void EmitComUserClassEntry(IEvidenceSink sink, ref int seq, string clsid, string view, RegistryKey clsidKey, string hklmClsidRoot)
    {
        foreach (var serverType in ComServerSubKeys)
        {
            using var serverKey = clsidKey.OpenSubKey(serverType, false);
            if (serverKey == null) continue;
            var val = serverKey.GetValue(null)?.ToString();
            if (string.IsNullOrWhiteSpace(val)) continue;

            var shadows = TryGetMachineComClass(hklmClsidRoot, clsid, serverType, out var machineServer);
            var details = new Dictionary<string, object?>
            {
                ["persistence_type"] = "com_user_class",
                ["clsid"] = clsid,
                ["server_type"] = serverType,
                ["registry_view"] = view,
                ["value_data"] = ProcessCollector.TruncateForEvidence(val, 512),
                ["shadows_machine_class"] = shadows,
            };
            if (serverType == "InprocServer32")
            {
                var threadingModel = serverKey.GetValue("ThreadingModel")?.ToString();
                if (!string.IsNullOrWhiteSpace(threadingModel))
                    details["threading_model"] = ProcessCollector.TruncateForEvidence(threadingModel, 64);
            }
            if (shadows && !string.IsNullOrWhiteSpace(machineServer))
                details["machine_server"] = ProcessCollector.TruncateForEvidence(machineServer, 256);

            var keyWriteUtc = TryGetKeyLastWriteUtc(serverKey);
            if (keyWriteUtc != null)
                details["last_write_time_utc"] = keyWriteUtc;

            if (serverType is "InprocServer32" or "LocalServer32")
                AddCommandLineImageDetails(details, val);

            seq++;
            sink.AddEvidence($"EV-COM-{seq}", "persistence", "registry", null, clsid, null,
                "com_hijack", details, shadows ? 0.8 : 0.6, shadows ? "medium" : "low",
                shadows
                    ? "Per-user COM class registration shadows an HKLM class"
                    : "Per-user COM class registration observed", null);
        }
    }

    private static bool TryGetMachineComClass(string hklmClsidRoot, string clsid, string preferredServerType, out string? machineServer)
    {
        machineServer = null;
        try
        {
            using var machineKey = Registry.LocalMachine.OpenSubKey($"{hklmClsidRoot}\\{clsid}", false);
            if (machineKey == null)
                return false;

            using (var preferred = machineKey.OpenSubKey(preferredServerType, false))
            {
                var preferredVal = preferred?.GetValue(null)?.ToString();
                if (!string.IsNullOrWhiteSpace(preferredVal))
                {
                    machineServer = preferredVal;
                    return true;
                }
            }

            foreach (var fallbackType in ComServerSubKeys)
            {
                if (fallbackType == preferredServerType) continue;
                using var sub = machineKey.OpenSubKey(fallbackType, false);
                var subVal = sub?.GetValue(null)?.ToString();
                if (!string.IsNullOrWhiteSpace(subVal))
                {
                    machineServer = subVal;
                    return true;
                }
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static CollectResult CollectBitsJobs(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken ct)
    {
        if (deadline.IsNear(500))
            return CollectResult.Partial("bits_jobs_skipped_time_budget");

        object? rawManager = null;
        BitsInterop.IEnumBackgroundCopyJobs? enumJobs = null;
        string? partialReason = null;
        int seq = 0;

        try
        {
            var managerType = Type.GetTypeFromCLSID(BitsInterop.ClsidBackgroundCopyManager);
            if (managerType == null)
                return CollectResult.Partial("bits_unavailable");

            rawManager = Activator.CreateInstance(managerType);
            if (rawManager is not BitsInterop.IBackgroundCopyManager manager)
                return CollectResult.Partial("bits_unavailable");

            int hr = manager.EnumJobs(BitsInterop.BG_JOB_ENUM_ALL_USERS, out enumJobs);
            if (hr == BitsInterop.E_ACCESSDENIED)
            {
                partialReason = "bits_all_users_denied";
                hr = manager.EnumJobs(0, out enumJobs);
            }
            if (hr < 0 || enumJobs == null)
                return CollectResult.Partial("bits_unavailable");

            while (seq < MaxBitsJobs)
            {
                if (deadline.IsNear(100))
                {
                    partialReason = partialReason != null ? $"{partialReason},time_budget" : "time_budget";
                    break;
                }
                ct.ThrowIfCancellationRequested();

                int nextHr = enumJobs.Next(1, out var job, out uint fetched);
                if (nextHr != 0 || fetched == 0 || job == null)
                    break;

                try
                {
                    EmitBitsJob(sink, ref seq, job);
                }
                finally
                {
                    BitsInterop.SafeRelease(job);
                }
            }

            if (seq >= MaxBitsJobs && !deadline.IsNear(50))
            {
                int probeHr = enumJobs.Next(1, out var extraJob, out uint extraFetched);
                if (extraJob != null)
                    BitsInterop.SafeRelease(extraJob);
                if (probeHr == 0 && extraFetched > 0)
                    partialReason = partialReason != null ? $"{partialReason},bits_jobs_cap" : "bits_jobs_cap";
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return CollectResult.Partial("bits_unavailable");
        }
        finally
        {
            BitsInterop.SafeRelease(enumJobs);
            BitsInterop.SafeRelease(rawManager);
        }

        return partialReason != null ? CollectResult.Partial(partialReason) : CollectResult.Ok();
    }

    private static void EmitBitsJob(IEvidenceSink sink, ref int seq, BitsInterop.IBackgroundCopyJob job)
    {
        Guid jobId = Guid.Empty;
        job.GetId(out jobId);

        string? displayName = null;
        if (job.GetDisplayName(out var pDisplay) == 0)
            displayName = BitsInterop.ConsumeCoTaskMemString(pDisplay);

        var state = BitsInterop.BG_JOB_STATE.Queued;
        bool hasState = job.GetState(out state) == 0;

        string? owner = null;
        if (job.GetOwner(out var pOwner) == 0)
            owner = BitsInterop.ConsumeCoTaskMemString(pOwner);

        uint notifyFlags = 0;
        job.GetNotifyFlags(out notifyFlags);

        var files = new List<Dictionary<string, object?>>();
        BitsInterop.IEnumBackgroundCopyFiles? enumFiles = null;
        try
        {
            if (job.EnumFiles(out enumFiles) == 0 && enumFiles != null)
            {
                while (files.Count < MaxBitsJobFiles)
                {
                    int fhr = enumFiles.Next(1, out var file, out uint fFetched);
                    if (fhr != 0 || fFetched == 0 || file == null)
                        break;
                    try
                    {
                        string? remoteUrl = null;
                        if (file.GetRemoteName(out var pRemote) == 0)
                            remoteUrl = BitsInterop.ConsumeCoTaskMemString(pRemote);
                        string? localName = null;
                        if (file.GetLocalName(out var pLocal) == 0)
                            localName = BitsInterop.ConsumeCoTaskMemString(pLocal);
                        files.Add(new Dictionary<string, object?>
                        {
                            ["remote_url"] = ProcessCollector.TruncateForEvidence(remoteUrl, 256) ?? "",
                            ["local_name"] = ProcessCollector.TruncateForEvidence(localName, 256) ?? "",
                        });
                    }
                    finally
                    {
                        BitsInterop.SafeRelease(file);
                    }
                }
            }
        }
        finally
        {
            BitsInterop.SafeRelease(enumFiles);
        }

        string? notifyProgram = null;
        string? notifyParams = null;
        if (job is BitsInterop.IBackgroundCopyJob2 job2)
        {
            if (job2.GetNotifyCmdLine(out var pProg, out var pParams) == 0)
            {
                notifyProgram = BitsInterop.ConsumeCoTaskMemString(pProg);
                notifyParams = BitsInterop.ConsumeCoTaskMemString(pParams);
            }
        }

        var jobIdStr = jobId.ToString();
        var targetName = !string.IsNullOrWhiteSpace(displayName)
            ? ProcessCollector.TruncateForEvidence(displayName, 256) ?? jobIdStr
            : jobIdStr;

        var details = new Dictionary<string, object?>
        {
            ["persistence_type"] = "bits_job",
            ["display_name"] = targetName,
            ["job_id"] = jobIdStr,
            ["state"] = hasState
                ? (Enum.IsDefined(typeof(BitsInterop.BG_JOB_STATE), state) ? state.ToString() : $"Unknown({(int)state})")
                : "Unknown",
            ["notify_flags"] = notifyFlags,
            ["files"] = files,
        };
        if (!string.IsNullOrWhiteSpace(owner))
            details["owner"] = ProcessCollector.TruncateForEvidence(owner, 128);

        bool hasNotifyCmd = !string.IsNullOrWhiteSpace(notifyProgram);
        if (hasNotifyCmd)
        {
            details["notify_program"] = ProcessCollector.TruncateForEvidence(notifyProgram, 256);
            if (!string.IsNullOrWhiteSpace(notifyParams))
                details["notify_parameters"] = ProcessCollector.TruncateForEvidence(notifyParams, 256);

            var prog = notifyProgram!.Trim();
            string rawCmdLine;
            if (string.IsNullOrWhiteSpace(notifyParams))
                rawCmdLine = prog;
            else
                rawCmdLine = prog.Contains(' ') && !prog.StartsWith('"')
                    ? $"\"{prog}\" {notifyParams.Trim()}"
                    : $"{prog} {notifyParams.Trim()}";
            AddCommandLineImageDetails(details, rawCmdLine);
        }

        seq++;
        sink.AddEvidence($"EV-BITS-{seq}", "persistence", "bits_job", null, targetName, null,
            "bits_job", details, hasNotifyCmd ? 0.85 : 0.7, hasNotifyCmd ? "medium" : "low",
            hasNotifyCmd
                ? "BITS job with notification command line observed"
                : "BITS background transfer job observed", null);
    }

    private static CollectResult CollectWmiEventConsumers(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken ct)
    {
        if (deadline.IsNear(1000)) return CollectResult.Partial("wmi_consumers_skipped_time_budget");
        int seq = 0;
        var queries = new[]
        {
            ("CommandLineEventConsumer", "CommandLine", "SELECT Name, CommandLineTemplate, ExecutablePath FROM CommandLineEventConsumer"),
            ("ActiveScriptEventConsumer", "ActiveScript", "SELECT Name, ScriptingEngine, ScriptFileName, ScriptText FROM ActiveScriptEventConsumer"),
        };
        try
        {
            var scope = new ManagementScope(@"ROOT\subscription");
            scope.Connect();

            // Best-effort lookup of __FilterToConsumerBinding -> __EventFilter; failures must not drop consumer rows.
            var bindings = TryReadWmiConsumerBindings(scope, deadline, ct);

            foreach (var (className, consumerType, wql) in queries)
            {
                if (seq >= MaxWmiConsumers || deadline.IsNear(200)) break;
                ct.ThrowIfCancellationRequested();
                using var searcher = new ManagementObjectSearcher(scope, new SelectQuery(wql));
                using var results = searcher.Get();
                foreach (var obj in results.Cast<ManagementBaseObject>())
                {
                    if (seq >= MaxWmiConsumers || deadline.IsNear(100)) break;
                    ct.ThrowIfCancellationRequested();
                    using (obj)
                    {
                        var name = SafeWmiProperty(obj, "Name");
                        if (string.IsNullOrEmpty(name)) continue;

                        bindings.TryGetValue((className, name), out var boundFilter);
                        var details = BuildWmiConsumerDetails(
                            consumerType,
                            name,
                            SafeWmiProperty(obj, "CommandLineTemplate"),
                            SafeWmiProperty(obj, "ExecutablePath"),
                            SafeWmiProperty(obj, "ScriptingEngine"),
                            SafeWmiProperty(obj, "ScriptFileName"),
                            SafeWmiProperty(obj, "ScriptText"),
                            boundFilter.FilterName,
                            boundFilter.FilterQuery);

                        seq++;
                        sink.AddEvidence($"EV-WMI-{seq}", "persistence", "wmi", null, name, null,
                            "wmi_event_consumer", details, 0.8, "low",
                            "WMI event consumer enumerated with execution details", null);
                    }
                }
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (ManagementException) { return CollectResult.Partial("wmi_subscription_unavailable"); }
        catch (UnauthorizedAccessException) { return CollectResult.Partial("wmi_subscription_access_denied"); }
        catch (System.Runtime.InteropServices.COMException) { return CollectResult.Partial("wmi_subscription_unavailable"); }
        if (deadline.IsNear(100))
            return CollectResult.Partial("wmi_consumers_time_budget");
        return seq >= MaxWmiConsumers ? CollectResult.Partial("wmi_consumer_cap") : CollectResult.Ok();
    }

    private static string? SafeWmiProperty(ManagementBaseObject obj, string propertyName)
    {
        try
        {
            return obj[propertyName]?.ToString();
        }
        catch
        {
            return null;
        }
    }

    private static Dictionary<(string ClassName, string ConsumerName), (string FilterName, string? FilterQuery)> TryReadWmiConsumerBindings(
        ManagementScope scope, CollectorDeadline deadline, CancellationToken ct)
    {
        var result = new Dictionary<(string, string), (string, string?)>(new WmiConsumerKeyComparer());
        if (deadline.IsNear(300))
            return result;
        try
        {
            var filterQueries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            using (var filterSearcher = new ManagementObjectSearcher(scope, new SelectQuery("SELECT Name, Query FROM __EventFilter")))
            using (var filterResults = filterSearcher.Get())
            {
                foreach (var obj in filterResults.Cast<ManagementBaseObject>())
                {
                    if (deadline.IsNear(300)) break;
                    ct.ThrowIfCancellationRequested();
                    using (obj)
                    {
                        var fName = SafeWmiProperty(obj, "Name");
                        var fQuery = SafeWmiProperty(obj, "Query");
                        if (!string.IsNullOrWhiteSpace(fName) && !string.IsNullOrWhiteSpace(fQuery))
                            filterQueries[fName] = fQuery;
                    }
                }
            }

            if (deadline.IsNear(300))
                return result;

            using (var bindingSearcher = new ManagementObjectSearcher(scope, new SelectQuery("SELECT Filter, Consumer FROM __FilterToConsumerBinding")))
            using (var bindingResults = bindingSearcher.Get())
            {
                foreach (var obj in bindingResults.Cast<ManagementBaseObject>())
                {
                    if (deadline.IsNear(300)) break;
                    ct.ThrowIfCancellationRequested();
                    using (obj)
                    {
                        var consumerRef = SafeWmiProperty(obj, "Consumer");
                        var filterRef = SafeWmiProperty(obj, "Filter");
                        if (!TryParseWmiObjectRef(consumerRef, out var consumerClass, out var consumerName))
                            continue;
                        if (!TryParseWmiObjectRef(filterRef, out _, out var filterName))
                            continue;
                        var key = (consumerClass, consumerName);
                        if (!result.ContainsKey(key))
                        {
                            filterQueries.TryGetValue(filterName, out var query);
                            result[key] = (filterName, query);
                        }
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            // Best effort: binding lookup failures must not drop consumer rows.
        }
        return result;
    }

    private sealed class WmiConsumerKeyComparer : IEqualityComparer<(string ClassName, string ConsumerName)>
    {
        public bool Equals((string ClassName, string ConsumerName) x, (string ClassName, string ConsumerName) y) =>
            string.Equals(x.ClassName, y.ClassName, StringComparison.OrdinalIgnoreCase)
            && string.Equals(x.ConsumerName, y.ConsumerName, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string ClassName, string ConsumerName) obj) =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.ClassName),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.ConsumerName));
    }

    /// <summary>Parses a WMI object path like <c>CommandLineEventConsumer.Name="Evil"</c> into class and Name.</summary>
    private static bool TryParseWmiObjectRef(string? wmiRef, out string className, out string objectName)
    {
        className = "";
        objectName = "";
        if (string.IsNullOrWhiteSpace(wmiRef))
            return false;
        var span = wmiRef.AsSpan().Trim();
        // Strip optional "\\HOST\ROOT\namespace:" prefix without cutting colons inside Name="...".
        int eq = span.IndexOf('=');
        int colon = eq > 0 ? span[..eq].LastIndexOf(':') : -1;
        if (colon >= 0)
            span = span[(colon + 1)..];
        int dot = span.IndexOf('.');
        if (dot <= 0)
            return false;
        className = span[..dot].ToString();
        var rest = span[(dot + 1)..];
        int nameEq = rest.IndexOf("Name=", StringComparison.OrdinalIgnoreCase);
        if (nameEq < 0)
            return false;
        var val = rest[(nameEq + 5)..].Trim();
        if (val.Length >= 2 && val[0] == '"' && val[^1] == '"')
        {
            val = val[1..^1];
            objectName = val.ToString().Replace("\\\"", "\"").Replace("\\\\", "\\");
            return !string.IsNullOrEmpty(objectName);
        }
        objectName = val.ToString();
        return !string.IsNullOrEmpty(objectName);
    }

    private static Dictionary<string, object?> BuildWmiConsumerDetails(
        string consumerType,
        string name,
        string? commandLineTemplate,
        string? executablePath,
        string? scriptingEngine,
        string? scriptFileName,
        string? scriptText,
        string? filterName,
        string? filterQuery)
    {
        var details = new Dictionary<string, object?>
        {
            ["consumer_type"] = consumerType,
            ["name"] = name,
        };

        if (consumerType.Equals("CommandLine", StringComparison.OrdinalIgnoreCase))
        {
            var cmdSource = !string.IsNullOrWhiteSpace(commandLineTemplate) ? commandLineTemplate : executablePath;
            if (!string.IsNullOrWhiteSpace(cmdSource))
                AddCommandLineImageDetails(details, cmdSource);
        }
        else if (consumerType.Equals("ActiveScript", StringComparison.OrdinalIgnoreCase))
        {
            if (!string.IsNullOrWhiteSpace(scriptingEngine))
                details["scripting_engine"] = ProcessCollector.TruncateForEvidence(scriptingEngine, 64);
            if (!string.IsNullOrWhiteSpace(scriptFileName))
            {
                details["script_file_name"] = ProcessCollector.TruncateForEvidence(scriptFileName, 256);
                AddCommandLineImageDetails(details, scriptFileName);
            }
            if (!string.IsNullOrEmpty(scriptText))
            {
                details["script_text_length"] = scriptText.Length;
                details["script_text_sha256"] = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(scriptText))).ToLowerInvariant();
                details["script_text_head"] = ProcessCollector.TruncateForEvidence(scriptText, 256);
            }
        }

        if (!string.IsNullOrWhiteSpace(filterName))
            details["filter_name"] = ProcessCollector.TruncateForEvidence(filterName, 128);
        if (!string.IsNullOrWhiteSpace(filterQuery))
            details["filter_query"] = ProcessCollector.TruncateForEvidence(filterQuery, 256);

        return details;
    }

    private static string? FileTimeToUtcString(long fileTime)
    {
        try
        {
            if (fileTime <= 0) return null;
            var dt = DateTime.FromFileTimeUtc(fileTime);
            if (dt.Year < 2000) return null;
            return dt.ToString("yyyy-MM-ddTHH:mm:ssZ");
        }
        catch { return null; }
    }

    private static string? TryGetKeyLastWriteUtc(RegistryKey key)
    {
        try
        {
            int rc = Native.RegQueryInfoKeyW(key.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out long ft);
            return rc == 0 ? FileTimeToUtcString(ft) : null;
        }
        catch { return null; }
    }

    private static string? TryGetServiceInstallUtc(string serviceName)
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{serviceName}", false);
            return k == null ? null : TryGetKeyLastWriteUtc(k);
        }
        catch { return null; }
    }

    private static class Native
    {
        public const uint SC_MANAGER_CONNECT = 0x0001;
        public const uint SC_MANAGER_ENUMERATE_SERVICE = 0x0004; // required by EnumServicesStatusEx
        public const uint SC_ENUM_PROCESS_INFO = 0; // SC_ENUM_TYPE: the only defined level is 0
        public const uint SERVICE_WIN32 = 0x00000030;
        public const uint SERVICE_STATE_ALL = 0x0003;
        public const uint SERVICE_QUERY_CONFIG = 0x0001;
        public const int ERROR_MORE_DATA = 234;

        [StructLayout(LayoutKind.Sequential)]
        public struct ServiceStatusProcess
        {
            public uint dwServiceType;
            public uint dwCurrentState;
            public uint dwControlsAccepted;
            public uint dwWin32ExitCode;
            public uint dwServiceSpecificExitCode;
            public uint dwCheckPoint;
            public uint dwWaitHint;
            public uint dwProcessId;
            public uint dwServiceFlags;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct EnumServiceStatusProcess
        {
            public IntPtr lpServiceName;
            public IntPtr lpDisplayName;
            public ServiceStatusProcess ServiceStatusProcess;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct QueryServiceConfig
        {
            public uint dwServiceType;
            public uint dwStartType;
            public uint dwErrorControl;
            public IntPtr lpBinaryPathName;
            public IntPtr lpLoadOrderGroup;
            public uint dwTagId;
            public IntPtr lpDependencies;
            public IntPtr lpServiceStartName;
            public IntPtr lpDisplayName;
        }

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseServiceHandle(IntPtr hSCObject);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool EnumServicesStatusExW(IntPtr hSCManager, uint InfoLevel, uint dwServiceType, uint dwServiceState,
            IntPtr lpServices, uint cbBufSize, ref uint pcbBytesNeeded, ref uint lpServicesReturned, ref uint lpResumeIndex, IntPtr pszGroupName);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool QueryServiceConfigW(IntPtr hService, IntPtr lpBuffer, uint cbBufSize, ref uint pcbBytesNeeded);
        // Retrieves a registry key's last-write FILETIME (all size/count params unused -> NULL).
        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern int RegQueryInfoKeyW(
            SafeRegistryHandle hKey, IntPtr lpClass, IntPtr lpcchClass, IntPtr lpReserved,
            IntPtr lpcSubKeys, IntPtr lpcbMaxSubKeyLen, IntPtr lpcbMaxClassLen, IntPtr lpcValues,
            IntPtr lpcbMaxValueNameLen, IntPtr lpcbMaxValueLen, IntPtr lpcbSecurityDescriptor,
            out long lpftLastWriteTime);
    }
}
