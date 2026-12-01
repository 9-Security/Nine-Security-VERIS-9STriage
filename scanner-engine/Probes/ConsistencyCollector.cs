using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using NineSTriage.Engine.Evidence;

namespace NineSTriage.Engine.Probes;

public sealed class ConsistencyCollector : ICollector
{
    public string Name => "consistency";

    private const int MaxSamplePids = 10;
    private const int TasklistTimeoutMs = 5000;

    public CollectResult Collect(IEvidenceSink sink, long remainingMs = -1, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return CollectResult.Fail("Consistency collector is Windows-only.", "api_not_supported");

        try
        {
            var toolhelp = SnapshotProcessIds();
            var wmi = SnapshotWmiProcessIds();
            var tasklist = SnapshotTasklistProcessIds(cancellationToken);
            var networkOwners = SnapshotNetworkOwnerSets();

            // A socket owner is "without process" only if no source saw it: the sources are sampled seconds apart, so
            // a process started after the Toolhelp walk can appear only in WMI/tasklist. Owners still missing are
            // re-checked against a fresh snapshot taken now, which absorbs processes that started meanwhile.
            var visible = new HashSet<int>(toolhelp);
            visible.UnionWith(wmi);
            visible.UnionWith(tasklist);
            var allOwners = new HashSet<int>(networkOwners.TcpOwners.Concat(networkOwners.UdpOwners));
            if (allOwners.Any(pid => !visible.Contains(pid)))
                visible.UnionWith(SnapshotProcessIds());

            var details = new Dictionary<string, object?>
            {
                ["process_sources"] = new Dictionary<string, object?>
                {
                    ["toolhelp_snapshot"] = toolhelp.Count,
                    ["wmi_win32_process"] = wmi.Count,
                    ["tasklist"] = tasklist.Count
                },
                ["deltas"] = new Dictionary<string, object?>
                {
                    ["toolhelp_only_count"] = CountExcept(toolhelp, wmi),
                    ["wmi_only_count"] = CountExcept(wmi, toolhelp),
                    ["tasklist_only_count"] = CountExcept(tasklist, toolhelp),
                    ["toolhelp_only_sample"] = SampleExcept(toolhelp, wmi),
                    ["wmi_only_sample"] = SampleExcept(wmi, toolhelp),
                    ["tasklist_only_sample"] = SampleExcept(tasklist, toolhelp)
                },
                ["network_sources"] = new Dictionary<string, object?>
                {
                    ["tcp_owner_pid_count"] = networkOwners.TcpOwners.Count,
                    ["udp_owner_pid_count"] = networkOwners.UdpOwners.Count,
                    ["tcp_owner_without_process_count"] = CountExcept(networkOwners.TcpOwners, visible),
                    ["udp_owner_without_process_count"] = CountExcept(networkOwners.UdpOwners, visible),
                    // Distinct PIDs across TCP and UDP (one PID with both sockets is one owner, not two).
                    ["socket_owner_without_process_count"] = CountExcept(allOwners, visible),
                    ["tcp_owner_without_process_sample"] = SampleExcept(networkOwners.TcpOwners, visible),
                    ["udp_owner_without_process_sample"] = SampleExcept(networkOwners.UdpOwners, visible)
                },
                ["bounds"] = new Dictionary<string, object?>
                {
                    ["pid_sample_max"] = MaxSamplePids
                }
            };

            sink.AddEvidence(
                "consistency-summary-1",
                "artefact",
                "host",
                null,
                "process_visibility",
                null,
                "consistency_summary",
                details,
                0.9,
                "low",
                "Cross-source process visibility consistency summary.",
                null);

            // An empty source means it failed (each enumerates at least System); say so instead of reporting Ok.
            var unavailable = new List<string>();
            if (toolhelp.Count == 0) unavailable.Add("toolhelp");
            if (wmi.Count == 0) unavailable.Add("wmi");
            if (tasklist.Count == 0) unavailable.Add("tasklist");
            return unavailable.Count > 0
                ? CollectResult.Partial("process_source_unavailable:" + string.Join("+", unavailable))
                : CollectResult.Ok();
        }
        catch (Exception ex)
        {
            return CollectResult.Fail(ex.Message, "unknown");
        }
    }

    /// <summary>
    /// "toolhelp_snapshot" source: a real CreateToolhelp32Snapshot walk. It used to be Process.GetProcesses()
    /// (NtQuerySystemInformation), which is not an independent view. Falls back to it only if Toolhelp fails.
    /// </summary>
    private static HashSet<int> SnapshotProcessIds()
    {
        var toolhelp = Win32Helper.SnapshotProcessIds();
        if (toolhelp != null)
            return toolhelp;
        var set = new HashSet<int>();
        foreach (var proc in Process.GetProcesses())
        {
            try { set.Add(proc.Id); }
            finally { proc.Dispose(); }
        }
        return set;
    }

    private static HashSet<int> SnapshotWmiProcessIds()
    {
        var set = new HashSet<int>();
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT ProcessId FROM Win32_Process");
            using var results = searcher.Get();
            foreach (var obj in results.Cast<ManagementBaseObject>())
            {
                var pid = ProcessCollector.ToInt(obj["ProcessId"]);
                if (pid.HasValue && pid.Value > 0)
                    set.Add(pid.Value);
            }
        }
        catch
        {
            // graceful degrade
        }
        return set;
    }

    private static HashSet<int> SnapshotTasklistProcessIds(CancellationToken cancellationToken)
    {
        var set = new HashSet<int>();
        try
        {
            // Absolute path: a bare "tasklist.exe" is searched in the scanner's own folder and the current
            // directory first (often Downloads), so a planted copy would run with the scanner's privileges.
            var tasklistPath = Path.Combine(Environment.SystemDirectory, "tasklist.exe");
            if (!File.Exists(tasklistPath))
                return set;
            using var proc = new Process();
            proc.StartInfo = new ProcessStartInfo
            {
                FileName = tasklistPath,
                Arguments = "/fo csv /nh",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8
            };
            proc.Start();
            // Read both pipes asynchronously so neither can block, and enforce the timeout on the whole run.
            var stdoutTask = proc.StandardOutput.ReadToEndAsync(cancellationToken);
            var stderrTask = proc.StandardError.ReadToEndAsync(cancellationToken);
            if (!proc.WaitForExit(TasklistTimeoutMs))
            {
                try { proc.Kill(entireProcessTree: true); } catch { /* already exited */ }
                return set;
            }
            if (!stdoutTask.Wait(TasklistTimeoutMs, cancellationToken))
                return set;
            _ = stderrTask; // drained only to keep the pipe from filling
            var output = stdoutTask.Result;
            cancellationToken.ThrowIfCancellationRequested();
            using var reader = new StringReader(output);
            string? line;
            while ((line = reader.ReadLine()) != null)
            {
                var parts = ParseCsvLine(line);
                if (parts.Count < 2)
                    continue;
                if (int.TryParse(parts[1], out var pid) && pid > 0)
                    set.Add(pid);
            }
        }
        catch
        {
            // graceful degrade
        }
        return set;
    }

    private static List<string> ParseCsvLine(string line)
    {
        var result = new List<string>();
        if (string.IsNullOrEmpty(line))
            return result;
        var current = new StringBuilder();
        var inQuotes = false;
        foreach (var ch in line)
        {
            if (ch == '"')
            {
                inQuotes = !inQuotes;
                continue;
            }
            if (ch == ',' && !inQuotes)
            {
                result.Add(current.ToString());
                current.Clear();
                continue;
            }
            current.Append(ch);
        }
        result.Add(current.ToString());
        return result;
    }

    private static int CountExcept(HashSet<int> left, HashSet<int> right)
    {
        var count = 0;
        foreach (var pid in left)
        {
            if (!right.Contains(pid))
                count++;
        }
        return count;
    }

    private static List<int> SampleExcept(HashSet<int> left, HashSet<int> right)
    {
        var sample = new List<int>();
        foreach (var pid in left.OrderBy(x => x))
        {
            if (right.Contains(pid))
                continue;
            sample.Add(pid);
            if (sample.Count >= MaxSamplePids)
                break;
        }
        return sample;
    }

    private static NetworkOwnerSets SnapshotNetworkOwnerSets()
    {
        var tcp = new List<IpTableRow>();
        var udp = new List<IpTableRow>();
        foreach (var af in new[] { IpTableReader.AfInet, IpTableReader.AfInet6 })
        {
            IpTableReader.TryReadTcpConnections(af, tcp, out _);
            IpTableReader.TryReadTcpListeners(af, tcp, out _);
            IpTableReader.TryReadUdp(af, udp, out _);
        }
        return new NetworkOwnerSets
        {
            TcpOwners = tcp.Select(r => r.Pid).ToHashSet(),
            UdpOwners = udp.Select(r => r.Pid).ToHashSet()
        };
    }

    private sealed class NetworkOwnerSets
    {
        public HashSet<int> TcpOwners { get; init; } = new();
        public HashSet<int> UdpOwners { get; init; } = new();
    }

}
