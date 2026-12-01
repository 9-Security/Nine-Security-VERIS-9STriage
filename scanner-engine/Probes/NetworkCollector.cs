using System.Runtime.InteropServices;
using System.Diagnostics;
using System.Management;
using NineSTriage.Engine.Evidence;

namespace NineSTriage.Engine.Probes;

/// <summary>Network collector: TCP (connections + listening) and UDP, IPv4 and IPv6, via GetExtendedTcpTable / GetExtendedUdpTable. process_bound only.</summary>
public sealed class NetworkCollector : ICollector
{
    public string Name => "network";

    private const int MaxTcpEvidence = 1000;
    private const int MaxUdpEvidence = 2000;

    public CollectResult Collect(IEvidenceSink sink, long remainingMs = -1, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return CollectResult.Fail("Network collector is Windows-only.", "api_not_supported");

        try
        {
            var deadline = CollectorDeadline.Start(remainingMs);
            var (processSnapshot, enrichmentTruncated) = BuildProcessSnapshot(deadline, remainingMs, cancellationToken);
            var r1 = CollectTcpConnections(sink, processSnapshot, remainingMs, cancellationToken);
            if (r1.Status == CollectStatus.Fail) return r1;

            var r2 = CollectTcpListeners(sink, processSnapshot, remainingMs, cancellationToken);
            if (r2.Status == CollectStatus.Fail) return r2;

            var r3 = CollectUdpEndpoints(sink, processSnapshot, remainingMs, cancellationToken);
            if (r3.Status == CollectStatus.Fail) return r3;

            // Additive: a cache that cannot be read costs the names, never the connections
            // above, so it does not change this collector's status.
            CollectDnsCache(sink, cancellationToken);

            var partialMessages = new[] { r1, r2, r3 }
                .Where(r => r.Status == CollectStatus.Partial)
                .Select(r => r.Message)
                .Where(m => !string.IsNullOrWhiteSpace(m))
                .ToList();
            // Capped process enrichment is a design boundary, not a coverage gap: every socket row is still
            // emitted, so it stays Ok (no partial_scan / timeout penalty in Central) and only shows in diagnostics.
            const string EnrichmentCapNote = "process enrichment capped (enrichment_cap)";
            if (new[] { r1, r2, r3 }.Any(r => r.Status == CollectStatus.Partial))
            {
                if (enrichmentTruncated)
                    partialMessages.Add(EnrichmentCapNote);
                return CollectResult.Partial(partialMessages.Count > 0 ? string.Join("; ", partialMessages) : null);
            }
            return enrichmentTruncated
                ? new CollectResult { Status = CollectStatus.Ok, Message = EnrichmentCapNote }
                : CollectResult.Ok();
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

    private static string TcpStateString(uint state)
    {
        return state switch
        {
            1 => "CLOSED",
            2 => "LISTEN",
            3 => "SYN_SENT",
            4 => "SYN_RECEIVED",
            5 => "ESTABLISHED",
            6 => "FIN_WAIT1",
            7 => "FIN_WAIT2",
            8 => "CLOSE_WAIT",
            9 => "CLOSING",
            10 => "LAST_ACK",
            11 => "TIME_WAIT",
            12 => "DELETE_TCB",
            _ => "UNKNOWN"
        };
    }

    private const int MaxDnsEvidence = 500;

    /// <summary>
    /// Names in the Windows DNS client cache: what this host resolved recently. Connections
    /// carry addresses only, so this is the one place a C2 domain shows up. Read in-process
    /// (dnsapi DnsGetCacheDataTable) rather than by spawning ipconfig or PowerShell.
    /// A, AAAA and CNAME records only; PTR and service records say nothing about where the
    /// host went. host_only: the cache does not record which process asked.
    /// </summary>
    private static void CollectDnsCache(IEvidenceSink sink, CancellationToken ct)
    {
        IntPtr head;
        try
        {
            if (!Native.DnsGetCacheDataTable(out head) || head == IntPtr.Zero)
                return;
        }
        catch (Exception ex) when (ex is EntryPointNotFoundException or DllNotFoundException)
        {
            return; // undocumented export; absent on a future build means no names, not a failure
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seq = 0;
        var current = head;
        while (current != IntPtr.Zero)
        {
            var entry = Marshal.PtrToStructure<DnsCacheEntry>(current);
            var next = entry.pNext;
            if (!ct.IsCancellationRequested && seq < MaxDnsEvidence)
            {
                var name = entry.pszName == IntPtr.Zero ? null : Marshal.PtrToStringUni(entry.pszName);
                var type = DnsRecordType(entry.wType);
                if (type != null && !string.IsNullOrWhiteSpace(name) && seen.Add(name.TrimEnd('.')))
                {
                    seq++;
                    var details = new Dictionary<string, object?>
                    {
                        ["record_name"] = name.TrimEnd('.'),
                        ["record_type"] = type,
                        ["source"] = "windows_dns_client_cache"
                    };
                    sink.AddEvidence("EV-DNS-" + seq, "network", "dns_record", null, name.TrimEnd('.'), null,
                        "dns_cache", details, 0.6, "low",
                        "Name present in the Windows DNS client cache (resolved recently on this host)", "host_only");
                }
            }
            // The table is intentionally not freed. The allocator behind DnsGetCacheDataTable is
            // undocumented, so calling DnsFree on it could corrupt the heap; a leak bounded by
            // one cache per scan is the safer failure. Verify on Windows before adding frees.
            current = next;
        }
    }

    private static string? DnsRecordType(ushort type) => type switch
    {
        1 => "A",
        5 => "CNAME",
        28 => "AAAA",
        _ => null
    };

    private static bool IsSuspiciousRemotePort(int port)
    {
        return port is 4444 or 5555 or 6666 or 9999 or 1337 or 1234 or 12345 or 31337;
    }

    private static readonly int[] AddressFamilies = { IpTableReader.AfInet, IpTableReader.AfInet6 };

    /// <summary>
    /// Reads one table for both address families. IPv4 failure fails the collector (as before);
    /// IPv6 failure (e.g. stack disabled) only marks it partial so IPv4 evidence is kept.
    /// </summary>
    private static CollectResult ReadBothFamilies(
        Func<int, List<IpTableRow>, (bool Ok, int Error)> read, string tableLabel, List<IpTableRow> rows)
    {
        var partial = false;
        string? message = null;
        foreach (var af in AddressFamilies)
        {
            var (ok, error) = read(af, rows);
            if (ok) continue;
            if (af == IpTableReader.AfInet)
                return CollectResult.Fail($"{tableLabel} IPv4 read failed (win32={error})", error == 50 ? "api_not_supported" : "unknown");
            partial = true;
            message = $"{tableLabel} IPv6 read failed (win32={error})";
        }
        return partial ? CollectResult.Partial(message) : CollectResult.Ok();
    }

    /// <summary>Alternates IPv4/IPv6 rows so an evidence cap cannot drop one family entirely.</summary>
    private static List<IpTableRow> InterleaveByFamily(List<IpTableRow> rows)
    {
        var v4 = rows.Where(r => r.IpVersion == 4).ToList();
        var v6 = rows.Where(r => r.IpVersion != 4).ToList();
        var merged = new List<IpTableRow>(rows.Count);
        for (int i = 0; i < Math.Max(v4.Count, v6.Count); i++)
        {
            if (i < v4.Count) merged.Add(v4[i]);
            if (i < v6.Count) merged.Add(v6[i]);
        }
        return merged;
    }

    /// <summary>Keeps a read-level Partial and adds the cap reason when rows were dropped.</summary>
    private static CollectResult WithCapStatus(CollectResult readStatus, int totalRows, int emitted, string capReason)
    {
        if (emitted >= totalRows)
            return readStatus;
        var reason = $"{capReason} ({emitted}/{totalRows})";
        return CollectResult.Partial(string.IsNullOrWhiteSpace(readStatus.Message) ? reason : $"{readStatus.Message}; {reason}");
    }

    private static string Endpoint(int ipVersion, string address, int port) =>
        ipVersion == 6 ? $"[{address}]:{port}" : $"{address}:{port}";

    private static void AddAddressDetails(Dictionary<string, object?> details, IpTableRow row, bool includeRemote)
    {
        details["ip_version"] = row.IpVersion;
        if (row.IpVersion == 6 && row.LocalScopeId != 0)
            details["local_scope_id"] = (long)row.LocalScopeId;
        if (includeRemote && row.IpVersion == 6 && row.RemoteScopeId != 0)
            details["remote_scope_id"] = (long)row.RemoteScopeId;
    }

    private static CollectResult CollectTcpConnections(IEvidenceSink sink, Dictionary<int, NetworkProcessInfo> processSnapshot, long remainingMs, CancellationToken ct)
    {
        var rows = new List<IpTableRow>();
        var status = ReadBothFamilies((af, r) => (IpTableReader.TryReadTcpConnections(af, r, out var e), e), "TCP connections", rows);
        if (status.Status == CollectStatus.Fail) return status;

        int seq = 0;
        foreach (var row in InterleaveByFamily(rows))
        {
            if (seq >= MaxTcpEvidence) break;
            ct.ThrowIfCancellationRequested();
            var remoteAddr = row.RemoteAddress ?? "";
            seq++;
            var targetName = $"tcp:{Endpoint(row.IpVersion, row.LocalAddress, row.LocalPort)}-{Endpoint(row.IpVersion, remoteAddr, row.RemotePort)}";
            var details = new Dictionary<string, object?>
            {
                ["local_address"] = row.LocalAddress,
                ["local_port"] = row.LocalPort,
                ["remote_address"] = remoteAddr,
                ["remote_port"] = row.RemotePort,
                ["state"] = TcpStateString(row.State),
                ["pid"] = row.Pid
            };
            AddAddressDetails(details, row, includeRemote: true);
            AddProcessDetails(details, row.Pid, processSnapshot);
            // ESTABLISHED only under established_connection; SYN_SENT, TIME_WAIT, CLOSE_WAIT, ... are tcp_connection
            // (they used to be mislabelled established_connection; the state stays in details["state"]).
            var established = row.State == IpTableReader.TcpStateEstablished;
            sink.AddEvidence("EV-C-" + seq, "network", "connection", row.Pid, targetName, null,
                established ? "established_connection" : "tcp_connection", details, 0.8, "low",
                established ? "TCP established connection observed" : "TCP connection observed in a non-established state",
                "process_bound");

            if (row.State == IpTableReader.TcpStateEstablished && IsSuspiciousRemotePort(row.RemotePort))
            {
                var unusualDetails = new Dictionary<string, object?>
                {
                    ["remote_port"] = row.RemotePort,
                    ["remote_address"] = remoteAddr,
                    ["state"] = "ESTABLISHED",
                    ["pid"] = row.Pid
                };
                AddAddressDetails(unusualDetails, row, includeRemote: true);
                AddProcessDetails(unusualDetails, row.Pid, processSnapshot);
                sink.AddEvidence("EV-CU-" + seq, "network", "connection", row.Pid, targetName, null,
                    "unusual_connection", unusualDetails, 0.7, "medium",
                    "TCP connection to heuristic suspicious remote port", "process_bound");
            }
        }
        return WithCapStatus(status, rows.Count, seq, "tcp_connection_evidence_cap");
    }

    private static CollectResult CollectTcpListeners(IEvidenceSink sink, Dictionary<int, NetworkProcessInfo> processSnapshot, long remainingMs, CancellationToken ct)
    {
        var rows = new List<IpTableRow>();
        var status = ReadBothFamilies((af, r) => (IpTableReader.TryReadTcpListeners(af, r, out var e), e), "TCP listeners", rows);
        if (status.Status == CollectStatus.Fail) return status;

        int seq = 0;
        foreach (var row in rows)
        {
            ct.ThrowIfCancellationRequested();
            seq++;
            var details = new Dictionary<string, object?>
            {
                ["local_address"] = row.LocalAddress,
                ["local_port"] = row.LocalPort,
                ["state"] = "LISTENING",
                ["pid"] = row.Pid
            };
            AddAddressDetails(details, row, includeRemote: false);
            AddProcessDetails(details, row.Pid, processSnapshot);
            sink.AddEvidence("EV-N-" + seq, "network", "socket", row.Pid, $"tcp:{Endpoint(row.IpVersion, row.LocalAddress, row.LocalPort)}", null,
                "listening_socket", details, 0.8, "low",
                "TCP listening socket observed", "process_bound");
        }
        return status;
    }

    private static CollectResult CollectUdpEndpoints(IEvidenceSink sink, Dictionary<int, NetworkProcessInfo> processSnapshot, long remainingMs, CancellationToken ct)
    {
        var rows = new List<IpTableRow>();
        var status = ReadBothFamilies((af, r) => (IpTableReader.TryReadUdp(af, r, out var e), e), "UDP", rows);
        if (status.Status == CollectStatus.Fail) return status;

        int seq = 0;
        foreach (var row in InterleaveByFamily(rows))
        {
            if (seq >= MaxUdpEvidence) break;
            ct.ThrowIfCancellationRequested();
            seq++;
            var details = new Dictionary<string, object?>
            {
                ["local_address"] = row.LocalAddress,
                ["local_port"] = row.LocalPort,
                ["pid"] = row.Pid
            };
            AddAddressDetails(details, row, includeRemote: false);
            AddProcessDetails(details, row.Pid, processSnapshot);
            sink.AddEvidence("EV-UDP-" + seq, "network", "socket", row.Pid, $"udp:{Endpoint(row.IpVersion, row.LocalAddress, row.LocalPort)}", null,
                "udp_endpoint", details, 0.8, "low",
                "UDP endpoint observed (GetExtendedUdpTable)", "process_bound");
        }
        return WithCapStatus(status, rows.Count, seq, "udp_evidence_cap");
    }
    private static void AddProcessDetails(Dictionary<string, object?> details, int pid, Dictionary<int, NetworkProcessInfo> processSnapshot)
    {
        if (!processSnapshot.TryGetValue(pid, out var info))
            return;
        var process = new Dictionary<string, object?>();
        process["name"] = info.Name;
        if (!string.IsNullOrWhiteSpace(info.Path))
            process["path"] = info.Path;
        var identity = ProcessEnrichment.BuildIdentityDetails(info.Path);
        if (identity.Count > 0)
            process["identity"] = identity;
        if (!string.IsNullOrWhiteSpace(info.CommandLine))
            process["command_line"] = info.CommandLine;
        if (info.SessionId.HasValue)
            process["session_id"] = info.SessionId.Value;
        if (!string.IsNullOrWhiteSpace(info.Owner))
            process["owner"] = info.Owner;
        if (!string.IsNullOrWhiteSpace(info.ExecutableArchitecture))
            process["executable_architecture"] = info.ExecutableArchitecture;
        if (!string.IsNullOrWhiteSpace(info.Signer))
            process["signer"] = info.Signer;
        if (!string.IsNullOrWhiteSpace(info.SignatureStatus))
            process["signature_status"] = info.SignatureStatus;
        if (info.Signature is { } signature)
        {
            if (signature.Valid.HasValue)
                process["signed"] = signature.Valid.Value;
            process["signature"] = ProcessEnrichment.ToDetailsDictionary(signature);
        }
        if (process.Count > 0)
            details["process"] = process;
    }

    private static (Dictionary<int, NetworkProcessInfo> Snapshot, bool EnrichmentTruncated) BuildProcessSnapshot(
        CollectorDeadline deadline,
        long collectorBudgetMs,
        CancellationToken ct)
    {
        var snapshot = new Dictionary<int, NetworkProcessInfo>();
        var enrichmentTruncated = false;
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT ProcessId,Name,ExecutablePath,CommandLine,SessionId FROM Win32_Process");
            using var results = searcher.Get();
            foreach (ManagementObject obj in results)
            {
                // Stop the snapshot (do not throw) so the socket tables, the primary evidence, still get read.
                if (ct.IsCancellationRequested || deadline.HasUsedFraction(0.6) || deadline.IsNear())
                {
                    enrichmentTruncated = true;
                    break;
                }
                var pid = ProcessCollector.ToInt(obj["ProcessId"]);
                if (!pid.HasValue || pid.Value <= 0)
                    continue;
                var enrich = !enrichmentTruncated && ScanBudget.ShouldContinueNetworkEnrichment(deadline.ElapsedMs, collectorBudgetMs);
                if (!enrich)
                    enrichmentTruncated = true;
                snapshot[pid.Value] = BuildProcessEntry(obj, pid.Value, enrich);
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            // graceful degrade
        }
        return (snapshot, enrichmentTruncated);
    }

    private static NetworkProcessInfo BuildProcessEntry(ManagementObject obj, int pid, bool enrich)
    {
        var name = ProcessCollector.TruncateForEvidence(obj["Name"]?.ToString(), 80) ?? "unknown";
        var path = ProcessCollector.TruncateForEvidence(obj["ExecutablePath"]?.ToString(), 180);
        var commandLine = ProcessCollector.TruncateForEvidence(obj["CommandLine"]?.ToString(), 256);
        var sessionId = ProcessCollector.ToInt(obj["SessionId"]);
        if (!enrich)
            return new NetworkProcessInfo { Name = name, Path = path, CommandLine = commandLine, SessionId = sessionId };

        var signature = ProcessEnrichment.GetSignatureDetails(path);
        return new NetworkProcessInfo
        {
            Name = name,
            Path = path,
            CommandLine = commandLine,
            SessionId = sessionId,
            Owner = ProcessCollector.TruncateForEvidence(BuildOwner(obj), 96),
            ExecutableArchitecture = GetProcessArchitecture(pid),
            Signer = GetSigner(path),
            SignatureStatus = signature?.Status,
            Signature = signature
        };
    }

    /// <summary>Version-info CompanyName (shared, cached lookup).</summary>
    private static string? GetSigner(string? path) => ProcessEnrichment.GetPublisher(path);

    private static string? BuildOwner(ManagementObject obj)
    {
        try
        {
            var outParams = obj.InvokeMethod("GetOwner", null, null);
            var user = outParams?["User"]?.ToString();
            var domain = outParams?["Domain"]?.ToString();
            if (string.IsNullOrWhiteSpace(user))
                return null;
            return string.IsNullOrWhiteSpace(domain) ? user : $"{domain}\\{user}";
        }
        catch
        {
            return null;
        }
    }

    private static string? GetProcessArchitecture(int pid)
    {
        if (!Environment.Is64BitOperatingSystem)
            return "x86";
        IntPtr hProc = IntPtr.Zero;
        try
        {
            hProc = Win32Helper.OpenProcess(Win32Helper.ProcessQueryLimitedInformation, false, (uint)pid);
            if (hProc == IntPtr.Zero)
                return null;
            if (!Win32Helper.IsWow64Process(hProc, out var wow64))
                return null;
            return wow64 ? "x86" : "x64";
        }
        catch
        {
            return null;
        }
        finally
        {
            if (hProc != IntPtr.Zero)
                Win32Helper.CloseHandle(hProc);
        }
    }

    private sealed class NetworkProcessInfo
    {
        public string Name { get; init; } = "unknown";
        public string? Path { get; init; }
        public string? CommandLine { get; init; }
        public int? SessionId { get; init; }
        public string? Owner { get; init; }
        public string? ExecutableArchitecture { get; init; }
        public string? Signer { get; init; }
        public string? SignatureStatus { get; init; }
        public ProcessEnrichment.SignatureDetails? Signature { get; init; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DnsCacheEntry
    {
        public IntPtr pNext;
        public IntPtr pszName;
        public ushort wType;
        public ushort wDataLength;
        public uint dwFlags;
    }

    private static class Native
    {
        [DllImport("dnsapi.dll", EntryPoint = "DnsGetCacheDataTable", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DnsGetCacheDataTable(out IntPtr ppEntry);
    }
}
