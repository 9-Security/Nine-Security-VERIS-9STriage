using System.Diagnostics;
using System.Runtime.InteropServices;
using NineSTriage.Engine.Evidence;

namespace NineSTriage.Engine.Probes;

/// <summary>Memory collector: VirtualQueryEx + ReadProcessMemory. Signals: mapped_rwx_region, private_executable_memory, rwx_region, high_entropy_region, suspicious_executable_region, memory_anomaly_density. Aligned with C++ memory.cpp.</summary>
public sealed class MemoryCollector : ICollector
{
    public string Name => "memory";

    private const int ProcessQueryAndVmRead = 0x0410; // PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
    private const int EntropySampleBytes = 4096;
    private const int EntropySampleBytesLarge = 8192;
    private const ulong MinRegionSizeForEntropy = 256;
    private const double HighEntropyThreshold = 7.5;
    private const int MaxHighEntropyRegionsPerProcess = 25;
    private const int MaxSuspiciousExecutablePerProcess = 25;
    private const int MaxMappedRwxPerProcess = 30;
    private const int HeaderProbeBytes = 64;
    private const int MaxTopRegionsPerProcess = 8;
    private const int MaxFallbackRegionSignalsPerProcess = 3;

    private const uint MemCommit = 0x1000;
    private const uint MemPrivate = 0x20000;
    private const uint MemMapped = 0x40000;
    private const uint MemImage = 0x1000000;
    // Base protection values (low byte) and modifiers. Compare on the masked base value: a region can carry
    // PAGE_GUARD / PAGE_NOCACHE / PAGE_TARGETS_* bits, which made exact == comparisons miss executable memory.
    private const uint PageNoAccess = 0x01;
    private const uint PageExecute = 0x10;
    private const uint PageExecuteRead = 0x20;
    private const uint PageExecuteReadwrite = 0x40;
    private const uint PageExecuteWritecopy = 0x80;
    private const uint PageBaseMask = 0xFF;
    private const uint PageGuard = 0x100;
    private const uint ListModulesAll = 3;

    public CollectResult Collect(IEvidenceSink sink, long remainingMs = -1, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return CollectResult.Fail("Memory collector is Windows-only.", "api_not_supported");

        var deadline = CollectorDeadline.Start(remainingMs);
        bool partialData = false;
        bool accessDenied = false;
        bool timeBudgetHit = false;

        try
        {
            var processes = Process.GetProcesses();
            foreach (Process? proc in processes)
            {
                if (proc == null) continue;
                if (deadline.IsNear())
                {
                    partialData = true;
                    timeBudgetHit = true;
                    break;
                }
                cancellationToken.ThrowIfCancellationRequested();

                int pid = proc.Id;
                string name = proc.ProcessName ?? "unknown";
                try
                {
                    CollectMemoryHeuristicsForProcess(sink, pid, name, ref partialData, ref accessDenied, ref timeBudgetHit, deadline, cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    partialData = true;
                    break;
                }
                finally
                {
                    proc.Dispose();
                }
            }

            if (!partialData)
                return CollectResult.Ok();
            var reasons = new List<string>();
            if (accessDenied) reasons.Add("access_denied");
            if (timeBudgetHit) reasons.Add("time_budget");
            return CollectResult.Partial(reasons.Count > 0 ? string.Join(",", reasons) : null);
        }
        catch (Exception ex)
        {
            return CollectResult.Fail(ex.Message, "unknown");
        }
    }

    private static void CollectMemoryHeuristicsForProcess(
        IEvidenceSink sink,
        int pid,
        string name,
        ref bool partialData,
        ref bool accessDenied,
        ref bool timeBudgetHit,
        CollectorDeadline deadline,
        CancellationToken ct)
    {
        IntPtr hProc = Native.OpenProcess(ProcessQueryAndVmRead, false, (uint)pid);
        if (hProc == IntPtr.Zero)
        {
            partialData = true;
            if (Marshal.GetLastWin32Error() == 5) accessDenied = true; // ERROR_ACCESS_DENIED
            return;
        }

        try
        {
            int evidenceSeq = 0;
            int highEntropyCount = 0;
            int suspiciousExecCount = 0;
            int mappedRwxCount = 0;
            int privateExecCount = 0;
            int rwxCount = 0;
            var anomalyBases = new HashSet<nint>();
            var topRegions = new List<RegionSummary>();
            int emittedPrivateExec = 0;
            int emittedRwx = 0;
            int emittedHighEntropy = 0;
            int emittedMappedRwx = 0;
            int emittedSuspicious = 0;

            nuint addr = 0;
            var mbi = new MemoryBasicInformation();

            while (true)
            {
                ct.ThrowIfCancellationRequested();
                if (deadline.IsNear())
                {
                    // Stop walking this process; the summary below still reports what was seen so far.
                    partialData = true;
                    timeBudgetHit = true;
                    break;
                }

                if (Native.VirtualQueryEx(hProc, (IntPtr)addr, out mbi, (nuint)Marshal.SizeOf<MemoryBasicInformation>()) == UIntPtr.Zero)
                    break;

                nint baseAddr = mbi.BaseAddress;
                ulong regionSize = mbi.RegionSize;
                string baseHex = BaseAddressToHex(baseAddr);

                // MEM_MAPPED / MEM_IMAGE + RWX
                if (mbi.State == MemCommit && (mbi.Type == MemMapped || mbi.Type == MemImage) &&
                    IsWritableExecutable(mbi.Protect) && mappedRwxCount < MaxMappedRwxPerProcess)
                {
                    mappedRwxCount++;
                    AddOrUpdateTopRegion(topRegions, baseHex, regionSize, ProtectionToString(mbi.Protect), mbi.Type == MemImage ? "image" : "mapped", "mapped_rwx");
                    if (emittedMappedRwx < MaxFallbackRegionSignalsPerProcess)
                    {
                        emittedMappedRwx++;
                        evidenceSeq++;
                        var details = new Dictionary<string, object?>
                        {
                            ["base_address"] = baseHex,
                            ["region_size"] = (long)regionSize,
                            ["region_type"] = mbi.Type == MemImage ? "image" : "mapped",
                            ["backed"] = true
                        };
                        sink.AddEvidence($"EV-M-MRWX-{pid}-{evidenceSeq}", "memory", "process", pid, name, null,
                            "mapped_rwx_region", details, 0.7, "medium",
                            "Mapped or image region with RWX protection (fallback sample)", null);
                    }
                    anomalyBases.Add(baseAddr);
                }

                if (mbi.State == MemCommit && mbi.Type == MemPrivate)
                {
                    uint p = mbi.Protect;

                    if (IsExecutable(p))
                    {
                        privateExecCount++;
                        AddOrUpdateTopRegion(topRegions, baseHex, regionSize, ProtectionToString(p), "private", "private_exec");
                        if (emittedPrivateExec < MaxFallbackRegionSignalsPerProcess)
                        {
                            emittedPrivateExec++;
                            evidenceSeq++;
                            var details = new Dictionary<string, object?>
                            {
                                ["base_address"] = baseHex,
                                ["protection"] = ProtectionToString(p),
                                ["region_size"] = (long)regionSize,
                                ["region_type"] = "private",
                                ["mapped_module"] = false,
                                ["backed"] = false
                            };
                            sink.AddEvidence($"EV-M-{pid}-{evidenceSeq}", "memory", "process", pid, name, null,
                                "private_executable_memory", details, 0.75, "medium",
                                "Executable private memory region without corresponding loaded module (fallback sample)", null);
                        }
                        anomalyBases.Add(baseAddr);
                    }

                    if (IsWritableExecutable(p))
                    {
                        rwxCount++;
                        AddOrUpdateTopRegion(topRegions, baseHex, regionSize, ProtectionToString(p), "private", "rwx");
                        if (emittedRwx < MaxFallbackRegionSignalsPerProcess)
                        {
                            emittedRwx++;
                            evidenceSeq++;
                            var detailsRwx = new Dictionary<string, object?>
                            {
                                ["base_address"] = baseHex,
                                ["protection"] = ProtectionToString(p),
                                ["region_size"] = (long)regionSize,
                                ["region_type"] = "private",
                                ["backed"] = false
                            };
                            sink.AddEvidence($"EV-M-RWX-{pid}-{evidenceSeq}", "memory", "process", pid, name, null,
                                "rwx_region", detailsRwx, 0.8, "medium",
                                "Private RWX memory region (fallback sample)", null);
                        }
                        anomalyBases.Add(baseAddr);
                    }

                    // High entropy + optional suspicious_executable_region
                    if (highEntropyCount < MaxHighEntropyRegionsPerProcess && regionSize >= MinRegionSizeForEntropy && IsReadable(p))
                    {
                        int sampleCap = regionSize >= EntropySampleBytesLarge ? EntropySampleBytesLarge : EntropySampleBytes;
                        int toRead = (int)Math.Min(regionSize, (ulong)sampleCap);
                        var sample = new byte[toRead];
                        if (Native.ReadProcessMemory(hProc, baseAddr, sample, (nuint)toRead, out nuint read) && read >= 256)
                        {
                            double entropy = ComputeEntropy(sample.AsSpan(0, (int)read));
                            if (entropy >= HighEntropyThreshold)
                            {
                                highEntropyCount++;
                                AddOrUpdateTopRegion(topRegions, baseHex, regionSize, ProtectionToString(p), "private", "high_entropy", Math.Round(entropy, 2));
                                if (emittedHighEntropy < MaxFallbackRegionSignalsPerProcess)
                                {
                                    emittedHighEntropy++;
                                    evidenceSeq++;
                                    var detailsHe = new Dictionary<string, object?>
                                    {
                                        ["base_address"] = baseHex,
                                        ["entropy"] = Math.Round(entropy, 2),
                                        ["region_size"] = (long)regionSize,
                                        ["region_type"] = "private",
                                        ["sample_bytes"] = (int)read,
                                        ["backed"] = false
                                    };
                                    sink.AddEvidence($"EV-M-HE-{pid}-{evidenceSeq}", "memory", "process", pid, name, null,
                                        "high_entropy_region", detailsHe, 0.6, "low",
                                        "High-entropy memory region (fallback sample)", null);
                                }
                                anomalyBases.Add(baseAddr);

                                if (IsExecutable(p) &&
                                    suspiciousExecCount < MaxSuspiciousExecutablePerProcess)
                                {
                                    suspiciousExecCount++;
                                    AddOrUpdateTopRegion(topRegions, baseHex, regionSize, ProtectionToString(p), "private", "suspicious_exec", Math.Round(entropy, 2));
                                    if (emittedSuspicious < MaxFallbackRegionSignalsPerProcess)
                                    {
                                        emittedSuspicious++;
                                        evidenceSeq++;
                                        var detailsSusp = new Dictionary<string, object?>
                                        {
                                            ["base_address"] = baseHex,
                                            ["protection"] = ProtectionToString(p),
                                            ["region_size"] = (long)regionSize,
                                            ["region_type"] = "private",
                                            ["entropy"] = Math.Round(entropy, 2),
                                            ["sample_bytes"] = (int)read,
                                            ["backed"] = false
                                        };
                                        sink.AddEvidence($"EV-M-SUSP-{pid}-{evidenceSeq}", "memory", "process", pid, name, null,
                                            "suspicious_executable_region", detailsSusp, 0.85, "high",
                                            "Executable private region with high entropy (fallback sample)", null);
                                    }
                                    anomalyBases.Add(baseAddr);
                                }
                            }
                        }
                    }

                    // Practical triage heuristic: executable private region with PE/shell stub bytes.
                    if (IsExecutable(p) &&
                        suspiciousExecCount < MaxSuspiciousExecutablePerProcess &&
                        regionSize >= HeaderProbeBytes && IsReadable(p))
                    {
                        var probe = new byte[HeaderProbeBytes];
                        if (Native.ReadProcessMemory(hProc, baseAddr, probe, (nuint)HeaderProbeBytes, out nuint headerRead) && headerRead >= 16)
                        {
                            bool hasMz = probe[0] == 0x4D && probe[1] == 0x5A; // "MZ"
                            bool hasShellStub =
                                probe[0] == 0xFC && probe[1] == 0x48 && probe[2] == 0x83 && probe[3] == 0xE4;
                            if (hasMz || hasShellStub)
                            {
                                suspiciousExecCount++;
                                AddOrUpdateTopRegion(topRegions, baseHex, regionSize, ProtectionToString(p), "private", hasMz ? "mz_header" : "shell_stub");
                                if (emittedSuspicious < MaxFallbackRegionSignalsPerProcess)
                                {
                                    emittedSuspicious++;
                                    evidenceSeq++;
                                    var detailsStub = new Dictionary<string, object?>
                                    {
                                        ["base_address"] = baseHex,
                                        ["protection"] = ProtectionToString(p),
                                        ["region_size"] = (long)regionSize,
                                        ["region_type"] = "private",
                                        ["backed"] = false,
                                        ["signature_hint"] = hasMz ? "mz_header" : "shell_stub"
                                    };
                                    sink.AddEvidence($"EV-M-SIGHINT-{pid}-{evidenceSeq}", "memory", "process", pid, name, null,
                                        "suspicious_executable_region", detailsStub, 0.8, "high",
                                        "Executable private region with suspicious header bytes (fallback sample)", null);
                                }
                                anomalyBases.Add(baseAddr);
                            }
                        }
                    }
                }

                unchecked
                {
                    addr = (nuint)((ulong)baseAddr + regionSize);
                }
                if (addr == 0) break;
            }

            if (privateExecCount > 0 || rwxCount > 0 || highEntropyCount > 0 || mappedRwxCount > 0 || suspiciousExecCount > 0)
            {
                evidenceSeq++;
                sink.AddEvidence(
                    $"EV-M-SUM-{pid}-{evidenceSeq}",
                    "memory",
                    "process",
                    pid,
                    name,
                    null,
                    "memory_summary",
                    new Dictionary<string, object?>
                    {
                        ["rwx_count"] = rwxCount,
                        ["private_exec_count"] = privateExecCount,
                        ["high_entropy_count"] = highEntropyCount,
                        ["mapped_rwx_count"] = mappedRwxCount,
                        ["suspicious_exec_count"] = suspiciousExecCount,
                        ["top_regions"] = topRegions
                            .OrderByDescending(r => r.Score)
                            .ThenByDescending(r => r.RegionSize)
                            .Take(MaxTopRegionsPerProcess)
                            .Select(r => r.ToEvidenceRow())
                            .ToList(),
                        ["bounds"] = new Dictionary<string, object?>
                        {
                            ["top_regions_max"] = MaxTopRegionsPerProcess,
                            ["fallback_region_signals_max_per_type"] = MaxFallbackRegionSignalsPerProcess
                        }
                    },
                    0.82,
                    "medium",
                    "Aggregated memory anomaly summary for process.",
                    null);
            }

            // memory_anomaly_density (aggregate per process)
            if (anomalyBases.Count > 0)
            {
                double uptimeSec = GetProcessUptimeSeconds(hProc);
                int moduleCount = CountLoadedModules(hProc);
                var density = new Dictionary<string, object?>();
                density["anomaly_region_count"] = anomalyBases.Count;
                if (uptimeSec > 0.0)
                    density["process_uptime_sec"] = Math.Round(uptimeSec, 3);
                if (moduleCount >= 0)
                    density["loaded_module_count"] = moduleCount;
                if (uptimeSec > 0.0)
                    density["per_uptime"] = Math.Round(anomalyBases.Count / uptimeSec, 6);
                if (moduleCount > 0)
                    density["per_module"] = Math.Round((double)anomalyBases.Count / moduleCount, 6);
                if (density.Count > 0)
                {
                    evidenceSeq++;
                    sink.AddEvidence($"EV-M-DENS-{pid}-{evidenceSeq}", "memory", "process", pid, name, null,
                        "memory_anomaly_density", density, 0.0, "low",
                        "Aggregated memory anomaly density (per process)", null);
                }
            }
        }
        finally
        {
            Native.CloseHandle(hProc);
        }
    }

    private static string BaseAddressToHex(nint addr)
    {
        return Environment.Is64BitProcess
            ? $"0x{(ulong)addr:X16}"
            : $"0x{(uint)addr:X8}";
    }

    private static string ProtectionToString(uint protect)
    {
        var text = (protect & PageBaseMask) switch
        {
            PageExecute => "X",
            PageExecuteRead => "RX",
            PageExecuteReadwrite => "RWX",
            PageExecuteWritecopy => "WCX",
            _ => "OTHER",
        };
        return (protect & PageGuard) != 0 ? text + "+GUARD" : text;
    }

    private static bool IsExecutable(uint protect) =>
        (protect & PageBaseMask) is PageExecute or PageExecuteRead or PageExecuteReadwrite or PageExecuteWritecopy;

    private static bool IsWritableExecutable(uint protect) =>
        (protect & PageBaseMask) is PageExecuteReadwrite or PageExecuteWritecopy;

    /// <summary>
    /// Skip reads of guard / no-access pages: they fail anyway, and touching guard pages is intrusive.
    /// Execute-only (PAGE_EXECUTE) regions are still read: ReadProcessMemory succeeds on them on x86/x64, and an
    /// implant flipping its region to PAGE_EXECUTE must not escape the entropy / header checks.
    /// </summary>
    private static bool IsReadable(uint protect) =>
        (protect & PageGuard) == 0 && (protect & PageBaseMask) != PageNoAccess;

    private static double ComputeEntropy(ReadOnlySpan<byte> buf)
    {
        if (buf.Length == 0) return 0.0;
        Span<int> counts = stackalloc int[256];
        counts.Clear();
        for (int i = 0; i < buf.Length; i++)
            counts[buf[i]]++;
        double entropy = 0.0;
        for (int i = 0; i < 256; i++)
        {
            if (counts[i] == 0) continue;
            double p = (double)counts[i] / buf.Length;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    private static double GetProcessUptimeSeconds(IntPtr hProc)
    {
        if (!Native.GetProcessTimes(hProc, out var creationFt, out var _, out var _, out var _))
            return 0.0;
        Native.GetSystemTimeAsFileTime(out var nowFt);
        ulong c = ((ulong)creationFt.dwHighDateTime << 32) | creationFt.dwLowDateTime;
        ulong n = ((ulong)nowFt.dwHighDateTime << 32) | nowFt.dwLowDateTime;
        if (n <= c) return 0.0;
        double seconds = (double)(n - c) / 10000000.0;
        return seconds > 0 ? seconds : 0.0;
    }

    private static int CountLoadedModules(IntPtr hProc)
    {
        if (!Native.EnumProcessModulesEx(hProc, null, 0, out uint cbNeeded, ListModulesAll))
            return 0;
        return cbNeeded == 0 ? 0 : (int)(cbNeeded / (uint)IntPtr.Size);
    }

    private static void AddOrUpdateTopRegion(List<RegionSummary> topRegions, string baseAddress, ulong regionSize, string protection, string regionType, string indicator, double? entropy = null)
    {
        var existing = topRegions.FirstOrDefault(r => string.Equals(r.BaseAddress, baseAddress, StringComparison.Ordinal));
        if (existing == null)
        {
            existing = new RegionSummary
            {
                BaseAddress = baseAddress,
                RegionSize = (long)regionSize,
                Protection = protection,
                RegionType = regionType
            };
            topRegions.Add(existing);
        }
        existing.AddIndicator(indicator, entropy);
    }

    private sealed class RegionSummary
    {
        public string BaseAddress { get; init; } = "";
        public long RegionSize { get; init; }
        public string Protection { get; init; } = "OTHER";
        public string RegionType { get; init; } = "unknown";
        public HashSet<string> Indicators { get; } = new(StringComparer.Ordinal);
        public double? Entropy { get; private set; }
        public int Score { get; private set; }

        public void AddIndicator(string indicator, double? entropy = null)
        {
            Indicators.Add(indicator);
            Score++;
            if (entropy.HasValue)
                Entropy = Math.Max(Entropy ?? 0.0, entropy.Value);
        }

        public Dictionary<string, object?> ToEvidenceRow()
        {
            var row = new Dictionary<string, object?>
            {
                ["base_address"] = BaseAddress,
                ["region_size"] = RegionSize,
                ["protection"] = Protection,
                ["region_type"] = RegionType,
                ["indicators"] = Indicators.OrderBy(x => x).ToList()
            };
            if (Entropy.HasValue)
                row["entropy"] = Math.Round(Entropy.Value, 2);
            return row;
        }
    }

    /// <summary>
    /// MEMORY_BASIC_INFORMATION. No explicit padding: on x64 sequential layout aligns RegionSize to 8 (inserting
    /// the 4 bytes that hold PartitionId + padding natively), on x86 it follows AllocationProtect directly.
    /// A hard-coded padding field was correct only on x64 and shifted every later field on x86.
    /// </summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryBasicInformation
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public UIntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Filetime
    {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
    }

    private static class Native
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern UIntPtr VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress, out MemoryBasicInformation lpBuffer, nuint dwLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, nuint nSize, out nuint lpNumberOfBytesRead); // SIZE_T, SIZE_T*

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetProcessTimes(IntPtr hProcess, out Filetime lpCreationTime, out Filetime lpExitTime, out Filetime lpKernelTime, out Filetime lpUserTime);

        [DllImport("kernel32.dll")]
        public static extern void GetSystemTimeAsFileTime(out Filetime lpSystemTimeAsFileTime);

        [DllImport("psapi.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool EnumProcessModulesEx(IntPtr hProcess, IntPtr[]? lphModule, uint cb, out uint lpcbNeeded, uint dwFilterFlag);
    }
}
