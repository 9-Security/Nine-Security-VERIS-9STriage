namespace NineSTriage.Engine.Probes;

/// <summary>
/// Embedded, versioned list of known mutex names probed read-only via OpenMutexW (never created).
/// Every indicator entry cites a public source next to it; add one only after checking the source. The
/// self-test entry exists so a lab host can check the probe; Central never treats it as malware.
/// </summary>
internal static class KnownMutexList
{
    public const string ListVersion = "1.1.0";
    public const int MaxEntries = 100;

    internal readonly record struct Entry(string Name, string Family);

    internal static readonly Entry[] Entries =
    {
        // WannaCry: the samples use Global\MsWinZonesCacheCounterMutexA0 (name + "%d"); some write-ups and
        // older samples list the name without the trailing zero.
        // https://blog.didierstevens.com/2017/05/14/quickpost-wannacrys-mutex-is-mswinzonescachecountermutexa0-digit-zero-at-the-end/
        // https://www.sophos.com/en-us/research/wcry-ransomware-analysis
        new("MsWinZonesCacheCounterMutexA0", "wannacry"),
        new("MsWinZonesCacheCounterMutexA", "wannacry"),
        // Poison Ivy builder default mutex.
        // https://www.sans.org/blog/looking-at-mutex-objects-for-malware-discovery-indicators-of-compromise/
        // https://attack.mitre.org/software/S0012
        new(")!VoqA.I4", "poison_ivy"),
        // Remcos: the mutex is configurable; this value is the one reported in FIN7 Remcos intrusions.
        // https://www.splunk.com/en_us/blog/security/splunk-fin7-tool-detections-remcos.html
        new("Remcos_Mutex_Inj", "remcos"),
        // Lab self-test only: a lab host creates it to check the probe works. Central never treats it as malware.
        new("VERIS-SelfTest-Mutex-7f3a9c", "veris_selftest"),
    };
}
