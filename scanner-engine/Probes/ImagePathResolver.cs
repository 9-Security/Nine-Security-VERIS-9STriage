namespace NineSTriage.Engine.Probes;

/// <summary>
/// Resolves a service ImagePath (a command line) or a driver ImagePath (a single path) to the file Windows would
/// load, so publisher / signature / hash enrichment can open the real file.
/// </summary>
/// <remarks>
/// Service command lines: quoted paths with arguments; unquoted paths with spaces or tabs, resolved like
/// CreateProcess (shortest existing prefix wins, which is also what makes such paths hijackable).
/// Both kinds: <c>\SystemRoot\</c>, <c>\??\</c>, <c>\??\UNC\</c>, <c>%VAR%</c>, and paths relative to the Windows directory.
/// Remote paths are never probed (see <see cref="LocalPath"/>).
/// </remarks>
internal static class ImagePathResolver
{
    /// <summary>Upper bound on file probes for one unquoted value.</summary>
    private const int MaxCandidates = 16;

    private static readonly char[] Separators = { ' ', '\t' };
    private static readonly string[] ImageExtensions = { ".exe", ".com", ".bat", ".cmd", ".sys" };

    internal sealed record Result(string? ExecutablePath, bool Exists, bool UnquotedWithSpaces, bool Remote = false);

    private static readonly Result Empty = new(null, false, false);

    /// <summary>Service / command-line form.</summary>
    /// <remarks>
    /// Every candidate probe goes through <see cref="LocalPath.ExistsLocal"/>: vetting the whole command line once is
    /// not enough, because each prefix candidate (and the ".exe" / PATH variants) is a different path, and
    /// Path.GetFullPath on the full string collapses ".." across the image/argument boundary.
    /// </remarks>
    public static Result Resolve(string? raw) => Resolve(raw, LocalPath.ExistsLocal, WindowsDirectory(), LocalPath.IsRemote);

    /// <summary>Single-path form (driver ImagePath, task action path): no argument splitting and no implicit ".exe".</summary>
    public static Result ResolveSinglePath(string? raw) => ResolveSinglePath(raw, LocalPath.ExistsLocal, WindowsDirectory(), LocalPath.IsRemote);

    internal static Result ResolveSinglePath(string? raw, Func<string, bool> fileExists, string windowsDir, Func<string, bool> isRemote)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return Empty;
        var path = Normalize(raw.Trim().Trim('"'), windowsDir);
        if (FlagsRemote(path, isRemote))
            return new Result(path, false, false, Remote: true);
        if (fileExists(path))
            return new Result(path, true, false);
        // Bare name (task action "powershell.exe"): searched like CreateProcess does; no implicit extension.
        if (path.IndexOfAny(new[] { '\\', '/', ':' }) < 0)
        {
            foreach (var dir in SearchDirectories())
            {
                var full = Path.Combine(dir, path);
                if (fileExists(full))
                    return new Result(full, true, false);
            }
        }
        return new Result(path, false, false);
    }

    /// <summary>Testable core: the filesystem, the Windows directory and the remote check are injected.</summary>
    internal static Result Resolve(string? raw, Func<string, bool> fileExists, string windowsDir, Func<string, bool> isRemote)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return Empty;
        var value = raw.Trim();

        if (value.StartsWith('"'))
        {
            var close = value.IndexOf('"', 1);
            var inner = close > 1 ? value[1..close] : value.Trim('"');
            var path = Normalize(inner, windowsDir);
            if (FlagsRemote(path, isRemote))
                return new Result(path, false, false, Remote: true);
            var hit = ExistingWithExe(path, fileExists);
            return new Result(hit ?? path, hit != null, false);
        }

        var normalized = Normalize(value, windowsDir);
        var unquotedWithSpaces = HasSeparatorInsideImagePath(normalized);
        // First token only: the whole command line is not a path (arguments would be walked as path components).
        if (FlagsRemote(FirstToken(normalized), isRemote))
            return new Result(FirstToken(normalized), false, unquotedWithSpaces, Remote: true);

        var probes = 0;
        foreach (var end in CandidateEnds(normalized))
        {
            if (++probes > MaxCandidates)
                break;
            var candidate = normalized[..end].TrimEnd(Separators);
            if (candidate.Length == 0)
                continue;
            // CreateProcess tries prefixes shortest first, so a remote candidate before any local hit is what Windows
            // would run ("C:\Users\Public\my link\evil.exe" with "my link" -> share). Report it; never probe it.
            // Every candidate is classified except those that cannot be a path at all: a ':' after the drive letter
            // means arguments ("C:\Tools\gone.exe --log-dir C:\Logs", "svc -k C:\x"). Name heuristics such as
            // "<name>.exe " are not used, because directory names (e.g. "x.exe y") are attacker-controlled.
            if (!HasColonAfterDrive(candidate) && FlagsRemote(candidate, isRemote))
                return new Result(candidate, false, unquotedWithSpaces || candidate.IndexOfAny(Separators) >= 0, Remote: true);
            var hit = ExistingWithExe(candidate, fileExists);
            if (hit != null)
                return new Result(hit, true, unquotedWithSpaces || candidate.IndexOfAny(Separators) >= 0);
        }

        // Nothing exists on disk (deleted binary, no access): report the first token as the intended image.
        return new Result(FirstToken(normalized), false, unquotedWithSpaces);
    }

    /// <summary>
    /// "Remote" in evidence means the target is rooted somewhere LocalPath refuses (share, device, unprovable link).
    /// Bare names ("powershell.exe") and other relative values are not remote: bare names are searched in local
    /// directories and every probe still goes through LocalPath.ExistsLocal.
    /// </summary>
    private static bool FlagsRemote(string path, Func<string, bool> isRemote) =>
        (path.StartsWith('\\') || path.StartsWith('/') || (path.Length >= 2 && path[1] == ':')) && isRemote(path);

    /// <summary>
    /// True when the candidate has a ':' beyond its drive designator, i.e. it carries arguments and is not an openable
    /// path. A <c>\\?\</c>, <c>\\.\</c> or <c>\??\</c> prefix is skipped first, so the drive colon of
    /// <c>\\?\C:\...</c> is not mistaken for an argument; short strings are handled without throwing.
    /// </summary>
    internal static bool HasColonAfterDrive(string candidate)
    {
        var start = 0;
        if (candidate.StartsWith(@"\\?\", StringComparison.Ordinal) || candidate.StartsWith(@"\\.\", StringComparison.Ordinal) ||
            candidate.StartsWith(@"\??\", StringComparison.Ordinal))
            start = 4;
        if (candidate.Length >= start + 2 && char.IsAsciiLetter(candidate[start]) && candidate[start + 1] == ':')
            start += 2; // skip the drive designator
        return start < candidate.Length && candidate.IndexOf(':', start) >= 0;
    }

    private static string FirstToken(string value)
    {
        var i = value.IndexOfAny(Separators);
        return i < 0 ? value : value[..i];
    }

    /// <summary>End offsets of every separator-delimited prefix, shortest first, then the whole string.</summary>
    private static IEnumerable<int> CandidateEnds(string value)
    {
        for (var i = value.IndexOfAny(Separators); i >= 0; i = value.IndexOfAny(Separators, i + 1))
            yield return i;
        yield return value.Length;
    }

    /// <summary>
    /// Unquoted-path ambiguity: a space or tab before the end of the first image-like file name, as in
    /// <c>C:\Program Files\App\svc.exe -x</c>. Using the first image extension (not any ".exe" in the arguments)
    /// keeps <c>C:\Tools\svc.com C:\Temp\in.exe</c> unambiguous, while the hijackable case stays flagged even when
    /// the shortest candidate (<c>C:\Program.exe</c>) is what actually exists.
    /// </summary>
    private static bool HasSeparatorInsideImagePath(string value)
    {
        var firstEnd = -1;
        foreach (var ext in ImageExtensions)
        {
            for (var i = value.IndexOf(ext, StringComparison.OrdinalIgnoreCase); i >= 0;
                 i = value.IndexOf(ext, i + 1, StringComparison.OrdinalIgnoreCase))
            {
                var after = i + ext.Length;
                if (after == value.Length || Array.IndexOf(Separators, value[after]) >= 0)
                {
                    if (firstEnd < 0 || i < firstEnd)
                        firstEnd = i;
                    break;
                }
            }
        }
        return firstEnd > 0 && value.IndexOfAny(Separators, 0, firstEnd) >= 0;
    }

    private static string? ExistingWithExe(string candidate, Func<string, bool> fileExists)
    {
        if (fileExists(candidate))
            return candidate;
        if (!Path.HasExtension(candidate) && fileExists(candidate + ".exe"))
            return candidate + ".exe";
        // A bare name ("powershell.exe", "rundll32") is found by Windows via the system directories and PATH.
        if (candidate.IndexOfAny(new[] { '\\', '/', ':' }) < 0)
        {
            foreach (var dir in SearchDirectories())
            {
                var full = Path.Combine(dir, candidate);
                if (fileExists(full))
                    return full;
                if (!Path.HasExtension(candidate) && fileExists(full + ".exe"))
                    return full + ".exe";
            }
        }
        return null;
    }

    private const int MaxSearchDirectories = 32;

    /// <summary>
    /// System directory, Windows directory, then the machine PATH, as CreateProcess / Task Scheduler search them.
    /// Remote PATH entries are skipped (LocalPath). Overridable for tests.
    /// </summary>
    internal static Func<IEnumerable<string>> SearchDirectories { get; set; } = DefaultSearchDirectories;

    private static IEnumerable<string> DefaultSearchDirectories()
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var dirs = new List<string> { Environment.SystemDirectory, WindowsDirectory() };
        var machinePath = Environment.GetEnvironmentVariable("PATH", EnvironmentVariableTarget.Machine) ?? "";
        dirs.AddRange(machinePath.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        foreach (var raw in dirs)
        {
            if (seen.Count >= MaxSearchDirectories)
                yield break;
            var dir = Environment.ExpandEnvironmentVariables(raw.Trim('"'));
            if (dir.Length == 0 || !Path.IsPathRooted(dir) || LocalPath.IsRemote(dir) || !seen.Add(dir))
                continue;
            yield return dir;
        }
    }

    internal static string Normalize(string value, string windowsDir)
    {
        var v = value.Trim();
        if (v.StartsWith(@"\??\UNC\", StringComparison.OrdinalIgnoreCase))
            v = @"\\" + v[@"\??\UNC\".Length..]; // keep it a UNC path (remote), never a relative one
        else if (v.StartsWith(@"\??\", StringComparison.Ordinal))
            v = v[4..];
        if (v.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            v = Path.Combine(windowsDir, v[@"\SystemRoot\".Length..]);
        v = Environment.ExpandEnvironmentVariables(v);
        // Driver ImagePaths such as "System32\drivers\x.sys" are relative to the Windows directory.
        if (!Path.IsPathRooted(v) && v.StartsWith("system32\\", StringComparison.OrdinalIgnoreCase))
            v = Path.Combine(windowsDir, v);
        return v;
    }

    private static string WindowsDirectory()
    {
        // Known-folder lookup, not the user-controllable %SystemRoot% environment variable.
        var dir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return string.IsNullOrEmpty(dir) ? @"C:\Windows" : dir;
    }
}
