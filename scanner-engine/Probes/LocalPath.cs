using System.Collections.Concurrent;
using System.Runtime.InteropServices;

namespace NineSTriage.Engine.Probes;

/// <summary>
/// Guard for every file probe made on behalf of evidence enrichment. Persistence data (service ImagePath, Run keys,
/// tasks, startup entries) is attacker-controlled, so touching a remote path is unsafe in two ways:
/// <list type="bullet">
/// <item>Windows authenticates to the server automatically (NTLM), leaking the scanner account's credentials to
/// whoever planted <c>\\attacker\share\x.exe</c>; the scanner usually runs elevated.</item>
/// <item>An unreachable share blocks on SMB timeouts inside a single call, beyond any collector deadline.</item>
/// </list>
/// Remote or unverifiable paths are reported, never opened. The check is fail-closed: a path counts as local only
/// when every existing component was inspected without being followed and every link leads to a local volume.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Accepted inputs: <c>X:\...</c> (walked in the form Win32 normalises it to when opening), and the literal
/// <c>\\?\X:\</c> / <c>\??\X:\</c> / <c>\\?\Volume{GUID}\</c> forms, which Windows does not normalise and which
/// therefore must already be canonical (no <c>.</c>, <c>..</c>, trailing dot or space). UNC, GLOBALROOT, pipes,
/// other devices, root-relative (<c>\Users\...</c>) and relative paths are refused.</item>
/// <item>Each existing component is opened with access 0 + FILE_FLAG_OPEN_REPARSE_POINT, which never traverses it.
/// Only "file/path not found" ends the walk as local; access denied or any other error means "do not open".</item>
/// <item>Link targets come from the SubstituteName. Absolute targets must be <c>\??\X:\</c> or
/// <c>\??\Volume{GUID}\</c> on a local volume; relative targets are resolved against the link on drive-letter
/// roots; anything else (<c>\Device\Mup\...</c>, <c>\GLOBAL??\UNC\...</c>, ...) is refused.</item>
/// </list>
/// This walk only classifies: it is cached for the run and drives the <c>remote</c> flags in evidence. Files are
/// not opened by name after it: <see cref="LocalFile"/> opens them component by component from handles with
/// OBJ_DONT_REPARSE, so a link swapped in after this check makes the open fail instead of reaching a server.
/// </remarks>
internal static class LocalPath
{
    private const int MaxLinkHops = 8;
    private const int MaxComponents = 64;

    private static readonly ConcurrentDictionary<string, bool> Cache = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>True when the path must not be opened (remote, or locality could not be proven).</summary>
    public static bool IsRemote(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false; // nothing to open
        return Cache.GetOrAdd(path, p => !IsProvenLocal(p, 0));
    }

    /// <summary>
    /// File.Exists that never touches a remote or unverifiable path: classified here, then probed through
    /// <see cref="LocalFile"/> (handle walk with OBJ_DONT_REPARSE), never by name.
    /// </summary>
    /// <remarks>
    /// Only Missing counts as absent: a path classified local whose handle walk then fails (a link swapped in since, a
    /// filter-backed file) exists for Windows, so it is reported as existing and its signature as
    /// <c>indeterminate_path_not_verifiable</c> (scored as unverified) instead of a missing binary.
    /// </remarks>
    public static bool ExistsLocal(string? path) =>
        !string.IsNullOrWhiteSpace(path) && !IsRemote(path) && LocalFile.Probe(path) != LocalFile.OpenStatus.Missing;

    private static bool IsProvenLocal(string path, int hops)
    {
        if (hops > MaxLinkHops)
            return false;
        return TryNormalize(path, out var root, out var components) && WalkIsLocal(root, components, hops);
    }

    internal const int MaxHops = MaxLinkHops;

    /// <summary>
    /// Splits an accepted path into its root (<c>C:\</c> or <c>Volume{GUID}\</c>) and the components Win32 would open,
    /// refusing every form whose meaning depends on context (see the class remarks). Shared with <see cref="LocalFile"/>.
    /// </summary>
    internal static bool TryNormalize(string path, out string root, out string[] components)
    {
        root = "";
        components = Array.Empty<string>();
        var p = path.Trim().Trim('"').Replace('/', '\\');
        if (p.StartsWith(@"\\?\", StringComparison.Ordinal) || p.StartsWith(@"\\.\", StringComparison.Ordinal) ||
            p.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            // Literal namespace: opened exactly as written, so it must already be canonical.
            if (!TrySplitRoot(p[4..], out root, out var tail))
                return false; // UNC, GLOBALROOT, pipe, mailslot, device
            components = tail.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            foreach (var c in components)
            {
                if (c is "." or ".." || c.EndsWith('.') || c.EndsWith(' '))
                    return false; // the walk could otherwise inspect a different object than the one opened
            }
        }
        else
        {
            if (!IsDriveRooted(p))
                return false; // UNC, root-relative or relative: depends on context we cannot vet
            string full;
            try
            {
                full = Path.GetFullPath(p); // the normalisation Win32 applies when this string is opened
            }
            catch
            {
                return false;
            }
            if (!IsDriveRooted(full))
                return false;
            root = full[..3];
            components = full[3..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        }

        // Stream syntax ("x.exe:s") is inspected on the link object itself under OPEN_REPARSE_POINT but followed by a
        // normal open, so the two would disagree: refuse it.
        foreach (var c in components)
        {
            if (c.Contains(':'))
                return false;
        }

        return components.Length <= MaxComponents && IsLocalVolume(root);
    }

    private static bool IsDriveRooted(string p) =>
        p.Length >= 3 && char.IsAsciiLetter(p[0]) && p[1] == ':' && p[2] == '\\';

    private static bool TrySplitRoot(string rest, out string root, out string tail)
    {
        root = tail = "";
        if (IsDriveRooted(rest))
        {
            root = rest[..3];
            tail = rest[3..];
            return true;
        }
        if (rest.StartsWith("Volume{", StringComparison.OrdinalIgnoreCase))
        {
            var close = rest.IndexOf('}');
            if (close > 7 && (close + 1 == rest.Length || rest[close + 1] == '\\'))
            {
                root = rest[..(close + 1)] + "\\";
                tail = close + 1 < rest.Length ? rest[(close + 2)..] : "";
                return true;
            }
        }
        return false;
    }

    /// <summary>Fixed, removable, optical or RAM volume. GetDriveType is answered locally (no server contact).</summary>
    private static bool IsLocalVolume(string root)
    {
        var query = IsDriveRooted(root) ? root : @"\\?\" + root;
        return Native.GetDriveTypeW(query) is Native.DriveRemovable or Native.DriveFixed or Native.DriveCdRom or Native.DriveRamDisk;
    }

    /// <summary>
    /// Inspects every component relative to its parent's handle (<see cref="LocalFile.InspectChild"/>, OBJ_DONT_REPARSE),
    /// never by full path: a full-path open protects only its last component, so an ancestor swapped for a UNC link
    /// after it was inspected would otherwise be traversed by this very check.
    /// </summary>
    private static bool WalkIsLocal(string root, string[] components, int hops)
    {
        var current = LocalFile.OpenRootForWalk(root, hops, out var redirect);
        if (redirect != null)
        {
            // subst-style drive: classify "target dir + components" on the real drive.
            var rest = string.Join('\\', components);
            return IsProvenLocal(rest.Length == 0 ? redirect : redirect.TrimEnd('\\') + "\\" + rest, hops + 1);
        }
        if (current == null)
            return false; // not provably a local volume
        try
        {
            for (var i = 0; i < components.Length; i++)
            {
                var last = i == components.Length - 1;
                var inspected = LocalFile.InspectChild(current, components[i], last, out var child);
                switch (inspected.State)
                {
                    case ReparseReader.ComponentState.Missing:
                        return true; // nothing exists here, so nothing beyond it can redirect an open
                    case ReparseReader.ComponentState.Error:
                        return false; // access denied, sharing violation, ...: locality not proven
                    case ReparseReader.ComponentState.Plain:
                        current.Dispose();
                        current = child!;
                        continue;
                }

                var link = inspected.Reparse;
                if (link.Kind == ReparseReader.LinkKind.NotNameSurrogate && child != null && !last && LocalFile.IsDirectory(child))
                {
                    current.Dispose(); // dedup / cloud directory: traverse the very object whose tag was read
                    current = child;
                    continue;
                }
                child?.Dispose();
                if (link.Kind == ReparseReader.LinkKind.NotNameSurrogate)
                    return true; // last component, or a file used as a directory: nothing redirects the path
                if (link.Kind != ReparseReader.LinkKind.Link)
                    return false; // unreadable or unknown redirect
                if (!TryResolveLinkTarget(link, root, components, i, out var target))
                    return false;

                // A symbolic link (or a junction as the last component): the rest resolves from where it really points,
                // so the walk restarts on "target + remaining components". Junctions resolve later relative links
                // lexically (measured), handled below.
                if (!link.IsMountPoint || last)
                {
                    var remaining = string.Join('\\', components, i + 1, components.Length - i - 1);
                    return IsProvenLocal(remaining.Length == 0 ? target : target.TrimEnd('\\') + "\\" + remaining, hops + 1);
                }
                // Non-final junction: only the lexical view matters to Windows, so the walk continues from the target
                // directory (opened by the handle walk, which itself proves the target local) and later relative links
                // keep resolving against the lexical path. Checking "target + remaining" as well reported false remotes.
                var status = LocalFile.OpenTraversalDirectory(target, out var targetDir);
                if (status == LocalFile.OpenStatus.Missing)
                    return true; // dangling junction: nothing beyond it exists
                if (status != LocalFile.OpenStatus.Opened || targetDir == null)
                {
                    targetDir?.Dispose();
                    return false;
                }
                current.Dispose();
                current = targetDir;
            }
            return true;
        }
        finally
        {
            current.Dispose();
        }
    }

    /// <summary>
    /// Absolute target of a link component. Absolute NT targets must be the DOS-devices form (<c>\??\X:\</c> or a
    /// volume); relative targets are rooted at the link's directory (root-relative on its drive). Fails otherwise.
    /// </summary>
    internal static bool TryResolveLinkTarget(ReparseReader.Result link, string root, string[] components, int index, out string target)
    {
        target = link.SubstituteName ?? "";
        if (!link.Relative)
            return target.StartsWith(@"\??\", StringComparison.Ordinal); // \Device\..., \GLOBAL??\... refused
        if (!IsDriveRooted(root))
            return false; // relative links under volume-GUID roots are not resolved here
        var parent = root + string.Join('\\', components, 0, index);
        target = target.StartsWith('\\') ? root.TrimEnd('\\') + target : Path.Combine(parent, target);
        return true; // drive-rooted: normalised and walked again by IsProvenLocal
    }

    /// <summary>Test hook kept for the harness: is a single link target (no remaining components) local.</summary>
    private static bool LinkTargetIsLocal(ReparseReader.Result link, string root, string[] components, int index, int hops) =>
        TryResolveLinkTarget(link, root, components, index, out var target) && IsProvenLocal(target, hops + 1);

    private static class Native
    {
        public const uint DriveRemovable = 2;
        public const uint DriveFixed = 3;
        public const uint DriveCdRom = 5;
        public const uint DriveRamDisk = 6;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        public static extern uint GetDriveTypeW(string lpRootPathName);
    }
}
