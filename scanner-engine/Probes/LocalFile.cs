using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace NineSTriage.Engine.Probes;

/// <summary>
/// Opens files named by attacker-controlled data without ever letting the kernel follow a link by name. This closes
/// the check-to-open window of <see cref="LocalPath"/>: the classification walk is cached, so reopening a vetted path
/// by name would follow a link swapped in after the check (and authenticate to the server it points at).
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>The root is mapped to its NT device with QueryDosDevice (<c>C:</c> to <c>\Device\HarddiskVolume3</c>); only a
/// bare <c>\Device\Name</c> is accepted, and the opened volume must report a local disk/CD device without
/// FILE_REMOTE_DEVICE. Nothing below the root is opened before that check.</item>
/// <item>Every component is opened relative to its parent's handle with OBJ_DONT_REPARSE, so any reparse point fails
/// the open with STATUS_REPARSE_POINT_ENCOUNTERED instead of being traversed. The link object is then opened itself
/// (FILE_OPEN_REPARSE_POINT), its SubstituteName is resolved with <see cref="LocalPath.TryResolveLinkTarget"/>, and the
/// walk restarts from the target. Links that do not redirect names (dedup, cloud placeholders) are traversed as
/// directories; as the final file they are refused, because their data is supplied by a filter we cannot vet.</item>
/// <item>The returned handle is the only way callers read the file (hash, Authenticode, version resource), so what is
/// analysed is exactly the object that was vetted.</item>
/// </list>
/// </remarks>
internal static class LocalFile
{
    internal enum OpenStatus
    {
        /// <summary>The file exists on a local volume; the handle is valid.</summary>
        Opened,
        /// <summary>No such file (or a component is missing or not a directory).</summary>
        Missing,
        /// <summary>Remote, unverifiable (access denied on the way, unknown reparse point, ...) or refused: not opened.</summary>
        NotLocal,
        /// <summary>The path is proven local but the file itself could not be opened (sharing violation, ACL).</summary>
        Unreadable,
    }

    /// <summary>Volume serial + file id + size + last write: identifies file content for per-run caches.</summary>
    /// <remarks>
    /// The NT path (<c>\Device\HarddiskVolumeN\...</c>) pins the key to the volume actually walked: serial number and
    /// file index alone are choosable on a crafted removable volume, which could otherwise hit a system binary's entry.
    /// </remarks>
    internal readonly record struct FileKey(string NtPath, uint VolumeSerial, ulong FileIndex, long Size, long LastWriteTicks, long ChangeTicks);

    /// <summary>
    /// Opens a file for reading (hashing, Authenticode, resources). Writers are excluded while the handle is open
    /// (share read + delete only), so the hash, the signature and the resources all describe one content; a file that
    /// someone holds open for writing fails with a sharing violation and is reported as unreadable.
    /// </summary>
    public static OpenStatus OpenRead(string path, out SafeFileHandle? handle) =>
        Open(path, Native.FileGenericRead, Native.FileNonDirectoryFile, out handle, Native.FileShareReadDelete);

    /// <summary>Opens a directory for listing (<see cref="EnumerateNames"/>).</summary>
    public static OpenStatus OpenDirectory(string path, out SafeFileHandle? handle) =>
        Open(path, Native.FileListDirectory | Native.FileReadAttributes | Native.Synchronize, Native.FileDirectoryFile, out handle);

    /// <summary>
    /// Existence probe without reading anything or touching anything remote. Callers must treat
    /// <see cref="OpenStatus.NotLocal"/> as "something is there that could not be vetted", not as "missing".
    /// </summary>
    public static OpenStatus Probe(string path)
    {
        var status = Open(path, Native.FileReadAttributes | Native.Synchronize, Native.FileNonDirectoryFile, out var handle);
        handle?.Dispose();
        return status;
    }

    private static OpenStatus Open(string path, uint access, uint typeOption, out SafeFileHandle? handle, uint share = Native.FileShareAll)
    {
        handle = null;
        if (string.IsNullOrWhiteSpace(path) || !OperatingSystem.IsWindows())
            return OpenStatus.NotLocal;
        try
        {
            return Walk(path, 0, access, typeOption, share, out handle);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            handle?.Dispose();
            handle = null;
            return OpenStatus.NotLocal; // fail closed
        }
    }

    private static OpenStatus Walk(string path, int hops, uint access, uint typeOption, uint share, out SafeFileHandle? result)
    {
        result = null;
        if (hops > LocalPath.MaxHops || !LocalPath.TryNormalize(path, out var root, out var components))
            return OpenStatus.NotLocal;

        // The root gets the caller's access when it is itself the object requested (a listing needs FILE_LIST_DIRECTORY).
        var current = OpenVolumeRoot(root, hops, components.Length == 0 ? access : Native.FileTraverseAccess, out var redirect);
        if (redirect != null)
        {
            // A subst-style drive (QueryDosDevice gave "\??\X:\dir"): walk "dir + components" on the real drive.
            var rest = string.Join('\\', components);
            return Walk(rest.Length == 0 ? redirect : redirect.TrimEnd('\\') + "\\" + rest, hops + 1, access, typeOption, share, out result);
        }
        if (current == null)
            return OpenStatus.NotLocal;

        if (components.Length == 0)
        {
            if (typeOption != Native.FileDirectoryFile)
            {
                current.Dispose();
                return OpenStatus.Missing; // a volume root is not a file
            }
            result = current;
            return OpenStatus.Opened;
        }

        try
        {
            for (var i = 0; i < components.Length; i++)
            {
                var last = i == components.Length - 1;
                var status = NtOpenRelative(current, components[i],
                    last ? access : Native.FileTraverseAccess,
                    (last ? typeOption : Native.FileDirectoryFile) | Native.FileSynchronousIoNonalert,
                    dontReparse: true, out var next, last ? share : Native.FileShareAll);

                if (status == Native.StatusSuccess)
                {
                    if (last)
                    {
                        result = next;
                        return OpenStatus.Opened;
                    }
                    current.Dispose();
                    current = next!;
                    continue;
                }
                next?.Dispose();
                if (Native.IsMissing(status))
                    return OpenStatus.Missing;
                if (status != Native.StatusReparsePointEncountered)
                    return last ? OpenStatus.Unreadable : OpenStatus.NotLocal; // locked / denied file vs. unprovable path

                // A reparse point: open the reparse object itself, once (never traversed). Its tag is read from this
                // handle, and the same handle is what gets traversed or returned if the tag does not redirect, so a
                // swap between "read the tag" and "use the object" is impossible.
                status = NtOpenRelative(current, components[i], (last ? access : Native.FileTraverseAccess) | Native.Synchronize,
                    Native.FileOpenReparsePoint | Native.FileSynchronousIoNonalert, dontReparse: true, out var reparseObject,
                    last ? share : Native.FileShareAll);
                if (status != Native.StatusSuccess || reparseObject == null)
                {
                    reparseObject?.Dispose();
                    return Native.IsMissing(status) ? OpenStatus.Missing : OpenStatus.NotLocal;
                }
                var link = ReparseReader.ReadFrom(reparseObject);
                if (link.Kind == ReparseReader.LinkKind.NotNameSurrogate)
                {
                    // Dedup / cloud: does not redirect the name. A directory is traversed (or returned) as itself; a final
                    // *file* stays refused, because its data comes from a filter driver we cannot vet.
                    var isDirectory = IsDirectory(reparseObject);
                    if (isDirectory && (!last || typeOption == Native.FileDirectoryFile))
                    {
                        if (last)
                        {
                            result = reparseObject;
                            return OpenStatus.Opened;
                        }
                        current.Dispose();
                        current = reparseObject;
                        continue;
                    }
                    reparseObject.Dispose();
                    if (!last || typeOption == Native.FileDirectoryFile)
                        return OpenStatus.Missing; // a file used as a directory, or a file where a directory was asked for
                    return isDirectory ? OpenStatus.Missing : OpenStatus.NotLocal; // a directory is not a file; filter-backed file refused
                }
                reparseObject.Dispose();
                if (link.Kind != ReparseReader.LinkKind.Link || !LocalPath.TryResolveLinkTarget(link, root, components, i, out var target))
                    return OpenStatus.NotLocal; // unknown surrogate, non-DOS target, ...

                if (link.IsMountPoint && !last)
                {
                    // Windows resolves names under a junction lexically: a later relative symlink is resolved against
                    // "root + components[..k]" (the path as written), not against the junction target. So the walk
                    // continues from the target directory's handle while root/components stay the lexical path that
                    // TryResolveLinkTarget uses. (Restarting on the target would analyse a different file than the OS runs.)
                    var st = Walk(target, hops + 1, Native.FileTraverseAccess, Native.FileDirectoryFile, Native.FileShareAll, out var targetDir);
                    if (st != OpenStatus.Opened || targetDir == null)
                    {
                        targetDir?.Dispose();
                        return st == OpenStatus.Missing ? OpenStatus.Missing : OpenStatus.NotLocal;
                    }
                    if (++hops > LocalPath.MaxHops)
                    {
                        targetDir.Dispose();
                        return OpenStatus.NotLocal;
                    }
                    current.Dispose();
                    current = targetDir;
                    continue;
                }

                // Symbolic link (or a junction as the last component): the rest resolves from where it really points.
                var remaining = string.Join('\\', components, i + 1, components.Length - i - 1);
                var redirected = remaining.Length == 0 ? target : target.TrimEnd('\\') + "\\" + remaining;
                return Walk(redirected, hops + 1, access, typeOption, share, out result);
            }
            return OpenStatus.NotLocal; // unreachable
        }
        finally
        {
            if (!ReferenceEquals(current, result))
                current.Dispose();
        }
    }

    /// <summary>
    /// Opens the root directory of a local volume through its NT device name, or returns the DOS path a subst-style
    /// drive maps to (<paramref name="redirect"/>). Returns null when the root is not provably a local volume.
    /// </summary>
    private static SafeFileHandle? OpenVolumeRoot(string root, int hops, uint access, out string? redirect)
    {
        redirect = null;
        var dosName = root.TrimEnd('\\'); // "C:" or "Volume{GUID}"
        var buffer = new char[1024];
        var n = Native.QueryDosDeviceW(dosName, buffer, buffer.Length);
        if (n == 0)
            return null;
        var end = Array.IndexOf(buffer, '\0', 0, (int)Math.Min(n, (uint)buffer.Length));
        var target = new string(buffer, 0, end >= 0 ? end : (int)n); // first string of the multi-sz

        if (target.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            // subst X: C:\dir  -> "\??\C:\dir". Only a drive-rooted DOS path is followed.
            var dos = target[4..];
            if (hops < LocalPath.MaxHops && dos.Length >= 3 && char.IsAsciiLetter(dos[0]) && dos[1] == ':' && dos[2] == '\\')
                redirect = dos;
            return null;
        }
        if (!IsBareDeviceName(target))
            return null; // \Device\Mup\server\share, \Device\LanmanRedirector\;Z:..., ...: refused before any open

        var status = NtOpenAbsolute(target + "\\", access | Native.Synchronize,
            Native.FileDirectoryFile | Native.FileSynchronousIoNonalert, out var handle);
        if (status != Native.StatusSuccess)
        {
            handle?.Dispose();
            return null;
        }
        if (!IsLocalDiskVolume(handle!))
        {
            handle!.Dispose();
            return null;
        }
        return handle;
    }

    // ---- Primitives for the LocalPath classification walk (same handle-relative, OBJ_DONT_REPARSE discipline) ----

    /// <summary>Root of a local volume for traversal, or the DOS path a subst-style drive maps to.</summary>
    internal static SafeFileHandle? OpenRootForWalk(string root, int hops, out string? redirect) =>
        OpenVolumeRoot(root, hops, Native.FileTraverseAccess, out redirect);

    /// <summary>
    /// Inspects one component relative to its parent's handle without traversing any reparse point. The component's
    /// handle is returned in <paramref name="child"/> (caller disposes): the object itself for plain components, the
    /// reparse object (opened with FILE_OPEN_REPARSE_POINT) for reparse points.
    /// </summary>
    internal static ReparseReader.Inspection InspectChild(SafeFileHandle parent, string name, bool last, out SafeFileHandle? child)
    {
        child = null;
        var status = NtOpenRelative(parent, name, Native.FileTraverseAccess,
            (last ? 0 : Native.FileDirectoryFile) | Native.FileSynchronousIoNonalert, dontReparse: true, out var opened);
        if (status == Native.StatusSuccess)
        {
            child = opened;
            return new ReparseReader.Inspection(ReparseReader.ComponentState.Plain, default);
        }
        opened?.Dispose();
        if (Native.IsMissing(status))
            return new ReparseReader.Inspection(ReparseReader.ComponentState.Missing, default);
        if (status != Native.StatusReparsePointEncountered)
            return new ReparseReader.Inspection(ReparseReader.ComponentState.Error, default);
        // The reparse object is opened once: the tag is read from this handle and, for a tag that does not redirect,
        // the caller traverses this same handle (no second open that a swap could change).
        status = NtOpenRelative(parent, name, Native.Synchronize, Native.FileOpenReparsePoint | Native.FileSynchronousIoNonalert,
            dontReparse: true, out var reparseObject);
        if (status != Native.StatusSuccess || reparseObject == null)
        {
            reparseObject?.Dispose();
            return new ReparseReader.Inspection(Native.IsMissing(status) ? ReparseReader.ComponentState.Missing : ReparseReader.ComponentState.Error, default);
        }
        child = reparseObject;
        return new ReparseReader.Inspection(ReparseReader.ComponentState.Reparse, ReparseReader.ReadFrom(reparseObject));
    }

    /// <summary>A directory opened for traversal only (no listing access), through the full handle walk.</summary>
    internal static OpenStatus OpenTraversalDirectory(string path, out SafeFileHandle? handle) =>
        Open(path, Native.FileTraverseAccess, Native.FileDirectoryFile, out handle);

    /// <summary>"\Device\Name" with no further path and no network redirector name.</summary>
    internal static bool IsBareDeviceName(string target)
    {
        const string prefix = @"\Device\";
        if (!target.StartsWith(prefix, StringComparison.Ordinal) || target.Length == prefix.Length)
            return false;
        var name = target[prefix.Length..];
        foreach (var ch in name)
        {
            if (!char.IsAsciiLetterOrDigit(ch) && ch != '_')
                return false;
        }
        string[] network = { "Mup", "LanmanRedirector", "WebDavRedirector", "RdpDr", "CscDevice", "MailslotRedirector", "Nfs" };
        foreach (var bad in network)
        {
            if (name.StartsWith(bad, StringComparison.OrdinalIgnoreCase))
                return false;
        }
        return true;
    }

    private static bool IsLocalDiskVolume(SafeFileHandle volumeRoot)
    {
        var info = new Native.FileFsDeviceInformation();
        var status = Native.NtQueryVolumeInformationFile(volumeRoot, out _, ref info, Marshal.SizeOf<Native.FileFsDeviceInformation>(),
            Native.FileFsDeviceInformationClass);
        if (status != Native.StatusSuccess || (info.Characteristics & Native.FileRemoteDevice) != 0)
            return false;
        return info.DeviceType is Native.FileDeviceDisk or Native.FileDeviceCdRom or Native.FileDeviceDiskFileSystem
            or Native.FileDeviceVirtualDisk or Native.FileDeviceDvd;
    }

    internal static bool IsDirectory(SafeFileHandle handle) =>
        Native.GetFileInformationByHandle(handle, out var info) && (info.dwFileAttributes & 0x10) != 0; // FILE_ATTRIBUTE_DIRECTORY

    /// <summary>One pin per file object (not per metadata state), so metadata churn cannot consume the cap.</summary>
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<(string NtPath, uint VolumeSerial, ulong FileIndex), SafeFileHandle> Pinned = new();
    private const int MaxPinned = 4096;
    private static volatile bool pinningClosed;

    /// <summary>
    /// Keeps a duplicate of a write-excluding <see cref="OpenRead"/> handle open until <see cref="ReleasePins"/> (end of
    /// collection). While it is held the main stream cannot be opened for writing (FILE_OVERWRITE, append, CREATE_ALWAYS
    /// fail) and, on NTFS, the file id cannot be reused (a deleted file stays delete-pending). FILE_SUPERSEDE can still
    /// truncate the file, which changes its size; Size is therefore part of <see cref="FileKey"/> on purpose, and callers
    /// re-read the key after computing (<see cref="GetOrAddIfStable"/>). Only NTFS qualifies: FAT/exFAT file ids are
    /// directory-slot positions that a new file can take over after a rename, and ReFS ids do not fit the 64-bit index.
    /// Returns false when the file cannot be pinned; the caller must then not cache.
    /// </summary>
    public static bool TryPin(SafeFileHandle readHandle, FileKey key)
    {
        if (pinningClosed)
            return false;
        var identity = (key.NtPath, key.VolumeSerial, key.FileIndex);
        if (Pinned.ContainsKey(identity))
            return true;
        if (Pinned.Count >= MaxPinned || !IsNtfs(readHandle))
            return false;
        var process = Native.GetCurrentProcess();
        if (!Native.DuplicateHandle(process, readHandle, process, out var duplicate, 0, false, Native.DuplicateSameAccess))
            return false;
        if (!Pinned.TryAdd(identity, duplicate))
            duplicate.Dispose();
        return !pinningClosed;
    }

    /// <summary>
    /// Ends pinning when collection is over: analysed files no longer block in-place replacement (write-temp-then-rename
    /// updaters fail against a pinned target) during the observation window and report writing. Every later
    /// <see cref="TryPin"/> returns false, so the FileKey-keyed caches are not consulted any more.
    /// </summary>
    public static void ReleasePins()
    {
        pinningClosed = true;
        foreach (var identity in Pinned.Keys)
        {
            if (Pinned.TryRemove(identity, out var handle))
                handle.Dispose();
        }
    }

    /// <summary>
    /// Cache lookup for a pinned file: computes on a miss and stores the value only if the file's key is unchanged
    /// afterwards (a supersede during the computation would otherwise file empty content under the old key).
    /// </summary>
    public static T GetOrAddIfStable<TCacheKey, T>(System.Collections.Concurrent.ConcurrentDictionary<TCacheKey, T> cache, TCacheKey cacheKey,
        SafeFileHandle handle, FileKey key, Func<T> compute) where TCacheKey : notnull
    {
        if (cache.TryGetValue(cacheKey, out var cached))
            return cached;
        var value = compute();
        if (TryGetKey(handle, out var after) && after == key)
            cache.TryAdd(cacheKey, value);
        return value;
    }

    private static bool IsNtfs(SafeFileHandle handle)
    {
        const int size = 512;
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            // FILE_FS_ATTRIBUTE_INFORMATION: Attributes(4) MaxComponentNameLength(4) FileSystemNameLength(4) Name[]
            if (Native.NtQueryVolumeInformationFile(handle, out _, buffer, size, Native.FileFsAttributeInformationClass) != Native.StatusSuccess)
                return false;
            var nameBytes = Marshal.ReadInt32(buffer, 8);
            if (nameBytes <= 0 || nameBytes > size - 12)
                return false;
            return Marshal.PtrToStringUni(buffer + 12, nameBytes / 2) == "NTFS";
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>
    /// SHA-256 (lower-case hex) of the content behind an open handle, or null past <paramref name="maxBytes"/>, for an
    /// empty file, or on a read error.
    /// </summary>
    public static string? ContentSha256(SafeFileHandle handle, long maxBytes)
    {
        try
        {
            using var sha = System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256);
            var buffer = new byte[81920];
            long offset = 0;
            int read;
            while ((read = RandomAccess.Read(handle, buffer, offset)) > 0)
            {
                sha.AppendData(buffer, 0, read);
                offset += read;
                if (offset > maxBytes)
                    return null;
            }
            return offset == 0 ? null : Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant();
        }
        catch (IOException)
        {
            return null;
        }
    }

    /// <summary>Volume / file identity and metadata of an open file (size and times for evidence).</summary>
    public static bool TryGetKey(SafeFileHandle handle, out FileKey key)
    {
        key = default;
        if (!Native.GetFileInformationByHandle(handle, out var info))
            return false;
        var ntPath = FinalPath(handle, Native.VolumeNameNt);
        if (ntPath == null || !Native.GetFileInformationByHandleEx(handle, Native.FileBasicInfoClass, out Native.FileBasicInfo basic,
                Marshal.SizeOf<Native.FileBasicInfo>()))
            return false;
        key = new FileKey(ntPath.ToUpperInvariant(), info.dwVolumeSerialNumber, ((ulong)info.nFileIndexHigh << 32) | info.nFileIndexLow,
            ((long)info.nFileSizeHigh << 32) | info.nFileSizeLow,
            (long)(((ulong)info.ftLastWriteTimeHigh << 32) | info.ftLastWriteTimeLow), basic.ChangeTime);
        return true;
    }

    /// <summary>"\\?\Volume{GUID}\..." or "\\?\C:\..." of an open file, for display and as the WinVerifyTrust path.</summary>
    public static string? FinalPath(SafeFileHandle handle, uint flags = 0)
    {
        var buffer = new char[1024];
        var n = Native.GetFinalPathNameByHandleW(handle, buffer, buffer.Length, flags);
        return n > 0 && n < buffer.Length ? new string(buffer, 0, (int)n) : null;
    }

    /// <summary>Moves the file pointer back to the start (Win32 consumers of the handle read from the current position).</summary>
    public static void Rewind(SafeFileHandle handle) => Native.SetFilePointerEx(handle, 0, out _, 0);

    /// <summary>
    /// Names in an open directory (no "." / ".."), listed through the handle, never by path. Null when the listing
    /// failed (anything but ERROR_NO_MORE_FILES): a failure must not read as an empty folder.
    /// </summary>
    public static List<string>? EnumerateNames(SafeFileHandle directory, int max)
    {
        var names = new List<string>();
        const int size = 64 * 1024;
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            var infoClass = Native.FileFullDirectoryRestartInfo;
            while (names.Count < max)
            {
                if (!Native.GetFileInformationByHandleEx(directory, infoClass, buffer, size))
                    return Marshal.GetLastWin32Error() == Native.ErrorNoMoreFiles ? names : null;
                infoClass = Native.FileFullDirectoryInfo;
                var offset = 0;
                while (true)
                {
                    var entry = buffer + offset;
                    var next = Marshal.ReadInt32(entry, 0);
                    var nameBytes = Marshal.ReadInt32(entry, 60);
                    var name = Marshal.PtrToStringUni(entry + 68, nameBytes / 2);
                    if (name is not "." and not ".." && names.Count < max)
                        names.Add(name);
                    if (next == 0)
                        break;
                    offset += next;
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
        return names;
    }

    private static int NtOpenRelative(SafeFileHandle parent, string name, uint access, uint options, bool dontReparse, out SafeFileHandle? handle,
        uint share = Native.FileShareAll)
    {
        var added = false;
        try
        {
            parent.DangerousAddRef(ref added);
            return NtOpen(parent.DangerousGetHandle(), name, access, options, dontReparse, out handle, share);
        }
        finally
        {
            if (added)
                parent.DangerousRelease();
        }
    }

    private static int NtOpenAbsolute(string ntPath, uint access, uint options, out SafeFileHandle? handle) =>
        NtOpen(IntPtr.Zero, ntPath, access, options, dontReparse: true, out handle);

    private static int NtOpen(IntPtr root, string name, uint access, uint options, bool dontReparse, out SafeFileHandle? handle,
        uint share = Native.FileShareAll)
    {
        handle = null;
        if (name.Length == 0 || name.Length > 32000)
            return Native.StatusObjectNameInvalid;
        var nameBuffer = Marshal.StringToHGlobalUni(name);
        var unicode = Marshal.AllocHGlobal(Marshal.SizeOf<Native.UnicodeString>());
        try
        {
            Marshal.StructureToPtr(new Native.UnicodeString
            {
                Length = (ushort)(name.Length * 2),
                MaximumLength = (ushort)(name.Length * 2),
                Buffer = nameBuffer,
            }, unicode, false);
            var attributes = new Native.ObjectAttributes
            {
                Length = Marshal.SizeOf<Native.ObjectAttributes>(),
                RootDirectory = root,
                ObjectName = unicode,
                Attributes = Native.ObjCaseInsensitive | (dontReparse ? Native.ObjDontReparse : 0),
            };
            var status = Native.NtCreateFile(out var h, access, ref attributes, out _, IntPtr.Zero, 0,
                share, Native.FileOpen, options, IntPtr.Zero, 0);
            if (status == Native.StatusSuccess && !h.IsInvalid)
            {
                handle = h;
                return status;
            }
            h.Dispose();
            return status == Native.StatusSuccess ? Native.StatusObjectNameInvalid : status;
        }
        finally
        {
            Marshal.FreeHGlobal(unicode);
            Marshal.FreeHGlobal(nameBuffer);
        }
    }

    private static class Native
    {
        public const int StatusSuccess = 0;
        public const int StatusObjectNameInvalid = unchecked((int)0xC0000033);
        public const int StatusObjectNameNotFound = unchecked((int)0xC0000034);
        public const int StatusObjectPathNotFound = unchecked((int)0xC000003A);
        public const int StatusObjectPathSyntaxBad = unchecked((int)0xC000003B);
        public const int StatusNotADirectory = unchecked((int)0xC0000103);
        public const int StatusFileIsADirectory = unchecked((int)0xC00000BA);
        public const int StatusReparsePointEncountered = unchecked((int)0xC000050B);

        /// <summary>Statuses meaning "nothing openable exists here" (the Win32 open by name fails the same way).</summary>
        public static bool IsMissing(int status) => status is StatusObjectNameNotFound or StatusObjectPathNotFound
            or StatusObjectNameInvalid or StatusObjectPathSyntaxBad or StatusNotADirectory or StatusFileIsADirectory;

        public const uint ObjCaseInsensitive = 0x40;
        public const uint ObjDontReparse = 0x1000;

        public const uint FileListDirectory = 0x0001;
        public const uint FileReadAttributes = 0x0080;
        public const uint Synchronize = 0x00100000;
        public const uint FileGenericRead = 0x00120089;
        // Directories on the way are only starting points for relative opens: no access right is needed on them,
        // and asking for FILE_TRAVERSE explicitly would fail on DACLs that rely on the bypass-traverse privilege.
        public const uint FileTraverseAccess = Synchronize;
        public const uint FileShareAll = 0x7; // read | write | delete: never block or be blocked by the system
        public const uint FileShareReadDelete = 0x5; // read | delete: no concurrent writer while a file is analysed
        public const uint DuplicateSameAccess = 0x2;

        [DllImport("kernel32.dll", ExactSpelling = true)]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DuplicateHandle(IntPtr hSourceProcessHandle, SafeFileHandle hSourceHandle, IntPtr hTargetProcessHandle,
            out SafeFileHandle lpTargetHandle, uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwOptions);

        public const uint FileOpen = 1;
        public const uint FileDirectoryFile = 0x00000001;
        public const uint FileSynchronousIoNonalert = 0x00000020;
        public const uint FileNonDirectoryFile = 0x00000040;
        public const uint FileOpenReparsePoint = 0x00200000;

        public const int FileFsDeviceInformationClass = 4;
        public const int FileFsAttributeInformationClass = 5;
        public const uint FileRemoteDevice = 0x10;
        public const uint FileDeviceCdRom = 0x02;
        public const uint FileDeviceDisk = 0x07;
        public const uint FileDeviceDiskFileSystem = 0x08;
        public const uint FileDeviceDvd = 0x33;
        public const uint FileDeviceVirtualDisk = 0x24;

        public const int FileFullDirectoryInfo = 14;
        public const int FileBasicInfoClass = 0;
        public const uint VolumeNameNt = 0x2;

        [StructLayout(LayoutKind.Sequential)]
        public struct FileBasicInfo
        {
            public long CreationTime;
            public long LastAccessTime;
            public long LastWriteTime;
            public long ChangeTime;
            public uint FileAttributes;
        }

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true, EntryPoint = "GetFileInformationByHandleEx")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetFileInformationByHandleEx(SafeFileHandle hFile, int fileInformationClass, out FileBasicInfo info, int dwBufferSize);
        public const int ErrorNoMoreFiles = 18;
        public const int FileFullDirectoryRestartInfo = 15;

        [StructLayout(LayoutKind.Sequential)]
        public struct UnicodeString
        {
            public ushort Length;
            public ushort MaximumLength;
            public IntPtr Buffer;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct ObjectAttributes
        {
            public int Length;
            public IntPtr RootDirectory;
            public IntPtr ObjectName;
            public uint Attributes;
            public IntPtr SecurityDescriptor;
            public IntPtr SecurityQualityOfService;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct IoStatusBlock
        {
            public IntPtr Status;
            public IntPtr Information;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct FileFsDeviceInformation
        {
            public uint DeviceType;
            public uint Characteristics;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct ByHandleFileInformation
        {
            public uint dwFileAttributes;
            public uint ftCreationTimeLow, ftCreationTimeHigh;
            public uint ftLastAccessTimeLow, ftLastAccessTimeHigh;
            public uint ftLastWriteTimeLow, ftLastWriteTimeHigh;
            public uint dwVolumeSerialNumber;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint nNumberOfLinks;
            public uint nFileIndexHigh;
            public uint nFileIndexLow;
        }

        [DllImport("ntdll.dll", ExactSpelling = true)]
        public static extern int NtCreateFile(out SafeFileHandle fileHandle, uint desiredAccess, ref ObjectAttributes objectAttributes,
            out IoStatusBlock ioStatusBlock, IntPtr allocationSize, uint fileAttributes, uint shareAccess, uint createDisposition,
            uint createOptions, IntPtr eaBuffer, uint eaLength);

        [DllImport("ntdll.dll", ExactSpelling = true)]
        public static extern int NtQueryVolumeInformationFile(SafeFileHandle fileHandle, out IoStatusBlock ioStatusBlock,
            ref FileFsDeviceInformation fsInformation, int length, int fsInformationClass);

        [DllImport("ntdll.dll", ExactSpelling = true, EntryPoint = "NtQueryVolumeInformationFile")]
        public static extern int NtQueryVolumeInformationFile(SafeFileHandle fileHandle, out IoStatusBlock ioStatusBlock,
            IntPtr fsInformation, int length, int fsInformationClass);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        public static extern uint QueryDosDeviceW(string lpDeviceName, [Out] char[] lpTargetPath, int ucchMax);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        public static extern uint GetFinalPathNameByHandleW(SafeFileHandle hFile, [Out] char[] lpszFilePath, int cchFilePath, uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out ByHandleFileInformation lpFileInformation);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetFileInformationByHandleEx(SafeFileHandle hFile, int fileInformationClass, IntPtr lpFileInformation, int dwBufferSize);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetFilePointerEx(SafeFileHandle hFile, long liDistanceToMove, out long lpNewFilePointer, uint dwMoveMethod);
    }
}
