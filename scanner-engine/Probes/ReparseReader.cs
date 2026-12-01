using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace NineSTriage.Engine.Probes;

/// <summary>
/// Reads a reparse point's own data without following it. Used by <see cref="LocalPath"/> to classify where a
/// symlink or junction really leads: the kernel follows the SubstituteName, while .NET's LinkTarget may report the
/// separately stored (and attacker-chosen) PrintName.
/// </summary>
internal static class ReparseReader
{
    internal enum LinkKind
    {
        /// <summary>Reparse point that does not redirect the path (dedup, cloud files, ...).</summary>
        NotNameSurrogate,
        /// <summary>Symbolic link or mount point (junction) with a readable target.</summary>
        Link,
        /// <summary>Redirecting (name-surrogate) tag of a type we do not parse.</summary>
        UnknownSurrogate,
        /// <summary>Could not open or read the reparse data.</summary>
        Unreadable,
    }

    /// <param name="IsMountPoint">Junction (mount point) rather than a symbolic link; resolution semantics differ.</param>
    internal readonly record struct Result(LinkKind Kind, string? SubstituteName, bool Relative, bool IsMountPoint = false);

    internal enum ComponentState
    {
        /// <summary>ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND: the component does not exist.</summary>
        Missing,
        /// <summary>Exists and is not a reparse point.</summary>
        Plain,
        /// <summary>Exists and is a reparse point; see <see cref="Inspection.Reparse"/>.</summary>
        Reparse,
        /// <summary>Could not be inspected (access denied, sharing violation, ...): treat as unsafe.</summary>
        Error,
    }

    internal readonly record struct Inspection(ComponentState State, Result Reparse);

    private const int ErrorFileNotFound = 2;
    private const int ErrorPathNotFound = 3;
    private const int ErrorInvalidName = 123;   // name the filesystem rejects ("foo.exe -c C:", '*', '|', ...)
    private const int ErrorBadPathname = 161;
    private const int ErrorDirectory = 267;     // a file used as a directory ("x.exe\more")
    private const uint FileAttributeReparsePoint = 0x400;

    /// <summary>
    /// Inspects one path component without following it: a single handle opened with access 0 +
    /// FILE_FLAG_OPEN_REPARSE_POINT supplies both the attributes and, for reparse points, the reparse data.
    /// </summary>
    public static Inspection Inspect(string literalPath)
    {
        using SafeFileHandle handle = Native.CreateFileW(literalPath, 0, FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero,
            FileMode.Open, Native.FileFlagOpenReparsePoint | Native.FileFlagBackupSemantics, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            var err = Marshal.GetLastWin32Error();
            // These mean "no such object can exist here": the later open by the same name fails the same way.
            var missing = err is ErrorFileNotFound or ErrorPathNotFound or ErrorInvalidName or ErrorBadPathname or ErrorDirectory;
            return new Inspection(missing ? ComponentState.Missing : ComponentState.Error, default);
        }
        if (!Native.GetFileInformationByHandle(handle, out var info))
            return new Inspection(ComponentState.Error, default);
        if ((info.dwFileAttributes & FileAttributeReparsePoint) == 0)
            return new Inspection(ComponentState.Plain, default);
        return new Inspection(ComponentState.Reparse, ReadFrom(handle));
    }

    private const uint IoReparseTagMountPoint = 0xA0000003;
    private const uint IoReparseTagSymlink = 0xA000000C;
    private const uint NameSurrogateBit = 0x20000000;
    private const uint SymlinkFlagRelative = 0x1;
    private const uint FsctlGetReparsePoint = 0x000900A8;
    private const int MaxReparseBuffer = 16 * 1024; // MAXIMUM_REPARSE_DATA_BUFFER_SIZE

    public static Result Read(string path)
    {
        // Access 0 + OPEN_REPARSE_POINT: opens the link object itself; nothing behind it is touched.
        using SafeFileHandle handle = Native.CreateFileW(path, 0, FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero,
            FileMode.Open, Native.FileFlagOpenReparsePoint | Native.FileFlagBackupSemantics, IntPtr.Zero);
        if (handle.IsInvalid)
            return new Result(LinkKind.Unreadable, null, false);
        return ReadFrom(handle);
    }

    internal static Result ReadFrom(SafeFileHandle handle)
    {
        var buffer = Marshal.AllocHGlobal(MaxReparseBuffer);
        try
        {
            if (!Native.DeviceIoControl(handle, FsctlGetReparsePoint, IntPtr.Zero, 0, buffer, MaxReparseBuffer, out var returned, IntPtr.Zero)
                || returned < 8)
                return new Result(LinkKind.Unreadable, null, false);
            return Parse(buffer, (int)returned);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>Parses REPARSE_DATA_BUFFER (symbolic link and mount point layouts).</summary>
    internal static Result Parse(IntPtr buffer, int length)
    {
        var tag = (uint)Marshal.ReadInt32(buffer, 0);
        if ((tag & NameSurrogateBit) == 0)
            return new Result(LinkKind.NotNameSurrogate, null, false);
        if (tag != IoReparseTagSymlink && tag != IoReparseTagMountPoint)
            return new Result(LinkKind.UnknownSurrogate, null, false);

        // Header: tag(4) dataLength(2) reserved(2); then SubstituteNameOffset/Length, PrintNameOffset/Length (2 each);
        // symbolic links add Flags(4) before PathBuffer.
        const int header = 8;
        var subOffset = (ushort)Marshal.ReadInt16(buffer, header + 0);
        var subLength = (ushort)Marshal.ReadInt16(buffer, header + 2);
        var isSymlink = tag == IoReparseTagSymlink;
        var flags = isSymlink ? (uint)Marshal.ReadInt32(buffer, header + 8) : 0u;
        var pathBuffer = header + (isSymlink ? 12 : 8);
        if (subLength == 0 || pathBuffer + subOffset + subLength > length)
            return new Result(LinkKind.Unreadable, null, false); // empty or out-of-bounds target: fail closed

        var substitute = Marshal.PtrToStringUni(buffer + pathBuffer + subOffset, subLength / 2);
        return new Result(LinkKind.Link, substitute, isSymlink && (flags & SymlinkFlagRelative) != 0, IsMountPoint: !isSymlink);
    }

    private static class Native
    {
        public const FileAttributes FileFlagOpenReparsePoint = (FileAttributes)0x00200000;
        public const FileAttributes FileFlagBackupSemantics = (FileAttributes)0x02000000;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
        public static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, FileShare dwShareMode,
            IntPtr lpSecurityAttributes, FileMode dwCreationDisposition, FileAttributes dwFlagsAndAttributes, IntPtr hTemplateFile);

        [StructLayout(LayoutKind.Sequential)]
        public struct ByHandleFileInformation
        {
            public uint dwFileAttributes;
            // FILETIME = two DWORDs (4-byte aligned); a long here would misalign every later field.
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

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out ByHandleFileInformation lpFileInformation);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DeviceIoControl(SafeFileHandle hDevice, uint dwIoControlCode, IntPtr lpInBuffer, int nInBufferSize,
            IntPtr lpOutBuffer, int nOutBufferSize, out int lpBytesReturned, IntPtr lpOverlapped);
    }
}
