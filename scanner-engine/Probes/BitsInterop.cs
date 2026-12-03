using System.Runtime.InteropServices;

namespace NineSTriage.Engine.Probes;

/// <summary>
/// Minimal COM interop declarations for the Windows Background Intelligent Transfer Service (BITS)
/// used by <see cref="PersistenceCollector"/> to enumerate jobs and inspect notification command lines.
/// </summary>
public static class BitsInterop
{
    public static readonly Guid ClsidBackgroundCopyManager = new("4991D34B-80A1-4291-83B6-3328366B9097");

    public const uint BG_JOB_ENUM_ALL_USERS = 0x0001;
    public const int E_ACCESSDENIED = unchecked((int)0x80070005);

    public enum BG_JOB_STATE
    {
        Queued = 0,
        Connecting = 1,
        Transferring = 2,
        Suspended = 3,
        Error = 4,
        TransientError = 5,
        Transferred = 6,
        Acknowledged = 7,
        Cancelled = 8,
        Paused = 9,
    }

    [ComImport]
    [Guid("5CE34C0D-0DC9-4C1F-897C-DAA1B78CEE7C")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IBackgroundCopyManager
    {
        [PreserveSig]
        int CreateJob(
            [MarshalAs(UnmanagedType.LPWStr)] string displayName,
            int type,
            out Guid pJobId,
            out IBackgroundCopyJob ppJob);

        [PreserveSig]
        int GetJob(ref Guid jobID, out IBackgroundCopyJob ppJob);

        [PreserveSig]
        int EnumJobs(uint dwFlags, out IEnumBackgroundCopyJobs? ppEnum);

        [PreserveSig]
        int GetErrorDescription(int hResult, uint languageId, out IntPtr pErrorDescription);
    }

    [ComImport]
    [Guid("1AF4F612-3B71-466F-8F58-7B6F73AC57AD")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IEnumBackgroundCopyJobs
    {
        [PreserveSig]
        int Next(
            uint celt,
            [MarshalAs(UnmanagedType.Interface)] out IBackgroundCopyJob? rgelt,
            out uint pceltFetched);

        [PreserveSig]
        int Skip(uint celt);

        [PreserveSig]
        int Reset();

        [PreserveSig]
        int Clone(out IEnumBackgroundCopyJobs ppEnum);

        [PreserveSig]
        int GetCount(out uint puCount);
    }

    [ComImport]
    [Guid("CA51E165-C365-424C-8D41-24AAA4FF3C40")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IEnumBackgroundCopyFiles
    {
        [PreserveSig]
        int Next(
            uint celt,
            [MarshalAs(UnmanagedType.Interface)] out IBackgroundCopyFile? rgelt,
            out uint pceltFetched);

        [PreserveSig]
        int Skip(uint celt);

        [PreserveSig]
        int Reset();

        [PreserveSig]
        int Clone(out IEnumBackgroundCopyFiles ppEnum);

        [PreserveSig]
        int GetCount(out uint puCount);
    }

    [ComImport]
    [Guid("01B7BD23-FB88-4A77-8490-5891D3E4653A")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IBackgroundCopyFile
    {
        [PreserveSig]
        int GetRemoteName(out IntPtr pVal);

        [PreserveSig]
        int GetLocalName(out IntPtr pVal);

        [PreserveSig]
        int GetProgress(IntPtr pVal);
    }

    [ComImport]
    [Guid("37668D37-507E-4160-9316-26306D150B12")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IBackgroundCopyJob
    {
        [PreserveSig] int AddFileSet(uint cFileCount, IntPtr pFileSet);
        [PreserveSig] int AddFile([MarshalAs(UnmanagedType.LPWStr)] string remoteUrl, [MarshalAs(UnmanagedType.LPWStr)] string localName);
        [PreserveSig] int EnumFiles(out IEnumBackgroundCopyFiles? pEnum);
        [PreserveSig] int Suspend();
        [PreserveSig] int Resume();
        [PreserveSig] int Cancel();
        [PreserveSig] int Complete();
        [PreserveSig] int GetId(out Guid pVal);
        [PreserveSig] int GetType(out int pVal);
        [PreserveSig] int GetProgress(IntPtr pVal);
        [PreserveSig] int GetTimes(IntPtr pVal);
        [PreserveSig] int GetState(out BG_JOB_STATE pVal);
        [PreserveSig] int GetError(out IntPtr ppError);
        [PreserveSig] int GetOwner(out IntPtr pVal);
        [PreserveSig] int SetDisplayName([MarshalAs(UnmanagedType.LPWStr)] string val);
        [PreserveSig] int GetDisplayName(out IntPtr pVal);
        [PreserveSig] int SetDescription([MarshalAs(UnmanagedType.LPWStr)] string val);
        [PreserveSig] int GetDescription(out IntPtr pVal);
        [PreserveSig] int SetPriority(int val);
        [PreserveSig] int GetPriority(out int pVal);
        [PreserveSig] int SetNotifyFlags(uint val);
        [PreserveSig] int GetNotifyFlags(out uint pVal);
        [PreserveSig] int SetNotifyInterface(IntPtr val);
        [PreserveSig] int GetNotifyInterface(out IntPtr pVal);
        [PreserveSig] int SetMinimumRetryDelay(uint seconds);
        [PreserveSig] int GetMinimumRetryDelay(out uint seconds);
        [PreserveSig] int SetNoProgressTimeout(uint seconds);
        [PreserveSig] int GetNoProgressTimeout(out uint seconds);
        [PreserveSig] int GetErrorCount(out uint errors);
        [PreserveSig] int SetProxySettings(int proxyUsage, IntPtr proxyList, IntPtr proxyBypassList);
        [PreserveSig] int GetProxySettings(out int pProxyUsage, out IntPtr pProxyList, out IntPtr pProxyBypassList);
        [PreserveSig] int TakeOwnership();
    }

    [ComImport]
    [Guid("54B50739-686F-45EB-9DFF-D6A9A0FAA9AF")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IBackgroundCopyJob2
    {
        // IBackgroundCopyJob methods (must be redeclared in exact vtable order for COM interop).
        [PreserveSig] int AddFileSet(uint cFileCount, IntPtr pFileSet);
        [PreserveSig] int AddFile([MarshalAs(UnmanagedType.LPWStr)] string remoteUrl, [MarshalAs(UnmanagedType.LPWStr)] string localName);
        [PreserveSig] int EnumFiles(out IEnumBackgroundCopyFiles? pEnum);
        [PreserveSig] int Suspend();
        [PreserveSig] int Resume();
        [PreserveSig] int Cancel();
        [PreserveSig] int Complete();
        [PreserveSig] int GetId(out Guid pVal);
        [PreserveSig] int GetType(out int pVal);
        [PreserveSig] int GetProgress(IntPtr pVal);
        [PreserveSig] int GetTimes(IntPtr pVal);
        [PreserveSig] int GetState(out BG_JOB_STATE pVal);
        [PreserveSig] int GetError(out IntPtr ppError);
        [PreserveSig] int GetOwner(out IntPtr pVal);
        [PreserveSig] int SetDisplayName([MarshalAs(UnmanagedType.LPWStr)] string val);
        [PreserveSig] int GetDisplayName(out IntPtr pVal);
        [PreserveSig] int SetDescription([MarshalAs(UnmanagedType.LPWStr)] string val);
        [PreserveSig] int GetDescription(out IntPtr pVal);
        [PreserveSig] int SetPriority(int val);
        [PreserveSig] int GetPriority(out int pVal);
        [PreserveSig] int SetNotifyFlags(uint val);
        [PreserveSig] int GetNotifyFlags(out uint pVal);
        [PreserveSig] int SetNotifyInterface(IntPtr val);
        [PreserveSig] int GetNotifyInterface(out IntPtr pVal);
        [PreserveSig] int SetMinimumRetryDelay(uint seconds);
        [PreserveSig] int GetMinimumRetryDelay(out uint seconds);
        [PreserveSig] int SetNoProgressTimeout(uint seconds);
        [PreserveSig] int GetNoProgressTimeout(out uint seconds);
        [PreserveSig] int GetErrorCount(out uint errors);
        [PreserveSig] int SetProxySettings(int proxyUsage, IntPtr proxyList, IntPtr proxyBypassList);
        [PreserveSig] int GetProxySettings(out int pProxyUsage, out IntPtr pProxyList, out IntPtr pProxyBypassList);
        [PreserveSig] int TakeOwnership();

        // IBackgroundCopyJob2 methods
        [PreserveSig] int SetNotifyCmdLine([MarshalAs(UnmanagedType.LPWStr)] string? program, [MarshalAs(UnmanagedType.LPWStr)] string? parameters);
        [PreserveSig] int GetNotifyCmdLine(out IntPtr pProgram, out IntPtr pParameters);
        [PreserveSig] int GetReplyProgress(IntPtr pProgress);
        [PreserveSig] int GetReplyData(out IntPtr ppBuffer, out ulong pLength);
        [PreserveSig] int SetReplyFileName([MarshalAs(UnmanagedType.LPWStr)] string? replyFileName);
        [PreserveSig] int GetReplyFileName(out IntPtr pReplyFileName);
        [PreserveSig] int SetCredentials(IntPtr credentials);
        [PreserveSig] int RemoveCredentials(int target, int scheme);
    }

    public static string? ConsumeCoTaskMemString(IntPtr ptr)
    {
        if (ptr == IntPtr.Zero)
            return null;
        try
        {
            return Marshal.PtrToStringUni(ptr);
        }
        finally
        {
            Marshal.FreeCoTaskMem(ptr);
        }
    }

    public static void SafeRelease(object? comObj)
    {
        if (comObj != null && Marshal.IsComObject(comObj))
        {
            try
            {
                Marshal.ReleaseComObject(comObj);
            }
            catch
            {
                // Best-effort COM release.
            }
        }
    }
}
