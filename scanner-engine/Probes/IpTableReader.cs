using System.Net;
using System.Runtime.InteropServices;

namespace NineSTriage.Engine.Probes;

/// <summary>One row of an owner-PID TCP/UDP table (IPv4 or IPv6). Addresses are bare strings (no brackets/scope).</summary>
internal readonly record struct IpTableRow(
    int IpVersion,
    string LocalAddress,
    int LocalPort,
    uint LocalScopeId,
    string? RemoteAddress,
    int RemotePort,
    uint RemoteScopeId,
    uint State,
    int Pid);

/// <summary>
/// Reads GetExtendedTcpTable / GetExtendedUdpTable for AF_INET and AF_INET6 into unmanaged memory,
/// retrying when the table grows between the size query and the read.
/// </summary>
internal static class IpTableReader
{
    public const int AfInet = 2;
    public const int AfInet6 = 23;
    public const uint TcpStateEstablished = 5;

    private const int TcpTableOwnerPidListener = 3;
    private const int TcpTableOwnerPidConnections = 4;
    private const int UdpTableOwnerPid = 1;
    private const int ErrorInsufficientBuffer = 122;
    private const int MaxAttempts = 4;
    private const int SlackBytes = 4096;

    // Row sizes from iphlpapi (all fields are 4-byte aligned; no padding).
    private const int Tcp4RowSize = 24;  // state, laddr, lport, raddr, rport, pid
    private const int Tcp6RowSize = 56;  // laddr[16], lscope, lport, raddr[16], rscope, rport, state, pid
    private const int Udp4RowSize = 12;  // laddr, lport, pid
    private const int Udp6RowSize = 28;  // laddr[16], lscope, lport, pid

    public static bool TryReadTcpConnections(int af, List<IpTableRow> rows, out int error) =>
        TryRead(af, isTcp: true, TcpTableOwnerPidConnections, rows, out error);

    public static bool TryReadTcpListeners(int af, List<IpTableRow> rows, out int error) =>
        TryRead(af, isTcp: true, TcpTableOwnerPidListener, rows, out error);

    public static bool TryReadUdp(int af, List<IpTableRow> rows, out int error) =>
        TryRead(af, isTcp: false, UdpTableOwnerPid, rows, out error);

    private static bool TryRead(int af, bool isTcp, int tableClass, List<IpTableRow> rows, out int error)
    {
        error = 0;
        uint size = 0;
        int rc = Call(isTcp, IntPtr.Zero, ref size, af, tableClass);
        if (rc == 0)
            return true; // empty table
        if (rc != ErrorInsufficientBuffer)
        {
            error = rc;
            return false;
        }

        for (int attempt = 0; attempt < MaxAttempts; attempt++)
        {
            uint allocSize = size + SlackBytes;
            IntPtr buf = Marshal.AllocHGlobal((int)allocSize);
            try
            {
                uint cb = allocSize;
                rc = Call(isTcp, buf, ref cb, af, tableClass);
                if (rc == ErrorInsufficientBuffer)
                {
                    size = cb; // table grew; retry with the new size
                    continue;
                }
                if (rc != 0)
                {
                    error = rc;
                    return false;
                }
                Parse(buf, cb, af, isTcp, rows);
                return true;
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        error = ErrorInsufficientBuffer;
        return false;
    }

    private static void Parse(IntPtr buf, uint validBytes, int af, bool isTcp, List<IpTableRow> rows)
    {
        uint numEntries = (uint)Marshal.ReadInt32(buf);
        int rowSize = (isTcp, af) switch
        {
            (true, AfInet) => Tcp4RowSize,
            (true, _) => Tcp6RowSize,
            (false, AfInet) => Udp4RowSize,
            _ => Udp6RowSize,
        };
        // Never trust the count beyond the bytes the API actually returned.
        long maxRows = ((long)validBytes - 4) / rowSize;
        long count = Math.Min(numEntries, Math.Max(0, maxRows));
        for (long i = 0; i < count; i++)
        {
            IntPtr row = buf + 4 + (int)(i * rowSize);
            rows.Add((isTcp, af) switch
            {
                (true, AfInet) => new IpTableRow(4,
                    Ip(row, 4, 4), Port(row, 8), 0,
                    Ip(row, 12, 4), Port(row, 16), 0,
                    U32(row, 0), (int)U32(row, 20)),
                (true, _) => new IpTableRow(6,
                    Ip(row, 0, 16), Port(row, 20), U32(row, 16),
                    Ip(row, 24, 16), Port(row, 44), U32(row, 40),
                    U32(row, 48), (int)U32(row, 52)),
                (false, AfInet) => new IpTableRow(4,
                    Ip(row, 0, 4), Port(row, 4), 0,
                    null, 0, 0,
                    0, (int)U32(row, 8)),
                _ => new IpTableRow(6,
                    Ip(row, 0, 16), Port(row, 20), U32(row, 16),
                    null, 0, 0,
                    0, (int)U32(row, 24)),
            });
        }
    }

    private static uint U32(IntPtr row, int offset) => (uint)Marshal.ReadInt32(row, offset);

    /// <summary>Port DWORDs hold the port in network byte order in their first two bytes.</summary>
    private static int Port(IntPtr row, int offset) =>
        (Marshal.ReadByte(row, offset) << 8) | Marshal.ReadByte(row, offset + 1);

    private static string Ip(IntPtr row, int offset, int length)
    {
        var bytes = new byte[length];
        Marshal.Copy(row + offset, bytes, 0, length);
        return new IPAddress(bytes).ToString();
    }

    private static int Call(bool isTcp, IntPtr buf, ref uint size, int af, int tableClass) =>
        isTcp
            ? Native.GetExtendedTcpTable(buf, ref size, false, af, tableClass, 0)
            : Native.GetExtendedUdpTable(buf, ref size, false, af, tableClass, 0);

    private static class Native
    {
        [DllImport("iphlpapi.dll")]
        public static extern int GetExtendedTcpTable(IntPtr pTcpTable, ref uint pdwSize, [MarshalAs(UnmanagedType.Bool)] bool sort, int ipVersion, int tblClass, uint reserved);

        [DllImport("iphlpapi.dll")]
        public static extern int GetExtendedUdpTable(IntPtr pUdpTable, ref uint pdwSize, [MarshalAs(UnmanagedType.Bool)] bool sort, int ipVersion, int tblClass, uint reserved);
    }
}
