namespace NineSTriage.Engine.Probes;

/// <summary>Reads the TCP owner tables (IPv4 + IPv6) for bounded observation merges.</summary>
public static class TcpObservationSampler
{
    /// <returns>Established TCP connection fingerprints for one sample round (format: <see cref="FormatKey"/>).</returns>
    public static HashSet<string> SnapshotEstablishedKeys(CancellationToken ct)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        if (!OperatingSystem.IsWindows())
            return keys;

        var rows = new List<IpTableRow>();
        // Best effort per family: a failed read only means fewer keys this round.
        IpTableReader.TryReadTcpConnections(IpTableReader.AfInet, rows, out _);
        IpTableReader.TryReadTcpConnections(IpTableReader.AfInet6, rows, out _);
        foreach (var row in rows)
        {
            ct.ThrowIfCancellationRequested();
            if (row.State != IpTableReader.TcpStateEstablished)
                continue;
            keys.Add(FormatKey(row.Pid, row.LocalAddress, row.LocalScopeId, row.LocalPort, row.RemoteAddress ?? "", row.RemoteScopeId, row.RemotePort));
        }
        return keys;
    }

    /// <summary>
    /// Single source of the fingerprint format, shared with ScanRunner. A non-zero IPv6 scope ID is appended as
    /// "%scope" so link-local connections on different interfaces stay distinct.
    /// </summary>
    internal static string FormatKey(int pid, string localAddress, long localScopeId, object? localPort,
        string remoteAddress, long remoteScopeId, object? remotePort)
    {
        static string WithScope(string address, long scope) => scope != 0 ? $"{address}%{scope}" : address;
        return $"{pid}|{WithScope(localAddress, localScopeId)}:{localPort}->{WithScope(remoteAddress, remoteScopeId)}:{remotePort}";
    }
}
