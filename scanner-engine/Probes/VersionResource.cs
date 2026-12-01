using System.Reflection.PortableExecutable;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace NineSTriage.Engine.Probes;

/// <summary>
/// Reads <c>CompanyName</c> from a PE file's RT_VERSION resource through an already-open handle.
/// FileVersionInfo.GetVersionInfo takes a path and reopens the file by name, which would undo the handle-based
/// open of <see cref="LocalFile"/>. Every offset is bounds-checked; malformed input yields null.
/// </summary>
internal static class VersionResource
{
    private const int RtVersion = 16;
    private const int MaxResourceBytes = 16 * 1024 * 1024;
    private const int MaxVersionBlock = 64 * 1024;

    public static string? ReadCompanyName(SafeFileHandle file)
    {
        try
        {
            using var stream = new FileStream(new SafeFileHandle(file.DangerousGetHandle(), ownsHandle: false), FileAccess.Read, 1);
            using var pe = new PEReader(stream, PEStreamOptions.LeaveOpen);
            var header = pe.PEHeaders.PEHeader;
            if (header == null)
                return null;
            var dir = header.ResourceTableDirectory;
            if (dir.RelativeVirtualAddress == 0 || dir.Size <= 0 || dir.Size > MaxResourceBytes)
                return null;
            var section = pe.GetSectionData(dir.RelativeVirtualAddress);
            if (section.Length <= 0)
                return null;
            var rsrc = section.GetContent(0, Math.Min(section.Length, dir.Size)).AsSpan();

            // Type RT_VERSION -> first name -> first language -> IMAGE_RESOURCE_DATA_ENTRY.
            var typeDir = FindEntry(rsrc, 0, RtVersion);
            if (typeDir is not { IsDirectory: true })
                return null;
            var nameDir = FindEntry(rsrc, typeDir.Value.Offset, 1) ?? FirstEntry(rsrc, typeDir.Value.Offset); // VS_VERSION_INFO is ID 1
            if (nameDir is not { IsDirectory: true })
                return null;
            var lang = FirstEntry(rsrc, nameDir.Value.Offset);
            if (lang is not { IsDirectory: false } || lang.Value.Offset + 8 > rsrc.Length)
                return null;
            var dataRva = BitConverter.ToInt32(rsrc.Slice(lang.Value.Offset, 4));
            var dataSize = BitConverter.ToInt32(rsrc.Slice(lang.Value.Offset + 4, 4));
            if (dataRva <= 0 || dataSize <= 0 || dataSize > MaxVersionBlock)
                return null;
            var dataBlock = pe.GetSectionData(dataRva);
            if (dataBlock.Length < dataSize)
                return null;
            return ParseCompanyName(dataBlock.GetContent(0, dataSize).AsSpan());
        }
        catch (Exception ex) when (ex is BadImageFormatException or IOException or ArgumentException or InvalidOperationException)
        {
            return null; // not a PE, truncated, or malformed resources
        }
    }

    private readonly record struct Entry(bool IsDirectory, int Offset);

    private static Entry? FindEntry(ReadOnlySpan<byte> rsrc, int dirOffset, int id)
    {
        if (!TryEntries(rsrc, dirOffset, out var named, out var ids))
            return null;
        for (var i = 0; i < ids; i++)
        {
            var e = dirOffset + 16 + (named + i) * 8;
            var name = BitConverter.ToUInt32(rsrc.Slice(e, 4));
            if ((name & 0x80000000) == 0 && name == (uint)id)
                return ToEntry(rsrc, e);
        }
        return null;
    }

    private static Entry? FirstEntry(ReadOnlySpan<byte> rsrc, int dirOffset) =>
        TryEntries(rsrc, dirOffset, out var named, out var ids) && named + ids > 0 ? ToEntry(rsrc, dirOffset + 16) : null;

    private static bool TryEntries(ReadOnlySpan<byte> rsrc, int dirOffset, out int named, out int ids)
    {
        named = ids = 0;
        if (dirOffset < 0 || dirOffset + 16 > rsrc.Length)
            return false;
        named = BitConverter.ToUInt16(rsrc.Slice(dirOffset + 12, 2));
        ids = BitConverter.ToUInt16(rsrc.Slice(dirOffset + 14, 2));
        return dirOffset + 16 + (named + ids) * 8 <= rsrc.Length;
    }

    private static Entry? ToEntry(ReadOnlySpan<byte> rsrc, int entryOffset)
    {
        var target = BitConverter.ToUInt32(rsrc.Slice(entryOffset + 4, 4));
        var offset = (int)(target & 0x7FFFFFFF);
        return offset < rsrc.Length ? new Entry((target & 0x80000000) != 0, offset) : null;
    }

    /// <summary>
    /// VS_VERSIONINFO: StringFileInfo -> StringTable "llllcccc" -> String "CompanyName". The table is chosen like
    /// FileVersionInfo does: the first Translation entry, then 040904B0 / 040904E4 / 04090000, then the first table.
    /// </summary>
    internal static string? ParseCompanyName(ReadOnlySpan<byte> block)
    {
        if (!TryNode(block, 0, out var root) || root.Key != "VS_VERSION_INFO")
            return null;
        var tables = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        string? firstTable = null;
        var translations = new List<string>();
        foreach (var child in Children(block, root))
        {
            if (child.Key == "StringFileInfo")
            {
                foreach (var table in Children(block, child))
                {
                    string? company = null;
                    foreach (var str in Children(block, table))
                    {
                        if (str.Key == "CompanyName")
                            company = ReadText(block, str);
                    }
                    tables.TryAdd(table.Key, company);
                    firstTable ??= table.Key;
                }
            }
            else if (child.Key == "VarFileInfo")
            {
                foreach (var v in Children(block, child))
                {
                    if (v.Key != "Translation")
                        continue;
                    for (var o = v.ValueOffset; o + 4 <= v.ValueOffset + v.ValueLength && o + 4 <= block.Length; o += 4)
                        translations.Add($"{BitConverter.ToUInt16(block.Slice(o, 2)):x4}{BitConverter.ToUInt16(block.Slice(o + 2, 2)):x4}");
                }
            }
        }
        var order = translations.Take(1).Concat(new[] { "040904b0", "040904e4", "04090000" });
        foreach (var key in order)
        {
            if (tables.TryGetValue(key, out var company))
                return company;
        }
        return firstTable != null ? tables[firstTable] : null;
    }

    private readonly record struct Node(int Start, int Length, int ValueOffset, int ValueLength, int Type, string Key, int ChildrenOffset);

    private static bool TryNode(ReadOnlySpan<byte> block, int start, out Node node)
    {
        node = default;
        if (start < 0 || start + 6 > block.Length)
            return false;
        int length = BitConverter.ToUInt16(block.Slice(start, 2));
        int valueLength = BitConverter.ToUInt16(block.Slice(start + 2, 2));
        int type = BitConverter.ToUInt16(block.Slice(start + 4, 2));
        if (length < 6 || start + length > block.Length)
            return false;
        var key = new StringBuilder();
        var o = start + 6;
        for (; o + 2 <= start + length; o += 2)
        {
            var ch = (char)BitConverter.ToUInt16(block.Slice(o, 2));
            if (ch == '\0')
                break;
            key.Append(ch);
        }
        o = Align4(o + 2);
        var valueBytes = type == 1 ? valueLength * 2 : valueLength; // text values are counted in WCHARs
        var valueOffset = o;
        var childrenOffset = Align4(valueOffset + valueBytes);
        if (valueOffset + valueBytes > start + length)
            valueBytes = Math.Max(0, start + length - valueOffset);
        node = new Node(start, length, valueOffset, valueBytes, type, key.ToString(), childrenOffset);
        return true;
    }

    private static List<Node> Children(ReadOnlySpan<byte> block, Node parent)
    {
        var list = new List<Node>();
        var o = parent.ChildrenOffset;
        var end = parent.Start + parent.Length;
        while (o + 6 <= end && list.Count < 256 && TryNode(block, o, out var child))
        {
            list.Add(child);
            o = Align4(o + child.Length);
        }
        return list;
    }

    private static string? ReadText(ReadOnlySpan<byte> block, Node node)
    {
        if (node.ValueLength <= 0)
            return null;
        var text = Encoding.Unicode.GetString(block.Slice(node.ValueOffset, node.ValueLength & ~1));
        var nul = text.IndexOf('\0');
        return (nul >= 0 ? text[..nul] : text).Trim();
    }

    private static int Align4(int value) => (value + 3) & ~3;
}
