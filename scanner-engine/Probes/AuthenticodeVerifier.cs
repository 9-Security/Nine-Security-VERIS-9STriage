using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace NineSTriage.Engine.Probes;

/// <summary>
/// Authenticode verification through WinVerifyTrust: the embedded signature first, then the system catalog
/// (most in-box Windows binaries and drivers are catalog-signed and have no embedded signature).
/// Offline by design: no revocation checks and no URL retrieval, so a triage run never touches the network.
/// </summary>
internal static class AuthenticodeVerifier
{
    internal enum Kind { None, Embedded, Catalog }

    /// <summary>
    /// <c>Valid</c>/<c>SignaturePresent</c> are null when WinVerifyTrust could not evaluate the file (sharing
    /// violation, ACL, unknown error): "could not check" must not be reported as "unsigned".
    /// </summary>
    internal sealed record Verdict(bool? SignaturePresent, bool? Valid, Kind Kind, string Status, string? CatalogPath,
        SignerInfo? Signer = null);

    /// <summary>Signer certificate of the signature WinVerifyTrust evaluated (embedded, or the catalog's signer).</summary>
    internal sealed record SignerInfo(string Subject, string Issuer, string Thumbprint, DateTime NotBeforeUtc, DateTime NotAfterUtc);

    /// <summary>Results that prove a signature exists but is bad. Anything else non-zero is indeterminate.</summary>
    private static readonly HashSet<uint> DefinitelyInvalid = new()
    {
        0x80096010, // TRUST_E_BAD_DIGEST: modified after signing
        0x800B0109, // CERT_E_UNTRUSTEDROOT
        0x800B010A, // CERT_E_CHAINING
        0x800B0101, // CERT_E_EXPIRED
        0x800B010C, // CERT_E_REVOKED
        0x800B0111, // TRUST_E_EXPLICIT_DISTRUST
        0x800B0004, // TRUST_E_SUBJECT_NOT_TRUSTED
        0x80096019, // TRUST_E_BASIC_CONSTRAINTS
        0x80096004, // TRUST_E_CERT_SIGNATURE
        0x800B0110, // CERT_E_WRONG_USAGE
        0x80096002, // TRUST_E_NO_SIGNER_CERT
        0x800B010D, // CERT_E_UNTRUSTEDTESTROOT
        0x800B0112, // CERT_E_UNTRUSTEDCA
        0x800B0106, // CERT_E_PURPOSE
        0x80096005, // TRUST_E_TIME_STAMP
        // TRUST_E_SYSTEM_ERROR (0x80096001) and CRYPT_E_NOT_FOUND (0x80092004) are deliberately absent: they are also
        // returned for transient/environmental failures, so they stay indeterminate (scored as unverified by Central).
        0x8009310B, // CRYPT_E_ASN1_BADTAG: malformed PKCS#7
    };

    private static bool IsNoSignature(int rc) =>
        rc == TrustENoSignature || rc == TrustESubjectFormUnknown || rc == TrustEProviderUnknown;

    /// <summary>
    /// Keyed by file identity (NT path, file id, size, times) of a file pinned with <see cref="LocalFile.TryPin"/> (no
    /// writer for the rest of the run, so the identity cannot outlive its content) and by the extension, which selects
    /// the SIP for scripts.
    /// </summary>
    private static readonly ConcurrentDictionary<(LocalFile.FileKey File, string Extension), Verdict> Cache = new();

    /// <summary>
    /// Opens the file through <see cref="LocalFile"/> (never by name) and verifies that handle: WinVerifyTrust and
    /// the catalog hash read the vetted object, not whatever the name points to by then.
    /// </summary>
    public static Verdict Verify(string path)
    {
        if (LocalPath.IsRemote(path))
            return new Verdict(null, null, Kind.None, "remote_path_not_checked", null); // see LocalPath; not "unsigned"
        var status = LocalFile.OpenRead(path, out var file);
        if (status == LocalFile.OpenStatus.Missing)
            return new Verdict(null, null, Kind.None, "file_not_found", null);
        // "indeterminate_" keeps Central scoring these as unverified (+25), exactly like other failed checks.
        if (status == LocalFile.OpenStatus.Unreadable)
            return new Verdict(null, null, Kind.None, "indeterminate_file_unreadable", null); // locked or denied
        if (status != LocalFile.OpenStatus.Opened || file == null)
            return new Verdict(null, null, Kind.None, "indeterminate_path_not_verifiable", null); // e.g. swapped for a link
        using (file)
        {
            if (!LocalFile.TryGetKey(file, out var key) || !LocalFile.TryPin(file, key))
                return VerifyHandle(file, path); // cannot be pinned: verified, not cached
            return LocalFile.GetOrAddIfStable(Cache, (key, SafeExtension(path).ToLowerInvariant()), file, key, () => VerifyHandle(file, path));
        }
    }

    /// <summary>
    /// WinVerifyTrust reads only the handle for PE files, but other subject types (MSI, scripts, CAB, ...) reopen the
    /// file by its name. So a PE is verified on the handle with a fixed, non-existent private name, and anything else
    /// on a private copy made from the vetted handle: the name WinVerifyTrust opens is then one nobody else can
    /// redirect. The original name (attacker-controlled) is never passed in.
    /// </summary>
    private static Verdict VerifyHandle(SafeFileHandle file, string originalPath)
    {
        var dir = PrivateDirectory.Value;
        if (IsPortableExecutable(file))
            return VerifyUncached(file, Path.Combine(dir ?? Path.GetTempPath(), "handle-only-" + Guid.NewGuid().ToString("N") + ".exe"));
        if (dir == null)
            return new Verdict(null, null, Kind.None, "indeterminate_format_not_verified", null); // not elevated: no private copy
        var length = RandomAccess.GetLength(file);
        if (length > MaxCopyBytes)
            return new Verdict(null, null, Kind.None, "indeterminate_format_not_verified", null);
        var copyPath = Path.Combine(dir, Guid.NewGuid().ToString("N") + SafeExtension(originalPath));
        try
        {
            using (var copy = new FileStream(copyPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                var buffer = new byte[81920];
                long offset = 0;
                int read;
                // Read at most one byte past the limit: a file of exactly MaxCopyBytes is copied, a longer one refused.
                while ((read = RandomAccess.Read(file, buffer.AsSpan(0, (int)Math.Min(buffer.Length, MaxCopyBytes + 1 - offset)), offset)) > 0)
                {
                    offset += read;
                    if (offset > MaxCopyBytes)
                        return new Verdict(null, null, Kind.None, "indeterminate_format_not_verified", null);
                    copy.Write(buffer, 0, read);
                }
            }
            using var copied = File.OpenHandle(copyPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            return VerifyUncached(copied, copyPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new Verdict(null, null, Kind.None, "indeterminate_format_not_verified", null);
        }
        finally
        {
            try { File.Delete(copyPath); } catch { /* removed with the directory at exit */ }
        }
    }

    private const long MaxCopyBytes = 50 * 1024 * 1024;

    private static bool IsPortableExecutable(SafeFileHandle file)
    {
        Span<byte> magic = stackalloc byte[2];
        return RandomAccess.Read(file, magic, 0) == 2 && magic[0] == (byte)'M' && magic[1] == (byte)'Z';
    }

    /// <summary>The extension selects the SIP for scripts; anything unusual is dropped rather than passed through.</summary>
    private static string SafeExtension(string path)
    {
        var ext = Path.GetExtension(path.Trim().Trim('"'));
        if (ext.Length is < 2 or > 10)
            return "";
        for (var i = 1; i < ext.Length; i++)
        {
            if (!char.IsAsciiLetterOrDigit(ext[i]))
                return "";
        }
        return ext;
    }

    /// <summary>
    /// <c>%SystemRoot%\Temp\veris-sig-GUID</c> with a protected DACL (Administrators and SYSTEM only), created atomically
    /// (fails if the name exists). Users may add entries to %SystemRoot%\Temp but cannot delete or rename others', so
    /// no component of the copy's path can be redirected. Null when not elevated.
    /// </summary>
    private static readonly Lazy<string?> PrivateDirectory = new(CreatePrivateDirectory);

    private static unsafe bool CreateDirectoryWithSecurity(string path, byte[] descriptor)
    {
        fixed (byte* sd = descriptor)
        {
            var attributes = new Native.SecurityAttributes
            {
                nLength = Marshal.SizeOf<Native.SecurityAttributes>(),
                lpSecurityDescriptor = (IntPtr)sd,
                bInheritHandle = 0,
            };
            return Native.CreateDirectoryW(path, ref attributes);
        }
    }

    private static string? CreatePrivateDirectory()
    {
        try
        {
            if (!OperatingSystem.IsWindows())
                return null;
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            var elevated = identity.IsSystem ||
                new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            if (!elevated)
                return null;
            var security = new System.Security.AccessControl.DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (var sid in new[] { System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, System.Security.Principal.WellKnownSidType.LocalSystemSid })
            {
                security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    new System.Security.Principal.SecurityIdentifier(sid, null),
                    System.Security.AccessControl.FileSystemRights.FullControl,
                    System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                    System.Security.AccessControl.PropagationFlags.None,
                    System.Security.AccessControl.AccessControlType.Allow));
            }
            var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp", "veris-sig-" + Guid.NewGuid().ToString("N"));
            if (!CreateDirectoryWithSecurity(path, security.GetSecurityDescriptorBinaryForm()))
                return null; // CreateDirectoryW fails if the name exists: never reuse a directory someone else made
            AppDomain.CurrentDomain.ProcessExit += (_, _) => { try { Directory.Delete(path, recursive: true); } catch { } };
            return path;
        }
        catch
        {
            return null;
        }
    }

    private static Verdict VerifyUncached(SafeFileHandle file, string path)
    {
        var (embedded, embeddedSigner) = VerifyEmbedded(file, path);
        if (embedded == 0 || unchecked((uint)embedded) == 0x80096010) // valid, or bad_digest (tampered): final
            return new Verdict(true, embedded == 0, Kind.Embedded, StatusFor(embedded), null, embeddedSigner);
        var embeddedInvalid = DefinitelyInvalid.Contains(unchecked((uint)embedded));
        var embeddedIndeterminate = !embeddedInvalid && !IsNoSignature(embedded);

        // Catalog lookup runs for unsigned files and for indeterminate embedded results alike. Both hash
        // algorithms are tried; a valid match wins, otherwise the first non-valid result is reported.
        (bool Found, int Rc, string? Catalog, SignerInfo? Signer) firstFailure = (false, 0, null, null);
        var catalogLookupError = false;
        foreach (var hashAlg in new[] { "SHA256", "SHA1" })
        {
            var (found, rc, catalog, lookupError, signer) = VerifyCatalog(file, path, hashAlg);
            catalogLookupError |= lookupError;
            if (!found)
                continue;
            if (rc == 0)
                return new Verdict(true, true, Kind.Catalog, StatusFor(rc), catalog, signer);
            if (!firstFailure.Found)
                firstFailure = (true, rc, catalog, signer);
        }
        // An embedded signature that is present but invalid (e.g. expired, untimestamped) loses only to a valid catalog.
        if (embeddedInvalid)
            return new Verdict(true, false, Kind.Embedded, StatusFor(embedded), null, embeddedSigner);
        if (firstFailure.Found)
        {
            var rc = firstFailure.Rc;
            return DefinitelyInvalid.Contains(unchecked((uint)rc))
                ? new Verdict(true, false, Kind.Catalog, StatusFor(rc), firstFailure.Catalog, firstFailure.Signer)
                : new Verdict(true, null, Kind.Catalog, "indeterminate_" + StatusFor(rc), firstFailure.Catalog, firstFailure.Signer);
        }
        // The catalog database could not be consulted: "listed nowhere" is unproven, so do not claim unsigned.
        if (catalogLookupError)
            return new Verdict(null, null, Kind.None, "indeterminate_catalog_error", null);
        return embeddedIndeterminate
            ? new Verdict(null, null, Kind.None, "indeterminate_" + StatusFor(embedded), null)
            : new Verdict(false, false, Kind.None, "unsigned", null);
    }

    internal static string StatusFor(int rc) => unchecked((uint)rc) switch
    {
        0 => "valid",
        0x800B0100 => "unsigned",
        0x80096010 => "bad_digest",        // file modified after signing
        0x800B0109 => "untrusted_root",
        0x800B010A => "chain_error",
        0x800B0101 => "certificate_expired",
        0x800B010C => "certificate_revoked",
        0x800B0111 => "explicitly_distrusted",
        0x800B0004 => "subject_not_trusted",
        0x80096019 => "invalid_basic_constraints",
        0x80092003 => "file_error",
        _ => $"error_0x{unchecked((uint)rc):X8}",
    };

    private const int TrustENoSignature = unchecked((int)0x800B0100);
    private const int TrustESubjectFormUnknown = unchecked((int)0x800B0003);
    private const int TrustEProviderUnknown = unchecked((int)0x800B0001);

    /// <summary>Embedded signature of the open file (hFile is set, so WinVerifyTrust reads the handle, not the path).</summary>
    private static (int Rc, SignerInfo? Signer) VerifyEmbedded(SafeFileHandle file, string path)
    {
        var pathPtr = Marshal.StringToCoTaskMemUni(path);
        var fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<Native.WintrustFileInfo>());
        var added = false;
        try
        {
            file.DangerousAddRef(ref added);
            LocalFile.Rewind(file);
            var fileInfo = new Native.WintrustFileInfo
            {
                cbStruct = (uint)Marshal.SizeOf<Native.WintrustFileInfo>(),
                pcwszFilePath = pathPtr,
                hFile = file.DangerousGetHandle(),
            };
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
            var rc = RunWinVerifyTrust(Native.WtdChoiceFile, fileInfoPtr, out var signer);
            return (rc, signer);
        }
        finally
        {
            if (added)
                file.DangerousRelease();
            Marshal.FreeHGlobal(fileInfoPtr);
            Marshal.FreeCoTaskMem(pathPtr);
        }
    }

    /// <returns>found = the file's hash is listed in some system catalog; rc = WinVerifyTrust result for it.</returns>
    /// <summary>
    /// One catalog-admin context per hash algorithm for the whole run: acquiring a context loads the catalog
    /// database, which dominated the cost when done per file. WinVerifyTrust catalog calls are serialized on it.
    /// </summary>
    private static readonly Dictionary<string, IntPtr> CatAdminContexts = new(StringComparer.Ordinal);
    private static readonly object CatAdminLock = new();

    /// <returns>LookupError = the catalog database could not be queried for this file (distinct from "not listed").</returns>
    private static (bool Found, int Rc, string? Catalog, bool LookupError, SignerInfo? Signer) VerifyCatalog(SafeFileHandle file, string path, string hashAlg)
    {
        lock (CatAdminLock)
        {
            if (!CatAdminContexts.TryGetValue(hashAlg, out var hCatAdmin))
            {
                if (!Native.CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, hashAlg, IntPtr.Zero, 0))
                    hCatAdmin = IntPtr.Zero;
                CatAdminContexts[hashAlg] = hCatAdmin; // cache failures too; contexts live until process exit
            }
            return hCatAdmin == IntPtr.Zero ? (false, 0, null, true, null) : VerifyCatalogWith(hCatAdmin, file, path);
        }
    }

    private const int MaxCatalogCandidates = 8;
    private const int ErrorNotFound = 1168; // ERROR_NOT_FOUND from CryptCATAdminEnumCatalogFromHash: hash listed nowhere

    /// <summary>
    /// A file can be listed in several catalogs (e.g. an expired one and a current one). Candidates are tried in
    /// order until one verifies; otherwise the first non-valid result is reported.
    /// </summary>
    private static (bool Found, int Rc, string? Catalog, bool LookupError, SignerInfo? Signer) VerifyCatalogWith(
        IntPtr hCatAdmin, SafeFileHandle file, string path)
    {
        IntPtr hCatInfo = IntPtr.Zero;
        try
        {
            uint cbHash = 0;
            LocalFile.Rewind(file);
            Native.CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, file, ref cbHash, null, 0);
            if (cbHash == 0 || cbHash > 64)
                return (false, 0, null, true, null);
            var hash = new byte[cbHash];
            LocalFile.Rewind(file);
            if (!Native.CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, file, ref cbHash, hash, 0))
                return (false, 0, null, true, null);

            (bool Found, int Rc, string? Catalog, SignerInfo? Signer) first = (false, 0, null, null);
            for (var n = 0; n < MaxCatalogCandidates; n++)
            {
                // Passing the previous context makes the API release it and return the next match.
                var previous = hCatInfo;
                hCatInfo = Native.CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash, cbHash, 0, ref previous);
                if (hCatInfo == IntPtr.Zero)
                {
                    // Only ERROR_NOT_FOUND means "listed in no (further) catalog". Any other error on the first lookup
                    // (catalog database unavailable, access denied, RPC failure) is a failed lookup, not "unsigned":
                    // a non-elevated run reported catalog-signed system binaries as unsigned through this path.
                    var error = Marshal.GetLastWin32Error();
                    if (n == 0 && error != ErrorNotFound)
                        return (false, 0, null, true, null);
                    break; // no more catalogs; the previous context was released by the call
                }

                var catInfo = new Native.CatalogInfo { cbStruct = (uint)Marshal.SizeOf<Native.CatalogInfo>() };
                if (!Native.CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0))
                    continue;
                var (rc, signer) = VerifyMember(hCatAdmin, catInfo.wszCatalogFile, hash, cbHash, path, file);
                if (rc == 0)
                    return (true, 0, catInfo.wszCatalogFile, false, signer);
                if (!first.Found)
                    first = (true, rc, catInfo.wszCatalogFile, signer);
            }
            return (first.Found, first.Rc, first.Catalog, false, first.Signer);
        }
        catch
        {
            return (false, 0, null, true, null); // lookup failed, not "unlisted"
        }
        finally
        {
            if (hCatInfo != IntPtr.Zero)
                Native.CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
        }
    }

    private static (int Rc, SignerInfo? Signer) VerifyMember(IntPtr hCatAdmin, string catalogFile, byte[] hash, uint cbHash, string path, SafeFileHandle file)
    {
        var added = false;
        var catalogPtr = Marshal.StringToCoTaskMemUni(catalogFile);
        var tagPtr = Marshal.StringToCoTaskMemUni(Convert.ToHexString(hash));
        var memberPtr = Marshal.StringToCoTaskMemUni(path);
        var hashPtr = Marshal.AllocHGlobal(hash.Length);
        var infoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<Native.WintrustCatalogInfo>());
        try
        {
            file.DangerousAddRef(ref added);
            LocalFile.Rewind(file);
            Marshal.Copy(hash, 0, hashPtr, hash.Length);
            var info = new Native.WintrustCatalogInfo
            {
                cbStruct = (uint)Marshal.SizeOf<Native.WintrustCatalogInfo>(),
                pcwszCatalogFilePath = catalogPtr,
                pcwszMemberTag = tagPtr,
                pcwszMemberFilePath = memberPtr,
                hMemberFile = file.DangerousGetHandle(),
                pbCalculatedFileHash = hashPtr,
                cbCalculatedFileHash = cbHash,
                hCatAdmin = hCatAdmin,
            };
            Marshal.StructureToPtr(info, infoPtr, false);
            var rc = RunWinVerifyTrust(Native.WtdChoiceCatalog, infoPtr, out var signer);
            return (rc, signer);
        }
        finally
        {
            if (added)
                file.DangerousRelease();
            Marshal.FreeHGlobal(infoPtr);
            Marshal.FreeHGlobal(hashPtr);
            Marshal.FreeCoTaskMem(memberPtr);
            Marshal.FreeCoTaskMem(tagPtr);
            Marshal.FreeCoTaskMem(catalogPtr);
        }
    }

    private static int RunWinVerifyTrust(uint unionChoice, IntPtr unionPtr, out SignerInfo? signer)
    {
        var data = new Native.WintrustData
        {
            cbStruct = (uint)Marshal.SizeOf<Native.WintrustData>(),
            dwUIChoice = Native.WtdUiNone,
            fdwRevocationChecks = Native.WtdRevokeNone,
            dwUnionChoice = unionChoice,
            pUnion = unionPtr,
            dwStateAction = Native.WtdStateActionVerify,
            dwProvFlags = Native.WtdCacheOnlyUrlRetrieval | Native.WtdRevocationCheckNone,
        };
        var action = Native.WintrustActionGenericVerifyV2;
        var rc = Native.WinVerifyTrust(new IntPtr(-1), ref action, ref data);
        try
        {
            signer = ReadSigner(data.hWVTStateData);
        }
        finally
        {
            data.dwStateAction = Native.WtdStateActionClose;
            Native.WinVerifyTrust(new IntPtr(-1), ref action, ref data);
        }
        return rc;
    }

    /// <summary>
    /// Leaf certificate of signer 0 from the verification state, i.e. the signature that was just evaluated on the
    /// handle. Replaces X509Certificate.CreateFromSignedFile, which reopened the file by name.
    /// </summary>
    private static SignerInfo? ReadSigner(IntPtr stateData)
    {
        try
        {
            if (stateData == IntPtr.Zero)
                return null;
            var provider = Native.WTHelperProvDataFromStateData(stateData);
            if (provider == IntPtr.Zero)
                return null;
            var sgnr = Native.WTHelperGetProvSignerFromChain(provider, 0, false, 0);
            if (sgnr == IntPtr.Zero)
                return null;
            // CRYPT_PROVIDER_SGNR: cbStruct(4) sftVerifyAsOf(FILETIME, 8) csCertChain(4) pasCertChain(pointer at 16).
            var count = Marshal.ReadInt32(sgnr, 12);
            var chain = Marshal.ReadIntPtr(sgnr, 16);
            if (count <= 0 || chain == IntPtr.Zero)
                return null;
            // CRYPT_PROVIDER_CERT: cbStruct(4, padded to pointer size) then pCert.
            var certContext = Marshal.ReadIntPtr(chain, IntPtr.Size);
            if (certContext == IntPtr.Zero)
                return null;
            using var cert = new System.Security.Cryptography.X509Certificates.X509Certificate2(certContext); // duplicates the context
            return new SignerInfo(cert.Subject, cert.Issuer, cert.Thumbprint ?? "", cert.NotBefore.ToUniversalTime(), cert.NotAfter.ToUniversalTime());
        }
        catch
        {
            return null; // display-only; the verdict stands
        }
    }

    private static class Native
    {
        public const uint WtdUiNone = 2;
        public const uint WtdRevokeNone = 0;
        public const uint WtdChoiceFile = 1;
        public const uint WtdChoiceCatalog = 2;
        public const uint WtdStateActionVerify = 1;
        public const uint WtdStateActionClose = 2;
        public const uint WtdRevocationCheckNone = 0x10;
        public const uint WtdCacheOnlyUrlRetrieval = 0x1000;

        public static readonly Guid WintrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        [StructLayout(LayoutKind.Sequential)]
        public struct WintrustFileInfo
        {
            public uint cbStruct;
            public IntPtr pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct WintrustCatalogInfo
        {
            public uint cbStruct;
            public uint dwCatalogVersion;
            public IntPtr pcwszCatalogFilePath;
            public IntPtr pcwszMemberTag;
            public IntPtr pcwszMemberFilePath;
            public IntPtr hMemberFile;
            public IntPtr pbCalculatedFileHash;
            public uint cbCalculatedFileHash;
            public IntPtr pcCatalogContext;
            public IntPtr hCatAdmin;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct WintrustData
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pUnion;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct CatalogInfo
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string wszCatalogFile;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct SecurityAttributes
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public int bInheritHandle;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CreateDirectoryW(string lpPathName, ref SecurityAttributes lpSecurityAttributes);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        public static extern IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        public static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr pProvData, uint idxSigner,
            [MarshalAs(UnmanagedType.Bool)] bool fCounterSigner, uint idxCounterSigner);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        public static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WintrustData pWVTData);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem, string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, SafeFileHandle hFile, ref uint pcbHash, byte[]? pbHash, uint dwFlags);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        public static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, ref IntPtr phPrevCatInfo);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CatalogInfo psCatInfo, uint dwFlags);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);
    }
}
