using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;

namespace NineSTriage.Engine.Probes;

/// <summary>Observable process enrichment for Central correlation (no scanner-side scoring).</summary>
internal static class ProcessEnrichment
{
    internal sealed class Enrichment
    {
        public string ProcessFamily { get; init; } = "unknown";
        public string? Publisher { get; init; }
        public bool? Signed { get; init; }
        public SignatureDetails? Signature { get; init; }
        public bool JitExpected { get; init; }
    }

    internal sealed class SignatureDetails
    {
        /// <summary>Null when it could not be determined (indeterminate verification, remote path).</summary>
        public bool? SignaturePresent { get; init; }
        /// <summary>WinVerifyTrust succeeded (embedded or catalog). This is what evidence "signed" reports; null = not checked.</summary>
        public bool? Valid { get; init; }
        public string Kind { get; init; } = "none";
        public string Status { get; init; } = "unknown";
        public string? Subject { get; init; }
        public string? Issuer { get; init; }
        public string? Thumbprint { get; init; }
        public string? NotBeforeUtc { get; init; }
        public string? NotAfterUtc { get; init; }
    }

    internal static Enrichment Build(string? processName, string? imagePath)
    {
        var name = (processName ?? "").Trim();
        var path = (imagePath ?? "").Trim();
        var family = ClassifyProcessFamily(name, path);
        var publisher = GetPublisher(path);
        var signature = GetSignatureDetails(path);
        return new Enrichment
        {
            ProcessFamily = family,
            Publisher = publisher,
            Signed = signature?.Valid,
            Signature = signature,
            JitExpected = IsJitExpectedFamily(family),
        };
    }

    internal static Dictionary<string, object?> ToDetailsDictionary(Enrichment enrichment)
    {
        var details = new Dictionary<string, object?>
        {
            ["process_family"] = enrichment.ProcessFamily,
            ["jit_expected"] = enrichment.JitExpected,
        };
        if (!string.IsNullOrWhiteSpace(enrichment.Publisher))
            details["publisher"] = enrichment.Publisher;
        if (enrichment.Signed.HasValue)
            details["signed"] = enrichment.Signed.Value;
        if (enrichment.Signature is { } signature)
            details["signature"] = ToDetailsDictionary(signature);
        return details;
    }

    internal static Dictionary<string, object?> ToDetailsDictionary(SignatureDetails signature)
    {
        var details = new Dictionary<string, object?>
        {
            ["signature_present"] = signature.SignaturePresent,
            ["signature_valid"] = signature.Valid,
            ["signature_kind"] = signature.Kind,
            ["signature_status"] = signature.Status,
        };
        if (!string.IsNullOrWhiteSpace(signature.Subject))
            details["subject"] = signature.Subject;
        if (!string.IsNullOrWhiteSpace(signature.Issuer))
            details["issuer"] = signature.Issuer;
        if (!string.IsNullOrWhiteSpace(signature.Thumbprint))
            details["thumbprint"] = signature.Thumbprint;
        if (!string.IsNullOrWhiteSpace(signature.NotBeforeUtc))
            details["not_before_utc"] = signature.NotBeforeUtc;
        if (!string.IsNullOrWhiteSpace(signature.NotAfterUtc))
            details["not_after_utc"] = signature.NotAfterUtc;
        return details;
    }

    internal static void AddFileSignatureDetails(Dictionary<string, object?> details, string? path)
    {
        var signature = GetSignatureDetails(path);
        if (signature is null)
            return;
        if (signature.Valid.HasValue)
            details["signed"] = signature.Valid.Value; // absent, not false, when the file could not be checked
        details["signature_status"] = signature.Status;
        details["signature"] = ToDetailsDictionary(signature);
    }

    internal static Dictionary<string, object?> BuildIdentityDetails(string? imagePath)
    {
        var details = new Dictionary<string, object?>();
        var normalizedPath = NormalizeImagePath(imagePath);
        if (!string.IsNullOrWhiteSpace(normalizedPath))
            details["normalized_image_path"] = normalizedPath;

        var hash = TryComputeSha256(imagePath);
        if (!string.IsNullOrWhiteSpace(hash))
            details["image_sha256"] = hash;

        try
        {
            WithLocalFile(imagePath, (file, key) =>
            {
                details["file_created_utc"] = File.GetCreationTimeUtc(file).ToString("yyyy-MM-ddTHH:mm:ssZ");
                details["file_modified_utc"] = File.GetLastWriteTimeUtc(file).ToString("yyyy-MM-ddTHH:mm:ssZ");
                details["file_size_bytes"] = key.Size;
                return true;
            });
        }
        catch
        {
            // Identity enrichment is best-effort evidence only.
        }

        return details;
    }

    internal static string? NormalizeImagePath(string? imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath))
            return null;
        var value = Environment.ExpandEnvironmentVariables(imagePath.Trim().Trim('"'))
            .Replace('/', '\\')
            .Trim();
        while (value.Contains(@"\\", StringComparison.Ordinal))
            value = value.Replace(@"\\", @"\", StringComparison.Ordinal);
        return ProcessCollector.TruncateForEvidence(value.ToLowerInvariant(), 260);
    }

    private static readonly Dictionary<string, string> FamilyByImageName = new(StringComparer.OrdinalIgnoreCase)
    {
        ["msedge"] = "browser", ["chrome"] = "browser", ["firefox"] = "browser", ["brave"] = "browser",
        ["opera"] = "browser", ["iexplore"] = "browser", ["msedgewebview2"] = "browser",
        ["electron"] = "electron", ["code"] = "electron", ["cursor"] = "electron", ["slack"] = "electron",
        ["discord"] = "electron", ["teams"] = "electron", ["ms-teams"] = "electron", ["postman"] = "electron", ["figma"] = "electron",
        ["vmware"] = "vmware", ["vmware-vmx"] = "vmware", ["vmware-authd"] = "vmware", ["vmnat"] = "vmware",
        ["vmwaretray"] = "vmware", ["vmwareuser"] = "vmware", ["vmware-tray"] = "vmware",
        ["virtualbox"] = "virtualization", ["virtualboxvm"] = "virtualization", ["vboxsvc"] = "virtualization", ["vboxheadless"] = "virtualization",
        ["powershell"] = "script_host", ["pwsh"] = "script_host", ["wscript"] = "script_host", ["cscript"] = "script_host", ["mshta"] = "script_host",
    };

    /// <summary>
    /// Family from the executable's own file name only. The command line is attacker-controlled (any argument
    /// containing "chrome" used to yield jit_expected=true, which Central uses to down-weight RWX memory),
    /// and substring matching mislabelled names such as "operator" or "teamsupdater".
    /// </summary>
    internal static string ClassifyProcessFamily(string name, string path)
    {
        var image = !string.IsNullOrWhiteSpace(path) ? Path.GetFileName(path.Trim().Trim('"')) : name;
        var stem = Path.GetFileNameWithoutExtension(image ?? "");
        if (string.IsNullOrEmpty(stem))
            stem = (name ?? "").Trim();
        return FamilyByImageName.TryGetValue(stem, out var family) ? family : "unknown";
    }

    internal static bool IsJitExpectedFamily(string family) =>
        family is "browser" or "electron" or "vmware" or "virtualization";

    /// <summary>
    /// Per-run caches keyed by the identity of a pinned file: the same image is enriched for the process itself, as
    /// parent/grandparent of others, for every network row and for services. A replaced file gets a fresh entry.
    /// </summary>
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<LocalFile.FileKey, string?> PublisherCache = new();
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<LocalFile.FileKey, string?> HashCache = new();

    /// <summary>
    /// Runs <paramref name="body"/> on a handle opened through <see cref="LocalFile"/>: the path is classified first
    /// (remote paths are reported, never opened) and every read then uses the handle, never the name again.
    /// </summary>
    private static T? WithLocalFile<T>(string? path, Func<Microsoft.Win32.SafeHandles.SafeFileHandle, LocalFile.FileKey, T?> body)
    {
        if (string.IsNullOrWhiteSpace(path) || LocalPath.IsRemote(path))
            return default;
        if (LocalFile.OpenRead(path, out var file) != LocalFile.OpenStatus.Opened || file == null)
            return default;
        using (file)
        {
            return LocalFile.TryGetKey(file, out var key) ? body(file, key) : default;
        }
    }

    /// <remarks>Cached only for files pinned for the run (<see cref="LocalFile.TryPin"/>): their content cannot change.</remarks>
    internal static string? GetPublisher(string? path) =>
        WithLocalFile(path, (file, key) =>
        {
            string? Read()
            {
                LocalFile.Rewind(file);
                return ProcessCollector.TruncateForEvidence(VersionResource.ReadCompanyName(file), 80);
            }
            return LocalFile.TryPin(file, key) ? LocalFile.GetOrAddIfStable(PublisherCache, key, file, key, Read) : Read();
        });

    /// <summary>
    /// Verified Authenticode state (embedded or catalog) plus signer certificate fields for display.
    /// <c>Valid</c> is what "signed" means in evidence: a present but broken signature is not signed.
    /// The certificate comes from the same verification (no second open of the file or catalog by name).
    /// </summary>
    internal static SignatureDetails? GetSignatureDetails(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return null;
        if (LocalPath.IsRemote(path))
            return new SignatureDetails { Status = "remote_path_not_checked" }; // see LocalPath; signed stays unknown
        try
        {
            var verdict = AuthenticodeVerifier.Verify(path);
            if (verdict.Status == "file_not_found")
                return null;
            var signer = verdict.SignaturePresent == true ? verdict.Signer : null;
            return new SignatureDetails
            {
                SignaturePresent = verdict.SignaturePresent,
                Valid = verdict.Valid,
                Kind = verdict.Kind switch
                {
                    AuthenticodeVerifier.Kind.Embedded => "embedded",
                    AuthenticodeVerifier.Kind.Catalog => "catalog",
                    _ => "none",
                },
                Status = verdict.Status,
                Subject = ProcessCollector.TruncateForEvidence(signer?.Subject, 240),
                Issuer = ProcessCollector.TruncateForEvidence(signer?.Issuer, 240),
                Thumbprint = ProcessCollector.TruncateForEvidence(signer?.Thumbprint.Replace(" ", "").ToLowerInvariant(), 80),
                NotBeforeUtc = signer?.NotBeforeUtc.ToString("yyyy-MM-ddTHH:mm:ssZ"),
                NotAfterUtc = signer?.NotAfterUtc.ToString("yyyy-MM-ddTHH:mm:ssZ"),
            };
        }
        catch
        {
            return new SignatureDetails { Status = "signature_read_error" };
        }
    }

    private const long MaxHashBytes = 50 * 1024 * 1024;

    /// <remarks>Cached only for files pinned for the run (<see cref="LocalFile.TryPin"/>): their content cannot change.</remarks>
    internal static string? TryComputeSha256(string? path) =>
        WithLocalFile(path, (file, key) => LocalFile.TryPin(file, key)
            ? LocalFile.GetOrAddIfStable(HashCache, key, file, key, () => LocalFile.ContentSha256(file, MaxHashBytes))
            : LocalFile.ContentSha256(file, MaxHashBytes));

}
