using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace NineSTriage.Engine.License;

/// <summary>VERIS-TOKEN-1: parse and Ed25519 verify. Spec: docs/LICENSE_AND_AUTH_SPEC.md §5. No path in evidence.</summary>
public static class SignedLicenseProvider
{
    /// <summary>Try to parse and verify VERIS-TOKEN-1 file. Returns request id, expiry, expired flag, observation_window_sec, and collection_profile; or null if invalid.</summary>
    public static (string RequestId, string? ExpiryUtc, bool IsExpired, int ObservationWindowSec, string CollectionProfile, byte[]? ManifestHmacKey)? TryParseSignedLicense(string filePath)
    {
        if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return null;
        string[] lines;
        try
        {
            lines = File.ReadAllLines(filePath);
        }
        catch { return null; }

        if (lines.Length < 3) return null;
        if (lines[0].Trim() != "VERIS-TOKEN-1") return null;
        if (!lines[1].StartsWith("payload=", StringComparison.Ordinal)) return null;
        if (!lines[2].StartsWith("sig=", StringComparison.Ordinal)) return null;

        var payloadB64 = lines[1].AsSpan().Slice(8).Trim().ToString();
        var sigB64 = lines[2].AsSpan().Slice(4).Trim().ToString();
        var payload = Base64UrlDecode(payloadB64);
        var sig = Base64UrlDecode(sigB64);
        if (payload == null || payload.Length == 0 || sig == null || sig.Length != 64) return null;

        // No key means no licence: there is deliberately no built-in fallback key.
        var publicKey = GetLicensePublicKey();
        if (publicKey is null || !Ed25519Verify(publicKey, payload, sig)) return null;

        string json = Encoding.UTF8.GetString(payload);
        string? requestId = null;
        string? expiryUtc = null;
        string? tokenHash = null;
        string? format = null;
        string? collectionProfile = null;
        int observationWindowSec = 0;
        string? manifestKeyHex = null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.TryGetProperty("format", out var f)) format = f.GetString();
            if (root.TryGetProperty("request_id", out var r)) requestId = r.GetString();
            if (root.TryGetProperty("expiry_utc", out var e)) expiryUtc = e.GetString();
            if (string.IsNullOrEmpty(expiryUtc) && root.TryGetProperty("expires_at", out var e2))
                expiryUtc = e2.GetString();
            if (root.TryGetProperty("token_hash", out var h)) tokenHash = h.GetString();
            if (root.TryGetProperty("observation_window_sec", out var o)) observationWindowSec = o.GetInt32();
            if (root.TryGetProperty("collection_profile", out var cp)) collectionProfile = cp.GetString();
            if (root.TryGetProperty("manifest_hmac_key", out var mk)) manifestKeyHex = mk.GetString();
        }
        catch { return null; }

        if (!string.Equals(format, "VERIS-TOKEN-1", StringComparison.Ordinal)) return null;
        if (string.IsNullOrWhiteSpace(requestId) || string.IsNullOrWhiteSpace(tokenHash) || observationWindowSec < 0) return null;

        // Fail closed: a signed token without a parseable expiry is rejected rather than treated as non-expiring.
        // DateTimeOffset keeps explicit offsets exact; a value without an offset is taken as UTC.
        if (string.IsNullOrWhiteSpace(expiryUtc) ||
            !DateTimeOffset.TryParse(expiryUtc, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal, out var expiry))
            return null;
        bool isExpired = DateTimeOffset.UtcNow >= expiry;

        var normalizedProfile = (collectionProfile ?? "fast").Trim().ToLowerInvariant();
        if (normalizedProfile != "fast" && normalizedProfile != "observe" && normalizedProfile != "escalated")
            normalizedProfile = "fast";

        // Per-request manifest HMAC key (inside the signed payload). Present but malformed = token rejected.
        byte[]? manifestKey = null;
        if (manifestKeyHex != null)
        {
            manifestKey = ParsePublicKeyHex(manifestKeyHex); // 64 hex chars -> 32 bytes, same format as the key parser
            if (manifestKey is null) return null;
        }

        return (requestId.Trim(), expiryUtc, isExpired, observationWindowSec, normalizedProfile, manifestKey);
    }

    /// <summary>File next to the executable that carries the licence public key in a standalone (offline) deployment package.</summary>
    public const string PublicKeyFileName = "veris_public_key.hex";

    /// <summary>
    /// The licence public key. VERIS_PUBLIC_KEY_HEX (set by the Central launcher) wins; otherwise the
    /// key file shipped beside the executable in an offline deployment package. Null when neither is
    /// present or the key is malformed, so an unconfigured scanner verifies nothing.
    /// </summary>
    private static byte[]? GetLicensePublicKey()
    {
        var hex = Environment.GetEnvironmentVariable("VERIS_PUBLIC_KEY_HEX");
        if (string.IsNullOrEmpty(hex))
            hex = ReadPublicKeyFile();
        return ParsePublicKeyHex(hex?.Trim());
    }

    /// <summary>64 hex characters to 32 bytes, or null (also used for the per-request manifest key).</summary>
    internal static byte[]? ParsePublicKeyHex(string? hex)
    {
        if (string.IsNullOrEmpty(hex) || hex.Length != 64) return null;
        var key = new byte[32];
        for (int i = 0; i < 32; i++)
        {
            int hi = HexNibble(hex[i * 2]);
            int lo = HexNibble(hex[i * 2 + 1]);
            if (hi < 0 || lo < 0) return null;
            key[i] = (byte)((hi << 4) | lo);
        }
        return key;
    }

    private static string? ReadPublicKeyFile()
    {
        try
        {
            var path = Path.Combine(AppContext.BaseDirectory, PublicKeyFileName);
            if (!File.Exists(path)) return null;
            return File.ReadAllText(path).Trim();
        }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
    }

    private static int HexNibble(char c)
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    }

    private static byte[]? Base64UrlDecode(string encoded)
    {
        if (string.IsNullOrEmpty(encoded)) return null;
        var b64 = encoded.Replace('-', '+').Replace('_', '/');
        int pad = b64.Length % 4;
        if (pad > 0) b64 += new string('=', 4 - pad);
        try
        {
            return Convert.FromBase64String(b64);
        }
        catch
        {
            return null;
        }
    }

    private static bool Ed25519Verify(byte[] publicKey, byte[] message, byte[] signature)
    {
        if (publicKey.Length != 32 || signature.Length != 64) return false;
        try
        {
            var keyParam = new Ed25519PublicKeyParameters(publicKey);
            var signer = new Ed25519Signer();
            signer.Init(false, keyParam);
            signer.BlockUpdate(message, 0, message.Length);
            return signer.VerifySignature(signature);
        }
        catch
        {
            return false;
        }
    }

}
