using System.Net;
using System.Net.Http.Headers;

namespace NineSTriage.Engine.Submission;

/// <summary>
/// Sends the result package to Central with a submission token (deployment packages use one
/// token for many hosts). The package stays on disk whatever happens, so a host that cannot
/// reach Central still leaves its result for a share or a manual upload.
/// </summary>
internal static class PackageSubmitter
{
    private const string UserAgent = "VERIS-Triage-Windows/1.0"; // a bare client signature is blocked by some edge WAFs
    private const int MaxAttempts = 3;

    public static async Task<(bool Ok, string Detail)> SubmitAsync(
        string url, string token, string packagePath, CancellationToken cancellationToken = default)
    {
        var detail = "not attempted";
        for (var attempt = 1; attempt <= MaxAttempts; attempt++)
        {
            var (ok, retryable, message) = await TrySubmitOnceAsync(url, token, packagePath, cancellationToken).ConfigureAwait(false);
            if (ok)
                return (true, message);
            detail = message;
            // Connection trouble and 5xx may pass; a refusal (bad token, limit reached, expired) will not.
            if (!retryable || attempt == MaxAttempts)
                break;
            var delay = TimeSpan.FromSeconds(2 * attempt) + TimeSpan.FromMilliseconds(Random.Shared.Next(0, 1500));
            await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
        }
        return (false, detail);
    }

    private static async Task<(bool Ok, bool Retryable, string Detail)> TrySubmitOnceAsync(
        string url, string token, string packagePath, CancellationToken cancellationToken)
    {
        try
        {
            using var client = new HttpClient { Timeout = TimeSpan.FromMinutes(5) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);
            client.DefaultRequestHeaders.Accept.ParseAdd("application/json");
            using var form = new MultipartFormDataContent();
            form.Add(new StringContent(token), "submission_token");
            form.Add(new StringContent(string.Empty), "request_id");
            await using var file = File.OpenRead(packagePath);
            using var content = new StreamContent(file);
            content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            form.Add(content, "package", Path.GetFileName(packagePath));

            using var response = await client.PostAsync(url, form, cancellationToken).ConfigureAwait(false);
            if (response.IsSuccessStatusCode)
                return (true, false, "HTTP " + (int)response.StatusCode);

            var body = await ReadBodyAsync(response).ConfigureAwait(false);
            var retryable = (int)response.StatusCode >= 500 || response.StatusCode == HttpStatusCode.RequestTimeout;
            return (false, retryable, "HTTP " + (int)response.StatusCode + (body.Length > 0 ? ": " + body : ""));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return (false, false, "cancelled");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
        {
            return (false, true, ex.Message);
        }
    }

    private static async Task<string> ReadBodyAsync(HttpResponseMessage response)
    {
        try
        {
            var text = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
            return text.Length > 300 ? text.Substring(0, 300) + "..." : text;
        }
        catch (Exception)
        {
            return string.Empty;
        }
    }
}
