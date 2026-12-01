namespace NineSTriage.Engine.Probes;

public enum CollectStatus { Ok, Partial, Fail }

public sealed class CollectResult
{
    public CollectStatus Status { get; init; }
    public string? Message { get; init; }
    public string? FailureReasonClass { get; init; }

    public static CollectResult Ok() => new() { Status = CollectStatus.Ok };
    public static CollectResult Partial(string? message = null) => new() { Status = CollectStatus.Partial, Message = message };
    public static CollectResult Fail(string? message, string? reasonClass = "unknown") => new() { Status = CollectStatus.Fail, Message = message, FailureReasonClass = reasonClass };

    /// <summary>Partial result whose reason class is stated rather than re-derived from the message text.</summary>
    public static CollectResult PartialWithClass(string? message, string reasonClass) =>
        new() { Status = CollectStatus.Partial, Message = message, FailureReasonClass = reasonClass };

    /// <summary>Schema enum: access_denied | api_not_supported | timeout | intentionally_skipped | unknown.</summary>
    public static string ClassifyMessage(string? message)
    {
        if (string.IsNullOrWhiteSpace(message))
            return "unknown";
        if (message.Contains("time_budget", StringComparison.Ordinal))
            return "timeout";
        if (message.Contains("access_denied", StringComparison.Ordinal) || message.Contains("unreadable", StringComparison.Ordinal))
            return "access_denied";
        if (message.Contains("_cap", StringComparison.Ordinal))
            return "intentionally_skipped";
        return "unknown";
    }

    /// <summary>Most informative class first: a denial explains missing evidence better than a timeout.</summary>
    public static int Severity(string? reasonClass) => reasonClass switch
    {
        "access_denied" => 4,
        "timeout" => 3,
        "api_not_supported" => 2,
        "intentionally_skipped" => 1,
        _ => 0,
    };
}
