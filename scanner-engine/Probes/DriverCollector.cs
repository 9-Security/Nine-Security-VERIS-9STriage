using System.Diagnostics;
using Microsoft.Win32;
using NineSTriage.Engine.Evidence;

namespace NineSTriage.Engine.Probes;

public sealed class DriverCollector : ICollector
{
    public string Name => "driver";

    private const int MaxDriverRows = 1024;
    private const int MaxMiniFilterRows = 128;

    public CollectResult Collect(IEvidenceSink sink, long remainingMs = -1, CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
            return CollectResult.Fail("Driver collector is Windows-only.", "api_not_supported");

        var deadline = CollectorDeadline.Start(remainingMs);
        var reasons = new List<string>();
        try
        {
            if (CollectDriverInventory(sink, deadline, cancellationToken) is { } r1) reasons.Add(r1);
            if (CollectMiniFilterInventory(sink, deadline, cancellationToken) is { } r2) reasons.Add(r2);
            return reasons.Count > 0 ? CollectResult.Partial(string.Join(",", reasons.Distinct())) : CollectResult.Ok();
        }
        catch (OperationCanceledException)
        {
            throw; // hard cancel: let ScanRunner record the timeout
        }
        catch (Exception ex)
        {
            return CollectResult.Fail(ex.Message, "unknown");
        }
    }

    /// <returns>Null when complete, otherwise the partial reason. The inventory gathered so far is always emitted.</returns>
    private static string? CollectDriverInventory(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken cancellationToken)
    {
        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", false);
            if (services == null)
                return "driver_registry_unreadable";

            string? reason = null;
            var drivers = new List<Dictionary<string, object?>>();
            foreach (var subKeyName in services.GetSubKeyNames())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (deadline.IsNear())
                {
                    reason = "time_budget"; // per-row signature verification is the costly part
                    break;
                }
                using var service = services.OpenSubKey(subKeyName, false);
                if (service == null)
                    continue;

                var typeValue = ProcessCollector.ToInt(service.GetValue("Type"));
                if (!typeValue.HasValue || (typeValue.Value & 0xB) == 0)
                    continue;

                var row = new Dictionary<string, object?>
                {
                    ["service_name"] = ProcessCollector.TruncateForEvidence(subKeyName, 80) ?? "unknown"
                };
                var displayName = ProcessCollector.TruncateForEvidence(service.GetValue("DisplayName")?.ToString(), 120);
                if (!string.IsNullOrWhiteSpace(displayName))
                    row["display_name"] = displayName;
                var rawImagePath = service.GetValue("ImagePath")?.ToString();
                var imagePath = ProcessCollector.TruncateForEvidence(rawImagePath, 180);
                if (!string.IsNullOrWhiteSpace(imagePath))
                    row["image_path"] = imagePath;
                row["start_type"] = StartTypeToString(ProcessCollector.ToInt(service.GetValue("Start")));
                row["service_type"] = DriverTypeToString(typeValue.Value);
                var group = ProcessCollector.TruncateForEvidence(service.GetValue("Group")?.ToString(), 80);
                if (!string.IsNullOrWhiteSpace(group))
                    row["group"] = group;
                var errorControl = ErrorControlToString(ProcessCollector.ToInt(service.GetValue("ErrorControl")));
                if (!string.IsNullOrWhiteSpace(errorControl))
                    row["error_control"] = errorControl;
                if (!string.IsNullOrWhiteSpace(rawImagePath))
                {
                    // Driver ImagePath is often \SystemRoot\... or System32\drivers\x.sys: resolve before opening.
                    var resolved = ImagePathResolver.ResolveSinglePath(rawImagePath);
                    if (!string.IsNullOrWhiteSpace(resolved.ExecutablePath))
                        row["resolved_image_path"] = ProcessCollector.TruncateForEvidence(resolved.ExecutablePath, 180);
                    row["image_path_exists"] = resolved.Exists;
                    if (resolved.Remote)
                        row["image_path_remote"] = true;
                    if (resolved.Exists)
                    {
                        row["signer"] = GetSigner(resolved.ExecutablePath);
                        ProcessEnrichment.AddFileSignatureDetails(row, resolved.ExecutablePath);
                    }
                }

                drivers.Add(row);
                if (drivers.Count >= MaxDriverRows)
                {
                    reason = "driver_inventory_cap";
                    break;
                }
            }

            var details = new Dictionary<string, object?>
            {
                ["count"] = drivers.Count,
                ["drivers"] = drivers,
                ["truncated"] = reason != null
            };
            if (reason != null)
                details["truncation_reason"] = reason;
            sink.AddEvidence(
                "driver-inventory-1",
                "persistence",
                "driver_inventory",
                null,
                "kernel_drivers",
                null,
                "driver_inventory",
                details,
                1.0,
                "low",
                "Kernel driver inventory observed.",
                null);
            return reason;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return "driver_inventory_failed";
        }
    }

    private static string? CollectMiniFilterInventory(IEvidenceSink sink, CollectorDeadline deadline, CancellationToken cancellationToken)
    {
        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", false);
            if (services == null)
                return "driver_registry_unreadable";
            string? reason = null;

            var filters = new List<Dictionary<string, object?>>();
            foreach (var subKeyName in services.GetSubKeyNames())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (deadline.IsNear())
                {
                    reason = "time_budget";
                    break;
                }
                using var service = services.OpenSubKey(subKeyName, false);
                if (service == null)
                    continue;
                using var instances = service.OpenSubKey("Instances", false);
                if (instances == null)
                    continue;

                var defaultInstance = instances.GetValue("DefaultInstance")?.ToString();
                foreach (var instanceName in instances.GetSubKeyNames())
                {
                    using var instance = instances.OpenSubKey(instanceName, false);
                    if (instance == null)
                        continue;

                    var altitude = ProcessCollector.TruncateForEvidence(instance.GetValue("Altitude")?.ToString(), 40);
                    var flags = ProcessCollector.ToInt(instance.GetValue("Flags"));
                    var row = new Dictionary<string, object?>
                    {
                        ["name"] = ProcessCollector.TruncateForEvidence(subKeyName, 80) ?? "unknown",
                        ["instance"] = ProcessCollector.TruncateForEvidence(instanceName, 80) ?? "unknown"
                    };
                    if (!string.IsNullOrWhiteSpace(altitude))
                        row["altitude"] = altitude;
                    if (flags.HasValue)
                        row["flags"] = flags.Value;
                    if (!string.IsNullOrWhiteSpace(defaultInstance))
                        row["is_default_instance"] = string.Equals(instanceName, defaultInstance, StringComparison.OrdinalIgnoreCase);
                    var imagePath = ProcessCollector.TruncateForEvidence(service.GetValue("ImagePath")?.ToString(), 180);
                    if (!string.IsNullOrWhiteSpace(imagePath))
                        row["image_path"] = imagePath;
                    var group = ProcessCollector.TruncateForEvidence(service.GetValue("Group")?.ToString(), 80);
                    if (!string.IsNullOrWhiteSpace(group))
                        row["group"] = group;
                    filters.Add(row);
                    if (filters.Count >= MaxMiniFilterRows)
                        break;
                }

                if (filters.Count >= MaxMiniFilterRows)
                    break;
            }

            var details = new Dictionary<string, object?>
            {
                ["count"] = filters.Count,
                ["filters"] = filters,
                ["truncated"] = reason != null || filters.Count >= MaxMiniFilterRows,
                ["source"] = "services_instances_registry"
            };
            sink.AddEvidence(
                "mini-filter-inventory-1",
                "persistence",
                "mini_filter_inventory",
                null,
                "mini_filters",
                null,
                "mini_filter_inventory",
                details,
                1.0,
                "low",
                "Mini-filter inventory observed.",
                null);
            return reason ?? (filters.Count >= MaxMiniFilterRows ? "mini_filter_inventory_cap" : null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return "mini_filter_inventory_failed";
        }
    }

    private static string StartTypeToString(int? startType)
    {
        return startType switch
        {
            0 => "boot",
            1 => "system",
            2 => "auto",
            3 => "demand",
            4 => "disabled",
            _ => "unknown"
        };
    }

    private static string DriverTypeToString(int typeValue)
    {
        return (typeValue & 0x2) != 0 ? "file_system_driver"
            : (typeValue & 0x1) != 0 ? "kernel_driver"
            : "driver";
    }

    private static string? ErrorControlToString(int? errorControl)
    {
        return errorControl switch
        {
            0 => "ignore",
            1 => "normal",
            2 => "severe",
            3 => "critical",
            _ => null
        };
    }

    /// <summary>Version-info CompanyName (shared, cached lookup).</summary>
    private static string? GetSigner(string? path) => ProcessEnrichment.GetPublisher(path);
}
