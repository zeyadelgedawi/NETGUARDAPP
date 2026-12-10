namespace NetGuard.Web.Services;

/// <summary>One CVE, with the NVD description the model reads and the NVD CVSS score.</summary>
public sealed class CveRecord
{
    public string Cve { get; init; } = "";

    public string Service { get; init; } = "";

    public string Version { get; init; } = "";

    public double Cvss { get; init; }

    /// <summary>NVD base severity, upper case: LOW / MEDIUM / HIGH / CRITICAL.</summary>
    public string Severity { get; init; } = "";

    public string Description { get; init; } = "";

    /// <summary>"nvd" or "catalog".</summary>
    public string Source { get; init; } = "";
}

/// <summary>Finds CVEs for a detected service and version.</summary>
public interface ICveSource
{
    /// <summary>
    /// CVEs for a service version. <paramref name="allowNetwork"/> is false once the per-scan
    /// NVD budget is spent, in which case only the cache and the local catalogue are used.
    /// </summary>
    Task<IReadOnlyList<CveRecord>> FindAsync(
        string service,
        string version,
        string? cpeVendor,
        string? cpeProduct,
        bool allowNetwork,
        CancellationToken cancellationToken);
}
