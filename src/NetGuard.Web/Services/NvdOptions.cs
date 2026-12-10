namespace NetGuard.Web.Services;

/// <summary>The "Nvd" section of appsettings.json.</summary>
public sealed class NvdOptions
{
    public bool Enabled { get; set; } = true;

    public string BaseUrl { get; set; } = "https://services.nvd.nist.gov/rest/json/cves/2.0";

    /// <summary>Optional NVD API key. Without one NVD allows 5 requests per 30 seconds.</summary>
    public string? ApiKey { get; set; }

    public int ResultsPerPage { get; set; } = 20;

    /// <summary>Upper bound on NVD lookups for a single scan, so one scan cannot stall for minutes.</summary>
    public int MaxQueriesPerScan { get; set; } = 5;

    public int TimeoutSeconds { get; set; } = 10;

    public bool HasApiKey => !string.IsNullOrWhiteSpace(ApiKey);
}
