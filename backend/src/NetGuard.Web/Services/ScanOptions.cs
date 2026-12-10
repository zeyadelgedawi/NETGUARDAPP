namespace NetGuard.Web.Services;

/// <summary>The "Scan" section of appsettings.json.</summary>
public sealed class ScanOptions
{
    /// <summary>"Real" runs the TCP connect scan, "Simulated" uses the seeded catalogue.</summary>
    public string Mode { get; set; } = "Real";

    public int ConnectTimeoutMs { get; set; } = 700;

    public int MaxConcurrency { get; set; } = 128;

    public int MaxHosts { get; set; } = 254;

    public int BudgetSeconds { get; set; } = 60;

    public int BannerTimeoutMs { get; set; } = 900;

    /// <summary>Ports probed on every host. Defaults to <see cref="DefaultPorts"/> when empty.</summary>
    public List<int> Ports { get; set; } = new();

    public bool IsSimulated => string.Equals(Mode, "Simulated", StringComparison.OrdinalIgnoreCase);

    public IReadOnlyList<int> EffectivePorts => Ports.Count > 0 ? Ports : DefaultPorts;

    public static readonly IReadOnlyList<int> DefaultPorts = new[]
    {
        21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995,
        3306, 3389, 5432, 6379, 8000, 8080, 8443, 8888, 9200, 11211, 27017
    };
}
