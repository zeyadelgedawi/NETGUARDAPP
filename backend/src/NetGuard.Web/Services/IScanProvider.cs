namespace NetGuard.Web.Services;

public sealed class OpenPort
{
    public int Port { get; init; }

    public string Protocol { get; init; } = "tcp";

    public string Service { get; init; } = "";

    public string Version { get; init; } = "";

    public string State { get; init; } = "open";

    public string? CpeVendor { get; init; }

    public string? CpeProduct { get; init; }
}

public sealed class ScannedHost
{
    public string Ip { get; init; } = "";

    public string HostName { get; init; } = "";

    public string OperatingSystem { get; init; } = "";

    public IReadOnlyList<OpenPort> Ports { get; init; } = Array.Empty<OpenPort>();
}

public sealed class ScanResult
{
    public string Target { get; init; } = "";

    public IReadOnlyList<ScannedHost> Hosts { get; init; } = Array.Empty<ScannedHost>();

    /// <summary>Anything the provider wants the report to say, e.g. a truncated range.</summary>
    public IReadOnlyList<string> Notes { get; init; } = Array.Empty<string>();
}

/// <summary>
/// Host and service discovery. The only implementation today is the simulated scanner that
/// reads the seeded catalogue; a real Nmap-style scanner drops in here without touching the
/// rest of the pipeline.
/// </summary>
public interface IScanProvider
{
    string Name { get; }

    bool Simulated { get; }

    Task<ScanResult> ScanAsync(string target, CancellationToken cancellationToken);
}
