namespace NetGuard.Web.Models;

/// <summary>
/// Exactly what js/results.js reads: hosts, services, risk, scanTime, ports, type, mlLabel,
/// mlConf, vulns[{cve, service, version, cvss, sev, ml, conf}], recs[]. Serialized as camelCase.
/// </summary>
public sealed class ScanResponse
{
    public int ScanId { get; set; }

    public int Hosts { get; set; }

    public int Services { get; set; }

    public string Risk { get; set; } = "Low";

    public string ScanTime { get; set; } = "0.0 sec";

    /// <summary>Port range as the page prints it.</summary>
    public string Ports { get; set; } = "";

    public string Type { get; set; } = "";

    /// <summary>LOW / MEDIUM / HIGH / CRITICAL, the model's verdict on the worst finding.</summary>
    public string MlLabel { get; set; } = "";

    /// <summary>Confidence in percent, because the page appends a % sign.</summary>
    public double MlConf { get; set; }

    public List<VulnerabilityFinding> Vulns { get; set; } = new();

    public List<string> Recs { get; set; } = new();

    public ScanMeta Meta { get; set; } = new();
}

public sealed class VulnerabilityFinding
{
    public string Cve { get; set; } = "";

    public string Service { get; set; } = "";

    public string Version { get; set; } = "";

    public double Cvss { get; set; }

    /// <summary>NVD base severity, title case: Critical / High / Medium / Low.</summary>
    public string Sev { get; set; } = "";

    /// <summary>The model's label for the description, upper case.</summary>
    public string Ml { get; set; } = "";

    public double Conf { get; set; }

    public string Host { get; set; } = "";

    public string Description { get; set; } = "";
}

public sealed class ScanMeta
{
    public string Target { get; set; } = "";

    public string Provider { get; set; } = "";

    public bool Simulated { get; set; } = true;

    public string Classifier { get; set; } = "";

    public string ScannedAt { get; set; } = "";

    public int RiskScore { get; set; }

    public string CveSource { get; set; } = "";

    public List<HostDetail> HostDetails { get; set; } = new();

    public List<PortDetail> OpenPorts { get; set; } = new();
}

public sealed class HostDetail
{
    public string Ip { get; set; } = "";

    public string HostName { get; set; } = "";

    public string OperatingSystem { get; set; } = "";

    public int OpenPorts { get; set; }
}

public sealed class PortDetail
{
    public string Host { get; set; } = "";

    public int Port { get; set; }

    public string Protocol { get; set; } = "tcp";

    public string Service { get; set; } = "";

    public string Version { get; set; } = "";

    public string State { get; set; } = "open";
}
