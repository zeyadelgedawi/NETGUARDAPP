using System.Diagnostics;
using System.Globalization;
using Microsoft.EntityFrameworkCore;
using NetGuard.Web.Data;
using NetGuard.Web.Ml;
using NetGuard.Web.Models;

namespace NetGuard.Web.Services;

/// <summary>
/// The scan pipeline: discover hosts and services, resolve CVEs for each service version
/// (NVD with an EF Core cache, local catalogue as the fallback), score every description with
/// the ML classifier, store the whole scan, and hand back the object the page renders.
/// </summary>
public sealed class ScanService
{
    private const int MaxFindings = 25;
    private const int MaxFindingsPerProduct = 5;

    private readonly IScanProvider _provider;
    private readonly ICveSource _cves;
    private readonly IDescriptionClassifier _classifier;
    private readonly ITextCleaner _cleaner;
    private readonly NetGuardDbContext _db;
    private readonly NvdOptions _nvdOptions;
    private readonly ScanOptions _scanOptions;
    private readonly ILogger<ScanService> _logger;

    public ScanService(
        IScanProvider provider,
        ICveSource cves,
        IDescriptionClassifier classifier,
        ITextCleaner cleaner,
        NetGuardDbContext db,
        NvdOptions nvdOptions,
        ScanOptions scanOptions,
        ILogger<ScanService> logger)
    {
        _provider = provider;
        _cves = cves;
        _classifier = classifier;
        _cleaner = cleaner;
        _db = db;
        _nvdOptions = nvdOptions;
        _scanOptions = scanOptions;
        _logger = logger;
    }

    /// <summary>What the report says was scanned: the seeded catalogue, or the real port list.</summary>
    private string PortRange => _provider.Simulated
        ? "Seeded catalogue ports (TCP)"
        : _scanOptions.EffectivePorts.Count.ToString(CultureInfo.InvariantCulture) + " common TCP ports";

    public async Task<ScanResponse> ScanAsync(string target, CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        var discovery = await _provider.ScanAsync(target, cancellationToken);

        var findings = new List<ScanVulnerability>();
        var perProduct = new Dictionary<string, IReadOnlyList<CveRecord>>(StringComparer.OrdinalIgnoreCase);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var networkBudget = Math.Max(1, _nvdOptions.MaxQueriesPerScan);
        var sources = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var host in discovery.Hosts)
        {
            foreach (var port in host.Ports)
            {
                if (string.IsNullOrWhiteSpace(port.Service)) continue;
                if (findings.Count >= MaxFindings) break;

                var productKey = (port.Service + "|" + port.Version).ToLowerInvariant();
                if (!perProduct.TryGetValue(productKey, out var records))
                {
                    var allowNetwork = networkBudget > 0;
                    if (allowNetwork) networkBudget--;
                    records = await _cves.FindAsync(port.Service, port.Version, port.CpeVendor, port.CpeProduct, allowNetwork, cancellationToken);
                    perProduct[productKey] = records;
                }

                foreach (var record in records.OrderByDescending(item => item.Cvss).Take(MaxFindingsPerProduct))
                {
                    if (findings.Count >= MaxFindings) break;
                    if (!seen.Add(record.Cve)) continue;
                    sources.Add(record.Source);

                    var prediction = _classifier.Classify(_cleaner.Clean(record.Description), record.Cvss);
                    findings.Add(new ScanVulnerability
                    {
                        Cve = record.Cve,
                        Host = host.Ip,
                        Service = record.Service,
                        Version = record.Version,
                        Cvss = record.Cvss,
                        Sev = SeverityMap.ToDisplay(record.Severity, record.Cvss),
                        Ml = prediction.Label,
                        Conf = Math.Round(prediction.Confidence * 100.0, 1),
                        Description = record.Description
                    });
                }
            }
        }

        findings = findings
            .OrderByDescending(finding => finding.Cvss)
            .ThenBy(finding => finding.Cve, StringComparer.Ordinal)
            .ToList();

        stopwatch.Stop();

        var hostCount = discovery.Hosts.Count;
        var portCount = discovery.Hosts.Sum(host => host.Ports.Count);
        var serviceCount = discovery.Hosts
            .SelectMany(host => host.Ports)
            .Select(port => port.Service)
            .Where(name => !string.IsNullOrWhiteSpace(name))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Count();

        var worst = findings.Count > 0 ? SeverityMap.FromCvss(findings[0].Cvss) : Severity.Low;
        var topConfidence = findings.Count > 0 ? findings[0].Conf : 0.0;
        var topLabel = findings.Count > 0 ? findings[0].Ml : SeverityMap.ToLabel(Severity.Low);

        var scan = new Scan
        {
            Target = target,
            Type = BuildScanType(target, _provider.Simulated),
            Risk = SeverityMap.ToDisplay(worst),
            RiskScore = findings.Count > 0 ? (int)Math.Round(findings[0].Cvss * 10.0) : 0,
            MlLabel = topLabel,
            MlConf = topConfidence,
            HostCount = hostCount,
            ServiceCount = serviceCount,
            PortCount = portCount,
            PortRange = PortRange,
            DurationMs = (int)stopwatch.ElapsedMilliseconds,
            Duration = FormatDuration(stopwatch.Elapsed),
            CreatedAtUtc = DateTime.UtcNow,
            Classifier = _classifier.Source,
            Provider = _provider.Name,
            Simulated = _provider.Simulated,
            Hosts = discovery.Hosts.Select(host => new ScanHost
            {
                Ip = host.Ip,
                HostName = host.HostName,
                OperatingSystem = host.OperatingSystem,
                Ports = host.Ports.Select(port => new ScanPort
                {
                    Port = port.Port,
                    Protocol = port.Protocol,
                    Service = port.Service,
                    Version = port.Version,
                    State = port.State
                }).ToList()
            }).ToList(),
            Vulnerabilities = findings,
            Recommendations = BuildRecommendations(findings, discovery)
                .Select((text, index) => new ScanRecommendation { Position = index, Text = text })
                .ToList()
        };

        try
        {
            _db.Scans.Add(scan);
            await _db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException ex)
        {
            // A scan that cannot be stored is still a scan the user asked for: log it and report.
            _logger.LogError(ex, "The scan of {Target} could not be saved to the database.", target);
        }

        return new ScanResponse
        {
            ScanId = scan.Id,
            Hosts = hostCount,
            Services = serviceCount,
            Risk = scan.Risk,
            ScanTime = scan.Duration,
            Ports = PortRange,
            Type = scan.Type,
            MlLabel = topLabel,
            MlConf = topConfidence,
            Vulns = findings.Select(finding => new VulnerabilityFinding
            {
                Cve = finding.Cve,
                Service = finding.Service,
                Version = finding.Version,
                Cvss = finding.Cvss,
                Sev = finding.Sev,
                Ml = finding.Ml,
                Conf = finding.Conf,
                Host = finding.Host,
                Description = finding.Description
            }).ToList(),
            Recs = scan.Recommendations.OrderBy(rec => rec.Position).Select(rec => rec.Text).ToList(),
            Meta = new ScanMeta
            {
                Target = target,
                Provider = _provider.Name,
                Simulated = _provider.Simulated,
                Classifier = _classifier.Source,
                ScannedAt = scan.CreatedAtUtc.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC",
                RiskScore = scan.RiskScore,
                CveSource = sources.Count == 0 ? "none" : string.Join("+", sources.OrderBy(source => source, StringComparer.Ordinal)),
                HostDetails = discovery.Hosts.Select(host => new HostDetail
                {
                    Ip = host.Ip,
                    HostName = host.HostName,
                    OperatingSystem = host.OperatingSystem,
                    OpenPorts = host.Ports.Count
                }).ToList(),
                OpenPorts = discovery.Hosts.SelectMany(host => host.Ports.Select(port => new PortDetail
                {
                    Host = host.Ip,
                    Port = port.Port,
                    Protocol = port.Protocol,
                    Service = port.Service,
                    Version = port.Version,
                    State = port.State
                })).ToList()
            }
        };
    }

    private static string BuildScanType(string target, bool simulated)
    {
        var isRange = ScanTarget.IsRange(target);
        if (simulated) return isRange ? "Simulated Range Scan" : "Simulated Scan";
        return isRange ? "TCP Connect Range Scan" : "TCP Connect Scan";
    }

    private static string FormatDuration(TimeSpan elapsed)
    {
        if (elapsed.TotalSeconds < 1) return elapsed.TotalMilliseconds.ToString("0", CultureInfo.InvariantCulture) + " ms";
        if (elapsed.TotalSeconds < 60) return elapsed.TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture) + " sec";
        var minutes = (int)elapsed.TotalMinutes;
        var seconds = elapsed.Seconds;
        return minutes.ToString(CultureInfo.InvariantCulture) + " min " + seconds.ToString(CultureInfo.InvariantCulture) + " sec";
    }

    private List<string> BuildRecommendations(IReadOnlyList<ScanVulnerability> findings, ScanResult discovery)
    {
        var recommendations = new List<string>();
        recommendations.AddRange(discovery.Notes);

        foreach (var finding in findings.Take(8))
        {
            recommendations.Add("Update " + finding.Service + " " + finding.Version + " on " + finding.Host + " to close " + finding.Cve + ".");
        }

        var ports = discovery.Hosts.SelectMany(host => host.Ports).ToList();

        if (ports.Any(port => port.Port == 3389))
        {
            recommendations.Add("Keep RDP behind the VPN with MFA: 3389/tcp is reachable from the scanned network.");
        }

        if (ports.Any(port => port.Port == 445))
        {
            recommendations.Add("Disable SMBv1 and block 445/tcp between workstations and servers.");
        }

        if (ports.Any(port => string.Equals(port.Service, "Redis", StringComparison.OrdinalIgnoreCase)))
        {
            recommendations.Add("Bind Redis to loopback, require a password, and disable DEBUG and CONFIG.");
        }

        if (ports.Any(port => port.Port == 22))
        {
            recommendations.Add("Limit SSH to the administration subnet and disable password logins in favour of keys.");
        }

        if (findings.Count == 0)
        {
            recommendations.Add(ports.Count == 0
                ? "No host answered on the " + _scanOptions.EffectivePorts.Count.ToString(CultureInfo.InvariantCulture) + " scanned TCP ports. Check the target, and that the host is up and reachable from this machine."
                : "Ports answered but none reported a version that maps to a CVE. Confirm the service versions by hand before closing the scan.");
        }
        else
        {
            recommendations.Add("Re-scan after patching and keep the open CVEs tracked until they close.");
        }

        return recommendations.Distinct(StringComparer.Ordinal).ToList();
    }
}
