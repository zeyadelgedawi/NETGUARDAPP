using Microsoft.EntityFrameworkCore;
using NetGuard.Web.Data;

namespace NetGuard.Web.Services;

/// <summary>
/// CVE lookup with three layers: the EF Core cache, then the NVD API, then the local catalogue.
/// The cache is keyed twice, by CVE id for the CVE bodies and by "service|version" for the search
/// result, so a repeat scan or a demo on a dead network costs nothing.
/// </summary>
public sealed class CveResolver : ICveSource
{
    private readonly NetGuardDbContext _db;
    private readonly NvdClient _nvd;
    private readonly NvdOptions _options;
    private readonly ILogger<CveResolver> _logger;

    public CveResolver(NetGuardDbContext db, NvdClient nvd, NvdOptions options, ILogger<CveResolver> logger)
    {
        _db = db;
        _nvd = nvd;
        _options = options;
        _logger = logger;
    }

    public async Task<IReadOnlyList<CveRecord>> FindAsync(
        string service,
        string version,
        string? cpeVendor,
        string? cpeProduct,
        bool allowNetwork,
        CancellationToken cancellationToken)
    {
        var productKey = BuildProductKey(service, version);

        var match = await _db.CveMatchEntries
            .AsNoTracking()
            .FirstOrDefaultAsync(entry => entry.ProductKey == productKey, cancellationToken);

        if (match is not null)
        {
            var ids = match.CveIds
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToList();

            if (ids.Count == 0)
            {
                // Looked up before and NVD had nothing for this product: do not ask again.
                return await ReadFromCatalogAsync(service, version, cancellationToken);
            }

            var cached = await ReadCachedAsync(ids, service, version, cancellationToken);
            if (cached.Count > 0) return cached;
        }

        if (allowNetwork && _options.Enabled)
        {
            var lookup = await _nvd.SearchAsync(service, version, cpeVendor, cpeProduct, cancellationToken);
            if (lookup.Answered)
            {
                await StoreAsync(productKey, lookup.Records, cancellationToken);
                if (lookup.Records.Count > 0) return lookup.Records;
            }
        }

        return await ReadFromCatalogAsync(service, version, cancellationToken);
    }

    private static string BuildProductKey(string service, string version)
    {
        return (service.Trim() + "|" + (version ?? string.Empty).Trim()).ToLowerInvariant();
    }

    private async Task<IReadOnlyList<CveRecord>> ReadCachedAsync(IReadOnlyList<string> ids, string service, string version, CancellationToken cancellationToken)
    {
        var entries = await _db.CveCacheEntries
            .AsNoTracking()
            .Where(entry => ids.Contains(entry.CveId))
            .ToListAsync(cancellationToken);

        return entries
            .Select(entry => new CveRecord
            {
                Cve = entry.CveId,
                Service = service,
                Version = version,
                Cvss = entry.Cvss,
                Severity = entry.Severity,
                Description = entry.Description,
                Source = entry.Source
            })
            .ToList();
    }

    private async Task StoreAsync(string productKey, IReadOnlyList<CveRecord> records, CancellationToken cancellationToken)
    {
        try
        {
            var ids = records.Select(record => record.Cve).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

            var existing = await _db.CveCacheEntries
                .Where(entry => ids.Contains(entry.CveId))
                .Select(entry => entry.CveId)
                .ToListAsync(cancellationToken);

            foreach (var record in records)
            {
                if (existing.Contains(record.Cve, StringComparer.OrdinalIgnoreCase)) continue;
                _db.CveCacheEntries.Add(new CveCacheEntry
                {
                    CveId = record.Cve,
                    Description = record.Description,
                    Cvss = record.Cvss,
                    Severity = record.Severity,
                    Source = record.Source,
                    FetchedAtUtc = DateTime.UtcNow
                });
            }

            var match = await _db.CveMatchEntries.FirstOrDefaultAsync(entry => entry.ProductKey == productKey, cancellationToken);
            if (match is null)
            {
                _db.CveMatchEntries.Add(new CveMatchEntry
                {
                    ProductKey = productKey,
                    CveIds = string.Join(',', ids),
                    FetchedAtUtc = DateTime.UtcNow
                });
            }
            else
            {
                match.CveIds = string.Join(',', ids);
                match.FetchedAtUtc = DateTime.UtcNow;
            }

            await _db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException ex)
        {
            // A concurrent scan cached the same rows first; the data is already there.
            _logger.LogWarning(ex, "Could not write the CVE cache for '{ProductKey}'.", productKey);
        }
    }

    private async Task<IReadOnlyList<CveRecord>> ReadFromCatalogAsync(string service, string version, CancellationToken cancellationToken)
    {
        var all = await _db.CatalogVulnerabilities.AsNoTracking().ToListAsync(cancellationToken);

        return all
            .Where(entry => string.Equals(entry.Service, service, StringComparison.OrdinalIgnoreCase))
            .Where(entry => string.IsNullOrWhiteSpace(version) || string.Equals(entry.Version, version, StringComparison.OrdinalIgnoreCase))
            .Select(entry => new CveRecord
            {
                Cve = entry.Cve,
                Service = entry.Service,
                Version = entry.Version,
                Cvss = entry.Cvss,
                Severity = entry.Cvss >= 9.0 ? "CRITICAL" : entry.Cvss >= 7.0 ? "HIGH" : entry.Cvss >= 4.0 ? "MEDIUM" : "LOW",
                Description = entry.Description,
                Source = "catalog"
            })
            .ToList();
    }
}
