using System.Globalization;
using System.Text.Json;

namespace NetGuard.Web.Services;

/// <summary>An NVD answer. <see cref="Answered"/> is false when the call itself failed, which
/// must not be cached as "this product has no CVEs".</summary>
public sealed class NvdLookupResult
{
    public static readonly NvdLookupResult NoAnswer = new NvdLookupResult(false, Array.Empty<CveRecord>());

    public NvdLookupResult(bool answered, IReadOnlyList<CveRecord> records)
    {
        Answered = answered;
        Records = records;
    }

    public bool Answered { get; }

    public IReadOnlyList<CveRecord> Records { get; }
}

/// <summary>
/// NVD REST 2.0 client. A lookup asks for one CPE name (vendor, product and version), which is
/// what makes the answer version specific instead of a keyword guess. Requests are rate limited
/// and every failure returns an empty list, so the caller can fall back to the local catalogue.
/// </summary>
public sealed class NvdClient
{
    private readonly HttpClient _http;
    private readonly NvdOptions _options;
    private readonly NvdRateLimiter _limiter;
    private readonly ILogger<NvdClient> _logger;

    public NvdClient(HttpClient http, NvdOptions options, NvdRateLimiter limiter, ILogger<NvdClient> logger)
    {
        _http = http;
        _options = options;
        _limiter = limiter;
        _logger = logger;
    }

    public static string BuildCpeName(string vendor, string product, string version)
    {
        return "cpe:2.3:a:" + vendor.Trim().ToLowerInvariant()
               + ":" + product.Trim().ToLowerInvariant()
               + ":" + version.Trim().ToLowerInvariant()
               + ":*:*:*:*:*:*";
    }

    public async Task<NvdLookupResult> SearchAsync(
        string service,
        string version,
        string? cpeVendor,
        string? cpeProduct,
        CancellationToken cancellationToken)
    {
        if (!_options.Enabled) return NvdLookupResult.NoAnswer;
        if (string.IsNullOrWhiteSpace(cpeVendor) || string.IsNullOrWhiteSpace(cpeProduct)) return NvdLookupResult.NoAnswer;

        var cpeName = BuildCpeName(cpeVendor, cpeProduct, version);
        var perPage = Math.Clamp(_options.ResultsPerPage, 1, 50);
        var url = _options.BaseUrl
                  + "?virtualMatchString=" + Uri.EscapeDataString(cpeName)
                  + "&resultsPerPage=" + perPage.ToString(CultureInfo.InvariantCulture)
                  + "&noRejected";

        await _limiter.WaitAsync(cancellationToken);

        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.TryAddWithoutValidation("User-Agent", "NetGuardAI/1.0 (graduation project)");
        if (_options.HasApiKey) request.Headers.TryAddWithoutValidation("apiKey", _options.ApiKey);

        try
        {
            using var response = await _http.SendAsync(request, cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("NVD answered {Status} for {Cpe}.", (int)response.StatusCode, cpeName);
                return NvdLookupResult.NoAnswer;
            }

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
            using var document = await JsonDocument.ParseAsync(stream, default, cancellationToken);
            var records = Parse(document, service, version);
            _logger.LogInformation("NVD returned {Count} CVE(s) for {Cpe}.", records.Count, cpeName);
            return new NvdLookupResult(true, records);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException || ex is TaskCanceledException || ex is JsonException || ex is IOException)
        {
            _logger.LogWarning(ex, "NVD lookup for {Cpe} failed; the local catalogue will be used.", cpeName);
            return NvdLookupResult.NoAnswer;
        }
    }

    private static IReadOnlyList<CveRecord> Parse(JsonDocument document, string service, string version)
    {
        var records = new List<CveRecord>();
        if (!document.RootElement.TryGetProperty("vulnerabilities", out var vulnerabilities)) return records;
        if (vulnerabilities.ValueKind != JsonValueKind.Array) return records;

        foreach (var entry in vulnerabilities.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Object) continue;
            if (!entry.TryGetProperty("cve", out var cve) || cve.ValueKind != JsonValueKind.Object) continue;

            var id = ReadString(cve, "id");
            if (string.IsNullOrWhiteSpace(id)) continue;

            var description = ReadEnglishDescription(cve);
            if (string.IsNullOrWhiteSpace(description)) continue;

            var metrics = ReadMetrics(cve);
            if (metrics is null) continue;

            records.Add(new CveRecord
            {
                Cve = id!,
                Service = service,
                Version = version,
                Cvss = metrics.Value.Score,
                Severity = metrics.Value.Severity,
                Description = description!,
                Source = "nvd"
            });
        }

        return records;
    }

    private static (double Score, string Severity)? ReadMetrics(JsonElement cve)
    {
        if (!cve.TryGetProperty("metrics", out var metrics) || metrics.ValueKind != JsonValueKind.Object) return null;

        var names = new[] { "cvssMetricV31", "cvssMetricV30", "cvssMetricV2" };
        foreach (var name in names)
        {
            if (!metrics.TryGetProperty(name, out var array)) continue;
            if (array.ValueKind != JsonValueKind.Array || array.GetArrayLength() == 0) continue;

            var first = array[0];
            if (first.ValueKind != JsonValueKind.Object) continue;
            if (!first.TryGetProperty("cvssData", out var data) || data.ValueKind != JsonValueKind.Object) continue;
            if (!data.TryGetProperty("baseScore", out var scoreElement)) continue;
            if (scoreElement.ValueKind != JsonValueKind.Number) continue;

            var score = scoreElement.GetDouble();
            var severity = ReadString(data, "baseSeverity") ?? ReadString(first, "baseSeverity");
            if (string.IsNullOrWhiteSpace(severity))
            {
                severity = score >= 9.0 ? "CRITICAL" : score >= 7.0 ? "HIGH" : score >= 4.0 ? "MEDIUM" : "LOW";
            }

            return (score, severity!.Trim().ToUpperInvariant());
        }

        return null;
    }

    private static string? ReadEnglishDescription(JsonElement cve)
    {
        if (!cve.TryGetProperty("descriptions", out var descriptions)) return null;
        if (descriptions.ValueKind != JsonValueKind.Array) return null;

        foreach (var description in descriptions.EnumerateArray())
        {
            if (description.ValueKind != JsonValueKind.Object) continue;
            var language = ReadString(description, "lang");
            if (!string.Equals(language, "en", StringComparison.OrdinalIgnoreCase)) continue;
            return ReadString(description, "value");
        }

        return null;
    }

    private static string? ReadString(JsonElement element, string propertyName)
    {
        if (!element.TryGetProperty(propertyName, out var value)) return null;
        return value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }
}
