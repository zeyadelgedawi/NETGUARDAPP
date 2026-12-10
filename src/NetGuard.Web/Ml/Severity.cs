namespace NetGuard.Web.Ml;

public enum Severity
{
    Low = 0,
    Medium = 1,
    High = 2,
    Critical = 3
}

/// <summary>
/// The four class names the notebook trains on, plus the CVSS bands used when model.json
/// is missing. Bands follow the CVSS v3.1 qualitative ratings.
/// </summary>
public static class SeverityMap
{
    public static Severity FromCvss(double cvss)
    {
        if (cvss >= 9.0) return Severity.Critical;
        if (cvss >= 7.0) return Severity.High;
        if (cvss >= 4.0) return Severity.Medium;
        return Severity.Low;
    }

    public static string ToLabel(Severity severity)
    {
        switch (severity)
        {
            case Severity.Critical:
                return "CRITICAL";
            case Severity.High:
                return "HIGH";
            case Severity.Medium:
                return "MEDIUM";
            default:
                return "LOW";
        }
    }

    /// <summary>Title-case name the results page uses in its severity pills.</summary>
    public static string ToDisplay(Severity severity)
    {
        switch (severity)
        {
            case Severity.Critical:
                return "Critical";
            case Severity.High:
                return "High";
            case Severity.Medium:
                return "Medium";
            default:
                return "Low";
        }
    }

    /// <summary>Title-cases an NVD baseSeverity, falling back to the CVSS score when absent.</summary>
    public static string ToDisplay(string? label, double cvss)
    {
        if (TryParseLabel(label, out var parsed)) return ToDisplay(parsed);
        return ToDisplay(FromCvss(cvss));
    }

    public static bool TryParseLabel(string? label, out Severity severity)
    {
        severity = Severity.Low;
        if (string.IsNullOrWhiteSpace(label)) return false;
        switch (label.Trim().ToUpperInvariant())
        {
            case "LOW":
                severity = Severity.Low;
                return true;
            case "MEDIUM":
                severity = Severity.Medium;
                return true;
            case "HIGH":
                severity = Severity.High;
                return true;
            case "CRITICAL":
                severity = Severity.Critical;
                return true;
            default:
                return false;
        }
    }

    public static Severity Max(Severity left, Severity right)
    {
        return (int)left >= (int)right ? left : right;
    }

    /// <summary>
    /// A stand-in confidence for the CVSS fallback: 0.50 at CVSS 0 and 0.90 at CVSS 10, linear in
    /// between. It is a placeholder, not a model probability, and it is gone as soon as model.json
    /// is loaded. The page shows it as a percentage.
    /// </summary>
    public static double FallbackConfidence(double cvss)
    {
        var clamped = cvss;
        if (clamped < 0) clamped = 0;
        if (clamped > 10) clamped = 10;
        return Math.Round(0.50 + (0.40 * (clamped / 10.0)), 3);
    }

}
