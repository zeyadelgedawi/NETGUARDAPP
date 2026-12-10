namespace NetGuard.Web.Ml;

/// <summary>
/// Used when model.json is absent or fails to load. Severity comes straight from the
/// CVSS base score, which is what the CVSS v3.1 spec calls the qualitative rating.
/// </summary>
public sealed class CvssThresholdClassifier : IDescriptionClassifier
{
    public string Source => "cvss-threshold-fallback";

    public Prediction Classify(string description, double cvss)
    {
        var severity = SeverityMap.FromCvss(cvss);
        return new Prediction(SeverityMap.ToLabel(severity), SeverityMap.FallbackConfidence(cvss), Source);
    }
}
