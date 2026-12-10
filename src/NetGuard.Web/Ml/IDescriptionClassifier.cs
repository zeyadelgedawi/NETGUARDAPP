namespace NetGuard.Web.Ml;

public sealed class Prediction
{
    public Prediction(string label, double confidence, string source)
    {
        Label = label;
        Confidence = confidence;
        Source = source;
    }

    public string Label { get; }

    public double Confidence { get; }

    public string Source { get; }
}

/// <summary>
/// Turns a CVE description into one of LOW / MEDIUM / HIGH / CRITICAL.
/// Two implementations: the trained model, and a CVSS threshold fallback.
/// </summary>
public interface IDescriptionClassifier
{
    string Source { get; }

    Prediction Classify(string description, double cvss);
}
