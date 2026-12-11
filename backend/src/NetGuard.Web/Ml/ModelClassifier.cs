namespace NetGuard.Web.Ml;

/// <summary>Runs the exported model.json over a cleaned CVE description.</summary>
public sealed class ModelClassifier : IDescriptionClassifier
{
    private readonly ITextCleaner _cleaner;

    public ModelClassifier(TfidfLogisticModel model, ITextCleaner cleaner)
    {
        Model = model;
        _cleaner = cleaner;
    }

    public TfidfLogisticModel Model { get; }

    public string Source => "severity_model.json";

    public Prediction Classify(string description, double cvss)
    {
        var result = Model.Predict(_cleaner.Clean(description));
        return new Prediction(result.Label, result.Confidence, Source);
    }
}
