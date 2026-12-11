using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using NetGuard.Web.Data;
using NetGuard.Web.Ml;
using NetGuard.Web.Services;

var builder = WebApplication.CreateBuilder(args);
var configuration = builder.Configuration;

builder.Services.AddControllersWithViews()
    .AddJsonOptions(options =>
    {
        options.JsonSerializerOptions.PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase;
    });

var connectionString = configuration.GetConnectionString("Default");
if (string.IsNullOrWhiteSpace(connectionString))
{
    throw new InvalidOperationException("ConnectionStrings:Default is missing from appsettings.json.");
}

builder.Services.AddDbContext<NetGuardDbContext>(options => options.UseSqlServer(connectionString));

/* ---- NVD ------------------------------------------------------------- */
builder.Services.Configure<NvdOptions>(configuration.GetSection("Nvd"));
builder.Services.AddSingleton(sp => sp.GetRequiredService<IOptions<NvdOptions>>().Value);
builder.Services.AddSingleton<NvdRateLimiter>();
builder.Services.AddSingleton(sp => new NvdClient(
    new HttpClient { Timeout = TimeSpan.FromSeconds(Math.Max(5, sp.GetRequiredService<NvdOptions>().TimeoutSeconds)) },
    sp.GetRequiredService<NvdOptions>(),
    sp.GetRequiredService<NvdRateLimiter>(),
    sp.GetRequiredService<ILogger<NvdClient>>()));

/* ---- ML -------------------------------------------------------------- */
var modelOptions = new ModelOptions();
configuration.GetSection("Model").Bind(modelOptions);
builder.Services.AddSingleton(modelOptions);
builder.Services.AddSingleton<ITextCleaner, DefaultTextCleaner>();
builder.Services.AddSingleton<IDescriptionClassifier>(sp =>
{
    var environment = sp.GetRequiredService<IWebHostEnvironment>();
    var logger = sp.GetRequiredService<ILoggerFactory>().CreateLogger("NetGuard.Model");
    var path = modelOptions.ResolvePath(environment.ContentRootPath);

    if (path is null || !File.Exists(path))
    {
        logger.LogWarning(" severity_model.json not found (looked for {Path}). Severity comes from the CVSS thresholds until it is added.", path);
        return new CvssThresholdClassifier();
    }

    try
    {
        var model = TfidfLogisticModel.Load(path);
        logger.LogInformation("Loaded {Path}: {Features} features, classes {Classes}.", path, model.FeatureCount, string.Join(", ", model.Classes));
        return new ModelClassifier(model, sp.GetRequiredService<ITextCleaner>());
    }
    catch (Exception ex)
    {
        logger.LogError(ex, "{Path} could not be loaded. Falling back to the CVSS thresholds.", path);
        return new CvssThresholdClassifier();
    }
});

/* ---- Scan pipeline --------------------------------------------------- */
var scanOptions = new ScanOptions();
configuration.GetSection("Scan").Bind(scanOptions);
builder.Services.AddSingleton(scanOptions);

if (scanOptions.IsSimulated)
{
    builder.Services.AddScoped<IScanProvider, SimulatedScanProvider>();
}
else
{
    builder.Services.AddScoped<IScanProvider, TcpConnectScanProvider>();
}

builder.Services.AddScoped<ICveSource, CveResolver>();
builder.Services.AddScoped<ScanService>();

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger("NetGuard.Database");
    try
    {
        var db = scope.ServiceProvider.GetRequiredService<NetGuardDbContext>();
        db.Database.EnsureCreated();
        SeedData.EnsureSeeded(db);
        logger.LogInformation(
            "Database ready: {Hosts} catalogue host(s), {Cves} catalogue CVE(s), {Scans} stored scan(s).",
            db.CatalogHosts.Count(),
            db.CatalogVulnerabilities.Count(),
            db.Scans.Count());
    }
    catch (Exception ex)
    {
        logger.LogCritical(
            ex,
            "The database could not be reached with ConnectionStrings:Default ({ConnectionString}). Point it at your SQL Server instance and start again.",
            connectionString);
        throw;
    }
}

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
}

app.UseStaticFiles();
app.MapControllerRoute(name: "default", pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();
