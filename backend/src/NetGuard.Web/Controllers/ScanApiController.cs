using Microsoft.AspNetCore.Mvc;
using NetGuard.Web.Models;
using NetGuard.Web.Services;

namespace NetGuard.Web.Controllers;

/// <summary>POST /api/scan, the endpoint js/script.js and js/results.js call.</summary>
[ApiController]
[Route("api/scan")]
public sealed class ScanApiController : ControllerBase
{
    private readonly ScanService _scans;
    private readonly ILogger<ScanApiController> _logger;

    public ScanApiController(ScanService scans, ILogger<ScanApiController> logger)
    {
        _scans = scans;
        _logger = logger;
    }

    [HttpPost]
    public async Task<ActionResult<ScanResponse>> Post([FromBody] ScanRequest? request, CancellationToken cancellationToken)
    {
        var target = request?.Target?.Trim();

        if (string.IsNullOrWhiteSpace(target))
        {
            return BadRequest(new { error = "target is required" });
        }

        if (!ScanTarget.IsValid(target))
        {
            return BadRequest(new { error = "target must be an IPv4 address, a CIDR block or a hostname, for example 192.168.1.10, 192.168.1.0/24 or scanme.nmap.org" });
        }

        try
        {
            var response = await _scans.ScanAsync(target, cancellationToken);
            return Ok(response);
        }
        catch (ScanException ex)
        {
            // A target the scanner could not resolve or reach is the caller's input problem, not a crash.
            return BadRequest(new { error = ex.Message });
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return StatusCode(499);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "The scan of {Target} failed.", target);
            return StatusCode(500, new { error = "the scan failed, see the server log for details" });
        }
    }
}
