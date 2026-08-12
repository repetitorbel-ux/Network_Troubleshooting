using NTW.Core.Model;
using NTW.Core.Redaction;
using NTW.Core.Rules;
using NTW.Core.Storage;

namespace NTW.Curl;

/// <summary>
/// Spec §7 / §6 — the layer between UI and adapters. Owns the capability snapshot, runs the
/// adapter, then hands the normalized result to the Decision Engine. Vertical slice for plan stage 2.
/// </summary>
public sealed class DiagnosticOrchestrator
{
    private readonly NtwConfig _config;
    private readonly RedactionPolicy _redaction;
    private readonly DecisionEngine _engine;
    private readonly RunContext _context = new();

    public CapabilitySnapshot? Capability { get; private set; }
    public string? CapabilityError { get; private set; }
    public RunContext Context => _context;

    public DiagnosticOrchestrator(NtwConfig config, RedactionPolicy? redaction = null, DecisionEngine? engine = null)
    {
        _config = config;
        _redaction = redaction ?? RedactionPolicy.CreateDefault();
        _engine = engine ?? new DecisionEngine(BuiltInRules.All());
    }

    public string ResolveCurlPath()
    {
        if (!string.IsNullOrWhiteSpace(_config.CurlPath)) return _config.CurlPath!;
        var bundled = Path.Combine(AppContext.BaseDirectory, "tools", "curl",
            OperatingSystem.IsWindows() ? "curl.exe" : "curl");
        return File.Exists(bundled) ? bundled : (OperatingSystem.IsWindows() ? "curl.exe" : "curl");
    }

    /// <summary>Capability detection + integrity check; must run before any curl-based test (§5.11, AC-21).</summary>
    public async Task<bool> InitializeAsync(CancellationToken ct = default)
    {
        var detection = await new CapabilityDetector()
            .DetectAsync(ResolveCurlPath(), _config.CurlExpectedSha256, ct);
        Capability = detection.Snapshot;
        CapabilityError = detection.Error;
        return detection.Ok;
    }

    public async Task<NormalizedResult> RunHttpAsync(CurlRequest request, CancellationToken ct = default)
    {
        if (Capability is null)
            throw new InvalidOperationException("Capability detection has not completed successfully.");

        var adapter = new HttpDiagnosticAdapter(_redaction, _config.InternalDomainSuffixes, null);
        var result = await adapter.RunAsync(request, Capability, ct);
        _engine.Analyze(result, _context);
        _context.Add(result);
        return result;
    }

    /// <summary>Sanitized view of raw output, safe for evidence export (§5.16, AC-07).</summary>
    public string SanitizeRaw(NormalizedResult result)
        => _redaction.RedactText(result.TestType, result.RawResult);
}
