using NTW.Core.Model;
using NTW.Core.Redaction;
using NTW.Curl.Execution;

namespace NTW.Curl;

/// <summary>
/// Spec §7 — an adapter, invoked by the orchestrator. The UI never starts or parses curl itself.
/// Produces a NormalizedResult; classification/conclusions are the Decision Engine's job.
/// </summary>
public sealed class HttpDiagnosticAdapter
{
    private readonly IProcessRunner _runner;
    private readonly RedactionPolicy _redaction;
    private readonly IReadOnlyList<string> _internalSuffixes;

    public HttpDiagnosticAdapter(RedactionPolicy redaction,
                                 IEnumerable<string>? internalDomainSuffixes = null,
                                 IProcessRunner? runner = null)
    {
        _redaction = redaction;
        _internalSuffixes = (internalDomainSuffixes ?? Enumerable.Empty<string>()).ToList();
        _runner = runner ?? new SafeProcessRunner();

        // Adapters declare which of their own fields are safe to export verbatim (§5.16 allowlist).
        _redaction.Allow(TestType.Http, "Content-Type", "Content-Length", "Server", "Location", "Date");
    }

    public async Task<NormalizedResult> RunAsync(CurlRequest request, CapabilitySnapshot capability,
                                                 CancellationToken ct = default)
    {
        var built = CurlCommandBuilder.Build(request, capability);
        var target = CurlCommandBuilder.TargetOf(request);

        var result = new NormalizedResult
        {
            TestType = TestType.Http,
            Target = target,
            CapabilitySnapshotId = capability.Id,
            SanitizedCommand = built.DisplayCommand
        };

        var run = await _runner.RunAsync(
            built.Executable, built.Arguments,
            TimeSpan.FromSeconds(request.MaxTimeSeconds + 10), ct);

        var combined = run.StdOut + Environment.NewLine + run.StdErr;
        result.RawResult = combined;

        var writeOut = CurlOutputParser.ParseWriteOut(run.StdOut);
        result.Duration = writeOut.Count > 0
            ? CurlOutputParser.ParseTiming(writeOut)
            : new PhaseTiming { TotalMs = run.ElapsedMs };

        var http = CurlOutputParser.ParseHttp(combined, writeOut, usedProxy: !string.IsNullOrWhiteSpace(request.ProxyUrl));
        var tls = CurlOutputParser.ParseTls(combined, writeOut, _internalSuffixes, target.Host);

        // Redact the response headers we keep in the parsed model (default-deny).
        var safeHeaders = _redaction.RedactHeaders(TestType.Http, http.ResponseHeaders);
        http.ResponseHeaders.Clear();
        foreach (var (k, v) in safeHeaders) http.ResponseHeaders[k] = v;

        result.ParsedResult = tls is not null && request.Url.StartsWith("https", StringComparison.OrdinalIgnoreCase)
            ? tls
            : http;
        result.HttpDetail(http);

        foreach (var error in CurlOutputParser.ClassifyErrors(run.ExitCode, http.StatusCode, run.TimedOut, run.StdErr))
            result.Errors.Add(error);

        if (writeOut.TryGetValue("remote_ip", out var ip) && ip.Length > 0)
            result = result.WithResolvedIp(ip);

        result.Status = run.ExitCode == 0 && http.StatusCode is >= 200 and < 400
            ? ResultStatus.Success
            : run.ExitCode == 0
                ? ResultStatus.Partial
                : ResultStatus.Failure;

        if (built.SkippedForCapability.Count > 0)
            result.Evidence.Add(new EvidenceItem(
                "capability.gated-options", "capability",
                "Options disabled for this curl build: " + string.Join("; ", built.SkippedForCapability)));

        result.Evidence.Add(new EvidenceItem("curl.exit-code", "exitCode", run.ExitCode.ToString()));
        return result;
    }
}

internal static class NormalizedResultExtensions
{
    /// <summary>Keeps the HTTP view available even when ParsedResult holds the TLS view.</summary>
    public static void HttpDetail(this NormalizedResult result, HttpParsed http)
    {
        if (result.ParsedResult is not HttpParsed)
            result.Evidence.Add(new EvidenceItem("http.status", "parsed.StatusCode",
                http.StatusCode?.ToString() ?? "(none)"));
    }

    public static NormalizedResult WithResolvedIp(this NormalizedResult result, string ip)
    {
        var updated = new NormalizedResult
        {
            RunId = result.RunId,
            TestType = result.TestType,
            Timestamp = result.Timestamp,
            Target = result.Target with { ResolvedIp = ip },
            Status = result.Status,
            Duration = result.Duration,
            RawResult = result.RawResult,
            ParsedResult = result.ParsedResult,
            Confidence = result.Confidence,
            NextStep = result.NextStep,
            Observed = result.Observed,
            Suspected = result.Suspected,
            CapabilitySnapshotId = result.CapabilitySnapshotId,
            SanitizedCommand = result.SanitizedCommand
        };
        updated.Errors.AddRange(result.Errors);
        updated.Evidence.AddRange(result.Evidence);
        updated.Excluded.AddRange(result.Excluded);
        return updated;
    }
}
