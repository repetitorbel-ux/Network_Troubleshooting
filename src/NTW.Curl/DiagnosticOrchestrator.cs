using NTW.Core.Model;
using NTW.Core.Redaction;
using NTW.Core.Rules;
using NTW.Core.Storage;
using NTW.Curl.Dns;
using NTW.Curl.Ip;
using NTW.Curl.Proxy;
using NTW.Curl.Tcp;
using NTW.Curl.Tls;

namespace NTW.Curl;

/// <summary>
/// Spec §7 / §6 — the layer between UI and adapters. Owns the capability snapshot, runs the
/// adapter, then hands the normalized result to the Decision Engine. The UI never starts a
/// process and never parses tool output itself.
/// </summary>
public sealed class DiagnosticOrchestrator
{
    private readonly NtwConfig _config;
    private readonly RedactionPolicy _redaction;
    private readonly DecisionEngine _engine;
    private readonly RunContext _context;

    public CapabilitySnapshot? Capability { get; private set; }
    public string? CapabilityError { get; private set; }
    public RunContext Context => _context;

    public DiagnosticOrchestrator(NtwConfig config, RedactionPolicy? redaction = null, DecisionEngine? engine = null)
    {
        _config = config;
        _redaction = redaction ?? RedactionPolicy.CreateDefault();
        _engine = engine ?? new DecisionEngine(BuiltInRules.All());
        _context = BuildContext(config);
    }

    /// <summary>Heuristic inputs come from configuration, so they can be calibrated without a rebuild (§5.5, §23).</summary>
    private static RunContext BuildContext(NtwConfig config) => new()
    {
        ExpectedPublicCaKeywords = config.ExpectedPublicCaKeywords.Length > 0
            ? config.ExpectedPublicCaKeywords
            : RunContext.DefaultExpectedPublicCaKeywords,
        InspectionCaKeywords = config.InspectionCaKeywords,
        TreatMissingLocalIpv6AsNormal = config.TreatMissingLocalIpv6AsNormal
    };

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

    private CapabilitySnapshot Require()
        => Capability ?? throw new InvalidOperationException("Capability detection has not completed successfully.");

    // ── HTTP (stage 2) ─────────────────────────────────────────────────────────

    public async Task<NormalizedResult> RunHttpAsync(CurlRequest request, CancellationToken ct = default)
    {
        var capability = Require();
        var adapter = new HttpDiagnosticAdapter(_redaction, _config.InternalDomainSuffixes);
        return Conclude(await adapter.RunAsync(request, capability, ct));
    }

    // ── DNS (stage 3) ──────────────────────────────────────────────────────────

    public async Task<NormalizedResult> RunDnsAsync(DnsRequest request, CancellationToken ct = default)
    {
        var capability = Require();
        var adapter = new DnsDiagnosticAdapter(_redaction);
        return Conclude(await adapter.RunAsync(request, capability.Id, ct));
    }

    // ── IPv4 / IPv6 (stage 3) ──────────────────────────────────────────────────

    /// <summary>
    /// §5.2 — runs the same target over IPv4 and IPv6 and reports the difference. A missing local
    /// IPv6 stack is reported as IPv6_UNAVAILABLE_LOCAL, not as a failure.
    /// </summary>
    public async Task<NormalizedResult> CompareIpFamiliesAsync(string url, CancellationToken ct = default)
    {
        var capability = Require();
        var adapter = new HttpDiagnosticAdapter(_redaction, _config.InternalDomainSuffixes);

        var local = IpFamilyProbe.DetectLocalIpv6();
        var v4 = await adapter.RunAsync(new CurlRequest { Url = url, IpFamily = IpFamily.ForceV4, HeadOnly = true },
                                        capability, ct);

        NormalizedResult? v6 = null;
        if (capability.HasIpv6 && local.Configured)
            v6 = await adapter.RunAsync(new CurlRequest { Url = url, IpFamily = IpFamily.ForceV6, HeadOnly = true },
                                        capability, ct);

        var comparison = new IpFamilyComparison
        {
            Ipv6ConfiguredLocally = local.Configured,
            Ipv6RoutableLocally = local.Routable,
            Ipv4Status = v4.Status,
            Ipv6Status = v6?.Status,
            Ipv4TotalMs = v4.Duration.TotalMs,
            Ipv6TotalMs = v6?.Duration.TotalMs,
            Ipv4ResolvedIp = v4.Target.ResolvedIp,
            Ipv6ResolvedIp = v6?.Target.ResolvedIp
        };

        var result = new NormalizedResult
        {
            TestType = TestType.Compare,
            Target = v4.Target,
            CapabilitySnapshotId = capability.Id,
            ParsedResult = comparison,
            SanitizedCommand = $"{v4.SanitizedCommand}   ||   {v6?.SanitizedCommand ?? "(IPv6 leg skipped)"}",
            RawResult = v4.RawResult + Environment.NewLine + (v6?.RawResult ?? ""),
            Duration = v4.Duration,
            Status = v4.Status == ResultStatus.Success || v6?.Status == ResultStatus.Success
                ? ResultStatus.Success
                : ResultStatus.Failure
        };

        result.Evidence.Add(new EvidenceItem("ipfamily.local-ipv6", "local", local.Detail));
        result.Evidence.Add(new EvidenceItem("ipfamily.comparison", "comparison",
            $"IPv4: {comparison.Ipv4Status} ({comparison.Ipv4TotalMs} ms, {comparison.Ipv4ResolvedIp ?? "?"}); " +
            $"IPv6: {(v6 is null ? "not attempted" : $"{comparison.Ipv6Status} ({comparison.Ipv6TotalMs} ms, {comparison.Ipv6ResolvedIp ?? "?"})")}"));

        if (IpFamilyProbe.ClassifyIpv6Outcome(local, comparison.Ipv6Status, _config.TreatMissingLocalIpv6AsNormal)
            is { } ipv6Error)
            result.Errors.Add(ipv6Error);

        if (v4.Status != ResultStatus.Success) result.Errors.AddRange(v4.Errors);

        return Conclude(result);
    }

    // ── TCP (stage 4) ──────────────────────────────────────────────────────────

    public async Task<NormalizedResult> RunTcpAsync(TcpRequest request, CancellationToken ct = default)
    {
        var capability = Require();
        var adapter = new TcpDiagnosticAdapter(_redaction);
        return Conclude(await adapter.RunAsync(request, capability.Id, ct));
    }

    // ── TLS (stage 4) ──────────────────────────────────────────────────────────

    public async Task<NormalizedResult> RunTlsAsync(TlsRequest request, CancellationToken ct = default)
    {
        var capability = Require();
        var adapter = new TlsDiagnosticAdapter(_redaction, _config.InternalDomainSuffixes);
        return Conclude(await adapter.RunAsync(request, capability, ct));
    }

    // ── Proxy (stage 5) ────────────────────────────────────────────────────────

    public async Task<NormalizedResult> RunProxyAsync(ProxyRequest request, CancellationToken ct = default)
    {
        var capability = Require();
        var adapter = new ProxyDiagnosticAdapter(_redaction, _config.InternalDomainSuffixes);
        return Conclude(await adapter.RunAsync(request, capability, ct));
    }

    /// <summary>§5.6 — optional WinHTTP/PAC baseline, feature-flagged off by default (§23 still open).</summary>
    public SystemProxyInfo DetectSystemProxy(Uri? probeTarget = null)
        => SystemProxyDetector.Detect(_config.EnableSystemProxyAutoDetect, probeTarget);

    // ── shared ─────────────────────────────────────────────────────────────────

    private NormalizedResult Conclude(NormalizedResult result)
    {
        _engine.Analyze(result, _context);
        _context.Add(result);
        return result;
    }

    /// <summary>Sanitized view of raw output, safe for evidence export (§5.16, AC-07).</summary>
    public string SanitizeRaw(NormalizedResult result)
        => _redaction.RedactText(result.TestType, result.RawResult);
}
