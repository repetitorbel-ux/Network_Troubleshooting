using NTW.Core.Model;
using NTW.Core.Redaction;

namespace NTW.Curl.Proxy;

public sealed class ProxyRequest
{
    public string Url { get; set; } = "";

    /// <summary>http://, https://, socks4://, socks5://, socks5h:// (SOCKS5 hostname) — §5.6.</summary>
    public string? ProxyUrl { get; set; }

    /// <summary>Default suggestion in the UI: transparent NTLM/Negotiate as the current Windows user (AC-23).</summary>
    public ProxyAuthMode ProxyAuth { get; set; } = ProxyAuthMode.CurrentWindowsUser;

    public string? ProxyUser { get; set; }
    public string? ProxyPassword { get; set; }

    /// <summary>Hosts that must bypass the proxy (NO_PROXY semantics, §5.6).</summary>
    public List<string> NoProxyHosts { get; } = new();

    /// <summary>Run the same target directly as well, and report the difference (§5.6/§5.8).</summary>
    public bool CompareWithDirect { get; set; } = true;

    public int TimeoutSeconds { get; set; } = 30;
}

/// <summary>
/// Spec §5.6, plan stage 5. Runs the target through the proxy, optionally directly as well, and
/// records the CONNECT exchange plus the auth schemes involved. SOCKS variants are just proxy URL
/// schemes for curl, so they need no separate code path — only capability gating.
/// </summary>
public sealed class ProxyDiagnosticAdapter
{
    private readonly HttpDiagnosticAdapter _http;

    public ProxyDiagnosticAdapter(RedactionPolicy redaction,
                                  IEnumerable<string>? internalDomainSuffixes = null,
                                  Execution.IProcessRunner? runner = null)
    {
        _http = new HttpDiagnosticAdapter(redaction, internalDomainSuffixes, runner);
        redaction.Allow(TestType.Proxy, "ProxyUrl", "ProxyScheme", "ConnectStatus", "ConnectStatusCode",
                        "AuthScheme", "OfferedAuthSchemes", "UsedCurrentWindowsUser", "Authenticated",
                        "ProxyResolvedIp", "Bypassed");
    }

    public async Task<NormalizedResult> RunAsync(ProxyRequest request, CapabilitySnapshot capability,
                                                 CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(request.ProxyUrl))
            throw new ArgumentException("A proxy URL is required for a proxy test.", nameof(request));

        var scheme = Uri.TryCreate(request.ProxyUrl, UriKind.Absolute, out var proxyUri) ? proxyUri.Scheme : "";
        if (scheme.StartsWith("socks", StringComparison.OrdinalIgnoreCase) && !capability.SupportsScheme(scheme))
            return SkippedForCapability(request, capability, scheme);

        var viaProxy = BuildRequest(request, useProxy: true);
        var result = await _http.RunAsync(viaProxy, capability, ct, TestType.Proxy);

        var parsed = result.ParsedResult as ProxyParsed
                     ?? CurlOutputParser.ParseProxy(result.RawResult, request.ProxyUrl!, request.ProxyAuth);
        parsed.Bypassed = MatchesNoProxy(request, viaProxy.Url);
        // Only claim Windows SSO was used when the build could actually attempt it (AC-11/AC-23).
        parsed.UsedCurrentWindowsUser = request.ProxyAuth == ProxyAuthMode.CurrentWindowsUser
                                        && capability.HasSspi
                                        && !parsed.Bypassed;
        result.ParsedResult = parsed;

        if (request.CompareWithDirect)
        {
            var direct = await _http.RunAsync(BuildRequest(request, useProxy: false), capability, ct);
            var comparison = new ProxyComparison
            {
                ProxyUrl = request.ProxyUrl,
                ProxyStatus = result.Status,
                DirectStatus = direct.Status,
                ProxyTotalMs = result.Duration.TotalMs,
                DirectTotalMs = direct.Duration.TotalMs
            };
            comparison.ProxyErrors.AddRange(result.Errors);
            comparison.DirectErrors.AddRange(direct.Errors);
            parsed.Comparison = comparison;

            result.Evidence.Add(new EvidenceItem(
                "proxy.direct-comparison", "comparison",
                (parsed.Bypassed ? "proxy bypassed by NO_PROXY, both legs went direct — " : "") +
                $"via proxy: {comparison.ProxyStatus} ({comparison.ProxyTotalMs} ms, " +
                $"{Describe(comparison.ProxyErrors)}); direct: {comparison.DirectStatus} " +
                $"({comparison.DirectTotalMs} ms, {Describe(comparison.DirectErrors)})"));
        }

        if (request.ProxyAuth == ProxyAuthMode.CurrentWindowsUser && !capability.HasSspi)
            result.Evidence.Add(new EvidenceItem("proxy.sspi-unavailable", "capability",
                "This curl build reports no SSPI feature, so transparent Windows authentication was not attempted."));

        return result;
    }

    private CurlRequest BuildRequest(ProxyRequest request, bool useProxy)
    {
        var curl = new CurlRequest
        {
            Url = request.Url,
            HeadOnly = true,
            MaxTimeSeconds = request.TimeoutSeconds
        };

        if (useProxy && !MatchesNoProxy(request, request.Url))
        {
            curl.ProxyUrl = request.ProxyUrl;
            curl.ProxyAuth = request.ProxyAuth;
            curl.ProxyUser = request.ProxyUser;
            curl.ProxyPassword = request.ProxyPassword;
        }
        else
        {
            curl.NoProxy = true;
        }

        return curl;
    }

    /// <summary>NO_PROXY matching: exact host or dot-suffix, the behaviour curl implements for --noproxy.</summary>
    internal static bool MatchesNoProxy(ProxyRequest request, string url)
    {
        if (request.NoProxyHosts.Count == 0) return false;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return false;

        return request.NoProxyHosts.Any(entry =>
        {
            var pattern = entry.Trim();
            if (pattern == "*") return true;          // curl's "bypass everything" wildcard
            pattern = pattern.TrimStart('*');
            if (pattern.Length == 0) return false;
            return pattern.StartsWith('.')
                ? uri.Host.EndsWith(pattern, StringComparison.OrdinalIgnoreCase)
                : uri.Host.Equals(pattern, StringComparison.OrdinalIgnoreCase)
                  || uri.Host.EndsWith("." + pattern, StringComparison.OrdinalIgnoreCase);
        });
    }

    private static NormalizedResult SkippedForCapability(ProxyRequest request, CapabilitySnapshot capability,
                                                         string scheme)
    {
        var uri = new Uri(request.Url);
        var result = new NormalizedResult
        {
            TestType = TestType.Proxy,
            Target = new TargetInfo { Host = uri.Host, Port = uri.IsDefaultPort ? null : uri.Port, Scheme = uri.Scheme },
            CapabilitySnapshotId = capability.Id,
            Status = ResultStatus.Skipped,
            Observed = $"This curl build does not support the {scheme} proxy scheme.",
            NextStep = "Use a supported proxy scheme, or deploy a curl build with SOCKS support.",
            Confidence = Confidence.Confirmed,
            SanitizedCommand = "(not executed — capability gate)"
        };
        result.Evidence.Add(new EvidenceItem("capability.proxy-scheme", "capability",
            $"{scheme} not in Protocols: {string.Join(", ", capability.Protocols)}"));
        return result;
    }

    private static string Describe(IReadOnlyCollection<ErrorClass> errors)
        => errors.Count == 0 ? "no errors" : string.Join("/", errors);
}
