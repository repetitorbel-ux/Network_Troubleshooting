using NTW.Core.Model;
using NTW.Core.Redaction;

namespace NTW.Curl.Tls;

public sealed class TlsRequest
{
    public string Url { get; set; } = "";
    public IpFamily IpFamily { get; set; } = IpFamily.Auto;
    public string? ProxyUrl { get; set; }
    public ProxyAuthMode ProxyAuth { get; set; } = ProxyAuthMode.None;

    /// <summary>Alternate trust anchor, to test "would it work with the corporate root?" (§5.5).</summary>
    public string? CaCertPath { get; set; }

    /// <summary>Diagnostic comparison only: does the failure disappear without verification?</summary>
    public bool AlsoTryInsecure { get; set; }

    public int TimeoutSeconds { get; set; } = 20;
}

/// <summary>
/// Spec §5.5, plan stage 4. Handshake inspection over curl (LibreSSL is OpenSSL-API compatible,
/// confirmed by the pilot): chain, issuer/subject, validity dates, ALPN, cipher, verify result.
/// A HEAD request is enough for the handshake, so no response body is transferred.
/// </summary>
public sealed class TlsDiagnosticAdapter
{
    private readonly HttpDiagnosticAdapter _http;

    public TlsDiagnosticAdapter(RedactionPolicy redaction,
                                IEnumerable<string>? internalDomainSuffixes = null,
                                Execution.IProcessRunner? runner = null)
        => _http = new HttpDiagnosticAdapter(redaction, internalDomainSuffixes, runner);

    public async Task<NormalizedResult> RunAsync(TlsRequest request, CapabilitySnapshot capability,
                                                 CancellationToken ct = default)
    {
        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out var uri) || uri.Scheme != "https")
            throw new ArgumentException("A TLS test needs an absolute https:// URL.", nameof(request));

        var probe = new CurlRequest
        {
            Url = request.Url,
            HeadOnly = true,
            FollowRedirects = false,
            Compressed = false,
            IpFamily = request.IpFamily,
            ProxyUrl = request.ProxyUrl,
            ProxyAuth = request.ProxyAuth,
            CaCertPath = request.CaCertPath,
            MaxTimeSeconds = request.TimeoutSeconds
        };

        var result = await _http.RunAsync(probe, capability, ct, TestType.Tls);

        // Optional cross-check: if verification is the only thing failing, saying so explicitly saves
        // an L2 escalation. --insecure is never a default and never changes the reported status.
        if (request.AlsoTryInsecure && result.Errors.Contains(ErrorClass.CERTIFICATE_ERROR))
        {
            var insecure = new CurlRequest
            {
                Url = request.Url,
                HeadOnly = true,
                FollowRedirects = false,
                Compressed = false,
                IpFamily = request.IpFamily,
                ProxyUrl = request.ProxyUrl,
                ProxyAuth = request.ProxyAuth,
                InsecureTls = true,
                MaxTimeSeconds = request.TimeoutSeconds
            };

            var unverified = await _http.RunAsync(insecure, capability, ct, TestType.Tls);
            result.Evidence.Add(new EvidenceItem(
                "tls.insecure-crosscheck", "status",
                unverified.Status == ResultStatus.Success
                    ? "Handshake succeeds when certificate verification is disabled — the fault is trust, not connectivity."
                    : $"Handshake still fails without verification ({string.Join(", ", unverified.Errors)}) — the fault is not trust alone."));
        }

        return result;
    }
}
