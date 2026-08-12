using NTW.Core.Model;

namespace NTW.Core.Rules;

/// <summary>
/// MVP built-in rule set (plan stages 2–5). Rules state a fact (Observed) plus the evidence that
/// supports it, and only escalate to Confirmed when the observation alone is sufficient (AC-18).
/// </summary>
public static class BuiltInRules
{
    public static IReadOnlyList<Rule> All() => new[]
    {
        // ── TLS ────────────────────────────────────────────────────────────────
        new Rule
        {
            Id = "tls.internal-ca-on-external-host",
            AppliesTo = new[] { TestType.Http, TestType.Tls },
            Priority = 10,
            When = (r, ctx) => r.ParsedResult is TlsParsed t
                               && !t.TargetIsInternal
                               && !string.IsNullOrEmpty(t.IssuerCn)
                               && !ctx.ExpectedPublicCaKeywords.Any(ca =>
                                      (t.IssuerCn + " " + t.IssuerOrganization)
                                      .Contains(ca, StringComparison.OrdinalIgnoreCase)),
            Observed = "Certificate for an external host was issued by an unexpected (likely internal) CA.",
            EvidenceRefs = new[] { "parsed.IssuerCn", "parsed.IssuerOrganization", "parsed.SubjectCn", "target.Host" },
            Excludes = new[] { "hypothesis.certificate-expired" },
            Suspects = "TLS inspection / interception on outbound traffic.",
            NextStep = "Compare the issuer against the corporate TLS-inspection CA and confirm with the network security team.",
            Confidence = Confidence.Likely
        },
        new Rule
        {
            Id = "tls.internal-ca-on-internal-host",
            AppliesTo = new[] { TestType.Http, TestType.Tls },
            // Informational "this is normal" rules must never outrank a rule that explains a failure.
            Priority = 70,
            When = (r, _) => r.ParsedResult is TlsParsed { TargetIsInternal: true } t
                             && t.VerifyResult is 0,
            Observed = "Internal host presents an internal-PKI certificate that validates against the Windows trust store — expected behaviour.",
            EvidenceRefs = new[] { "parsed.IssuerCn", "parsed.VerifyResult" },
            Excludes = new[] { "hypothesis.tls-inspection", "hypothesis.missing-corporate-ca" },
            NextStep = "No action: internal PKI is working as designed.",
            Confidence = Confidence.Confirmed
        },
        new Rule
        {
            Id = "tls.certificate-expired",
            AppliesTo = new[] { TestType.Http, TestType.Tls },
            Priority = 5,
            When = (r, _) => r.ParsedResult is TlsParsed t
                             && t.NotAfter is { } exp && exp < DateTimeOffset.Now,
            Observed = "Server certificate has expired.",
            EvidenceRefs = new[] { "parsed.NotAfter", "parsed.SubjectCn" },
            Excludes = new[] { "hypothesis.tls-inspection", "hypothesis.network-path" },
            NextStep = "Renew the server certificate; escalate to the service owner, not to the network team.",
            Confidence = Confidence.Confirmed
        },
        new Rule
        {
            Id = "tls.verify-failed",
            AppliesTo = new[] { TestType.Http, TestType.Tls },
            Priority = 15,
            When = (r, _) => r.Errors.Contains(ErrorClass.CERTIFICATE_ERROR)
                             || (r.ParsedResult is TlsParsed t && t.VerifyResult is > 0),
            Observed = "TLS chain validation failed against the Windows certificate store.",
            EvidenceRefs = new[] { "parsed.VerifyResult", "parsed.IssuerCn", "errors" },
            Suspects = "Missing corporate/intermediate CA in the trust store, or an intercepting proxy whose CA is not trusted.",
            NextStep = "Check whether the issuing CA is present in the machine trust store on this VDI image.",
            Confidence = Confidence.Likely
        },

        // ── DNS ────────────────────────────────────────────────────────────────
        new Rule
        {
            Id = "dns.timeout",
            AppliesTo = new[] { TestType.Dns, TestType.Http },
            Priority = 10,
            When = (r, _) => r.Errors.Contains(ErrorClass.DNS_TIMEOUT),
            Observed = "Name resolution timed out.",
            EvidenceRefs = new[] { "parsed.ResolverUsed", "timing.DnsMs", "errors" },
            Excludes = new[] { "hypothesis.tcp-path", "hypothesis.tls" },
            Suspects = "Configured DNS server unreachable or not answering for this zone.",
            NextStep = "Repeat with an alternate DNS server (DNS A vs B compare) to separate resolver failure from zone failure.",
            Confidence = Confidence.Likely
        },
        new Rule
        {
            Id = "dns.nxdomain",
            AppliesTo = new[] { TestType.Dns, TestType.Http },
            Priority = 12,
            When = (r, _) => r.Errors.Contains(ErrorClass.DNS_ERROR),
            Observed = "Hostname could not be resolved.",
            EvidenceRefs = new[] { "target.Host", "parsed.ResolverUsed", "errors" },
            Suspects = "Wrong hostname, or the record exists only on an internal zone this resolver does not serve.",
            NextStep = "Resolve the same name against the internal DNS server explicitly and compare.",
            Confidence = Confidence.Likely
        },
        new Rule
        {
            Id = "ipv6.absent-locally",
            AppliesTo = new[] { TestType.Dns, TestType.Http, TestType.Compare },
            Priority = 30,
            When = (r, _) => r.Errors.Contains(ErrorClass.IPv6_UNAVAILABLE_LOCAL),
            Observed = "No usable local IPv6 address — the LAN is IPv4-only.",
            EvidenceRefs = new[] { "errors" },
            Excludes = new[] { "hypothesis.ipv6-routing-broken" },
            NextStep = "Normal finding on an IPv4-only corporate LAN; use the IPv4 path for further diagnosis.",
            Confidence = Confidence.Confirmed
        },
        new Rule
        {
            Id = "ipv6.present-but-unroutable",
            AppliesTo = new[] { TestType.Http, TestType.Compare },
            Priority = 25,
            When = (r, _) => r.Errors.Contains(ErrorClass.IPv6_ERROR)
                             && !r.Errors.Contains(ErrorClass.IPv6_UNAVAILABLE_LOCAL),
            Observed = "An IPv6 address is configured, but the IPv6 path does not complete.",
            EvidenceRefs = new[] { "errors", "timing.ConnectMs" },
            Suspects = "IPv6 routing/filtering gap while IPv4 works — hosts may stall on happy-eyeballs fallback.",
            NextStep = "Compare forced IPv4 vs forced IPv6 and report the IPv6 path to the network team.",
            Confidence = Confidence.Likely
        },

        // ── TCP ────────────────────────────────────────────────────────────────
        new Rule
        {
            Id = "tcp.refused",
            AppliesTo = new[] { TestType.Tcp, TestType.Http },
            Priority = 10,
            When = (r, _) => r.Errors.Contains(ErrorClass.CONNECTION_REFUSED),
            Observed = "TCP connection actively refused by the destination.",
            EvidenceRefs = new[] { "target.Host", "target.Port", "errors" },
            Excludes = new[] { "hypothesis.dns", "hypothesis.packet-filter-drop" },
            Suspects = "Service not listening on that port (routing and name resolution already worked).",
            NextStep = "Confirm with the application owner that the service listens on this port; no network change needed yet.",
            Confidence = Confidence.Confirmed
        },
        new Rule
        {
            Id = "tcp.timeout",
            AppliesTo = new[] { TestType.Tcp, TestType.Http },
            Priority = 11,
            When = (r, _) => r.Errors.Contains(ErrorClass.TCP_TIMEOUT),
            Observed = "TCP connect timed out with no response.",
            EvidenceRefs = new[] { "target.Host", "target.Port", "timing.ConnectMs", "errors" },
            Excludes = new[] { "hypothesis.dns" },
            Suspects = "Silent drop by a firewall/ACL, or the destination is unreachable.",
            NextStep = "Run tracert/pathping to the destination and provide the hop where the path stops.",
            Confidence = Confidence.Likely
        },
        new Rule
        {
            Id = "tcp.reset",
            AppliesTo = new[] { TestType.Tcp, TestType.Http },
            Priority = 12,
            When = (r, _) => r.Errors.Contains(ErrorClass.CONNECTION_RESET),
            Observed = "Established connection was reset.",
            EvidenceRefs = new[] { "errors", "raw" },
            Suspects = "Inline device (IPS/proxy/load balancer) terminating the session, or an abrupt server-side close.",
            NextStep = "Repeat direct vs proxy; if only one path resets, the resetting device is on that path.",
            Confidence = Confidence.Suspected
        },

        // ── Proxy ──────────────────────────────────────────────────────────────
        new Rule
        {
            Id = "proxy.auth-required",
            AppliesTo = new[] { TestType.Proxy, TestType.Http },
            Priority = 8,
            When = (r, _) => r.Errors.Contains(ErrorClass.PROXY_AUTH_ERROR),
            Observed = "Proxy rejected the request with an authentication error.",
            EvidenceRefs = new[] { "parsed.ProxyUrl", "parsed.AuthScheme", "errors" },
            Excludes = new[] { "hypothesis.proxy-unreachable" },
            Suspects = "NTLM/Negotiate (SSPI) single sign-on did not apply, or the account lacks proxy permission.",
            NextStep = "Retry with \"use current Windows user\" (SSPI) enabled; if it still fails, check the proxy group membership of the account.",
            Confidence = Confidence.Likely
        },
        new Rule
        {
            Id = "proxy.connect-failed",
            AppliesTo = new[] { TestType.Proxy, TestType.Http },
            Priority = 9,
            When = (r, _) => r.Errors.Contains(ErrorClass.PROXY_ERROR),
            Observed = "Proxy CONNECT did not succeed.",
            EvidenceRefs = new[] { "parsed.ProxyUrl", "parsed.ConnectStatus", "errors" },
            Suspects = "Proxy unreachable, or the destination is denied by proxy policy.",
            NextStep = "Compare direct vs proxy for the same target to separate proxy policy from network reachability.",
            Confidence = Confidence.Likely
        },

        // ── HTTP ───────────────────────────────────────────────────────────────
        new Rule
        {
            Id = "http.5xx",
            AppliesTo = new[] { TestType.Http },
            Priority = 40,
            When = (r, _) => r.Errors.Contains(ErrorClass.HTTP_5XX),
            Observed = "Server returned a 5xx response — the network path to the application is working.",
            EvidenceRefs = new[] { "parsed.StatusCode", "timing.TtfbMs" },
            Excludes = new[] { "hypothesis.dns", "hypothesis.tcp-path", "hypothesis.tls", "hypothesis.proxy" },
            Suspects = "Server-side/application fault.",
            NextStep = "Escalate to the application owner with the status code and TTFB; this is not a network incident.",
            Confidence = Confidence.Confirmed
        },
        new Rule
        {
            Id = "http.4xx",
            AppliesTo = new[] { TestType.Http },
            Priority = 41,
            When = (r, _) => r.Errors.Contains(ErrorClass.HTTP_4XX),
            Observed = "Server returned a 4xx response — transport, TLS and proxy path all completed.",
            EvidenceRefs = new[] { "parsed.StatusCode" },
            Excludes = new[] { "hypothesis.dns", "hypothesis.tcp-path", "hypothesis.tls" },
            Suspects = "Request/authorization problem rather than connectivity.",
            NextStep = "Verify URL, method and credentials with the application owner.",
            Confidence = Confidence.Confirmed
        },
        new Rule
        {
            Id = "http.ok-slow-ttfb",
            AppliesTo = new[] { TestType.Http },
            Priority = 60,
            When = (r, _) => r.Status == ResultStatus.Success
                             && r.Duration.TtfbMs is > 2000,
            Observed = "Request succeeded but time-to-first-byte exceeds 2 s.",
            EvidenceRefs = new[] { "timing.TtfbMs", "timing.ConnectMs", "timing.TlsMs", "timing.DnsMs" },
            Excludes = new[] { "hypothesis.connectivity-failure" },
            Suspects = "Server-side processing latency (connect/TLS phases were fast).",
            NextStep = "Repeat over an interval to separate a steady slowdown from intermittent spikes.",
            Confidence = Confidence.Likely
        },
        new Rule
        {
            Id = "http.ok",
            AppliesTo = new[] { TestType.Http },
            Priority = 90,
            When = (r, _) => r.Status == ResultStatus.Success,
            Observed = "End-to-end HTTP(S) request completed successfully.",
            EvidenceRefs = new[] { "parsed.StatusCode", "timing.TotalMs" },
            Excludes = new[] { "hypothesis.dns", "hypothesis.tcp-path", "hypothesis.tls", "hypothesis.proxy" },
            NextStep = "No fault observed from this client at this time; if users report failures, repeat in interval mode to catch intermittency.",
            Confidence = Confidence.Confirmed
        }
    };
}
