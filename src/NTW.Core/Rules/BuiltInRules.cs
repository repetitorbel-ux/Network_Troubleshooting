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
            // Strongest inspection signal: the issuer matches the CA the customer told us is theirs.
            // Empty by default, so this rule simply never fires until the environment is calibrated.
            Id = "tls.inspection-ca-confirmed",
            AppliesTo = new[] { TestType.Http, TestType.Tls },
            Priority = 8,
            When = (r, ctx) => r.ParsedResult is TlsParsed t
                               && (ctx.LooksLikeInspectionCa(t.IssuerCn)
                                   || ctx.LooksLikeInspectionCa(t.IssuerOrganization)),
            Observed = "Certificate was issued by the known corporate TLS-inspection CA.",
            EvidenceRefs = new[] { "parsed.IssuerCn", "parsed.IssuerOrganization", "target.Host" },
            Excludes = new[] { "hypothesis.certificate-expired", "hypothesis.dns" },
            Suspects = "Traffic to this destination is being inspected — pinned or non-browser clients will fail here.",
            NextStep = "Request an inspection bypass for this destination if the client cannot trust the inspection CA.",
            Confidence = Confidence.Confirmed
        },
        new Rule
        {
            Id = "tls.certificate-expiring-soon",
            AppliesTo = new[] { TestType.Http, TestType.Tls },
            Priority = 50,
            When = (r, _) => r.ParsedResult is TlsParsed t
                             && t.NotAfter is { } exp
                             && exp > DateTimeOffset.Now
                             && exp < DateTimeOffset.Now.AddDays(14),
            Observed = "Server certificate is valid but expires within 14 days.",
            EvidenceRefs = new[] { "parsed.NotAfter", "parsed.SubjectCn" },
            NextStep = "Warn the service owner about the upcoming expiry; not the cause of a current outage.",
            Confidence = Confidence.Confirmed
        },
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

        new Rule
        {
            Id = "tls.handshake-ok",
            AppliesTo = new[] { TestType.Tls },
            Priority = 90,
            When = (r, _) => r.Status == ResultStatus.Success,
            Observed = "TLS handshake completed and the certificate chain validated.",
            EvidenceRefs = new[] { "parsed.TlsVersion", "parsed.CipherSuite", "parsed.IssuerCn", "parsed.NotAfter", "timing.TlsMs" },
            Excludes = new[] { "hypothesis.tls", "hypothesis.missing-corporate-ca", "hypothesis.dns", "hypothesis.tcp-path" },
            NextStep = "TLS is not the fault; if the application still fails, look at HTTP status and proxy policy.",
            Confidence = Confidence.Confirmed
        },

        // ── DNS / proxy comparisons (stages 3 and 5) ───────────────────────────
        new Rule
        {
            Id = "dns.answer-mismatch",
            AppliesTo = new[] { TestType.Dns },
            Priority = 20,
            When = (r, _) => r.Evidence.Any(e => e.Label == "dns.answer-mismatch"),
            Observed = "The queried DNS server and the client's own resolvers return different addresses.",
            EvidenceRefs = new[] { "target.Host", "parsed.ServerQueried" },
            Suspects = "Split-horizon DNS, a stale cached record, or the client pointing at the wrong resolver.",
            NextStep = "Decide which answer is authoritative for this zone, then check which resolver the client is configured to use.",
            Confidence = Confidence.Likely
        },
        new Rule
        {
            Id = "dns.resolver-fallback-used",
            AppliesTo = new[] { TestType.Dns },
            Priority = 65,
            When = (r, _) => r.ParsedResult is DnsParsed { ResolverKind: DnsResolverKind.Nslookup },
            Observed = "The answer came from nslookup because structured DNS querying was unavailable.",
            EvidenceRefs = new[] { "parsed.ResolverUsed", "parsed.FallbackReason" },
            NextStep = "Treat the answer as valid but note that only addresses were read; record types were not interpreted.",
            Confidence = Confidence.Confirmed
        },
        new Rule
        {
            Id = "dns.ok",
            AppliesTo = new[] { TestType.Dns },
            Priority = 90,
            When = (r, _) => r.Status == ResultStatus.Success,
            Observed = "Name resolution succeeded.",
            EvidenceRefs = new[] { "parsed.Ipv4", "parsed.Ipv6", "timing.DnsMs" },
            Excludes = new[] { "hypothesis.dns" },
            NextStep = "DNS is not the fault; continue with TCP and TLS checks against the resolved address.",
            Confidence = Confidence.Confirmed
        },
        new Rule
        {
            Id = "tcp.ok",
            AppliesTo = new[] { TestType.Tcp },
            Priority = 90,
            When = (r, _) => r.Status == ResultStatus.Success,
            Observed = "TCP connection to the destination port succeeded.",
            EvidenceRefs = new[] { "target.Port", "parsed.RemoteEndpoint", "timing.ConnectMs" },
            Excludes = new[] { "hypothesis.dns", "hypothesis.tcp-path", "hypothesis.packet-filter-drop" },
            NextStep = "Transport is fine; if the application still fails, continue with TLS and HTTP checks.",
            Confidence = Confidence.Confirmed
        },
        new Rule
        {
            Id = "proxy.only-direct-works",
            AppliesTo = new[] { TestType.Proxy },
            Priority = 7,
            When = (r, _) => r.ParsedResult is ProxyParsed { Comparison: { } c }
                             && c.DirectStatus == ResultStatus.Success
                             && c.ProxyStatus != ResultStatus.Success,
            Observed = "The target is reachable directly but not through the proxy.",
            EvidenceRefs = new[] { "parsed.ProxyUrl", "parsed.ConnectStatus", "errors" },
            Excludes = new[] { "hypothesis.dns", "hypothesis.tcp-path" },
            Suspects = "Proxy policy, proxy authentication, or the proxy itself — not the network path to the destination.",
            NextStep = "Send the proxy the destination and the CONNECT status; ask whether policy allows this destination.",
            Confidence = Confidence.Confirmed
        },
        new Rule
        {
            Id = "proxy.only-proxy-works",
            AppliesTo = new[] { TestType.Proxy },
            Priority = 30,
            When = (r, _) => r.ParsedResult is ProxyParsed { Comparison: { } c }
                             && c.ProxyStatus == ResultStatus.Success
                             && c.DirectStatus != ResultStatus.Success,
            Observed = "The target works through the proxy while direct access is blocked — the expected posture for a closed LAN.",
            EvidenceRefs = new[] { "parsed.ProxyUrl", "timing.TotalMs" },
            Excludes = new[] { "hypothesis.proxy" },
            NextStep = "No action: clients must use the proxy for this destination. Check the client's proxy configuration if some hosts fail.",
            Confidence = Confidence.Confirmed
        },
        new Rule
        {
            Id = "proxy.bypassed-by-noproxy",
            AppliesTo = new[] { TestType.Proxy },
            Priority = 35,
            When = (r, _) => r.ParsedResult is ProxyParsed { Bypassed: true },
            Observed = "The destination matched the NO_PROXY list, so the proxy was intentionally bypassed.",
            EvidenceRefs = new[] { "target.Host", "parsed.ProxyUrl" },
            NextStep = "If the request should have used the proxy, correct the NO_PROXY list rather than the proxy settings.",
            Confidence = Confidence.Confirmed
        },
        new Rule
        {
            Id = "proxy.sso-worked",
            AppliesTo = new[] { TestType.Proxy },
            Priority = 80,
            When = (r, _) => r.Status == ResultStatus.Success
                             && r.ParsedResult is ProxyParsed { UsedCurrentWindowsUser: true, Authenticated: true },
            Observed = "Proxy authentication succeeded transparently as the current Windows user (NTLM/Negotiate via SSPI).",
            EvidenceRefs = new[] { "parsed.AuthScheme", "parsed.ConnectStatus" },
            Excludes = new[] { "hypothesis.proxy-auth" },
            NextStep = "No credential prompt is needed for this destination; single sign-on is working.",
            Confidence = Confidence.Confirmed
        },
        new Rule
        {
            Id = "compare.ipv4-ipv6-divergence",
            AppliesTo = new[] { TestType.Compare },
            Priority = 20,
            When = (r, _) => r.ParsedResult is IpFamilyComparison { Ipv6ConfiguredLocally: true } c
                             && c.Ipv4Status == ResultStatus.Success
                             && c.Ipv6Status is not null and not ResultStatus.Success,
            Observed = "The same target succeeds over IPv4 and fails over IPv6.",
            EvidenceRefs = new[] { "target.Host", "errors" },
            Suspects = "Broken IPv6 path while IPv6 is enabled on the client — clients may stall before falling back to IPv4.",
            NextStep = "Report the IPv6 path to the network team, or disable IPv6 on the affected image as a workaround.",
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
