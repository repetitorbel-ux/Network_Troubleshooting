using System.Net;
using System.Net.Sockets;
using NTW.Core.Model;
using NTW.Core.Redaction;
using NTW.Core.Rules;
using NTW.Curl;
using NTW.Curl.Execution;
using NTW.Curl.Ip;
using NTW.Curl.Proxy;
using NTW.Curl.Tcp;
using Xunit;

namespace NTW.Tests;

public class TcpAdapterTests
{
    private static TcpDiagnosticAdapter Adapter() => new(RedactionPolicy.CreateDefault());

    [Fact]
    public async Task Successful_connect_to_a_local_listener_is_reported_with_the_endpoint()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        try
        {
            var result = await Adapter().RunAsync(
                new TcpRequest { Host = "127.0.0.1", Port = port }, Guid.NewGuid());

            Assert.Equal(ResultStatus.Success, result.Status);
            Assert.Empty(result.Errors);
            var parsed = Assert.IsType<TcpParsed>(result.ParsedResult);
            Assert.True(parsed.Connected);
            Assert.Contains("127.0.0.1", parsed.RemoteEndpoint);
            Assert.Equal("127.0.0.1", result.Target.ResolvedIp);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task Closed_port_is_connection_refused_not_a_timeout()
    {
        // Bind and immediately release a port so nothing is listening on it.
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();

        var result = await Adapter().RunAsync(
            new TcpRequest { Host = "127.0.0.1", Port = port, TimeoutSeconds = 5 }, Guid.NewGuid());

        Assert.Equal(ResultStatus.Failure, result.Status);
        Assert.Contains(ErrorClass.CONNECTION_REFUSED, result.Errors);
        Assert.DoesNotContain(ErrorClass.TCP_TIMEOUT, result.Errors);
    }

    [Theory]
    [InlineData(SocketError.ConnectionRefused, IpFamily.Auto, ErrorClass.CONNECTION_REFUSED)]
    [InlineData(SocketError.TimedOut, IpFamily.Auto, ErrorClass.TCP_TIMEOUT)]
    [InlineData(SocketError.HostNotFound, IpFamily.Auto, ErrorClass.DNS_ERROR)]
    [InlineData(SocketError.NetworkUnreachable, IpFamily.ForceV6, ErrorClass.IPv6_ERROR)]
    [InlineData(SocketError.NetworkUnreachable, IpFamily.Auto, ErrorClass.TCP_TIMEOUT)]
    [InlineData(SocketError.AddressFamilyNotSupported, IpFamily.ForceV6, ErrorClass.IPv6_UNAVAILABLE_LOCAL)]
    public void Socket_errors_map_onto_error_classes_numerically(SocketError error, IpFamily family, ErrorClass expected)
        => Assert.Equal(expected, TcpDiagnosticAdapter.Classify(error, family));

    [Fact]
    public async Task Invalid_port_is_rejected_before_a_socket_is_opened()
        => await Assert.ThrowsAsync<ArgumentException>(() =>
            Adapter().RunAsync(new TcpRequest { Host = "localhost", Port = 0 }, Guid.NewGuid()));
}

public class IpFamilyProbeTests
{
    [Fact]
    public void Local_ipv6_detection_returns_a_consistent_state_and_explanation()
    {
        var state = IpFamilyProbe.DetectLocalIpv6();

        Assert.False(string.IsNullOrWhiteSpace(state.Detail));
        if (!state.Configured) Assert.False(state.Routable);   // cannot be routable without being configured
    }

    [Fact]
    public void Missing_local_ipv6_is_normal_and_not_an_ipv6_fault()   // §5.2
    {
        var local = new LocalIpv6State(false, false, "IPv4-only LAN");

        Assert.Equal(ErrorClass.IPv6_UNAVAILABLE_LOCAL,
            IpFamilyProbe.ClassifyIpv6Outcome(local, ResultStatus.Failure));
        Assert.Equal(ErrorClass.IPv6_ERROR,
            IpFamilyProbe.ClassifyIpv6Outcome(local, ResultStatus.Failure, treatMissingLocalAsNormal: false));
    }

    [Fact]
    public void Configured_and_routable_ipv6_that_fails_is_a_real_fault()
        => Assert.Equal(ErrorClass.IPv6_ERROR,
            IpFamilyProbe.ClassifyIpv6Outcome(new LocalIpv6State(true, true, "ok"), ResultStatus.Failure));

    [Fact]
    public void Successful_ipv6_leg_produces_no_error()
        => Assert.Null(IpFamilyProbe.ClassifyIpv6Outcome(new LocalIpv6State(true, true, "ok"), ResultStatus.Success));
}

public class ProxyParsingTests
{
    private const string ProxyVerbose = """
    * Trying 10.0.0.8:8080...
    * Connected to proxy.corp.local (10.0.0.8) port 8080
    * allocate connect buffer
    * Establish HTTP proxy tunnel to www.example.com:443
    > CONNECT www.example.com:443 HTTP/1.1
    > Host: www.example.com:443
    > Proxy-Authorization: Negotiate YIIC...
    < HTTP/1.1 200 Connection established
    * CONNECT phase completed
    * SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384
    < HTTP/1.1 200 OK
    """;

    [Fact]
    public void Connect_tunnel_status_and_sent_auth_scheme_are_extracted()
    {
        var parsed = CurlOutputParser.ParseProxy(ProxyVerbose, "http://proxy.corp.local:8080",
                                                 ProxyAuthMode.CurrentWindowsUser);

        Assert.Equal(200, parsed.ConnectStatusCode);
        Assert.Contains("Connection established", parsed.ConnectStatus);
        Assert.Equal("Negotiate", parsed.AuthScheme);
        Assert.True(parsed.UsedCurrentWindowsUser);
        Assert.True(parsed.Authenticated);
        Assert.Equal("http", parsed.ProxyScheme);
    }

    [Fact]
    public void Proxy_407_lists_the_offered_schemes_and_is_not_reported_as_authenticated()
    {
        const string verbose = """
        > CONNECT app.corp.local:443 HTTP/1.1
        < HTTP/1.1 407 Proxy Authentication Required
        < Proxy-Authenticate: Negotiate
        < Proxy-Authenticate: NTLM
        """;

        var parsed = CurlOutputParser.ParseProxy(verbose, "http://proxy.corp.local:8080", ProxyAuthMode.None);

        Assert.Equal(407, parsed.ConnectStatusCode);
        Assert.Equal(new[] { "Negotiate", "NTLM" }, parsed.OfferedAuthSchemes);
        Assert.False(parsed.Authenticated);
    }

    [Theory]
    [InlineData("intranet.corp.local", ".corp.local", true)]
    [InlineData("intranet.corp.local", "corp.local", true)]
    [InlineData("intranet.corp.local", "corp.localhost", false)]
    [InlineData("example.com", ".corp.local", false)]
    [InlineData("anything.test", "*", true)]
    public void No_proxy_matching_follows_host_and_dot_suffix_rules(string host, string entry, bool expected)
    {
        var request = new ProxyRequest { Url = $"https://{host}/" };
        request.NoProxyHosts.Add(entry);

        Assert.Equal(expected, ProxyDiagnosticAdapter.MatchesNoProxy(request, request.Url));
    }

    [Fact]
    public void Empty_no_proxy_list_never_bypasses()
        => Assert.False(ProxyDiagnosticAdapter.MatchesNoProxy(
            new ProxyRequest { Url = "https://example.com/" }, "https://example.com/"));
}

public class ProxyAdapterTests
{
    private static readonly CapabilitySnapshot NoSocks = CapabilityDetector.Parse(
        "curl 8.21.0 (x86_64-pc-win32) libcurl/8.21.0 LibreSSL/4.3.2\n" +
        "Protocols: http https\n" +
        "Features: AsynchDNS HTTP2 IPv6 Kerberos SPNEGO SSPI NativeCA HTTPS-proxy\n",
        "curl.exe");

    [Fact]
    public async Task Socks_proxy_on_a_build_without_socks_is_skipped_not_attempted()   // AC-11
    {
        var runner = new FakeProcessRunner(new ProcessRunResult(0, "", "", 1, false));
        var adapter = new ProxyDiagnosticAdapter(RedactionPolicy.CreateDefault(), null, runner);

        var result = await adapter.RunAsync(new ProxyRequest
        {
            Url = "https://example.com/",
            ProxyUrl = "socks5://proxy.corp.local:1080"
        }, NoSocks);

        Assert.Equal(ResultStatus.Skipped, result.Status);
        Assert.Null(runner.LastArguments);   // no process was started
        Assert.Contains(result.Evidence, e => e.Label == "capability.proxy-scheme");
    }

    [Fact]
    public async Task Missing_proxy_url_is_rejected()
        => await Assert.ThrowsAsync<ArgumentException>(() =>
            new ProxyDiagnosticAdapter(RedactionPolicy.CreateDefault())
                .RunAsync(new ProxyRequest { Url = "https://example.com/" }, NoSocks));

    [Fact]
    public void System_proxy_autodetect_is_off_until_the_feature_flag_is_set()   // §23 stays open
    {
        var disabled = SystemProxyDetector.Detect(featureEnabled: false);

        Assert.False(disabled.FeatureEnabled);
        Assert.False(disabled.Enabled);
        Assert.Null(disabled.ProxyUrl);

        // Enabled it must still never throw, whatever the host configuration is.
        var enabled = SystemProxyDetector.Detect(featureEnabled: true, new Uri("https://example.com/"));
        Assert.True(enabled.FeatureEnabled);
        Assert.False(string.IsNullOrWhiteSpace(enabled.Source));
    }
}

public class Stage35RuleTests
{
    private static readonly DecisionEngine Engine = new(BuiltInRules.All());

    private static NormalizedResult Analyze(NormalizedResult result, RunContext? context = null)
    {
        Engine.Analyze(result, context ?? new RunContext());
        return result;
    }

    [Fact]
    public void Known_inspection_ca_outranks_the_generic_unexpected_issuer_rule()
    {
        var tls = new TlsParsed { IssuerCn = "CORP TLS Inspection CA", VerifyResult = 0, TargetIsInternal = false };
        var result = Analyze(
            new NormalizedResult { TestType = TestType.Tls, Status = ResultStatus.Success, ParsedResult = tls },
            new RunContext { InspectionCaKeywords = new[] { "TLS Inspection" } });

        Assert.Contains("inspection CA", result.Observed);
        Assert.Equal(Confidence.Confirmed, result.Confidence);
    }

    [Fact]
    public void Inspection_rule_stays_silent_when_the_environment_is_not_calibrated()
    {
        var tls = new TlsParsed { IssuerCn = "CORP TLS Inspection CA", VerifyResult = 0, TargetIsInternal = false };
        var result = Analyze(
            new NormalizedResult { TestType = TestType.Tls, Status = ResultStatus.Success, ParsedResult = tls });

        // Falls back to the weaker "unexpected issuer" hypothesis rather than claiming certainty.
        Assert.Equal(Confidence.Likely, result.Confidence);
        Assert.Contains("unexpected", result.Observed);
    }

    [Fact]
    public void Direct_works_but_proxy_fails_points_at_the_proxy_not_the_path()
    {
        var proxy = new ProxyParsed
        {
            ProxyUrl = "http://proxy.corp.local:8080",
            Comparison = new ProxyComparison
            {
                DirectStatus = ResultStatus.Success,
                ProxyStatus = ResultStatus.Failure,
                DirectTotalMs = 40,
                ProxyTotalMs = 5000
            }
        };
        var result = Analyze(new NormalizedResult
        {
            TestType = TestType.Proxy,
            Status = ResultStatus.Failure,
            ParsedResult = proxy
        });

        Assert.Contains("reachable directly but not through the proxy", result.Observed);
        Assert.Contains("hypothesis.tcp-path", result.Excluded);
    }

    [Fact]
    public void Proxy_only_reachability_is_reported_as_normal_for_a_closed_lan()
    {
        var proxy = new ProxyParsed
        {
            Comparison = new ProxyComparison { ProxyStatus = ResultStatus.Success, DirectStatus = ResultStatus.Failure }
        };
        var result = Analyze(new NormalizedResult
        {
            TestType = TestType.Proxy,
            Status = ResultStatus.Success,
            ParsedResult = proxy
        });

        Assert.Contains("expected posture", result.Observed);
        Assert.Equal(Confidence.Confirmed, result.Confidence);
    }

    [Fact]
    public void Ipv4_ok_ipv6_broken_is_flagged_only_when_ipv6_exists_locally()
    {
        var broken = Analyze(new NormalizedResult
        {
            TestType = TestType.Compare,
            Status = ResultStatus.Success,
            ParsedResult = new IpFamilyComparison
            {
                Ipv6ConfiguredLocally = true,
                Ipv6RoutableLocally = true,
                Ipv4Status = ResultStatus.Success,
                Ipv6Status = ResultStatus.Failure
            }
        });
        Assert.Contains("fails over IPv6", broken.Observed);

        var ipv4Only = new NormalizedResult
        {
            TestType = TestType.Compare,
            Status = ResultStatus.Success,
            ParsedResult = new IpFamilyComparison
            {
                Ipv6ConfiguredLocally = false,
                Ipv4Status = ResultStatus.Success,
                Ipv6Status = null
            }
        };
        ipv4Only.Errors.Add(ErrorClass.IPv6_UNAVAILABLE_LOCAL);
        var normal = Analyze(ipv4Only);

        Assert.Contains("IPv4-only", normal.Observed);
        Assert.Equal(Confidence.Confirmed, normal.Confidence);
    }

    [Fact]
    public void Dns_answer_mismatch_evidence_drives_the_split_horizon_conclusion()
    {
        var result = new NormalizedResult { TestType = TestType.Dns, Status = ResultStatus.Success };
        result.Evidence.Add(new EvidenceItem("dns.answer-mismatch", "cross-check", "10.1.1.5 vs 203.0.113.9"));

        Analyze(result);

        Assert.Contains("different addresses", result.Observed);
        Assert.Equal(Confidence.Likely, result.Confidence);
    }

    [Fact]
    public void Successful_tcp_and_dns_tests_get_their_own_conclusions()
    {
        var dns = Analyze(new NormalizedResult
        {
            TestType = TestType.Dns,
            Status = ResultStatus.Success,
            ParsedResult = new DnsParsed { QueriedName = "app.corp.local" }
        });
        Assert.Contains("Name resolution succeeded", dns.Observed);

        var tcp = Analyze(new NormalizedResult
        {
            TestType = TestType.Tcp,
            Status = ResultStatus.Success,
            ParsedResult = new TcpParsed { Host = "app.corp.local", Port = 443, Connected = true }
        });
        Assert.Contains("TCP connection", tcp.Observed);
        Assert.Contains("hypothesis.packet-filter-drop", tcp.Excluded);
    }
}

public class ProxySsoReportingTests
{
    private static readonly CapabilitySnapshot NoSspi = CapabilityDetector.Parse(
        "curl 8.21.0 libcurl/8.21.0 LibreSSL/4.3.2\nProtocols: http https\nFeatures: AsynchDNS HTTP2 IPv6\n",
        "curl.exe");

    [Fact]
    public async Task Sso_is_not_claimed_when_the_build_cannot_do_sspi()
    {
        // curl fails to reach the proxy; what matters here is what we report about SSO.
        var runner = new FakeProcessRunner(new ProcessRunResult(7, "", "Failed to connect to proxy", 3, false));
        var adapter = new ProxyDiagnosticAdapter(RedactionPolicy.CreateDefault(), null, runner);

        var result = await adapter.RunAsync(new ProxyRequest
        {
            Url = "https://example.com/",
            ProxyUrl = "http://proxy.corp.local:8080",
            ProxyAuth = ProxyAuthMode.CurrentWindowsUser,
            CompareWithDirect = false
        }, NoSspi);

        var parsed = Assert.IsType<ProxyParsed>(result.ParsedResult);
        Assert.False(parsed.UsedCurrentWindowsUser);
        Assert.Contains(result.Evidence, e => e.Label == "proxy.sspi-unavailable");
    }
}
