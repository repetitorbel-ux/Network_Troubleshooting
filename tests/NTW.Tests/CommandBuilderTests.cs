using NTW.Curl;
using Xunit;

namespace NTW.Tests;

public class CommandBuilderTests
{
    private static CapabilitySnapshot FullBuild() => CapabilityDetector.Parse(
        "curl 8.21.0 (x86_64-pc-win32) libcurl/8.21.0 LibreSSL/4.3.2 zlib-ng/1.3.1 nghttp2/1.70.0\n" +
        "Protocols: dict file ftp ftps http https imap imaps ldap ldaps pop3 pop3s smtp smtps telnet tftp\n" +
        "Features: alt-svc AsynchDNS brotli HSTS HTTP2 HTTP3 HTTPS-proxy IDN IPv6 Kerberos Largefile libz " +
        "NTLM NativeCA PSL SPNEGO SSL SSPI threadsafe TLS-SRP UnixSockets zstd\n",
        @"C:\ntw\tools\curl\curl.exe");

    private static CapabilitySnapshot MinimalBuild() => CapabilityDetector.Parse(
        "curl 7.88.1 (x86_64-pc-linux-gnu) libcurl/7.88.1 OpenSSL/3.0.20\n" +
        "Protocols: http https\n" +
        "Features: Largefile libz SSL\n",
        "/usr/bin/curl");

    [Fact]
    public void Parses_version_features_and_gates()
    {
        var cap = FullBuild();
        Assert.Equal("8.21.0", cap.CurlVersion);
        Assert.Equal("LibreSSL/4.3.2", cap.SslBackend);
        Assert.True(cap.HasAsynchDns);
        Assert.True(cap.HasSspi);
        Assert.True(cap.HasHttp3);
        Assert.True(cap.HasNativeCa);
        Assert.True(cap.SupportsScheme("HTTPS"));

        var minimal = MinimalBuild();
        Assert.False(minimal.HasAsynchDns);
        Assert.False(minimal.HasSspi);
        Assert.False(minimal.HasHttp2);
    }

    [Fact]
    public void Unsupported_options_are_dropped_and_reported() // AC-11
    {
        var request = new CurlRequest
        {
            Url = "https://intranet.example.com/health",
            DnsServers = "10.10.0.53",
            HttpVersion = HttpVersionPreference.Http3,
            IpFamily = IpFamily.ForceV6,
            ProxyUrl = "http://proxy.example.com:8080",
            ProxyAuth = ProxyAuthMode.CurrentWindowsUser
        };

        var built = CurlCommandBuilder.Build(request, MinimalBuild());

        Assert.DoesNotContain("--dns-servers", built.Arguments);
        Assert.DoesNotContain("--http3", built.Arguments);
        Assert.DoesNotContain("--ipv6", built.Arguments);
        Assert.DoesNotContain("--proxy-negotiate", built.Arguments);
        Assert.Equal(4, built.SkippedForCapability.Count);
    }

    [Fact]
    public void Sspi_transparent_auth_uses_current_user() // AC-23
    {
        var request = new CurlRequest
        {
            Url = "https://example.com/",
            ProxyUrl = "http://proxy.example.com:8080",
            ProxyAuth = ProxyAuthMode.CurrentWindowsUser
        };

        var built = CurlCommandBuilder.Build(request, FullBuild());

        Assert.Contains("--proxy-negotiate", built.Arguments);
        var index = built.Arguments.ToList().IndexOf("--proxy-user");
        Assert.Equal(":", built.Arguments[index + 1]);
        Assert.DoesNotContain("[REDACTED]", built.DisplayCommand); // ":" is not a secret
    }

    [Fact]
    public void Manual_proxy_credentials_are_masked_in_display() // §5.16
    {
        var request = new CurlRequest
        {
            Url = "https://example.com/",
            ProxyUrl = "http://proxy:8080",
            ProxyAuth = ProxyAuthMode.Basic,
            ProxyUser = "svc_user",
            ProxyPassword = "Sup3rSecret!"
        };

        var built = CurlCommandBuilder.Build(request, FullBuild());

        Assert.Contains("[REDACTED]", built.DisplayCommand);
        Assert.DoesNotContain("Sup3rSecret!", built.DisplayCommand);
        Assert.Contains("svc_user:Sup3rSecret!", built.Arguments); // real value only in the argv array
    }

    [Theory]
    [InlineData("https://example.com/ & calc.exe")]
    [InlineData("https://example.com/\" | whoami")]
    [InlineData("`whoami`")]
    [InlineData("file:///C:/Windows/win.ini")]
    [InlineData("not a url")]
    public void Malicious_or_invalid_urls_never_produce_a_shell_command(string url) // AC-15
    {
        var request = new CurlRequest { Url = url };
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https"))
        {
            Assert.Throws<ArgumentException>(() => CurlCommandBuilder.Build(request, FullBuild()));
            return;
        }

        var built = CurlCommandBuilder.Build(request, FullBuild());
        // The URL stays a single argv element; nothing is ever concatenated into a shell string.
        Assert.Contains(url, built.Arguments);
        Assert.Equal(1, built.Arguments.Count(a => a == url));
    }

    [Fact]
    public void Target_is_derived_with_default_ports()
    {
        Assert.Equal(443, CurlCommandBuilder.TargetOf(new CurlRequest { Url = "https://a.example.com/x" }).Port);
        Assert.Equal(80, CurlCommandBuilder.TargetOf(new CurlRequest { Url = "http://a.example.com/x" }).Port);
        Assert.Equal(8443, CurlCommandBuilder.TargetOf(new CurlRequest { Url = "https://a.example.com:8443/" }).Port);
    }
}
