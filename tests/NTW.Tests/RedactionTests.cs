using NTW.Core.Model;
using NTW.Core.Redaction;
using Xunit;

namespace NTW.Tests;

public class RedactionTests
{
    [Fact]
    public void Unknown_custom_headers_are_denied_by_default() // §5.16 allowlist model
    {
        var policy = RedactionPolicy.CreateDefault();
        var headers = new Dictionary<string, string>
        {
            ["Content-Type"] = "application/json",
            ["X-Internal-Token"] = "abc123",   // in no blocklist — must still be redacted
            ["Authorization"] = "Bearer eyJhbGciOi",
            ["Cookie"] = "SESSION=xyz"
        };

        var redacted = policy.RedactHeaders(TestType.Http, headers);

        Assert.Equal("application/json", redacted["Content-Type"]);
        Assert.Equal(RedactionPolicy.Mask, redacted["X-Internal-Token"]);
        Assert.Equal(RedactionPolicy.Mask, redacted["Authorization"]);
        Assert.Equal(RedactionPolicy.Mask, redacted["Cookie"]);
    }

    [Fact]
    public void Allowlisted_header_never_overrides_the_always_secret_fast_path()
    {
        var policy = RedactionPolicy.CreateDefault().Allow(TestType.Http, "Authorization", "X-Safe");
        Assert.False(policy.IsHeaderAllowed(TestType.Http, "Authorization"));
        Assert.True(policy.IsHeaderAllowed(TestType.Http, "X-Safe"));
    }

    [Fact]
    public void Verbose_output_is_sanitized_line_by_line() // AC-07
    {
        var policy = RedactionPolicy.CreateDefault();
        var verbose = string.Join('\n',
            "* Connected to proxy.example.com (10.1.2.3) port 8080",
            "> GET /api HTTP/1.1",
            "> Host: intranet.example.com",
            "> Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "> Proxy-Authorization: NTLM TlRMTVNTUAAB",
            "> X-Internal-Token: 9f8c7b6a5d4e3f21",
            "< HTTP/1.1 200 OK",
            "< Content-Type: application/json",
            "< Set-Cookie: SESSION=deadbeef; Path=/",
            "password=hunter2",
            "url: https://svc:Passw0rd@internal.example.com/x");

        var safe = policy.RedactText(TestType.Http, verbose);

        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiJ9", safe);
        Assert.DoesNotContain("TlRMTVNTUAAB", safe);
        Assert.DoesNotContain("9f8c7b6a5d4e3f21", safe);
        Assert.DoesNotContain("deadbeef", safe);
        Assert.DoesNotContain("hunter2", safe);
        Assert.DoesNotContain("Passw0rd", safe);

        // Diagnostically useful, non-sensitive lines survive.
        Assert.Contains("Connected to proxy.example.com (10.1.2.3) port 8080", safe);
        Assert.Contains("HTTP/1.1 200 OK", safe);
        Assert.Contains("Content-Type: application/json", safe);
    }

    [Fact]
    public void Private_keys_are_removed()
    {
        var policy = RedactionPolicy.CreateDefault();
        var text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END RSA PRIVATE KEY-----";
        var safe = policy.RedactText(TestType.Tls, text);
        Assert.DoesNotContain("MIIEvQIBADANBg", safe);
    }
}
