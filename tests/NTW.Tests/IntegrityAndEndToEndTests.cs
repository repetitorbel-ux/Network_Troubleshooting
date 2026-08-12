using NTW.Core.Model;
using NTW.Core.Redaction;
using NTW.Core.Rules;
using NTW.Curl;
using NTW.Curl.Execution;
using Xunit;

namespace NTW.Tests;

internal sealed class FakeProcessRunner : IProcessRunner
{
    private readonly ProcessRunResult _result;
    public List<string>? LastArguments { get; private set; }

    public FakeProcessRunner(ProcessRunResult result) => _result = result;

    public Task<ProcessRunResult> RunAsync(string executable, IReadOnlyList<string> arguments,
                                           TimeSpan timeout, CancellationToken ct = default)
    {
        LastArguments = arguments.ToList();
        return Task.FromResult(_result);
    }
}

public class IntegrityTests
{
    [Fact]
    public async Task Mismatched_hash_blocks_execution_before_curl_runs() // AC-21
    {
        var file = Path.Combine(Path.GetTempPath(), $"fakecurl-{Guid.NewGuid():N}.bin");
        await File.WriteAllTextAsync(file, "pretend binary");
        try
        {
            var runner = new FakeProcessRunner(new ProcessRunResult(0, "curl 8.21.0", "", 5, false));
            var detection = await new CapabilityDetector(runner)
                .DetectAsync(file, expectedSha256: new string('0', 64));

            Assert.False(detection.Ok);
            Assert.Contains("integrity check FAILED", detection.Error);
            Assert.Null(runner.LastArguments); // curl was never executed
        }
        finally { File.Delete(file); }
    }

    [Fact]
    public async Task Matching_hash_is_verified_and_recorded()
    {
        var file = Path.Combine(Path.GetTempPath(), $"fakecurl-{Guid.NewGuid():N}.bin");
        await File.WriteAllTextAsync(file, "pretend binary");
        try
        {
            var hash = BinaryIntegrity.Sha256File(file);
            var runner = new FakeProcessRunner(new ProcessRunResult(0,
                "curl 8.21.0 (x86_64-pc-win32) libcurl/8.21.0 LibreSSL/4.3.2\nFeatures: SSPI AsynchDNS\n", "", 5, false));

            var detection = await new CapabilityDetector(runner).DetectAsync(file, hash);

            Assert.True(detection.Ok);
            Assert.True(detection.Snapshot!.IntegrityVerified);
            Assert.Equal(hash, detection.Snapshot.IntegritySha256);
            Assert.NotNull(runner.LastArguments);
        }
        finally { File.Delete(file); }
    }

    [Fact]
    public async Task Missing_binary_is_reported_not_thrown()
    {
        var detection = await new CapabilityDetector(
                new FakeProcessRunner(new ProcessRunResult(0, "", "", 0, false)))
            .DetectAsync(Path.Combine(Path.GetTempPath(), "definitely-missing-curl.exe"));
        Assert.False(detection.Ok);
        Assert.Contains("not found", detection.Error);
    }
}

public class EndToEndSliceTests
{
    private static readonly CapabilitySnapshot Capability = CapabilityDetector.Parse(
        "curl 8.21.0 (x86_64-pc-win32) libcurl/8.21.0 LibreSSL/4.3.2\n" +
        "Protocols: http https\n" +
        "Features: AsynchDNS HTTP2 HTTP3 IPv6 Kerberos NativeCA SPNEGO SSPI\n",
        @"C:\ntw\tools\curl\curl.exe");

    private const string Stdout = """
        
        NTW_WRITEOUT
        http_code=503
        http_version=2
        time_namelookup=0.010000
        time_connect=0.030000
        time_appconnect=0.090000
        time_starttransfer=0.150000
        time_total=0.160000
        num_redirects=0
        size_download=512
        remote_ip=10.20.30.40
        scheme=HTTPS
        ssl_verify_result=0
        """;

    private const string Stderr = """
        * Connected to app.corp.local (10.20.30.40) port 443
        * SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384
        *  subject: CN=app.corp.local
        *  issuer: O=Corp; CN=Corp Issuing CA 01
        *  expire date: Jan 15 08:00:00 2027 GMT
        < HTTP/2 503
        < content-type: text/html
        < set-cookie: SESSION=topsecretvalue; Path=/
        > Authorization: Bearer eyJsecrettoken
        """;

    [Fact]
    public async Task Adapter_produces_a_normalized_result_the_engine_can_conclude_on()
    {
        var runner = new FakeProcessRunner(new ProcessRunResult(0, Stdout, Stderr, 165, false));
        var adapter = new HttpDiagnosticAdapter(RedactionPolicy.CreateDefault(), new[] { ".corp.local" }, runner);

        var result = await adapter.RunAsync(
            new CurlRequest { Url = "https://app.corp.local/health" }, Capability);

        Assert.Equal(TestType.Http, result.TestType);
        Assert.Equal(ResultStatus.Partial, result.Status);
        Assert.Equal("10.20.30.40", result.Target.ResolvedIp);
        Assert.Equal(Capability.Id, result.CapabilitySnapshotId);
        Assert.Equal(150, result.Duration.TtfbMs);
        Assert.Contains(ErrorClass.HTTP_5XX, result.Errors);

        var analyzed = new DecisionEngine(BuiltInRules.All()).Analyze(result, new RunContext());
        Assert.Contains("5xx", analyzed.Observed!);
        Assert.Equal(Confidence.Confirmed, analyzed.Confidence);
        Assert.Contains("hypothesis.tls", analyzed.Excluded);
    }

    [Fact]
    public async Task Sanitized_raw_output_carries_no_secrets_but_keeps_diagnostics() // AC-07
    {
        var runner = new FakeProcessRunner(new ProcessRunResult(0, Stdout, Stderr, 165, false));
        var adapter = new HttpDiagnosticAdapter(RedactionPolicy.CreateDefault(), new[] { ".corp.local" }, runner);
        var result = await adapter.RunAsync(new CurlRequest { Url = "https://app.corp.local/health" }, Capability);

        var sanitized = RedactionPolicy.CreateDefault().RedactText(TestType.Http, result.RawResult);

        Assert.DoesNotContain("topsecretvalue", sanitized);
        Assert.DoesNotContain("eyJsecrettoken", sanitized);
        Assert.Contains("SSL connection using TLSv1.3", sanitized);
        Assert.Contains("HTTP/2 503", sanitized);
    }

    [Fact]
    public async Task Every_run_is_auditable_and_reproducible() // AC-12, AC-14 groundwork
    {
        var runner = new FakeProcessRunner(new ProcessRunResult(0, Stdout, Stderr, 165, false));
        var adapter = new HttpDiagnosticAdapter(RedactionPolicy.CreateDefault(), new[] { ".corp.local" }, runner);
        var result = await adapter.RunAsync(new CurlRequest { Url = "https://app.corp.local/health" }, Capability);

        Assert.NotEqual(Guid.Empty, result.RunId);
        Assert.NotEqual(default, result.Timestamp);
        Assert.False(string.IsNullOrWhiteSpace(result.SanitizedCommand));
        Assert.Contains("curl.exe", result.SanitizedCommand);
        Assert.Contains(result.Evidence, e => e.Label == "curl.exit-code");
    }
}
