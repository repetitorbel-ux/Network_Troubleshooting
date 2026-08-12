using NTW.Core.Model;
using NTW.Core.Storage;
using NTW.Curl;
using Xunit;

namespace NTW.Tests;

public class ParserTests
{
    private const string Verbose = """
        * Trying 10.20.30.40:443...
        * Connected to intranet.corp.local (10.20.30.40) port 443
        * ALPN: curl offers h2,http/1.1
        * SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384
        * ALPN: server accepted h2
        * Server certificate:
        *  subject: C=DE; O=Corp; CN=intranet.corp.local
        *  start date: Jan 15 08:00:00 2026 GMT
        *  expire date: Jan 15 08:00:00 2027 GMT
        *  issuer: C=DE; O=Corp; CN=Corp Issuing CA 01
        *  SSL certificate verify ok.
        < HTTP/2 200
        < content-type: text/html; charset=utf-8
        < set-cookie: SESSION=abc; Path=/
        """;

    private const string WriteOut = """

        NTW_WRITEOUT
        http_code=200
        http_version=2
        time_namelookup=0.012000
        time_connect=0.045000
        time_appconnect=0.128000
        time_starttransfer=0.210000
        time_total=0.245000
        num_redirects=0
        size_download=15230
        remote_ip=10.20.30.40
        scheme=HTTPS
        ssl_verify_result=0
        """;

    [Fact]
    public void Writeout_timings_become_per_phase_durations()
    {
        var writeOut = CurlOutputParser.ParseWriteOut(WriteOut);
        var timing = CurlOutputParser.ParseTiming(writeOut);

        Assert.Equal(12, timing.DnsMs);
        Assert.Equal(33, timing.ConnectMs);   // 45 - 12
        Assert.Equal(83, timing.TlsMs);       // 128 - 45
        Assert.Equal(210, timing.TtfbMs);
        Assert.Equal(245, timing.TotalMs);
    }

    [Fact]
    public void Http_and_tls_details_are_parsed_from_verbose()
    {
        var writeOut = CurlOutputParser.ParseWriteOut(WriteOut);

        var http = CurlOutputParser.ParseHttp(Verbose, writeOut, usedProxy: false);
        Assert.Equal(200, http.StatusCode);
        Assert.Equal("text/html; charset=utf-8", http.ResponseHeaders["content-type"]);
        Assert.Equal(15230, http.ContentLength);

        var tls = CurlOutputParser.ParseTls(Verbose, writeOut, new[] { ".corp.local" }, "intranet.corp.local");
        Assert.NotNull(tls);
        Assert.Equal("TLSv1.3", tls!.TlsVersion);
        Assert.Equal("TLS_AES_256_GCM_SHA384", tls.CipherSuite);
        Assert.Equal("h2", tls.Alpn);
        Assert.Equal("intranet.corp.local", tls.SubjectCn);
        Assert.Equal("Corp Issuing CA 01", tls.IssuerCn);
        Assert.Equal("Corp", tls.IssuerOrganization);
        Assert.Equal(2027, tls.NotAfter!.Value.Year);
        Assert.Equal(0, tls.VerifyResult);
        Assert.True(tls.TargetIsInternal);
    }

    [Fact]
    public void Internal_suffix_matching_is_host_scoped()
    {
        var writeOut = CurlOutputParser.ParseWriteOut(WriteOut);
        var external = CurlOutputParser.ParseTls(Verbose, writeOut, new[] { ".corp.local" }, "www.example.com");
        Assert.False(external!.TargetIsInternal);
    }

    [Theory]
    [InlineData(6, null, ErrorClass.DNS_ERROR)]
    [InlineData(28, null, ErrorClass.TCP_TIMEOUT)]
    [InlineData(60, null, ErrorClass.CERTIFICATE_ERROR)]
    [InlineData(5, null, ErrorClass.PROXY_ERROR)]
    [InlineData(56, null, ErrorClass.CONNECTION_RESET)]
    [InlineData(0, 503, ErrorClass.HTTP_5XX)]
    [InlineData(0, 407, ErrorClass.PROXY_AUTH_ERROR)]
    [InlineData(0, 401, ErrorClass.AUTH_ERROR)]
    [InlineData(0, 404, ErrorClass.HTTP_4XX)]
    public void Exit_codes_map_to_error_classes(int exit, int? status, ErrorClass expected)
        => Assert.Contains(expected, CurlOutputParser.ClassifyErrors(exit, status, false, ""));

    [Fact]
    public void Refused_vs_timeout_is_distinguished_for_exit_7()
    {
        Assert.Contains(ErrorClass.CONNECTION_REFUSED,
            CurlOutputParser.ClassifyErrors(7, null, false, "Failed to connect: Connection refused"));
        Assert.Contains(ErrorClass.TCP_TIMEOUT,
            CurlOutputParser.ClassifyErrors(7, null, false, "Failed to connect: Host is unreachable"));
    }

    [Fact]
    public void Success_produces_no_error_classes()
        => Assert.Empty(CurlOutputParser.ClassifyErrors(0, 200, false, ""));
}

public class StorageTests
{
    [Fact]
    public void Portable_mode_keeps_data_next_to_the_executable() // §12, AC-17, AC-20
    {
        var baseDir = Path.Combine(Path.GetTempPath(), "ntw-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(baseDir);
        try
        {
            var paths = AppPaths.Resolve(new NtwConfig { StorageMode = StorageMode.Portable }, baseDir)
                                .EnsureCreated();

            Assert.Equal(Path.Combine(baseDir, "data"), paths.DataRoot);
            foreach (var dir in new[] { paths.Config, paths.Profiles, paths.Incidents, paths.Reports, paths.Logs, paths.Temp })
                Assert.True(Directory.Exists(dir), dir);
            Assert.True(paths.IsWritable());
        }
        finally
        {
            Directory.Delete(baseDir, true);
        }
    }

    [Fact]
    public void Custom_root_is_honoured_and_config_round_trips()
    {
        var root = Path.Combine(Path.GetTempPath(), "ntw-custom-" + Guid.NewGuid().ToString("N"));
        try
        {
            var config = new NtwConfig
            {
                StorageMode = StorageMode.Custom,
                CustomDataRoot = root,
                UiLanguage = "en",
                InternalDomainSuffixes = new[] { ".corp.local" },
                CurlExpectedSha256 = "abc"
            };
            var paths = AppPaths.Resolve(config).EnsureCreated();
            Assert.Equal(root, paths.DataRoot);

            config.Save(paths.ConfigFile);
            var loaded = NtwConfig.Load(paths.ConfigFile);
            Assert.Equal(StorageMode.Custom, loaded.StorageMode);
            Assert.Equal("en", loaded.UiLanguage);
            Assert.Equal(".corp.local", loaded.InternalDomainSuffixes.Single());
            Assert.False(loaded.IncludeOperatorIdentityInEvidence); // §23 safe default
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, true);
        }
    }

    [Fact]
    public void Broken_config_falls_back_to_defaults_instead_of_failing_startup() // AC-01
    {
        var file = Path.Combine(Path.GetTempPath(), $"ntw-bad-{Guid.NewGuid():N}.json");
        File.WriteAllText(file, "{ this is not json");
        try
        {
            var config = NtwConfig.Load(file);
            Assert.Equal(StorageMode.LocalAppData, config.StorageMode);
            Assert.Equal("ru", config.UiLanguage);
        }
        finally { File.Delete(file); }
    }
}
