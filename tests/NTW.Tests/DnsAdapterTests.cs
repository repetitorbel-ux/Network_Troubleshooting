using NTW.Core.Model;
using NTW.Core.Redaction;
using NTW.Curl.Dns;
using Xunit;

namespace NTW.Tests;

/// <summary>Fake resolver, so DNS behaviour is testable without touching the network.</summary>
internal sealed class StubResolver : IDnsResolver
{
    private readonly DnsLookup _lookup;
    public int Calls { get; private set; }
    public DnsQuery? LastQuery { get; private set; }

    public StubResolver(DnsResolverKind kind, DnsLookup lookup, bool canQuerySpecificServer = true)
    {
        Kind = kind;
        _lookup = lookup;
        CanQuerySpecificServer = canQuerySpecificServer;
    }

    public DnsResolverKind Kind { get; }
    public bool CanQuerySpecificServer { get; }

    public Task<DnsLookup> ResolveAsync(DnsQuery query, CancellationToken ct = default)
    {
        Calls++;
        LastQuery = query;
        return Task.FromResult(_lookup);
    }
}

public class DnsResolverParsingTests
{
    [Fact]
    public void Resolve_dnsname_json_object_is_parsed()
    {
        // ConvertTo-Json emits a bare object when there is exactly one record.
        const string json = """{"Name":"app.corp.local","QueryType":"A","IPAddress":"10.20.30.40","NameHost":null,"TTL":300}""";

        var parsed = PowerShellDnsResolver.ParseJson(json, new DnsQuery("app.corp.local", "10.0.0.1"), 12);

        Assert.NotNull(parsed);
        Assert.Equal(new[] { "10.20.30.40" }, parsed!.Ipv4);
        Assert.Empty(parsed.Ipv6);
        Assert.Equal(300, parsed.MinTtlSeconds);
        Assert.Equal("10.0.0.1", parsed.ServerQueried);
        Assert.Equal(DnsResolverKind.PowerShellResolveDnsName, parsed.ResolverKind);
    }

    [Fact]
    public void Resolve_dnsname_json_array_splits_v4_v6_and_cnames()
    {
        const string json = """
        [{"Name":"app.corp.local","QueryType":"CNAME","IPAddress":null,"NameHost":"real.corp.local","TTL":60},
         {"Name":"real.corp.local","QueryType":"A","IPAddress":"10.1.1.5","NameHost":null,"TTL":30},
         {"Name":"real.corp.local","QueryType":"AAAA","IPAddress":"2001:db8::5","NameHost":null,"TTL":120}]
        """;

        var parsed = PowerShellDnsResolver.ParseJson(json, new DnsQuery("app.corp.local"), 9);

        Assert.NotNull(parsed);
        Assert.Equal(new[] { "10.1.1.5" }, parsed!.Ipv4);
        Assert.Equal(new[] { "2001:db8::5" }, parsed.Ipv6);
        Assert.Equal(new[] { "real.corp.local" }, parsed.CnameChain);
        Assert.Equal(30, parsed.MinTtlSeconds);   // lowest TTL in the answer set
    }

    [Fact]
    public void Malformed_json_is_reported_as_unparseable_not_as_an_empty_answer()
        => Assert.Null(PowerShellDnsResolver.ParseJson("Resolve-DnsName : не удается найти", new DnsQuery("x"), 1));

    [Fact]
    public void Nslookup_text_is_parsed_by_address_shape_only()
    {
        // Russian-language output: no status text is interpreted, only IP-shaped tokens.
        const string output = """
        Сервер:  dc01.corp.local
        Address:  10.0.0.1

        Имя:     app.corp.local
        Addresses:  10.1.1.5
                  2001:db8::5
        """;

        var parsed = NslookupDnsResolver.Parse(output, new DnsQuery("app.corp.local"), 15);

        Assert.Equal(new[] { "10.1.1.5" }, parsed.Ipv4);
        Assert.Equal(new[] { "2001:db8::5" }, parsed.Ipv6);
        Assert.Equal("10.0.0.1", parsed.ServerQueried);   // taken from the pre-answer block
        Assert.NotNull(parsed.FallbackReason);
    }
}

public class DnsAdapterTests
{
    private static DnsParsed Answer(string ip, string resolver, DnsResolverKind kind)
    {
        var parsed = new DnsParsed { QueriedName = "app.corp.local", ResolverUsed = resolver, ResolverKind = kind, LatencyMs = 7 };
        parsed.Ipv4.Add(ip);
        return parsed;
    }

    [Fact]
    public async Task Without_a_specific_server_the_native_api_is_used()
    {
        var system = new StubResolver(DnsResolverKind.SystemNative,
            new DnsLookup(Answer("10.1.1.5", "System.Net.Dns", DnsResolverKind.SystemNative), null, "ok"), false);
        var structured = new StubResolver(DnsResolverKind.PowerShellResolveDnsName,
            new DnsLookup(null, null, "", Available: false));

        var adapter = new DnsDiagnosticAdapter(RedactionPolicy.CreateDefault(), system, structured);
        var result = await adapter.RunAsync(new DnsRequest { Name = "app.corp.local" }, Guid.NewGuid());

        Assert.Equal(ResultStatus.Success, result.Status);
        Assert.Equal(1, system.Calls);
        Assert.Equal(0, structured.Calls);   // §7: no process spawned when the native API suffices
    }

    [Fact]
    public async Task Nslookup_is_used_only_when_resolve_dnsname_is_unavailable()
    {
        var structured = new StubResolver(DnsResolverKind.PowerShellResolveDnsName,
            new DnsLookup(null, null, "", Available: false, UnavailableReason: "PowerShell restricted"));
        var fallback = new StubResolver(DnsResolverKind.Nslookup,
            new DnsLookup(Answer("10.1.1.5", "nslookup", DnsResolverKind.Nslookup), null, "raw"));
        var system = new StubResolver(DnsResolverKind.SystemNative,
            new DnsLookup(Answer("10.1.1.5", "System.Net.Dns", DnsResolverKind.SystemNative), null, "ok"), false);

        var adapter = new DnsDiagnosticAdapter(RedactionPolicy.CreateDefault(), system, structured, fallback);
        var result = await adapter.RunAsync(
            new DnsRequest { Name = "app.corp.local", Server = "10.0.0.1" }, Guid.NewGuid());

        Assert.Equal(1, fallback.Calls);
        Assert.Contains(result.Evidence, e => e.Label == "dns.resolver-fallback");
        Assert.Equal("PowerShell restricted", ((DnsParsed)result.ParsedResult!).FallbackReason);
    }

    [Fact]
    public async Task Differing_answers_between_server_and_client_resolvers_are_flagged()
    {
        var structured = new StubResolver(DnsResolverKind.PowerShellResolveDnsName,
            new DnsLookup(Answer("10.1.1.5", "Resolve-DnsName -Server 10.0.0.1", DnsResolverKind.PowerShellResolveDnsName), null, "ok"));
        var system = new StubResolver(DnsResolverKind.SystemNative,
            new DnsLookup(Answer("203.0.113.9", "System.Net.Dns", DnsResolverKind.SystemNative), null, "ok"), false);

        var adapter = new DnsDiagnosticAdapter(RedactionPolicy.CreateDefault(), system, structured);
        var result = await adapter.RunAsync(
            new DnsRequest { Name = "app.corp.local", Server = "10.0.0.1" }, Guid.NewGuid());

        var mismatch = Assert.Single(result.Evidence, e => e.Label == "dns.answer-mismatch");
        Assert.Contains("203.0.113.9", mismatch.Excerpt);
    }

    [Fact]
    public async Task Timeout_is_reported_as_dns_timeout_not_as_a_missing_record()
    {
        var system = new StubResolver(DnsResolverKind.SystemNative,
            new DnsLookup(new DnsParsed { QueriedName = "x", LatencyMs = 10_000 }, ErrorClass.DNS_TIMEOUT, "timeout"), false);

        var adapter = new DnsDiagnosticAdapter(RedactionPolicy.CreateDefault(), system);
        var result = await adapter.RunAsync(new DnsRequest { Name = "x" }, Guid.NewGuid());

        Assert.Equal(ResultStatus.Failure, result.Status);
        Assert.Contains(ErrorClass.DNS_TIMEOUT, result.Errors);
        Assert.DoesNotContain(ErrorClass.DNS_ERROR, result.Errors);
    }

    [Fact]
    public async Task Empty_name_is_rejected_before_any_lookup()
        => await Assert.ThrowsAsync<ArgumentException>(() =>
            new DnsDiagnosticAdapter(RedactionPolicy.CreateDefault())
                .RunAsync(new DnsRequest { Name = "  " }, Guid.NewGuid()));
}
