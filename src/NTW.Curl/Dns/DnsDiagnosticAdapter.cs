using NTW.Core.Model;
using NTW.Core.Redaction;

namespace NTW.Curl.Dns;

public sealed class DnsRequest
{
    public string Name { get; set; } = "";

    /// <summary>Specific DNS server to query. Requires a resolver that supports it (§5.1).</summary>
    public string? Server { get; set; }

    public int TimeoutSeconds { get; set; } = 10;

    /// <summary>Also query the client's default resolvers, to compare the two answers (§5.1 cross-check).</summary>
    public bool CrossCheckWithSystemResolver { get; set; } = true;
}

/// <summary>
/// Spec §5.1, plan stage 3. Resolver selection order:
///   1. no specific server  → System.Net.Dns (native API, §7)
///   2. specific server     → Resolve-DnsName (structured JSON)
///   3. Resolve-DnsName unavailable → nslookup (text, addresses only)
/// The adapter records which mechanism answered and why, so evidence is never ambiguous.
/// </summary>
public sealed class DnsDiagnosticAdapter
{
    private readonly IDnsResolver _system;
    private readonly IDnsResolver _structured;
    private readonly IDnsResolver _fallback;
    private readonly RedactionPolicy _redaction;

    public DnsDiagnosticAdapter(RedactionPolicy redaction,
                                IDnsResolver? system = null,
                                IDnsResolver? structured = null,
                                IDnsResolver? fallback = null)
    {
        _redaction = redaction;
        _system = system ?? new SystemDnsResolver();
        _structured = structured ?? new PowerShellDnsResolver();
        _fallback = fallback ?? new NslookupDnsResolver();

        _redaction.Allow(TestType.Dns, "QueriedName", "ServerQueried", "ResolverUsed",
                         "Ipv4", "Ipv6", "CnameChain", "LatencyMs", "MinTtlSeconds", "FallbackReason");
    }

    public async Task<NormalizedResult> RunAsync(DnsRequest request, Guid capabilitySnapshotId,
                                                 CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(request.Name))
            throw new ArgumentException("A DNS name is required.", nameof(request));

        var result = new NormalizedResult
        {
            TestType = TestType.Dns,
            Target = new TargetInfo { Host = request.Name },
            CapabilitySnapshotId = capabilitySnapshotId
        };

        var query = new DnsQuery(request.Name, request.Server, request.TimeoutSeconds);
        var raw = new List<string>();
        DnsLookup lookup;

        if (string.IsNullOrWhiteSpace(request.Server))
        {
            lookup = await _system.ResolveAsync(query, ct);
            raw.Add($"[{_system.Kind}] {lookup.RawOutput}");
        }
        else
        {
            lookup = await _structured.ResolveAsync(query, ct);
            raw.Add($"[{_structured.Kind}] {(lookup.Available ? lookup.RawOutput : lookup.UnavailableReason)}");

            if (!lookup.Available || (lookup.Parsed is null && lookup.Error is null))
            {
                var reason = lookup.UnavailableReason ?? "structured resolver produced no parseable output";
                lookup = await _fallback.ResolveAsync(query, ct);
                raw.Add($"[{_fallback.Kind}] {lookup.RawOutput}");
                if (lookup.Parsed is not null) lookup.Parsed.FallbackReason = reason;
                result.Evidence.Add(new EvidenceItem("dns.resolver-fallback", "resolver", reason));
            }
        }

        var parsed = lookup.Parsed;
        result.ParsedResult = parsed;
        result.Duration = new PhaseTiming
        {
            DnsMs = parsed?.LatencyMs,
            TotalMs = parsed?.LatencyMs ?? 0
        };

        if (lookup.Error is { } error) result.Errors.Add(error);

        // Cross-check: a specific-server answer that differs from the client's default answer is a
        // finding in itself (stale record, split-horizon DNS, or a client pointed at the wrong server).
        if (parsed is not null && request.CrossCheckWithSystemResolver && !string.IsNullOrWhiteSpace(request.Server))
        {
            var reference = await _system.ResolveAsync(new DnsQuery(request.Name, null, request.TimeoutSeconds), ct);
            raw.Add($"[cross-check {_system.Kind}] {reference.RawOutput}");

            if (reference.Parsed is { } other && other.AnyAnswer && parsed.AnyAnswer)
            {
                var fromServer = parsed.Ipv4.Concat(parsed.Ipv6).OrderBy(x => x).ToList();
                var fromClient = other.Ipv4.Concat(other.Ipv6).OrderBy(x => x).ToList();
                if (!fromServer.SequenceEqual(fromClient))
                    result.Evidence.Add(new EvidenceItem(
                        "dns.answer-mismatch", "cross-check",
                        $"{request.Server} -> {string.Join(", ", fromServer)}; " +
                        $"client resolvers -> {string.Join(", ", fromClient)}"));
            }
        }

        result.RawResult = string.Join(Environment.NewLine, raw);
        result.SanitizedCommand = parsed?.ResolverUsed ?? "DNS lookup";
        result.Status = parsed?.AnyAnswer == true
            ? ResultStatus.Success
            : lookup.Error is null ? ResultStatus.Partial : ResultStatus.Failure;

        if (parsed is not null)
        {
            result.Evidence.Add(new EvidenceItem("dns.resolver", "parsed.ResolverUsed", parsed.ResolverUsed ?? "?"));
            if (parsed.AnyAnswer)
                result.Evidence.Add(new EvidenceItem("dns.answers", "parsed.Ipv4/Ipv6",
                    $"A: {(parsed.Ipv4.Count == 0 ? "(none)" : string.Join(", ", parsed.Ipv4))} | " +
                    $"AAAA: {(parsed.Ipv6.Count == 0 ? "(none)" : string.Join(", ", parsed.Ipv6))}"));
        }

        return result;
    }
}
