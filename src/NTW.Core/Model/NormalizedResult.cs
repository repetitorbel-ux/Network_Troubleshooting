namespace NTW.Core.Model;

/// <summary>Spec §7 / plan stage 1.1 — the single data shape every adapter writes into.</summary>
public enum TestType
{
    Dns,
    Tcp,
    Http,
    Tls,
    Proxy,
    Compare
    // Mtu — reserved for Phase 2 together with spec §5.18. Intentionally NOT declared yet.
}

/// <summary>Spec §5.10. MTU_ERROR is deliberately absent until Phase 2 (§5.18).</summary>
public enum ErrorClass
{
    DNS_ERROR,
    DNS_TIMEOUT,
    TCP_TIMEOUT,
    CONNECTION_REFUSED,
    CONNECTION_RESET,
    PROXY_ERROR,
    PROXY_AUTH_ERROR,
    TLS_ERROR,
    CERTIFICATE_ERROR,
    SNI_ERROR,
    HTTP_4XX,
    HTTP_5XX,
    REDIRECT_ERROR,
    AUTH_ERROR,
    IPv4_ERROR,
    IPv6_ERROR,
    /// <summary>IPv6 is not configured locally at all — a normal condition on IPv4-only corporate LANs (§5.2).</summary>
    IPv6_UNAVAILABLE_LOCAL,
    TIMEOUT,
    UNKNOWN
}

public enum ResultStatus { Success, Failure, Partial, Skipped }

/// <summary>Spec §5.9.</summary>
public enum Confidence { Unknown, Suspected, Likely, Confirmed }

public sealed record TargetInfo
{
    public string Host { get; init; } = "";
    public int? Port { get; init; }
    public string? Scheme { get; init; }
    public string? ResolvedIp { get; init; }
}

public sealed record PhaseTiming
{
    public int? DnsMs { get; init; }
    public int? ConnectMs { get; init; }
    public int? TlsMs { get; init; }
    public int? TtfbMs { get; init; }
    public int TotalMs { get; init; }
}

public sealed record EvidenceItem(string Label, string SourceField, string Excerpt);

public sealed class NormalizedResult
{
    public Guid RunId { get; init; } = Guid.NewGuid();
    public TestType TestType { get; init; }
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.Now;
    public TargetInfo Target { get; init; } = new();
    public ResultStatus Status { get; set; } = ResultStatus.Skipped;
    public PhaseTiming Duration { get; set; } = new();

    /// <summary>Raw adapter/curl output BEFORE redaction. Never exported directly (§5.16).</summary>
    public string RawResult { get; set; } = "";

    /// <summary>Protocol-specific structure: HttpParsed | TlsParsed | DnsParsed | ProxyParsed | ...</summary>
    public object? ParsedResult { get; set; }

    public List<ErrorClass> Errors { get; } = new();
    public List<EvidenceItem> Evidence { get; } = new();
    public Confidence Confidence { get; set; } = Confidence.Unknown;
    public string? NextStep { get; set; }
    public string? Observed { get; set; }
    public List<string> Excluded { get; } = new();
    public string? Suspected { get; set; }

    /// <summary>Reference to a CapabilitySnapshot (§5.11) — a reference, not an inlined copy (plan stage 1.1).</summary>
    public Guid CapabilitySnapshotId { get; set; }

    /// <summary>Exact command model executed, already sanitized for display/export (§5.12, §10).</summary>
    public string? SanitizedCommand { get; set; }
}
