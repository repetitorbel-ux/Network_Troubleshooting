namespace NTW.Core.Model;

public sealed class HttpParsed
{
    public int? StatusCode { get; set; }
    public string? HttpVersion { get; set; }
    public Dictionary<string, string> ResponseHeaders { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<int> RedirectChain { get; } = new();
    public long? ContentLength { get; set; }
    public bool UsedProxy { get; set; }
}

public sealed class TlsParsed
{
    public string? TlsVersion { get; set; }
    public string? CipherSuite { get; set; }
    public string? Alpn { get; set; }
    public string? SubjectCn { get; set; }
    public string? IssuerCn { get; set; }
    public string? IssuerOrganization { get; set; }
    public DateTimeOffset? NotBefore { get; set; }
    public DateTimeOffset? NotAfter { get; set; }
    public int? VerifyResult { get; set; }
    public List<string> ChainSubjects { get; } = new();
    public string? Sni { get; set; }
    /// <summary>True when the target host is inside the corporate perimeter (config-driven, §5.5).</summary>
    public bool TargetIsInternal { get; set; }
}

/// <summary>Which mechanism produced a DNS answer (§7 — native/structured sources are preferred).</summary>
public enum DnsResolverKind
{
    /// <summary>System.Net.Dns — native .NET API, no text parsing, uses the client's configured resolvers.</summary>
    SystemNative,
    /// <summary>Resolve-DnsName -Server ... | ConvertTo-Json — structured output, allows querying a specific server.</summary>
    PowerShellResolveDnsName,
    /// <summary>nslookup.exe — text output, differs per UI language. Fallback only.</summary>
    Nslookup,
    /// <summary>curl --dns-servers (requires AsynchDNS) — shows what curl itself would resolve.</summary>
    CurlDnsServers
}

public sealed class DnsParsed
{
    public string? ResolverUsed { get; set; }
    public DnsResolverKind ResolverKind { get; set; } = DnsResolverKind.SystemNative;
    /// <summary>The DNS server the query was sent to, when it could be chosen or observed.</summary>
    public string? ServerQueried { get; set; }
    public string QueriedName { get; set; } = "";
    public List<string> Ipv4 { get; } = new();
    public List<string> Ipv6 { get; } = new();
    public List<string> CnameChain { get; } = new();
    public int? LatencyMs { get; set; }
    public int? MinTtlSeconds { get; set; }
    /// <summary>Set when a fallback resolver had to be used because the preferred one was unavailable (§8).</summary>
    public string? FallbackReason { get; set; }
    public bool AnyAnswer => Ipv4.Count > 0 || Ipv6.Count > 0;
}

/// <summary>§5.3 — plain TCP reachability, produced by System.Net.Sockets (no CLI text parsing).</summary>
public sealed class TcpParsed
{
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string? RemoteEndpoint { get; set; }
    /// <summary>Peer address only, normalized to IPv4 when the socket reported an IPv4-mapped address.</summary>
    public string? RemoteAddress { get; set; }
    public string? LocalEndpoint { get; set; }
    public bool Connected { get; set; }
    /// <summary>Raw socket error name, e.g. ConnectionRefused / TimedOut / HostUnreachable.</summary>
    public string? SocketError { get; set; }
    public int? HandshakeMs { get; set; }
    public string AddressFamily { get; set; } = "";
}

/// <summary>§5.2 — result of running the same target over IPv4 and IPv6.</summary>
public sealed class IpFamilyComparison
{
    public bool Ipv6ConfiguredLocally { get; set; }
    public bool Ipv6RoutableLocally { get; set; }
    public ResultStatus? Ipv4Status { get; set; }
    public ResultStatus? Ipv6Status { get; set; }
    public int? Ipv4TotalMs { get; set; }
    public int? Ipv6TotalMs { get; set; }
    public string? Ipv4ResolvedIp { get; set; }
    public string? Ipv6ResolvedIp { get; set; }
}

/// <summary>§5.6/§5.8 — direct vs. via-proxy comparison for the same target.</summary>
public sealed class ProxyComparison
{
    public string? ProxyUrl { get; set; }
    public ResultStatus? DirectStatus { get; set; }
    public ResultStatus? ProxyStatus { get; set; }
    public int? DirectTotalMs { get; set; }
    public int? ProxyTotalMs { get; set; }
    public List<ErrorClass> DirectErrors { get; } = new();
    public List<ErrorClass> ProxyErrors { get; } = new();
}

public sealed class ProxyParsed
{
    public string? ProxyUrl { get; set; }
    public string? ProxyScheme { get; set; }
    /// <summary>Status line of the CONNECT tunnel, e.g. "HTTP/1.1 200 Connection established" (§5.6).</summary>
    public string? ConnectStatus { get; set; }
    public int? ConnectStatusCode { get; set; }
    /// <summary>Auth scheme actually negotiated with the proxy, taken from Proxy-Authenticate.</summary>
    public string? AuthScheme { get; set; }
    public List<string> OfferedAuthSchemes { get; } = new();
    public bool UsedCurrentWindowsUser { get; set; }
    public bool Authenticated { get; set; }
    public string? ProxyResolvedIp { get; set; }
    /// <summary>True when the request bypassed the proxy because of a NO_PROXY / --noproxy match.</summary>
    public bool Bypassed { get; set; }
    public ProxyComparison? Comparison { get; set; }
}
