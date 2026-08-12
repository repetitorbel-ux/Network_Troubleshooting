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

public sealed class DnsParsed
{
    public string? ResolverUsed { get; set; }
    public List<string> Ipv4 { get; } = new();
    public List<string> Ipv6 { get; } = new();
    public int? LatencyMs { get; set; }
}

public sealed class ProxyParsed
{
    public string? ProxyUrl { get; set; }
    public string? ConnectStatus { get; set; }
    public string? AuthScheme { get; set; }
    public bool UsedCurrentWindowsUser { get; set; }
}
