using NTW.Core.Model;

namespace NTW.Core.Rules;

/// <summary>
/// Run history, needed by Compare (§5.8) and Repeated tests (§5.7) rules.
/// </summary>
public sealed class RunContext
{
    private readonly List<NormalizedResult> _history = new();
    public IReadOnlyList<NormalizedResult> History => _history;

    /// <summary>
    /// Starting point for §5.5. Deliberately a default, not a hardcoded truth: the real answer to
    /// "is TLS inspection present on external traffic" only appears in production (§23), so this
    /// list is expected to be overridden from configuration.
    /// </summary>
    public static readonly IReadOnlyCollection<string> DefaultExpectedPublicCaKeywords =
        new[]
        {
            "DigiCert", "GlobalSign", "Let's Encrypt", "ISRG", "Sectigo", "Comodo", "Entrust",
            "Amazon", "Google Trust", "Cloudflare", "Microsoft", "GoDaddy", "Starfield",
            "SSL Corporation", "Certum", "Buypass", "QuoVadis", "Thawte", "GeoTrust", "RapidSSL",
            "Actalis", "IdenTrust", "Baltimore", "USERTrust", "AAA Certificate Services", "ZeroSSL"
        };

    /// <summary>CAs expected on external destinations (§5.5, calibrated without a rebuild).</summary>
    public IReadOnlyCollection<string> ExpectedPublicCaKeywords { get; init; } = DefaultExpectedPublicCaKeywords;

    /// <summary>Issuer keywords of the known corporate inspection CA (§5.5) — empty until calibrated.</summary>
    public IReadOnlyCollection<string> InspectionCaKeywords { get; init; } = Array.Empty<string>();

    /// <summary>§5.2 — on an IPv4-only corporate LAN a missing IPv6 stack is normal, not a fault.</summary>
    public bool TreatMissingLocalIpv6AsNormal { get; init; } = true;

    public void Add(NormalizedResult r) => _history.Add(r);

    /// <summary>True when the issuer looks like the configured corporate inspection CA.</summary>
    public bool LooksLikeInspectionCa(string? issuer)
        => !string.IsNullOrWhiteSpace(issuer)
           && InspectionCaKeywords.Any(k => issuer!.Contains(k, StringComparison.OrdinalIgnoreCase));

    /// <summary>True when the issuer matches a CA we expect to see on external destinations.</summary>
    public bool IsExpectedPublicCa(string? issuer)
        => !string.IsNullOrWhiteSpace(issuer)
           && ExpectedPublicCaKeywords.Any(k => issuer!.Contains(k, StringComparison.OrdinalIgnoreCase));
}

/// <summary>Plan stage 1.3. Field shape is JSON-serializable as-is so Phase 2 (§20) can externalize rules.</summary>
public sealed class Rule
{
    public required string Id { get; init; }
    public required TestType[] AppliesTo { get; init; }
    public int Priority { get; init; } = 100;
    public required Func<NormalizedResult, RunContext, bool> When { get; init; }
    public required string Observed { get; init; }
    public string[] EvidenceRefs { get; init; } = Array.Empty<string>();
    public string[] Excludes { get; init; } = Array.Empty<string>();
    public string? Suspects { get; init; }
    public required string NextStep { get; init; }
    public Confidence Confidence { get; init; } = Confidence.Suspected;
}
