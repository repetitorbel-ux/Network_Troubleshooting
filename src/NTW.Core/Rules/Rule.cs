using NTW.Core.Model;

namespace NTW.Core.Rules;

/// <summary>
/// Run history, needed by Compare (§5.8) and Repeated tests (§5.7) rules.
/// </summary>
public sealed class RunContext
{
    private readonly List<NormalizedResult> _history = new();
    public IReadOnlyList<NormalizedResult> History => _history;

    /// <summary>Config-driven list of CAs expected on external destinations (§5.5, calibrated without a rebuild).</summary>
    public IReadOnlyCollection<string> ExpectedPublicCaKeywords { get; init; } =
        new[]
        {
            "DigiCert", "GlobalSign", "Let's Encrypt", "ISRG", "Sectigo", "Comodo", "Entrust",
            "Amazon", "Google Trust", "Cloudflare", "Microsoft", "GoDaddy", "Starfield",
            "SSL Corporation", "Certum", "Buypass", "QuoVadis", "Thawte", "GeoTrust", "RapidSSL",
            "Actalis", "IdenTrust", "Baltimore", "USERTrust", "AAA Certificate Services", "ZeroSSL"
        };

    public void Add(NormalizedResult r) => _history.Add(r);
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
