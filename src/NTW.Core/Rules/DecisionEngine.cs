using NTW.Core.Model;

namespace NTW.Core.Rules;

/// <summary>
/// Spec §5.9 / §6: rule-based analysis that must keep confirmed facts separate from hypotheses (AC-18).
/// MVP: built-in C# rule set; the rule shape is Phase-2-ready for external JSON/YAML (§20).
/// </summary>
public sealed class DecisionEngine
{
    private readonly List<Rule> _rules;

    public DecisionEngine(IEnumerable<Rule>? rules = null)
        => _rules = (rules ?? Enumerable.Empty<Rule>()).OrderBy(r => r.Priority).ToList();

    public IReadOnlyList<Rule> Rules => _rules;

    /// <summary>Applies matching rules in priority order and fills Observed/Evidence/Confidence/NextStep.</summary>
    public NormalizedResult Analyze(NormalizedResult result, RunContext context)
    {
        var matched = _rules
            .Where(r => r.AppliesTo.Contains(result.TestType))
            .Where(r => SafeMatch(r, result, context))
            .ToList();

        if (matched.Count == 0)
        {
            // No rule fired: never invent a root cause (§6).
            result.Observed ??= result.Status == ResultStatus.Success
                ? "Test completed; no diagnostic rule matched."
                : "Test failed; no diagnostic rule matched this signature.";
            result.Confidence = result.Status == ResultStatus.Success ? Confidence.Confirmed : Confidence.Unknown;
            result.NextStep ??= "Collect verbose evidence and escalate with the incident package.";
            return result;
        }

        var top = matched[0];
        result.Observed = top.Observed;
        result.Suspected = top.Suspects;
        result.Confidence = top.Confidence;
        result.NextStep = top.NextStep;

        foreach (var rule in matched)
        {
            foreach (var ex in rule.Excludes)
                if (!result.Excluded.Contains(ex)) result.Excluded.Add(ex);

            foreach (var field in rule.EvidenceRefs)
            {
                var excerpt = EvidenceExtractor.Extract(result, field);
                if (excerpt is not null)
                    result.Evidence.Add(new EvidenceItem(rule.Id, field, excerpt));
            }
        }

        return result;
    }

    private static bool SafeMatch(Rule rule, NormalizedResult r, RunContext ctx)
    {
        try { return rule.When(r, ctx); }
        catch { return false; } // a broken rule must never break a diagnostic run
    }
}
