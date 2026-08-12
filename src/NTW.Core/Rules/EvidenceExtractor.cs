using System.Reflection;
using NTW.Core.Model;

namespace NTW.Core.Rules;

/// <summary>
/// Resolves a rule's EvidenceRefs (e.g. "parsed.IssuerCn", "errors", "timing.TotalMs")
/// into a short human-readable excerpt taken from the normalized result.
/// </summary>
public static class EvidenceExtractor
{
    public static string? Extract(NormalizedResult result, string field)
    {
        if (string.IsNullOrWhiteSpace(field)) return null;

        var parts = field.Split('.', 2);
        switch (parts[0].ToLowerInvariant())
        {
            case "errors":
                return result.Errors.Count == 0 ? null : string.Join(", ", result.Errors);
            case "status":
                return result.Status.ToString();
            case "target":
                return parts.Length == 2 ? ReadMember(result.Target, parts[1]) : result.Target.Host;
            case "timing":
                return parts.Length == 2 ? ReadMember(result.Duration, parts[1]) : $"{result.Duration.TotalMs} ms";
            case "parsed":
                return result.ParsedResult is null || parts.Length != 2
                    ? null
                    : ReadMember(result.ParsedResult, parts[1]);
            case "raw":
                return Truncate(result.RawResult);
            case "command":
                return result.SanitizedCommand;
            default:
                return null;
        }
    }

    private static string? ReadMember(object obj, string path)
    {
        object? current = obj;
        foreach (var segment in path.Split('.'))
        {
            if (current is null) return null;
            var type = current.GetType();
            MemberInfo? member = type.GetProperty(segment,
                BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase);
            if (member is null) return null;
            current = ((PropertyInfo)member).GetValue(current);
        }

        return current switch
        {
            null => null,
            System.Collections.IEnumerable e and not string =>
                Truncate(string.Join(", ", e.Cast<object?>().Select(x => x?.ToString()))),
            _ => Truncate(current.ToString())
        };
    }

    private static string? Truncate(string? s, int max = 400)
        => s is null ? null : s.Length <= max ? s : s[..max] + " …";
}
