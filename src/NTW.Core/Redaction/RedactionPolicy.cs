using System.Text.RegularExpressions;
using NTW.Core.Model;

namespace NTW.Core.Redaction;

/// <summary>
/// Spec §5.16 / §10, plan stage 1.4 — fail-safe redaction.
/// Model is allowlist / default-deny: a header or field is exported verbatim only if some adapter
/// explicitly registered it as safe. The hardcoded secret list is a fast path, never the sole guard.
/// </summary>
public sealed class RedactionPolicy
{
    public const string Mask = "[REDACTED]";

    private static readonly string[] AlwaysSecretHeaders =
    {
        "authorization", "proxy-authorization", "cookie", "set-cookie",
        "www-authenticate", "proxy-authenticate", "x-api-key", "api-key"
    };

    private readonly Dictionary<TestType, HashSet<string>> _allowedHeaders = new();
    private readonly HashSet<string> _globalAllowedHeaders = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Adapters call this during registration (plan stages 3–8) to declare their safe fields.</summary>
    public RedactionPolicy Allow(TestType testType, params string[] headerNames)
    {
        if (!_allowedHeaders.TryGetValue(testType, out var set))
            _allowedHeaders[testType] = set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in headerNames) set.Add(h);
        return this;
    }

    public RedactionPolicy AllowGlobal(params string[] headerNames)
    {
        foreach (var h in headerNames) _globalAllowedHeaders.Add(h);
        return this;
    }

    public bool IsHeaderAllowed(TestType testType, string headerName)
    {
        if (AlwaysSecretHeaders.Contains(headerName.Trim().ToLowerInvariant())) return false; // fast path
        if (_globalAllowedHeaders.Contains(headerName.Trim())) return true;
        return _allowedHeaders.TryGetValue(testType, out var set) && set.Contains(headerName.Trim());
    }

    public IDictionary<string, string> RedactHeaders(TestType testType, IDictionary<string, string> headers)
    {
        var output = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in headers)
            output[key] = IsHeaderAllowed(testType, key) ? value : Mask;
        return output;
    }

    /// <summary>
    /// Line-oriented redaction of free-text output (curl verbose, logs). Header-looking lines are
    /// default-denied unless allowlisted; inline secret patterns are masked regardless.
    /// </summary>
    public string RedactText(TestType testType, string text)
    {
        if (string.IsNullOrEmpty(text)) return text;

        var lines = text.Replace("\r\n", "\n").Split('\n');
        for (var i = 0; i < lines.Length; i++)
            lines[i] = RedactLine(testType, lines[i]);

        var result = string.Join(Environment.NewLine, lines);
        return RedactInlinePatterns(result);
    }

    private string RedactLine(TestType testType, string line)
    {
        // curl verbose prefixes request/response headers with "> " / "< "
        var body = line;
        var prefix = "";
        if (body.Length > 2 && (body.StartsWith("> ") || body.StartsWith("< ")))
        {
            prefix = body[..2];
            body = body[2..];
        }

        var colon = body.IndexOf(':');
        if (colon <= 0) return line;

        var name = body[..colon];
        if (!LooksLikeHeaderName(name)) return line;
        if (IsHeaderAllowed(testType, name)) return line;

        return $"{prefix}{name}: {Mask}";
    }

    private static bool LooksLikeHeaderName(string name)
        => name.Length is > 0 and <= 64 && Regex.IsMatch(name, "^[A-Za-z][A-Za-z0-9-]*$");

    private static string RedactInlinePatterns(string text)
    {
        text = Regex.Replace(text, @"(?i)\bbearer\s+[A-Za-z0-9\-\._~\+/=]{8,}", $"Bearer {Mask}");
        text = Regex.Replace(text, @"(?i)\bbasic\s+[A-Za-z0-9\+/=]{8,}", $"Basic {Mask}");
        text = Regex.Replace(text, @"(?i)(password|passwd|secret|token|api[_-]?key)(\s*[=:]\s*)\S+", $"$1$2{Mask}");
        text = Regex.Replace(text, @"(?i)(https?://)([^/\s:@]+):([^/\s@]+)@", $"$1$2:{Mask}@");
        text = Regex.Replace(text,
            "-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            $"-----BEGIN PRIVATE KEY-----{Mask}-----END PRIVATE KEY-----",
            RegexOptions.Singleline);
        return text;
    }

    /// <summary>Baseline policy: only well-known, non-sensitive diagnostic headers are safe.</summary>
    public static RedactionPolicy CreateDefault()
        => new RedactionPolicy()
            .AllowGlobal("Content-Type", "Content-Length", "Content-Encoding", "Date", "Server",
                         "Location", "Connection", "Cache-Control", "Transfer-Encoding",
                         "Strict-Transport-Security", "Alt-Svc", "Vary", "Via", "Age", "ETag",
                         "Accept-Ranges", "X-Cache");
}
