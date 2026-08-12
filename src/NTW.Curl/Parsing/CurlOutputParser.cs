using System.Globalization;
using System.Text.RegularExpressions;
using NTW.Core.Model;

namespace NTW.Curl;

/// <summary>
/// Spec §5.4/§5.5/§5.7 — parses curl's --write-out block (locale-independent, machine readable)
/// plus the verbose stream for TLS chain detail. Deliberately avoids parsing localized free text.
/// </summary>
public static class CurlOutputParser
{
    /// <summary>Stable, parseable timing/status block appended to stdout.</summary>
    public const string WriteOutFormat =
        "\nNTW_WRITEOUT\n" +
        "http_code=%{http_code}\n" +
        "http_version=%{http_version}\n" +
        "time_namelookup=%{time_namelookup}\n" +
        "time_connect=%{time_connect}\n" +
        "time_appconnect=%{time_appconnect}\n" +
        "time_starttransfer=%{time_starttransfer}\n" +
        "time_total=%{time_total}\n" +
        "num_redirects=%{num_redirects}\n" +
        "size_download=%{size_download}\n" +
        "remote_ip=%{remote_ip}\n" +
        "scheme=%{scheme}\n" +
        "ssl_verify_result=%{ssl_verify_result}\n";

    public static Dictionary<string, string> ParseWriteOut(string stdout)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var index = stdout.LastIndexOf("NTW_WRITEOUT", StringComparison.Ordinal);
        if (index < 0) return values;

        foreach (var line in stdout[index..].Split('\n').Skip(1))
        {
            var eq = line.IndexOf('=');
            if (eq <= 0) continue;
            values[line[..eq].Trim()] = line[(eq + 1)..].Trim();
        }
        return values;
    }

    public static PhaseTiming ParseTiming(IDictionary<string, string> writeOut)
    {
        int? Ms(string key) => Seconds(writeOut, key) is { } s ? (int)Math.Round(s * 1000) : null;

        var dns = Ms("time_namelookup");
        var connect = Ms("time_connect");
        var appconnect = Ms("time_appconnect");
        var start = Ms("time_starttransfer");
        var total = Ms("time_total") ?? 0;

        return new PhaseTiming
        {
            DnsMs = dns,
            // curl reports cumulative timestamps; expose per-phase durations.
            ConnectMs = connect is { } c && dns is { } d ? Math.Max(0, c - d) : connect,
            TlsMs = appconnect is { } a && a > 0 && connect is { } cc ? Math.Max(0, a - cc) : null,
            TtfbMs = start,
            TotalMs = total
        };
    }

    private static double? Seconds(IDictionary<string, string> writeOut, string key)
        => writeOut.TryGetValue(key, out var raw)
           && double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var value)
            ? value
            : null;

    public static HttpParsed ParseHttp(string verbose, IDictionary<string, string> writeOut, bool usedProxy)
    {
        var parsed = new HttpParsed
        {
            StatusCode = writeOut.TryGetValue("http_code", out var code) && int.TryParse(code, out var c) && c > 0 ? c : null,
            HttpVersion = writeOut.TryGetValue("http_version", out var v) && v.Length > 0 ? v : null,
            ContentLength = writeOut.TryGetValue("size_download", out var size) && long.TryParse(size, out var s) ? s : null,
            UsedProxy = usedProxy
        };

        foreach (var line in Lines(verbose))
        {
            if (!line.StartsWith("< ")) continue;
            var content = line[2..].Trim();

            var statusMatch = Regex.Match(content, @"^HTTP/[\d\.]+\s+(\d{3})");
            if (statusMatch.Success)
            {
                parsed.RedirectChain.Add(int.Parse(statusMatch.Groups[1].Value));
                continue;
            }

            var colon = content.IndexOf(':');
            if (colon > 0)
            {
                var name = content[..colon].Trim();
                var value = content[(colon + 1)..].Trim();
                parsed.ResponseHeaders[name] = value;
            }
        }

        return parsed;
    }

    /// <summary>
    /// Spec §5.6 — CONNECT tunnel status and the auth schemes the proxy offered. Read from the
    /// protocol lines of the verbose stream (status codes and header names are not localized).
    /// </summary>
    public static ProxyParsed ParseProxy(string verbose, string proxyUrl, ProxyAuthMode authMode)
    {
        var parsed = new ProxyParsed
        {
            ProxyUrl = proxyUrl,
            UsedCurrentWindowsUser = authMode == ProxyAuthMode.CurrentWindowsUser
        };

        if (Uri.TryCreate(proxyUrl, UriKind.Absolute, out var uri)) parsed.ProxyScheme = uri.Scheme;

        foreach (var raw in Lines(verbose))
        {
            var line = raw.Trim();

            // curl marks tunnel traffic with the same "< " prefix; CONNECT replies arrive first.
            if (line.StartsWith("< HTTP/", StringComparison.Ordinal) && parsed.ConnectStatus is null
                && verbose.Contains("CONNECT ", StringComparison.Ordinal))
            {
                parsed.ConnectStatus = line[2..].Trim();
                var code = Regex.Match(parsed.ConnectStatus, @"^HTTP/[\d\.]+\s+(\d{3})");
                if (code.Success) parsed.ConnectStatusCode = int.Parse(code.Groups[1].Value);
                continue;
            }

            var offered = Regex.Match(line, @"^<\s*Proxy-Authenticate:\s*(\S+)", RegexOptions.IgnoreCase);
            if (offered.Success)
            {
                var scheme = offered.Groups[1].Value.Trim();
                if (!parsed.OfferedAuthSchemes.Contains(scheme, StringComparer.OrdinalIgnoreCase))
                    parsed.OfferedAuthSchemes.Add(scheme);
                continue;
            }

            // Our own request line tells us which scheme curl actually sent (value stays redacted).
            var sent = Regex.Match(line, @"^>\s*Proxy-Authorization:\s*(\S+)", RegexOptions.IgnoreCase);
            if (sent.Success)
            {
                parsed.AuthScheme = sent.Groups[1].Value.Trim();
                continue;
            }

            var resolvedProxy = Regex.Match(line, @"Trying\s+([0-9a-fA-F\.:]+)");
            if (resolvedProxy.Success && parsed.ProxyResolvedIp is null && parsed.ProxyScheme is not null)
                parsed.ProxyResolvedIp = resolvedProxy.Groups[1].Value.Trim('[', ']');
        }

        parsed.Authenticated = parsed.ConnectStatusCode is >= 200 and < 300
                               || (parsed.AuthScheme is not null && parsed.ConnectStatusCode is not 407);
        return parsed;
    }

    public static TlsParsed? ParseTls(string verbose, IDictionary<string, string> writeOut,
                                      IEnumerable<string> internalSuffixes, string host)
    {
        if (!verbose.Contains("SSL connection using", StringComparison.OrdinalIgnoreCase)
            && !verbose.Contains("Server certificate", StringComparison.OrdinalIgnoreCase)
            && !verbose.Contains("TLS", StringComparison.Ordinal))
            return null;

        var tls = new TlsParsed
        {
            VerifyResult = writeOut.TryGetValue("ssl_verify_result", out var vr) && int.TryParse(vr, out var v) ? v : null,
            TargetIsInternal = internalSuffixes.Any(sfx =>
                !string.IsNullOrWhiteSpace(sfx) &&
                host.EndsWith(sfx.TrimStart('*'), StringComparison.OrdinalIgnoreCase))
        };

        foreach (var raw in Lines(verbose))
        {
            var line = raw.TrimStart('*', ' ').Trim();

            // "SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384"
            var conn = Regex.Match(line, @"SSL connection using\s+(\S+)\s*/\s*(\S+)");
            if (conn.Success)
            {
                tls.TlsVersion = conn.Groups[1].Value;
                tls.CipherSuite = conn.Groups[2].Value;
                continue;
            }

            var alpn = Regex.Match(line, @"ALPN(?:[:,]| offering| accepted)?.*?(h2|h3|http/1\.1)", RegexOptions.IgnoreCase);
            if (alpn.Success && tls.Alpn is null) tls.Alpn = alpn.Groups[1].Value;

            if (line.StartsWith("subject:", StringComparison.OrdinalIgnoreCase))
            {
                tls.SubjectCn = ExtractDnPart(line, "CN") ?? line[8..].Trim();
                tls.ChainSubjects.Add(line[8..].Trim());
            }
            else if (line.StartsWith("issuer:", StringComparison.OrdinalIgnoreCase))
            {
                tls.IssuerCn = ExtractDnPart(line, "CN");
                tls.IssuerOrganization = ExtractDnPart(line, "O");
            }
            else if (line.StartsWith("start date:", StringComparison.OrdinalIgnoreCase))
            {
                tls.NotBefore = ParseCurlDate(line[11..]);
            }
            else if (line.StartsWith("expire date:", StringComparison.OrdinalIgnoreCase))
            {
                tls.NotAfter = ParseCurlDate(line[12..]);
            }
            else if (line.StartsWith("SNI:", StringComparison.OrdinalIgnoreCase))
            {
                tls.Sni = line[4..].Trim();
            }
        }

        tls.Sni ??= host;
        return tls;
    }

    private static string? ExtractDnPart(string line, string key)
    {
        var match = Regex.Match(line, $@"(?:^|[;,/\s]){Regex.Escape(key)}=([^;,/]+)");
        return match.Success ? match.Groups[1].Value.Trim() : null;
    }

    /// <summary>curl prints certificate dates as "Jan 15 08:00:00 2026 GMT" (OpenSSL/LibreSSL style).</summary>
    private static readonly string[] CurlDateFormats =
    {
        "MMM d HH:mm:ss yyyy \\G\\M\\T",
        "MMM dd HH:mm:ss yyyy \\G\\M\\T",
        "MMM  d HH:mm:ss yyyy \\G\\M\\T",
        "MMM d HH:mm:ss yyyy",
        "MMM dd HH:mm:ss yyyy"
    };

    private static DateTimeOffset? ParseCurlDate(string raw)
    {
        var text = raw.Trim();
        if (DateTimeOffset.TryParseExact(text, CurlDateFormats, CultureInfo.InvariantCulture,
                                         DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                                         out var exact))
            return exact;

        return DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture,
                                       DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                                       out var value)
            ? value
            : null;
    }

    private static IEnumerable<string> Lines(string text)
        => text.Replace("\r\n", "\n").Split('\n');

    /// <summary>
    /// Maps a curl exit code plus HTTP status onto the §5.10 error classes. Exit codes are
    /// numeric and locale-independent — preferred over matching the message text.
    /// </summary>
    public static IEnumerable<ErrorClass> ClassifyErrors(int exitCode, int? httpStatus, bool timedOut, string stderr)
    {
        var errors = new List<ErrorClass>();

        switch (exitCode)
        {
            case 0: break;
            case 5:
            case 97: errors.Add(ErrorClass.PROXY_ERROR); break;
            case 6: errors.Add(ErrorClass.DNS_ERROR); break;
            case 7:
                errors.Add(stderr.Contains("refused", StringComparison.OrdinalIgnoreCase)
                    ? ErrorClass.CONNECTION_REFUSED
                    : ErrorClass.TCP_TIMEOUT);
                break;
            case 28: errors.Add(timedOut ? ErrorClass.TIMEOUT : ErrorClass.TCP_TIMEOUT); break;
            case 35: errors.Add(ErrorClass.TLS_ERROR); break;
            case 47: errors.Add(ErrorClass.REDIRECT_ERROR); break;
            case 51: errors.Add(ErrorClass.SNI_ERROR); break;
            case 52:
            case 56: errors.Add(ErrorClass.CONNECTION_RESET); break;
            case 60:
            case 77:
            case 83: errors.Add(ErrorClass.CERTIFICATE_ERROR); break;
            case 67: errors.Add(ErrorClass.AUTH_ERROR); break;
            default: errors.Add(ErrorClass.UNKNOWN); break;
        }

        if (httpStatus is >= 500) errors.Add(ErrorClass.HTTP_5XX);
        else if (httpStatus is 407) { errors.Add(ErrorClass.PROXY_AUTH_ERROR); errors.Add(ErrorClass.HTTP_4XX); }
        else if (httpStatus is 401) { errors.Add(ErrorClass.AUTH_ERROR); errors.Add(ErrorClass.HTTP_4XX); }
        else if (httpStatus is >= 400) errors.Add(ErrorClass.HTTP_4XX);

        return errors.Distinct();
    }
}
