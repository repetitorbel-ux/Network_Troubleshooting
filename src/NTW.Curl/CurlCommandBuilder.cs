using NTW.Core.Model;

namespace NTW.Curl;

public enum IpFamily { Auto, ForceV4, ForceV6 }
public enum HttpVersionPreference { Auto, Http1_1, Http2, Http3 }

public enum ProxyAuthMode
{
    None,
    /// <summary>§5.6 / AC-23 — transparent NTLM/Negotiate via SSPI with the current Windows user (default suggestion).</summary>
    CurrentWindowsUser,
    Basic
}

/// <summary>Structured request model — the UI edits this, never a command string (§5.12, §7).</summary>
public sealed class CurlRequest
{
    public string Url { get; set; } = "";
    public string Method { get; set; } = "GET";
    public Dictionary<string, string> Headers { get; } = new(StringComparer.OrdinalIgnoreCase);
    public string? Body { get; set; }
    public IpFamily IpFamily { get; set; } = IpFamily.Auto;
    public HttpVersionPreference HttpVersion { get; set; } = HttpVersionPreference.Auto;
    public bool FollowRedirects { get; set; } = true;
    public int MaxRedirects { get; set; } = 10;
    public int ConnectTimeoutSeconds { get; set; } = 10;
    public int MaxTimeSeconds { get; set; } = 30;

    public string? ProxyUrl { get; set; }
    public ProxyAuthMode ProxyAuth { get; set; } = ProxyAuthMode.None;
    public string? ProxyUser { get; set; }
    public string? ProxyPassword { get; set; }
    public bool NoProxy { get; set; }

    public string? DnsServers { get; set; }        // requires AsynchDNS (§5.1)
    public string? ResolveOverride { get; set; }   // host:port:addr — Phase 2 backend pinning (§5.8)
    public string? CaCertPath { get; set; }
    public bool InsecureTls { get; set; }          // diagnostic only, never a default
    public bool HeadOnly { get; set; }
    public bool Compressed { get; set; } = true;
}

public sealed record BuiltCommand(
    string Executable,
    IReadOnlyList<string> Arguments,
    string DisplayCommand,
    IReadOnlyList<string> SkippedForCapability);

/// <summary>
/// Spec §5.12 — turns the request model into argument-safe curl arguments, gating any option the
/// detected build does not support (AC-11) and producing a display string with secrets masked.
/// </summary>
public static class CurlCommandBuilder
{
    public static BuiltCommand Build(CurlRequest request, CapabilitySnapshot capability)
    {
        if (string.IsNullOrWhiteSpace(request.Url))
            throw new ArgumentException("URL is required.", nameof(request));
        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out var uri))
            throw new ArgumentException($"URL is not absolute/valid: {request.Url}", nameof(request));
        if (uri.Scheme is not ("http" or "https"))
            throw new ArgumentException($"Unsupported scheme for HTTP diagnostics: {uri.Scheme}", nameof(request));

        var args = new List<string>();
        var skipped = new List<string>();

        // Verbose + machine-readable timing block; -s suppresses the progress meter only.
        args.Add("--verbose");
        args.Add("--silent");
        args.Add("--show-error");
        args.Add("--write-out");
        args.Add(CurlOutputParser.WriteOutFormat);
        args.Add("--output");
        args.Add(OperatingSystem.IsWindows() ? "NUL" : "/dev/null");

        if (request.HeadOnly) args.Add("--head");
        else if (!string.Equals(request.Method, "GET", StringComparison.OrdinalIgnoreCase))
        {
            args.Add("--request");
            args.Add(request.Method.ToUpperInvariant());
        }

        foreach (var (name, value) in request.Headers)
        {
            args.Add("--header");
            args.Add($"{name}: {value}");
        }

        if (!string.IsNullOrEmpty(request.Body))
        {
            args.Add("--data-binary");
            args.Add(request.Body);
        }

        switch (request.IpFamily)
        {
            case IpFamily.ForceV4:
                args.Add("--ipv4");
                break;
            case IpFamily.ForceV6:
                if (capability.HasIpv6) args.Add("--ipv6");
                else skipped.Add("--ipv6 (build reports no IPv6 feature)");
                break;
        }

        switch (request.HttpVersion)
        {
            case HttpVersionPreference.Http1_1:
                args.Add("--http1.1");
                break;
            case HttpVersionPreference.Http2:
                if (capability.HasHttp2) args.Add("--http2");
                else skipped.Add("--http2 (not supported by this build)");
                break;
            case HttpVersionPreference.Http3:
                if (capability.HasHttp3) args.Add("--http3");
                else skipped.Add("--http3 (not supported by this build)");
                break;
        }

        if (request.FollowRedirects)
        {
            args.Add("--location");
            args.Add("--max-redirs");
            args.Add(request.MaxRedirects.ToString());
        }

        args.Add("--connect-timeout");
        args.Add(request.ConnectTimeoutSeconds.ToString());
        args.Add("--max-time");
        args.Add(request.MaxTimeSeconds.ToString());

        if (request.Compressed) args.Add("--compressed");

        if (request.NoProxy)
        {
            args.Add("--noproxy");
            args.Add("*");
        }
        else if (!string.IsNullOrWhiteSpace(request.ProxyUrl))
        {
            args.Add("--proxy");
            args.Add(request.ProxyUrl!);

            switch (request.ProxyAuth)
            {
                case ProxyAuthMode.CurrentWindowsUser:
                    if (capability.HasSspi && (capability.HasSpnego || capability.HasKerberos))
                    {
                        // AC-23: transparent SSO — ":" tells curl to use the current identity via SSPI.
                        args.Add("--proxy-negotiate");
                        args.Add("--proxy-user");
                        args.Add(":");
                    }
                    else if (capability.HasSspi)
                    {
                        args.Add("--proxy-ntlm");
                        args.Add("--proxy-user");
                        args.Add(":");
                    }
                    else
                    {
                        skipped.Add("transparent proxy auth (build reports no SSPI)");
                    }
                    break;

                case ProxyAuthMode.Basic:
                    args.Add("--proxy-basic");
                    args.Add("--proxy-user");
                    args.Add($"{request.ProxyUser}:{request.ProxyPassword}");
                    break;
            }
        }

        if (!string.IsNullOrWhiteSpace(request.DnsServers))
        {
            if (capability.HasAsynchDns)
            {
                args.Add("--dns-servers");
                args.Add(request.DnsServers!);
            }
            else
            {
                skipped.Add("--dns-servers (build reports no AsynchDNS/c-ares)");
            }
        }

        if (!string.IsNullOrWhiteSpace(request.ResolveOverride))
        {
            args.Add("--resolve");
            args.Add(request.ResolveOverride!);
        }

        if (!string.IsNullOrWhiteSpace(request.CaCertPath))
        {
            args.Add("--cacert");
            args.Add(request.CaCertPath!);
        }

        if (request.InsecureTls) args.Add("--insecure");

        args.Add(request.Url);

        return new BuiltCommand(
            capability.CurlPath,
            args,
            Display(capability.CurlPath, args, request),
            skipped);
    }

    /// <summary>Exact command model shown in the UI (§5.12) with credentials masked (§5.16).</summary>
    private static string Display(string exe, IReadOnlyList<string> args, CurlRequest request)
    {
        var parts = new List<string> { Quote(Path.GetFileName(exe)) };
        for (var i = 0; i < args.Count; i++)
        {
            var value = args[i];
            var previous = i > 0 ? args[i - 1] : "";
            if (previous is "--proxy-user" or "--header" && LooksSecret(previous, value, request))
                value = Core.Redaction.RedactionPolicy.Mask;
            else if (previous == "--write-out")
                value = "<ntw-timing-format>";   // keep the displayed command readable
            parts.Add(Quote(value));
        }
        return string.Join(' ', parts);
    }

    private static bool LooksSecret(string previous, string value, CurlRequest request)
        => previous == "--proxy-user"
               ? value != ":"                       // ":" carries no secret (SSPI current user)
               : value.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase)
                 || value.StartsWith("Cookie:", StringComparison.OrdinalIgnoreCase)
                 || value.StartsWith("Proxy-Authorization:", StringComparison.OrdinalIgnoreCase);

    private static string Quote(string s)
        => s.Any(char.IsWhiteSpace) || s.Contains('"') ? $"\"{s.Replace("\"", "\\\"")}\"" : s;

    public static TargetInfo TargetOf(CurlRequest request)
    {
        var uri = new Uri(request.Url);
        return new TargetInfo
        {
            Host = uri.Host,
            Port = uri.IsDefaultPort ? (uri.Scheme == "https" ? 443 : 80) : uri.Port,
            Scheme = uri.Scheme
        };
    }
}
