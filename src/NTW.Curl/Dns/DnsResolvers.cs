using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;
using NTW.Core.Model;
using NTW.Curl.Execution;

namespace NTW.Curl.Dns;

public sealed record DnsQuery(string Name, string? Server = null, int TimeoutSeconds = 10);

public sealed record DnsLookup(DnsParsed? Parsed, ErrorClass? Error, string RawOutput, bool Available = true,
                               string? UnavailableReason = null);

public interface IDnsResolver
{
    DnsResolverKind Kind { get; }

    /// <summary>False when this mechanism cannot serve the query at all (e.g. a specific server was asked for).</summary>
    bool CanQuerySpecificServer { get; }

    Task<DnsLookup> ResolveAsync(DnsQuery query, CancellationToken ct = default);
}

/// <summary>
/// Spec §5.1 / §7 — primary resolver. Uses the native .NET API, so there is no localized text to
/// parse; the trade-off is that it always uses the client's configured resolvers.
/// </summary>
public sealed class SystemDnsResolver : IDnsResolver
{
    public DnsResolverKind Kind => DnsResolverKind.SystemNative;
    public bool CanQuerySpecificServer => false;

    public async Task<DnsLookup> ResolveAsync(DnsQuery query, CancellationToken ct = default)
    {
        var parsed = new DnsParsed
        {
            QueriedName = query.Name,
            ResolverKind = Kind,
            ResolverUsed = "System.Net.Dns (client-configured resolvers)"
        };

        var sw = Stopwatch.StartNew();
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(query.TimeoutSeconds));

            var entry = await System.Net.Dns.GetHostAddressesAsync(query.Name, timeout.Token);
            sw.Stop();
            parsed.LatencyMs = (int)sw.ElapsedMilliseconds;

            foreach (var address in entry)
            {
                if (address.AddressFamily == AddressFamily.InterNetwork) parsed.Ipv4.Add(address.ToString());
                else if (address.AddressFamily == AddressFamily.InterNetworkV6) parsed.Ipv6.Add(address.ToString());
            }

            return new DnsLookup(parsed, parsed.AnyAnswer ? null : ErrorClass.DNS_ERROR,
                                 $"System.Net.Dns -> {entry.Length} address(es)");
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            parsed.LatencyMs = (int)sw.ElapsedMilliseconds;
            return new DnsLookup(parsed, ErrorClass.DNS_TIMEOUT, "System.Net.Dns -> timeout");
        }
        catch (SocketException ex)
        {
            sw.Stop();
            parsed.LatencyMs = (int)sw.ElapsedMilliseconds;
            // TryAgain is what Windows reports when the resolver did not answer in time.
            var error = ex.SocketErrorCode == SocketError.TryAgain ? ErrorClass.DNS_TIMEOUT : ErrorClass.DNS_ERROR;
            return new DnsLookup(parsed, error, $"System.Net.Dns -> {ex.SocketErrorCode}");
        }
    }
}

/// <summary>
/// Spec §5.1 / §7 / §8 — queries a specific DNS server. Uses Resolve-DnsName with
/// ConvertTo-Json: structured output, identical on RU and EN Windows. Preferred over nslookup.
/// </summary>
public sealed class PowerShellDnsResolver : IDnsResolver
{
    private readonly IProcessRunner _runner;
    private readonly string _powershell;

    public PowerShellDnsResolver(IProcessRunner? runner = null, string? powershellPath = null)
    {
        _runner = runner ?? new SafeProcessRunner();
        _powershell = powershellPath ?? "powershell.exe";
    }

    public DnsResolverKind Kind => DnsResolverKind.PowerShellResolveDnsName;
    public bool CanQuerySpecificServer => true;

    public async Task<DnsLookup> ResolveAsync(DnsQuery query, CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
            return new DnsLookup(null, null, "", Available: false,
                                 UnavailableReason: "Resolve-DnsName is only available on Windows.");

        // Built as a fixed script with the name/server passed as separate literals; no shell involved.
        var script =
            "$ErrorActionPreference='Stop'; " +
            "$p=@{Name=$args[0];Type='A_AAAA';DnsOnly=$true;NoHostsFile=$true}; " +
            "if($args[1]){$p['Server']=$args[1]}; " +
            "Resolve-DnsName @p | Select-Object Name,QueryType,IPAddress,NameHost,TTL | " +
            "ConvertTo-Json -Depth 4 -Compress";

        var arguments = new List<string>
        {
            "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-Command", script, "--", query.Name, query.Server ?? ""
        };

        var sw = Stopwatch.StartNew();
        var run = await _runner.RunAsync(_powershell, arguments,
                                        TimeSpan.FromSeconds(query.TimeoutSeconds + 5), ct);
        sw.Stop();

        if (run.TimedOut)
            return new DnsLookup(null, ErrorClass.DNS_TIMEOUT, run.StdErr);

        var parsed = ParseJson(run.StdOut, query, (int)sw.ElapsedMilliseconds);
        if (parsed is null)
        {
            // Resolve-DnsName distinguishes "no such name" from "server did not respond" via the
            // exception type, but the message is localized — so we only classify on the exit code
            // and on whether any answer came back, and let the fallback resolver cross-check.
            var error = run.ExitCode == 0 ? ErrorClass.DNS_ERROR : ClassifyPowerShellFailure(run.StdErr);
            return new DnsLookup(null, error, string.IsNullOrWhiteSpace(run.StdErr) ? run.StdOut : run.StdErr);
        }

        return new DnsLookup(parsed, parsed.AnyAnswer ? null : ErrorClass.DNS_ERROR, run.StdOut);
    }

    /// <summary>Timeouts are the one case worth separating; matched on the non-localized exception type name.</summary>
    private static ErrorClass ClassifyPowerShellFailure(string stderr)
        => stderr.Contains("DNS_ERROR_RCODE_SERVER_FAILURE", StringComparison.OrdinalIgnoreCase)
           || stderr.Contains("timeout", StringComparison.OrdinalIgnoreCase)
            ? ErrorClass.DNS_TIMEOUT
            : ErrorClass.DNS_ERROR;

    internal static DnsParsed? ParseJson(string json, DnsQuery query, int latencyMs)
    {
        json = json.Trim();
        if (json.Length == 0) return null;

        JsonDocument document;
        try { document = JsonDocument.Parse(json); }
        catch (JsonException) { return null; }

        using (document)
        {
            var parsed = new DnsParsed
            {
                QueriedName = query.Name,
                ServerQueried = string.IsNullOrWhiteSpace(query.Server) ? null : query.Server,
                ResolverKind = DnsResolverKind.PowerShellResolveDnsName,
                ResolverUsed = "Resolve-DnsName" + (query.Server is null ? "" : $" -Server {query.Server}"),
                LatencyMs = latencyMs
            };

            // ConvertTo-Json emits a single object for one record and an array for several.
            var records = document.RootElement.ValueKind == JsonValueKind.Array
                ? document.RootElement.EnumerateArray().ToList()
                : new List<JsonElement> { document.RootElement };

            foreach (var record in records)
            {
                if (record.ValueKind != JsonValueKind.Object) continue;

                if (record.TryGetProperty("IPAddress", out var ip) && ip.ValueKind == JsonValueKind.String)
                {
                    var value = ip.GetString()!;
                    if (IPAddress.TryParse(value, out var address))
                    {
                        if (address.AddressFamily == AddressFamily.InterNetwork) parsed.Ipv4.Add(value);
                        else parsed.Ipv6.Add(value);
                    }
                }

                if (record.TryGetProperty("NameHost", out var cname) && cname.ValueKind == JsonValueKind.String)
                    parsed.CnameChain.Add(cname.GetString()!);

                if (record.TryGetProperty("TTL", out var ttl) && ttl.TryGetInt32(out var ttlValue))
                    parsed.MinTtlSeconds = parsed.MinTtlSeconds is { } current
                        ? Math.Min(current, ttlValue)
                        : ttlValue;
            }

            return parsed;
        }
    }
}

/// <summary>
/// Spec §8 — fallback for images with restricted PowerShell. nslookup output is localized, so only
/// IP-address shaped tokens are read and no status text is interpreted.
/// </summary>
public sealed class NslookupDnsResolver : IDnsResolver
{
    private static readonly Regex AddressLine = new(@"(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{4,}:[0-9a-fA-F]*)",
                                                    RegexOptions.Compiled);

    private readonly IProcessRunner _runner;
    private readonly string _nslookup;

    public NslookupDnsResolver(IProcessRunner? runner = null, string? nslookupPath = null)
    {
        _runner = runner ?? new SafeProcessRunner();
        _nslookup = nslookupPath ?? (OperatingSystem.IsWindows() ? "nslookup.exe" : "nslookup");
    }

    public DnsResolverKind Kind => DnsResolverKind.Nslookup;
    public bool CanQuerySpecificServer => true;

    public async Task<DnsLookup> ResolveAsync(DnsQuery query, CancellationToken ct = default)
    {
        var arguments = new List<string> { query.Name };
        if (!string.IsNullOrWhiteSpace(query.Server)) arguments.Add(query.Server!);

        var sw = Stopwatch.StartNew();
        var run = await _runner.RunAsync(_nslookup, arguments,
                                        TimeSpan.FromSeconds(query.TimeoutSeconds + 5), ct);
        sw.Stop();

        if (run.TimedOut) return new DnsLookup(null, ErrorClass.DNS_TIMEOUT, run.StdErr);

        var parsed = Parse(run.StdOut, query, (int)sw.ElapsedMilliseconds);
        return new DnsLookup(parsed, parsed.AnyAnswer ? null : ErrorClass.DNS_ERROR,
                             run.StdOut + run.StdErr);
    }

    internal static DnsParsed Parse(string stdout, DnsQuery query, int latencyMs)
    {
        var parsed = new DnsParsed
        {
            QueriedName = query.Name,
            ServerQueried = string.IsNullOrWhiteSpace(query.Server) ? null : query.Server,
            ResolverKind = DnsResolverKind.Nslookup,
            ResolverUsed = "nslookup (text output — localized, addresses only)",
            LatencyMs = latencyMs,
            FallbackReason = "Resolve-DnsName unavailable"
        };

        var lines = stdout.Replace("\r\n", "\n").Split('\n');

        // The first block describes the server that answered; answers come after a blank line.
        var answerSection = false;
        var serverAddresses = new List<string>();

        foreach (var line in lines)
        {
            if (line.Trim().Length == 0) { answerSection = true; continue; }

            foreach (Match match in AddressLine.Matches(line))
            {
                if (!IPAddress.TryParse(match.Value, out var address)) continue;
                var text = address.ToString();

                if (!answerSection) { serverAddresses.Add(text); continue; }
                if (address.AddressFamily == AddressFamily.InterNetwork)
                {
                    if (!parsed.Ipv4.Contains(text)) parsed.Ipv4.Add(text);
                }
                else if (!parsed.Ipv6.Contains(text))
                {
                    parsed.Ipv6.Add(text);
                }
            }
        }

        parsed.ServerQueried ??= serverAddresses.FirstOrDefault();
        return parsed;
    }
}
