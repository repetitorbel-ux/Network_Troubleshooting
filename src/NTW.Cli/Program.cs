using NTW.Core.Model;
using NTW.Core.Storage;
using NTW.Curl;
using NTW.Curl.Dns;
using NTW.Curl.Proxy;
using NTW.Curl.Tcp;
using NTW.Curl.Tls;

// NTW runner (plan stages 2–5). Same core the WPF UI consumes; usable for Horizon smoke tests
// where a GUI is inconvenient.
//
//   ntw http  <url>        [--proxy URL] [--sspi] [--v4|--v6] [--head] [--dns SERVERS] [--raw]
//   ntw dns   <name>       [--server IP] [--no-crosscheck]
//   ntw tcp   <host:port>  [--v4|--v6] [--timeout N]
//   ntw tls   <https-url>  [--proxy URL] [--sspi] [--cacert PATH] [--try-insecure]
//   ntw proxy <url>        --proxy URL [--sspi] [--basic USER:PASS] [--no-proxy HOSTS] [--no-compare]
//   ntw ip    <url>                    (forced IPv4 vs forced IPv6 comparison)
//   ntw sysproxy                       (WinHTTP/PAC baseline; feature-flagged)
//
// A bare URL as the first argument still means "http", so stage-2 usage keeps working.

if (args.Length == 0 || args[0] is "-h" or "--help")
{
    Console.WriteLine("Usage: ntw <http|dns|tcp|tls|proxy|ip|sysproxy> <target> [options]");
    Console.WriteLine("       ntw <url> [--proxy URL] [--sspi] [--v4|--v6] [--head] [--dns SERVERS] [--raw]");
    return 0;
}

var known = new[] { "http", "dns", "tcp", "tls", "proxy", "ip", "sysproxy" };
var command = known.Contains(args[0]) ? args[0] : "http";
var positional = known.Contains(args[0]) ? args.Skip(1).ToArray() : args;
var target = positional.FirstOrDefault(a => !a.StartsWith("--")) ?? "";
var options = positional.Where(a => a != target).ToArray();

string? Option(string name)
{
    var index = Array.IndexOf(options, name);
    return index >= 0 && index + 1 < options.Length ? options[index + 1] : null;
}
bool Flag(string name) => options.Contains(name);

var config = NtwConfig.Load(Path.Combine(AppContext.BaseDirectory, "ntw.config.json"));
var paths = AppPaths.Resolve(config).EnsureCreated();
Console.WriteLine($"NTW  data root: {paths.DataRoot}  (writable: {paths.IsWritable()})");

var orchestrator = new DiagnosticOrchestrator(config);

if (command == "sysproxy")
{
    var info = orchestrator.DetectSystemProxy();
    Console.WriteLine($"feature enabled : {info.FeatureEnabled}");
    Console.WriteLine($"source          : {info.Source}");
    Console.WriteLine($"proxy           : {info.ProxyUrl ?? "(none)"}");
    Console.WriteLine($"bypass list     : {info.BypassList ?? "(none)"}");
    return 0;
}

if (!await orchestrator.InitializeAsync())
{
    Console.Error.WriteLine($"[capability] {orchestrator.CapabilityError}");
    return 2;
}

var capability = orchestrator.Capability!;
Console.WriteLine($"curl: {capability.VersionLine}");
Console.WriteLine($"  ssl={capability.SslBackend}  AsynchDNS={capability.HasAsynchDns} SSPI={capability.HasSspi} " +
                  $"HTTP2={capability.HasHttp2} HTTP3={capability.HasHttp3} IPv6={capability.HasIpv6} NativeCA={capability.HasNativeCa}");
Console.WriteLine($"  integrity: {(capability.IntegrityVerified ? "verified" : "no known-good hash configured")} " +
                  $"sha256={capability.IntegritySha256 ?? "(n/a)"}");
Console.WriteLine();

var ipFamily = Flag("--v6") ? IpFamily.ForceV6 : Flag("--v4") ? IpFamily.ForceV4 : IpFamily.Auto;
NormalizedResult result;

switch (command)
{
    case "dns":
        result = await orchestrator.RunDnsAsync(new DnsRequest
        {
            Name = target,
            Server = Option("--server"),
            CrossCheckWithSystemResolver = !Flag("--no-crosscheck")
        });
        break;

    case "tcp":
    {
        var separator = target.LastIndexOf(':');
        if (separator <= 0 || !int.TryParse(target[(separator + 1)..], out var port))
        {
            Console.Error.WriteLine("tcp expects host:port");
            return 3;
        }
        result = await orchestrator.RunTcpAsync(new TcpRequest
        {
            Host = target[..separator],
            Port = port,
            IpFamily = ipFamily,
            TimeoutSeconds = int.TryParse(Option("--timeout"), out var t) ? t : 10
        });
        break;
    }

    case "tls":
        result = await orchestrator.RunTlsAsync(new TlsRequest
        {
            Url = target,
            IpFamily = ipFamily,
            ProxyUrl = Option("--proxy"),
            ProxyAuth = Flag("--sspi") ? ProxyAuthMode.CurrentWindowsUser : ProxyAuthMode.None,
            CaCertPath = Option("--cacert"),
            AlsoTryInsecure = Flag("--try-insecure")
        });
        break;

    case "proxy":
    {
        var request = new ProxyRequest
        {
            Url = target,
            ProxyUrl = Option("--proxy"),
            CompareWithDirect = !Flag("--no-compare")
        };
        if (Option("--basic") is { } basic && basic.Contains(':'))
        {
            request.ProxyAuth = ProxyAuthMode.Basic;
            request.ProxyUser = basic[..basic.IndexOf(':')];
            request.ProxyPassword = basic[(basic.IndexOf(':') + 1)..];
        }
        else
        {
            // §5.6: "use the current Windows user" is the default suggestion, not an opt-in.
            request.ProxyAuth = ProxyAuthMode.CurrentWindowsUser;
        }
        foreach (var host in (Option("--no-proxy") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries))
            request.NoProxyHosts.Add(host.Trim());

        result = await orchestrator.RunProxyAsync(request);
        break;
    }

    case "ip":
        result = await orchestrator.CompareIpFamiliesAsync(target);
        break;

    default:
    {
        var request = new CurlRequest
        {
            Url = target,
            IpFamily = ipFamily,
            HeadOnly = Flag("--head"),
            ProxyUrl = Option("--proxy"),
            DnsServers = Option("--dns")
        };
        if (Flag("--sspi")) request.ProxyAuth = ProxyAuthMode.CurrentWindowsUser;
        result = await orchestrator.RunHttpAsync(request);
        break;
    }
}

Console.WriteLine($"Test      : {result.TestType}");
Console.WriteLine($"Command   : {result.SanitizedCommand}");
Console.WriteLine($"Status    : {result.Status}");
Console.WriteLine($"Target    : {result.Target.Host}{(result.Target.Port is { } p ? ":" + p : "")} -> {result.Target.ResolvedIp ?? "?"}");
Console.WriteLine($"Timing    : dns={result.Duration.DnsMs}ms connect={result.Duration.ConnectMs}ms " +
                  $"tls={result.Duration.TlsMs}ms ttfb={result.Duration.TtfbMs}ms total={result.Duration.TotalMs}ms");
Console.WriteLine($"Errors    : {(result.Errors.Count == 0 ? "(none)" : string.Join(", ", result.Errors))}");
Console.WriteLine($"Observed  : {result.Observed}");
if (result.Suspected is not null) Console.WriteLine($"Suspected : {result.Suspected}");
Console.WriteLine($"Confidence: {result.Confidence}");
Console.WriteLine($"Next step : {result.NextStep}");
if (result.Excluded.Count > 0) Console.WriteLine($"Excluded  : {string.Join(", ", result.Excluded)}");

Console.WriteLine("Evidence  :");
foreach (var item in result.Evidence)
    Console.WriteLine($"  - [{item.Label}] {item.SourceField} = {item.Excerpt}");

switch (result.ParsedResult)
{
    case TlsParsed tls:
        Console.WriteLine($"TLS       : {tls.TlsVersion} {tls.CipherSuite} alpn={tls.Alpn} issuer={tls.IssuerCn} " +
                          $"subject={tls.SubjectCn} expires={tls.NotAfter:yyyy-MM-dd} verify={tls.VerifyResult} internal={tls.TargetIsInternal}");
        break;
    case DnsParsed dns:
        Console.WriteLine($"DNS       : resolver={dns.ResolverUsed} server={dns.ServerQueried ?? "(client default)"} " +
                          $"A=[{string.Join(", ", dns.Ipv4)}] AAAA=[{string.Join(", ", dns.Ipv6)}] ttl={dns.MinTtlSeconds}");
        break;
    case TcpParsed tcp:
        Console.WriteLine($"TCP       : connected={tcp.Connected} remote={tcp.RemoteEndpoint} " +
                          $"family={tcp.AddressFamily} socket={tcp.SocketError ?? "ok"}");
        break;
    case ProxyParsed proxy:
        Console.WriteLine($"Proxy     : {proxy.ProxyUrl} connect={proxy.ConnectStatus ?? "(no CONNECT observed)"} " +
                          $"auth={proxy.AuthScheme ?? "(none sent)"} offered=[{string.Join(", ", proxy.OfferedAuthSchemes)}] " +
                          $"sso={proxy.UsedCurrentWindowsUser} bypassed={proxy.Bypassed}");
        break;
    case IpFamilyComparison ip:
        Console.WriteLine($"IP family : v4={ip.Ipv4Status} ({ip.Ipv4TotalMs} ms) v6={ip.Ipv6Status?.ToString() ?? "not attempted"} " +
                          $"({ip.Ipv6TotalMs} ms) localIPv6={ip.Ipv6ConfiguredLocally}/routable={ip.Ipv6RoutableLocally}");
        break;
}

if (Flag("--raw"))
{
    Console.WriteLine();
    Console.WriteLine("--- sanitized raw output (AC-07) ---");
    Console.WriteLine(orchestrator.SanitizeRaw(result));
}

return result.Status == ResultStatus.Success ? 0 : 1;
