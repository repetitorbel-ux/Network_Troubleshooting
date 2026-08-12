using NTW.Core.Model;
using NTW.Core.Storage;
using NTW.Curl;

// NTW vertical-slice runner (plan stage 2). Same core the WPF UI consumes; usable for
// Horizon smoke tests where a GUI is inconvenient. Usage:
//   ntw <url> [--proxy http://host:port] [--sspi] [--v4|--v6] [--head] [--dns 10.0.0.1]

if (args.Length == 0 || args[0] is "-h" or "--help")
{
    Console.WriteLine("Usage: ntw <url> [--proxy URL] [--sspi] [--v4|--v6] [--head] [--dns SERVERS] [--raw]");
    return 0;
}

var config = NtwConfig.Load(Path.Combine(AppContext.BaseDirectory, "ntw.config.json"));
var paths = AppPaths.Resolve(config).EnsureCreated();

Console.WriteLine($"NTW  data root: {paths.DataRoot}  (writable: {paths.IsWritable()})");

var orchestrator = new DiagnosticOrchestrator(config);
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

var request = new CurlRequest { Url = args[0] };
var showRaw = false;
for (var i = 1; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--proxy" when i + 1 < args.Length: request.ProxyUrl = args[++i]; break;
        case "--sspi": request.ProxyAuth = ProxyAuthMode.CurrentWindowsUser; break;
        case "--v4": request.IpFamily = IpFamily.ForceV4; break;
        case "--v6": request.IpFamily = IpFamily.ForceV6; break;
        case "--head": request.HeadOnly = true; break;
        case "--dns" when i + 1 < args.Length: request.DnsServers = args[++i]; break;
        case "--raw": showRaw = true; break;
    }
}

var result = await orchestrator.RunHttpAsync(request);

Console.WriteLine($"Command   : {result.SanitizedCommand}");
Console.WriteLine($"Status    : {result.Status}");
Console.WriteLine($"Target    : {result.Target.Host}:{result.Target.Port} -> {result.Target.ResolvedIp ?? "?"}");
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

if (result.ParsedResult is TlsParsed tls)
    Console.WriteLine($"TLS       : {tls.TlsVersion} {tls.CipherSuite} alpn={tls.Alpn} issuer={tls.IssuerCn} " +
                      $"subject={tls.SubjectCn} expires={tls.NotAfter:yyyy-MM-dd} verify={tls.VerifyResult} internal={tls.TargetIsInternal}");

if (showRaw)
{
    Console.WriteLine();
    Console.WriteLine("--- sanitized raw output (AC-07) ---");
    Console.WriteLine(orchestrator.SanitizeRaw(result));
}

return result.Status == ResultStatus.Success ? 0 : 1;
