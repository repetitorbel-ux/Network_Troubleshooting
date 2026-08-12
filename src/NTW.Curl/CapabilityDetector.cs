using NTW.Curl.Execution;

namespace NTW.Curl;

/// <summary>Spec §5.11 — the snapshot every NormalizedResult references by id (plan stage 1.1).</summary>
public sealed class CapabilitySnapshot
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public DateTimeOffset DetectedAt { get; init; } = DateTimeOffset.Now;
    public string CurlPath { get; init; } = "";
    public string VersionLine { get; init; } = "";
    public string CurlVersion { get; init; } = "";
    public string SslBackend { get; init; } = "";
    public IReadOnlySet<string> Protocols { get; init; } = new HashSet<string>();
    public IReadOnlySet<string> Features { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public string? IntegritySha256 { get; init; }
    public bool IntegrityVerified { get; init; }

    // Feature gates consumed by the UI to disable unsupported options (AC-11).
    public bool HasAsynchDns => Features.Contains("AsynchDNS");   // gates §5.1 --dns-servers
    public bool HasSspi => Features.Contains("SSPI");             // gates §5.6 transparent NTLM/Kerberos
    public bool HasKerberos => Features.Contains("Kerberos");
    public bool HasSpnego => Features.Contains("SPNEGO");
    public bool HasHttp2 => Features.Contains("HTTP2");
    public bool HasHttp3 => Features.Contains("HTTP3");
    public bool HasIpv6 => Features.Contains("IPv6");
    public bool HasNativeCa => Features.Contains("NativeCA");
    public bool SupportsScheme(string scheme) => Protocols.Contains(scheme.ToLowerInvariant());
}

public sealed class CapabilityDetectionResult
{
    public CapabilitySnapshot? Snapshot { get; init; }
    public string? Error { get; init; }
    public bool Ok => Snapshot is not null && Error is null;
}

/// <summary>
/// Parses `curl --version` and verifies binary integrity before first use (§5.11, §10, AC-21).
/// </summary>
public sealed class CapabilityDetector
{
    private readonly IProcessRunner _runner;

    public CapabilityDetector(IProcessRunner? runner = null) => _runner = runner ?? new SafeProcessRunner();

    public async Task<CapabilityDetectionResult> DetectAsync(
        string curlPath,
        string? expectedSha256 = null,
        CancellationToken ct = default)
    {
        if (!File.Exists(curlPath) && Path.IsPathRooted(curlPath))
            return new CapabilityDetectionResult { Error = $"curl binary not found: {curlPath}" };

        // AC-21: integrity is a blocking step BEFORE the binary is used, when a known-good hash is configured.
        string? actualHash = null;
        var verified = false;
        if (File.Exists(curlPath))
        {
            actualHash = BinaryIntegrity.Sha256File(curlPath);
            if (!string.IsNullOrWhiteSpace(expectedSha256))
            {
                verified = BinaryIntegrity.HashesEqual(actualHash, expectedSha256);
                if (!verified)
                    return new CapabilityDetectionResult
                    {
                        Error = $"curl integrity check FAILED. expected={expectedSha256} actual={actualHash}. " +
                                "Refusing to execute a binary that does not match the approved build."
                    };
            }
        }

        var run = await _runner.RunAsync(curlPath, new[] { "--version" }, TimeSpan.FromSeconds(15), ct);
        if (run.ExitCode != 0 && string.IsNullOrWhiteSpace(run.StdOut))
            return new CapabilityDetectionResult { Error = $"`curl --version` failed (exit {run.ExitCode}): {run.StdErr.Trim()}" };

        return new CapabilityDetectionResult
        {
            Snapshot = Parse(run.StdOut, curlPath, actualHash, verified)
        };
    }

    public static CapabilitySnapshot Parse(string versionOutput, string curlPath,
                                           string? sha256 = null, bool verified = false)
    {
        var lines = versionOutput.Replace("\r\n", "\n").Split('\n');
        var versionLine = lines.FirstOrDefault(l => l.StartsWith("curl ", StringComparison.OrdinalIgnoreCase)) ?? "";

        var tokens = versionLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var curlVersion = tokens.Length > 1 ? tokens[1] : "";

        // The SSL backend is the first component after libcurl/x.y.z, e.g. "LibreSSL/4.3.2" or "OpenSSL/3.0.20".
        var sslBackend = tokens
            .SkipWhile(t => !t.StartsWith("libcurl/", StringComparison.OrdinalIgnoreCase))
            .Skip(1)
            .FirstOrDefault(t => t.Contains('/')) ?? "";

        var protocols = ReadListLine(lines, "Protocols:");
        var features = ReadListLine(lines, "Features:");

        return new CapabilitySnapshot
        {
            CurlPath = curlPath,
            VersionLine = versionLine.Trim(),
            CurlVersion = curlVersion,
            SslBackend = sslBackend,
            Protocols = new HashSet<string>(protocols.Select(p => p.ToLowerInvariant())),
            Features = new HashSet<string>(features, StringComparer.OrdinalIgnoreCase),
            IntegritySha256 = sha256,
            IntegrityVerified = verified
        };
    }

    private static List<string> ReadListLine(IEnumerable<string> lines, string prefix)
    {
        var line = lines.FirstOrDefault(l => l.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
        if (line is null) return new List<string>();
        return line[prefix.Length..]
            .Split(new[] { ' ', ',' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(t => t.Trim())
            .Where(t => t.Length > 0)
            .ToList();
    }
}
