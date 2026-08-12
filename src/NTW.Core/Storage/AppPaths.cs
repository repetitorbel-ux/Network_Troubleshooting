using System.Text.Json;

namespace NTW.Core.Storage;

/// <summary>
/// Spec §9/§12, plan stage 0. Data location is config-driven, never hardcoded, because
/// "which directories survive a Horizon logout" is still an open question (§23).
/// </summary>
public enum StorageMode
{
    /// <summary>%LOCALAPPDATA%\NetworkTroubleshootingWorkbench (default).</summary>
    LocalAppData,
    /// <summary>Next to the executable (portable ZIP / read-only share aware).</summary>
    Portable,
    /// <summary>Explicit corporate working directory from configuration.</summary>
    Custom
}

public sealed class NtwConfig
{
    public StorageMode StorageMode { get; set; } = StorageMode.LocalAppData;
    public string? CustomDataRoot { get; set; }
    public string UiLanguage { get; set; } = "ru";           // §13, AC-22 (runtime switchable)
    public string? CurlPath { get; set; }                    // null => bundled tools\curl\curl.exe
    public string? CurlExpectedSha256 { get; set; }          // §5.11, AC-21
    public bool IncludeOperatorIdentityInEvidence { get; set; } = false; // §23 open question, safe default
    public string[] InternalDomainSuffixes { get; set; } = Array.Empty<string>(); // §5.5 heuristic input
    public int RepeatMinIntervalSeconds { get; set; } = 5;    // §5.7 rate limiting default
    public int RepeatMaxConcurrency { get; set; } = 2;

    /// <summary>
    /// §5.5 — CAs expected on external destinations. Configurable data, not hardcoded in a rule:
    /// the TLS-inspection heuristic must be calibratable on a real network without a rebuild (§23).
    /// </summary>
    public string[] ExpectedPublicCaKeywords { get; set; } = Array.Empty<string>();

    /// <summary>§5.5 — issuer keywords known to belong to the corporate inspection CA. Strongest signal when set.</summary>
    public string[] InspectionCaKeywords { get; set; } = Array.Empty<string>();

    /// <summary>
    /// §5.6 / §23 — WinHTTP/PAC auto-detection is implemented but feature-flagged off until the
    /// "which proxy/auth types are actually used" question is answered, so MVP scope stays open.
    /// </summary>
    public bool EnableSystemProxyAutoDetect { get; set; } = false;

    /// <summary>§5.1 — preferred DNS mechanism when a specific server must be queried.</summary>
    public string DnsPreferredResolver { get; set; } = "PowerShellResolveDnsName";

    /// <summary>§5.2 — treat "no IPv6 configured locally" as normal rather than as a fault.</summary>
    public bool TreatMissingLocalIpv6AsNormal { get; set; } = true;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() }
    };

    public static NtwConfig Load(string path)
    {
        if (!File.Exists(path)) return new NtwConfig();
        try
        {
            return JsonSerializer.Deserialize<NtwConfig>(File.ReadAllText(path), JsonOptions) ?? new NtwConfig();
        }
        catch (Exception)
        {
            // A malformed config must not prevent startup (AC-01/AC-20); fall back to defaults.
            return new NtwConfig();
        }
    }

    public void Save(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, JsonSerializer.Serialize(this, JsonOptions));
    }
}

public sealed class AppPaths
{
    public string DataRoot { get; }
    public string Config => Path.Combine(DataRoot, "config");
    public string Profiles => Path.Combine(DataRoot, "profiles");
    public string Incidents => Path.Combine(DataRoot, "incidents");
    public string Reports => Path.Combine(DataRoot, "reports");
    public string Logs => Path.Combine(DataRoot, "logs");
    public string Temp => Path.Combine(DataRoot, "temp");
    public string ConfigFile => Path.Combine(Config, "ntw.config.json");

    private AppPaths(string dataRoot) => DataRoot = dataRoot;

    public static AppPaths Resolve(NtwConfig config, string? baseDirectory = null)
    {
        baseDirectory ??= AppContext.BaseDirectory;
        var root = config.StorageMode switch
        {
            StorageMode.Portable => Path.Combine(baseDirectory, "data"),
            StorageMode.Custom when !string.IsNullOrWhiteSpace(config.CustomDataRoot) => config.CustomDataRoot!,
            _ => Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "NetworkTroubleshootingWorkbench")
        };
        return new AppPaths(root);
    }

    /// <summary>Creates the §12 layout. Must never require admin rights (AC-01, AC-16).</summary>
    public AppPaths EnsureCreated()
    {
        foreach (var dir in new[] { Config, Profiles, Incidents, Reports, Logs, Temp })
            Directory.CreateDirectory(dir);
        return this;
    }

    public bool IsWritable()
    {
        try
        {
            Directory.CreateDirectory(Temp);
            var probe = Path.Combine(Temp, $".write-probe-{Guid.NewGuid():N}");
            File.WriteAllText(probe, "ok");
            File.Delete(probe);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }
}
