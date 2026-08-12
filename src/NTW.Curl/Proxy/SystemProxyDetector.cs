using System.Net;

namespace NTW.Curl.Proxy;

public sealed record SystemProxyInfo(
    bool Enabled,
    string? ProxyUrl,
    string? BypassList,
    string? PacUrl,
    string Source,
    bool FeatureEnabled = true);

/// <summary>
/// Spec §5.6 — optional WinHTTP/PAC baseline detection.
///
/// Kept behind a feature flag (NtwConfig.EnableSystemProxyAutoDetect, default off): §23 has not yet
/// answered which proxy and auth types are actually in use, so auto-detect must not be hard-committed
/// to MVP scope. Manual proxy profiles remain the primary path either way.
///
/// Uses the .NET proxy API (IWebProxy) rather than parsing `netsh winhttp show proxy` output, which
/// is localized. Note that this reflects the WinINET/user configuration .NET resolves, which can
/// differ from the WinHTTP machine configuration — that difference is itself worth showing.
/// </summary>
public static class SystemProxyDetector
{
    public static SystemProxyInfo Detect(bool featureEnabled, Uri? probeTarget = null)
    {
        if (!featureEnabled)
            return new SystemProxyInfo(false, null, null, null,
                "auto-detect disabled (EnableSystemProxyAutoDetect=false)", FeatureEnabled: false);

        probeTarget ??= new Uri("https://example.invalid/");

        try
        {
            var proxy = WebRequest.DefaultWebProxy;
            if (proxy is null)
                return new SystemProxyInfo(false, null, null, null, "IWebProxy: none configured");

            if (proxy.IsBypassed(probeTarget))
                return new SystemProxyInfo(false, null, null, null,
                    $"IWebProxy: {probeTarget.Host} is on the bypass list");

            var resolved = proxy.GetProxy(probeTarget);
            var url = resolved is null || resolved == probeTarget ? null : resolved.ToString();

            return new SystemProxyInfo(
                url is not null,
                url,
                Environment.GetEnvironmentVariable("NO_PROXY") ?? Environment.GetEnvironmentVariable("no_proxy"),
                Environment.GetEnvironmentVariable("HTTPS_PROXY") is null ? null : "(env-based configuration)",
                "IWebProxy (system/user configuration as resolved by .NET)");
        }
        catch (Exception ex)
        {
            // Never let a baseline probe break a diagnostic session.
            return new SystemProxyInfo(false, null, null, null, $"auto-detect failed: {ex.GetType().Name}");
        }
    }
}
