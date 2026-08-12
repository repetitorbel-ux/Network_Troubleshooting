using System.IO;
using System.Windows;
using System.Windows.Controls;
using NTW.Core.Model;
using NTW.Core.Storage;
using NTW.Curl;
using NTW.Curl.Dns;
using NTW.Curl.Proxy;
using NTW.Curl.Tcp;
using NTW.Curl.Tls;

namespace NTW.App.Wpf;

public partial class MainWindow : Window
{
    private readonly NtwConfig _config;
    private readonly AppPaths _paths;
    private readonly DiagnosticOrchestrator _orchestrator;

    public MainWindow()
    {
        InitializeComponent();

        _config = NtwConfig.Load(Path.Combine(AppContext.BaseDirectory, "ntw.config.json"));
        _paths = AppPaths.Resolve(_config).EnsureCreated();
        _orchestrator = new DiagnosticOrchestrator(_config);

        Localization.Current.Language = _config.UiLanguage;
        ApplyLanguage();
        Loaded += async (_, _) => await InitializeCapabilityAsync();
    }

    private async Task InitializeCapabilityAsync()
    {
        DiagnoseButton.IsEnabled = false;
        if (!await _orchestrator.InitializeAsync())
        {
            CapabilityText.Text = _orchestrator.CapabilityError;
            return;
        }

        var c = _orchestrator.Capability!;
        var integrity = c.IntegrityVerified
            ? Localization.Current["integrityOk"]
            : Localization.Current["integrityUnknown"];

        CapabilityText.Text =
            $"{c.VersionLine}  |  AsynchDNS={c.HasAsynchDns}  SSPI={c.HasSspi}  HTTP2={c.HasHttp2}  " +
            $"HTTP3={c.HasHttp3}  IPv6={c.HasIpv6}  NativeCA={c.HasNativeCa}  |  {integrity}  |  {_paths.DataRoot}";

        // AC-11: options the build cannot do are disabled in the UI.
        SspiCheck.IsEnabled = c.HasSspi;
        DiagnoseButton.IsEnabled = true;
    }

    private async void Diagnose_Click(object sender, RoutedEventArgs e)
    {
        if (_orchestrator.Capability is null) return;

        DiagnoseButton.IsEnabled = false;
        try
        {
            Render(await RunSelectedTestAsync(UrlBox.Text.Trim()));
        }
        catch (ArgumentException ex)
        {
            StatusText.Text = ex.Message;
        }
        finally
        {
            DiagnoseButton.IsEnabled = true;
        }
    }

    /// <summary>The UI only chooses a test and a target; the orchestrator owns everything else (§7).</summary>
    private Task<NormalizedResult> RunSelectedTestAsync(string target)
    {
        var kind = (TestTypeBox.SelectedItem as ComboBoxItem)?.Tag as string ?? "http";
        var proxyUrl = ProxyCheck.IsChecked == true && !string.IsNullOrWhiteSpace(ProxyBox.Text)
            ? ProxyBox.Text.Trim()
            : null;
        var proxyAuth = SspiCheck.IsChecked == true ? ProxyAuthMode.CurrentWindowsUser : ProxyAuthMode.None;

        switch (kind)
        {
            case "dns":
                return _orchestrator.RunDnsAsync(new DnsRequest { Name = target });

            case "tcp":
            {
                var separator = target.LastIndexOf(':');
                if (separator <= 0 || !int.TryParse(target[(separator + 1)..], out var port))
                    throw new ArgumentException("For a TCP test enter host:port.");
                return _orchestrator.RunTcpAsync(new TcpRequest { Host = target[..separator], Port = port });
            }

            case "tls":
                return _orchestrator.RunTlsAsync(new TlsRequest
                {
                    Url = target,
                    ProxyUrl = proxyUrl,
                    ProxyAuth = proxyAuth,
                    AlsoTryInsecure = true
                });

            case "proxy":
            {
                if (proxyUrl is null) throw new ArgumentException("Enter a proxy URL for a proxy test.");
                return _orchestrator.RunProxyAsync(new ProxyRequest
                {
                    Url = target,
                    ProxyUrl = proxyUrl,
                    ProxyAuth = proxyAuth
                });
            }

            case "ip":
                return _orchestrator.CompareIpFamiliesAsync(target);

            default:
            {
                var request = new CurlRequest { Url = target };
                if (proxyUrl is not null)
                {
                    request.ProxyUrl = proxyUrl;
                    request.ProxyAuth = proxyAuth;
                }
                return _orchestrator.RunHttpAsync(request);
            }
        }
    }

    private void Render(NormalizedResult result)
    {
        var loc = Localization.Current;
        StatusText.Text = $"{result.TestType}: {result.Status} — {result.Target.Host}" +
                          $"{(result.Target.Port is { } port ? ":" + port : "")} ({result.Target.ResolvedIp ?? "?"})";
        ObservedText.Text = $"{loc["observed"]}: {result.Observed}";
        SuspectedText.Text = result.Suspected is null ? "" : $"{loc["suspected"]}: {result.Suspected}";
        ConfidenceText.Text = $"{loc["confidence"]}: {result.Confidence}";
        NextStepText.Text = $"{loc["nextStep"]}: {result.NextStep}";
        TimingText.Text = $"{loc["timing"]}: dns={result.Duration.DnsMs}ms connect={result.Duration.ConnectMs}ms " +
                          $"tls={result.Duration.TlsMs}ms ttfb={result.Duration.TtfbMs}ms total={result.Duration.TotalMs}ms";
        CommandText.Text = $"{loc["command"]}: {result.SanitizedCommand}";

        EvidenceList.Items.Clear();
        foreach (var item in result.Evidence)
            EvidenceList.Items.Add($"[{item.Label}] {item.SourceField} = {item.Excerpt}");
        if (result.Errors.Count > 0)
            EvidenceList.Items.Add("errors = " + string.Join(", ", result.Errors));
    }

    private void LanguageBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (LanguageBox.SelectedItem is ComboBoxItem { Tag: string tag })
        {
            Localization.Current.Language = tag;
            _config.UiLanguage = tag;
            ApplyLanguage();
        }
    }

    /// <summary>AC-22 — retitles the live UI without a restart.</summary>
    private void ApplyLanguage()
    {
        var loc = Localization.Current;
        Title = loc["title"];
        LanguageLabel.Text = loc["language"] + ":";
        TargetLabel.Text = loc["target"] + ":";
        DiagnoseButton.Content = loc["diagnose"];
        ProxyCheck.Content = loc["useProxy"];
        SspiCheck.Content = loc["sspi"];
    }
}
