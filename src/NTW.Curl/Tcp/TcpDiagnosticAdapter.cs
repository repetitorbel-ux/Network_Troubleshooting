using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using NTW.Core.Model;
using NTW.Core.Redaction;
using NTW.Curl;   // shared request enums + NormalizedResult extensions

namespace NTW.Curl.Tcp;

public sealed class TcpRequest
{
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public int TimeoutSeconds { get; set; } = 10;

    /// <summary>Force a family, mirroring §5.2. Auto lets the stack choose.</summary>
    public IpFamily IpFamily { get; set; } = IpFamily.Auto;
}

/// <summary>
/// Spec §5.3 / §7, plan stage 4. Plain reachability check via System.Net.Sockets — faster than
/// spawning a process and, more importantly, it returns a numeric SocketError instead of localized
/// Test-NetConnection text. Test-NetConnection stays available as an optional enrichment.
/// </summary>
public sealed class TcpDiagnosticAdapter
{
    private readonly RedactionPolicy _redaction;

    public TcpDiagnosticAdapter(RedactionPolicy redaction)
    {
        _redaction = redaction;
        _redaction.Allow(TestType.Tcp, "Host", "Port", "RemoteEndpoint", "Connected",
                         "SocketError", "HandshakeMs", "AddressFamily");
    }

    public async Task<NormalizedResult> RunAsync(TcpRequest request, Guid capabilitySnapshotId,
                                                 CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(request.Host))
            throw new ArgumentException("A host is required.", nameof(request));
        if (request.Port is <= 0 or > 65535)
            throw new ArgumentException($"Port out of range: {request.Port}", nameof(request));

        var parsed = new TcpParsed { Host = request.Host, Port = request.Port };
        var result = new NormalizedResult
        {
            TestType = TestType.Tcp,
            Target = new TargetInfo { Host = request.Host, Port = request.Port },
            CapabilitySnapshotId = capabilitySnapshotId,
            SanitizedCommand = $"TcpClient.ConnectAsync({request.Host}, {request.Port})"
        };

        var addressFamily = request.IpFamily switch
        {
            IpFamily.ForceV4 => AddressFamily.InterNetwork,
            IpFamily.ForceV6 => AddressFamily.InterNetworkV6,
            _ => AddressFamily.Unspecified
        };
        parsed.AddressFamily = addressFamily == AddressFamily.Unspecified ? "Auto" : addressFamily.ToString();

        var sw = Stopwatch.StartNew();
        try
        {
            using var client = addressFamily == AddressFamily.Unspecified
                ? new TcpClient()
                : new TcpClient(addressFamily);

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(request.TimeoutSeconds));

            await client.ConnectAsync(request.Host, request.Port, timeout.Token);
            sw.Stop();

            parsed.Connected = true;
            parsed.HandshakeMs = (int)sw.ElapsedMilliseconds;
            // A dual-stack socket reports IPv4 peers as "::ffff:127.0.0.1"; show the plain IPv4 form.
            parsed.RemoteEndpoint = Describe(client.Client.RemoteEndPoint);
            parsed.LocalEndpoint = Describe(client.Client.LocalEndPoint);
            parsed.RemoteAddress = client.Client.RemoteEndPoint is IPEndPoint remote
                ? Normalize(remote.Address).ToString()
                : null;
            result.Status = ResultStatus.Success;
            result.RawResult = $"connected to {parsed.RemoteEndpoint} in {parsed.HandshakeMs} ms";
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            parsed.HandshakeMs = (int)sw.ElapsedMilliseconds;
            parsed.SocketError = nameof(SocketError.TimedOut);
            result.Errors.Add(ErrorClass.TCP_TIMEOUT);
            result.Status = ResultStatus.Failure;
            result.RawResult = $"connect timed out after {request.TimeoutSeconds}s";
        }
        catch (SocketException ex)
        {
            sw.Stop();
            parsed.HandshakeMs = (int)sw.ElapsedMilliseconds;
            parsed.SocketError = ex.SocketErrorCode.ToString();
            result.Errors.Add(Classify(ex.SocketErrorCode, request.IpFamily));
            result.Status = ResultStatus.Failure;
            result.RawResult = $"socket error {ex.SocketErrorCode} ({ex.ErrorCode})";
        }

        if (parsed.RemoteAddress is { } address)
            result = result.WithResolvedIp(address);

        result.ParsedResult = parsed;
        result.Duration = new PhaseTiming
        {
            ConnectMs = parsed.HandshakeMs,
            TotalMs = parsed.HandshakeMs ?? (int)sw.ElapsedMilliseconds
        };
        result.Evidence.Add(new EvidenceItem("tcp.socket", "parsed.SocketError",
            parsed.SocketError ?? "connected"));
        return result;
    }

    private static IPAddress Normalize(IPAddress address)
        => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private static string? Describe(System.Net.EndPoint? endpoint)
        => endpoint is IPEndPoint ip ? $"{Normalize(ip.Address)}:{ip.Port}" : endpoint?.ToString();

    /// <summary>Numeric socket errors map cleanly onto §5.10 classes without touching any message text.</summary>
    internal static ErrorClass Classify(SocketError error, IpFamily family) => error switch
    {
        SocketError.ConnectionRefused => ErrorClass.CONNECTION_REFUSED,
        SocketError.ConnectionReset => ErrorClass.CONNECTION_RESET,
        SocketError.TimedOut => ErrorClass.TCP_TIMEOUT,
        SocketError.HostNotFound or SocketError.NoData => ErrorClass.DNS_ERROR,
        SocketError.TryAgain => ErrorClass.DNS_TIMEOUT,
        SocketError.NetworkUnreachable or SocketError.HostUnreachable =>
            family == IpFamily.ForceV6 ? ErrorClass.IPv6_ERROR : ErrorClass.TCP_TIMEOUT,
        SocketError.AddressFamilyNotSupported =>
            family == IpFamily.ForceV6 ? ErrorClass.IPv6_UNAVAILABLE_LOCAL : ErrorClass.IPv4_ERROR,
        _ => ErrorClass.UNKNOWN
    };
}
