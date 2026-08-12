using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using NTW.Core.Model;

namespace NTW.Curl.Ip;

public sealed record LocalIpv6State(bool Configured, bool Routable, string Detail);

/// <summary>
/// Spec §5.2, plan stage 3. Distinguishes the two very different IPv6 outcomes:
///   • IPv6 is not configured locally at all → normal on an IPv4-only corporate LAN (IPv6_UNAVAILABLE_LOCAL)
///   • IPv6 exists locally but the target is unreachable over it → a real fault (IPv6_ERROR)
/// Uses NetworkInformation instead of parsing ipconfig output (§7).
/// </summary>
public static class IpFamilyProbe
{
    public static LocalIpv6State DetectLocalIpv6()
    {
        if (!Socket.OSSupportsIPv6)
            return new LocalIpv6State(false, false, "OS reports no IPv6 support.");

        var unicast = NetworkInterface.GetAllNetworkInterfaces()
            .Where(nic => nic.OperationalStatus == OperationalStatus.Up
                          && nic.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(nic => nic.GetIPProperties().UnicastAddresses)
            .Select(a => a.Address)
            .Where(a => a.AddressFamily == AddressFamily.InterNetworkV6)
            .ToList();

        if (unicast.Count == 0)
            return new LocalIpv6State(false, false, "No IPv6 unicast address on any active interface.");

        // Link-local only means no routable IPv6 connectivity — common on corporate LANs.
        var routable = unicast.Any(a => !a.IsIPv6LinkLocal && !IPAddress.IsLoopback(a));
        return new LocalIpv6State(
            true,
            routable,
            routable
                ? $"IPv6 addresses present ({unicast.Count}), at least one routable."
                : $"Only link-local IPv6 addresses present ({unicast.Count}).");
    }

    /// <summary>
    /// Classifies the IPv6 leg of a comparison. Returns null when there is nothing to report.
    /// </summary>
    public static ErrorClass? ClassifyIpv6Outcome(LocalIpv6State local, ResultStatus? ipv6Status,
                                                  bool treatMissingLocalAsNormal = true)
    {
        if (ipv6Status is ResultStatus.Success) return null;

        if (!local.Configured || !local.Routable)
            return treatMissingLocalAsNormal ? ErrorClass.IPv6_UNAVAILABLE_LOCAL : ErrorClass.IPv6_ERROR;

        return ipv6Status is null ? null : ErrorClass.IPv6_ERROR;
    }
}
