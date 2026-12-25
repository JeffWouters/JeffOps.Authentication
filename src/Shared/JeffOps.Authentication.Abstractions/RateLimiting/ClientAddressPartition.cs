using System.Net;
using System.Net.Sockets;

namespace JeffOps.Authentication.Abstractions.RateLimiting;

/// <summary>
/// The client address a per-address rate limit counts. An IPv6 client is counted by its /64: one subscriber or host gets a
/// whole /64, so counting each address would give one caller unlimited buckets. An IPv4-mapped IPv6 address counts as its
/// IPv4 address, so a dual-stack listener doesn't give one IPv4 client two buckets.
/// </summary>
public static class ClientAddressPartition
{
    /// <summary>The partition key: the IPv4 address, the IPv6 /64 (<c>2001:db8:1:2::/64</c>), or <c>unknown</c>.</summary>
    public static string Key(IPAddress? address) => Key(address, 64);

    /// <summary>
    /// The partition key with an IPv6 client counted by its /<paramref name="ipv6Prefix"/> (48 or 64): a limit on something
    /// anyone can make the server store counts a site's whole /48, which a single subscriber is often given.
    /// </summary>
    public static string Key(IPAddress? address, int ipv6Prefix)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(ipv6Prefix is 48 or 64, true, nameof(ipv6Prefix));
        if (address is null)
        {
            return "unknown";
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return address.ToString();
        }

        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out _);
        bytes[(ipv6Prefix / 8)..].Clear();
        return new IPAddress(bytes) + "/" + ipv6Prefix.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }
}
