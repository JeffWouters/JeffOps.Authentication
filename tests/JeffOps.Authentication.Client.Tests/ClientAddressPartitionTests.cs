using System.Net;
using JeffOps.Authentication.Abstractions.RateLimiting;

namespace JeffOps.Authentication.Client.Tests;

public sealed class ClientAddressPartitionTests
{
    [Fact]
    public void An_ipv4_address_is_its_own_key() =>
        ClientAddressPartition.Key(IPAddress.Parse("203.0.113.7")).ShouldBe("203.0.113.7");

    [Fact]
    public void An_ipv4_mapped_ipv6_address_counts_as_its_ipv4_address() =>
        ClientAddressPartition.Key(IPAddress.Parse("::ffff:203.0.113.7")).ShouldBe("203.0.113.7");

    [Fact]
    public void Addresses_in_one_ipv6_64_share_a_key()
    {
        var first = ClientAddressPartition.Key(IPAddress.Parse("2001:db8:1:2:aaaa:bbbb:cccc:dddd"));

        first.ShouldBe("2001:db8:1:2::/64");
        ClientAddressPartition.Key(IPAddress.Parse("2001:db8:1:2::1")).ShouldBe(first);
        ClientAddressPartition.Key(IPAddress.Parse("2001:db8:1:2:ffff:ffff:ffff:ffff%3")).ShouldBe(first, "the scope doesn't matter");
    }

    [Fact]
    public void Different_ipv6_64s_have_different_keys() =>
        ClientAddressPartition.Key(IPAddress.Parse("2001:db8:1:3::1")).ShouldNotBe(ClientAddressPartition.Key(IPAddress.Parse("2001:db8:1:2::1")));

    [Fact]
    public void No_address_is_unknown() =>
        ClientAddressPartition.Key(null).ShouldBe("unknown");
}
