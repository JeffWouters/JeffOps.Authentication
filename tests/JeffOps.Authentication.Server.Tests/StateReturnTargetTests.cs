using JeffOps.Authentication.Endpoints.Features.Federation;

namespace JeffOps.Authentication.Server.Tests;

public sealed class StateReturnTargetTests
{
    [Fact]
    public void A_short_return_target_is_kept_as_it_is()
    {
        const string local = "/?tab=people&x=1";
        FederationEndpoints.StateReturnTarget(local).ShouldBe(local);
    }

    [Fact]
    public void A_long_return_target_keeps_only_its_path()
    {
        var local = "/partner/customers?" + new string('a', FederationEndpoints.MaxStateReturnLength) + "#frag";
        FederationEndpoints.StateReturnTarget(local).ShouldBe("/partner/customers");
    }

    [Fact]
    public void A_long_return_target_without_query_or_fragment_is_kept_whole()
    {
        var local = "/" + new string('p', FederationEndpoints.MaxStateReturnLength);
        FederationEndpoints.StateReturnTarget(local).ShouldBe(local);
    }
}
