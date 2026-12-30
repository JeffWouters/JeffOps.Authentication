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

public sealed class StateReturnTargetDecisionTests
{
    [Fact]
    public void A_long_silent_return_target_is_kept_whole_so_its_decision_does_not_change()
    {
        var local = "/connect/authorize?jeffops_silent=1&client_id=sq-app&" + new string('z', FederationEndpoints.MaxStateReturnLength);
        FederationEndpoints.StateReturnTarget(local).ShouldBe(local);
    }
}

public sealed class StateReturnTargetEncodedNameTests
{
    [Theory]
    [InlineData("/connect/authorize?%6aeffops_silent=1&" )]
    [InlineData("/connect/authorize?clien%74_id=sq-app&")]
    [InlineData("/connect/authorize?JEFFOPS_SILENT=1&")]
    public void A_percent_encoded_decision_name_keeps_the_return_target_whole(string prefix)
    {
        var local = prefix + new string('z', FederationEndpoints.MaxStateReturnLength);
        FederationEndpoints.StateReturnTarget(local).ShouldBe(local);
    }

    [Fact]
    public void A_long_plain_page_with_an_encoded_harmless_value_is_still_cut()
    {
        var local = "/partner?q=%41" + new string('z', FederationEndpoints.MaxStateReturnLength);
        FederationEndpoints.StateReturnTarget(local).ShouldBe("/partner");
    }
}
