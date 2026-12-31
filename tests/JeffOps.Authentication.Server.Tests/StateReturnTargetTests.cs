using JeffOps.Authentication.Endpoints.Features.Federation;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Time.Testing;

namespace JeffOps.Authentication.Server.Tests;

public sealed class StateReturnTargetTests
{
    private static readonly IDataProtectionProvider Protection = new EphemeralDataProtectionProvider();

    [Fact]
    public void A_short_return_target_is_kept_as_it_is_with_no_cookie()
    {
        const string local = "/?tab=people&x=1";
        var context = new DefaultHttpContext();
        FederationEndpoints.StateReturnTarget(context, Protection, TimeProvider.System, local).ShouldBe(local);
        context.Response.Headers.ContainsKey("Set-Cookie").ShouldBeFalse();
    }

    [Fact]
    public void A_long_plain_page_keeps_only_its_path_and_sets_no_cookie()
    {
        var local = "/partner/customers?" + new string('a', FederationEndpoints.MaxStateReturnLength) + "#frag";
        var context = new DefaultHttpContext();
        FederationEndpoints.StateReturnTarget(context, Protection, TimeProvider.System, local).ShouldBe("/partner/customers");
        context.Response.Headers.ContainsKey("Set-Cookie").ShouldBeFalse();
    }

    [Fact]
    public void A_long_return_target_without_query_or_fragment_is_kept_whole()
    {
        var local = "/" + new string('p', FederationEndpoints.MaxStateReturnLength);
        FederationEndpoints.StateReturnTarget(new DefaultHttpContext(), Protection, TimeProvider.System, local).ShouldBe(local);
    }

    [Fact]
    public void A_long_decision_target_goes_into_a_sealed_cookie_and_the_state_carries_only_a_marker()
    {
        var local = "/connect/authorize?jeffops_silent=1&client_id=sq-app&" + new string('z', FederationEndpoints.MaxStateReturnLength);
        var context = new DefaultHttpContext();

        FederationEndpoints.StateReturnTarget(context, Protection, TimeProvider.System, local).ShouldBe(ReturnTargetCookie.Marker);
        var value = CookieValue(context);
        value.ShouldNotContain("jeffops_silent", customMessage: "the target is sealed, not readable in the cookie");

        ReturnTargetCookie.Take(RequestWith(value), Protection, TimeProvider.System).ShouldBe(local);
    }

    [Fact]
    public void The_callback_deletes_the_cookie_after_taking_the_target()
    {
        var local = "/?jeffops_signed_in_after=1&" + new string('q', FederationEndpoints.MaxStateReturnLength);
        var context = new DefaultHttpContext();
        FederationEndpoints.StateReturnTarget(context, Protection, TimeProvider.System, local);
        var callback = RequestWith(CookieValue(context));

        ReturnTargetCookie.Take(callback, Protection, TimeProvider.System).ShouldBe(local);
        callback.Response.Headers["Set-Cookie"].ToString().ShouldContain(ReturnTargetCookie.Name + "=;", customMessage: "the callback deletes the cookie");
    }

    [Fact]
    public void A_cookie_that_was_changed_is_refused()
    {
        var local = "/?jeffops_x=1&" + new string('q', FederationEndpoints.MaxStateReturnLength);
        var context = new DefaultHttpContext();
        FederationEndpoints.StateReturnTarget(context, Protection, TimeProvider.System, local);
        var value = CookieValue(context);
        var changed = value[..^4] + (value.EndsWith("AAAA", StringComparison.Ordinal) ? "BBBB" : "AAAA");

        ReturnTargetCookie.Take(RequestWith(changed), Protection, TimeProvider.System).ShouldBeNull();
    }

    [Fact]
    public void A_cookie_sealed_for_another_purpose_is_refused()
    {
        var foreign = Protection.CreateProtector("some.other.purpose").Protect("9999999999999|/?jeffops_x=1");

        ReturnTargetCookie.Take(RequestWith(foreign), Protection, TimeProvider.System).ShouldBeNull();
    }

    [Fact]
    public void A_cookie_past_its_ten_minutes_is_refused()
    {
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var local = "/?jeffops_x=1&" + new string('q', FederationEndpoints.MaxStateReturnLength);
        var context = new DefaultHttpContext();
        FederationEndpoints.StateReturnTarget(context, Protection, clock, local);

        clock.Advance(ReturnTargetCookie.Lifetime + TimeSpan.FromSeconds(1));

        ReturnTargetCookie.Take(RequestWith(CookieValue(context)), Protection, clock).ShouldBeNull();
    }

    [Fact]
    public void A_missing_cookie_is_refused()
    {
        ReturnTargetCookie.Take(new DefaultHttpContext(), Protection, TimeProvider.System).ShouldBeNull();
    }

    private static string CookieValue(HttpContext context)
    {
        var setCookie = context.Response.Headers["Set-Cookie"].ToString();
        var start = setCookie.IndexOf(ReturnTargetCookie.Name + "=", StringComparison.Ordinal) + ReturnTargetCookie.Name.Length + 1;
        return setCookie[start..setCookie.IndexOf(';', start)];
    }

    private static HttpContext RequestWith(string value)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Cookie = ReturnTargetCookie.Name + "=" + value;
        return context;
    }
}
