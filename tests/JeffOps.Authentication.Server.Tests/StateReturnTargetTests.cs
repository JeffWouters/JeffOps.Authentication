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
    public void A_long_decision_target_goes_into_a_sealed_cookie_named_by_the_state_nonce()
    {
        var local = "/connect/authorize?jeffops_silent=1&client_id=sq-app&" + new string('z', FederationEndpoints.MaxStateReturnLength);
        var context = new DefaultHttpContext();

        var state = FederationEndpoints.StateReturnTarget(context, Protection, TimeProvider.System, local);
        state.ShouldStartWith(ReturnTargetCookie.Marker);
        var nonce = state[ReturnTargetCookie.Marker.Length..];
        var value = CookieValue(context, nonce);
        value.ShouldNotContain("jeffops_silent", customMessage: "the target is sealed, not readable in the cookie");

        ReturnTargetCookie.Take(RequestWith(value, nonce), Protection, TimeProvider.System, nonce).ShouldBe(local);
    }

    [Fact]
    public void The_callback_deletes_the_cookie_after_taking_the_target()
    {
        var local = "/?jeffops_signed_in_after=1&" + new string('q', FederationEndpoints.MaxStateReturnLength);
        var context = new DefaultHttpContext();
        var nonce = Nonce(FederationEndpoints.StateReturnTarget(context, Protection, TimeProvider.System, local));
        var callback = RequestWith(CookieValue(context, nonce), nonce);

        ReturnTargetCookie.Take(callback, Protection, TimeProvider.System, nonce).ShouldBe(local);
        callback.Response.Headers["Set-Cookie"].ToString().ShouldContain(ReturnTargetCookie.NameFor(nonce) + "=;", customMessage: "the callback deletes the cookie");
    }

    [Fact]
    public void Two_sign_ins_in_one_browser_each_take_their_own_target()
    {
        var first = "/?jeffops_a=1&" + new string('a', FederationEndpoints.MaxStateReturnLength);
        var second = "/?jeffops_b=1&" + new string('b', FederationEndpoints.MaxStateReturnLength);
        var firstContext = new DefaultHttpContext();
        var secondContext = new DefaultHttpContext();
        var firstNonce = Nonce(FederationEndpoints.StateReturnTarget(firstContext, Protection, TimeProvider.System, first));
        var secondNonce = Nonce(FederationEndpoints.StateReturnTarget(secondContext, Protection, TimeProvider.System, second));

        // Both cookies are in the browser: the callback for the first sign-in takes its own target, and the second one takes its own.
        var cookies = $"{ReturnTargetCookie.NameFor(firstNonce)}={CookieValue(firstContext, firstNonce)}; {ReturnTargetCookie.NameFor(secondNonce)}={CookieValue(secondContext, secondNonce)}";
        var callbackFirst = new DefaultHttpContext();
        callbackFirst.Request.Headers.Cookie = cookies;
        ReturnTargetCookie.Take(callbackFirst, Protection, TimeProvider.System, firstNonce).ShouldBe(first);

        var callbackSecond = new DefaultHttpContext();
        callbackSecond.Request.Headers.Cookie = cookies;
        ReturnTargetCookie.Take(callbackSecond, Protection, TimeProvider.System, secondNonce).ShouldBe(second);
    }

    [Fact]
    public void A_sealed_target_planted_under_another_sign_ins_cookie_name_is_refused()
    {
        var victimNonce = ReturnTargetCookie.NewNonce();
        var attackerNonce = ReturnTargetCookie.NewNonce();
        var attackerContext = new DefaultHttpContext();
        ReturnTargetCookie.Set(attackerContext, Protection, TimeProvider.System, attackerNonce, "/?jeffops_evil=1&" + new string('e', 50));

        // The attacker's sealed value is placed under the victim's cookie name: the nonce inside doesn't match the victim's state.
        var callback = RequestWith(CookieValue(attackerContext, attackerNonce), victimNonce);

        ReturnTargetCookie.Take(callback, Protection, TimeProvider.System, victimNonce).ShouldBeNull();
    }

    [Fact]
    public void A_cookie_that_was_changed_is_refused()
    {
        var local = "/?jeffops_x=1&" + new string('q', FederationEndpoints.MaxStateReturnLength);
        var context = new DefaultHttpContext();
        var nonce = Nonce(FederationEndpoints.StateReturnTarget(context, Protection, TimeProvider.System, local));
        var value = CookieValue(context, nonce);
        var changed = value[..^4] + (value.EndsWith("AAAA", StringComparison.Ordinal) ? "BBBB" : "AAAA");

        ReturnTargetCookie.Take(RequestWith(changed, nonce), Protection, TimeProvider.System, nonce).ShouldBeNull();
    }

    [Fact]
    public void A_cookie_sealed_for_another_purpose_is_refused()
    {
        var nonce = ReturnTargetCookie.NewNonce();
        var foreign = Protection.CreateProtector("some.other.purpose").Protect($"9999999999999|{nonce}|/?jeffops_x=1");

        ReturnTargetCookie.Take(RequestWith(foreign, nonce), Protection, TimeProvider.System, nonce).ShouldBeNull();
    }

    [Fact]
    public void A_cookie_past_its_ten_minutes_is_refused()
    {
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        var local = "/?jeffops_x=1&" + new string('q', FederationEndpoints.MaxStateReturnLength);
        var context = new DefaultHttpContext();
        var nonce = Nonce(FederationEndpoints.StateReturnTarget(context, Protection, clock, local));

        clock.Advance(ReturnTargetCookie.Lifetime + TimeSpan.FromSeconds(1));

        ReturnTargetCookie.Take(RequestWith(CookieValue(context, nonce), nonce), Protection, clock, nonce).ShouldBeNull();
    }

    [Fact]
    public void A_missing_cookie_is_refused()
    {
        ReturnTargetCookie.Take(new DefaultHttpContext(), Protection, TimeProvider.System, ReturnTargetCookie.NewNonce()).ShouldBeNull();
    }

    [Fact]
    public void The_cookie_is_scoped_to_the_sign_in_path_under_the_path_base()
    {
        var context = new DefaultHttpContext();
        context.Request.PathBase = new PathString("/auth");
        ReturnTargetCookie.Set(context, Protection, TimeProvider.System, ReturnTargetCookie.NewNonce(), "/?jeffops_x=1").ShouldBeTrue();

        context.Response.Headers["Set-Cookie"].ToString().ShouldContain("path=/auth/signin");
    }

    [Fact]
    public void A_decision_target_too_long_to_seal_is_refused_not_sent_without_its_decisions()
    {
        var huge = "/?jeffops_x=1&" + new string('h', 4000);
        var context = new DefaultHttpContext();

        ReturnTargetCookie.Set(context, Protection, TimeProvider.System, ReturnTargetCookie.NewNonce(), huge).ShouldBeFalse();
        context.Response.Headers.ContainsKey("Set-Cookie").ShouldBeFalse();
        FederationEndpoints.StateReturnTarget(new DefaultHttpContext(), Protection, TimeProvider.System, huge).ShouldBeNull();
    }

    [Fact]
    public void A_new_sign_in_replaces_the_other_return_cookies_in_the_browser()
    {
        var older = ReturnTargetCookie.NewNonce();
        var request = new DefaultHttpContext();
        request.Request.Headers.Cookie = ReturnTargetCookie.NameFor(older) + "=stale";
        var context = new DefaultHttpContext();
        context.Request.Headers.Cookie = request.Request.Headers.Cookie;

        ReturnTargetCookie.Set(context, Protection, TimeProvider.System, ReturnTargetCookie.NewNonce(), "/?jeffops_x=1").ShouldBeTrue();

        context.Response.Headers["Set-Cookie"].ToString().ShouldContain(ReturnTargetCookie.NameFor(older) + "=;", customMessage: "the older return cookie is deleted");
    }

    private static string Nonce(string? state)
    {
        var marked = state.ShouldNotBeNull();
        marked.ShouldStartWith(ReturnTargetCookie.Marker);
        return marked[ReturnTargetCookie.Marker.Length..];
    }

    private static string CookieValue(HttpContext context, string nonce)
    {
        var name = ReturnTargetCookie.NameFor(nonce) + "=";
        var setCookie = context.Response.Headers["Set-Cookie"].ToString();
        var start = setCookie.IndexOf(name, StringComparison.Ordinal) + name.Length;
        return setCookie[start..setCookie.IndexOf(';', start)];
    }

    private static HttpContext RequestWith(string value, string nonce)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Cookie = ReturnTargetCookie.NameFor(nonce) + "=" + value;
        return context;
    }
}
