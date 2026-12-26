using System.Security.Claims;
using JeffOps.Authentication.Abstractions.Claims;
using JeffOps.Authentication.Application.Federation;
using JeffOps.Authentication.Application.Sessions;
using JeffOps.Authentication.Domain.Sessions;

namespace JeffOps.Authentication.Server.Tests;

/// <summary>D36: the proof that a sign-in was made fresh for one request, and the provider's auth_time rule.</summary>
public sealed class FreshSignInProofTests
{
    private const string Url = "/connect/authorize?client_id=bff&jeffops_signed_in_after=1000";

    private static readonly DateTimeOffset Required = DateTimeOffset.FromUnixTimeSeconds(1000);

    private static ClaimsPrincipal SignIn() =>
        SignInPrincipal.Create(Guid.NewGuid(), AuthenticationStrength.Password, DateTimeOffset.FromUnixTimeSeconds(2000), ClaimNames.Default, "test", "upstream");

    [Fact]
    public void A_sign_in_without_the_proof_proves_nothing_whatever_its_time()
    {
        FreshSignIn.Proves(SignIn(), Required, Url).ShouldBeFalse();
        FreshSignIn.ProvedAt(SignIn()).ShouldBeNull();
    }

    [Fact]
    public void The_proof_counts_for_its_own_url_from_its_time_on()
    {
        var principal = FreshSignIn.Stamp(SignIn(), Required, Url);

        FreshSignIn.Proves(principal, Required, Url).ShouldBeTrue();
        FreshSignIn.Proves(principal, Required.AddSeconds(-30), Url).ShouldBeTrue();
        FreshSignIn.Proves(principal, Required.AddSeconds(1), Url).ShouldBeFalse("a later requirement isn't met");
        FreshSignIn.ProvedAt(principal).ShouldBe(Required);
    }

    [Theory]
    [InlineData("/connect/authorize?client_id=bff&jeffops_signed_in_after=999")]
    [InlineData("/connect/authorize?client_id=other&jeffops_signed_in_after=1000")]
    [InlineData("/connect/authorize?client_id=bff&jeffops_signed_in_after=1000&x=1")]
    [InlineData("/")]
    public void The_proof_doesn_t_count_for_another_url(string other) =>
        FreshSignIn.Proves(FreshSignIn.Stamp(SignIn(), Required, Url), Required, other).ShouldBeFalse();

    [Fact]
    public void Stamping_again_replaces_the_earlier_proof()
    {
        var principal = FreshSignIn.Stamp(FreshSignIn.Stamp(SignIn(), Required, "/first"), Required, Url);

        principal.FindAll(FreshSignIn.ProofClaim).Count().ShouldBe(1);
        FreshSignIn.Proves(principal, Required, "/first").ShouldBeFalse();
        FreshSignIn.Proves(principal, Required, Url).ShouldBeTrue();
    }

    [Theory]
    [InlineData("")]
    [InlineData("1000")]
    [InlineData("x|abc")]
    [InlineData("|abc")]
    public void A_malformed_proof_proves_nothing(string value)
    {
        var principal = SignIn();
        ((ClaimsIdentity)principal.Identity!).AddClaim(new Claim(FreshSignIn.ProofClaim, value));

        FreshSignIn.Proves(principal, Required, Url).ShouldBeFalse();
    }

    [Fact]
    public void Two_proofs_prove_nothing()
    {
        var principal = FreshSignIn.Stamp(SignIn(), Required, Url);
        ((ClaimsIdentity)principal.Identity!).AddClaim(principal.FindFirst(FreshSignIn.ProofClaim)!.Clone());

        FreshSignIn.Proves(principal, Required, Url).ShouldBeFalse();
        FreshSignIn.ProvedAt(principal).ShouldBeNull();
    }

    [Fact]
    public void The_proof_never_reaches_a_client()
    {
        var principal = FreshSignIn.Stamp(SignIn(), Required, Url);
        var client = new Application.ClientDefinition { ClientId = "bff", ForwardUpstreamIdentity = true };
        client.UpstreamClaims.Add(FreshSignIn.ProofClaim);

        UpstreamIdentity.FromSignIn(principal, client, ClaimNames.Default).ShouldNotContain(claim => claim.Type == FreshSignIn.ProofClaim);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public void A_provider_that_doesn_t_say_when_it_authenticated_fails_only_where_it_must_say(bool requireAuthTime, bool expected)
    {
        FreshSignIn.ProviderAuthenticatedInTime(null, Required, requireAuthTime).ShouldBe(expected);

        // Without a fresh round nothing is asked of the provider; with an auth_time, only its value counts.
        FreshSignIn.ProviderAuthenticatedInTime(null, null, requireAuthTime).ShouldBeTrue();
        FreshSignIn.ProviderAuthenticatedInTime(Required, Required, requireAuthTime).ShouldBeTrue();
        FreshSignIn.ProviderAuthenticatedInTime(Required.AddMinutes(-2), Required, requireAuthTime).ShouldBeFalse();
    }

    [Fact]
    public void The_fresh_marker_round_trips_and_anything_else_is_no_marker()
    {
        FreshSignIn.FromState(FreshSignIn.ToState(Required)).ShouldBe(Required);
        FreshSignIn.FromState(null).ShouldBeNull();
        FreshSignIn.FromState("").ShouldBeNull();
        FreshSignIn.FromState("-1").ShouldBeNull();
        FreshSignIn.FromState("12a").ShouldBeNull();
        FreshSignIn.FromState("999999999999999").ShouldBeNull();
    }

    [Fact]
    public void When_the_user_authenticated_is_never_later_than_the_sign_in()
    {
        var signedIn = DateTimeOffset.FromUnixTimeSeconds(2000);
        var local = SignInPrincipal.Create(Guid.NewGuid(), AuthenticationStrength.Password, signedIn, ClaimNames.Default, "test", ClientProviders.Local);
        SignInPrincipal.AuthenticatedAt(local, ClaimNames.Default).ShouldBe(signedIn, "a local sign-in without its own value: the sign-in");
        SignInPrincipal.AuthenticatedAt(SignInPrincipal.WithAuthenticatedAt(SignIn(), Required), ClaimNames.Default).ShouldBe(Required);
        SignInPrincipal.AuthenticatedAt(SignInPrincipal.WithAuthenticatedAt(SignIn(), signedIn.AddHours(1)), ClaimNames.Default).ShouldBe(signedIn);

        var twice = SignInPrincipal.WithAuthenticatedAt(SignInPrincipal.WithAuthenticatedAt(SignIn(), signedIn), Required);
        twice.FindAll(SignInPrincipal.AuthenticatedAtClaim).Count().ShouldBe(1);
        SignInPrincipal.AuthenticatedAt(twice, ClaimNames.Default).ShouldBe(Required);
    }

    [Fact]
    public void A_provider_s_authentication_time_counts_and_without_one_only_a_fresh_round_is_now()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(5000);
        var earlier = DateTimeOffset.FromUnixTimeSeconds(3000);

        SignInPrincipal.ProviderAuthenticatedAt(Required, now, freshRound: false, existing: earlier).ShouldBe(Required, "the provider's own time, even if older");
        SignInPrincipal.ProviderAuthenticatedAt(now.AddHours(1), now, freshRound: false, existing: null).ShouldBe(now, "never in the future");
        SignInPrincipal.ProviderAuthenticatedAt(null, now, freshRound: true, existing: earlier).ShouldBe(now);
        SignInPrincipal.ProviderAuthenticatedAt(null, now, freshRound: false, existing: earlier).ShouldBe(earlier, "no fresher than before");
        SignInPrincipal.ProviderAuthenticatedAt(null, now, freshRound: false, existing: null).ShouldBeNull("nothing to go by: unknown, never now");

        var unknown = SignInPrincipal.WithAuthenticatedAt(SignIn(), null);
        SignInPrincipal.AuthenticationTimeUnknown(unknown).ShouldBeTrue();
        SignInPrincipal.AuthenticatedAt(unknown, ClaimNames.Default).ShouldBeNull();
        SignInPrincipal.AuthenticationTimeUnknown(SignInPrincipal.WithAuthenticatedAt(unknown, earlier)).ShouldBeFalse();
    }

    [Fact]
    public void A_provider_s_sign_in_from_before_the_claim_counts_as_unknown_a_local_one_as_its_sign_in()
    {
        var at = DateTimeOffset.FromUnixTimeSeconds(2000);
        var federated = SignInPrincipal.Create(Guid.NewGuid(), AuthenticationStrength.Password, at, ClaimNames.Default, "test", "entra");
        SignInPrincipal.AuthenticationTimeUnknown(federated).ShouldBeTrue();
        SignInPrincipal.AuthenticatedAt(federated, ClaimNames.Default).ShouldBeNull();

        foreach (var provider in new[] { ClientProviders.Local, null })
        {
            var other = SignInPrincipal.Create(Guid.NewGuid(), AuthenticationStrength.Password, at, ClaimNames.Default, "test", provider);
            SignInPrincipal.AuthenticationTimeUnknown(other).ShouldBeFalse();
            SignInPrincipal.AuthenticatedAt(other, ClaimNames.Default).ShouldBe(at);
        }
    }

    [Fact]
    public void A_provider_answer_reuses_the_cookie_s_time_only_for_the_same_account_provider_login_and_no_more_factors()
    {
        var names = ClaimNames.Default;
        var account = Guid.NewGuid();
        var login = new JeffOps.Authentication.Domain.Accounts.ExternalLoginKey("https://idp.example", "alice");
        var before = DateTimeOffset.FromUnixTimeSeconds(1500);
        ClaimsPrincipal Cookie(Guid who, string provider, JeffOps.Authentication.Domain.Accounts.ExternalLoginKey key, AuthenticationStrength strength) =>
            SignInPrincipal.WithAuthenticatedAt(UpstreamIdentity.BindLogin(
                SignInPrincipal.Create(who, strength, DateTimeOffset.FromUnixTimeSeconds(2000), names, "test", provider), key), before);
        ClaimsPrincipal Next(AuthenticationStrength strength) =>
            UpstreamIdentity.BindLogin(SignInPrincipal.Create(account, strength, DateTimeOffset.FromUnixTimeSeconds(3000), names, "test", "idp"), login);
        var mfa = new AuthenticationStrength(["pwd", "mfa"]);

        UpstreamIdentity.ReusableAuthenticatedAt(Cookie(account, "idp", login, mfa), Next(mfa), names, login).ShouldBe(before);
        UpstreamIdentity.ReusableAuthenticatedAt(Cookie(account, "idp", login, mfa), Next(AuthenticationStrength.Password), names, login).ShouldBe(before);
        UpstreamIdentity.ReusableAuthenticatedAt(null, Next(mfa), names, login).ShouldBeNull();
        UpstreamIdentity.ReusableAuthenticatedAt(Cookie(Guid.NewGuid(), "idp", login, mfa), Next(mfa), names, login).ShouldBeNull("another account");
        UpstreamIdentity.ReusableAuthenticatedAt(Cookie(account, "other", login, mfa), Next(mfa), names, login).ShouldBeNull("another provider");
        UpstreamIdentity.ReusableAuthenticatedAt(Cookie(account, "idp", new JeffOps.Authentication.Domain.Accounts.ExternalLoginKey("https://idp.example", "bob"), mfa), Next(mfa), names, login).ShouldBeNull("another login");
        UpstreamIdentity.ReusableAuthenticatedAt(Cookie(account, "idp", login, AuthenticationStrength.Password), Next(mfa), names, login)
            .ShouldBeNull("the new answer has a factor the cookie's sign-in didn't");
    }

    [Fact]
    public void Step_up_age_is_measured_from_when_the_user_authenticated_not_from_auth_time()
    {
        var names = ClaimNames.Default;
        var now = DateTimeOffset.FromUnixTimeSeconds(10_000);
        ClaimsPrincipal Token(params (string Type, string Value)[] claims) =>
            new(new ClaimsIdentity(claims.Select(claim => new Claim(claim.Type, claim.Value)).Append(new Claim(names.StepUp, names.StepUpSatisfied)), "test"));
        var recent = now.AddMinutes(-1).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture);
        var old = now.AddHours(-1).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture);

        JeffOps.Authentication.Abstractions.Access.AccessContextReader.IsSteppedUp(Token((names.AuthenticationTime, recent), (names.AuthenticatedAt, old)), names, TimeSpan.FromMinutes(15), now)
            .ShouldBeFalse("a recent sign-in, an old authentication");
        JeffOps.Authentication.Abstractions.Access.AccessContextReader.IsSteppedUp(Token((names.AuthenticationTime, recent), (names.AuthenticatedAt, recent)), names, TimeSpan.FromMinutes(15), now)
            .ShouldBeTrue();
        JeffOps.Authentication.Abstractions.Access.AccessContextReader.IsSteppedUp(Token((names.AuthenticationTime, recent)), names, TimeSpan.FromMinutes(15), now)
            .ShouldBeFalse("without it, never recent");
        JeffOps.Authentication.Abstractions.Access.AccessContextReader.IsSteppedUp(Token((names.AuthenticationTime, recent)), names, TimeSpan.Zero, now)
            .ShouldBeTrue("no age asked");
    }
}
