using System.Net;
using System.Text.Json;
using JeffOps.Authentication.Abstractions.Access;
using JeffOps.Authentication.Application.Sessions;

namespace JeffOps.Authentication.Server.Tests;

public sealed class DiscoveryTests
{
    [Fact]
    public async Task The_discovery_document_advertises_the_endpoints_and_pkce()
    {
        await using var server = await TokenServerHost.StartAsync();

        var json = await server.Client.GetStringAsync(new Uri(".well-known/openid-configuration", UriKind.Relative), TestContext.Current.CancellationToken);
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;

        root.GetProperty("issuer").GetString().ShouldBe("https://localhost/");
        root.GetProperty("authorization_endpoint").GetString().ShouldBe("https://localhost/connect/authorize");
        root.GetProperty("userinfo_endpoint").GetString().ShouldBe("https://localhost/connect/userinfo");
        root.GetProperty("end_session_endpoint").GetString().ShouldBe("https://localhost/connect/endsession");
        root.GetProperty("code_challenge_methods_supported").EnumerateArray().Select(value => value.GetString()).ShouldContain("S256");
        root.GetProperty("grant_types_supported").EnumerateArray().Select(value => value.GetString())
            .ShouldBe(["authorization_code", "refresh_token", "client_credentials", "urn:ietf:params:oauth:grant-type:device_code", "urn:ietf:params:oauth:grant-type:jwt-bearer", "urn:jeffops:grant-type:pat"], ignoreOrder: true);
        root.TryGetProperty("pushed_authorization_request_endpoint", out _).ShouldBeFalse("no client here pushes its requests (D32)");
        root.GetProperty("introspection_endpoint").GetString().ShouldBe("https://localhost/connect/introspect");
        root.GetProperty("device_authorization_endpoint").GetString().ShouldBe("https://localhost/connect/device");
    }

    [Fact]
    public async Task Jwks_publishes_the_signing_key()
    {
        await using var server = await TokenServerHost.StartAsync();

        var json = await server.Client.GetStringAsync(new Uri(".well-known/jwks", UriKind.Relative), TestContext.Current.CancellationToken);
        using var document = JsonDocument.Parse(json);

        var key = document.RootElement.GetProperty("keys").EnumerateArray().ShouldHaveSingleItem();
        key.GetProperty("kty").GetString().ShouldBe("RSA");
        key.TryGetProperty("d", out _).ShouldBeFalse("only public parameters are published");
    }

    [Theory]
    [InlineData(".well-known/openid-configuration")]
    [InlineData(".well-known/jwks")]
    public async Task Discovery_and_the_key_set_may_be_cached_for_five_minutes(string path)
    {
        await using var server = await TokenServerHost.StartAsync();

        using var response = await server.Client.GetAsync(new Uri(path, UriKind.Relative), TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        response.Headers.CacheControl.ShouldNotBeNull();
        response.Headers.CacheControl.Public.ShouldBeTrue();
        response.Headers.CacheControl.NoStore.ShouldBeFalse();
        response.Headers.CacheControl.MaxAge.ShouldBe(TimeSpan.FromMinutes(5));
    }

    [Theory]
    [InlineData(".well-known/openid-configuration")]
    [InlineData(".well-known/jwks")]
    public async Task A_cache_holding_the_current_document_is_answered_304_without_a_body(string path)
    {
        await using var server = await TokenServerHost.StartAsync();
        var ct = TestContext.Current.CancellationToken;
        using var first = await server.Client.GetAsync(new Uri(path, UriKind.Relative), ct);
        var etag = first.Headers.ETag.ShouldNotBeNull();

        using var current = new HttpRequestMessage(HttpMethod.Get, path);
        current.Headers.IfNoneMatch.Add(etag);
        using var revalidated = await server.Client.SendAsync(current, ct);
        revalidated.StatusCode.ShouldBe(HttpStatusCode.NotModified);
        (await revalidated.Content.ReadAsByteArrayAsync(ct)).ShouldBeEmpty();
        revalidated.Headers.CacheControl!.MaxAge.ShouldBe(TimeSpan.FromMinutes(5));

        using var stale = new HttpRequestMessage(HttpMethod.Get, path);
        stale.Headers.IfNoneMatch.Add(new System.Net.Http.Headers.EntityTagHeaderValue("\"something-else\""));
        using var refetched = await server.Client.SendAsync(stale, ct);
        refetched.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await refetched.Content.ReadAsStringAsync(ct)).ShouldBe(await first.Content.ReadAsStringAsync(ct));
    }

    [Fact]
    public async Task The_key_set_s_etag_changes_when_a_key_is_published()
    {
        await using var server = await TokenServerHost.StartAsync();
        var ct = TestContext.Current.CancellationToken;
        async Task<string> ETagAsync(string path)
        {
            using var response = await server.Client.GetAsync(new Uri(path, UriKind.Relative), ct);
            return response.Headers.ETag.ShouldNotBeNull().Tag;
        }

        var before = await ETagAsync(".well-known/jwks");
        (await ETagAsync(".well-known/openid-configuration")).ShouldNotBe(before, "a hash of each document");
        (await ETagAsync(".well-known/jwks")).ShouldBe(before, "the same document, the same tag");

        server.Time.Advance(TimeSpan.FromDays(31));
        await Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetServices<Microsoft.Extensions.Hosting.IHostedService>(server.Services).OfType<JeffOps.Authentication.Infrastructure.Keys.KeyRotationService>().Single()
            .RotateOnceAsync(ct);

        (await ETagAsync(".well-known/jwks")).ShouldNotBe(before, "a new key is published");
    }
}

public sealed class ClientCredentialsTests
{
    [Fact]
    public async Task A_service_gets_a_service_principal_token_with_its_permissions()
    {
        await using var server = await TokenServerHost.StartAsync();

        var response = await server.ClientCredentialsAsync();

        response.Status.ShouldBe(HttpStatusCode.OK, response.Body.ToString());
        response.RefreshToken.ShouldBeNull();
        response.Access.Subject.ShouldBe(TokenServerHost.ServiceClient);
        response.Claims("lvl").ShouldBe(["Service"]);
        response.Claims("perm").ShouldBe(["auth.accounts.lookup", "reports.*"], ignoreOrder: true);
        response.Access.Audiences.ShouldBe(["api"]);
    }

    [Fact]
    public async Task A_wrong_secret_is_refused()
    {
        await using var server = await TokenServerHost.StartAsync();

        var response = await server.ClientCredentialsAsync(secret: "wrong-secret-wrong-secret-wrong-secret");

        response.Status.ShouldNotBe(HttpStatusCode.OK);
        response.Error.ShouldBe("invalid_client");
    }

    [Fact]
    public async Task A_client_without_the_grant_is_refused()
    {
        await using var server = await TokenServerHost.StartAsync();

        var response = await server.ClientCredentialsAsync(TokenServerHost.BffClient, TokenServerHost.BffSecret);

        response.Error.ShouldBe("unauthorized_client");
    }
}

public sealed class AuthorizationCodeTests
{
    [Theory]
    [InlineData(true, "true")]
    [InlineData(false, "false")]
    public async Task Tokens_say_whether_the_e_mail_address_was_verified(bool verified, string expected)
    {
        await using var server = await TokenServerHost.StartAsync();
        var account = await server.CreateAccountAsync(emailVerified: verified);

        var tokens = await server.SignInAsync(account.Id);
        tokens.Claims("email").ShouldBe(["ada@example.com"]);
        tokens.Claims("email_verified").ShouldBe([expected]);
        (await server.RefreshAsync(tokens.RefreshToken!)).Claims("email_verified").ShouldBe([expected]);
    }

    [Fact]
    public async Task Without_a_sign_in_the_user_is_sent_to_the_login_page_and_back()
    {
        await using var server = await TokenServerHost.StartAsync();

        var (location, _) = await server.AuthorizeAsync(accountId: null, extra: "&prompt=login");

        location.OriginalString.ShouldStartWith("/login?returnUrl=");
        var returnUrl = Uri.UnescapeDataString(location.OriginalString["/login?returnUrl=".Length..]);
        returnUrl.ShouldStartWith("/connect/authorize?");
        returnUrl.ShouldNotContain("prompt=login", customMessage: "otherwise the user would be asked to sign in forever");
        returnUrl.ShouldContain($"jeffops_signed_in_after={server.Time.GetUtcNow().ToUnixTimeSeconds()}", customMessage: "the new sign-in must follow the request");
    }

    [Fact]
    public async Task Coming_back_from_a_fresh_sign_in_only_a_sign_in_after_the_request_counts()
    {
        await using var server = await TokenServerHost.StartAsync();
        var account = await server.CreateAccountAsync();
        var asked = server.Time.GetUtcNow().ToUnixTimeSeconds();
        server.Time.Advance(TimeSpan.FromMinutes(1));

        async Task<Uri> AuthorizeSignedInAtAsync(long signedInAt)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get,
                $"connect/authorize?client_id={TokenServerHost.BffClient}&response_type=code&redirect_uri={Uri.EscapeDataString(TokenServerHost.BffRedirect)}" +
                $"&scope=openid&code_challenge={SoftwareAuthenticator.Base64Url(System.Security.Cryptography.SHA256.HashData("verifier"u8))}&code_challenge_method=S256&state=xyz&jeffops_signed_in_after={asked}");
            request.Headers.Add(HeaderSignIn.Header, $"{account.Id}|pwd,mfa|{signedInAt}");
            return (await server.Client.SendAsync(request, TestContext.Current.CancellationToken)).Headers.Location!;
        }

        // The browser's sign-in from before the request (an SSO session) doesn't count: sign in again.
        (await AuthorizeSignedInAtAsync(asked - 1)).OriginalString.ShouldStartWith("/login?returnUrl=");

        // A sign-in after it completes the request.
        (await AuthorizeSignedInAtAsync(asked + 30)).OriginalString.ShouldStartWith(TokenServerHost.BffRedirect);
    }

    [Fact]
    public async Task A_time_added_to_the_url_can_t_skip_prompt_login()
    {
        await using var server = await TokenServerHost.StartAsync();
        var account = await server.CreateAccountAsync();
        var signedInAt = server.Time.GetUtcNow().ToUnixTimeSeconds();
        server.Time.Advance(TimeSpan.FromMinutes(1));

        // Only the server's own cookie, for this very request, says the user signed in again for it.
        var (location, _) = await server.AuthorizeAsync(account.Id, extra: $"&prompt=login&jeffops_signed_in_after={signedInAt - 60}");
        location.OriginalString.ShouldStartWith("/login?returnUrl=");
    }

    [Theory]
    [InlineData("&code_challenge_method=plain")]
    [InlineData("")]
    public async Task Pkce_without_s256_is_refused(string method)
    {
        // Plain PKCE, or a challenge with no method (which means plain), is refused.
        await using var server = await TokenServerHost.StartAsync();
        var account = await server.CreateAccountAsync();
        var query = $"connect/authorize?client_id={TokenServerHost.BffClient}&response_type=code&redirect_uri={Uri.EscapeDataString(TokenServerHost.BffRedirect)}" +
            $"&scope=openid&code_challenge=a-plain-challenge-that-is-long-enough-to-be-accepted-1234567890{method}&state=xyz";
        using var request = new HttpRequestMessage(HttpMethod.Get, query);
        request.Headers.Add(HeaderSignIn.Header, $"{account.Id}|pwd,mfa|{server.Time.GetUtcNow().ToUnixTimeSeconds()}");

        var response = await server.Client.SendAsync(request, TestContext.Current.CancellationToken);

        (response.Headers.Location?.ToString() ?? await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).ShouldNotContain("code=");
    }

    [Fact]
    public async Task A_local_sign_in_isn_t_sent_round_for_an_authentication_context_it_can_t_report()
    {
        await using var server = await TokenServerHost.StartAsync();
        var account = await server.CreateAccountAsync();

        var (code, _) = await server.AuthorizeAsync(account.Id, extra: "&acr_values=c1");
        code.OriginalString.ShouldStartWith(TokenServerHost.BffRedirect);
    }

    [Fact]
    public async Task An_unusable_acr_values_asks_for_nothing()
    {
        await using var server = await TokenServerHost.StartAsync();
        var account = await server.CreateAccountAsync();

        var (code, _) = await server.AuthorizeAsync(account.Id, extra: "&acr_values=" + Uri.EscapeDataString("<script>"));
        code.OriginalString.ShouldStartWith(TokenServerHost.BffRedirect);
    }

    [Fact]
    public async Task Prompt_none_without_a_sign_in_answers_login_required()
    {
        await using var server = await TokenServerHost.StartAsync();

        var (location, _) = await server.AuthorizeAsync(accountId: null, extra: "&prompt=none");

        TokenServerHost.QueryValue(location, "error").ShouldBe("login_required");
    }

    [Fact]
    public async Task The_code_flow_with_pkce_issues_access_identity_and_refresh_tokens()
    {
        await using var server = await TokenServerHost.StartAsync();
        var account = await server.CreateAccountAsync();
        var tenant = server.Tenants.AddMembership(account.Id);

        var tokens = await server.SignInAsync(account.Id, scope: "openid profile email offline_access api");

        tokens.Status.ShouldBe(HttpStatusCode.OK, tokens.Body.ToString());
        tokens.RefreshToken.ShouldNotBeNull();
        tokens.IdToken.ShouldNotBeNull();
        tokens.Access.Subject.ShouldBe(account.Id.ToString());
        tokens.Claims("tid").ShouldBe([tenant.ToString()]);
        tokens.Claims("lvl").ShouldBe(["Tenant"]);
        tokens.Claims("amr").ShouldBe(["pwd", "mfa"], ignoreOrder: true);
        tokens.Claims("step_up").ShouldBe(["mfa"]);
        tokens.Access.Audiences.ShouldBe(["api"]);
    }

    [Fact]
    public async Task A_sign_in_whose_authentication_time_nobody_knows_gets_no_authenticated_at_no_step_up_and_never_meets_max_age()
    {
        // D37, fail closed: a provider answer without a time, not for a fresh round, with no earlier sign-in to go by.
        await using var server = await TokenServerHost.StartAsync();
        var account = await server.CreateAccountAsync();
        var unknown = $"{account.Id}|pwd,mfa|{server.Time.GetUtcNow().ToUnixTimeSeconds()}|{SignInPrincipal.UnknownAuthenticationTime}";

        var (location, verifier) = await server.AuthorizeAsync(null, scope: "openid offline_access api", signInHeader: unknown);
        location.ToString().ShouldStartWith(TokenServerHost.BffRedirect, customMessage: location.ToString());
        var tokens = await server.TokenAsync(new()
        {
            ["grant_type"] = "authorization_code",
            ["code"] = TokenServerHost.QueryValue(location, "code")!,
            ["redirect_uri"] = TokenServerHost.BffRedirect,
            ["code_verifier"] = verifier,
            ["client_id"] = TokenServerHost.BffClient,
            ["client_secret"] = TokenServerHost.BffSecret,
        });
        tokens.Status.ShouldBe(HttpStatusCode.OK, tokens.Body.ToString());
        tokens.Claims(SignInPrincipal.AuthenticatedAtClaim).ShouldBeEmpty("no time is made up");
        tokens.Claims("step_up").ShouldBeEmpty();
        tokens.Claims("auth_time").ShouldBe([server.Time.GetUtcNow().ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)], "auth_time stays the sign-in");
        var idToken = new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(tokens.IdToken.ShouldNotBeNull());
        idToken.Claims.ShouldNotContain(claim => claim.Type == SignInPrincipal.AuthenticatedAtClaim);

        // A refresh keeps it that way, and the session still counts from its sign-in.
        var refreshed = await server.RefreshAsync(tokens.RefreshToken.ShouldNotBeNull());
        refreshed.Status.ShouldBe(HttpStatusCode.OK, refreshed.Body.ToString());
        refreshed.Claims(SignInPrincipal.AuthenticatedAtClaim).ShouldBeEmpty();
        refreshed.Claims("step_up").ShouldBeEmpty();
        refreshed.Claims("auth_time").ShouldBe(tokens.Claims("auth_time"));

        // max_age, however long, is never met: sign in again; silently, login_required.
        var (again, _) = await server.AuthorizeAsync(null, extra: "&max_age=86400", signInHeader: unknown);
        again.OriginalString.ShouldNotStartWith(TokenServerHost.BffRedirect);
        var (silent, _) = await server.AuthorizeAsync(null, extra: "&max_age=86400&prompt=none", signInHeader: unknown);
        TokenServerHost.QueryValue(silent, "error").ShouldBe("login_required");
    }

    [Fact]
    public async Task Without_multi_factor_there_is_no_step_up()
    {
        await using var server = await TokenServerHost.StartAsync();
        var account = await server.CreateAccountAsync();

        var tokens = await server.SignInAsync(account.Id, multiFactor: false);

        tokens.Claims("step_up").ShouldBeEmpty();
        tokens.Claims("lvl").ShouldBe(["Tenant"]);
        tokens.Claims("tid").ShouldBeEmpty("an account without memberships gets a tenant-less session");
    }

    [Fact]
    public async Task Requiring_mfa_for_sign_in_refuses_a_single_factor_sign_in()
    {
        await using var server = await TokenServerHost.StartAsync(new() { ["JeffOps:TokenServer:Mfa:RequireForSignIn"] = "true" });
        var account = await server.CreateAccountAsync();

        var (location, _) = await server.AuthorizeAsync(account.Id, multiFactor: false);

        TokenServerHost.QueryValue(location, "error").ShouldBe("access_denied");
        TokenServerHost.QueryValue(location, "code").ShouldBe("mfa_required");
    }

    [Fact]
    public async Task A_disabled_account_cannot_sign_in()
    {
        await using var server = await TokenServerHost.StartAsync();
        var account = await server.CreateAccountAsync();
        await server.WithAccountAsync(account.Id, existing => existing.Disable(server.Time.GetUtcNow()));

        var (location, _) = await server.AuthorizeAsync(account.Id);

        TokenServerHost.QueryValue(location, "error").ShouldBe("access_denied");
    }

    [Fact]
    public async Task The_tenant_hint_selects_the_tenant()
    {
        await using var server = await TokenServerHost.StartAsync();
        var account = await server.CreateAccountAsync();
        server.Tenants.AddMembership(account.Id);
        var second = server.Tenants.AddMembership(account.Id, AccessLevel.Organization);

        var tokens = await server.SignInAsync(account.Id, tenantHint: second.ToString());

        tokens.Claims("tid").ShouldBe([second.ToString()]);
        tokens.Claims("lvl").ShouldBe(["Organization"]);
    }

    [Fact]
    public async Task Userinfo_returns_the_profile_for_the_granted_scopes()
    {
        await using var server = await TokenServerHost.StartAsync();
        var account = await server.CreateAccountAsync("grace@example.com");
        var tokens = await server.SignInAsync(account.Id);

        var response = await server.SendAsync(HttpMethod.Get, "connect/userinfo", tokens.AccessToken);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        body.RootElement.GetProperty("sub").GetString().ShouldBe(account.Id.ToString());
        body.RootElement.GetProperty("email").GetString().ShouldBe("grace@example.com");
        body.RootElement.GetProperty("name").GetString().ShouldBe("Ada Lovelace");
    }
}

public class RefreshTests
{
    /// <summary>Which keys the servers of these tests sign with; the local-signing run overrides it (review M3).</summary>
    protected virtual ServerKeys Keys => ServerKeys.Database;

    private Task<TokenServerHost> StartAsync(Dictionary<string, string?>? overrides = null) =>
        TokenServerHost.StartAsync(overrides, keys: Keys);

    [Fact]
    public async Task Refreshing_rebuilds_claims_from_live_state()
    {
        await using var server = await StartAsync();
        var account = await server.CreateAccountAsync();
        var tenant = server.Tenants.AddMembership(account.Id);
        var tokens = await server.SignInAsync(account.Id);

        // The membership is upgraded after sign-in; the refreshed token reflects it.
        server.Tenants.Memberships[account.Id] = [new(tenant, null, null, AccessLevel.Organization)];
        var refreshed = await server.RefreshAsync(tokens.RefreshToken!);

        refreshed.Status.ShouldBe(HttpStatusCode.OK, refreshed.Body.ToString());
        refreshed.Claims("lvl").ShouldBe(["Organization"]);
        refreshed.RefreshToken.ShouldNotBe(tokens.RefreshToken, "refresh tokens rotate");
    }

    [Fact]
    public async Task A_disabled_account_can_no_longer_refresh()
    {
        await using var server = await StartAsync();
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id);
        await server.WithAccountAsync(account.Id, existing => existing.Disable(server.Time.GetUtcNow()));

        var refreshed = await server.RefreshAsync(tokens.RefreshToken!);

        // Disabling revokes the account's tokens at once, so the protocol layer refuses the refresh token itself; the account
        // check behind it (code account_inactive) covers grants that were not revoked.
        refreshed.Error.ShouldBe("invalid_grant");
        refreshed.AccessToken.ShouldBeNull();
    }

    [Fact]
    public async Task A_removed_membership_ends_the_session_in_that_tenant()
    {
        await using var server = await StartAsync();
        var account = await server.CreateAccountAsync();
        server.Tenants.AddMembership(account.Id);
        var tokens = await server.SignInAsync(account.Id);
        server.Tenants.Memberships[account.Id] = [];

        var refreshed = await server.RefreshAsync(tokens.RefreshToken!);

        refreshed.Code.ShouldBe("no_membership");
    }

    [Fact]
    public async Task The_absolute_session_lifetime_is_not_extended_by_refreshing()
    {
        await using var server = await StartAsync();
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id);

        server.Time.Advance(TimeSpan.FromHours(8) + TimeSpan.FromMinutes(1));
        var refreshed = await server.RefreshAsync(tokens.RefreshToken!);

        // The refresh token's own lifetime is capped at the session's end, so the protocol layer already refuses it; the
        // session check behind it refuses the same (code session_expired) for any grant that outlives the session.
        refreshed.Error.ShouldBe("invalid_grant", refreshed.Body.ToString());
        refreshed.AccessToken.ShouldBeNull();
    }

    [Theory]
    [InlineData("1.00:00:00", 23, true)]
    [InlineData("1.00:00:00", 25, false)]
    [InlineData("01:00:00", 2, false)]
    public async Task A_client_s_own_session_lifetime_decides_when_its_sessions_end(string lifetime, int hoursLater, bool refreshes)
    {
        await using var server = await StartAsync(new() { ["JeffOps:TokenServer:Clients:0:SessionLifetime"] = lifetime });
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id);

        server.Time.Advance(TimeSpan.FromHours(hoursLater));
        var refreshed = await server.RefreshAsync(tokens.RefreshToken!);

        (refreshed.AccessToken is not null).ShouldBe(refreshes, refreshed.Body.ToString());
    }

    [Fact]
    public async Task A_client_s_session_lifetime_must_be_positive() =>
        (await Should.ThrowAsync<Microsoft.Extensions.Options.OptionsValidationException>(() => StartAsync(new()
        {
            ["JeffOps:TokenServer:Clients:0:SessionLifetime"] = "00:00:00",
        }))).Message.ShouldContain("SessionLifetime");

    [Fact]
    public async Task A_directory_outage_is_a_server_error_not_a_sign_out()
    {
        await using var server = await StartAsync();
        var account = await server.CreateAccountAsync();
        server.Tenants.AddMembership(account.Id);
        var tokens = await server.SignInAsync(account.Id);
        server.Tenants.Unavailable = true;

        var refreshed = await server.RefreshAsync(tokens.RefreshToken!);

        refreshed.Error.ShouldBe("server_error");
        refreshed.Code.ShouldBe("directory_unavailable");
    }

    [Fact]
    public async Task A_reused_refresh_token_is_refused()
    {
        await using var server = await StartAsync();
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id);

        (await server.RefreshAsync(tokens.RefreshToken!)).Status.ShouldBe(HttpStatusCode.OK);
        (await server.RefreshAsync(tokens.RefreshToken!)).Error.ShouldBe("invalid_grant");
    }
}
