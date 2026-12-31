using System.Net;
using System.Security.Claims;
using JeffOps.Authentication.Abstractions.Claims;
using JeffOps.Authentication.Endpoints.Features.Federation;
using JeffOps.Authentication.Application;
using JeffOps.Authentication.Application.Federation;
using JeffOps.Authentication.Application.Sessions;
using JeffOps.Authentication.Domain.Sessions;
using JeffOps.Authentication.Application.Abstractions;
using JeffOps.Authentication.Domain.Accounts;
using JeffOps.Authentication.Federation.Entra;
using JeffOps.Authentication.Federation.Oidc;
using JeffOps.Authentication.Infrastructure.Persistence;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Options;

namespace JeffOps.Authentication.Server.Tests;

/// <summary>
/// Federation end to end: a second token server plays the upstream identity provider, and this server signs users in
/// through it with <c>AddOidcProvider</c>, exactly as it would with Okta, Keycloak or Google.
/// </summary>
public sealed class FederationTests
{
    private const string DownstreamSecret = "downstream-secret-that-is-at-least-thirty-two-chars";

    private static Task<TokenServerHost> StartUpstreamAsync() =>
        TokenServerHost.StartAsync(new()
        {
            ["JeffOps:TokenServer:Issuer"] = "https://upstream.test/",
            ["JeffOps:TokenServer:Clients:3:ClientId"] = "downstream",
            ["JeffOps:TokenServer:Clients:3:ClientSecret"] = DownstreamSecret,
            ["JeffOps:TokenServer:Clients:3:GrantTypes:0"] = "authorization_code",
            ["JeffOps:TokenServer:Clients:3:GrantTypes:1"] = "refresh_token",
            ["JeffOps:TokenServer:Clients:3:RedirectUris:0"] = "https://localhost/signin/callback/upstream",
            ["JeffOps:TokenServer:Clients:3:Scopes:0"] = "openid",
            ["JeffOps:TokenServer:Clients:3:Scopes:1"] = "profile",
            ["JeffOps:TokenServer:Clients:3:Scopes:2"] = "email",
            ["JeffOps:TokenServer:Clients:3:Scopes:3"] = "offline_access",
        });

    private static Task<TokenServerHost> StartDownstreamAsync(
        TokenServerHost upstream,
        Dictionary<string, string?>? settings = null,
        Action<OidcProviderOptions>? configureProvider = null,
        Func<HttpMessageHandler, HttpMessageHandler>? backChannel = null,
        Action<Microsoft.AspNetCore.Builder.WebApplicationBuilder>? configure = null)
    {
        var upstreamHandler = backChannel is null ? upstream.CreateHandler() : backChannel(upstream.CreateHandler());
        return TokenServerHost.StartAsync(
            new Dictionary<string, string?>(settings ?? new() { ["JeffOps:TokenServer:Federation:OpenRegistration"] = "true" })
            {
                ["JeffOps:TokenServer:Federation:DomainProviders:upstream.example"] = "upstream",
            },
            configure: builder =>
            {
                new Application.DependencyInjection.AuthenticationBuilder(builder.Services, builder.Configuration).AddOidcProvider("upstream", provider =>
                {
                    provider.Authority = new Uri("https://upstream.test/");
                    provider.ClientId = "downstream";
                    provider.ClientSecret = DownstreamSecret;
                    provider.DisplayName = "Upstream IdP";
                    configureProvider?.Invoke(provider);
                });

                // The OpenIddict client's back channel (discovery, token endpoint) goes to the upstream test server.
                builder.Services.PostConfigureAll<HttpClientFactoryOptions>(options =>
                    options.HttpMessageHandlerBuilderActions.Add(handler => handler.PrimaryHandler = upstreamHandler));
                configure?.Invoke(builder);
            },
            cookieSignIn: true);
    }

    [Fact]
    public async Task Sign_ins_started_upstream_are_limited_per_address_only_and_store_nothing()
    {
        // A long return target travels in the browser, so nothing is stored; the per-address budget is the only limit
        // one address, an IPv6 caller by its /48, is held to a few a minute (D34).
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(
            upstream,
            new()
            {
                ["JeffOps:TokenServer:Federation:OpenRegistration"] = "true",
                ["JeffOps:RateLimiting:UpstreamSignInsPerAddress:PermitLimit"] = "2",
            },
            configure: builder => builder.Services.AddTransient<Microsoft.AspNetCore.Hosting.IStartupFilter, RateLimitTests.AddressFromHeaderFilter>());
        var tokensBefore = await TokenRowsAsync(downstream);

        async Task<HttpResponseMessage> StartFromAsync(string address)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "signin/upstream?returnUrl=%2Fdone");
            request.Headers.Add(RateLimitTests.AddressHeader, address);
            return await downstream.Client.SendAsync(request, TestContext.Current.CancellationToken);
        }

        (await StartFromAsync("2001:db8:1:1::1")).Headers.Location!.Host.ShouldBe("upstream.test");
        (await StartFromAsync("2001:db8:1:2::1")).Headers.Location!.Host.ShouldBe("upstream.test");

        // A person is at the other end: back to the login page, which asks them to try again shortly.
        using var busy = await StartFromAsync("2001:db8:1:ffff::1");
        busy.StatusCode.ShouldBe(HttpStatusCode.Redirect, "the same /48");
        busy.Headers.Location!.OriginalString.ShouldBe("/account/login?returnUrl=%2Fdone&error=busy");
        busy.Headers.RetryAfter.ShouldNotBeNull();

        for (var i = 0; i < 20; i++)
        {
            (await StartFromAsync($"203.0.113.{i}")).Headers.Location!.Host.ShouldBe("upstream.test", $"address {i}: others aren't held up");
        }

        (await TokenRowsAsync(downstream)).ShouldBe(tokensBefore, "no state is stored for a sign-in started upstream");

        downstream.Time.Advance(TimeSpan.FromMinutes(1));
        (await StartFromAsync("2001:db8:1:ffff::1")).Headers.Location!.Host.ShouldBe("upstream.test");
    }

    [Fact]
    public async Task A_refused_sign_in_sets_no_return_cookie()
    {
        // A long return page with a decision travels in a sealed cookie. A caller over the per-address limit is refused before anything
        // is set: its response carries no cookie.
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(
            upstream,
            new()
            {
                ["JeffOps:TokenServer:Federation:OpenRegistration"] = "true",
                ["JeffOps:RateLimiting:UpstreamSignInsPerAddress:PermitLimit"] = "1",
            },
            configure: builder => builder.Services.AddTransient<Microsoft.AspNetCore.Hosting.IStartupFilter, RateLimitTests.AddressFromHeaderFilter>());
        var longReturn = Uri.EscapeDataString("/?jeffops_silent=1&x=" + new string('z', 600));

        async Task<HttpResponseMessage> StartFromAsync(string address)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"signin/upstream?returnUrl={longReturn}");
            request.Headers.Add(RateLimitTests.AddressHeader, address);
            return await downstream.Client.SendAsync(request, TestContext.Current.CancellationToken);
        }

        var admitted = await StartFromAsync("2001:db8:2:1::1");
        admitted.Headers.Location!.Host.ShouldBe("upstream.test");
        admitted.Headers.TryGetValues("Set-Cookie", out var cookies).ShouldBeTrue();
        cookies!.ShouldContain(cookie => cookie.StartsWith(ReturnTargetCookie.NamePrefix, StringComparison.Ordinal));

        using var busy = await StartFromAsync("2001:db8:2:ffff::1");
        busy.Headers.Location!.OriginalString.ShouldContain("error=busy");
        busy.Headers.TryGetValues("Set-Cookie", out _).ShouldBeFalse("a refused sign-in sets no return cookie");
    }

    [Fact]
    public async Task A_long_step_up_target_that_carries_decisions_keeps_the_provider_url_short_and_returns_to_it()
    {
        // The step-up return target carries decisions, so it can't be cut to its path; it is stored and the provider URL
        // carries a reference. Entra rejects a long query string (AADSTS90015), so this guards the URL length end to end.
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream);
        var lin = await upstream.CreateAccountAsync("lin@upstream.example");
        var target = $"/done?jeffops_signed_in_after={downstream.Time.GetUtcNow().ToUnixTimeSeconds()}&jeffops_note={new string('x', 700)}";
        using var browser = new Browser(downstream);

        // Baseline: the same fresh sign-in with a short target. Only the state is compared: the step-up parameters
        // (prompt, max_age) are the same for both, and the state is where the return target travels.
        var shortTarget = $"/done?jeffops_signed_in_after={downstream.Time.GetUtcNow().ToUnixTimeSeconds()}";
        var baseline = await browser.GetAsync(downstream, $"signin/upstream?returnUrl={Uri.EscapeDataString(shortTarget)}");
        var challenge = await browser.GetAsync(downstream, $"signin/upstream?returnUrl={Uri.EscapeDataString(target)}");
        challenge.StatusCode.ShouldBe(HttpStatusCode.Redirect, await challenge.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        challenge.Headers.Location!.Host.ShouldBe("upstream.test");
        var state = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(challenge.Headers.Location.Query)["state"].ToString();
        var baselineState = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(baseline.Headers.Location!.Query)["state"].ToString();
        var added = state.Length - baselineState.Length;
        added.ShouldBeLessThan(120, $"state grew {added} chars; the long target should travel as a short reference, not as its text");

        // The provider got prompt=login: the older session doesn't count, so it asks the user to sign in again.
        using var atUpstream = new Browser(upstream);
        Uri? answer;
        using (var authorize = new HttpRequestMessage(HttpMethod.Get, challenge.Headers.Location.PathAndQuery.TrimStart('/')))
        {
            authorize.Headers.Add(HeaderSignIn.Header, $"{lin.Id}|pwd,mfa|{upstream.Time.GetUtcNow().AddHours(-1).ToUnixTimeSeconds()}");
            var asked = await atUpstream.SendAsync(authorize);
            asked.Headers.Location!.OriginalString.ShouldStartWith("/login?returnUrl=", customMessage: "the provider asks the user to authenticate again");
            var again = Uri.UnescapeDataString(asked.Headers.Location.OriginalString["/login?returnUrl=".Length..]);
            using var resumed = new HttpRequestMessage(HttpMethod.Get, again.TrimStart('/'));
            resumed.Headers.Add(HeaderSignIn.Header, $"{lin.Id}|pwd,mfa|{upstream.Time.GetUtcNow().ToUnixTimeSeconds()}");
            var code = await atUpstream.SendAsync(resumed);
            code.Headers.Location!.ToString().ShouldStartWith("https://localhost/signin/callback/upstream");
            answer = code.Headers.Location;
        }

        var back = await BackFromProviderAsync(downstream, browser, answer);
        back.Headers.Location!.OriginalString.ShouldBe(target, "the sign-in returns to the stored target, once");
    }

    [Fact]
    public async Task A_silent_sign_in_with_a_long_decision_target_keeps_the_provider_state_short()
    {
        // A silent sign-in (jeffops_silent) is a decision too: its long target travels in the browser, not in the provider state.
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream);
        using var browser = new Browser(downstream);
        var target = "/?jeffops_silent=1&x=" + new string('a', 700);

        var challenge = await browser.GetAsync(downstream, $"signin/upstream?returnUrl={Uri.EscapeDataString(target)}");
        challenge.Headers.Location!.Host.ShouldBe("upstream.test");
        var state = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(challenge.Headers.Location.Query)["state"].ToString();
        state.Length.ShouldBeLessThan(2000, "the silent long target is in the cookie, not in the provider state");
        challenge.Headers.TryGetValues("Set-Cookie", out var cookies).ShouldBeTrue();
        cookies!.ShouldContain(cookie => cookie.StartsWith(JeffOps.Authentication.Endpoints.Features.Federation.ReturnTargetCookie.NamePrefix, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_provider_s_answer_signs_in_once_without_a_stored_state()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream);
        var upstreamAccount = (await upstream.CreateAccountAsync("lin@upstream.example")).Id;
        using var browser = new Browser(downstream);

        var challenge = await browser.GetAsync(downstream, "signin/upstream?returnUrl=%2Fdone");
        using var authorize = new HttpRequestMessage(HttpMethod.Get, challenge.Headers.Location!.PathAndQuery);
        authorize.Headers.Add(HeaderSignIn.Header, $"{upstreamAccount}|pwd,mfa|{upstream.Time.GetUtcNow().ToUnixTimeSeconds()}");
        var answer = (await upstream.Client.SendAsync(authorize, TestContext.Current.CancellationToken)).Headers.Location!;

        (await BackFromProviderAsync(downstream, browser, answer)).Headers.Location!.OriginalString.ShouldBe("/done");

        // The same answer again, from the same browser: the state isn't stored, but the sign-in doesn't happen twice.
        var replayed = await BackFromProviderAsync(downstream, browser, answer);
        replayed.Headers.Location?.OriginalString.ShouldNotBe("/done");

        // And from another browser, without the first one's request forgery protection cookie.
        using var stranger = new Browser(downstream);
        var elsewhere = await BackFromProviderAsync(downstream, stranger, answer);
        elsewhere.Headers.Location?.OriginalString.ShouldNotBe("/done");
    }

    [Fact]
    public async Task A_callback_without_a_valid_state_is_logged_apart_from_failed_sign_ins()
    {
        var logs = new RecordingLogs();
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream, configure: builder =>
            builder.Services.AddSingleton<Microsoft.Extensions.Logging.ILoggerProvider>(logs));
        using var browser = new Browser(downstream);

        var forged = await browser.GetAsync(downstream, "signin/callback/upstream?code=forged&state=forged");

        forged.Headers.Location?.OriginalString.ShouldNotBe("/done");
        logs.Entries.Where(entry => entry.Category == Application.SecurityEvents.Category).Select(entry => entry.Message)
            .ShouldBe(["sec:sign_in_failed account=- client=- provider=- reason=invalid_callback silent=False"]);
    }

    private static async Task<int> TokenRowsAsync(TokenServerHost host)
    {
        await using var scope = host.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<Infrastructure.Persistence.AuthenticationDbContext>()
            .Set<OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreToken>().CountAsync(TestContext.Current.CancellationToken);
    }

    /// <summary>Plays the browser: follows the redirects between the two servers, carrying each one's cookies.</summary>
    private static async Task<HttpResponseMessage> SignInThroughUpstreamAsync(
        TokenServerHost downstream, TokenServerHost upstream, Browser browser, Guid upstreamAccount, string returnUrl = "/done", DateTimeOffset? upstreamAuthenticatedAt = null)
    {
        // 1. Downstream sends the browser to the upstream authorize endpoint.
        var challenge = await browser.GetAsync(downstream, $"signin/upstream?returnUrl={Uri.EscapeDataString(returnUrl)}");
        challenge.StatusCode.ShouldBe(HttpStatusCode.Redirect, await challenge.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        challenge.Headers.Location!.Host.ShouldBe("upstream.test");

        // 2. The user is signed in at the upstream provider (by default just now; earlier: its single sign-on session), which
        // redirects back with a code.
        using var authorize = new HttpRequestMessage(HttpMethod.Get, challenge.Headers.Location.PathAndQuery);
        authorize.Headers.Add(HeaderSignIn.Header, $"{upstreamAccount}|pwd,mfa|{(upstreamAuthenticatedAt ?? upstream.Time.GetUtcNow()).ToUnixTimeSeconds()}");
        var upstreamResponse = await upstream.Client.SendAsync(authorize, TestContext.Current.CancellationToken);
        upstreamResponse.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        upstreamResponse.Headers.Location!.ToString().ShouldStartWith("https://localhost/signin/callback/upstream");

        // 3. The downstream callback redeems the code, links the account and signs the user in.
        return await BackFromProviderAsync(downstream, browser, upstreamResponse.Headers.Location);
    }

    /// <summary>
    /// Plays the browser coming back from the provider to <paramref name="answer"/>. A browser never sends the fragment: the
    /// callback gets the path and query only. When the provider answered in the fragment, the callback's page must bring it
    /// back: the test checks the page may run its one script (CSP hash) and does what the script does, posting the
    /// fragment's parameters to the callback.
    /// </summary>
    private static async Task<HttpResponseMessage> BackFromProviderAsync(TokenServerHost downstream, Browser browser, Uri answer)
    {
        var arrived = await browser.GetAsync(downstream, answer.PathAndQuery);
        if (answer.Fragment is not { Length: > 1 } fragment)
        {
            return arrived;
        }

        answer.Query.ShouldBeEmpty("a fragment answer carries nothing in the query");
        arrived.StatusCode.ShouldBe(HttpStatusCode.OK, "the callback must read a fragment answer, which it can't see");
        var page = await arrived.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var script = System.Text.RegularExpressions.Regex.Match(page, "<script>(.*?)</script>", System.Text.RegularExpressions.RegexOptions.Singleline);
        script.Success.ShouldBeTrue(page);
        script.Groups[1].Value.ShouldContain("location.hash");
        var hash = Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(script.Groups[1].Value)));
        var policy = arrived.Content.Headers.TryGetValues("Content-Security-Policy", out var onContent) ? string.Join(';', onContent)
            : string.Join(';', arrived.Headers.GetValues("Content-Security-Policy"));
        policy.ShouldContain($"script-src 'sha256-{hash}'");
        policy.ShouldContain("form-action 'self'");
        arrived.Headers.CacheControl!.NoStore.ShouldBeTrue();

        using var post = new HttpRequestMessage(HttpMethod.Post, new Uri(answer.AbsolutePath.TrimStart('/'), UriKind.Relative))
        {
            Content = new FormUrlEncodedContent(fragment[1..].Split('&').Select(pair => pair.Split('=', 2))
                .Select(pair => KeyValuePair.Create(Uri.UnescapeDataString(pair[0].Replace('+', ' ')), Uri.UnescapeDataString((pair.Length > 1 ? pair[1] : string.Empty).Replace('+', ' '))))),
        };
        return await browser.SendAsync(post);
    }

    /// <summary>
    /// The consumer has its providers answer in the fragment: its registrations list response_mode=fragment, and since
    /// OpenIddict's ASP.NET Core client never picks fragment by itself, its challenge asks for the mode its registration lists.
    /// The library leaves all of that alone.
    /// </summary>
    private static void InFragmentMode(Microsoft.AspNetCore.Builder.WebApplicationBuilder builder)
    {
        const string fragment = OpenIddict.Abstractions.OpenIddictConstants.ResponseModes.Fragment;
        builder.Services.Configure<OpenIddict.Client.OpenIddictClientOptions>(options =>
        {
            if (!options.ResponseModes.Contains(fragment))
            {
                options.ResponseModes.Add(fragment);
            }

            foreach (var registration in options.Registrations)
            {
                registration.DisablePushedAuthorizationRequests = true;
                registration.ResponseModes.Add(fragment);
            }
        });

        builder.Services.AddOpenIddict().AddClient().AddEventHandler<OpenIddict.Client.OpenIddictClientEvents.ProcessChallengeContext>(handler => handler
            .UseInlineHandler(context =>
            {
                if (string.IsNullOrEmpty(context.ResponseMode) && context.Registration.ResponseModes.SequenceEqual([fragment]))
                {
                    context.ResponseMode = fragment;
                }

                return default;
            })
            .SetOrder(OpenIddict.Client.OpenIddictClientHandlers.AttachResponseMode.Descriptor.Order - 1_000)
            .SetType(OpenIddict.Client.OpenIddictClientHandlerType.Custom));
    }

    [Fact]
    public async Task A_first_sign_in_through_an_upstream_provider_creates_and_signs_in_a_linked_account()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream);
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");
        using var browser = new Browser(downstream);

        var callback = await SignInThroughUpstreamAsync(downstream, upstream, browser, upstreamAccount.Id);

        callback.Headers.Location!.OriginalString.ShouldBe("/done");

        await using var scope = downstream.Services.CreateAsyncScope();
        var linked = await scope.ServiceProvider.GetRequiredService<IAccountRepository>()
            .FindByExternalLoginAsync(new ExternalLoginKey("https://upstream.test/", upstreamAccount.Id.ToString()), TestContext.Current.CancellationToken);
        linked.ShouldNotBeNull();
        linked.Email.ShouldBe("lin@upstream.example");

        // The sign-in session now completes the normal code flow at the downstream server.
        var (location, _) = await AuthorizeWithBrowserAsync(downstream, browser);
        location.ToString().ShouldStartWith(TokenServerHost.BffRedirect);
    }

    [Fact]
    public async Task A_first_party_client_receives_the_upstream_identity_and_its_chosen_claims_also_after_a_refresh()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream, new()
        {
            ["JeffOps:TokenServer:Federation:OpenRegistration"] = "true",
            ["JeffOps:TokenServer:Clients:0:ForwardUpstreamIdentity"] = "true",
            ["JeffOps:TokenServer:Clients:0:UpstreamClaims:0"] = "roles",
        }, configure: Reporting(new ReportedRoles { Value = "Reader" }));
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");
        using var browser = new Browser(downstream);

        // The sign-in starts from the client's authorization request, so it knows which claims that client takes.
        var (authorize, verifier) = AuthorizePath("openid offline_access api");
        var callback = await SignInThroughUpstreamAsync(downstream, upstream, browser, upstreamAccount.Id, returnUrl: authorize);
        var code = await browser.GetAsync(downstream, callback.Headers.Location!.OriginalString);
        var tokens = await RedeemAsync(downstream, code.Headers.Location!, verifier);

        tokens.Claims("idp").ShouldBe(["upstream"]);
        tokens.Claims("idp_iss").ShouldBe(["https://upstream.test"]);
        tokens.Claims("idp_sub").ShouldBe([upstreamAccount.Id.ToString()]);
        tokens.Claims("roles").ShouldBe(["Reader"]);
        tokens.Claims("email_verified").ShouldBe(["true"], "this server's own claim, from the account");
        new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(tokens.IdToken!).Claims.ShouldNotContain(claim => claim.Type.StartsWith("idp", StringComparison.Ordinal), "access tokens only");

        var refreshed = await downstream.RefreshAsync(tokens.RefreshToken!);
        refreshed.Claims("idp_sub").ShouldBe([upstreamAccount.Id.ToString()]);
        refreshed.Claims("roles").ShouldBe(["Reader"]);
    }

    [Fact]
    public async Task A_role_the_provider_withdrew_leaves_the_access_tokens_at_its_next_check()
    {
        // The provider reports a role in every ID token, refreshed ones too, as Entra reports wids.
        var roles = new ReportedRoles { Value = "Global Administrator" };
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(
            upstream,
            new()
            {
                ["JeffOps:TokenServer:Federation:OpenRegistration"] = "true",
                ["JeffOps:TokenServer:Clients:0:UpstreamClaims:0"] = "roles",
            },
            configureProvider: provider =>
            {
                provider.SessionCheckInterval = TimeSpan.FromMinutes(15);
                provider.IdentityTokenClaims.Add("roles");
            },
            configure: Reporting(roles));
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");
        using var browser = new Browser(downstream);
        var (authorize, verifier) = AuthorizePath("openid offline_access api");
        var callback = await SignInThroughUpstreamAsync(downstream, upstream, browser, upstreamAccount.Id, returnUrl: authorize);
        var code = await browser.GetAsync(downstream, callback.Headers.Location!.OriginalString);
        var tokens = await RedeemAsync(downstream, code.Headers.Location!, verifier);
        tokens.Claims("roles").ShouldBe(["Global Administrator"]);

        // A check whose new ID token still reports the role keeps it.
        Advance(TimeSpan.FromMinutes(16), upstream, downstream);
        var checkedOnce = await downstream.RefreshAsync(tokens.RefreshToken!);
        checkedOnce.Claims("roles").ShouldBe(["Global Administrator"], checkedOnce.Body.ToString());

        // The provider withdraws it. Within the interval it isn't asked …
        roles.Value = null;
        Advance(TimeSpan.FromMinutes(5), upstream, downstream);
        var early = await downstream.RefreshAsync(checkedOnce.RefreshToken!);
        early.Claims("roles").ShouldBe(["Global Administrator"], early.Body.ToString());

        // … at the next check its new ID token counts, for this refresh and the ones after it.
        Advance(TimeSpan.FromMinutes(11), upstream, downstream);
        var late = await downstream.RefreshAsync(early.RefreshToken!);
        late.AccessToken.ShouldNotBeNull(late.Body.ToString());
        late.Claims("roles").ShouldBeEmpty();
        Advance(TimeSpan.FromMinutes(1), upstream, downstream);
        (await downstream.RefreshAsync(late.RefreshToken!)).Claims("roles").ShouldBeEmpty();
    }

    /// <summary>The role the provider reports in its ID tokens; null: none.</summary>
    private sealed class ReportedRoles
    {
        public string? Value { get; set; }
    }

    private static Action<Microsoft.AspNetCore.Builder.WebApplicationBuilder> Reporting(ReportedRoles roles) => builder =>
        builder.Services.AddOpenIddict().AddClient().AddEventHandler<OpenIddict.Client.OpenIddictClientEvents.ProcessAuthenticationContext>(handler => handler
            .UseInlineHandler(context =>
            {
                if (roles.Value is { } role && context.MergedPrincipal?.Identity is ClaimsIdentity identity)
                {
                    identity.AddClaim(new Claim("roles", role));
                }

                return default;
            })
            .SetOrder(OpenIddict.Client.OpenIddictClientHandlers.PopulateMergedPrincipal.Descriptor.Order + 1)
            .SetType(OpenIddict.Client.OpenIddictClientHandlerType.Custom));

    [Fact]
    public async Task A_session_the_provider_ended_ends_here_at_its_next_check()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream, configureProvider: provider => provider.SessionCheckInterval = TimeSpan.FromMinutes(15));
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");
        var tokens = await SignInForTokensAsync(downstream, upstream, upstreamAccount.Id);

        // The provider disables the user. Within the interval it isn't asked …
        await upstream.WithAccountAsync(upstreamAccount.Id, account => account.Disable(upstream.Time.GetUtcNow()));
        Advance(TimeSpan.FromMinutes(5), upstream, downstream);
        var early = await downstream.RefreshAsync(tokens.RefreshToken!);
        early.AccessToken.ShouldNotBeNull(early.Body.ToString());

        // … at the next check it refuses, and the session ends: for this client and every other one.
        Advance(TimeSpan.FromMinutes(11), upstream, downstream);
        var late = await downstream.RefreshAsync(early.RefreshToken!);
        late.Error.ShouldBe("invalid_grant", late.Body.ToString());
        late.Code.ShouldBe(GrantErrors.SessionRevoked);
        await using var scope = downstream.Services.CreateAsyncScope();
        (await scope.ServiceProvider.GetRequiredService<IEndedSessions>().IsEndedAsync(SessionOf(tokens), TestContext.Current.CancellationToken)).ShouldBeTrue();
    }

    [Theory]
    [InlineData("another")]
    [InlineData("")]
    public async Task A_check_whose_ID_token_is_about_another_user_or_unreadable_ends_the_session(string reported)
    {
        var subject = new ReportedRoles();
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(
            upstream,
            configureProvider: provider => provider.SessionCheckInterval = TimeSpan.FromMinutes(15),
            configure: builder => builder.Services.AddOpenIddict().AddClient().AddEventHandler<OpenIddict.Client.OpenIddictClientEvents.ProcessAuthenticationContext>(handler => handler
                .UseInlineHandler(context =>
                {
                    if (subject.Value is { } other && context.MergedPrincipal?.Identity is ClaimsIdentity identity)
                    {
                        foreach (var claim in identity.FindAll("sub").ToList())
                        {
                            identity.RemoveClaim(claim);
                        }

                        if (other.Length > 0)
                        {
                            identity.AddClaim(new Claim("sub", other));
                        }
                    }

                    return default;
                })
                .SetOrder(OpenIddict.Client.OpenIddictClientHandlers.PopulateMergedPrincipal.Descriptor.Order + 1)
                .SetType(OpenIddict.Client.OpenIddictClientHandlerType.Custom)));
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");
        var tokens = await SignInForTokensAsync(downstream, upstream, upstreamAccount.Id);

        // A check about the same user keeps the session.
        Advance(TimeSpan.FromMinutes(16), upstream, downstream);
        var same = await downstream.RefreshAsync(tokens.RefreshToken!);
        same.AccessToken.ShouldNotBeNull(same.Body.ToString());

        // The provider's new ID token names someone else, or no one: the session ends.
        subject.Value = reported.Length > 0 ? Guid.NewGuid().ToString() : string.Empty;
        Advance(TimeSpan.FromMinutes(16), upstream, downstream);
        var other = await downstream.RefreshAsync(same.RefreshToken!);
        other.Error.ShouldBe("invalid_grant", other.Body.ToString());
        other.Code.ShouldBe(GrantErrors.SessionRevoked);
    }

    [Fact]
    public async Task Signing_out_deletes_the_provider_s_refresh_token_at_once()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream, configureProvider: provider => provider.SessionCheckInterval = TimeSpan.FromMinutes(15));
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");
        var tokens = await SignInForTokensAsync(downstream, upstream, upstreamAccount.Id);
        var session = SessionOf(tokens);
        await using var scope = downstream.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
        (await db.ProviderSessions.CountAsync(entry => entry.SessionId == session, TestContext.Current.CancellationToken)).ShouldBe(1);
        var accountId = await db.ProviderSessions.Where(entry => entry.SessionId == session).Select(entry => entry.AccountId).SingleAsync(TestContext.Current.CancellationToken);

        await scope.ServiceProvider.GetRequiredService<IEndedSessions>().EndAsync(session, accountId, downstream.Time.GetUtcNow(), TestContext.Current.CancellationToken);

        (await db.ProviderSessions.CountAsync(entry => entry.SessionId == session, TestContext.Current.CancellationToken)).ShouldBe(0);
    }

    [Fact]
    public async Task A_sign_out_whose_second_write_fails_is_still_recorded_and_keeps_the_provider_check()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream, configureProvider: provider => provider.SessionCheckInterval = TimeSpan.FromMinutes(15));
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");
        var tokens = await SignInForTokensAsync(downstream, upstream, upstreamAccount.Id);
        var session = SessionOf(tokens);
        await using var optionsScope = downstream.Services.CreateAsyncScope();
        var options = optionsScope.ServiceProvider.GetRequiredService<DbContextOptions<AuthenticationDbContext>>();
        await using var failing = new AuthenticationDbContext(new DbContextOptionsBuilder<AuthenticationDbContext>(options).AddInterceptors(new FailingWrites { Fails = "DELETE", Table = "ProviderSessions", On = true }).Options);
        var accountId = await failing.ProviderSessions.Where(entry => entry.SessionId == session).Select(entry => entry.AccountId).SingleAsync(TestContext.Current.CancellationToken);

        // The provider's row can't be deleted (a transient error): the session is ended regardless, the row left to maintenance.
        await new JeffOps.Authentication.Infrastructure.Server.DatabaseEndedSessions(
                failing, Microsoft.Extensions.Logging.Abstractions.NullLogger<JeffOps.Authentication.Infrastructure.Server.DatabaseEndedSessions>.Instance)
            .EndAsync(session, accountId, downstream.Time.GetUtcNow(), TestContext.Current.CancellationToken);
        (await failing.ProviderSessions.CountAsync(entry => entry.SessionId == session, TestContext.Current.CancellationToken)).ShouldBe(1);

        await using var scope = downstream.Services.CreateAsyncScope();
        (await scope.ServiceProvider.GetRequiredService<IEndedSessions>().IsEndedAsync(session, TestContext.Current.CancellationToken)).ShouldBeTrue();
        var refused = await downstream.RefreshAsync(tokens.RefreshToken!);
        refused.Error.ShouldBe("invalid_grant", refused.Body.ToString());
    }

    [Fact]
    public async Task A_refused_session_whose_ended_row_can_t_be_stored_is_refused_again_at_the_next_refresh()
    {
        var writes = new FailingWrites { Fails = "INSERT", Table = "EndedSessions" };
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(
            upstream,
            configureProvider: provider => provider.SessionCheckInterval = TimeSpan.FromMinutes(15),
            configure: builder => builder.Services.ConfigureDbContext<AuthenticationDbContext>(options => options.AddInterceptors(writes)));
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");
        var tokens = await SignInForTokensAsync(downstream, upstream, upstreamAccount.Id);
        var session = SessionOf(tokens);

        // The provider refuses the session, and the ended session can't be stored: no tokens, and the provider's row stays.
        await upstream.WithAccountAsync(upstreamAccount.Id, account => account.Disable(upstream.Time.GetUtcNow()));
        Advance(TimeSpan.FromMinutes(16), upstream, downstream);
        writes.On = true;
        using (var failed = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token", ["refresh_token"] = tokens.RefreshToken!, ["client_id"] = TokenServerHost.BffClient, ["client_secret"] = TokenServerHost.BffSecret,
        }))
        {
            // The test server hands the request's exception to the caller; a real host answers 500.
            // (wrapped in a DbUpdateException or not, depending on the database's batching).
            var failure = await Should.ThrowAsync<Exception>(
                () => downstream.Client.PostAsync(new Uri("connect/token", UriKind.Relative), failed, TestContext.Current.CancellationToken));
            (failure as InvalidOperationException ?? failure.InnerException).ShouldBeOfType<InvalidOperationException>();
        }

        await using (var scope = downstream.Services.CreateAsyncScope())
        {
            (await scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>().ProviderSessions
                .CountAsync(entry => entry.SessionId == session, TestContext.Current.CancellationToken)).ShouldBe(1, "the session stays checked with its provider");
        }

        // The next refresh asks the provider again and is refused again; now the session is recorded as ended.
        writes.On = false;
        var again = await downstream.RefreshAsync(tokens.RefreshToken!);
        again.Error.ShouldBe("invalid_grant", again.Body.ToString());
        await using var after = downstream.Services.CreateAsyncScope();
        (await after.ServiceProvider.GetRequiredService<IEndedSessions>().IsEndedAsync(session, TestContext.Current.CancellationToken)).ShouldBeTrue();
        (await after.ServiceProvider.GetRequiredService<AuthenticationDbContext>().ProviderSessions
            .CountAsync(entry => entry.SessionId == session, TestContext.Current.CancellationToken)).ShouldBe(0);
    }

    /// <summary>Fails the writes of one kind (<see cref="Fails"/>: INSERT or DELETE) to one table while <see cref="On"/>.</summary>
    private sealed class FailingWrites : Microsoft.EntityFrameworkCore.Diagnostics.DbCommandInterceptor
    {
        public required string Fails { get; init; }

        public required string Table { get; init; }

        public bool On { get; set; }

        public override ValueTask<Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<int>> NonQueryExecutingAsync(
            System.Data.Common.DbCommand command, Microsoft.EntityFrameworkCore.Diagnostics.CommandEventData eventData,
            Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            Check(command);
            return base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);
        }

        public override ValueTask<Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<System.Data.Common.DbDataReader>> ReaderExecutingAsync(
            System.Data.Common.DbCommand command, Microsoft.EntityFrameworkCore.Diagnostics.CommandEventData eventData,
            Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<System.Data.Common.DbDataReader> result, CancellationToken cancellationToken = default)
        {
            Check(command);
            return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }

        private void Check(System.Data.Common.DbCommand command)
        {
            if (On && command.CommandText.Contains(Fails + " ", StringComparison.OrdinalIgnoreCase) && command.CommandText.Contains(Table, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("The database is unavailable.");
            }
        }
    }

    [Fact]
    public async Task A_provider_that_accepts_the_session_or_can_t_be_reached_keeps_it()
    {
        await using var upstream = await StartUpstreamAsync();
        Outage? outage = null;
        await using var downstream = await StartDownstreamAsync(
            upstream,
            configureProvider: provider => provider.SessionCheckInterval = TimeSpan.FromMinutes(15),
            backChannel: inner => outage = new Outage(inner));
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");
        var tokens = await SignInForTokensAsync(downstream, upstream, upstreamAccount.Id);

        // Checked and accepted: the check is recorded, so the next one waits another interval.
        Advance(TimeSpan.FromMinutes(16), upstream, downstream);
        var checkedAgain = await downstream.RefreshAsync(tokens.RefreshToken!);
        checkedAgain.AccessToken.ShouldNotBeNull(checkedAgain.Body.ToString());
        (await CheckedAtAsync(downstream, SessionOf(tokens))).ShouldBe(downstream.Time.GetUtcNow().ToUnixTimeMilliseconds());

        // The provider can't be reached: no verdict, so the session continues, and is checked at its next refresh.
        outage!.Down = true;
        Advance(TimeSpan.FromMinutes(16), upstream, downstream);
        var unreachable = await downstream.RefreshAsync(checkedAgain.RefreshToken!);
        unreachable.AccessToken.ShouldNotBeNull(unreachable.Body.ToString());
    }

    [Fact]
    public async Task An_authentication_context_a_provider_can_t_give_doesn_t_keep_the_user_signing_in()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream);
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");
        using var browser = new Browser(downstream);

        // The client asks for c1; the user isn't signed in, so the token server sends them to the provider, asking for c1.
        var (authorize, verifier) = AuthorizePath("openid api");
        var first = await browser.GetAsync(downstream, authorize + "&acr_values=c1");
        var returnUrl = TokenServerHost.QueryValue(new Uri(new Uri("https://localhost/"), first.Headers.Location!), "returnUrl").ShouldNotBeNull();
        returnUrl.ShouldContain("jeffops_acr_values=c1");

        // This provider doesn't report authentication contexts: the client still gets its code, once.
        var callback = await SignInThroughUpstreamAsync(downstream, upstream, browser, upstreamAccount.Id, returnUrl: returnUrl);
        var code = await browser.GetAsync(downstream, callback.Headers.Location!.OriginalString);
        code.Headers.Location!.OriginalString.ShouldStartWith(TokenServerHost.BffRedirect);
        (await RedeemAsync(downstream, code.Headers.Location, verifier)).Access.Claims.ShouldNotContain(claim => claim.Type == "acrs");

        // Signed in through that provider without c1: a new request for it signs the user in again, asking for it.
        var (again, _) = AuthorizePath("openid api");
        var asked = await browser.GetAsync(downstream, again + "&acr_values=c1");
        TokenServerHost.QueryValue(new Uri(new Uri("https://localhost/"), asked.Headers.Location!), "returnUrl").ShouldNotBeNull()
            .ShouldContain("jeffops_acr_values=c1");
    }

    [Fact]
    public async Task Other_clients_receive_nothing_of_the_upstream_identity()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream);
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");
        using var browser = new Browser(downstream);

        var (authorize, verifier) = AuthorizePath("openid offline_access api");
        var callback = await SignInThroughUpstreamAsync(downstream, upstream, browser, upstreamAccount.Id, returnUrl: authorize);
        var code = await browser.GetAsync(downstream, callback.Headers.Location!.OriginalString);
        var tokens = await RedeemAsync(downstream, code.Headers.Location!, verifier);

        tokens.Access.Claims.ShouldNotContain(claim => claim.Type == "idp" || claim.Type == "idp_iss" || claim.Type == "idp_sub");
    }

    [Fact]
    public async Task A_client_can_t_take_this_server_s_own_claims_from_a_provider() =>
        (await Should.ThrowAsync<Microsoft.Extensions.Options.OptionsValidationException>(() => TokenServerHost.StartAsync(new()
        {
            ["JeffOps:TokenServer:Clients:0:UpstreamClaims:0"] = "tid",
        }))).Message.ShouldContain("UpstreamClaims");

    private static (string Path, string Verifier) AuthorizePath(string scope)
    {
        var verifier = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var challenge = Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(verifier)))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return ($"/connect/authorize?client_id={TokenServerHost.BffClient}&response_type=code&redirect_uri={Uri.EscapeDataString(TokenServerHost.BffRedirect)}" +
            $"&scope={Uri.EscapeDataString(scope)}&code_challenge={challenge}&code_challenge_method=S256&state=xyz", verifier);
    }

    /// <summary>Signs in through the upstream provider for the BFF client and redeems the code: tokens with a refresh token.</summary>
    private static async Task<TokenResponse> SignInForTokensAsync(TokenServerHost downstream, TokenServerHost upstream, Guid upstreamAccount)
    {
        using var browser = new Browser(downstream);
        var (authorize, verifier) = AuthorizePath("openid offline_access api");
        var callback = await SignInThroughUpstreamAsync(downstream, upstream, browser, upstreamAccount, returnUrl: authorize);
        var code = await browser.GetAsync(downstream, callback.Headers.Location!.OriginalString);
        var tokens = await RedeemAsync(downstream, code.Headers.Location!, verifier);
        tokens.RefreshToken.ShouldNotBeNull(tokens.Body.ToString());
        return tokens;
    }

    private static void Advance(TimeSpan by, params TokenServerHost[] servers)
    {
        foreach (var server in servers)
        {
            server.Time.Advance(by);
        }
    }

    private static string SessionOf(TokenResponse tokens) =>
        new Microsoft.IdentityModel.JsonWebTokens.JsonWebToken(tokens.IdToken.ShouldNotBeNull()).GetClaim("sid").Value;

    private static async Task<long> CheckedAtAsync(TokenServerHost server, string sessionId)
    {
        await using var scope = server.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>().ProviderSessions
            .Where(entry => entry.SessionId == sessionId).Select(entry => entry.CheckedAtUnixMs).SingleAsync(TestContext.Current.CancellationToken);
    }

    /// <summary>The upstream server's back channel, which a test can take down.</summary>
    private sealed class Outage(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        public bool Down { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Down ? throw new HttpRequestException("The provider can't be reached.") : base.SendAsync(request, cancellationToken);
    }

    private static Task<TokenResponse> RedeemAsync(TokenServerHost server, Uri redirect, string verifier) =>
        server.TokenAsync(new()
        {
            ["grant_type"] = "authorization_code",
            ["code"] = TokenServerHost.QueryValue(redirect, "code").ShouldNotBeNull(redirect.ToString()),
            ["redirect_uri"] = TokenServerHost.BffRedirect,
            ["code_verifier"] = verifier,
            ["client_id"] = TokenServerHost.BffClient,
            ["client_secret"] = TokenServerHost.BffSecret,
        });

    [Fact]
    public async Task A_second_sign_in_reuses_the_linked_account()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream);
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");

        using (var first = new Browser(downstream))
        {
            await SignInThroughUpstreamAsync(downstream, upstream, first, upstreamAccount.Id);
        }

        using (var second = new Browser(downstream))
        {
            await SignInThroughUpstreamAsync(downstream, upstream, second, upstreamAccount.Id);
        }

        await using var scope = downstream.Services.CreateAsyncScope();
        (await scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>().Accounts.CountAsync(TestContext.Current.CancellationToken)).ShouldBe(1);
    }

    [Fact]
    public async Task A_domain_outside_the_allow_list_is_sent_back_to_the_login_page()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream, new() { ["JeffOps:TokenServer:Federation:AllowedEmailDomains:0"] = "contoso.com" });
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");
        using var browser = new Browser(downstream);

        var callback = await SignInThroughUpstreamAsync(downstream, upstream, browser, upstreamAccount.Id);

        callback.Headers.Location!.OriginalString.ShouldStartWith("/account/login?");
        callback.Headers.Location.OriginalString.ShouldContain("error=domain_not_allowed");
    }

    [Fact]
    public async Task The_allow_list_admits_only_emails_the_provider_vouches_for()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream, new() { ["JeffOps:TokenServer:Federation:AllowedEmailDomains:0"] = "contoso.com" });
        var claimed = await upstream.CreateAccountAsync("mallory@contoso.com", emailVerified: false);
        var verified = await upstream.CreateAccountAsync("lin@contoso.com");

        using (var browser = new Browser(downstream))
        {
            var callback = await SignInThroughUpstreamAsync(downstream, upstream, browser, claimed.Id);
            callback.Headers.Location!.OriginalString.ShouldContain("error=domain_not_allowed");
        }

        using (var browser = new Browser(downstream))
        {
            var callback = await SignInThroughUpstreamAsync(downstream, upstream, browser, verified.Id);
            callback.Headers.Location!.OriginalString.ShouldBe("/done");
        }
    }

    [Fact]
    public async Task A_fresh_sign_in_is_asked_of_the_provider_and_an_older_authentication_is_refused()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream);
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");

        // The client asked downstream for prompt=login; the user is already signed in at the upstream provider.
        async Task<HttpResponseMessage> SignInAsync(string returnUrl)
        {
            using var browser = new Browser(downstream);
            using var atUpstream = new Browser(upstream);
            var challenge = await browser.GetAsync(downstream, $"signin/upstream?returnUrl={Uri.EscapeDataString(returnUrl)}");
            var signedIn = $"{upstreamAccount.Id}|pwd,mfa|{upstream.Time.GetUtcNow().AddHours(-1).ToUnixTimeSeconds()}";

            // Upstream got prompt=login (in the pushed request): its older session doesn't do, the user signs in there again.
            using (var authorize = new HttpRequestMessage(HttpMethod.Get, challenge.Headers.Location!.PathAndQuery.TrimStart('/')))
            {
                authorize.Headers.Add(HeaderSignIn.Header, signedIn);
                var asked = await atUpstream.SendAsync(authorize);
                asked.Headers.Location!.OriginalString.ShouldStartWith("/login?returnUrl=", customMessage: "the provider was asked to authenticate the user again");
                challenge = asked;
            }

            var again = Uri.UnescapeDataString(challenge.Headers.Location!.OriginalString["/login?returnUrl=".Length..]);
            using var resumed = new HttpRequestMessage(HttpMethod.Get, again.TrimStart('/'));
            resumed.Headers.Add(HeaderSignIn.Header, $"{upstreamAccount.Id}|pwd,mfa|{upstream.Time.GetUtcNow().ToUnixTimeSeconds()}");
            var code = await atUpstream.SendAsync(resumed);
            code.Headers.Location!.ToString().ShouldStartWith("https://localhost/signin/callback/upstream", customMessage: "the new sign-in answers the pushed request, once");
            return await browser.GetAsync(downstream, code.Headers.Location.PathAndQuery);
        }

        var fresh = $"/done?jeffops_signed_in_after={downstream.Time.GetUtcNow().ToUnixTimeSeconds()}";
        (await SignInAsync(fresh)).Headers.Location!.OriginalString.ShouldBe(fresh);

        // A provider whose authentication time is before the request (here: its clock an hour behind) doesn't count.
        downstream.Time.Advance(TimeSpan.FromHours(1));
        var stale = $"/done?jeffops_signed_in_after={downstream.Time.GetUtcNow().ToUnixTimeSeconds()}";
        (await SignInAsync(stale)).Headers.Location!.OriginalString.ShouldContain("error=reauthentication_required");
    }

    [Fact]
    public async Task A_sign_in_that_wasn_t_made_fresh_for_the_request_never_answers_prompt_login()
    {
        // D36: the client asks for prompt=login; the browser (or a page driving it) then signs in through the provider for
        // another return URL, which the provider may answer from its single sign-on session, and comes back to the request.
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream);
        var lin = await upstream.CreateAccountAsync("lin@upstream.example");
        using var browser = new Browser(downstream);
        await SignInThroughUpstreamAsync(downstream, upstream, browser, lin.Id);
        downstream.Time.Advance(TimeSpan.FromMinutes(5));
        upstream.Time.Advance(TimeSpan.FromMinutes(5));

        var (authorize, verifier) = AuthorizePath("openid api");
        var asked = await browser.GetAsync(downstream, authorize + "&prompt=login");
        asked.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        var location = new Uri(new Uri("https://localhost/"), asked.Headers.Location!);
        location.AbsolutePath.ShouldBe("/account/login");
        var returnUrl = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(location.Query)["ReturnUrl"].ToString();
        returnUrl.ShouldStartWith("/connect/authorize?");
        returnUrl.ShouldContain(FreshSignIn.Parameter);

        // Signed in just now, after the request, but not for it: no code, sign in again.
        (await SignInThroughUpstreamAsync(downstream, upstream, browser, lin.Id, returnUrl: "/done")).Headers.Location!.OriginalString.ShouldBe("/done");
        var crafted = await browser.GetAsync(downstream, returnUrl);
        crafted.Headers.Location!.OriginalString.ShouldNotStartWith(TokenServerHost.BffRedirect, customMessage: "a sign-in for another URL proves nothing");

        // The fresh round for this request itself completes it: upstream is asked for prompt=login and the user signs in there
        // just now (played by upstream's own fresh-sign-in cookie for that request: its return URL would be too long to
        // bounce through its login page here).
        var back = await FreshRoundThroughUpstreamAsync(downstream, upstream, browser, lin.Id, returnUrl);
        back.Headers.Location!.OriginalString.ShouldBe(returnUrl);
        var code = await browser.GetAsync(downstream, returnUrl);
        code.Headers.Location!.OriginalString.ShouldStartWith(TokenServerHost.BffRedirect + "?code=");
        (await RedeemAsync(downstream, code.Headers.Location, verifier)).AccessToken.ShouldNotBeNull();

        // And a session reused without prompt=login still gets its code straight away.
        var (reused, _) = await AuthorizeWithBrowserAsync(downstream, browser);
        reused.OriginalString.ShouldStartWith(TokenServerHost.BffRedirect + "?code=");
    }

    /// <summary>
    /// Plays a fresh round for <paramref name="returnUrl"/>: downstream asks upstream for prompt=login and the user signs in
    /// there just now (played by upstream's own fresh-sign-in cookie for that request: its return URL would be too long to
    /// bounce through its login page here). Returns downstream's callback response.
    /// </summary>
    private static async Task<HttpResponseMessage> FreshRoundThroughUpstreamAsync(TokenServerHost downstream, TokenServerHost upstream, Browser browser, Guid upstreamAccount, string returnUrl)
    {
        var challenge = await browser.GetAsync(downstream, $"signin/upstream?returnUrl={Uri.EscapeDataString(returnUrl)}");
        var atProvider = challenge.Headers.Location!;
        TokenServerHost.QueryValue(atProvider, "prompt").ShouldBe("login");
        using var atUpstream = new HttpRequestMessage(HttpMethod.Get, atProvider.PathAndQuery);
        var now = upstream.Time.GetUtcNow().ToUnixTimeSeconds();
        atUpstream.Headers.Add(HeaderSignIn.Header, $"{upstreamAccount}|pwd,mfa|{now}");
        var fresh = upstream.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector("JeffOps.Authentication.FreshSignIn.v1").ToTimeLimitedDataProtector()
            .Protect($"{now}|{Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(atProvider.PathAndQuery)))}", TimeSpan.FromMinutes(5));
        atUpstream.Headers.Add("Cookie", $"__Host-jeffops-fresh={fresh}; jeffops-fresh={fresh}");
        var answer = await upstream.Client.SendAsync(atUpstream, TestContext.Current.CancellationToken);
        answer.Headers.Location!.ToString().ShouldStartWith("https://localhost/signin/callback/upstream");
        return await browser.GetAsync(downstream, answer.Headers.Location.PathAndQuery);
    }

    [Fact]
    public async Task An_answer_from_the_provider_s_single_sign_on_session_renews_neither_auth_time_nor_step_up()
    {
        // D37: a sign-in round the user didn't take part in (the provider answered from its session) signs the browser in
        // again (auth_time: that sign-in), but jeffops:authenticated_at keeps the provider's own, older time and step-up goes
        // by it; only a fresh round renews it.
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream);
        var lin = await upstream.CreateAccountAsync("lin@upstream.example");
        using var browser = new Browser(downstream);
        var authenticated = upstream.Time.GetUtcNow();
        await SignInThroughUpstreamAsync(downstream, upstream, browser, lin.Id);
        var first = await TokensAsync(downstream, browser);
        first.Claims("auth_time").ShouldBe([downstream.Time.GetUtcNow().ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)]);
        first.Claims(SignInPrincipal.AuthenticatedAtClaim).ShouldBe([authenticated.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)]);
        first.Claims("step_up").ShouldBe(["mfa"]);

        // An hour later the browser goes through the provider again; it answers from its session of an hour ago.
        downstream.Time.Advance(TimeSpan.FromHours(1));
        upstream.Time.Advance(TimeSpan.FromHours(1));
        (await SignInThroughUpstreamAsync(downstream, upstream, browser, lin.Id, upstreamAuthenticatedAt: authenticated)).Headers.Location!.OriginalString.ShouldBe("/done");
        var again = await TokensAsync(downstream, browser);
        again.Claims("auth_time").ShouldBe([downstream.Time.GetUtcNow().ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)],
            "auth_time is this server's sign-in");
        again.Claims(SignInPrincipal.AuthenticatedAtClaim).ShouldBe([authenticated.ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)],
            "the callback's own time is not when the user authenticated");
        again.Claims("step_up").ShouldBeEmpty("step-up goes by the authentication, an hour old");

        // A real fresh round renews both.
        var (authorize, verifier) = AuthorizePath("openid api");
        var asked = await browser.GetAsync(downstream, authorize + "&prompt=login");
        var location = new Uri(new Uri("https://localhost/"), asked.Headers.Location!);
        var returnUrl = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(location.Query)["ReturnUrl"].ToString();
        (await FreshRoundThroughUpstreamAsync(downstream, upstream, browser, lin.Id, returnUrl)).Headers.Location!.OriginalString.ShouldBe(returnUrl);
        var code = await browser.GetAsync(downstream, returnUrl);
        code.Headers.Location!.OriginalString.ShouldStartWith(TokenServerHost.BffRedirect + "?code=");
        var renewed = await RedeemAsync(downstream, code.Headers.Location, verifier);
        renewed.Claims(SignInPrincipal.AuthenticatedAtClaim).ShouldBe([upstream.Time.GetUtcNow().ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture)]);
        renewed.Claims("step_up").ShouldBe(["mfa"]);
    }

    [Fact]
    public async Task Whether_a_round_is_fresh_is_decided_once_at_its_start()
    {
        // A return URL whose required time is a few seconds ahead isn't fresh at the challenge (no prompt=login is sent) but
        // would be by the callback; it must not get a proof for a round the provider was never asked to make interactive.
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream);
        var lin = await upstream.CreateAccountAsync("lin@upstream.example");
        using var browser = new Browser(downstream);
        await SignInThroughUpstreamAsync(downstream, upstream, browser, lin.Id);

        var (authorize, _) = AuthorizePath("openid api");
        var asked = await browser.GetAsync(downstream, authorize + "&prompt=login");
        var location = new Uri(new Uri("https://localhost/"), asked.Headers.Location!);
        var returnUrl = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(location.Query)["ReturnUrl"].ToString();
        var ahead = downstream.Time.GetUtcNow().AddSeconds(3).ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture);
        var crafted = System.Text.RegularExpressions.Regex.Replace(returnUrl, $"{FreshSignIn.Parameter}=\\d+", $"{FreshSignIn.Parameter}={ahead}");
        crafted.ShouldNotBe(returnUrl);

        var challenge = await browser.GetAsync(downstream, $"signin/upstream?returnUrl={Uri.EscapeDataString(crafted)}");
        TokenServerHost.QueryValue(challenge.Headers.Location!, "prompt").ShouldBeNull("the round didn't ask for a fresh sign-in");
        downstream.Time.Advance(TimeSpan.FromSeconds(3));
        upstream.Time.Advance(TimeSpan.FromSeconds(3));
        using var atUpstream = new HttpRequestMessage(HttpMethod.Get, challenge.Headers.Location!.PathAndQuery);
        atUpstream.Headers.Add(HeaderSignIn.Header, $"{lin.Id}|pwd,mfa|{upstream.Time.GetUtcNow().ToUnixTimeSeconds()}");
        var answer = await upstream.Client.SendAsync(atUpstream, TestContext.Current.CancellationToken);
        (await browser.GetAsync(downstream, answer.Headers.Location!.PathAndQuery)).Headers.Location!.OriginalString.ShouldBe(crafted);

        (await browser.GetAsync(downstream, crafted)).Headers.Location!.OriginalString.ShouldNotStartWith(TokenServerHost.BffRedirect,
            customMessage: "no proof without a fresh round asked for at the start");
    }

    private static async Task<TokenResponse> TokensAsync(TokenServerHost downstream, Browser browser)
    {
        var (authorize, verifier) = AuthorizePath("openid api");
        var code = await browser.GetAsync(downstream, authorize);
        code.Headers.Location!.OriginalString.ShouldStartWith(TokenServerHost.BffRedirect + "?code=");
        var tokens = await RedeemAsync(downstream, code.Headers.Location, verifier);
        tokens.AccessToken.ShouldNotBeNull();
        return tokens;
    }

    [Fact]
    public async Task A_return_url_to_another_site_is_ignored()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream);
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");
        using var browser = new Browser(downstream);

        var callback = await SignInThroughUpstreamAsync(downstream, upstream, browser, upstreamAccount.Id, returnUrl: "https://evil.example/");

        callback.Headers.Location!.OriginalString.ShouldBe("/");
    }

    [Fact]
    public async Task Home_realm_discovery_sends_a_known_domain_to_its_provider_and_others_to_the_login_page()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream);
        using var browser = new Browser(downstream);

        var known = await browser.GetAsync(downstream, "account/login/discover?email=lin@upstream.example&returnUrl=/x");
        var unknown = await browser.GetAsync(downstream, "account/login/discover?email=someone@elsewhere.example&returnUrl=/x");

        known.Headers.Location!.OriginalString.ShouldStartWith("/signin/upstream?returnUrl=%2Fx&login_hint=");
        unknown.Headers.Location!.OriginalString.ShouldStartWith("/account/login?returnUrl=%2Fx&email=");
    }

    [Fact]
    public async Task An_unknown_provider_is_not_found()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream);

        (await downstream.Client.GetAsync(new Uri("signin/nope", UriKind.Relative), TestContext.Current.CancellationToken)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task The_login_page_lists_the_providers_and_sends_its_own_strict_policy()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream);

        var response = await downstream.Client.GetAsync(new Uri("account/login?returnUrl=/connect/authorize&error=domain_not_allowed", UriKind.Relative), TestContext.Current.CancellationToken);
        var html = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        html.ShouldContain("Upstream IdP");
        html.ShouldContain("href=\"/signin/upstream?returnUrl=%2Fconnect%2Fauthorize\"");
        html.ShouldContain("Accounts from your organization");
        response.Headers.GetValues("Content-Security-Policy").Single().ShouldContain("default-src 'none'");
    }

    [Fact]
    public async Task Without_tenant_providers_sign_in_forms_may_only_end_up_at_the_providers_and_the_clients()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream, new()
        {
            ["JeffOps:TokenServer:Federation:OpenRegistration"] = "true",
            ["JeffOps:TokenServer:Features:TenantOidc"] = "false",
            ["JeffOps:TokenServer:Features:TenantSaml"] = "false",
            ["JeffOps:TokenServer:Federation:FormActionOrigins:upstream:0"] = "https://login.upstream.test/common",
            ["JeffOps:TokenServer:Federation:FormActionOrigins:upstream:1"] = "http://plain.upstream.test",
            ["JeffOps:TokenServer:Federation:FormActionOrigins:nobody:0"] = "https://nobody.test",
        });

        var response = await downstream.Client.GetAsync(new Uri("account/login", UriKind.Relative), TestContext.Current.CancellationToken);

        var policy = response.Headers.GetValues("Content-Security-Policy").Single();
        policy.ShouldContain("form-action 'self' ");
        policy.ShouldContain("https://upstream.test", customMessage: "the provider's authorization endpoint");
        policy.ShouldContain("https://login.upstream.test", customMessage: "an extra origin configured for the provider");
        policy.ShouldNotContain("plain.upstream.test", customMessage: "https only");
        policy.ShouldNotContain("nobody.test", customMessage: "only for configured providers");
        policy.ShouldContain("https://bff.test", customMessage: "a client's redirect URI");
        policy.ShouldNotContain(" https:;", customMessage: "not any https origin");
    }

    // Two products, each with its own registration at the provider: "time" signs in through "upstream", "tickets" through
    // "tickets-idp" only (not configured here, so nothing can satisfy it).
    private static Dictionary<string, string?> ProductClients() => new()
    {
        ["JeffOps:TokenServer:Federation:OpenRegistration"] = "true",
        ["JeffOps:TokenServer:Clients:3:ClientId"] = "time",
        ["JeffOps:TokenServer:Clients:3:DisplayName"] = "JeffOps Time",
        ["JeffOps:TokenServer:Clients:3:Kind"] = "Public",
        ["JeffOps:TokenServer:Clients:3:GrantTypes:0"] = "authorization_code",
        ["JeffOps:TokenServer:Clients:3:RedirectUris:0"] = "https://time.test/callback",
        ["JeffOps:TokenServer:Clients:3:Scopes:0"] = "openid",
        ["JeffOps:TokenServer:Clients:3:Providers:0"] = "upstream",
        ["JeffOps:TokenServer:Clients:4:ClientId"] = "tickets",
        ["JeffOps:TokenServer:Clients:4:DisplayName"] = "JeffOps Tickets",
        ["JeffOps:TokenServer:Clients:4:Kind"] = "Public",
        ["JeffOps:TokenServer:Clients:4:GrantTypes:0"] = "authorization_code",
        ["JeffOps:TokenServer:Clients:4:RedirectUris:0"] = "https://tickets.test/callback",
        ["JeffOps:TokenServer:Clients:4:Scopes:0"] = "openid",
        ["JeffOps:TokenServer:Clients:4:Providers:0"] = "tickets-idp",
    };

    private static string AuthorizePath(string clientId, string redirectUri) =>
        $"/connect/authorize?client_id={clientId}&response_type=code&redirect_uri={Uri.EscapeDataString(redirectUri)}" +
        "&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGjSstw-cM&code_challenge_method=S256";

    [Fact]
    public async Task The_login_page_names_the_client_and_offers_only_its_providers()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream, ProductClients());

        async Task<string> LoginPageAsync(string returnUrl) =>
            await (await downstream.Client.GetAsync(new Uri($"account/login?returnUrl={Uri.EscapeDataString(returnUrl)}", UriKind.Relative), TestContext.Current.CancellationToken))
                .Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        var time = await LoginPageAsync(AuthorizePath("time", "https://time.test/callback"));
        time.ShouldContain("to continue to JeffOps Time");
        time.ShouldContain("Upstream IdP");

        var tickets = await LoginPageAsync(AuthorizePath("tickets", "https://tickets.test/callback"));
        tickets.ShouldContain("to continue to JeffOps Tickets");
        tickets.ShouldNotContain("Upstream IdP");

        var unlimited = await LoginPageAsync(AuthorizePath(TokenServerHost.BffClient, TokenServerHost.BffRedirect));
        unlimited.ShouldContain("Upstream IdP");
        unlimited.ShouldNotContain("to continue to");
    }

    [Fact]
    public async Task A_sign_in_through_another_products_provider_must_sign_in_again()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream, ProductClients());
        var upstreamAccount = await upstream.CreateAccountAsync("lin@upstream.example");
        using var browser = new Browser(downstream);
        await SignInThroughUpstreamAsync(downstream, upstream, browser, upstreamAccount.Id);

        // Time accepts the sign-in it came through …
        var time = await browser.GetAsync(downstream, AuthorizePath("time", "https://time.test/callback"));
        time.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        time.Headers.Location!.ToString().ShouldStartWith("https://time.test/callback?code=");

        // … Tickets doesn't: the user signs in again, through Tickets' own provider.
        var tickets = await browser.GetAsync(downstream, AuthorizePath("tickets", "https://tickets.test/callback"));
        tickets.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        tickets.Headers.Location!.ToString().ShouldContain("/account/login");

        // With prompt=none there is no one to ask: login_required.
        var silent = await browser.GetAsync(downstream, AuthorizePath("tickets", "https://tickets.test/callback") + "&prompt=none&state=s");
        silent.Headers.Location!.ToString().ShouldStartWith("https://tickets.test/callback?error=login_required");
    }

    [Fact]
    public async Task A_client_that_skips_the_login_page_sends_the_user_straight_to_its_provider()
    {
        await using var upstream = await StartUpstreamAsync();
        var clients = ProductClients();
        clients["JeffOps:TokenServer:Clients:3:SkipLoginPage"] = "true";
        await using var downstream = await StartDownstreamAsync(upstream, clients);
        using var browser = new Browser(downstream);
        var authorize = AuthorizePath("time", "https://time.test/callback");

        var first = await browser.GetAsync(downstream, authorize + "&login_hint=lin%40upstream.example");
        first.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        var location = new Uri(new Uri("https://localhost/"), first.Headers.Location!);
        location.AbsolutePath.ShouldBe("/signin/upstream");
        TokenServerHost.QueryValue(location, "returnUrl").ShouldNotBeNull().ShouldStartWith(authorize);
        TokenServerHost.QueryValue(location, "login_hint").ShouldBe("lin@upstream.example");

        // On to the provider, without the login page.
        var challenge = await browser.GetAsync(downstream, first.Headers.Location!.OriginalString);
        challenge.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        challenge.Headers.Location!.Host.ShouldBe("upstream.test");

        // With prompt=none there is still no one to ask: login_required.
        var silent = await browser.GetAsync(downstream, authorize + "&prompt=none&state=s");
        silent.Headers.Location!.ToString().ShouldStartWith("https://time.test/callback?error=login_required");
    }

    [Theory]
    [InlineData(null, null)]
    [InlineData("local", null)]
    [InlineData("upstream", "other")]
    public async Task Only_a_client_with_one_provider_can_skip_the_login_page(string? first, string? second)
    {
        var settings = new Dictionary<string, string?> { ["JeffOps:TokenServer:Clients:0:SkipLoginPage"] = "true" };
        if (first is not null)
        {
            settings["JeffOps:TokenServer:Clients:0:Providers:0"] = first;
        }

        if (second is not null)
        {
            settings["JeffOps:TokenServer:Clients:0:Providers:1"] = second;
        }

        (await Should.ThrowAsync<Microsoft.Extensions.Options.OptionsValidationException>(() => TokenServerHost.StartAsync(settings)))
            .Message.ShouldContain("SkipLoginPage");
    }

    [Fact]
    public async Task A_provider_the_client_does_not_accept_is_neither_started_nor_discovered()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream, ProductClients());
        using var browser = new Browser(downstream);
        var tickets = Uri.EscapeDataString(AuthorizePath("tickets", "https://tickets.test/callback"));

        var challenge = await browser.GetAsync(downstream, $"signin/upstream?returnUrl={tickets}");
        challenge.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        challenge.Headers.Location!.OriginalString.ShouldStartWith("/account/login?");
        challenge.Headers.Location.OriginalString.ShouldContain("error=provider_not_allowed");

        // upstream.example maps to "upstream", which Tickets doesn't accept: back to the login page instead.
        var discovered = await browser.GetAsync(downstream, $"account/login/discover?email=lin@upstream.example&returnUrl={tickets}");
        discovered.Headers.Location!.OriginalString.ShouldStartWith("/account/login?");
    }

    [Theory]
    [InlineData("/connect/authorize?response_type=code&client_id=time&scope=openid", "time")]
    [InlineData("/connect/authorize?client_id=a%20b", "a b")]
    [InlineData("/base/connect/authorize?client_id=time", "time")]
    [InlineData("/connect/authorize?scope=openid", null)]
    [InlineData("/account/device?client_id=time", null)]
    [InlineData("/", null)]
    [InlineData(null, null)]
    public void The_client_of_a_sign_in_comes_from_its_authorization_request(string? returnUrl, string? clientId) =>
        ClientProviders.ClientIdOf(returnUrl).ShouldBe(clientId);

    // Silent step-up: prompt=none for an authentication context the sign-in lacks. The BFF client takes the provider's acrs.
    private static Dictionary<string, string?> ContextClients() => new()
    {
        ["JeffOps:TokenServer:Federation:OpenRegistration"] = "true",
        ["JeffOps:TokenServer:Clients:0:UpstreamClaims:0"] = "acrs",
    };

    /// <summary>
    /// Plays Entra's side of a silent step-up (the upstream test server reports no contexts itself): it reports the contexts it
    /// was asked for (<c>acr_values</c> in its authorization request), and only when its session satisfies them.
    /// </summary>
    private sealed class ContextProvider
    {
        public bool Satisfies { get; set; } = true;

        public string? Asked { get; set; }
    }

    private static Action<Microsoft.AspNetCore.Builder.WebApplicationBuilder> Reporting(ContextProvider provider) => builder =>
    {
        // The provider's parameters in the challenge's URL (no pushed request), so a test sees what the provider is asked.
        builder.Services.PostConfigure<OpenIddict.Client.OpenIddictClientOptions>(options =>
        {
            foreach (var registration in options.Registrations)
            {
                registration.DisablePushedAuthorizationRequests = true;
            }
        });

        // A sign-in cookie as Authn's host sets it: 8 hours, not sliding.
        builder.Services.PostConfigure<Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationOptions>("JeffOps.SignIn.Cookie", cookie =>
        {
            cookie.ExpireTimeSpan = TimeSpan.FromHours(8);
            cookie.SlidingExpiration = false;
        });

        builder.Services.AddOpenIddict().AddClient().AddEventHandler<OpenIddict.Client.OpenIddictClientEvents.ProcessAuthenticationContext>(handler => handler
            .UseInlineHandler(context =>
            {
                if (provider.Satisfies && provider.Asked is { } acrs && context.MergedPrincipal?.Identity is ClaimsIdentity identity)
                {
                    identity.AddClaim(new Claim("acrs", acrs));
                }

                provider.Asked = null;
                return default;
            })
            .SetOrder(OpenIddict.Client.OpenIddictClientHandlers.PopulateMergedPrincipal.Descriptor.Order + 1)
            .SetType(OpenIddict.Client.OpenIddictClientHandlerType.Custom));
    };

    /// <summary>
    /// Follows a silent sign-in from the token server's redirect to the provider and back to its callback. The provider must be
    /// asked with prompt=none, in the registration's own response mode (<paramref name="responseMode"/>; null: none sent, the code
    /// flow's default, the query): it answers straight away, with a code when <paramref name="signedInAs"/> is signed in there, or
    /// with an error.
    /// </summary>
    private static async Task<(HttpResponseMessage Callback, Uri AtProvider)> SilentlyThroughUpstreamAsync(
        TokenServerHost downstream, TokenServerHost upstream, Browser browser, Uri silent, Guid? signedInAs, ContextProvider provider, string? responseMode = null)
    {
        new Uri(new Uri("https://localhost/"), silent).AbsolutePath.ShouldBe("/signin/upstream");
        var challenge = await browser.GetAsync(downstream, silent.OriginalString);
        challenge.StatusCode.ShouldBe(HttpStatusCode.Redirect, await challenge.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        var atProvider = challenge.Headers.Location!;
        atProvider.Host.ShouldBe("upstream.test");
        TokenServerHost.QueryValue(atProvider, "prompt").ShouldBe("none");
        TokenServerHost.QueryValue(atProvider, "response_mode").ShouldBe(responseMode);
        provider.Asked = TokenServerHost.QueryValue(atProvider, "acr_values");

        using var authorize = new HttpRequestMessage(HttpMethod.Get, atProvider.PathAndQuery);
        if (signedInAs is { } account)
        {
            authorize.Headers.Add(HeaderSignIn.Header, $"{account}|pwd,mfa|{upstream.Time.GetUtcNow().AddMinutes(-30).ToUnixTimeSeconds()}");
        }

        var answer = await upstream.Client.SendAsync(authorize, TestContext.Current.CancellationToken);
        answer.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        answer.Headers.Location!.ToString().ShouldStartWith(
            "https://localhost/signin/callback/upstream" + (responseMode == "fragment" ? "#" : "?"), customMessage: "the provider answers without a page");
        return (await BackFromProviderAsync(downstream, browser, answer.Headers.Location), atProvider);
    }

    private static async Task<(TokenServerHost Upstream, TokenServerHost Downstream, Browser Browser, Guid Lin, ContextProvider Provider)> SignedInForContextsAsync(
        bool inFragmentMode = false)
    {
        var upstream = await StartUpstreamAsync();
        var provider = new ContextProvider();
        var downstream = await StartDownstreamAsync(upstream, ContextClients(), configure: builder =>
        {
            Reporting(provider)(builder);
            if (inFragmentMode)
            {
                InFragmentMode(builder);
            }
        });
        var lin = await upstream.CreateAccountAsync("lin@upstream.example");
        var browser = new Browser(downstream);
        await SignInThroughUpstreamAsync(downstream, upstream, browser, lin.Id);
        return (upstream, downstream, browser, lin.Id, provider);
    }

    [Fact]
    public async Task Prompt_none_asks_the_provider_silently_for_a_missing_authentication_context()
    {
        var (upstream, downstream, browser, lin, provider) = await SignedInForContextsAsync();
        await using var _ = upstream;
        await using var __ = downstream;
        using var ___ = browser;
        Advance(TimeSpan.FromHours(7), upstream, downstream);

        // The client asks for c1 and must not show anything: the token server asks the sign-in's provider the same way, for c1.
        var (authorize, verifier) = AuthorizePath("openid api");
        var start = await browser.GetAsync(downstream, authorize + "&acr_values=c1&prompt=none");
        start.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        var (callback, atProvider) = await SilentlyThroughUpstreamAsync(downstream, upstream, browser, start.Headers.Location!, lin, provider);
        TokenServerHost.QueryValue(atProvider, "acr_values").ShouldBe("c1");

        // Back at the authorize endpoint, the provider's answer has c1: the client gets its code, and the context.
        callback.Headers.Location!.OriginalString.ShouldStartWith("/connect/authorize?");
        var code = await browser.GetAsync(downstream, callback.Headers.Location.OriginalString);
        code.Headers.Location!.OriginalString.ShouldStartWith(TokenServerHost.BffRedirect + "?code=");
        TokenServerHost.QueryValue(code.Headers.Location, "state").ShouldBe("xyz");
        (await RedeemAsync(downstream, code.Headers.Location, verifier)).Claims("acrs").ShouldBe(["c1"]);

        // Nobody signed in just now: the sign-in is as old as it was, so a fresh one is still asked for interactively …
        var (fresh, _) = AuthorizePath("openid api");
        var stale = await browser.GetAsync(downstream, fresh + "&acr_values=c1&max_age=300&prompt=none");
        stale.Headers.Location!.ToString().ShouldStartWith(TokenServerHost.BffRedirect + "?error=login_required");

        // … and the sign-in cookie ends when it would have: 8 hours after the person signed in, not after the silent round.
        Advance(TimeSpan.FromHours(2), upstream, downstream);
        var (after, _) = await AuthorizeWithBrowserAsync(downstream, browser);
        after.ToString().ShouldNotStartWith(TokenServerHost.BffRedirect);
    }

    [Fact]
    public async Task A_silent_attempt_the_provider_can_t_answer_returns_interaction_required_to_the_client()
    {
        var (upstream, downstream, browser, _, provider) = await SignedInForContextsAsync();
        await using var _u = upstream;
        await using var _d = downstream;
        using var _b = browser;

        // The provider would have to ask the user (here: no session there), so it answers with an error …
        var (authorize, _) = AuthorizePath("openid api");
        var start = await browser.GetAsync(downstream, authorize + "&acr_values=c1&prompt=none");
        var (callback, _) = await SilentlyThroughUpstreamAsync(downstream, upstream, browser, start.Headers.Location!, signedInAs: null, provider);

        // … which goes back to the client, not to a login page: the client decides to show a sign-in.
        callback.StatusCode.ShouldBe(HttpStatusCode.Redirect, await callback.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        callback.Headers.Location!.OriginalString.ShouldStartWith("/connect/authorize?");
        var answer = await browser.GetAsync(downstream, callback.Headers.Location.OriginalString);
        answer.Headers.Location!.ToString().ShouldStartWith(TokenServerHost.BffRedirect + "?error=interaction_required");
        TokenServerHost.QueryValue(answer.Headers.Location, "state").ShouldBe("xyz");

        // The sign-in the browser had still stands, as it was.
        var (location, _) = await AuthorizeWithBrowserAsync(downstream, browser);
        location.ToString().ShouldStartWith(TokenServerHost.BffRedirect + "?code=");
    }

    [Fact]
    public async Task A_provider_session_without_the_context_answers_interaction_required_once()
    {
        var (upstream, downstream, browser, lin, provider) = await SignedInForContextsAsync();
        await using var _u = upstream;
        await using var _d = downstream;
        using var _b = browser;
        provider.Satisfies = false;

        // The provider signs the person in silently but doesn't give c1: no code without it, and no second round.
        var (authorize, _) = AuthorizePath("openid api");
        var start = await browser.GetAsync(downstream, authorize + "&acr_values=c1&prompt=none");
        var (callback, _) = await SilentlyThroughUpstreamAsync(downstream, upstream, browser, start.Headers.Location!, lin, provider);
        var answer = await browser.GetAsync(downstream, callback.Headers.Location!.OriginalString);
        answer.Headers.Location!.ToString().ShouldStartWith(TokenServerHost.BffRedirect + "?error=interaction_required");
    }

    [Fact]
    public async Task A_silent_answer_for_someone_else_changes_nothing()
    {
        var (upstream, downstream, browser, _, provider) = await SignedInForContextsAsync();
        await using var _u = upstream;
        await using var _d = downstream;
        using var _b = browser;
        var mallory = await upstream.CreateAccountAsync("mallory@upstream.example");

        // The provider's session is someone else's: their answer doesn't sign anyone in here, nor create an account.
        var (authorize, _) = AuthorizePath("openid api");
        var start = await browser.GetAsync(downstream, authorize + "&acr_values=c1&prompt=none");
        var (callback, _) = await SilentlyThroughUpstreamAsync(downstream, upstream, browser, start.Headers.Location!, mallory.Id, provider);
        var answer = await browser.GetAsync(downstream, callback.Headers.Location!.OriginalString);
        answer.Headers.Location!.ToString().ShouldStartWith(TokenServerHost.BffRedirect + "?error=interaction_required");
        (await downstream.FindAccountAsync("mallory@upstream.example")).ShouldBeNull();

        var (location, verifier) = await AuthorizeWithBrowserAsync(downstream, browser);
        var tokens = await downstream.TokenAsync(new()
        {
            ["grant_type"] = "authorization_code",
            ["code"] = TokenServerHost.QueryValue(location, "code")!,
            ["redirect_uri"] = TokenServerHost.BffRedirect,
            ["code_verifier"] = verifier,
            ["client_id"] = TokenServerHost.BffClient,
            ["client_secret"] = TokenServerHost.BffSecret,
        });
        tokens.Access.Subject.ShouldBe((await downstream.FindAccountAsync("lin@upstream.example")).ShouldNotBeNull().Id.ToString());
    }

    [Fact]
    public async Task A_silent_answer_never_creates_or_links_an_account()
    {
        var (upstream, downstream, browser, lin, provider) = await SignedInForContextsAsync();
        await using var _u = upstream;
        await using var _d = downstream;
        using var _b = browser;

        // The account behind the browser's sign-in is gone (its login with it); the cookie still names the same provider login.
        await using (var scope = downstream.Services.CreateAsyncScope())
        {
            var database = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
            database.Accounts.RemoveRange(await database.Accounts.ToListAsync(TestContext.Current.CancellationToken));
            await database.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        // Open registration would create one for that login; a silent answer only looks it up.
        var (authorize, _) = AuthorizePath("openid api");
        var start = await browser.GetAsync(downstream, authorize + "&acr_values=c1&prompt=none");
        var (callback, _) = await SilentlyThroughUpstreamAsync(downstream, upstream, browser, start.Headers.Location!, lin, provider);
        await browser.GetAsync(downstream, callback.Headers.Location!.OriginalString);
        (await downstream.FindAccountAsync("lin@upstream.example")).ShouldBeNull();
    }

    [Theory]
    [InlineData("&max_age=0")]
    [InlineData("&max_age=60")]
    public async Task Prompt_none_never_stands_in_for_a_fresh_sign_in(string freshness)
    {
        var (upstream, downstream, browser, _, _) = await SignedInForContextsAsync();
        await using var _u = upstream;
        await using var _d = downstream;
        using var _b = browser;
        Advance(TimeSpan.FromMinutes(5), upstream, downstream);

        var (authorize, _) = AuthorizePath("openid api");
        var silent = await browser.GetAsync(downstream, authorize + "&acr_values=c1&prompt=none" + freshness);

        silent.Headers.Location!.ToString().ShouldStartWith(TokenServerHost.BffRedirect + "?error=login_required");
    }

    [Theory]
    [InlineData("&max_age=600")]
    [InlineData("&prompt=login")]
    [InlineData("&jeffops_signed_in_after=0")]
    public async Task The_silent_marker_never_skips_a_fresh_sign_in_at_the_provider(string fresh)
    {
        var (upstream, downstream, browser, _, _) = await SignedInForContextsAsync();
        await using var _u = upstream;
        await using var _d = downstream;
        using var _b = browser;

        // Put in a return URL by hand next to a fresh sign-in: the provider is asked as without it, never with prompt=none.
        var (authorize, _) = AuthorizePath("openid api");
        var returnUrl = authorize + "&acr_values=c1&prompt=none&" + SilentSignIn.Parameter + "=1" + fresh;
        var challenge = await browser.GetAsync(downstream, $"signin/upstream?returnUrl={Uri.EscapeDataString(returnUrl)}");

        TokenServerHost.QueryValue(challenge.Headers.Location!, "prompt").ShouldNotBe("none");
        SilentSignIn.RequestedIn(returnUrl).ShouldBeFalse();
    }

    [Fact]
    public async Task The_library_never_forces_a_response_mode_on_a_provider()
    {
        // Owner decision (8 Dec 2026): providers keep the response mode they had; nothing pins response_mode=query.
        await using var upstream = await StartUpstreamAsync();

        // Left alone, a registration lists no response modes: OpenIddict negotiates, as before.
        await using (var plain = await StartDownstreamAsync(upstream))
        {
            var options = plain.Services.GetRequiredService<IOptionsMonitor<OpenIddict.Client.OpenIddictClientOptions>>().CurrentValue;
            options.Registrations.ShouldNotBeEmpty();
            options.Registrations.ShouldAllBe(registration => registration.ResponseModes.Count == 0);
        }

        // A consumer's fragment mode stays fragment mode, and the provider is asked with it.
        await using var downstream = await StartDownstreamAsync(upstream, configure: InFragmentMode);
        var configured = downstream.Services.GetRequiredService<IOptionsMonitor<OpenIddict.Client.OpenIddictClientOptions>>().CurrentValue;
        configured.Registrations.ShouldAllBe(registration => registration.ResponseModes.SequenceEqual(new[] { "fragment" }));

        using var browser = new Browser(downstream);
        var challenge = await browser.GetAsync(downstream, "signin/upstream?returnUrl=%2F");
        challenge.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        TokenServerHost.QueryValue(challenge.Headers.Location!, "response_mode").ShouldBe("fragment");
    }

    [Fact]
    public async Task A_silent_answer_in_the_fragment_still_completes()
    {
        // Signed in through a provider that answers in the fragment; the silent step-up's answer comes back the same way.
        var (upstream, downstream, browser, lin, provider) = await SignedInForContextsAsync(inFragmentMode: true);
        await using var _u = upstream;
        await using var _d = downstream;
        using var _b = browser;
        Advance(TimeSpan.FromHours(1), upstream, downstream);

        var (authorize, verifier) = AuthorizePath("openid api");
        var start = await browser.GetAsync(downstream, authorize + "&acr_values=c1&prompt=none");
        start.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        var (callback, _) = await SilentlyThroughUpstreamAsync(downstream, upstream, browser, start.Headers.Location!, lin, provider, responseMode: "fragment");

        // The callback read the fragment, matched it with the browser's sign-in, and the client gets its code with c1.
        callback.StatusCode.ShouldBe(HttpStatusCode.Redirect, await callback.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        callback.Headers.Location!.OriginalString.ShouldStartWith("/connect/authorize?");
        var code = await browser.GetAsync(downstream, callback.Headers.Location.OriginalString);
        code.Headers.Location!.OriginalString.ShouldStartWith(TokenServerHost.BffRedirect + "?code=");
        (await RedeemAsync(downstream, code.Headers.Location, verifier)).Claims("acrs").ShouldBe(["c1"]);
    }

    [Fact]
    public async Task The_fragment_page_answers_only_a_bare_callback()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream, ContextClients());
        using var browser = new Browser(downstream);

        // With anything in the query the callback handles it as before: a forged answer goes nowhere near a client.
        var forged = await browser.GetAsync(downstream, "signin/callback/upstream?error=login_required&state=forged");
        forged.StatusCode.ShouldBe(HttpStatusCode.Redirect);

        // A bare callback whose fragment holds nothing it can use ends on the login page, as a provider error.
        var bare = await BackFromProviderAsync(downstream, browser, new Uri("https://localhost/signin/callback/upstream#state=forged&code=x"));
        bare.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        bare.Headers.Location!.OriginalString.ShouldStartWith(FederationEndpointsLoginPath);
        bare.Headers.Location.OriginalString.ShouldContain("error=provider_error");
    }

    private const string FederationEndpointsLoginPath = "/account/login?";

    [Fact]
    public async Task A_silent_request_for_an_unknown_redirect_uri_goes_nowhere()
    {
        var (upstream, downstream, browser, _, _) = await SignedInForContextsAsync();
        await using var _u = upstream;
        await using var _d = downstream;
        using var _b = browser;

        var (authorize, _) = AuthorizePath("openid api");
        var evil = authorize.Replace(Uri.EscapeDataString(TokenServerHost.BffRedirect), Uri.EscapeDataString("https://evil.example/callback"), StringComparison.Ordinal);
        var response = await browser.GetAsync(downstream, evil + "&acr_values=c1&prompt=none");

        response.StatusCode.ShouldNotBe(HttpStatusCode.Redirect);
        response.Headers.Location.ShouldBeNull();
    }

    [Fact]
    public async Task The_silent_marker_alone_asks_the_provider_for_nothing_and_grants_nothing()
    {
        var (upstream, downstream, browser, lin, provider) = await SignedInForContextsAsync();
        await using var _u = upstream;
        await using var _d = downstream;
        using var _b = browser;

        // Put in the URL by hand: with prompt=none it only ends the attempt (no round trip); without it, it's dropped.
        var (authorize, _) = AuthorizePath("openid api");
        var marked = await browser.GetAsync(downstream, authorize + "&acr_values=c1&prompt=none&" + SilentSignIn.Parameter + "=1");
        marked.Headers.Location!.ToString().ShouldStartWith(TokenServerHost.BffRedirect + "?error=interaction_required");

        var interactive = await browser.GetAsync(downstream, authorize + "&acr_values=c1&" + SilentSignIn.Parameter + "=1");
        var returnUrl = TokenServerHost.QueryValue(new Uri(new Uri("https://localhost/"), interactive.Headers.Location!), "returnUrl").ShouldNotBeNull();
        returnUrl.ShouldNotContain(SilentSignIn.Parameter);

        // A silent sign-in at the callback with no sign-in to add to signs nobody in.
        using var stranger = new Browser(downstream);
        var silentReturn = authorize + "&acr_values=c1&prompt=none&" + SilentSignIn.Parameter + "=1";
        var (callback, _) = await SilentlyThroughUpstreamAsync(downstream, upstream, stranger, new Uri($"/signin/upstream?returnUrl={Uri.EscapeDataString(silentReturn)}", UriKind.Relative), lin, provider);
        callback.Headers.Location!.OriginalString.ShouldStartWith("/connect/authorize?");
        var refused = await stranger.GetAsync(downstream, callback.Headers.Location.OriginalString);
        refused.Headers.Location!.ToString().ShouldStartWith(TokenServerHost.BffRedirect + "?error=login_required");
    }

    [Fact]
    public async Task A_silent_failure_answers_with_a_location_the_server_can_send()
    {
        var (upstream, downstream, browser, lin, provider) = await SignedInForContextsAsync();
        await using var _u = upstream;
        await using var _d = downstream;
        using var _b = browser;
        using var stranger = new Browser(downstream);

        // A return URL outside ASCII: raw in a Location header, the server refuses the header and the request fails.
        var (authorize, _) = AuthorizePath("openid api");
        var silentReturn = authorize.Replace("state=xyz", "state=café", StringComparison.Ordinal) + "&acr_values=c1&prompt=none&" + SilentSignIn.Parameter + "=1";
        var (callback, _) = await SilentlyThroughUpstreamAsync(downstream, upstream, stranger, new Uri($"/signin/upstream?returnUrl={Uri.EscapeDataString(silentReturn)}", UriKind.Relative), lin, provider);

        callback.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        callback.Headers.Location!.OriginalString.ShouldBe(silentReturn.Replace("café", "caf%C3%A9", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_return_url_with_a_control_character_is_no_silent_sign_in()
    {
        var (upstream, downstream, browser, _, _) = await SignedInForContextsAsync();
        await using var _u = upstream;
        await using var _d = downstream;
        using var _b = browser;
        using var stranger = new Browser(downstream);

        // Not local (a browser would drop the tab), so the return URL is the root: an ordinary sign-in, never the silent answer.
        var (authorize, _) = AuthorizePath("openid api");
        var tabbed = authorize + "&acr_values=c1&prompt=none&" + SilentSignIn.Parameter + "=1&x=\t";
        var challenge = await stranger.GetAsync(downstream, $"signin/upstream?returnUrl={Uri.EscapeDataString(tabbed)}");

        challenge.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        challenge.Headers.Location!.Host.ShouldBe("upstream.test");
        TokenServerHost.QueryValue(challenge.Headers.Location, "prompt").ShouldBeNull();
    }

    [Fact]
    public async Task A_provider_error_without_this_browser_s_state_goes_back_to_no_client()
    {
        await using var upstream = await StartUpstreamAsync();
        await using var downstream = await StartDownstreamAsync(upstream, ContextClients());
        using var browser = new Browser(downstream);

        var forged = await browser.GetAsync(downstream, "signin/callback/upstream?error=login_required&state=forged");

        (forged.Headers.Location?.OriginalString ?? string.Empty).ShouldNotContain("connect/authorize");
    }

    private static async Task<(Uri Location, string Verifier)> AuthorizeWithBrowserAsync(TokenServerHost server, Browser browser)
    {
        var verifier = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var challenge = Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(verifier)))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var response = await browser.GetAsync(server,
            $"connect/authorize?client_id={TokenServerHost.BffClient}&response_type=code&redirect_uri={Uri.EscapeDataString(TokenServerHost.BffRedirect)}" +
            $"&scope=openid&code_challenge={challenge}&code_challenge_method=S256");
        response.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        return (response.Headers.Location!, verifier);
    }
}

public sealed class UpstreamIdentityTests
{
    private static readonly ExternalLoginKey Login = new("https://login.microsoftonline.com/0d6f.../v2.0", "1234");

    private static ClaimsPrincipal Provider(params (string Type, string Value)[] claims) =>
        new(new ClaimsIdentity(claims.Select(claim => new Claim(claim.Type, claim.Value)), "entra"));

    [Fact]
    public void Nothing_is_kept_of_a_provider_a_tenant_registered()
    {
        UpstreamIdentity.Capture(TenantProviderNames.OidcPrefix + Guid.NewGuid().ToString("N"), Login, Provider(("groups", "g1")), ["groups"]).ShouldBeEmpty();
        UpstreamIdentity.Capture(TenantProviderNames.Prefix + Guid.NewGuid().ToString("N"), Login, Provider(("groups", "g1")), ["groups"]).ShouldBeEmpty();
    }

    [Fact]
    public void A_client_gets_only_what_it_asked_for_and_never_from_a_local_sign_in()
    {
        var names = ClaimNames.Default;
        var captured = UpstreamIdentity.Capture("entra-time", Login, Provider(("groups", "g1"), ("groups", "g2"), ("wids", "w1"), ("acct", "0")), ["groups", "wids"]);
        var signIn = SignInPrincipal.Create(Guid.NewGuid(), AuthenticationStrength.Password, DateTimeOffset.UtcNow, names, "test", "entra-time", captured);

        var client = new ClientDefinition { ClientId = "time-web", ForwardUpstreamIdentity = true };
        client.UpstreamClaims.Add("groups");
        var forwarded = UpstreamIdentity.FromSignIn(signIn, client, names);
        forwarded.Select(claim => $"{claim.Type}={claim.Value}").ShouldBe(
            ["idp=entra-time", $"idp_iss={Login.Issuer}", $"idp_sub={Login.Subject}", "groups=g1", "groups=g2"], ignoreOrder: true);

        UpstreamIdentity.FromSignIn(signIn, new ClientDefinition { ClientId = "other" }, names).ShouldBeEmpty();
        var local = SignInPrincipal.Create(Guid.NewGuid(), AuthenticationStrength.Password, DateTimeOffset.UtcNow, names, "test", ClientProviders.Local, captured);
        UpstreamIdentity.FromSignIn(local, client, names).ShouldBeEmpty();
    }

    [Fact]
    public void A_group_list_the_provider_left_out_reaches_the_client_as_overage_not_as_no_groups()
    {
        var names = ClaimNames.Default;
        var overage = Provider(("_claim_names", "{\"groups\":\"src1\"}"), ("wids", "w1"));
        UpstreamIdentity.IsOverage(overage, "groups").ShouldBeTrue();
        UpstreamIdentity.IsOverage(overage, "wids").ShouldBeFalse();
        UpstreamIdentity.IsOverage(Provider(("_claim_names", "not json")), "groups").ShouldBeFalse();
        UpstreamIdentity.IsOverage(Provider(("groups", "g1"), ("_claim_names", "{\"groups\":\"src1\"}")), "groups").ShouldBeFalse();

        var captured = UpstreamIdentity.Capture("entra-time", Login, overage, ["groups", "wids"]);
        var signIn = SignInPrincipal.Create(Guid.NewGuid(), AuthenticationStrength.Password, DateTimeOffset.UtcNow, names, "test", "entra-time", captured);
        var client = new ClientDefinition { ClientId = "time-web", ForwardUpstreamIdentity = true };
        client.UpstreamClaims.Add("groups");

        UpstreamIdentity.FromSignIn(signIn, client, names).Select(claim => $"{claim.Type}={claim.Value}").ShouldBe(
            ["idp=entra-time", $"idp_iss={Login.Issuer}", $"idp_sub={Login.Subject}", "groups_overage=true"], ignoreOrder: true);
    }

    [Fact]
    public void A_sign_in_counts_for_the_contexts_its_provider_reported()
    {
        var captured = UpstreamIdentity.Capture("entra-time", Login, Provider(("acrs", "c1")), AuthenticationContexts.ProviderClaims);
        var signIn = SignInPrincipal.Create(Guid.NewGuid(), AuthenticationStrength.Password, DateTimeOffset.UtcNow, ClaimNames.Default, "test", "entra-time", captured);

        AuthenticationContexts.Satisfied(signIn, ["c1"]).ShouldBeTrue();
        AuthenticationContexts.Satisfied(signIn, ["c1", "c2"]).ShouldBeFalse();
        AuthenticationContexts.Satisfied(SignInPrincipal.Create(Guid.NewGuid(), AuthenticationStrength.Password, DateTimeOffset.UtcNow, ClaimNames.Default, "test"), ["c1"])
            .ShouldBeFalse();

        // Signing in again helps only where a provider whose claims are kept can report the context.
        AuthenticationContexts.Missing(signIn, ["c1"]).ShouldBeFalse();
        AuthenticationContexts.Missing(signIn, ["c2"]).ShouldBeTrue();
        AuthenticationContexts.Missing(signIn, []).ShouldBeFalse();
        foreach (var provider in new[] { ClientProviders.Local, TenantProviderNames.OidcPrefix + Guid.NewGuid().ToString("N"), null })
        {
            AuthenticationContexts.Missing(SignInPrincipal.Create(Guid.NewGuid(), AuthenticationStrength.Password, DateTimeOffset.UtcNow, ClaimNames.Default, "test", provider), ["c1"])
                .ShouldBeFalse(provider);
        }
    }

    [Fact]
    public void Acr_values_are_read_strictly_and_asked_of_entra_as_its_claims_parameter()
    {
        AuthenticationContexts.Parse("c1 c2 c1").ShouldBe(["c1", "c2"]);
        AuthenticationContexts.Parse("c1 <script>").ShouldBeEmpty();
        AuthenticationContexts.Parse(string.Join(' ', Enumerable.Range(1, 6).Select(i => "c" + i))).ShouldBeEmpty("at most five");

        AuthenticationContexts.EntraClaimsParameter(["c1"]).ShouldBe("""{"id_token":{"acrs":{"essential":true,"value":"c1"}}}""");
        AuthenticationContexts.EntraClaimsParameter(["c1", "c2"]).ShouldBe("""{"id_token":{"acrs":{"essential":true,"values":["c1","c2"]}}}""");
    }

    [Theory]
    [InlineData("sub")]
    [InlineData("tid")]
    [InlineData("email")]
    [InlineData("act")]
    [InlineData("idp_sub")]
    [InlineData("jeffops:idp")]
    public void This_server_s_own_claims_are_reserved(string type) => UpstreamIdentity.IsReserved(type, ClaimNames.Default).ShouldBeTrue();
}

public sealed class EntraRegistrationTests
{
    private static ServiceProvider Register(TimeSpan? sessionCheckInterval)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        new Application.DependencyInjection.AuthenticationBuilder(services, new Microsoft.Extensions.Configuration.ConfigurationBuilder().Build())
            .AddEntra("entra-time", entra =>
            {
                entra.ClientId = Guid.NewGuid().ToString();
                entra.ClientSecret = "not-a-real-secret";
                entra.SessionCheckInterval = sessionCheckInterval;
            });
        return services.BuildServiceProvider();
    }

    [Fact]
    public void An_Entra_provider_whose_sessions_are_checked_asks_for_offline_access()
    {
        using var checkedProvider = Register(TimeSpan.FromMinutes(15));
        using var plain = Register(null);

        Scopes(checkedProvider).ShouldContain("offline_access");
        checkedProvider.GetServices<IExternalIdentityMapper>().SelectMany(mapper => mapper.Providers).Single().SessionCheckInterval.ShouldBe(TimeSpan.FromMinutes(15));
        Scopes(plain).ShouldNotContain("offline_access");
        Should.Throw<InvalidOperationException>(() => Register(TimeSpan.Zero)).Message.ShouldContain("SessionCheckInterval");
    }

    private static HashSet<string> Scopes(ServiceProvider provider) =>
        provider.GetRequiredService<IOptions<OpenIddict.Client.OpenIddictClientOptions>>().Value.Registrations
            .Single(registration => registration.ProviderName == "entra-time").Scopes;
}

public sealed class EntraMapperTests
{
    private static readonly EntraIdentityMapper Mapper = new(
        new ExternalProviderInfo("entra", "Microsoft"),
        Options.Create(new FederationOptions { MultiFactorAuthenticationContexts = { "c1" } }));

    private static ClaimsPrincipal Principal(params (string Type, string Value)[] claims) =>
        new(new ClaimsIdentity(claims.Select(claim => new Claim(claim.Type, claim.Value)), "entra"));

    [Fact]
    public void Entra_users_are_linked_on_tenant_and_object_id()
    {
        var tenant = Guid.NewGuid();
        var objectId = Guid.NewGuid();

        var identity = Mapper.Map("entra", Principal(("tid", tenant.ToString()), ("oid", objectId.ToString()), ("email", "ada@contoso.com"), ("amr", "pwd"))).Value;

        identity.Login.ShouldBe(new ExternalLoginKey($"https://login.microsoftonline.com/{tenant}/v2.0", objectId.ToString()));
        identity.DirectoryId.ShouldBe(tenant.ToString());
        identity.EmailVerified.ShouldBeFalse("Entra's email claim is not verified for every account type");
        identity.Strength.IsMultiFactor.ShouldBeFalse();
    }

    [Fact]
    public void An_Entra_email_counts_as_verified_only_with_a_verified_domain_owner()
    {
        var tenant = Guid.NewGuid().ToString();
        var objectId = Guid.NewGuid().ToString();

        Mapper.Map("entra", Principal(("tid", tenant), ("oid", objectId), ("email", "ada@contoso.com"), ("xms_edov", "true"))).Value.EmailVerified.ShouldBeTrue();
        Mapper.Map("entra", Principal(("tid", tenant), ("oid", objectId), ("email", "ada@contoso.com"), ("xms_edov", "false"))).Value.EmailVerified.ShouldBeFalse();
        Mapper.Map("entra", Principal(("tid", tenant), ("oid", objectId), ("preferred_username", "ada@contoso.com"), ("xms_edov", "true"))).Value.EmailVerified.ShouldBeFalse();
    }

    [Fact]
    public void Mfa_comes_from_amr_or_a_configured_authentication_context()
    {
        (string, string)[] ids = [("tid", "t"), ("oid", "o")];

        Mapper.Map("entra", Principal([.. ids, ("amr", "mfa")])).Value.Strength.IsMultiFactor.ShouldBeTrue();
        Mapper.Map("entra", Principal([.. ids, ("acrs", "c1")])).Value.Strength.IsMultiFactor.ShouldBeTrue();
        Mapper.Map("entra", Principal([.. ids, ("acrs", "c2")])).Value.Strength.IsMultiFactor.ShouldBeFalse();
    }

    [Fact]
    public void A_response_without_tid_and_oid_is_refused() =>
        Mapper.Map("entra", Principal(("sub", "x"))).IsFailure.ShouldBeTrue();
}

/// <summary>A minimal browser: one cookie jar per server origin, no automatic redirects.</summary>
internal sealed class Browser : IDisposable
{
    private readonly HttpClient _client;
    private readonly System.Net.CookieContainer _cookies = new();

    public Browser(TokenServerHost server)
    {
        _client = new HttpClient(new CookieHandler(_cookies) { InnerHandler = server.CreateHandler() })
        {
            BaseAddress = new Uri("https://localhost/"),
        };
    }

    public Task<HttpResponseMessage> GetAsync(TokenServerHost server, string pathAndQuery) =>
        _client.GetAsync(new Uri(pathAndQuery.TrimStart('/'), UriKind.Relative), TestContext.Current.CancellationToken);

    public Task<HttpResponseMessage> SendAsync(HttpRequestMessage request) => _client.SendAsync(request, TestContext.Current.CancellationToken);

    /// <summary>The user goes to <paramref name="pathAndQuery"/> from this site itself (a link or the address bar).</summary>
    public async Task<HttpResponseMessage> NavigateAsync(string pathAndQuery)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(pathAndQuery.TrimStart('/'), UriKind.Relative));
        request.Headers.Add("Sec-Fetch-Site", "same-origin");
        return await _client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    /// <summary>Gives <paramref name="other"/> this browser's cookies, as an attacker who stole them would hold them.</summary>
    public void CopyCookiesTo(Browser other)
    {
        ArgumentNullException.ThrowIfNull(other);
        foreach (System.Net.Cookie cookie in _cookies.GetAllCookies())
        {
            other._cookies.Add(cookie);
        }
    }

    public void Dispose() => _client.Dispose();

    private sealed class CookieHandler(System.Net.CookieContainer cookies) : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var header = cookies.GetCookieHeader(request.RequestUri!);
            if (!string.IsNullOrEmpty(header))
            {
                request.Headers.Add("Cookie", header);
            }

            var response = await base.SendAsync(request, cancellationToken);
            if (response.Headers.TryGetValues("Set-Cookie", out var setCookies))
            {
                foreach (var setCookie in setCookies)
                {
                    cookies.SetCookies(request.RequestUri!, setCookie);
                }
            }

            return response;
        }
    }
}
