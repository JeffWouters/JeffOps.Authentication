using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using JeffOps.Authentication.Infrastructure.Persistence;
using JeffOps.Authentication.Infrastructure.Server;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenIddict.EntityFrameworkCore.Models;

namespace JeffOps.Authentication.Server.Tests;

/// <summary>
/// What anonymous callers can make the store keep (security review AUTHN-1, AUTHN-R2; decision D32): pushed requests, device
/// codes and upstream sign-in state are bounded in size and deleted shortly after they expire.
/// </summary>
public sealed class AnonymousStorageTests
{
    private const string Spa = "spa";
    private const string SpaRedirect = "https://spa.test/callback";
    private const string Tv = "tv";

    [Fact]
    public async Task A_thousand_pushed_requests_and_device_codes_are_gone_two_hours_later()
    {
        await using var host = await StartAsync();
        var ct = TestContext.Current.CancellationToken;
        var baseline = await TokenRowsAsync(host);

        for (var i = 0; i < 1_000; i++)
        {
            using var pushed = await host.Client.PostAsync(new Uri("connect/par", UriKind.Relative), PushedRequest(state: $"s{i}"), ct);
            pushed.StatusCode.ShouldBe(HttpStatusCode.Created, await pushed.Content.ReadAsStringAsync(ct));

            using var device = await host.Client.PostAsync(new Uri("connect/device", UriKind.Relative), new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = Tv,
                ["scope"] = "openid",
            }), ct);
            device.StatusCode.ShouldBe(HttpStatusCode.OK, await device.Content.ReadAsStringAsync(ct));
        }

        (await TokenRowsAsync(host)).ShouldBeGreaterThanOrEqualTo(baseline + 2_000, "each pushed request and device code is stored");

        host.Time.Advance(TimeSpan.FromHours(2));
        var maintenance = host.Services.GetServices<IHostedService>().OfType<StoreMaintenance>().Single();
        await maintenance.SweepAsync(ct);
        await maintenance.PruneAsync(ct);

        (await TokenRowsAsync(host)).ShouldBe(baseline);
    }

    [Fact]
    public async Task A_pushed_request_lives_10_minutes_and_a_live_one_is_kept()
    {
        await using var host = await StartAsync();
        var ct = TestContext.Current.CancellationToken;
        var baseline = await TokenRowsAsync(host);

        using var pushed = await host.Client.PostAsync(new Uri("connect/par", UriKind.Relative), PushedRequest(), ct);
        var body = JsonDocument.Parse(await pushed.Content.ReadAsStringAsync(ct)).RootElement;
        body.GetProperty("expires_in").GetInt32().ShouldBeInRange(9 * 60, 10 * 60);

        // Not expired yet: the sweep keeps it.
        await host.Services.GetServices<IHostedService>().OfType<StoreMaintenance>().Single().SweepAsync(ct);
        (await TokenRowsAsync(host)).ShouldBe(baseline + 1);
    }

    [Fact]
    public async Task A_pushed_request_with_a_100_KB_state_or_8_KB_of_parameters_is_refused_and_not_stored()
    {
        await using var host = await StartAsync();
        var ct = TestContext.Current.CancellationToken;
        var baseline = await TokenRowsAsync(host);

        using var hugeState = await host.Client.PostAsync(new Uri("connect/par", UriKind.Relative), PushedRequest(state: new string('s', 100 * 1024)), ct);
        hugeState.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        JsonDocument.Parse(await hugeState.Content.ReadAsStringAsync(ct)).RootElement.GetProperty("error").GetString().ShouldBe("invalid_request");

        using var longState = await host.Client.PostAsync(new Uri("connect/par", UriKind.Relative), PushedRequest(state: new string('s', 513)), ct);
        longState.StatusCode.ShouldBe(HttpStatusCode.BadRequest);

        using var manyParameters = await host.Client.PostAsync(new Uri("connect/par", UriKind.Relative), PushedRequest(extra: new string('x', 8 * 1024)), ct);
        manyParameters.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        JsonDocument.Parse(await manyParameters.Content.ReadAsStringAsync(ct)).RootElement.GetProperty("error").GetString().ShouldBe("invalid_request");

        using var fine = await host.Client.PostAsync(new Uri("connect/par", UriKind.Relative), PushedRequest(state: new string('s', 512)), ct);
        fine.StatusCode.ShouldBe(HttpStatusCode.Created);

        (await TokenRowsAsync(host)).ShouldBe(baseline + 1, "only the request within the bounds is stored");
    }

    [Fact]
    public async Task A_client_that_doesn_t_push_can_t_use_par()
    {
        // Another client pushes, so connect/par is served; this one may not use it.
        await using var host = await StartAsync(new()
        {
            ["JeffOps:TokenServer:Clients:3:AllowPushedAuthorization"] = "false",
            ["JeffOps:TokenServer:Clients:0:AllowPushedAuthorization"] = "true",
        });

        using var pushed = await host.Client.PostAsync(new Uri("connect/par", UriKind.Relative), PushedRequest(), TestContext.Current.CancellationToken);

        pushed.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        JsonDocument.Parse(await pushed.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement.GetProperty("error").GetString()
            .ShouldBe("unauthorized_client");
    }

    [Theory]
    [InlineData("signin/upstream?returnUrl={long}")]
    [InlineData("signin/upstream?returnUrl=%2F&login_hint={hint}")]
    [InlineData("account/login/discover?email={hint}&returnUrl=%2F")]
    [InlineData("account/login/discover?email=a%40b.example&returnUrl={long}")]
    public async Task A_long_return_url_or_login_hint_is_refused_before_a_sign_in_starts(string path)
    {
        await using var host = await StartAsync();
        var target = path
            .Replace("{long}", Uri.EscapeDataString("/connect/authorize?state=" + new string('r', 4 * 1024)), StringComparison.Ordinal)
            .Replace("{hint}", new string('h', 257), StringComparison.Ordinal);

        var response = await host.Client.GetAsync(new Uri(target, UriKind.Relative), TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Values_within_the_bounds_still_reach_the_provider_check()
    {
        await using var host = await StartAsync();
        var returnUrl = Uri.EscapeDataString("/connect/authorize?state=" + new string('r', 1024));

        // No provider "upstream" here: past the bounds, the request gets as far as the provider lookup.
        var response = await host.Client.GetAsync(new Uri($"signin/upstream?returnUrl={returnUrl}&login_hint={new string('h', 256)}", UriKind.Relative), TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task The_authorize_endpoint_refuses_a_long_login_hint_or_a_request_too_long_to_return_to()
    {
        await using var host = await StartAsync();
        var ct = TestContext.Current.CancellationToken;
        var challenge = Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes("verifier-verifier-verifier-verifier-verifier"))).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        string Authorize(string extra) =>
            $"connect/authorize?client_id={Spa}&response_type=code&redirect_uri={Uri.EscapeDataString(SpaRedirect)}&scope=openid&code_challenge={challenge}&code_challenge_method=S256{extra}";

        // An OAuth error, back to the client: not a page of this server's.
        foreach (var tooLong in new[] { $"&login_hint={new string('h', 257)}", $"&state={new string('s', 3 * 1024)}" })
        {
            using var refused = await host.Client.GetAsync(new Uri(Authorize(tooLong), UriKind.Relative), ct);
            refused.StatusCode.ShouldBe(HttpStatusCode.Redirect);
            refused.Headers.Location!.GetLeftPart(UriPartial.Path).ShouldBe(SpaRedirect);
            refused.Headers.Location.Query.ShouldContain("error=invalid_request");
        }

        // Within the bounds, nobody signed in: off to sign in, as before.
        (await host.Client.GetAsync(new Uri(Authorize($"&state=xyz&login_hint={new string('h', 256)}"), UriKind.Relative), ct)).StatusCode.ShouldBe(HttpStatusCode.Redirect);
    }

    [Fact]
    public async Task A_pushed_sign_in_that_takes_two_minutes_still_completes()
    {
        // The browser comes back to connect/authorize?request_uri=… only once the user has signed in, MFA included.
        await using var host = await StartAsync();
        var ct = TestContext.Current.CancellationToken;
        var verifier = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var challenge = Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        using var pushed = await host.Client.PostAsync(new Uri("connect/par", UriKind.Relative), new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = Spa,
            ["response_type"] = "code",
            ["redirect_uri"] = SpaRedirect,
            ["scope"] = "openid",
            ["code_challenge"] = challenge,
            ["code_challenge_method"] = "S256",
            ["state"] = "xyz",
        }), ct);
        pushed.StatusCode.ShouldBe(HttpStatusCode.Created, await pushed.Content.ReadAsStringAsync(ct));
        var requestUri = JsonDocument.Parse(await pushed.Content.ReadAsStringAsync(ct)).RootElement.GetProperty("request_uri").GetString()!;

        var account = await host.CreateAccountAsync("par@example.test");
        host.Time.Advance(TimeSpan.FromMinutes(2));

        using var authorize = new HttpRequestMessage(HttpMethod.Get, $"connect/authorize?client_id={Spa}&request_uri={Uri.EscapeDataString(requestUri)}");
        authorize.Headers.Add(HeaderSignIn.Header, $"{account.Id}|pwd,mfa|{host.Time.GetUtcNow().ToUnixTimeSeconds()}");
        using var answer = await host.Client.SendAsync(authorize, ct);
        answer.StatusCode.ShouldBe(HttpStatusCode.Redirect, await answer.Content.ReadAsStringAsync(ct));
        var location = answer.Headers.Location!;
        location.GetLeftPart(UriPartial.Path).ShouldBe(SpaRedirect);
        var code = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(location.Query)["code"].ToString();
        code.ShouldNotBeNullOrEmpty();

        var tokens = await host.TokenAsync(new()
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = SpaRedirect,
            ["code_verifier"] = verifier,
            ["client_id"] = Spa,
        });
        tokens.Status.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task The_pushed_request_caps_are_settings()
    {
        // About 2 KB: what an OpenIddict-based client sends as its state.
        await using var host = await StartAsync(new()
        {
            ["JeffOps:TokenServer:Par:MaxStateLength"] = "2048",
            ["JeffOps:TokenServer:Par:MaxParametersBytes"] = "4096",
        });
        var ct = TestContext.Current.CancellationToken;

        using var longState = await host.Client.PostAsync(new Uri("connect/par", UriKind.Relative), PushedRequest(state: new string('s', 2048)), ct);
        longState.StatusCode.ShouldBe(HttpStatusCode.Created);

        using var tooLong = await host.Client.PostAsync(new Uri("connect/par", UriKind.Relative), PushedRequest(state: new string('s', 2049)), ct);
        tooLong.StatusCode.ShouldBe(HttpStatusCode.BadRequest);

        using var manyParameters = await host.Client.PostAsync(new Uri("connect/par", UriKind.Relative), PushedRequest(extra: new string('x', 4 * 1024)), ct);
        manyParameters.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
    }

    [Theory]
    [InlineData("MaxStateLength", "63")]
    [InlineData("MaxStateLength", "4097")]
    [InlineData("MaxParametersBytes", "1023")]
    [InlineData("MaxParametersBytes", "65537")]
    [InlineData("RequestLifetime", "00:00:59")]
    [InlineData("RequestLifetime", "00:15:01")]
    public async Task The_pushed_request_caps_are_bounded(string setting, string value)
    {
        var failure = await Should.ThrowAsync<Microsoft.Extensions.Options.OptionsValidationException>(() =>
            StartAsync(new() { [$"JeffOps:TokenServer:Par:{setting}"] = value }));

        failure.Message.ShouldContain($"Par:{setting}");
    }

    [Fact]
    public async Task The_short_lived_retention_is_at_most_an_hour()
    {
        var failure = await Should.ThrowAsync<Microsoft.Extensions.Options.OptionsValidationException>(() =>
            StartAsync(new() { ["JeffOps:TokenServer:ShortLivedRetention"] = "02:00:00" }));

        failure.Message.ShouldContain("ShortLivedRetention");
    }

    // ---- Helpers -------------------------------------------------------------------------------------------------------

    internal static Task<TokenServerHost> StartAsync(Dictionary<string, string?>? extra = null)
    {
        var settings = new Dictionary<string, string?>
        {
            // Thousands of requests from one address in a test: the limits have their own tests.
            ["JeffOps:RateLimiting:Enabled"] = "false",

            ["JeffOps:TokenServer:Clients:3:ClientId"] = Spa,
            ["JeffOps:TokenServer:Clients:3:Kind"] = "Public",
            ["JeffOps:TokenServer:Clients:3:GrantTypes:0"] = "authorization_code",
            ["JeffOps:TokenServer:Clients:3:RedirectUris:0"] = SpaRedirect,
            ["JeffOps:TokenServer:Clients:3:Scopes:0"] = "openid",
            ["JeffOps:TokenServer:Clients:3:AllowPushedAuthorization"] = "true",

            ["JeffOps:TokenServer:Clients:4:ClientId"] = Tv,
            ["JeffOps:TokenServer:Clients:4:Kind"] = "Public",
            ["JeffOps:TokenServer:Clients:4:GrantTypes:0"] = "urn:ietf:params:oauth:grant-type:device_code",
            ["JeffOps:TokenServer:Clients:4:Scopes:0"] = "openid",
        };
        foreach (var (key, value) in extra ?? [])
        {
            settings[key] = value;
        }

        return TokenServerHost.StartAsync(settings);
    }

    private static FormUrlEncodedContent PushedRequest(string state = "xyz", string? extra = null)
    {
        var form = new Dictionary<string, string>
        {
            ["client_id"] = Spa,
            ["response_type"] = "code",
            ["redirect_uri"] = SpaRedirect,
            ["scope"] = "openid",
            ["code_challenge"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_'),
            ["code_challenge_method"] = "S256",
            ["state"] = state,
        };
        if (extra is not null)
        {
            form["ui_locales"] = extra;
        }

        return new FormUrlEncodedContent(form);
    }

    private static async Task<int> TokenRowsAsync(TokenServerHost host)
    {
        await using var scope = host.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>().Set<OpenIddictEntityFrameworkCoreToken>().CountAsync(TestContext.Current.CancellationToken);
    }
}
