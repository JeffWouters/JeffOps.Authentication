using System.Net;
using System.Text.Json;
using JeffOps.Authentication.Application;
using JeffOps.Authentication.Enterprise.Endpoints;
using JeffOps.Authentication.Federation.Oidc;
using JeffOps.Authentication.Federation.Saml;
using JeffOps.Authentication.Infrastructure.Server;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using AuthenticationBuilder = JeffOps.Authentication.Application.DependencyInjection.AuthenticationBuilder;

namespace JeffOps.Authentication.Server.Tests;

/// <summary>Protocol features a deployment switches off (security review AUTHN-15, decision D33).</summary>
public sealed class FeatureSwitchTests
{
    /// <summary>Everything off, as Authn runs in production, with only interactive clients configured.</summary>
    private static readonly Dictionary<string, string?> Off = new()
    {
        ["JeffOps:TokenServer:Features:Introspection"] = "false",
        ["JeffOps:TokenServer:Features:ClientCredentials"] = "false",
        ["JeffOps:TokenServer:Features:JwtBearer"] = "false",
        ["JeffOps:TokenServer:Features:PersonalAccessTokens"] = "false",
        ["JeffOps:TokenServer:Features:Scim"] = "false",
        ["JeffOps:TokenServer:Features:TenantOidc"] = "false",
        ["JeffOps:TokenServer:Features:TenantSaml"] = "false",
        ["JeffOps:TokenServer:Clients:0:AllowPushedAuthorization"] = "false",
    };

    [Fact]
    public async Task With_the_features_off_discovery_advertises_neither_introspection_nor_par_nor_their_grants()
    {
        await using var host = await StartAsync(Off);
        var ct = TestContext.Current.CancellationToken;

        using var document = JsonDocument.Parse(await host.Client.GetStringAsync(new Uri(".well-known/openid-configuration", UriKind.Relative), ct));
        var root = document.RootElement;
        root.TryGetProperty("introspection_endpoint", out _).ShouldBeFalse();
        root.TryGetProperty("pushed_authorization_request_endpoint", out _).ShouldBeFalse("no client pushes its requests");
        root.GetProperty("grant_types_supported").EnumerateArray().Select(value => value.GetString())
            .ShouldBe(["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"], ignoreOrder: true);
        root.GetProperty("device_authorization_endpoint").GetString().ShouldBe("https://localhost/connect/device", "the device flow stays");

        (await host.Client.PostAsync(new Uri("connect/introspect", UriKind.Relative), Form(("token", "x")), ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await host.Client.PostAsync(new Uri("connect/par", UriKind.Relative), Form(("client_id", TokenServerHost.BffClient)), ct)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        (await host.TokenAsync(new() { ["grant_type"] = "client_credentials", ["client_id"] = TokenServerHost.BffClient, ["client_secret"] = TokenServerHost.BffSecret }))
            .Error.ShouldBe("unsupported_grant_type");
        (await host.TokenAsync(new() { ["grant_type"] = "urn:jeffops:grant-type:pat", ["pat"] = "pat_x", ["client_id"] = TokenServerHost.BffClient, ["client_secret"] = TokenServerHost.BffSecret }))
            .Error.ShouldBe("unsupported_grant_type");

        // Interactive sign-in is untouched.
        var account = await host.CreateAccountAsync();
        (await host.SignInAsync(account.Id)).Status.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Par_stays_while_a_client_pushes_its_requests()
    {
        await using var host = await StartAsync(new(Off) { ["JeffOps:TokenServer:Clients:0:AllowPushedAuthorization"] = "true" });

        using var document = JsonDocument.Parse(await host.Client.GetStringAsync(new Uri(".well-known/openid-configuration", UriKind.Relative), TestContext.Current.CancellationToken));

        document.RootElement.GetProperty("pushed_authorization_request_endpoint").GetString().ShouldBe("https://localhost/connect/par");
        document.RootElement.TryGetProperty("introspection_endpoint", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task With_the_modules_off_scim_and_tenants_own_providers_map_no_routes()
    {
        await using var host = await StartAsync(Off);

        (await host.Client.GetAsync(new Uri("scim/v2/ServiceProviderConfig", UriKind.Relative), TestContext.Current.CancellationToken)).StatusCode.ShouldBe(HttpStatusCode.NotFound);
        var routes = Routes(host);
        routes.ShouldNotContain(route => route.StartsWith(ScimEndpoints.Root, StringComparison.Ordinal));
        routes.ShouldNotContain(route => route.StartsWith(TenantOidcEndpoints.Prefix, StringComparison.Ordinal));
        routes.ShouldNotContain(route => route.StartsWith("signin/saml", StringComparison.Ordinal));
    }

    [Fact]
    public async Task With_the_modules_on_their_routes_are_mapped()
    {
        await using var host = await StartAsync(new() { ["JeffOps:TokenServer:Clients:0:AllowPushedAuthorization"] = "false" });

        var routes = Routes(host);
        routes.ShouldContain(route => route.StartsWith(ScimEndpoints.Root, StringComparison.Ordinal));
        routes.ShouldContain(route => route.StartsWith(TenantOidcEndpoints.Prefix, StringComparison.Ordinal));
        routes.ShouldContain(route => route.StartsWith("signin/saml", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_client_with_a_grant_that_is_switched_off_stops_the_server()
    {
        var failure = await Should.ThrowAsync<Microsoft.Extensions.Options.OptionsValidationException>(() =>
            TokenServerHost.StartAsync(new() { ["JeffOps:TokenServer:Features:ClientCredentials"] = "false" }));

        failure.Message.ShouldContain($"Client '{TokenServerHost.ServiceClient}' has the grant 'client_credentials'");
    }

    [Fact]
    public void Refusals_are_logged_once_per_window_with_the_previous_window_s_count()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 25, 12, 0, 10, TimeSpan.Zero));
        var logs = new RecordingLogs();
        using var factory = LoggerFactory.Create(logging => logging.AddProvider(logs));
        var refusals = new RateLimitRefusals(time, factory.CreateLogger<RateLimitRefusals>());

        for (var i = 0; i < 50; i++)
        {
            refusals.Count("protocol-client-address", TimeSpan.FromMinutes(1));
        }

        logs.Messages.ShouldHaveSingleItem().ShouldContain("limit=protocol-client-address");

        time.Advance(TimeSpan.FromMinutes(1));
        refusals.Count("protocol-client-address", TimeSpan.FromMinutes(1));
        refusals.Count("protocol-client-address", TimeSpan.FromMinutes(1));

        logs.Messages.Count.ShouldBe(2);
        logs.Messages[1].ShouldContain("previous_window_refused=50");
    }

    private static Task<TokenServerHost> StartAsync(Dictionary<string, string?> overrides) =>
        TokenServerHost.StartAsync(
            overrides,
            configure: builder =>
            {
                // Only interactive clients, as in production: the service and gateway clients use grants switched off here.
                builder.Services.PostConfigure<TokenServerOptions>(options =>
                {
                    foreach (var client in options.Clients.Where(client => client.ClientId is TokenServerHost.ServiceClient or TokenServerHost.GatewayClient).ToList())
                    {
                        options.Clients.Remove(client);
                    }
                });
                var authentication = new AuthenticationBuilder(builder.Services, builder.Configuration);
                authentication.AddOidcTenantProviders();
                authentication.AddSamlTenantProviders();
            },
            map: app =>
            {
                app.MapJeffOpsScim();
                app.MapJeffOpsTenantOidc();
                app.MapJeffOpsSaml();
            });

    private static List<string> Routes(TokenServerHost host) =>
        [.. host.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>().Select(endpoint => endpoint.RoutePattern.RawText?.TrimStart('/') ?? string.Empty)];

    private static FormUrlEncodedContent Form(params (string Name, string Value)[] fields) =>
        new(fields.ToDictionary(field => field.Name, field => field.Value));
}
