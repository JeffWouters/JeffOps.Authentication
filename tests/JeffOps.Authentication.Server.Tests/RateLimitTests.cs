using System.Net;
using JeffOps.Authentication.Abstractions.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Time.Testing;

namespace JeffOps.Authentication.Server.Tests;

/// <summary>Rate limits of the protocol endpoints and the limiter itself (security review M8, decision D28).</summary>
public sealed class RateLimitTests
{
    [Fact]
    public async Task A_confidential_client_s_own_limit_counts_only_its_authenticated_requests()
    {
        await using var host = await TokenServerHost.StartAsync(new() { ["JeffOps:RateLimiting:ProtocolPerClient:PermitLimit"] = "2" });

        // Someone else naming the client with a wrong secret doesn't use up its permits (D34).
        for (var i = 0; i < 3; i++)
        {
            (await host.TokenAsync(new() { ["grant_type"] = "client_credentials", ["client_id"] = TokenServerHost.ServiceClient, ["client_secret"] = "wrong" }))
                .Error.ShouldBe("invalid_client");
        }

        (await host.ClientCredentialsAsync()).Status.ShouldBe(HttpStatusCode.OK);
        (await host.ClientCredentialsAsync()).Status.ShouldBe(HttpStatusCode.OK);

        var limited = await host.ClientCredentialsAsync();
        limited.Status.ShouldBe(HttpStatusCode.TooManyRequests);
        limited.Error.ShouldBe("temporarily_unavailable");

        host.Time.Advance(TimeSpan.FromMinutes(1));
        (await host.ClientCredentialsAsync()).Status.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Callers_naming_a_public_client_from_30_addresses_don_t_lock_out_a_new_address()
    {
        // 3,001 requests naming the browser client, over one window: past its 3,000 when counted per client. Per client and
        // address, each address has its own bucket, so a user signing in from elsewhere is still served (AUTHN-4, D34).
        await using var host = await TokenServerHost.StartAsync(
            new()
            {
                ["JeffOps:TokenServer:Clients:3:ClientId"] = "web",
                ["JeffOps:TokenServer:Clients:3:Kind"] = "Public",
                ["JeffOps:TokenServer:Clients:3:GrantTypes:0"] = "authorization_code",
                ["JeffOps:TokenServer:Clients:3:GrantTypes:1"] = "refresh_token",
                ["JeffOps:TokenServer:Clients:3:RedirectUris:0"] = "https://web.test/callback",
                ["JeffOps:TokenServer:Clients:3:Scopes:0"] = "openid",
            },
            first: app => app.Use((context, next) =>
            {
                if (context.Request.Headers.TryGetValue(AddressHeader, out var address))
                {
                    context.Connection.RemoteIpAddress = IPAddress.Parse(address.ToString());
                }

                return next(context);
            }));

        for (var i = 0; i < 3_001; i++)
        {
            (await RefreshFromAsync(host, $"203.0.113.{i % 30}")).ShouldNotBe(HttpStatusCode.TooManyRequests, $"request {i}");
        }

        (await RefreshFromAsync(host, "198.51.100.7")).ShouldBe(HttpStatusCode.BadRequest, "served: the refresh token is refused, not the caller");
    }

    private const string AddressHeader = "X-Test-Address";

    private static async Task<HttpStatusCode> RefreshFromAsync(TokenServerHost host, string address)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "connect/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = "not-a-refresh-token",
                ["client_id"] = "web",
            }),
        };
        request.Headers.Add(AddressHeader, address);
        using var response = await host.Client.SendAsync(request, TestContext.Current.CancellationToken);
        return response.StatusCode;
    }

    [Fact]
    public async Task Discovery_isn_t_limited_and_the_limits_can_be_turned_off()
    {
        await using var host = await TokenServerHost.StartAsync(new()
        {
            ["JeffOps:RateLimiting:ProtocolPerAddress:PermitLimit"] = "1",
        });
        for (var i = 0; i < 3; i++)
        {
            (await host.Client.GetAsync(new Uri(".well-known/openid-configuration", UriKind.Relative), TestContext.Current.CancellationToken)).StatusCode.ShouldBe(HttpStatusCode.OK);
        }

        await using var off = await TokenServerHost.StartAsync(new()
        {
            ["JeffOps:RateLimiting:Enabled"] = "false",
            ["JeffOps:RateLimiting:ProtocolPerAddress:PermitLimit"] = "1",
        });
        (await off.ClientCredentialsAsync()).Status.ShouldBe(HttpStatusCode.OK);
        (await off.ClientCredentialsAsync()).Status.ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public void Windows_are_fixed_and_partitions_count_apart()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 10, 19, 12, 0, 30, TimeSpan.Zero));
        var limiter = new RequestRateLimiter(time);
        var limit = new RateLimit(2, TimeSpan.FromMinutes(1));

        limiter.TryAcquire(limit, "a", out _).ShouldBeTrue();
        limiter.TryAcquire(limit, "a", out _).ShouldBeTrue();
        limiter.TryAcquire(limit, "a", out var wait).ShouldBeFalse();
        wait.ShouldBe(TimeSpan.FromSeconds(30), "until the window ends");
        limiter.TryAcquire(limit, "b", out _).ShouldBeTrue("another partition");

        time.Advance(TimeSpan.FromSeconds(30));
        limiter.TryAcquire(limit, "a", out _).ShouldBeTrue("a new window");
    }
}
