using System.Net;
using JeffOps.Authentication.Abstractions.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;

namespace JeffOps.Authentication.Server.Tests;

/// <summary>Rate limits of the protocol endpoints and the limiter itself (security review M8, decision D28).</summary>
public sealed class RateLimitTests
{
    [Fact]
    public async Task A_confidential_client_s_own_limit_counts_only_its_authenticated_requests()
    {
        await using var host = await TokenServerHost.StartAsync(Limits(2), first: AddressFromHeader);

        // Someone else naming the client with a wrong secret uses up only their own address's permits, not the client's (D34).
        for (var i = 0; i < 2; i++)
        {
            (await SendFromAsync(host, "203.0.113.9", Token(new() { ["grant_type"] = "client_credentials", ["client_id"] = TokenServerHost.ServiceClient, ["client_secret"] = "wrong" })))
                .ShouldNotBe(HttpStatusCode.TooManyRequests, $"request {i}");
        }

        (await SendFromAsync(host, "203.0.113.9", Token(new() { ["grant_type"] = "client_credentials", ["client_id"] = TokenServerHost.ServiceClient, ["client_secret"] = "wrong" })))
            .ShouldBe(HttpStatusCode.TooManyRequests);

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
            first: AddressFromHeader);

        for (var i = 0; i < 3_001; i++)
        {
            (await RefreshFromAsync(host, $"203.0.113.{i % 30}")).ShouldNotBe(HttpStatusCode.TooManyRequests, $"request {i}");
        }

        (await RefreshFromAsync(host, "198.51.100.7")).ShouldBe(HttpStatusCode.BadRequest, "served: the refresh token is refused, not the caller");
    }

    [Fact]
    public async Task Authorize_requests_with_a_bogus_basic_header_are_limited_per_client_and_address()
    {
        // OpenIddict doesn't authenticate clients at the authorize endpoint, so a Basic header there proves nothing: the
        // requests count per client and address, never in the client's own bucket, and are never left uncounted.
        await using var host = await TokenServerHost.StartAsync(Limits(2), first: AddressFromHeader);

        for (var i = 0; i < 2; i++)
        {
            (await SendFromAsync(host, "203.0.113.9", BogusBasic(Authorize()))).ShouldNotBe(HttpStatusCode.TooManyRequests, $"request {i}");
        }

        (await SendFromAsync(host, "203.0.113.9", BogusBasic(Authorize()))).ShouldBe(HttpStatusCode.TooManyRequests);
        (await SendFromAsync(host, "198.51.100.7", BogusBasic(Authorize()))).ShouldNotBe(HttpStatusCode.TooManyRequests, "another address has its own bucket");

        // The real client, authenticated, is still served: its own bucket wasn't touched.
        for (var i = 0; i < 2; i++)
        {
            var refreshed = await host.RefreshAsync("not-a-refresh-token");
            refreshed.Status.ShouldBe(HttpStatusCode.BadRequest, $"request {i}");
            refreshed.Error.ShouldBe("invalid_grant");
        }
    }

    [Fact]
    public async Task Credentials_on_an_endpoint_that_doesn_t_authenticate_clients_are_still_counted()
    {
        await using var host = await TokenServerHost.StartAsync(Limits(2), first: AddressFromHeader);

        HttpRequestMessage UserInfo() => new(HttpMethod.Post, "connect/userinfo")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["client_id"] = TokenServerHost.BffClient,
                ["client_secret"] = TokenServerHost.BffSecret,
            }),
        };

        for (var i = 0; i < 2; i++)
        {
            (await SendFromAsync(host, "203.0.113.9", UserInfo())).ShouldNotBe(HttpStatusCode.TooManyRequests, $"request {i}");
        }

        (await SendFromAsync(host, "203.0.113.9", UserInfo())).ShouldBe(HttpStatusCode.TooManyRequests);
    }

    [Fact]
    public async Task A_megabyte_client_id_is_refused_and_adds_no_partition()
    {
        // Each name the server has no client for counts under one "unknown" partition per address (review HIGH-1).
        await using var host = await TokenServerHost.StartAsync(first: AddressFromHeader);
        var limiter = host.Services.GetRequiredService<RequestRateLimiter>();
        (await SendFromAsync(host, "203.0.113.9", Token(new() { ["grant_type"] = "client_credentials", ["client_id"] = "nobody" })))
            .ShouldBe(HttpStatusCode.BadRequest);
        var partitions = limiter.PartitionCount;

        for (var i = 0; i < 5; i++)
        {
            var huge = new string((char)('a' + i), 1024 * 1024);
            (await SendFromAsync(host, "203.0.113.9", Token(new() { ["grant_type"] = "client_credentials", ["client_id"] = huge })))
                .ShouldBeOneOf(HttpStatusCode.BadRequest, HttpStatusCode.TooManyRequests);
        }

        limiter.PartitionCount.ShouldBe(partitions);
    }

    [Fact]
    public async Task The_client_and_address_limit_binds_below_the_address_limit()
    {
        var defaults = new RateLimitOptions();
        defaults.ProtocolPerClientAddress.PermitLimit.ShouldBeLessThan(defaults.ProtocolPerAddress.PermitLimit);

        await using var host = await TokenServerHost.StartAsync(new()
        {
            ["JeffOps:RateLimiting:ProtocolPerClientAddress:PermitLimit"] = "3",
            ["JeffOps:RateLimiting:ProtocolPerAddress:PermitLimit"] = "10",
        }, first: AddressFromHeader);

        for (var i = 0; i < 3; i++)
        {
            (await SendFromAsync(host, "203.0.113.9", Authorize())).ShouldNotBe(HttpStatusCode.TooManyRequests, $"request {i}");
        }

        (await SendFromAsync(host, "203.0.113.9", Authorize())).ShouldBe(HttpStatusCode.TooManyRequests);
        (await SendFromAsync(host, "203.0.113.9", Token(new() { ["grant_type"] = "client_credentials", ["client_id"] = TokenServerHost.ServiceClient, ["client_secret"] = TokenServerHost.ServiceSecret })))
            .ShouldBe(HttpStatusCode.OK, "another client from the same address is still served");
    }

    [Fact]
    public async Task What_a_public_client_stores_is_limited_per_address_then_from_all_addresses_together()
    {
        await using var host = await TokenServerHost.StartAsync(new()
        {
            ["JeffOps:RateLimiting:StoringPerClientAddress:PermitLimit"] = "2",
            ["JeffOps:RateLimiting:StoringPerPublicClient:PermitLimit"] = "3",
            ["JeffOps:TokenServer:Clients:3:ClientId"] = "tv",
            ["JeffOps:TokenServer:Clients:3:Kind"] = "Public",
            ["JeffOps:TokenServer:Clients:3:GrantTypes:0"] = "urn:ietf:params:oauth:grant-type:device_code",
            ["JeffOps:TokenServer:Clients:3:Scopes:0"] = "openid",
        }, first: AddressFromHeader);

        HttpRequestMessage Device(string scope = "openid") => new(HttpMethod.Post, "connect/device")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = "tv", ["scope"] = scope }),
        };

        // Requests OpenIddict refuses store nothing, and use up nothing of the client's budget from all addresses.
        for (var i = 0; i < 5; i++)
        {
            (await SendFromAsync(host, $"192.0.2.{i}", Device(scope: "not-a-scope"))).ShouldBe(HttpStatusCode.BadRequest, $"invalid {i}");
        }

        // One address gets its own share, not the client's whole budget.
        (await SendFromAsync(host, "203.0.113.1", Device())).ShouldBe(HttpStatusCode.OK);
        (await SendFromAsync(host, "203.0.113.1", Device())).ShouldBe(HttpStatusCode.OK);
        (await SendFromAsync(host, "203.0.113.1", Device())).ShouldBe(HttpStatusCode.TooManyRequests, "this address's share is used up");
        (await SendFromAsync(host, "203.0.113.2", Device())).ShouldBe(HttpStatusCode.OK);
        (await SendFromAsync(host, "198.51.100.7", Device())).ShouldBe(HttpStatusCode.TooManyRequests, "a new address, but the client's budget is used up");

        host.Time.Advance(TimeSpan.FromMinutes(1));
        (await SendFromAsync(host, "198.51.100.7", Device())).ShouldBe(HttpStatusCode.OK);
    }

    [Fact]
    public async Task Requests_naming_no_client_or_an_unreadable_one_are_counted_or_refused()
    {
        await using var host = await TokenServerHost.StartAsync(Limits(2), first: AddressFromHeader);

        HttpRequestMessage WithBasic(HttpRequestMessage request, string parameter)
        {
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", parameter);
            return request;
        }

        // Where clients are authenticated, a Basic header that can't be read is refused.
        foreach (var unreadable in new[] { new string('A', 2048), "abc", Convert.ToBase64String("no-separator"u8.ToArray()) })
        {
            using var refused = WithBasic(Token(new() { ["grant_type"] = "client_credentials" }), unreadable);
            refused.Headers.Add(AddressHeader, "192.0.2.1");
            using var response = await host.Client.SendAsync(refused, TestContext.Current.CancellationToken);
            response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
            (await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).ShouldContain("invalid_request");
        }

        // Elsewhere, and without any client named, requests count as the unknown client's.
        HttpRequestMessage UserInfo() => new(HttpMethod.Get, "connect/userinfo");
        (await SendFromAsync(host, "203.0.113.9", UserInfo())).ShouldNotBe(HttpStatusCode.TooManyRequests);
        (await SendFromAsync(host, "203.0.113.9", WithBasic(Authorize(), new string('A', 2048)))).ShouldNotBe(HttpStatusCode.TooManyRequests);
        (await SendFromAsync(host, "203.0.113.9", UserInfo())).ShouldBe(HttpStatusCode.TooManyRequests);
    }

    [Fact]
    public void A_full_limiter_refuses_new_partitions_of_limits_on_what_is_stored()
    {
        var limiter = new RequestRateLimiter(new FakeTimeProvider(new DateTimeOffset(2026, 12, 25, 12, 0, 0, TimeSpan.Zero)));
        var limit = new RateLimit(1, TimeSpan.FromMinutes(1));
        for (var i = 0; i < RequestRateLimiter.MaxPartitions; i++)
        {
            limiter.TryAcquire(limit, $"p{i}", out _).ShouldBeTrue();
        }

        limiter.TryAcquire(limit, "new", out _).ShouldBeTrue("other limits let it through uncounted");
        limiter.TryAcquire(limit, "new", out _, refuseWhenFull: true).ShouldBeTrue("limits on what is stored have a table of their own");
        for (var i = 1; i < RequestRateLimiter.MaxPartitions; i++)
        {
            limiter.TryAcquire(limit, $"s{i}", out _, refuseWhenFull: true).ShouldBeTrue();
        }

        limiter.StoringPartitionCount.ShouldBe(RequestRateLimiter.MaxPartitions);
        limiter.TryAcquire(limit, "newer", out _, refuseWhenFull: true).ShouldBeFalse();
        limiter.TryAcquire(limit, "new", out _, refuseWhenFull: true).ShouldBeFalse("a partition already counted still counts");
    }

    [Fact]
    public async Task What_a_public_client_stores_from_one_IPv6_site_counts_by_its_48()
    {
        await using var host = await TokenServerHost.StartAsync(new()
        {
            ["JeffOps:RateLimiting:StoringPerClientAddress:PermitLimit"] = "2",
            ["JeffOps:TokenServer:Clients:3:ClientId"] = "tv",
            ["JeffOps:TokenServer:Clients:3:Kind"] = "Public",
            ["JeffOps:TokenServer:Clients:3:GrantTypes:0"] = "urn:ietf:params:oauth:grant-type:device_code",
            ["JeffOps:TokenServer:Clients:3:Scopes:0"] = "openid",
        }, first: AddressFromHeader);

        HttpRequestMessage Device() => new(HttpMethod.Post, "connect/device")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = "tv", ["scope"] = "openid" }),
        };

        (await SendFromAsync(host, "2001:db8:1:1::1", Device())).ShouldBe(HttpStatusCode.OK);
        (await SendFromAsync(host, "2001:db8:1:2::1", Device())).ShouldBe(HttpStatusCode.OK);
        (await SendFromAsync(host, "2001:db8:1:3::1", Device())).ShouldBe(HttpStatusCode.TooManyRequests, "another /64 of the same /48");
        (await SendFromAsync(host, "2001:db8:2::1", Device())).ShouldBe(HttpStatusCode.OK, "another /48");
    }

    [Fact]
    public void Long_values_count_on_their_own_by_their_hash()
    {
        var at320 = new string('a', 310) + "@b.example";
        RateLimitPartitions.Bounded("mail-recipient", at320).ShouldBe(RateLimitPartitions.For("mail-recipient", at320));

        var one = RateLimitPartitions.Bounded("mail-recipient", new string('a', 1024 * 1024) + "@b.example");
        var other = RateLimitPartitions.Bounded("mail-recipient", new string('a', 1024 * 1024) + "@c.example");
        one.ShouldNotBe(other);
        one.Length.ShouldBeLessThan(100);
    }

    private static Dictionary<string, string?> Limits(int perClient) => new()
    {
        ["JeffOps:RateLimiting:ProtocolPerClient:PermitLimit"] = perClient.ToString(System.Globalization.CultureInfo.InvariantCulture),
        ["JeffOps:RateLimiting:ProtocolPerClientAddress:PermitLimit"] = perClient.ToString(System.Globalization.CultureInfo.InvariantCulture),
    };

    internal const string AddressHeader = "X-Test-Address";

    /// <summary>Takes the caller's address from <see cref="AddressHeader"/>, so a test can call from several addresses.</summary>
    internal static void AddressFromHeader(IApplicationBuilder app) => app.Use((context, next) =>
    {
        if (context.Request.Headers.TryGetValue(AddressHeader, out var address))
        {
            context.Connection.RemoteIpAddress = IPAddress.Parse(address.ToString());
        }

        return next(context);
    });

    /// <summary><see cref="AddressFromHeader"/> for hosts that take no first middleware.</summary>
    internal sealed class AddressFromHeaderFilter : Microsoft.AspNetCore.Hosting.IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            AddressFromHeader(app);
            next(app);
        };
    }

    private static HttpRequestMessage Token(Dictionary<string, string> form) =>
        new(HttpMethod.Post, "connect/token") { Content = new FormUrlEncodedContent(form) };

    private static HttpRequestMessage Authorize() => new(
        HttpMethod.Get,
        $"connect/authorize?client_id={TokenServerHost.BffClient}&response_type=code&redirect_uri={Uri.EscapeDataString(TokenServerHost.BffRedirect)}&scope=openid&state=xyz");

    private static HttpRequestMessage BogusBasic(HttpRequestMessage request)
    {
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
            "Basic", Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes($"{TokenServerHost.BffClient}:not-the-secret")));
        return request;
    }

    private static async Task<HttpStatusCode> SendFromAsync(TokenServerHost host, string address, HttpRequestMessage request)
    {
        using (request)
        {
            request.Headers.Add(AddressHeader, address);
            using var response = await host.Client.SendAsync(request, TestContext.Current.CancellationToken);
            return response.StatusCode;
        }
    }

    private static Task<HttpStatusCode> RefreshFromAsync(TokenServerHost host, string address) =>
        SendFromAsync(host, address, Token(new()
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = "not-a-refresh-token",
            ["client_id"] = "web",
        }));

    [Fact]
    public async Task Protocol_requests_from_one_IPv6_site_count_by_its_48()
    {
        await using var host = await TokenServerHost.StartAsync(new()
        {
            ["JeffOps:RateLimiting:ProtocolPerAddress:PermitLimit"] = "2",
        }, first: AddressFromHeader);

        HttpRequestMessage Request() => Token(new() { ["grant_type"] = "client_credentials", ["client_id"] = TokenServerHost.ServiceClient, ["client_secret"] = TokenServerHost.ServiceSecret });

        (await SendFromAsync(host, "2001:db8:1:1::1", Request())).ShouldBe(HttpStatusCode.OK);
        (await SendFromAsync(host, "2001:db8:1:2::1", Request())).ShouldBe(HttpStatusCode.OK);
        (await SendFromAsync(host, "2001:db8:1:3::1", Request())).ShouldBe(HttpStatusCode.TooManyRequests, "another /64 of the same /48");
        (await SendFromAsync(host, "2001:db8:2::1", Request())).ShouldBe(HttpStatusCode.OK, "another /48");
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
