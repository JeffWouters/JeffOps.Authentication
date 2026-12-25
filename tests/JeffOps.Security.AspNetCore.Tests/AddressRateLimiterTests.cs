using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace JeffOps.Security.AspNetCore.Tests;

/// <summary>The hosts' global per-address limit: probes exempt only as a GET of the exact path, IPv6 counted by its /64.</summary>
public sealed class AddressRateLimiterTests
{
    private const string AddressHeader = "X-Test-Address";

    [Fact]
    public async Task A_get_of_the_probe_is_never_limited()
    {
        await using var app = await StartAsync(permits: 1);

        for (var i = 0; i < 3; i++)
        {
            (await SendAsync(app, HttpMethod.Get, "/health", "203.0.113.7")).ShouldBe(HttpStatusCode.OK);
        }
    }

    [Fact]
    public async Task A_post_to_the_probe_or_a_path_below_it_is_limited()
    {
        await using var app = await StartAsync(permits: 1);

        (await SendAsync(app, HttpMethod.Post, "/health", "203.0.113.7", Form())).ShouldBe(HttpStatusCode.OK);
        (await SendAsync(app, HttpMethod.Post, "/health", "203.0.113.7", Form())).ShouldBe(HttpStatusCode.TooManyRequests);
        (await SendAsync(app, HttpMethod.Get, "/health/deep", "203.0.113.7")).ShouldBe(HttpStatusCode.TooManyRequests);
    }

    [Fact]
    public async Task Two_addresses_in_one_ipv6_64_share_a_bucket()
    {
        await using var app = await StartAsync(permits: 2);

        (await SendAsync(app, HttpMethod.Get, "/", "2001:db8:1:2::1")).ShouldBe(HttpStatusCode.OK);
        (await SendAsync(app, HttpMethod.Get, "/", "2001:db8:1:2::2")).ShouldBe(HttpStatusCode.OK);
        (await SendAsync(app, HttpMethod.Get, "/", "2001:db8:1:2:dead:beef:0:3")).ShouldBe(HttpStatusCode.TooManyRequests, "same /64, same bucket");
        (await SendAsync(app, HttpMethod.Get, "/", "2001:db8:1:3::1")).ShouldBe(HttpStatusCode.OK, "another /64 has its own");
    }

    private static async Task<WebApplication> StartAsync(int permits)
    {
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Configuration.AddInMemoryCollection(Host.NoProxy);
        builder.Services.AddJeffOpsSecurity(builder.Configuration);
        builder.Services.AddJeffOpsAddressRateLimiter(permits, "/health");

        var app = builder.Build();

        // The test server has no client address: the test names one, as forwarded headers would.
        app.Use((context, next) =>
        {
            context.Connection.RemoteIpAddress = IPAddress.Parse(context.Request.Headers[AddressHeader].ToString());
            return next(context);
        });
        app.UseRateLimiter();
        app.MapGet("/", () => "ok");
        app.MapGet("/health", () => "healthy");
        app.MapGet("/health/deep", () => "deep");
        app.MapPost("/health", () => "posted").DisableAntiforgery();
        await app.StartAsync(TestContext.Current.CancellationToken);
        return app;
    }

    private static StringContent Form() => new("a=1", Encoding.ASCII, "application/x-www-form-urlencoded");

    private static async Task<HttpStatusCode> SendAsync(WebApplication app, HttpMethod method, string path, string address, HttpContent? content = null)
    {
        using (content)
        {
            using var request = new HttpRequestMessage(method, path) { Content = content };
            request.Headers.Add(AddressHeader, address);
            using var client = app.GetTestClient();
            return (await client.SendAsync(request, TestContext.Current.CancellationToken)).StatusCode;
        }
    }
}
