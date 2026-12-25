using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Threading.RateLimiting;
using JeffOps.Authentication.Abstractions.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace JeffOps.Authentication.Server.Tests;

/// <summary>
/// Anonymous requests that are wrong in shape (a bare verification link, a form over the limits) get a plain answer and
/// leave no error or stack trace in the log: one log row per request is what an anonymous caller may cost (AUTHN-R1).
/// </summary>
public sealed class MalformedRequestTests
{
    [Theory]
    [InlineData("connect/verify")]
    [InlineData("connect/verify?user_code=")]
    [InlineData("connect/verify?client_id=")]
    public async Task A_verification_link_without_a_code_shows_the_code_page(string path)
    {
        var logs = new LevelledLogs();
        await using var host = await StartAsync(logs);

        var response = await host.Client.GetAsync(new Uri(path, UriKind.Relative), TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        response.Headers.Location!.OriginalString.ShouldBe("/account/device");
        logs.Errors.ShouldBeEmpty();
    }

    [Fact]
    public async Task A_verification_link_with_an_unknown_code_says_so()
    {
        var logs = new LevelledLogs();
        await using var host = await StartAsync(logs);

        var response = await host.Client.GetAsync(new Uri("connect/verify?user_code=NOT-A-CODE", UriKind.Relative), TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.Redirect);
        response.Headers.Location!.OriginalString.ShouldBe("/account/device?error=invalid_code");
        logs.Errors.ShouldBeEmpty();
    }

    private static readonly string[] ProtocolPostEndpoints =
    [
        "connect/token",
        "connect/authorize",
        "connect/par",
        "connect/device",
        "connect/revoke",
        "connect/introspect",
        "connect/userinfo",
        "connect/endsession",
        "connect/verify",
    ];

    /// <summary>Each protocol endpoint, with the host's malformed-form middleware in front and without (the token server's own handling).</summary>
    public static TheoryData<string, bool> AnonymousPostEndpoints()
    {
        var data = new TheoryData<string, bool>();
        foreach (var path in ProtocolPostEndpoints)
        {
            data.Add(path, true);
            data.Add(path, false);
        }

        return data;
    }

    private static string TooManyFields => string.Join('&', Enumerable.Range(0, 1025).Select(i => $"f{i}=x"));

    [Theory]
    [MemberData(nameof(AnonymousPostEndpoints))]
    public async Task A_form_with_too_many_fields_is_refused_without_an_error(string path, bool malformedForms) =>
        await AssertRefusedAsync(path, Form(TooManyFields), malformedForms);

    [Theory]
    [MemberData(nameof(AnonymousPostEndpoints))]
    public async Task A_form_with_an_oversized_key_is_refused_without_an_error(string path, bool malformedForms) =>
        await AssertRefusedAsync(path, Form(new string('k', 2049) + "=x"), malformedForms);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_form_with_an_oversized_value_is_refused_without_an_error(bool malformedForms) =>
        await AssertRefusedAsync("connect/token", Form("client_id=" + new string('v', (4 * 1024 * 1024) + 1)), malformedForms);

    [Theory]
    [MemberData(nameof(AnonymousPostEndpoints))]
    public async Task A_cut_off_multipart_body_is_refused_without_an_error(string path, bool malformedForms) =>
        await AssertRefusedAsync(path, TruncatedMultipart(), malformedForms, expected: malformedForms ? HttpStatusCode.UnsupportedMediaType : HttpStatusCode.BadRequest);

    [Theory]
    [MemberData(nameof(AnonymousPostEndpoints))]
    public async Task With_multipart_allowed_a_cut_off_body_is_still_a_400(string path, bool malformedForms) =>
        await AssertRefusedAsync(path, TruncatedMultipart(), malformedForms, refuseMultipart: false);

    [Theory]
    [InlineData("connect/token")]
    [InlineData("account/login")]
    [InlineData("signin/callback/upstream")]
    public async Task A_host_that_takes_no_uploads_refuses_any_multipart_unread(string path)
    {
        using var content = new MultipartFormDataContent("whole") { { new StringContent("svc"), "client_id" } };
        await AssertRefusedAsync(path, content, malformedForms: true, expected: HttpStatusCode.UnsupportedMediaType);
    }

    [Fact]
    public async Task A_malformed_form_is_refused_with_the_protocol_rate_limits_off() =>
        await AssertRefusedAsync("connect/token", Form(TooManyFields), malformedForms: true, new() { ["JeffOps:RateLimiting:Enabled"] = "false" });

    [Fact]
    public async Task A_malformed_form_posted_to_the_login_page_is_refused_without_an_error() =>
        await AssertRefusedAsync("account/login", Form(TooManyFields), malformedForms: true);

    [Fact]
    public async Task Malformed_forms_from_one_address_are_rate_limited_too()
    {
        var logs = new LevelledLogs();
        await using var host = await StartAsync(logs, malformedForms: false, new() { ["JeffOps:RateLimiting:ProtocolPerAddress:PermitLimit"] = "3" });

        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 5; i++)
        {
            using var content = Form(TooManyFields);
            statuses.Add((await host.Client.PostAsync(new Uri("connect/token", UriKind.Relative), content, TestContext.Current.CancellationToken)).StatusCode);
        }

        statuses.ShouldBe([HttpStatusCode.BadRequest, HttpStatusCode.BadRequest, HttpStatusCode.BadRequest, HttpStatusCode.TooManyRequests, HttpStatusCode.TooManyRequests]);
        logs.Errors.ShouldBeEmpty();
    }

    [Fact]
    public async Task Malformed_forms_behind_the_host_s_rate_limiter_are_limited_too()
    {
        // As Authn runs it: a global per-address limiter, then the malformed-form middleware; the protocol limits stay high.
        var logs = new LevelledLogs();
        await using var host = await StartAsync(
            logs,
            malformedForms: true,
            configure: builder => builder.Services.AddRateLimiter(options =>
            {
                options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
                options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context => RateLimitPartition.GetFixedWindowLimiter(
                    ClientAddressPartition.Key(context.Connection.RemoteIpAddress),
                    _ => new FixedWindowRateLimiterOptions { PermitLimit = 3, Window = TimeSpan.FromHours(1), QueueLimit = 0 }));
            }),
            first: app => app.UseRateLimiter());

        (await PostFiveMalformedAsync(host)).ShouldBe([HttpStatusCode.BadRequest, HttpStatusCode.BadRequest, HttpStatusCode.BadRequest, HttpStatusCode.TooManyRequests, HttpStatusCode.TooManyRequests]);
        logs.Errors.ShouldBeEmpty();
    }

    [Fact]
    public async Task A_malformed_form_is_refused_with_the_protocol_rate_limits_off_and_no_middleware() =>
        await AssertRefusedAsync("connect/token", Form(TooManyFields), malformedForms: false, new() { ["JeffOps:RateLimiting:Enabled"] = "false" });

    [Fact]
    public async Task A_client_with_basic_credentials_still_counts_against_its_own_limit()
    {
        var logs = new LevelledLogs();
        await using var host = await StartAsync(logs, extra: new() { ["JeffOps:RateLimiting:ProtocolPerClient:PermitLimit"] = "2" });

        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 3; i++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "connect/token")
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["scope"] = "api" }),
            };
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
                "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{TokenServerHost.ServiceClient}:{TokenServerHost.ServiceSecret}")));
            statuses.Add((await host.Client.SendAsync(request, TestContext.Current.CancellationToken)).StatusCode);
        }

        statuses.ShouldBe([HttpStatusCode.OK, HttpStatusCode.OK, HttpStatusCode.TooManyRequests]);
    }

    private static async Task<List<HttpStatusCode>> PostFiveMalformedAsync(TokenServerHost host)
    {
        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 5; i++)
        {
            using var content = Form(TooManyFields);
            statuses.Add((await host.Client.PostAsync(new Uri("connect/token", UriKind.Relative), content, TestContext.Current.CancellationToken)).StatusCode);
        }

        return statuses;
    }

    private static StringContent Form(string body) => new(body, Encoding.ASCII, "application/x-www-form-urlencoded");

    /// <summary>A multipart body that ends in the middle of its only part: no closing boundary.</summary>
    private static StringContent TruncatedMultipart()
    {
        var content = new StringContent("--cut\r\nContent-Disposition: form-data; name=\"client_id\"\r\n\r\nvalue that never ends", Encoding.ASCII);
        content.Headers.ContentType = System.Net.Http.Headers.MediaTypeHeaderValue.Parse("multipart/form-data; boundary=cut");
        return content;
    }

    private static async Task AssertRefusedAsync(
        string path,
        HttpContent content,
        bool malformedForms,
        Dictionary<string, string?>? extra = null,
        HttpStatusCode expected = HttpStatusCode.BadRequest,
        bool refuseMultipart = true)
    {
        var logs = new LevelledLogs();
        await using var host = await StartAsync(logs, malformedForms, extra, refuseMultipart: refuseMultipart);
        using (content)
        {
            var response = await host.Client.PostAsync(new Uri(path, UriKind.Relative), content, TestContext.Current.CancellationToken);

            response.StatusCode.ShouldBe(expected, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        }

        logs.Errors.ShouldBeEmpty();
        logs.WithException.ShouldBeEmpty();
    }

    private static Task<TokenServerHost> StartAsync(
        LevelledLogs logs,
        bool malformedForms = true,
        Dictionary<string, string?>? extra = null,
        Action<WebApplicationBuilder>? configure = null,
        Action<WebApplication>? first = null,
        bool refuseMultipart = true) =>
        TokenServerHost.StartAsync(
            new Dictionary<string, string?>(extra ?? [])
            {
                ["JeffOps:TokenServer:Clients:3:ClientId"] = "tv-app",
                ["JeffOps:TokenServer:Clients:3:DisplayName"] = "TV",
                ["JeffOps:TokenServer:Clients:3:Kind"] = "Public",
                ["JeffOps:TokenServer:Clients:3:GrantTypes:0"] = "urn:ietf:params:oauth:grant-type:device_code",
                ["JeffOps:TokenServer:Clients:3:Scopes:0"] = "openid",

                // connect/par is served only while some client may push (D32).
                ["JeffOps:TokenServer:Clients:0:AllowPushedAuthorization"] = "true",
            },
            configure: builder =>
            {
                builder.Logging.SetMinimumLevel(LogLevel.Debug);
                builder.Services.AddSingleton<ILoggerProvider>(logs);
                configure?.Invoke(builder);
            },
            malformedForms: malformedForms,
            first: first,
            refuseMultipart: refuseMultipart);
    /// <summary>Every log row with its level and whether it carries an exception.</summary>
    internal sealed class LevelledLogs : ILoggerProvider
    {
        private readonly ConcurrentQueue<(string Category, LogLevel Level, string Message, Exception? Exception)> _entries = new();

        public IReadOnlyList<string> Errors =>
            [.. _entries.Where(entry => entry.Level >= LogLevel.Error).Select(entry => $"{entry.Category}: {entry.Message} {entry.Exception?.GetType().Name}")];

        public IReadOnlyList<string> Messages => [.. _entries.Select(entry => entry.Message)];

        public IReadOnlyList<string> WithException =>
            [.. _entries.Where(entry => entry.Exception is not null && entry.Level >= LogLevel.Information).Select(entry => $"{entry.Category}: {entry.Exception!.GetType().Name}")];

        public ILogger CreateLogger(string categoryName) => new Logger(categoryName, _entries);

        public void Dispose()
        {
        }

        private sealed class Logger(string category, ConcurrentQueue<(string, LogLevel, string, Exception?)> entries) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                entries.Enqueue((category, logLevel, formatter(state, exception), exception));
        }
    }
}
