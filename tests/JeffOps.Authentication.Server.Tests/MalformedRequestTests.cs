using System.Collections.Concurrent;
using System.Net;
using System.Text;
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

    public static TheoryData<string> AnonymousPostEndpoints() =>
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

    [Theory]
    [MemberData(nameof(AnonymousPostEndpoints))]
    public async Task A_form_with_too_many_fields_is_refused_without_an_error(string path)
    {
        var body = string.Join('&', Enumerable.Range(0, 1025).Select(i => $"f{i}=x"));
        await AssertRefusedAsync(path, body);
    }

    [Theory]
    [MemberData(nameof(AnonymousPostEndpoints))]
    public async Task A_form_with_an_oversized_key_is_refused_without_an_error(string path) =>
        await AssertRefusedAsync(path, new string('k', 2049) + "=x");

    [Fact]
    public async Task A_form_with_an_oversized_value_is_refused_without_an_error() =>
        await AssertRefusedAsync("connect/token", "client_id=" + new string('v', (4 * 1024 * 1024) + 1));

    private static async Task AssertRefusedAsync(string path, string body)
    {
        var logs = new LevelledLogs();
        await using var host = await StartAsync(logs);
        using var content = new StringContent(body, Encoding.ASCII, "application/x-www-form-urlencoded");

        var response = await host.Client.PostAsync(new Uri(path, UriKind.Relative), content, TestContext.Current.CancellationToken);

        ((int)response.StatusCode).ShouldBeOneOf([400, 413], await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        logs.Errors.ShouldBeEmpty();
        logs.WithException.ShouldBeEmpty();
    }

    private static Task<TokenServerHost> StartAsync(LevelledLogs logs) =>
        TokenServerHost.StartAsync(
            new()
            {
                ["JeffOps:TokenServer:Clients:3:ClientId"] = "tv-app",
                ["JeffOps:TokenServer:Clients:3:DisplayName"] = "TV",
                ["JeffOps:TokenServer:Clients:3:Kind"] = "Public",
                ["JeffOps:TokenServer:Clients:3:GrantTypes:0"] = "urn:ietf:params:oauth:grant-type:device_code",
                ["JeffOps:TokenServer:Clients:3:Scopes:0"] = "openid",
            },
            configure: builder =>
            {
                builder.Logging.SetMinimumLevel(LogLevel.Debug);
                builder.Services.AddSingleton<ILoggerProvider>(logs);
            });

    /// <summary>Every log row with its level and whether it carries an exception.</summary>
    private sealed class LevelledLogs : ILoggerProvider
    {
        private readonly ConcurrentQueue<(string Category, LogLevel Level, string Message, Exception? Exception)> _entries = new();

        public IReadOnlyList<string> Errors =>
            [.. _entries.Where(entry => entry.Level >= LogLevel.Error).Select(entry => $"{entry.Category}: {entry.Message} {entry.Exception?.GetType().Name}")];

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
