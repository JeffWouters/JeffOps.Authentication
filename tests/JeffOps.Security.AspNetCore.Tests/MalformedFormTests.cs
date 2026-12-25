using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace JeffOps.Security.AspNetCore.Tests;

/// <summary>An unreadable form is the caller's mistake: 400 (or 413), one Debug line, no stack trace in the log.</summary>
public sealed class MalformedFormTests
{
    [Fact]
    public async Task A_form_with_too_many_fields_is_refused_without_an_error()
    {
        var logs = new LevelledLogs();
        await using var app = await StartAsync(logs);

        var response = await PostFormAsync(app, "/form", string.Join('&', Enumerable.Range(0, 1025).Select(i => $"f{i}=x")));

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        response.Headers.CacheControl!.NoStore.ShouldBeTrue();
        logs.WarningsOrExceptions.ShouldBeEmpty();
    }

    [Fact]
    public async Task A_form_with_an_oversized_key_is_refused_without_an_error()
    {
        var logs = new LevelledLogs();
        await using var app = await StartAsync(logs);

        var response = await PostFormAsync(app, "/form", new string('k', 2049) + "=x");

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        logs.WarningsOrExceptions.ShouldBeEmpty();
    }

    [Fact]
    public async Task A_body_the_server_finds_too_large_keeps_its_413()
    {
        var logs = new LevelledLogs();
        await using var app = await StartAsync(logs);

        var response = await PostFormAsync(app, "/too-large", "a=b");

        response.StatusCode.ShouldBe(HttpStatusCode.RequestEntityTooLarge);
        logs.WarningsOrExceptions.ShouldBeEmpty();
    }

    [Fact]
    public async Task Other_failures_stay_unhandled()
    {
        await using var app = await StartAsync(new LevelledLogs());

        await Should.ThrowAsync<InvalidDataException>(() => app.GetTestClient().GetAsync(new Uri("/broken", UriKind.Relative), TestContext.Current.CancellationToken));
    }

    private static async Task<WebApplication> StartAsync(LevelledLogs logs)
    {
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Logging.SetMinimumLevel(LogLevel.Debug);
        builder.Logging.AddProvider(logs);
        builder.Configuration.AddInMemoryCollection(Host.NoProxy);
        builder.Services.AddJeffOpsSecurity(builder.Configuration);

        var app = builder.Build();
        app.UseJeffOpsSecurity();
        app.MapPost("/form", async (HttpContext context) => (await context.Request.ReadFormAsync(context.RequestAborted)).Count.ToString(System.Globalization.CultureInfo.InvariantCulture))
            .DisableAntiforgery();
        app.MapPost("/too-large", (HttpContext _) => Results.Text(Throw<string>(new BadHttpRequestException("Request body too large.", StatusCodes.Status413PayloadTooLarge))))
            .DisableAntiforgery();
        app.MapGet("/broken", () => Throw<string>(new InvalidDataException("not a form")));
        await app.StartAsync(TestContext.Current.CancellationToken);
        return app;
    }

    private static T Throw<T>(Exception exception) => throw exception;

    private static async Task<HttpResponseMessage> PostFormAsync(WebApplication app, string path, string body)
    {
        using var content = new StringContent(body, Encoding.ASCII, "application/x-www-form-urlencoded");
        return await app.GetTestClient().PostAsync(new Uri(path, UriKind.Relative), content, TestContext.Current.CancellationToken);
    }

    private sealed class LevelledLogs : ILoggerProvider
    {
        private readonly ConcurrentQueue<(string Category, LogLevel Level, Exception? Exception)> _entries = new();

        public IReadOnlyList<string> WarningsOrExceptions =>
            [.. _entries.Where(entry => entry.Level >= LogLevel.Warning || entry.Exception is not null).Select(entry => $"{entry.Category} {entry.Level} {entry.Exception?.GetType().Name}")];

        public ILogger CreateLogger(string categoryName) => new Logger(categoryName, _entries);

        public void Dispose()
        {
        }

        private sealed class Logger(string category, ConcurrentQueue<(string, LogLevel, Exception?)> entries) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                entries.Enqueue((category, logLevel, exception));
        }
    }
}
