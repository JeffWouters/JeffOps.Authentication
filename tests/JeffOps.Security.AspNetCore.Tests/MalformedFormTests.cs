using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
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

        var response = await PostAsync(app, "/form", Form(string.Join('&', Enumerable.Range(0, 1025).Select(i => $"f{i}=x"))));

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        response.Headers.CacheControl!.NoStore.ShouldBeTrue();
        ShouldCarrySecurityHeaders(response, https: true);
        logs.WarningsOrExceptions.ShouldBeEmpty();
    }

    [Fact]
    public async Task A_form_with_an_oversized_key_is_refused_without_an_error()
    {
        var logs = new LevelledLogs();
        await using var app = await StartAsync(logs);

        var response = await PostAsync(app, "/form", Form(new string('k', 2049) + "=x"));

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        ShouldCarrySecurityHeaders(response, https: true);
        logs.WarningsOrExceptions.ShouldBeEmpty();
    }

    [Fact]
    public async Task A_cut_off_multipart_body_is_refused_without_an_error()
    {
        var logs = new LevelledLogs();
        await using var app = await StartAsync(logs);

        var response = await PostAsync(app, "/form", TruncatedMultipart());

        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        ShouldCarrySecurityHeaders(response, https: true);
        logs.WarningsOrExceptions.ShouldBeEmpty();
    }

    [Fact]
    public async Task A_body_over_kestrel_s_size_limit_gets_413_without_an_error()
    {
        var logs = new LevelledLogs();
        var builder = Builder(logs);
        builder.WebHost.UseKestrel(options => options.Limits.MaxRequestBodySize = 1024);
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var app = Pipeline(builder.Build());
        await app.StartAsync(TestContext.Current.CancellationToken);
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();

        using var client = new HttpClient { BaseAddress = new Uri(address) };
        using var content = Form("a=" + new string('x', 4096));
        var response = await client.PostAsync(new Uri("/form", UriKind.Relative), content, TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.RequestEntityTooLarge);
        ShouldCarrySecurityHeaders(response, https: false);
        logs.WarningsOrExceptions.ShouldBeEmpty();
    }

    [Fact]
    public async Task A_readable_form_reaches_the_endpoint()
    {
        await using var app = await StartAsync(new LevelledLogs());

        var response = await PostAsync(app, "/form", Form("a=1&b=2"));

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).ShouldBe("2");
    }

    [Fact]
    public async Task An_io_failure_after_the_form_was_read_stays_unhandled()
    {
        await using var app = await StartAsync(new LevelledLogs());

        await Should.ThrowAsync<IOException>(() => PostAsync(app, "/form-then-io", Form("a=b")));
    }

    [Fact]
    public async Task Other_failures_stay_unhandled()
    {
        await using var app = await StartAsync(new LevelledLogs());

        await Should.ThrowAsync<InvalidDataException>(() => app.GetTestClient().GetAsync(new Uri("/broken", UriKind.Relative), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task The_security_baseline_alone_leaves_the_body_unread()
    {
        // Hosts that forward bodies (a BFF's proxy) run UseJeffOpsSecurity: it must not consume a form on their behalf.
        await using var app = await StartAsync(new LevelledLogs(), malformedForms: false);

        var response = await PostAsync(app, "/raw", Form("a=1"));

        (await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).ShouldBe("a=1");
    }

    private static WebApplicationBuilder Builder(LevelledLogs logs)
    {
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.Logging.ClearProviders();
        builder.Logging.SetMinimumLevel(LogLevel.Debug);
        builder.Logging.AddProvider(logs);
        builder.Configuration.AddInMemoryCollection(Host.NoProxy);
        builder.Services.AddJeffOpsSecurity(builder.Configuration);
        return builder;
    }

    private static WebApplication Pipeline(WebApplication app, bool malformedForms = true)
    {
        app.UseJeffOpsSecurity();
        if (malformedForms)
        {
            app.UseJeffOpsMalformedForms();
        }

        app.MapPost("/form", async Task<string> (HttpContext context) => (await context.Request.ReadFormAsync(context.RequestAborted)).Count.ToString(System.Globalization.CultureInfo.InvariantCulture))
            .DisableAntiforgery();
        app.MapPost("/form-then-io", async (HttpContext context) =>
        {
            await context.Request.ReadFormAsync(context.RequestAborted);
            return Throw<string>(new IOException("a downstream failure"));
        }).DisableAntiforgery();
        app.MapPost("/raw", async (HttpContext context) =>
        {
            using var reader = new StreamReader(context.Request.Body);
            return await reader.ReadToEndAsync(context.RequestAborted);
        }).DisableAntiforgery();
        app.MapGet("/broken", () => Throw<string>(new InvalidDataException("not a form")));
        return app;
    }

    private static async Task<WebApplication> StartAsync(LevelledLogs logs, bool malformedForms = true)
    {
        var builder = Builder(logs);
        builder.WebHost.UseTestServer();
        var app = Pipeline(builder.Build(), malformedForms);
        await app.StartAsync(TestContext.Current.CancellationToken);
        return app;
    }

    private static T Throw<T>(Exception exception) => throw exception;

    private static StringContent Form(string body) => new(body, Encoding.ASCII, "application/x-www-form-urlencoded");

    private static async Task<HttpResponseMessage> PostAsync(WebApplication app, string path, HttpContent content)
    {
        using (content)
        {
            using var client = app.GetTestClient();
            client.BaseAddress = new Uri("https://localhost/");
            var response = await client.PostAsync(new Uri(path, UriKind.Relative), content, TestContext.Current.CancellationToken);
            await response.Content.LoadIntoBufferAsync(TestContext.Current.CancellationToken);
            return response;
        }
    }

    /// <summary>A multipart body that ends in the middle of its only part: no closing boundary.</summary>
    private static StringContent TruncatedMultipart()
    {
        var content = new StringContent("--cut\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nvalue that never ends", Encoding.ASCII);
        content.Headers.ContentType = System.Net.Http.Headers.MediaTypeHeaderValue.Parse("multipart/form-data; boundary=cut");
        return content;
    }

    private static void ShouldCarrySecurityHeaders(HttpResponseMessage response, bool https)
    {
        response.Headers.GetValues("X-Content-Type-Options").ShouldBe(["nosniff"]);
        response.Headers.GetValues("X-Frame-Options").ShouldBe(["DENY"]);
        response.Headers.GetValues("Content-Security-Policy").ShouldBe(["default-src 'none'; frame-ancestors 'none'"]);
        if (https)
        {
            response.Headers.GetValues("Strict-Transport-Security").ShouldNotBeEmpty();
        }
    }

    private sealed class LevelledLogs : ILoggerProvider
    {
        private readonly ConcurrentQueue<(string Category, LogLevel Level, Exception? Exception)> _entries = new();

        public IReadOnlyList<string> WarningsOrExceptions =>
            [.. _entries.Where(entry => entry.Level >= LogLevel.Warning || (entry.Exception is not null && entry.Level >= LogLevel.Information)).Select(entry => $"{entry.Category} {entry.Level} {entry.Exception?.GetType().Name}")];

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
