using System.Net;
using JeffOps.Authentication.Application;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace JeffOps.Authentication.Server.Tests;

/// <summary>
/// AZ-3: security events are one line each, start with <c>sec:</c> and a fixed name (the host's alert rules match on it), and
/// carry the opaque account id and a configured client id only.
/// </summary>
public class SecurityEventsTests
{
    private static IReadOnlyList<string> SecurityLines(RecordingLogs logs) =>
        [.. logs.Entries.Where(entry => entry.Category == SecurityEvents.Category).Select(entry => entry.Message)];

    /// <summary>Which keys the servers of these tests sign with; the local-signing run overrides it (review M3).</summary>
    protected virtual ServerKeys Keys => ServerKeys.Database;

    private Task<TokenServerHost> StartAsync(RecordingLogs logs) =>
        TokenServerHost.StartAsync(configure: builder => builder.Services.AddSingleton<ILoggerProvider>(logs), keys: Keys);

    [Fact]
    public async Task A_reused_refresh_token_is_a_security_event_naming_the_account_and_client()
    {
        var logs = new RecordingLogs();
        await using var server = await StartAsync(logs);
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id);

        (await server.RefreshAsync(tokens.RefreshToken!)).Status.ShouldBe(HttpStatusCode.OK);
        SecurityLines(logs).ShouldBeEmpty("a first refresh is no reuse");

        (await server.RefreshAsync(tokens.RefreshToken!)).Error.ShouldBe("invalid_grant");
        SecurityLines(logs).ShouldBe([$"sec:refresh_reuse account={account.Id} client={TokenServerHost.BffClient}"]);
    }

    [Fact]
    public async Task A_wrong_client_secret_is_a_security_event_naming_the_client()
    {
        var logs = new RecordingLogs();
        await using var server = await StartAsync(logs);

        (await server.ClientCredentialsAsync(secret: "not-the-secret-of-this-client-at-all-000")).Error.ShouldBe("invalid_client");

        SecurityLines(logs).ShouldBe([$"sec:client_auth_failed client={TokenServerHost.ServiceClient} endpoint=Token"]);
    }

    [Fact]
    public async Task An_unknown_client_is_written_as_a_dash_not_as_the_text_it_sent()
    {
        var logs = new RecordingLogs();
        await using var server = await StartAsync(logs);

        (await server.ClientCredentialsAsync(clientId: "attacker\nsec:forged", secret: "whatever-whatever-whatever-whatever")).Error.ShouldBe("invalid_client");

        SecurityLines(logs).ShouldBe(["sec:client_auth_failed client=- endpoint=Token"]);
    }

    [Fact]
    public void A_silent_refusal_is_information_and_any_other_failed_sign_in_a_warning()
    {
        var logger = new LevelLogger();

        SecurityEvents.SignInFailed(logger, "-", "seqontrol-web", "entra-seqontrol", "silent_refused", silent: true);
        SecurityEvents.SignInFailed(logger, "-", "seqontrol-web", "entra-seqontrol", "provider_error", silent: false);

        logger.Levels.ShouldBe([LogLevel.Information, LogLevel.Warning]);
    }

    private sealed class LevelLogger : ILogger
    {
        public List<LogLevel> Levels { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            eventId.Id.ShouldBe(8861);
            Levels.Add(logLevel);
        }
    }

    [Fact]
    public void Security_event_lines_keep_their_names_and_fields()
    {
        var logs = new RecordingLogs();
        var logger = logs.CreateLogger(SecurityEvents.Category);
        var account = Guid.Parse("01a152bb-8ccc-75d7-a71c-3decf12ae8be");

        SecurityEvents.SignInFailed(logger, account.ToString(), "seqontrol-web", "entra-seqontrol", "provider_error", silent: false);
        SecurityEvents.Lockout(logger, account, "password");
        SecurityEvents.RefreshTokenReuse(logger, account, "seqontrol-web");
        SecurityEvents.ClientAuthenticationFailed(logger, "-", "Token");
        SecurityEvents.AccountsDeletedByRetention(logger, "inactive", 3);

        SecurityLines(logs).ShouldBe([
            $"sec:sign_in_failed account={account} client=seqontrol-web provider=entra-seqontrol reason=provider_error silent=False",
            $"sec:lockout account={account} step=password",
            $"sec:refresh_reuse account={account} client=seqontrol-web",
            "sec:client_auth_failed client=- endpoint=Token",
            "sec:account_deleted_retention rule=inactive count=3",
        ]);
    }
}
