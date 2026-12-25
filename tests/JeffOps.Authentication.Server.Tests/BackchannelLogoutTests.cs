using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using JeffOps.Authentication.Application;
using JeffOps.Authentication.Application.Features.Sessions.EndSession;
using JeffOps.Authentication.Infrastructure.Server;
using JeffOps.Authentication.SharedKernel.Handlers;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;

namespace JeffOps.Authentication.Server.Tests;

/// <summary>Back-channel logout to clients when a session ends (OpenID Connect Back-Channel Logout 1.0).</summary>
public sealed class BackchannelLogoutTests
{
    private const string Bff = "JeffOps:TokenServer:Clients:0:BackchannelLogoutUri";
    private const string Service = "JeffOps:TokenServer:Clients:1:BackchannelLogoutUri";

    [Fact]
    public async Task Only_clients_holding_a_grant_of_the_account_are_told_with_a_short_lived_token()
    {
        var clients = new Clients();
        await using var host = await StartAsync(clients, new() { [Bff] = "https://a.test/logout", [Service] = "https://b.test/logout" });
        var account = await host.CreateAccountAsync();
        (await host.SignInAsync(account.Id)).Status.ShouldBe(HttpStatusCode.OK);

        await EndSessionAsync(host, account.Id);

        await WaitForAsync(() => !clients.Told.IsEmpty);
        clients.Told.ShouldBe(["a.test"], "the service client holds no grant of this account");
        var token = new JsonWebToken(clients.Tokens.Single());
        (token.ValidTo - token.IssuedAt).ShouldBeLessThanOrEqualTo(TimeSpan.FromSeconds(120));
    }

    [Fact]
    public async Task A_client_whose_tokens_have_all_expired_is_still_told()
    {
        var clients = new Clients();
        await using var host = await StartAsync(clients, new() { [Bff] = "https://a.test/logout" });
        var account = await host.CreateAccountAsync();
        (await host.SignInAsync(account.Id)).Status.ShouldBe(HttpStatusCode.OK);
        await using (var scope = host.Services.CreateAsyncScope())
        {
            var past = host.Time.GetUtcNow().UtcDateTime.AddMinutes(-1);
            await scope.ServiceProvider.GetRequiredService<JeffOps.Authentication.Infrastructure.Persistence.AuthenticationDbContext>()
                .Set<OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreToken>()
                .ExecuteUpdateAsync(setters => setters.SetProperty(token => token.ExpirationDate, past), TestContext.Current.CancellationToken);
        }

        await EndSessionAsync(host, account.Id);

        await WaitForAsync(() => !clients.Told.IsEmpty);
        clients.Told.ShouldBe(["a.test"], "the client may still keep a session of its own");
    }

    [Fact]
    public async Task A_hanging_client_doesn_t_hold_up_signing_out()
    {
        var clients = new Clients();
        await using var host = await StartAsync(clients, new() { ["JeffOps:TokenServer:BackchannelLogoutTimeout"] = "00:00:02", [Bff] = "https://hangs.test/logout" });
        var account = await host.CreateAccountAsync();
        (await host.SignInAsync(account.Id)).Status.ShouldBe(HttpStatusCode.OK);

        var elapsed = Stopwatch.StartNew();
        await EndSessionAsync(host, account.Id);
        elapsed.Stop();

        elapsed.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(6), "the hanging client is waited for only until the timeout");
    }

    [Fact]
    public async Task A_client_down_for_half_a_minute_is_told_once_it_is_back()
    {
        var clients = new Clients { Down = true };
        await using var host = await StartAsync(clients, new() { [Bff] = "https://a.test/logout" });
        var account = await host.CreateAccountAsync();
        (await host.SignInAsync(account.Id)).Status.ShouldBe(HttpStatusCode.OK);

        await EndSessionAsync(host, account.Id);
        await WaitForAsync(() => clients.Attempts >= 1);
        clients.Told.ShouldBeEmpty();
        clients.Attempts.ShouldBe(1);

        // Down for the first retries (5 and 10 s later), up again at 30 s.
        await AdvanceUntilAsync(host, TimeSpan.FromSeconds(5), () => clients.Attempts >= 2);
        await AdvanceUntilAsync(host, TimeSpan.FromSeconds(10), () => clients.Attempts >= 3);
        clients.Down = false;
        await AdvanceUntilAsync(host, TimeSpan.FromSeconds(20), () => !clients.Told.IsEmpty);

        clients.Told.ShouldBe(["a.test"]);
    }

    [Fact]
    public async Task A_refresh_token_used_again_after_the_leeway_tells_the_clients()
    {
        var clients = new Clients();
        await using var host = await StartAsync(clients, new() { [Bff] = "https://a.test/logout" });
        var account = await host.CreateAccountAsync();
        var tokens = await host.SignInAsync(account.Id);
        var refreshToken = tokens.Body.GetProperty("refresh_token").GetString()!;
        (await host.RefreshAsync(refreshToken)).Status.ShouldBe(HttpStatusCode.OK);
        clients.Told.ShouldBeEmpty();

        host.Time.Advance(TimeSpan.FromMinutes(1));
        (await host.RefreshAsync(refreshToken)).Error.ShouldBe("invalid_grant");

        await WaitForAsync(() => !clients.Told.IsEmpty);
        clients.Told.ShouldBe(["a.test"]);
        new JsonWebToken(clients.Tokens.Single()).TryGetPayloadValue<string>("sid", out var sid).ShouldBeTrue();
        sid.ShouldNotBeNullOrEmpty();
        await using var scope = host.Services.CreateAsyncScope();
        (await scope.ServiceProvider.GetRequiredService<JeffOps.Authentication.Application.Abstractions.IEndedSessions>().IsEndedAsync(sid, TestContext.Current.CancellationToken))
            .ShouldBeTrue("the server ended the session it told the clients about");
    }

    [Fact]
    public async Task A_refresh_token_used_again_after_the_session_ended_still_tells_the_clients()
    {
        var clients = new Clients();
        await using var host = await StartAsync(clients, new() { [Bff] = "https://a.test/logout" });
        var account = await host.CreateAccountAsync();
        var tokens = await host.SignInAsync(account.Id);
        var refreshToken = tokens.Body.GetProperty("refresh_token").GetString()!;
        var sid = new JsonWebToken(tokens.Body.GetProperty("id_token").GetString()!).GetClaim("sid").Value;
        (await host.RefreshAsync(refreshToken)).Status.ShouldBe(HttpStatusCode.OK);

        // The session ended already, but its notice was lost (a restart, retries used up): a reuse afterwards tells them.
        await using (var scope = host.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<JeffOps.Authentication.Application.Abstractions.IEndedSessions>()
                .EndAsync(sid, account.Id, host.Time.GetUtcNow(), TestContext.Current.CancellationToken);
        }

        host.Time.Advance(TimeSpan.FromMinutes(1));
        (await host.RefreshAsync(refreshToken)).Error.ShouldBe("invalid_grant");
        await WaitForAsync(() => !clients.Told.IsEmpty);
        clients.Told.ShouldBe(["a.test"]);
    }

    [Fact]
    public async Task Signing_out_finds_the_clients_in_one_query_and_doesn_t_wait_for_them()
    {
        var clients = new Clients();
        var logs = new MalformedRequestTests.LevelledLogs();
        await using var host = await TokenServerHost.StartAsync(new() { ["JeffOps:TokenServer:BackchannelLogoutTimeout"] = "00:00:05", [Bff] = "https://hangs.test/logout" }, configure: builder =>
        {
            builder.Services.AddHttpClient("JeffOps.BackchannelLogout").ConfigurePrimaryHttpMessageHandler(() => clients);
            builder.Logging.SetMinimumLevel(Microsoft.Extensions.Logging.LogLevel.Debug);
            builder.Services.AddSingleton<Microsoft.Extensions.Logging.ILoggerProvider>(logs);
        });
        var account = await host.CreateAccountAsync();
        var tokens = await host.SignInAsync(account.Id);
        for (var i = 0; i < 5; i++)
        {
            tokens = await host.RefreshAsync(tokens.RefreshToken!);
        }

        var before = Lookups(logs);
        var elapsed = Stopwatch.StartNew();
        await EndSessionAsync(host, account.Id);
        elapsed.Stop();

        elapsed.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(2), "the hanging client is told in the background");
        await WaitForAsync(() => clients.Attempts >= 1);
        (Lookups(logs) - before).ShouldBe(1, "one statement over tokens and authorizations, whatever the number of rows");
    }

    /// <summary>The statements that read the token and authorization tables by subject.</summary>
    private static int Lookups(MalformedRequestTests.LevelledLogs logs) =>
        logs.Messages.Count(message => message.StartsWith("Executed DbCommand", StringComparison.Ordinal)
            && message.Contains("OpenIddictAuthorizations", StringComparison.Ordinal)
            && message.Contains("OpenIddictTokens", StringComparison.Ordinal)
            && message.Contains("Subject", StringComparison.Ordinal));

    [Fact]
    public async Task A_graceful_stop_waits_for_the_logouts_in_flight_and_delivers_them()
    {
        var gate = new GatedClients();
        var logs = new RecordingLogs();
        await using var host = await StartAsync(gate, logs);
        var sender = host.Services.GetRequiredService<BackchannelLogoutSender>();

        sender.Enqueue([Client("a")], "subject", "sid-1");
        await WaitForAsync(() => gate.Attempts == 1);
        var stop = sender.StopAsync(CancellationToken.None);
        await Task.Delay(100, TestContext.Current.CancellationToken);
        stop.IsCompleted.ShouldBeFalse("stopping waits for the send in flight");

        gate.Open();
        await stop.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        gate.Told.ShouldBe(["a.test"]);
        logs.Messages.ShouldNotContain(message => message.Contains("dropped", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_logout_still_running_when_shutdown_time_is_up_is_cancelled_and_logged()
    {
        var gate = new GatedClients();
        var logs = new RecordingLogs();
        await using var host = await StartAsync(gate, logs);
        var sender = host.Services.GetRequiredService<BackchannelLogoutSender>();

        sender.Enqueue([Client("a")], "subject", "sid-1");
        await WaitForAsync(() => gate.Attempts == 1);
        using var shutdown = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        await sender.StopAsync(shutdown.Token).WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        await WaitForAsync(() => logs.Messages.Contains("Back-channel logout to client a dropped: the service is shutting down."));
        gate.Told.ShouldBeEmpty();
    }

    [Fact]
    public async Task A_logout_enqueued_after_stop_is_dropped_and_logged_with_its_client_id_only()
    {
        var gate = new GatedClients();
        var logs = new RecordingLogs();
        await using var host = await StartAsync(gate, logs);
        var sender = host.Services.GetRequiredService<BackchannelLogoutSender>();
        await sender.StopAsync(CancellationToken.None);

        sender.Enqueue([Client("a"), Client("b")], "subject-must-not-be-logged", "sid-must-not-be-logged");

        var dropped = logs.Messages.Where(message => message.Contains("dropped", StringComparison.Ordinal)).ToList();
        dropped.ShouldBe(["Back-channel logout to client a dropped: the service is shutting down.", "Back-channel logout to client b dropped: the service is shutting down."], ignoreOrder: true);
        logs.Messages.ShouldNotContain(message => message.Contains("must-not-be-logged", StringComparison.Ordinal));
        gate.Attempts.ShouldBe(0);
    }

    [Fact]
    public async Task At_most_32_logouts_are_sent_at_once_and_a_full_sender_says_so()
    {
        var gate = new GatedClients();
        var logs = new RecordingLogs();
        await using var host = await StartAsync(gate, logs);
        var sender = host.Services.GetRequiredService<BackchannelLogoutSender>();
        var clients = Enumerable.Range(0, BackchannelLogoutSender.MaxConcurrentFirstAttempts + 3).Select(i => Client($"c{i}")).ToList();

        sender.Enqueue(clients, "subject", "sid-1");
        await WaitForAsync(() => gate.Attempts == BackchannelLogoutSender.MaxConcurrentFirstAttempts);
        await Task.Delay(100, TestContext.Current.CancellationToken);
        gate.Attempts.ShouldBe(BackchannelLogoutSender.MaxConcurrentFirstAttempts, "the others wait for a free slot");
        logs.Messages.ShouldContain("32 back-channel logouts are being sent at once; more wait for a free slot.");

        gate.Open();
        await WaitForAsync(() => gate.Told.Count == clients.Count);
    }

    [Fact]
    public async Task A_caller_that_goes_away_while_every_slot_is_busy_still_gets_its_logout_delivered_by_a_retry()
    {
        var gate = new GatedClients();
        var logs = new RecordingLogs();
        await using var host = await StartAsync(gate, logs);
        var sender = host.Services.GetRequiredService<BackchannelLogoutSender>();
        var busy = Enumerable.Range(0, BackchannelLogoutSender.MaxConcurrentFirstAttempts).Select(i => Client($"c{i}")).ToList();
        sender.Enqueue(busy, "subject", "sid-1");
        await WaitForAsync(() => gate.Attempts == BackchannelLogoutSender.MaxConcurrentFirstAttempts);

        // A synchronous send (disable, delete, revoke) waits for a slot; its request is cancelled meanwhile.
        using var caller = new CancellationTokenSource();
        var send = sender.SendAsync([Client("late")], "subject", sessionId: null, caller.Token);
        await Task.Delay(100, TestContext.Current.CancellationToken);
        send.IsCompleted.ShouldBeFalse("it waits for a free slot");
        await caller.CancelAsync();
        await Should.NotThrowAsync(() => send.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
        gate.Attempts.ShouldBe(BackchannelLogoutSender.MaxConcurrentFirstAttempts, "not sent yet: a retry is scheduled");

        gate.Open();
        await WaitForAsync(() => gate.Told.Count == busy.Count);
        await AdvanceUntilAsync(host, BackchannelLogoutSender.Retries[0], () => gate.Told.Contains("late.test"));
        gate.Told.ShouldContain("late.test");
    }

    private static ClientDefinition Client(string id) => new() { ClientId = id, BackchannelLogoutUri = new Uri($"https://{id}.test/logout") };

    private static Task<TokenServerHost> StartAsync(GatedClients clients, RecordingLogs logs) =>
        TokenServerHost.StartAsync(configure: builder =>
        {
            builder.Services.AddHttpClient("JeffOps.BackchannelLogout").ConfigurePrimaryHttpMessageHandler(() => clients);
            builder.Services.AddSingleton<Microsoft.Extensions.Logging.ILoggerProvider>(logs);
        });

    /// <summary>Clients that answer only once the gate is opened.</summary>
    private sealed class GatedClients : HttpMessageHandler
    {
        private readonly TaskCompletionSource _open = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _attempts;

        public ConcurrentBag<string> Told { get; } = [];

        public int Attempts => Volatile.Read(ref _attempts);

        public void Open() => _open.TrySetResult();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _attempts);
            await _open.Task.WaitAsync(cancellationToken);
            Told.Add(request.RequestUri!.Host);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    /// <summary>Waits (real time, at most 5 s) for a background logout.</summary>
    private static async Task WaitForAsync(Func<bool> done)
    {
        var waited = Stopwatch.StartNew();
        while (!done() && waited.Elapsed < TimeSpan.FromSeconds(5))
        {
            await Task.Delay(20, TestContext.Current.CancellationToken);
        }

        done().ShouldBeTrue("the background logout didn't happen");
    }

    [Fact]
    public void Reuse_notices_go_out_once_a_minute_per_session_and_never_stay_silent_when_full()
    {
        var time = new Microsoft.Extensions.Time.Testing.FakeTimeProvider(DateTimeOffset.UtcNow);
        var notices = new JeffOps.Authentication.Infrastructure.Server.ReuseNotices(time);

        notices.TryClaim("s1").ShouldBeTrue();
        notices.TryClaim("s1").ShouldBeFalse("within the minute");
        notices.TryClaim("s2").ShouldBeTrue("another session");
        time.Advance(TimeSpan.FromMinutes(1));
        notices.TryClaim("s1").ShouldBeTrue("a minute later");

        for (var i = 0; i < JeffOps.Authentication.Infrastructure.Server.ReuseNotices.MaxSessions; i++)
        {
            notices.TryClaim($"f{i}");
        }

        notices.TryClaim("s1").ShouldBeFalse("s1 is still recent");
        notices.TryClaim("new").ShouldBeTrue("full: sent rather than suppressed");
    }

    private static Task<TokenServerHost> StartAsync(Clients clients, Dictionary<string, string?> settings) =>
        TokenServerHost.StartAsync(settings, configure: builder => builder.Services.AddHttpClient("JeffOps.BackchannelLogout").ConfigurePrimaryHttpMessageHandler(() => clients));

    private static async Task EndSessionAsync(TokenServerHost host, Guid accountId)
    {
        await using var scope = host.Services.CreateAsyncScope();
        (await scope.ServiceProvider.GetRequiredService<ICommandHandler<EndSessionCommand>>()
            .HandleAsync(new EndSessionCommand(accountId, "session-1"), TestContext.Current.CancellationToken)).IsSuccess.ShouldBeTrue();
    }

    /// <summary>
    /// Moves the server's clock on, then waits (real time, at most 5 s) for the retry it started, moving the clock a second
    /// further each time in case the retry was scheduled just after the clock moved.
    /// </summary>
    private static async Task AdvanceUntilAsync(TokenServerHost host, TimeSpan by, Func<bool> done)
    {
        host.Time.Advance(by);
        var waited = Stopwatch.StartNew();
        while (!done() && waited.Elapsed < TimeSpan.FromSeconds(5))
        {
            await Task.Delay(50, TestContext.Current.CancellationToken);
            if (!done())
            {
                host.Time.Advance(TimeSpan.FromSeconds(1));
            }
        }

        done().ShouldBeTrue($"nothing happened {by} later");
    }

    /// <summary>Clients that answer after a moment; hangs.test never answers; while down, every client answers 503.</summary>
    private sealed class Clients : HttpMessageHandler
    {
        private int _attempts;

        public ConcurrentBag<string> Told { get; } = [];

        public ConcurrentBag<string> Tokens { get; } = [];

        public bool Down { get; set; }

        public int Attempts => Volatile.Read(ref _attempts);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _attempts);
            var host = request.RequestUri!.Host;
            await Task.Delay(host == "hangs.test" ? Timeout.InfiniteTimeSpan : TimeSpan.FromMilliseconds(20), cancellationToken);
            if (Down)
            {
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            }

            var form = await request.Content!.ReadAsStringAsync(cancellationToken);
            Tokens.Add(Uri.UnescapeDataString(form["logout_token=".Length..]));
            Told.Add(host);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }
}
