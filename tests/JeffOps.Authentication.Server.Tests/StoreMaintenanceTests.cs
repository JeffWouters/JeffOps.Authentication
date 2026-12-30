using System.Net;
using JeffOps.Authentication.Infrastructure.Persistence;
using JeffOps.Authentication.Infrastructure.Server;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenIddict.EntityFrameworkCore.Models;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace JeffOps.Authentication.Server.Tests;

public sealed class StoreMaintenanceTests
{
    [Fact]
    public async Task Of_instances_asking_together_exactly_one_runs_a_pass_and_none_again_within_the_interval()
    {
        await using var server = await StartWithoutBackgroundMaintenanceAsync();
        var instances = Enumerable.Range(0, 6).Select(_ => ActivatorUtilities.CreateInstance<StoreMaintenance>(server.Services)).ToList();
        var interval = StoreMaintenance.SweepInterval;
        var ct = TestContext.Current.CancellationToken;

        async Task<int> ClaimsAsync() => (await Task.WhenAll(instances.Select(instance => Task.Run(() => instance.RunLeasedAsync("test-pass", interval, _ => Task.FromResult(true), ct), ct)))).Count(ran => ran);

        (await ClaimsAsync()).ShouldBe(1, "the first pass ever: one instance inserts the lease");
        server.Time.Advance(interval / 2);
        (await ClaimsAsync()).ShouldBe(0, "it ran within the interval");
        server.Time.Advance(interval / 2);
        (await ClaimsAsync()).ShouldBe(1, "due again: one instance");
        (await ClaimsAsync()).ShouldBe(0);
    }

    [Fact]
    public async Task A_wake_up_runs_the_sweep_and_the_prune_only_on_the_instance_that_claims_them()
    {
        await using var server = await StartWithoutBackgroundMaintenanceAsync();
        var ct = TestContext.Current.CancellationToken;
        var first = ActivatorUtilities.CreateInstance<StoreMaintenance>(server.Services);
        var second = ActivatorUtilities.CreateInstance<StoreMaintenance>(server.Services);
        await first.RunOnceAsync(ct);
        await AddExpiredReplayEntryAsync(server);

        await second.RunOnceAsync(ct);
        (await ReplayEntriesAsync(server)).ShouldBe(1, "the other instance swept moments ago: this one skips");

        server.Time.Advance(StoreMaintenance.SweepInterval);
        await second.RunOnceAsync(ct);
        (await ReplayEntriesAsync(server)).ShouldBe(0, "due again: this instance claims and sweeps");

        await using var scope = server.Services.CreateAsyncScope();
        (await scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>().MaintenanceLeases.Select(lease => lease.Name).ToListAsync(ct))
            .ShouldBe([StoreMaintenance.SweepLease, StoreMaintenance.PruneLease], ignoreOrder: true);
    }

    [Fact]
    public async Task A_failed_pass_hands_its_lease_back_so_the_next_wake_up_runs_it_again()
    {
        await using var server = await StartWithoutBackgroundMaintenanceAsync();
        var ct = TestContext.Current.CancellationToken;
        var first = ActivatorUtilities.CreateInstance<StoreMaintenance>(server.Services);
        var second = ActivatorUtilities.CreateInstance<StoreMaintenance>(server.Services);
        var interval = TimeSpan.FromHours(1);

        (await first.RunLeasedAsync("test-pass", interval, _ => Task.FromResult(false), ct)).ShouldBeTrue();

        (await second.RunLeasedAsync("test-pass", interval, _ => Task.FromResult(true), ct)).ShouldBeTrue("the failed pass released the lease");
        (await first.RunLeasedAsync("test-pass", interval, _ => Task.FromResult(true), ct)).ShouldBeFalse("this one succeeded: not due again yet");
    }

    [Fact]
    public async Task A_running_pass_holds_its_lease_until_its_deadline_and_is_stopped_there()
    {
        await using var server = await StartWithoutBackgroundMaintenanceAsync();
        var ct = TestContext.Current.CancellationToken;
        var first = ActivatorUtilities.CreateInstance<StoreMaintenance>(server.Services);
        var second = ActivatorUtilities.CreateInstance<StoreMaintenance>(server.Services);
        var interval = TimeSpan.FromHours(1);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        // A pass that runs until it is cancelled.
        var running = first.RunLeasedAsync("test-pass", interval, async token =>
        {
            entered.SetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return true;
        }, ct);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

        server.Time.Advance(interval * 0.95);
        (await second.RunLeasedAsync("test-pass", interval, _ => Task.FromResult(true), ct)).ShouldBeFalse("still held: the passes never overlap");
        running.IsCompleted.ShouldBeFalse();

        server.Time.Advance(interval * 0.1);
        (await running.WaitAsync(TimeSpan.FromSeconds(5), ct)).ShouldBeTrue("stopped at its deadline");
        (await second.RunLeasedAsync("test-pass", interval, _ => Task.FromResult(true), ct)).ShouldBeTrue("the stopped pass released the lease");
    }

    private static async Task AddExpiredReplayEntryAsync(TokenServerHost server)
    {
        await using var scope = server.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
        db.ReplayEntries.Add(new ReplayEntry("lease-test", server.Time.GetUtcNow().AddSeconds(-1).ToUnixTimeMilliseconds()));
        await db.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// A server without its own background <see cref="StoreMaintenance"/>, for tests that drive their own instances: the hosted one
    /// waits on the same fake clock, so advancing it would wake a third instance that races the test's for the lease.
    /// </summary>
    private static Task<TokenServerHost> StartWithoutBackgroundMaintenanceAsync() =>
        TokenServerHost.StartAsync(configure: builder =>
            builder.Services.Remove(builder.Services.Single(service => service.ImplementationType == typeof(StoreMaintenance))));

    private static async Task<int> ReplayEntriesAsync(TokenServerHost server)
    {
        await using var scope = server.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>().ReplayEntries
            .CountAsync(entry => entry.Key == "lease-test", TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Spent_tokens_are_pruned_once_older_than_the_retention()
    {
        await using var server = await TokenServerHost.StartAsync();
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id);
        (await server.RefreshAsync(tokens.RefreshToken!)).Status.ShouldBe(HttpStatusCode.OK);
        var maintenance = Maintenance(server);

        await maintenance.PruneAsync(TestContext.Current.CancellationToken);
        (await RedeemedAsync(server)).ShouldBeGreaterThan(0, "the code and the first refresh token are redeemed, and recent");

        server.Time.Advance(TimeSpan.FromDays(15));
        await maintenance.PruneAsync(TestContext.Current.CancellationToken);
        (await RedeemedAsync(server)).ShouldBe(0);
    }

    [Fact]
    public async Task A_redeemed_refresh_token_is_kept_while_it_could_still_be_presented()
    {
        // A retention shorter than the session is raised to it: reuse of a refresh token is still recognised.
        await using var server = await TokenServerHost.StartAsync(new() { ["JeffOps:TokenServer:PruneAfter"] = "00:01:00" });
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id);
        (await server.RefreshAsync(tokens.RefreshToken!)).Status.ShouldBe(HttpStatusCode.OK);

        server.Time.Advance(TimeSpan.FromHours(2));
        await Maintenance(server).PruneAsync(TestContext.Current.CancellationToken);

        (await RedeemedAsync(server)).ShouldBeGreaterThan(0);
        (await server.RefreshAsync(tokens.RefreshToken!)).Error.ShouldBe("invalid_grant");
    }

    [Fact]
    public async Task Expired_replay_entries_and_old_sessions_are_deleted_in_batches_and_live_ones_kept()
    {
        await using var server = await TokenServerHost.StartAsync();
        var ct = TestContext.Current.CancellationToken;
        var now = server.Time.GetUtcNow();
        var past = now.AddMinutes(-1).ToUnixTimeMilliseconds();
        var future = now.AddMinutes(5).ToUnixTimeMilliseconds();
        var longAgo = (now - TimeSpan.FromHours(9)).ToUnixTimeMilliseconds(); // the session lifetime is 8 hours
        await using (var scope = server.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
            db.ReplayEntries.AddRange(Enumerable.Range(0, 12_001).Select(index => new ReplayEntry($"expired-{index}", past)));
            db.ReplayEntries.Add(new ReplayEntry("live", future));
            db.ExternalSessions.Add(new ExternalSessionEntry("expired-session", "provider", null, Guid.NewGuid(), past));
            db.ExternalSessions.Add(new ExternalSessionEntry("live-session", "provider", null, Guid.NewGuid(), future));
            db.EndedSessions.Add(new EndedSession("ended-long-ago", Guid.NewGuid(), longAgo));
            db.EndedSessions.Add(new EndedSession("ended-recently", Guid.NewGuid(), past));
            db.ProviderSessions.Add(new ProviderSessionEntry("expired-provider-session", "provider", Guid.NewGuid(), "token", past, past));
            db.ProviderSessions.Add(new ProviderSessionEntry("ended-recently", "provider", Guid.NewGuid(), "token", past, future));
            db.ProviderSessions.Add(new ProviderSessionEntry("live-provider-session", "provider", Guid.NewGuid(), "token", past, future));
            await db.SaveChangesAsync(ct);
        }

        await Maintenance(server).SweepAsync(ct);

        await using (var scope = server.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
            (await db.ReplayEntries.Select(entry => entry.Key).ToListAsync(ct)).ShouldBe(["live"], "more than two batches of expired entries");
            (await db.ExternalSessions.Select(entry => entry.SessionId).ToListAsync(ct)).ShouldBe(["live-session"]);
            (await db.EndedSessions.Select(entry => entry.SessionId).ToListAsync(ct)).ShouldBe(["ended-recently"], "its tokens could still be refreshed");
            (await db.ProviderSessions.Select(entry => entry.SessionId).ToListAsync(ct)).ShouldBe(["live-provider-session"], "expired or ended: the provider's token goes");
        }
    }

    [Fact]
    public async Task Ended_sessions_and_spent_refresh_tokens_are_kept_as_long_as_any_client_s_session_lasts()
    {
        // One client's sessions last 24 hours: an ended session must still count, and a spent refresh token still be
        // recognised, after the server's own 8.
        await using var server = await TokenServerHost.StartAsync(new()
        {
            ["JeffOps:TokenServer:PruneAfter"] = "00:01:00",
            ["JeffOps:TokenServer:Clients:0:SessionLifetime"] = "1.00:00:00",
        });
        var ct = TestContext.Current.CancellationToken;
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id);
        (await server.RefreshAsync(tokens.RefreshToken!)).Status.ShouldBe(HttpStatusCode.OK);
        var endedAt = (server.Time.GetUtcNow() - TimeSpan.FromHours(9)).ToUnixTimeMilliseconds();
        await using (var scope = server.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
            db.EndedSessions.Add(new EndedSession("ended-nine-hours-ago", Guid.NewGuid(), endedAt));
            await db.SaveChangesAsync(ct);
        }

        server.Time.Advance(TimeSpan.FromHours(9));
        await Maintenance(server).SweepAsync(ct);
        await Maintenance(server).PruneAsync(ct);

        await using (var scope = server.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
            (await db.EndedSessions.Select(entry => entry.SessionId).ToListAsync(ct)).ShouldContain("ended-nine-hours-ago");
        }

        (await RedeemedAsync(server)).ShouldBeGreaterThan(0);
    }

    private static StoreMaintenance Maintenance(TokenServerHost server) =>
        server.Services.GetServices<IHostedService>().OfType<StoreMaintenance>().Single();

    private static async Task<int> RedeemedAsync(TokenServerHost server)
    {
        await using var scope = server.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>().Set<OpenIddictEntityFrameworkCoreToken>()
            .CountAsync(token => token.Status == Statuses.Redeemed, TestContext.Current.CancellationToken);
    }
}
