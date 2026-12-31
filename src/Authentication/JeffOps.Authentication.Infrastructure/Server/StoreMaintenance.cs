using System.Security.Cryptography;
using JeffOps.Authentication.Application;
using JeffOps.Authentication.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace JeffOps.Authentication.Infrastructure.Server;

/// <summary>
/// Keeps the token store from growing without bound, off the request path. Every five minutes it deletes expired replay entries,
/// expired external sessions, ended sessions older than <see cref="TokenServerOptions.LongestSessionLifetime"/>, and short-lived
/// tokens (pushed requests, device and user codes, sign-in state, authorization codes) expired longer than
/// <see cref="TokenServerOptions.ShortLivedRetention"/> ago, in batches.
/// Every <see cref="TokenServerOptions.PruneInterval"/> it also removes tokens and authorizations that can no longer be
/// used (expired, redeemed, revoked, or of an ended authorization) once they are older than
/// <see cref="TokenServerOptions.PruneAfter"/>. Valid tokens are never removed. Every instance wakes for it, at a random
/// moment and with a random wait added each time, but each pass runs on one instance only: the first to claim its lease
/// (<see cref="MaintenanceLease"/>) for the interval; the others skip it (PERF-AUTHN-5, PERF-AUTHN-11). A pass holds its lease
/// until a deadline and stops there; a failed pass hands it back, so the next wake-up retries (review L5).
/// </summary>
internal sealed partial class StoreMaintenance(
    IServiceScopeFactory scopes,
    IOptions<TokenServerOptions> options,
    TimeProvider time,
    ILogger<StoreMaintenance> logger) : BackgroundService
{
    internal static readonly TimeSpan SweepInterval = TimeSpan.FromMinutes(5);

    /// <summary>The most added to each wait, so instances don't wake together.</summary>
    private static readonly TimeSpan Jitter = TimeSpan.FromSeconds(30);

    internal const string SweepLease = "store-sweep";
    internal const string PruneLease = "store-prune";
    private const int BatchSize = 5_000;

    /// <summary>
    /// The token types swept on <see cref="TokenServerOptions.ShortLivedRetention"/>: pushed requests, device and user codes,
    /// the OpenIddict client's state tokens (a sign-in at an upstream provider), and authorization codes (single-use, minutes).
    /// Refresh and access tokens stay on <see cref="TokenServerOptions.PruneAfter"/>: reuse detection needs spent refresh tokens.
    /// </summary>
    private static readonly string[] ShortLivedTypes =
    [
        TokenTypeIdentifiers.Private.RequestToken,
        TokenTypeIdentifiers.Private.DeviceCode,
        TokenTypeIdentifiers.Private.UserCode,
        TokenTypeIdentifiers.Private.StateToken,
        TokenTypeIdentifiers.Private.AuthorizationCode,
    ];

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromMilliseconds(RandomNumberGenerator.GetInt32((int)SweepInterval.TotalMilliseconds + 1)), time, stoppingToken).ConfigureAwait(false);

        var interval = options.Value.PruneInterval;

        // One delay at a time (not a periodic timer): after a long pause, such as a suspended host, one pass catches up.
        while (!stoppingToken.IsCancellationRequested)
        {
            await RunOnceAsync(stoppingToken).ConfigureAwait(false);
            await Task.Delay(SweepInterval + TimeSpan.FromMilliseconds(RandomNumberGenerator.GetInt32((int)Jitter.TotalMilliseconds + 1)), time, stoppingToken).ConfigureAwait(false);
        }
    }

    /// <summary>One wake-up: the sweep, and the prune when it is due, each only if this instance claims its lease.</summary>
    internal async Task RunOnceAsync(CancellationToken cancellationToken)
    {
        await RunLeasedAsync(SweepLease, SweepInterval, SweepAsync, cancellationToken).ConfigureAwait(false);

        var interval = options.Value.PruneInterval;
        if (interval > TimeSpan.Zero)
        {
            await RunLeasedAsync(PruneLease, interval, PruneAsync, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Runs <paramref name="pass"/> if this instance claims lease <paramref name="name"/> (review L5). The claim holds the lease
    /// until a deadline one <paramref name="interval"/> ahead, and the pass is cancelled at that deadline, so a long pass never
    /// overlaps the next one on another instance. A pass that succeeded sets the lease to its start: the next is due nine tenths
    /// of an interval later. One that failed, ran out of time or was stopped releases it: the next wake-up on any instance runs
    /// it again. Returns whether this instance ran it.
    /// </summary>
    internal async Task<bool> RunLeasedAsync(string name, TimeSpan interval, Func<CancellationToken, Task<bool>> pass, CancellationToken cancellationToken)
    {
        var started = time.GetUtcNow().ToUnixTimeMilliseconds();
        var heldUntil = started + (long)interval.TotalMilliseconds;
        if (!await TryClaimAsync(name, interval, heldUntil, cancellationToken).ConfigureAwait(false))
        {
            return false;
        }

        var succeeded = false;
        try
        {
            using var deadline = new CancellationTokenSource(interval, time);
            using var both = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
            try
            {
                succeeded = await pass(both.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                LogOutOfTime(logger, name, interval);
            }
        }
        finally
        {
            // Not with the caller's token: a stopping instance still hands the lease back.
            var value = succeeded ? started : started - (long)interval.TotalMilliseconds;
            await SetLeaseAsync(name, heldUntil, value).ConfigureAwait(false);
        }

        return true;
    }

    /// <summary>
    /// Claims the lease <paramref name="name"/>, holding it until <paramref name="heldUntil"/>, when nobody ran it within (nine
    /// tenths of) <paramref name="interval"/> and nobody holds it: one conditional update, so of instances asking together
    /// exactly one gets it. A failure to ask counts as not claimed; the next wake-up asks again.
    /// </summary>
    internal async Task<bool> TryClaimAsync(string name, TimeSpan interval, long heldUntil, CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow().ToUnixTimeMilliseconds();
        var due = now - (long)(interval.TotalMilliseconds * 0.9);
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
            if (await db.MaintenanceLeases.Where(lease => lease.Name == name && lease.RanAtUnixMs <= due)
                .ExecuteUpdateAsync(setters => setters.SetProperty(lease => lease.RanAtUnixMs, heldUntil), cancellationToken).ConfigureAwait(false) == 1)
            {
                return true;
            }

            if (await db.MaintenanceLeases.AnyAsync(lease => lease.Name == name, cancellationToken).ConfigureAwait(false))
            {
                return false;
            }

            // The first pass ever: whoever inserts the row runs it.
            db.MaintenanceLeases.Add(new MaintenanceLease(name, heldUntil));
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // Not claimed (another instance inserted first, or the database is away): the next wake-up asks again.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            LogClaimFailed(logger, exception, name);
            return false;
        }
    }

    /// <summary>Moves the lease this instance holds (still <paramref name="heldUntil"/>, so nobody else's claim is undone).</summary>
    private async Task SetLeaseAsync(string name, long heldUntil, long value)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
            await db.MaintenanceLeases.Where(lease => lease.Name == name && lease.RanAtUnixMs == heldUntil)
                .ExecuteUpdateAsync(setters => setters.SetProperty(lease => lease.RanAtUnixMs, value), CancellationToken.None).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // The lease then runs out at its deadline instead.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            LogClaimFailed(logger, exception, name);
        }
    }

    /// <summary>
    /// Deletes the short-lived entries nothing reads any more: expired replay entries (an expired one is taken over anyway)
    /// and external sessions (ignored once expired), ended sessions whose tokens can no longer be refreshed, and providers'
    /// refresh tokens of sessions that expired or ended.
    /// </summary>
    internal async Task<bool> SweepAsync(CancellationToken cancellationToken)
    {
        var now = time.GetUtcNow();
        var nowMs = now.ToUnixTimeMilliseconds();
        var endedBefore = (now - options.Value.LongestSessionLifetime).ToUnixTimeMilliseconds();
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
            var replay = await DeleteAsync(db.ReplayEntries.Where(entry => entry.ExpiresAtUnixMs <= nowMs).OrderBy(entry => entry.Key), cancellationToken).ConfigureAwait(false);
            var returnTargets = await DeleteAsync(db.ReturnTargets.Where(entry => entry.ExpiresAtUnixMs <= nowMs).OrderBy(entry => entry.Id), cancellationToken).ConfigureAwait(false);
            var external = await DeleteAsync(db.ExternalSessions.Where(entry => entry.ExpiresAtUnixMs <= nowMs).OrderBy(entry => entry.SessionId), cancellationToken).ConfigureAwait(false);
            var ended = await DeleteAsync(db.EndedSessions.Where(session => session.EndedAtUnixMs < endedBefore).OrderBy(session => session.SessionId), cancellationToken).ConfigureAwait(false);

            // Providers' refresh tokens: kept no longer than the session here, nor once it ended.
            var provider = await DeleteAsync(
                db.ProviderSessions.Where(entry => entry.ExpiresAtUnixMs <= nowMs || db.EndedSessions.Any(session => session.SessionId == entry.SessionId))
                    .OrderBy(entry => entry.SessionId),
                cancellationToken).ConfigureAwait(false);

            // What anyone can make the store write (pushed requests, device and user codes, upstream sign-in state) and
            // authorization codes: gone shortly after they expire, not after PruneAfter (D32). Nothing reads them then.
            var expiredBefore = (now - options.Value.ShortLivedRetention).UtcDateTime;
            var shortLived = await DeleteAsync(
                db.Set<OpenIddictEntityFrameworkCoreToken>().Where(token => token.Type != null && ShortLivedTypes.Contains(token.Type)
                    && token.ExpirationDate != null && token.ExpirationDate < expiredBefore).OrderBy(token => token.Id),
                cancellationToken).ConfigureAwait(false);
            if (replay + returnTargets + external + ended + provider + shortLived > 0)
            {
                LogSwept(logger, replay, returnTargets, external, ended, provider, shortLived);
            }

            return true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // A failed pass is logged and retried at the next pass.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            LogSweepFailed(logger, exception);
            return false;
        }
    }

    /// <summary>Deletes in batches, so no single statement holds locks on a large part of a table; ordered, so each batch is defined.</summary>
    private static async Task<int> DeleteAsync<TEntry>(IOrderedQueryable<TEntry> expired, CancellationToken cancellationToken)
    {
        var total = 0;
        int deleted;
        do
        {
            deleted = await expired.Take(BatchSize).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            total += deleted;
        }
        while (deleted == BatchSize);

        return total;
    }

    /// <summary>One pass. A failed pass is logged and tried again at the next interval.</summary>
    internal async Task<bool> PruneAsync(CancellationToken cancellationToken)
    {
        var settings = options.Value;

        // A redeemed refresh token is kept while it could still be presented (refresh tokens live as long as the session),
        // so presenting it again is still recognised as reuse and revokes the chain.
        var retention = settings.PruneAfter > settings.LongestSessionLifetime ? settings.PruneAfter : settings.LongestSessionLifetime;
        var threshold = time.GetUtcNow() - retention;
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var tokens = await scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>().PruneAsync(threshold, cancellationToken).ConfigureAwait(false);
            var authorizations = await scope.ServiceProvider.GetRequiredService<IOpenIddictAuthorizationManager>().PruneAsync(threshold, cancellationToken).ConfigureAwait(false);
            if (tokens + authorizations > 0)
            {
                LogPruned(logger, tokens, authorizations, threshold);
            }

            return true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // A failed pass is logged and retried at the next interval.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            LogFailed(logger, exception);
            return false;
        }
    }

    [LoggerMessage(EventId = 8801, Level = LogLevel.Information, Message = "Pruned {Tokens} tokens and {Authorizations} authorizations no longer usable since before {Threshold:o}.")]
    private static partial void LogPruned(ILogger logger, long tokens, long authorizations, DateTimeOffset threshold);

    [LoggerMessage(EventId = 8802, Level = LogLevel.Error, Message = "Pruning the token store failed; retrying at the next interval.")]
    private static partial void LogFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 8803, Level = LogLevel.Debug, Message = "Deleted {Replay} expired replay entries, {ReturnTargets} expired return targets, {External} expired external sessions, {Ended} old ended sessions, {Provider} provider sessions and {ShortLived} expired short-lived tokens.")]
    private static partial void LogSwept(ILogger logger, int replay, int returnTargets, int external, int ended, int provider, int shortLived);

    [LoggerMessage(EventId = 8804, Level = LogLevel.Error, Message = "Deleting expired replay entries and sessions failed; retrying at the next pass.")]
    private static partial void LogSweepFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 8810, Level = LogLevel.Warning, Message = "Store maintenance pass {Lease} ran out of its {Interval} and was stopped; the next wake-up continues it.")]
    private static partial void LogOutOfTime(ILogger logger, string lease, TimeSpan interval);

    [LoggerMessage(EventId = 8809, Level = LogLevel.Debug, Message = "Claiming the store maintenance lease {Lease} failed; asking again at the next pass.")]
    private static partial void LogClaimFailed(ILogger logger, Exception exception, string lease);
}

/// <summary>When a store maintenance pass (<see cref="StoreMaintenance"/>) last ran, on any instance: the one that moves it runs the pass.</summary>
public sealed class MaintenanceLease
{
    /// <summary>A lease <paramref name="name"/> last run at <paramref name="ranAtUnixMs"/>.</summary>
    public MaintenanceLease(string name, long ranAtUnixMs)
    {
        Name = name;
        RanAtUnixMs = ranAtUnixMs;
    }

    private MaintenanceLease()
    {
    }

    /// <summary>The pass.</summary>
    public string Name { get; private set; } = string.Empty;

    /// <summary>When it last ran (Unix milliseconds); while a pass runs, the deadline until which it holds the lease.</summary>
    public long RanAtUnixMs { get; private set; }
}
