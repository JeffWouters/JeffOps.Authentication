using System.Collections.Concurrent;
using System.Net;
using System.Security.Claims;
using JeffOps.Authentication.Application;
using JeffOps.Authentication.Application.Abstractions;
using JeffOps.Authentication.Application.Sessions;
using JeffOps.Authentication.Abstractions.Claims;
using JeffOps.Authentication.Domain.Accounts;
using JeffOps.Authentication.SharedKernel.Domain;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;

namespace JeffOps.Authentication.Infrastructure.Server;

/// <summary>
/// When an operator disables an account, or its sessions are revoked (credentials changed, "sign out everywhere"), its
/// sessions end everywhere at once instead of at their next refresh: every token of the account is revoked here, and every
/// client with a back-channel logout URI that holds a grant of the account receives a signed <c>logout_token</c> (OpenID
/// Connect Back-Channel Logout 1.0) so it can drop its server-side sessions too. Clients without a grant of the account are
/// not told anything about it (AUTHN-10). A client that can't be reached is tried again for a few minutes
/// (<see cref="BackchannelLogoutSender"/>).
/// </summary>
internal sealed class BackchannelLogoutNotifier(
    IOpenIddictTokenManager tokens,
    Persistence.AuthenticationDbContext db,
    BackchannelLogoutSender sender,
    IOptions<TokenServerOptions> options,
    TimeProvider time)
    : IDomainEventHandler<AccountStatusChanged>, IDomainEventHandler<AccountSessionsRevoked>, IDomainEventHandler<AccountDeleted>, ISessionLogoutNotifier
{
    public const string HttpClientName = BackchannelLogoutSender.HttpClientName;

    public async Task HandleAsync(AccountStatusChanged domainEvent, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(domainEvent);
        if (!domainEvent.Disabled)
        {
            return;
        }

        await EndSessionsAsync(domainEvent.AccountId, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Signing out everywhere (a password change, a user's or operator's request) ends sessions the same way.</summary>
    public Task HandleAsync(AccountSessionsRevoked domainEvent, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(domainEvent);
        return EndSessionsAsync(domainEvent.AccountId, cancellationToken);
    }

    /// <summary>A deleted account's sessions end everywhere, like a disabled one's.</summary>
    public Task HandleAsync(AccountDeleted domainEvent, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(domainEvent);
        return EndSessionsAsync(domainEvent.AccountId, cancellationToken);
    }

    /// <summary>
    /// One session ended (the user signed out here, or a refresh token was used twice and its chain revoked): clients drop
    /// that session. Its refresh tokens are refused by the refresh grant; the account's other sessions continue. The clients
    /// are found here (one query); telling them happens in the background (PERF-AUTHN-V3): back-channel logout is best-effort,
    /// and a slow client must not hold the sign-out page. Failures are logged and retried as before.
    /// </summary>
    public async Task SessionEndedAsync(Guid accountId, string sessionId, CancellationToken cancellationToken)
    {
        var subject = accountId.ToString();
        var clients = await ClientsHoldingGrantsAsync(subject, cancellationToken).ConfigureAwait(false);
        sender.Enqueue(clients, subject, sessionId);
    }

    private async Task EndSessionsAsync(Guid accountId, CancellationToken cancellationToken)
    {
        var subject = accountId.ToString();

        // Who held a grant is read before the grants are revoked; the revoked entries stay until pruned, but reading first
        // doesn't depend on that.
        var clients = await ClientsHoldingGrantsAsync(subject, cancellationToken).ConfigureAwait(false);
        await tokens.RevokeBySubjectAsync(subject, cancellationToken).ConfigureAwait(false);
        await sender.SendAsync(clients, subject, sessionId: null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The clients with a back-channel logout URI that held a grant of <paramref name="subject"/> within the longest session
    /// lifetime: an authorization or a token created since then, whatever its state. A client whose tokens have all expired may
    /// still keep a session of its own, so it is told too (AUTHN-10). Authorizations and tokens are pruned only after that
    /// lifetime (<see cref="StoreMaintenance"/>), so none is missed.
    /// </summary>
    private async Task<IReadOnlyList<ClientDefinition>> ClientsHoldingGrantsAsync(string subject, CancellationToken cancellationToken)
    {
        var withHook = options.Value.Clients.Where(client => client.BackchannelLogoutUri is not null).ToList();
        if (withHook.Count == 0)
        {
            return [];
        }

        // One statement, only the distinct client ids, nothing tracked (PERF-AUTHN-V3); the indexes on Subject serve it.
        var now = time.GetUtcNow().UtcDateTime;
        var since = (time.GetUtcNow() - options.Value.LongestSessionLifetime).UtcDateTime;
        var fromAuthorizations = db.Set<OpenIddictEntityFrameworkCoreAuthorization>()
            .Where(authorization => authorization.Subject == subject && authorization.Application != null
                && (authorization.CreationDate == null || authorization.CreationDate >= since))
            .Select(authorization => authorization.Application!.ClientId);

        // Tokens without an authorization (a token exchange, for one) count the same way.
        var fromTokens = db.Set<OpenIddictEntityFrameworkCoreToken>()
            .Where(token => token.Subject == subject && token.Application != null
                && (token.CreationDate == null || token.CreationDate >= since || token.ExpirationDate == null || token.ExpirationDate > now))
            .Select(token => token.Application!.ClientId);
        var clientIds = (await fromAuthorizations.Union(fromTokens).ToListAsync(cancellationToken).ConfigureAwait(false))
            .OfType<string>().ToHashSet(StringComparer.Ordinal);

        return [.. withHook.Where(client => clientIds.Contains(client.ClientId))];
    }
}

/// <summary>
/// Sends back-channel logouts: each client at once, for at most <see cref="TokenServerOptions.BackchannelLogoutTimeout"/>,
/// then, while it can't be reached or answers 5xx, 408 or 429, again after 5, 10, 20, 30, 60 and 60 seconds (about three
/// minutes), independent of the request that ended the session. Every attempt carries a new logout token that expires two
/// minutes after it was made. Kept in memory: a restart drops the attempts still waiting (the tokens are revoked regardless).
/// </summary>
internal sealed partial class BackchannelLogoutSender(
    ITokenKeyProvider keys,
    IHttpClientFactory httpClientFactory,
    IOptions<TokenServerOptions> options,
    TimeProvider time,
    ILogger<BackchannelLogoutSender> logger) : IHostedService, IDisposable
{
    public const string HttpClientName = "JeffOps.BackchannelLogout";

    /// <summary>How long a logout token is valid.</summary>
    public static readonly TimeSpan TokenLifetime = TimeSpan.FromMinutes(2);

    /// <summary>The waits before each retry.</summary>
    internal static readonly TimeSpan[] Retries =
        [TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(20), TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(60)];

    /// <summary>At most this many logouts wait for a retry at once; more are dropped (and logged).</summary>
    internal const int MaxWaiting = 1_000;

    /// <summary>
    /// At most this many first attempts run at once (review M2); more wait for a free slot (logged once while full), so a
    /// burst of sign-outs can't open hundreds of connections.
    /// </summary>
    internal const int MaxConcurrentFirstAttempts = 32;

    private const string BackchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout";

    // Cancelled when the host's shutdown time is up (or the host is disposed): whatever still runs then is dropped, and logged.
    private readonly CancellationTokenSource _stopping = new();
    private readonly SemaphoreSlim _firstAttempts = new(MaxConcurrentFirstAttempts, MaxConcurrentFirstAttempts);
    private readonly ConcurrentDictionary<long, Task> _inFlight = new();
    private long _nextSend;
    private int _waiting;
    private int _full;
    private volatile bool _stopRequested;
    private int _disposed;

    /// <summary>
    /// Tells <paramref name="clients"/> in the background, independent of the caller (its request may end first); those that
    /// couldn't be reached are tried again later, as with <see cref="SendAsync"/>. Nothing is stored: a logout the process
    /// can't send before it stops is dropped, and logged with its client id. Stopping waits for the sends in flight.
    /// </summary>
    public void Enqueue(IReadOnlyList<ClientDefinition> clients, string subject, string? sessionId)
    {
        if (clients.Count == 0)
        {
            return;
        }

        if (_stopRequested)
        {
            foreach (var client in clients)
            {
                LogDropped(logger, client.ClientId);
            }

            return;
        }

        // Registered before it starts, so its removal (when it ends) can't come first.
        var id = Interlocked.Increment(ref _nextSend);
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var send = Task.Run(async () =>
        {
            await start.Task.ConfigureAwait(false);
            try
            {
                await SendAsync(clients, subject, sessionId, _stopping.Token).ConfigureAwait(false);
            }
#pragma warning disable CA1031 // A background logout that fails is logged; the session has ended regardless.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                LogFailed(logger, exception, string.Join(",", clients.Select(client => client.ClientId)));
            }
            finally
            {
                _inFlight.TryRemove(id, out _);
            }
        });
        _inFlight.TryAdd(id, send);
        start.SetResult();
    }

    /// <summary>Tells <paramref name="clients"/> at once; those that couldn't be reached are tried again later.</summary>
    public Task SendAsync(IReadOnlyList<ClientDefinition> clients, string subject, string? sessionId, CancellationToken cancellationToken) =>
        Task.WhenAll(clients.Select(client => FirstAttemptAsync(client, subject, sessionId, cancellationToken)));

    public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <summary>
    /// No new sends; the ones in flight are awaited until <paramref name="cancellationToken"/> (the host's shutdown timeout)
    /// fires, then cancelled. Logouts waiting for a retry are dropped. Every logout dropped is logged with its client id.
    /// </summary>
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        _stopRequested = true;
        try
        {
            await Task.WhenAll(_inFlight.Values).WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Out of time: what still runs is cancelled below and logged as dropped.
        }
        finally
        {
            await _stopping.CancelAsync().ConfigureAwait(false);
        }
    }

    // The container may dispose it twice (as itself and as a hosted service).
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _stopRequested = true;
        _stopping.Cancel();
        _stopping.Dispose();
        _firstAttempts.Dispose();
    }

    private async Task FirstAttemptAsync(ClientDefinition client, string subject, string? sessionId, CancellationToken cancellationToken)
    {
        if (!_firstAttempts.Wait(0))
        {
            if (Interlocked.Exchange(ref _full, 1) == 0)
            {
                LogBusy(logger, MaxConcurrentFirstAttempts);
            }

            try
            {
                using var both = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stopping.Token);
                await _firstAttempts.WaitAsync(both.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_stopping.IsCancellationRequested)
            {
                LogDropped(logger, client.ClientId);
                return;
            }
            catch (OperationCanceledException exception)
            {
                // The caller went away while every slot was busy: the session still ends, so the logout is tried again
                // later, as when the caller goes away during the attempt itself (never dropped).
                LogFailed(logger, exception, client.ClientId);
                ScheduleRetry(client, subject, sessionId, attempt: 0);
                return;
            }
        }

        Outcome outcome;
        try
        {
            outcome = await AttemptAsync(client, subject, sessionId, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _firstAttempts.Release();
            if (_firstAttempts.CurrentCount == MaxConcurrentFirstAttempts)
            {
                Volatile.Write(ref _full, 0);
            }
        }

        if (outcome == Outcome.TryAgain)
        {
            ScheduleRetry(client, subject, sessionId, attempt: 0);
        }
    }

    private void ScheduleRetry(ClientDefinition client, string subject, string? sessionId, int attempt)
    {
        if (_stopRequested)
        {
            LogDropped(logger, client.ClientId);
            return;
        }

        if (attempt >= Retries.Length)
        {
            LogGaveUp(logger, client.ClientId, Retries.Length + 1);
            return;
        }

        if (Interlocked.Increment(ref _waiting) > MaxWaiting)
        {
            Interlocked.Decrement(ref _waiting);
            LogTooMany(logger, client.ClientId);
            return;
        }

        _ = RetryAsync(client, subject, sessionId, attempt);
    }

    private async Task RetryAsync(ClientDefinition client, string subject, string? sessionId, int attempt)
    {
        try
        {
            await Task.Delay(Retries[attempt], time, _stopping.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            Interlocked.Decrement(ref _waiting);
            LogDropped(logger, client.ClientId);
            return;
        }

        Interlocked.Decrement(ref _waiting);
        if (await AttemptAsync(client, subject, sessionId, _stopping.Token).ConfigureAwait(false) == Outcome.TryAgain)
        {
            ScheduleRetry(client, subject, sessionId, attempt + 1);
        }
    }

    private enum Outcome
    {
        Done,
        TryAgain,
    }

    private async Task<Outcome> AttemptAsync(ClientDefinition client, string subject, string? sessionId, CancellationToken cancellationToken)
    {
        if (_stopping.IsCancellationRequested)
        {
            LogDropped(logger, client.ClientId);
            return Outcome.Done;
        }

        try
        {
            // The timeout is for the client's answer: signing the token (the first one loads the keys) doesn't count.
            var logoutToken = await CreateLogoutTokenAsync(client.ClientId, subject, sessionId, cancellationToken).ConfigureAwait(false);
            using var content = new FormUrlEncodedContent(new Dictionary<string, string> { ["logout_token"] = logoutToken });
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stopping.Token);
            timeout.CancelAfter(options.Value.BackchannelLogoutTimeout);
            using var response = await httpClientFactory.CreateClient(HttpClientName)
                .PostAsync(client.BackchannelLogoutUri, content, timeout.Token).ConfigureAwait(false);
            if (response.IsSuccessStatusCode)
            {
                return Outcome.Done;
            }

            LogRefused(logger, client.ClientId, (int)response.StatusCode);
            return (int)response.StatusCode >= 500 || response.StatusCode is HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests
                ? Outcome.TryAgain
                : Outcome.Done;
        }
#pragma warning disable CA1031 // One unreachable or slow client must not stop the others; its tokens are revoked regardless.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            if (_stopping.IsCancellationRequested)
            {
                LogDropped(logger, client.ClientId);
                return Outcome.Done;
            }

            // A cancelled request (the user went away) still ends the session: the logout is tried again later.
            LogFailed(logger, exception, client.ClientId);
            return Outcome.TryAgain;
        }
    }

    /// <summary>A signed logout token; a key that signs remotely (Key Vault) is awaited, not waited on.</summary>
    internal async Task<string> CreateLogoutTokenAsync(string audience, string subject, string? sessionId, CancellationToken cancellationToken)
    {
        var handler = new JsonWebTokenHandler();
        var descriptor = LogoutTokenDescriptor(audience, subject, sessionId);
        return await RemoteTokenSigning.CreateTokenAsync(handler, descriptor, cancellationToken).ConfigureAwait(false) ?? handler.CreateToken(descriptor);
    }

    private SecurityTokenDescriptor LogoutTokenDescriptor(string audience, string subject, string? sessionId)
    {
        var now = time.GetUtcNow();
        var signingKeys = keys.GetSigningKeys();
        var signer = signingKeys.FirstOrDefault(key => key.ActivatesAt <= now) ?? signingKeys[^1];

        return new SecurityTokenDescriptor
        {
            Issuer = options.Value.Issuer?.AbsoluteUri,
            Audience = audience,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = (now + TokenLifetime).UtcDateTime,
            Subject = new ClaimsIdentity(
                sessionId is null
                    ? [new Claim("sub", subject), new Claim("jti", Guid.NewGuid().ToString("N"))]
                    : [new Claim("sub", subject), new Claim("sid", sessionId), new Claim("jti", Guid.NewGuid().ToString("N"))]),
            Claims = new Dictionary<string, object> { ["events"] = new Dictionary<string, object> { [BackchannelLogoutEvent] = new Dictionary<string, object>() } },
            TokenType = "logout+jwt",
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(signer.Key) { KeyId = signer.KeyId }, SecurityAlgorithms.RsaSha256),
        };
    }

    [LoggerMessage(EventId = 8821, Level = LogLevel.Warning, Message = "Client {ClientId} refused a back-channel logout ({Status}).")]
    private static partial void LogRefused(ILogger logger, string clientId, int status);

    [LoggerMessage(EventId = 8822, Level = LogLevel.Warning, Message = "Sending a back-channel logout to client {ClientId} failed.")]
    private static partial void LogFailed(ILogger logger, Exception exception, string clientId);

    [LoggerMessage(EventId = 8823, Level = LogLevel.Error, Message = "Gave up telling client {ClientId} about a logout after {Attempts} attempts.")]
    private static partial void LogGaveUp(ILogger logger, string clientId, int attempts);

    [LoggerMessage(EventId = 8824, Level = LogLevel.Error, Message = "Too many back-channel logouts are waiting for a retry; client {ClientId} isn't tried again.")]
    private static partial void LogTooMany(ILogger logger, string clientId);

    [LoggerMessage(EventId = 8825, Level = LogLevel.Warning, Message = "Back-channel logout to client {ClientId} dropped: the service is shutting down.")]
    private static partial void LogDropped(ILogger logger, string clientId);

    [LoggerMessage(EventId = 8826, Level = LogLevel.Warning, Message = "{Limit} back-channel logouts are being sent at once; more wait for a free slot.")]
    private static partial void LogBusy(ILogger logger, int limit);
}

/// <summary>
/// A refresh token used again after its reuse leeway: OpenIddict revokes its chain (the session at that client) and refuses
/// the request; here the session is ended on the server too (its other refresh tokens are refused, like after signing
/// out) and the clients are told, so the notice and the server agree (AUTHN-10). Runs just before OpenIddict's token-entry
/// check, for refresh tokens only.
/// </summary>
internal sealed class RefreshTokenReuse(
    IOpenIddictTokenManager tokens,
    IEndedSessions endedSessions,
    ISessionLogoutNotifier notifier,
    ReuseNotices notices,
    ClaimNames names,
    IOptions<TokenServerOptions> options,
    ILoggerFactory loggers,
    TimeProvider time)
{
    public async Task CheckAsync(ClaimsPrincipal principal, CancellationToken cancellationToken)
    {
        if (!principal.HasTokenType(OpenIddictConstants.TokenTypeIdentifiers.RefreshToken)
            || principal.GetTokenId() is not { Length: > 0 } tokenId
            || !Guid.TryParse(principal.FindFirst(names.Subject)?.Value, out var accountId)
            || SignInPrincipal.SessionId(principal, names) is not { } sessionId)
        {
            return;
        }

        if (await tokens.FindByIdAsync(tokenId, cancellationToken).ConfigureAwait(false) is not { } token
            || !await tokens.HasStatusAsync(token, OpenIddictConstants.Statuses.Redeemed, cancellationToken).ConfigureAwait(false))
        {
            return;
        }

        // Within the leeway OpenIddict lets the token be used again (two tabs refreshing at once): no reuse.
        if (await tokens.GetRedemptionDateAsync(token, cancellationToken).ConfigureAwait(false) is { } redeemed
            && time.GetUtcNow() < redeemed + options.Value.RefreshTokenReuseLeeway)
        {
            return;
        }

        SecurityEvents.RefreshTokenReuse(SecurityEvents.Logger(loggers), accountId, SecurityEvents.KnownClient(options.Value, principal.GetPresenters().FirstOrDefault()));

        // Not the request's token: a client that gives up on the refused request mustn't leave the session half ended.
        await endedSessions.EndAsync(sessionId, accountId, time.GetUtcNow(), CancellationToken.None).ConfigureAwait(false);

        // Told again even when the session had already ended: the earlier notice may have been lost (a restart, retries
        // used up). A repeated logout token is harmless to clients; at most one fan-out per session a minute.
        if (notices.TryClaim(sessionId))
        {
            await notifier.SessionEndedAsync(accountId, sessionId, CancellationToken.None).ConfigureAwait(false);
        }
    }
}

/// <summary>
/// Which sessions' reuse notices went out in the last minute, so a burst of reuses of one session sends one fan-out. In
/// memory and bounded: past <see cref="MaxSessions"/> recent sessions, a notice is sent rather than suppressed.
/// </summary>
internal sealed class ReuseNotices(TimeProvider time)
{
    internal const int MaxSessions = 10_000;

    internal static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTimeOffset> _sent = new(StringComparer.Ordinal);

    /// <summary>Whether a notice for <paramref name="sessionId"/> may go out now; if so it counts as sent.</summary>
    public bool TryClaim(string sessionId)
    {
        var now = time.GetUtcNow();
        if (_sent.Count >= MaxSessions)
        {
            foreach (var entry in _sent)
            {
                if (now - entry.Value >= Interval)
                {
                    _sent.TryRemove(entry);
                }
            }
        }

        while (true)
        {
            if (_sent.TryGetValue(sessionId, out var last))
            {
                if (now - last < Interval)
                {
                    return false;
                }

                if (_sent.TryUpdate(sessionId, now, last))
                {
                    return true;
                }

                continue;
            }

            if (_sent.Count >= MaxSessions)
            {
                // Full of recent sessions: tell the clients rather than stay silent.
                return true;
            }

            if (_sent.TryAdd(sessionId, now))
            {
                return true;
            }
        }
    }
}
