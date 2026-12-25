using JeffOps.Authentication.Abstractions.Auditing;
using JeffOps.Authentication.Application.Abstractions;

namespace JeffOps.Authentication.Application.Federation;

/// <summary>
/// Sessions whose provider is re-checked (<see cref="ExternalProviderInfo.SessionCheckInterval"/>): the provider's refresh
/// token is kept with the session and redeemed at most once per interval when the session's tokens are issued or refreshed,
/// so what the provider decides since (a disabled user, revoked sessions, a Conditional Access condition no longer met)
/// reaches the session here within the interval rather than at the end of its lifetime.
/// </summary>
public interface IProviderSessionChecks
{
    /// <summary>Keeps <paramref name="provider"/>'s refresh token for the session <paramref name="sessionId"/> until <paramref name="expiresAt"/>.</summary>
    Task KeepAsync(string provider, string sessionId, Guid accountId, string refreshToken, DateTimeOffset expiresAt, CancellationToken cancellationToken);

    /// <summary>
    /// Whether the provider still accepts the session, asking it when the last check is older than the provider's interval.
    /// Stands for sessions that aren't checked, and while the provider can't be reached: an outage isn't a verdict. Also the
    /// provider's latest values of <paramref name="claimTypes"/>, from the ID token of the last check that returned one
    /// (AUTHN-5): roles and groups the provider withdrew since the sign-in leave the session's tokens at that check.
    /// </summary>
    Task<ProviderSessionCheck> CheckAsync(string sessionId, IReadOnlyCollection<string> claimTypes, CancellationToken cancellationToken);
}

/// <summary>A provider's answer about a session.</summary>
/// <param name="Stands">False when the provider refused the session.</param>
/// <param name="Claims">
/// The provider's latest values of the checked claim types (an empty list: it no longer reports that claim); null when no
/// check has returned them yet, so the sign-in's values stand.
/// </param>
public sealed record ProviderSessionCheck(bool Stands, IReadOnlyDictionary<string, IReadOnlyList<string>>? Claims = null)
{
    /// <summary>A session that isn't checked, or not yet: it stands, with the sign-in's values.</summary>
    public static readonly ProviderSessionCheck Unchecked = new(true);
}

/// <summary>Ends a session its provider no longer accepts, as signing out would: its tokens stop working and clients are told.</summary>
public sealed class ProviderSessionGuard(
    IProviderSessionChecks checks,
    IEndedSessions endedSessions,
    ISessionLogoutNotifier notifier,
    IAuditSink audit,
    Microsoft.Extensions.Options.IOptions<TokenServerOptions> options,
    JeffOps.Authentication.Abstractions.Claims.ClaimNames names,
    TimeProvider time)
{
    /// <summary>
    /// Not standing when the provider of <paramref name="sessionId"/> refused it; the session has then been ended. Standing,
    /// with the provider's latest values of the claims clients take from it (<see cref="UpstreamIdentity.Refreshed"/>).
    /// </summary>
    public async Task<ProviderSessionCheck> CheckAsync(Guid accountId, string? sessionId, CancellationToken cancellationToken)
    {
        if (sessionId is null)
        {
            return ProviderSessionCheck.Unchecked;
        }

        var check = await checks.CheckAsync(sessionId, UpstreamIdentity.RefreshableTypes(options.Value, names), cancellationToken).ConfigureAwait(false);
        if (check.Stands)
        {
            return check;
        }

        var now = time.GetUtcNow();
        await endedSessions.EndAsync(sessionId, accountId, now, cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(new AuditRecord("session.ended_by_provider", "account", accountId.ToString())
        {
            OccurredAt = now,
            Details = new Dictionary<string, string?> { ["session"] = sessionId },
        }, CancellationToken.None).ConfigureAwait(false);

        // The session has ended: an aborted request mustn't lose its audit entry or the clients' logout.
        await notifier.SessionEndedAsync(accountId, sessionId, CancellationToken.None).ConfigureAwait(false);
        return check;
    }
}
