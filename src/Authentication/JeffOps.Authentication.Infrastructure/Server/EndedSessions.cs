using JeffOps.Authentication.Application.Abstractions;
using JeffOps.Authentication.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace JeffOps.Authentication.Infrastructure.Server;

/// <summary>A sign-in session the user ended by signing out at the token server.</summary>
public sealed class EndedSession
{
    /// <summary>Records that <paramref name="sessionId"/> of <paramref name="accountId"/> ended at <paramref name="endedAtUnixMs"/>.</summary>
    public EndedSession(string sessionId, Guid accountId, long endedAtUnixMs)
    {
        SessionId = sessionId;
        AccountId = accountId;
        EndedAtUnixMs = endedAtUnixMs;
    }

    private EndedSession()
    {
    }

    /// <summary>The session (<c>sid</c>).</summary>
    public string SessionId { get; private set; } = string.Empty;

    /// <summary>Whose session it was.</summary>
    public Guid AccountId { get; private set; }

    /// <summary>When it ended, in Unix milliseconds (compares the same in every database).</summary>
    public long EndedAtUnixMs { get; private set; }
}

/// <summary>
/// Ended sessions in the token server's database. An entry is needed only while the session's tokens could still be
/// refreshed, so <see cref="StoreMaintenance"/> prunes entries older than the session lifetime.
/// </summary>
internal sealed partial class DatabaseEndedSessions(AuthenticationDbContext db, ILogger<DatabaseEndedSessions> logger) : IEndedSessions
{
    public Task<bool> IsEndedAsync(string sessionId, CancellationToken cancellationToken) =>
        db.EndedSessions.AnyAsync(session => session.SessionId == sessionId, cancellationToken);

    public async Task EndAsync(string sessionId, Guid accountId, DateTimeOffset now, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(sessionId);

        // Both writes finish even when the request is aborted: a session half ended would be worse than a slow sign-out.
        // The ended row first: without the provider's row the session is no longer checked with the provider, so that row
        // may only go once this one is stored (AUTHN-6).
        if (!await db.EndedSessions.AnyAsync(session => session.SessionId == sessionId, CancellationToken.None).ConfigureAwait(false))
        {
            var ended = db.EndedSessions.Add(new EndedSession(sessionId, accountId, now.ToUnixTimeMilliseconds()));
            try
            {
                await db.SaveChangesAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (DbUpdateException)
            {
                // Ended at the same moment by another request: it's ended either way. Anything else isn't, and the provider's
                // row stays.
                ended.State = EntityState.Detached;
                if (!await db.EndedSessions.AsNoTracking().AnyAsync(session => session.SessionId == sessionId, CancellationToken.None).ConfigureAwait(false))
                {
                    throw;
                }
            }
        }

        // Then the provider's refresh token kept for the session goes at once, also when the session was already recorded as
        // ended. Best effort: the session has ended either way, and StoreMaintenance removes provider rows of ended sessions.
        try
        {
            await db.ProviderSessions.Where(entry => entry.SessionId == sessionId).ExecuteDeleteAsync(CancellationToken.None).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // The session is recorded as ended; a leftover row is removed by maintenance.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            LogProviderRowKept(logger, exception);
        }
    }

    [LoggerMessage(EventId = 8835, Level = LogLevel.Warning, Message = "Deleting an ended session's provider refresh token failed; store maintenance removes it.")]
    private static partial void LogProviderRowKept(ILogger logger, Exception exception);
}
