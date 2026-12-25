using System.Security.Cryptography;
using JeffOps.Authentication.Application.Federation;
using JeffOps.Authentication.Infrastructure.Persistence;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;
using OpenIddict.Client;
using static OpenIddict.Client.OpenIddictClientModels;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace JeffOps.Authentication.Infrastructure.Server;

/// <summary>A session here whose provider is re-checked, with the provider's refresh token (protected with Data Protection).</summary>
public sealed class ProviderSessionEntry
{
    /// <summary>Keeps <paramref name="provider"/>'s protected refresh token for the session <paramref name="sessionId"/>.</summary>
    public ProviderSessionEntry(string sessionId, string provider, Guid accountId, string protectedRefreshToken, long checkedAtUnixMs, long expiresAtUnixMs)
    {
        SessionId = sessionId;
        Provider = provider;
        AccountId = accountId;
        ProtectedRefreshToken = protectedRefreshToken;
        CheckedAtUnixMs = checkedAtUnixMs;
        ExpiresAtUnixMs = expiresAtUnixMs;
    }

    private ProviderSessionEntry()
    {
    }

    /// <summary>The session here (<c>sid</c>).</summary>
    public string SessionId { get; private set; } = string.Empty;

    /// <summary>The provider's name.</summary>
    public string Provider { get; private set; } = string.Empty;

    /// <summary>Whose session it is.</summary>
    public Guid AccountId { get; private set; }

    /// <summary>
    /// The provider's refresh token, protected with Data Protection; with the provider's latest values of the checked claims
    /// once a check returned them (<see cref="ProviderSessionSecret"/>).
    /// </summary>
    public string ProtectedRefreshToken { get; private set; } = string.Empty;

    /// <summary>When the provider last accepted the session (or the sign-in), in Unix milliseconds.</summary>
    public long CheckedAtUnixMs { get; private set; }

    /// <summary>When the session here can no longer be alive, in Unix milliseconds.</summary>
    public long ExpiresAtUnixMs { get; private set; }

    internal void Accepted(string protectedRefreshToken, long nowUnixMs)
    {
        ProtectedRefreshToken = protectedRefreshToken;
        CheckedAtUnixMs = nowUnixMs;
    }
}

/// <summary>
/// Provider sessions in the token server's database, checked by redeeming the provider's refresh token through the OpenIddict
/// client. Expired entries, and those of ended sessions, are deleted by <see cref="StoreMaintenance"/>.
/// </summary>
internal sealed partial class DatabaseProviderSessionChecks(
    AuthenticationDbContext db,
    IDataProtectionProvider dataProtection,
    IEnumerable<IExternalIdentityMapper> mappers,
    IServiceProvider services,
    TimeProvider time,
    ILogger<DatabaseProviderSessionChecks> logger) : IProviderSessionChecks
{
    private const string Purpose = "JeffOps.Authentication.ProviderSessions.RefreshToken";

    /// <summary>How long a check may hold up the grant it is part of; a slower provider counts as unreachable.</summary>
    private static readonly TimeSpan CheckTimeout = TimeSpan.FromSeconds(10);

    private IDataProtector Protector => dataProtection.CreateProtector(Purpose);

    public async Task KeepAsync(string provider, string sessionId, Guid accountId, string refreshToken, DateTimeOffset expiresAt, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(provider);
        ArgumentException.ThrowIfNullOrEmpty(sessionId);
        ArgumentException.ThrowIfNullOrEmpty(refreshToken);
        db.ProviderSessions.Add(new ProviderSessionEntry(
            sessionId, provider, accountId, Protector.Protect(refreshToken), time.GetUtcNow().ToUnixTimeMilliseconds(), expiresAt.ToUnixTimeMilliseconds()));
        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<ProviderSessionCheck> CheckAsync(string sessionId, IReadOnlyCollection<string> claimTypes, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(sessionId);
        ArgumentNullException.ThrowIfNull(claimTypes);
        var now = time.GetUtcNow();
        var nowMs = now.ToUnixTimeMilliseconds();
        var entry = await db.ProviderSessions.FirstOrDefaultAsync(session => session.SessionId == sessionId && session.ExpiresAtUnixMs > nowMs, cancellationToken)
            .ConfigureAwait(false);

        // Not a checked session, or a provider no longer checked.
        if (entry is null || ProviderOf(entry.Provider) is not { SessionCheckInterval: { } interval } provider)
        {
            return ProviderSessionCheck.Unchecked;
        }

        ProviderSessionSecret secret;
        try
        {
            secret = ProviderSessionSecret.Read(Protector.Unprotect(entry.ProtectedRefreshToken));
        }
        catch (CryptographicException exception)
        {
            // The key ring no longer reads it, so the session can't be checked any more: it ends, and the user signs in again.
            LogUnreadable(logger, entry.Provider, exception);
            return new ProviderSessionCheck(false);
        }

        // Checked recently enough: the values of that check stand.
        if (now - DateTimeOffset.FromUnixTimeMilliseconds(entry.CheckedAtUnixMs) < interval)
        {
            return new ProviderSessionCheck(true, secret.Claims);
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(CheckTimeout);
        try
        {
            var result = await services.GetRequiredService<OpenIddictClientService>().AuthenticateWithRefreshTokenAsync(new RefreshTokenAuthenticationRequest
            {
                ProviderName = entry.Provider,
                RefreshToken = secret.RefreshToken,
                DisableUserInfo = true,
                CancellationToken = timeout.Token,
            }).ConfigureAwait(false);

            // A new ID token must be about the user this session signed in (sub, oid, tid: the login it is linked by). One
            // about someone else, or one the mapper can't read, ends the session: it can't be shown to be the same user.
            var sameUser = false;
            if (result.IdentityTokenPrincipal is not null && result.Principal is { } refreshed)
            {
                var mapped = mappers.First(mapper => mapper.Providers.Contains(provider)).Map(entry.Provider, refreshed);
                if (mapped.IsSuccess)
                {
                    var login = mapped.Value.Login;
                    if (!await db.ExternalLogins.AnyAsync(
                        linked => linked.AccountId == entry.AccountId && linked.Issuer == login.Issuer && linked.Subject == login.Subject, cancellationToken).ConfigureAwait(false))
                    {
                        LogOtherUser(logger, entry.Provider);
                        return new ProviderSessionCheck(false);
                    }

                    sameUser = true;
                }
                else
                {
                    LogUnmappable(logger, entry.Provider, mapped.Error.Code);
                    return new ProviderSessionCheck(false);
                }
            }

            // Providers that rotate refresh tokens (Entra does) return a new one; keep it. A new ID token says what the provider
            // reports about the user now: those values replace the sign-in's from here on. Without one, the last ones stand.
            // Only claims the provider puts in every ID token: one that came from its userinfo endpoint isn't in this one.
            var refreshable = claimTypes.Where(provider.IdentityTokenClaims.Contains).ToList();
            var latest = sameUser && result.Principal is { } identity && refreshable.Count > 0
                ? refreshable.SelectMany(type => new[]
                    {
                        KeyValuePair.Create(type, (IReadOnlyList<string>)[.. identity.FindAll(type).Select(claim => claim.Value)]),
                        KeyValuePair.Create(type + UpstreamIdentity.OverageSuffix, (IReadOnlyList<string>)(UpstreamIdentity.IsOverage(identity, type) ? ["true"] : [])),
                    }).ToDictionary(StringComparer.Ordinal)
                : secret.Claims;
            var kept = new ProviderSessionSecret(result.RefreshToken is { Length: > 0 } rotated ? rotated : secret.RefreshToken, latest);
            entry.Accepted(Protector.Protect(kept.Write()), nowMs);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            return new ProviderSessionCheck(true, latest);
        }
        catch (OpenIddictExceptions.ProtocolException exception) when (IsRefusal(exception))
        {
            // The entry stays: ending the session (IEndedSessions.EndAsync) records it as ended first and deletes it after,
            // so a failure in between leaves a session that is refused again at its next check, never one left unchecked.
            LogRefused(logger, entry.Provider, exception.Error);
            return new ProviderSessionCheck(false);
        }
#pragma warning disable CA1031 // Anything else (unreachable, too slow, a server error, this server's own client refused) is no verdict on the user.
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
#pragma warning restore CA1031
        {
            LogUnavailable(logger, entry.Provider, exception);
            return new ProviderSessionCheck(true, secret.Claims);
        }
    }

    /// <summary>
    /// The provider's answers about the user: the grant is no longer valid (user disabled or deleted, sessions or consent revoked)
    /// or the user must interact again (a Conditional Access condition, sign-in frequency, MFA). <c>invalid_client</c> and
    /// <c>unauthorized_client</c> are about this server (an expired secret): an outage, not the user's verdict.
    /// </summary>
    private static bool IsRefusal(OpenIddictExceptions.ProtocolException exception) =>
        exception.Error is Errors.InvalidGrant or Errors.InteractionRequired or Errors.LoginRequired or Errors.ConsentRequired;

    private ExternalProviderInfo? ProviderOf(string provider) =>
        mappers.SelectMany(mapper => mapper.Providers).FirstOrDefault(known => string.Equals(known.Name, provider, StringComparison.Ordinal));

    [LoggerMessage(EventId = 8831, Level = LogLevel.Information, Message = "Provider {Provider} refused a session's refresh token ({Error}); the session ends.")]
    private static partial void LogRefused(ILogger logger, string provider, string? error);

    [LoggerMessage(EventId = 8832, Level = LogLevel.Warning, Message = "Checking a session with provider {Provider} failed; the session continues and is checked again at its next refresh.")]
    private static partial void LogUnavailable(ILogger logger, string provider, Exception exception);

    [LoggerMessage(EventId = 8836, Level = LogLevel.Warning, Message = "Provider {Provider} answered a session check with an ID token about another user; the session ends.")]
    private static partial void LogOtherUser(ILogger logger, string provider);

    [LoggerMessage(EventId = 8837, Level = LogLevel.Warning, Message = "Provider {Provider} answered a session check with an ID token that can't be mapped ({Error}); the session ends.")]
    private static partial void LogUnmappable(ILogger logger, string provider, string error);

    [LoggerMessage(EventId = 8833, Level = LogLevel.Warning, Message = "A session's refresh token for provider {Provider} can no longer be read; the session ends.")]
    private static partial void LogUnreadable(ILogger logger, string provider, Exception exception);
}

/// <summary>
/// What a provider session keeps protected: the provider's refresh token and, once a check returned them, the provider's
/// latest values of the checked claims. Entries written before the values were kept hold the bare refresh token.
/// </summary>
internal sealed record ProviderSessionSecret(string RefreshToken, IReadOnlyDictionary<string, IReadOnlyList<string>>? Claims)
{
    private sealed record Stored(string Rt, Dictionary<string, string[]>? C);

    public string Write() => Claims is null
        ? RefreshToken
        : System.Text.Json.JsonSerializer.Serialize(new Stored(RefreshToken, Claims.ToDictionary(pair => pair.Key, pair => pair.Value.ToArray(), StringComparer.Ordinal)));

    public static ProviderSessionSecret Read(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (!value.StartsWith('{'))
        {
            return new ProviderSessionSecret(value, null);
        }

        var stored = System.Text.Json.JsonSerializer.Deserialize<Stored>(value)
            ?? throw new CryptographicException("A provider session's secret is empty.");
        return new ProviderSessionSecret(stored.Rt, stored.C?.ToDictionary(pair => pair.Key, pair => (IReadOnlyList<string>)pair.Value, StringComparer.Ordinal));
    }
}
