using Microsoft.Extensions.Logging;

namespace JeffOps.Authentication.Application;

/// <summary>
/// Security events, one line each, for alerting (AZ-3): stable event ids and messages that start with <c>sec:</c> and a fixed
/// event name, so a log query matches the message alone (<c>sec:refresh_reuse</c>). A line carries the opaque account id and
/// the client id when they are known, never an email address, a name or a client address. A client id that isn't configured
/// is written as <see cref="UnknownClient"/>: it would be text a caller chose.
/// </summary>
public static partial class SecurityEvents
{
    /// <summary>The logger category of every security event.</summary>
    public const string Category = "JeffOps.Authentication.SecurityEvents";

    /// <summary>What an unknown or unconfigured client id is written as.</summary>
    public const string UnknownClient = "-";

    // Event ids 8861-8865; the alert rules in Authn's infra match the messages, not the ids.

    /// <summary>The logger security events are written to.</summary>
    public static ILogger Logger(ILoggerFactory loggers)
    {
        ArgumentNullException.ThrowIfNull(loggers);
        return loggers.CreateLogger(Category);
    }

    /// <summary><paramref name="clientId"/> when it is a configured client, <see cref="UnknownClient"/> otherwise.</summary>
    public static string KnownClient(TokenServerOptions options, string? clientId) =>
        Federation.ClientProviders.Find(options, clientId)?.ClientId ?? UnknownClient;

    /// <summary>
    /// The reason of a federation callback that carried no valid sign-in state (no provider could be read from it): a stale,
    /// replayed or forged callback rather than a person failing to sign in. Kept apart so it doesn't count as a failed sign-in.
    /// </summary>
    public const string InvalidCallback = "invalid_callback";

    /// <summary>
    /// A sign-in that did not complete: a wrong password or code, or a provider's answer refused (<paramref name="reason"/> is
    /// the error code the login page gets, or <see cref="InvalidCallback"/>). <paramref name="silent"/>: a <c>prompt=none</c>
    /// round, where a refusal is normal: written at Information, every other one at Warning.
    /// </summary>
    public static void SignInFailed(ILogger logger, string accountId, string clientId, string provider, string reason, bool silent) =>
        SignInFailed(logger, silent ? LogLevel.Information : LogLevel.Warning, accountId, clientId, provider, reason, silent);

    [LoggerMessage(EventId = 8861, Message = "sec:sign_in_failed account={AccountId} client={ClientId} provider={Provider} reason={Reason} silent={Silent}")]
    private static partial void SignInFailed(ILogger logger, LogLevel level, string accountId, string clientId, string provider, string reason, bool silent);

    /// <summary>A sign-in step refused because the account is locked after too many failed attempts.</summary>
    [LoggerMessage(EventId = 8862, Level = LogLevel.Warning, Message = "sec:lockout account={AccountId} step={Step}")]
    public static partial void Lockout(ILogger logger, Guid accountId, string step);

    /// <summary>A refresh token presented again after its reuse leeway: its chain is revoked and the session ended.</summary>
    [LoggerMessage(EventId = 8863, Level = LogLevel.Warning, Message = "sec:refresh_reuse account={AccountId} client={ClientId}")]
    public static partial void RefreshTokenReuse(ILogger logger, Guid accountId, string clientId);

    /// <summary>A request refused with <c>invalid_client</c> (unknown client, wrong secret, bad or replayed assertion).</summary>
    [LoggerMessage(EventId = 8864, Level = LogLevel.Warning, Message = "sec:client_auth_failed client={ClientId} endpoint={Endpoint}")]
    public static partial void ClientAuthenticationFailed(ILogger logger, string clientId, string endpoint);

    /// <summary>
    /// Accounts one retention pass deleted under <paramref name="rule"/> (<c>inactive</c> or <c>no_access</c>): a count, no
    /// account ids. Each deletion is audited by itself (<c>account.deleted</c>, from the account deletion handler).
    /// </summary>
    [LoggerMessage(EventId = 8865, Level = LogLevel.Information, Message = "sec:account_deleted_retention rule={Rule} count={Count}")]
    public static partial void AccountsDeletedByRetention(ILogger logger, string rule, int count);
}
