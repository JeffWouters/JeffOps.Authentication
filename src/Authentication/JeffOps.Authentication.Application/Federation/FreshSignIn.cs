using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;

namespace JeffOps.Authentication.Application.Federation;

/// <summary>
/// A sign-in a client asked to be fresh (<c>prompt=login</c>, <c>max_age</c>). The authorize endpoint sends the user to sign
/// in with the time the new sign-in must follow in the return URL (<see cref="Parameter"/>); external providers are then
/// asked to authenticate the user again (<c>prompt=login</c> and <c>max_age</c>, SAML <c>ForceAuthn</c>), and an answer
/// saying the provider authenticated the user before that time is refused: a provider's single sign-on session can't stand
/// in for the re-authentication the client asked for.
/// </summary>
public static class FreshSignIn
{
    /// <summary>The return URL parameter holding the time (Unix seconds) the sign-in must follow.</summary>
    public const string Parameter = "jeffops_signed_in_after";

    /// <summary>
    /// The key under which a challenge that asked the provider for a fresh sign-in keeps the required time (Unix seconds) in
    /// its protected sign-in state (D36). The decision is made once, at the challenge: a callback stamps a proof only for a
    /// state that carries it, whatever its return URL says by the time it comes back.
    /// </summary>
    public const string StateKey = "jeffops_fresh_after";

    /// <summary>A <see cref="StateKey"/> value as a time; null when absent or not a number.</summary>
    public static DateTimeOffset? FromState(string? value) =>
        long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) && seconds <= 253402300799
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;

    /// <summary>A required time as a <see cref="StateKey"/> value.</summary>
    public static string ToState(DateTimeOffset requiredAfter) => requiredAfter.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);

    /// <summary>The error a provider's stale authentication gets.</summary>
    public const string ReauthenticationRequired = "reauthentication_required";

    /// <summary>How far a provider's clock may be behind this server's.</summary>
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(1);

    /// <summary>
    /// The time in a <see cref="Parameter"/> value, or null when there is none or it isn't valid (a time to come can't be
    /// required: nobody could ever meet it).
    /// </summary>
    public static DateTimeOffset? Parse(string? value, DateTimeOffset now) =>
        long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)
        && seconds <= now.ToUnixTimeSeconds()
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;

    /// <summary>The time a sign-in must follow, from a local return URL's <see cref="Parameter"/>; null when it has none.</summary>
    public static DateTimeOffset? RequiredAfter(string? returnUrl, DateTimeOffset now) =>
        ReturnUrlQuery.Value(returnUrl, Parameter) is { } value ? Parse(value, now) : null;

    /// <summary>The <c>max_age</c> (seconds) to ask a provider for, to authenticate after <paramref name="requiredAfter"/>.</summary>
    public static long MaxAge(DateTimeOffset requiredAfter, DateTimeOffset now) =>
        Math.Max(0, (long)(now - requiredAfter).TotalSeconds);

    /// <summary>
    /// The sign-in cookie's claim proving that the sign-in was made fresh for one request (D36): <c>{time}|{hash}</c>, the
    /// time (Unix seconds) the fresh sign-in met and a SHA-256 of the return URL it was made for. Kept in the sign-in cookie
    /// only, never in tokens. The authorize endpoint accepts a fresh sign-in (<c>prompt=login</c>, <c>max_age</c>,
    /// <see cref="Parameter"/>) only with this claim for the very request it is answering: the sign-in's own time
    /// (<c>auth_time</c>) says when this server signed the browser in, which a provider's single sign-on session can do
    /// without the user.
    /// </summary>
    public const string ProofClaim = "jeffops:fresh";

    /// <summary>
    /// Whether a provider's authentication time meets the requirement: true without one; false when the provider says it
    /// authenticated the user earlier. A provider that doesn't say was asked with <c>prompt=login</c>, which it must honour.
    /// </summary>
    public static bool ProviderAuthenticatedInTime(DateTimeOffset? providerAuthenticatedAt, DateTimeOffset? requiredAfter) =>
        ProviderAuthenticatedInTime(providerAuthenticatedAt, requiredAfter, requireAuthenticationTime: false);

    /// <summary>
    /// As <see cref="ProviderAuthenticatedInTime(DateTimeOffset?, DateTimeOffset?)"/>; with
    /// <paramref name="requireAuthenticationTime"/>, a provider that doesn't say when it authenticated the user fails a fresh
    /// round instead of being trusted to have honoured <c>prompt=login</c> (per provider, <c>RequireAuthTime</c>).
    /// </summary>
    public static bool ProviderAuthenticatedInTime(DateTimeOffset? providerAuthenticatedAt, DateTimeOffset? requiredAfter, bool requireAuthenticationTime) =>
        requiredAfter is not { } required
        || (providerAuthenticatedAt is { } at ? at >= required - ClockSkew : !requireAuthenticationTime);

    /// <summary>
    /// Adds the <see cref="ProofClaim"/> to a sign-in principal: it was made fresh, at or after <paramref name="satisfiedAt"/>,
    /// for <paramref name="returnUrl"/> (local, exactly as the browser will request it). Call it only for a sign-in the user
    /// took part in: a local password or passkey sign-in, or a provider's answer to a fresh round
    /// (<see cref="RequiredAfter"/> non-null and <see cref="ProviderAuthenticatedInTime(DateTimeOffset?, DateTimeOffset?, bool)"/>
    /// passed), never a silent one. Any earlier proof is replaced.
    /// </summary>
    public static ClaimsPrincipal Stamp(ClaimsPrincipal principal, DateTimeOffset satisfiedAt, string returnUrl)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(returnUrl);
        if (principal.Identity is not ClaimsIdentity identity)
        {
            throw new ArgumentException("The sign-in principal has no claims identity.", nameof(principal));
        }

        foreach (var earlier in identity.FindAll(ProofClaim).ToList())
        {
            identity.RemoveClaim(earlier);
        }

        identity.AddClaim(new Claim(
            ProofClaim,
            string.Create(CultureInfo.InvariantCulture, $"{satisfiedAt.ToUnixTimeSeconds()}|{Hash(returnUrl)}"),
            ClaimValueTypes.String));
        return principal;
    }

    /// <summary>
    /// Whether <paramref name="principal"/> was made fresh (<see cref="Stamp"/>) for <paramref name="requestUrl"/>, the request
    /// being answered (path base, path and query as received), at or after <paramref name="requiredAfter"/>. False without the
    /// claim, for another URL, or for an earlier time.
    /// </summary>
    public static bool Proves(ClaimsPrincipal? principal, DateTimeOffset requiredAfter, string requestUrl)
    {
        ArgumentNullException.ThrowIfNull(requestUrl);
        if (principal?.FindAll(ProofClaim).ToList() is not [var claim])
        {
            return false;
        }

        var separator = claim.Value.IndexOf('|', StringComparison.Ordinal);
        return separator > 0
            && long.TryParse(claim.Value.AsSpan(0, separator), NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)
            && seconds >= requiredAfter.ToUnixTimeSeconds()
            && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(claim.Value[(separator + 1)..]), Encoding.ASCII.GetBytes(Hash(requestUrl)));
    }

    /// <summary>
    /// The time a sign-in was made fresh at (<see cref="Stamp"/>), whatever request it was for; null without a proof. For a
    /// check that can't be bound to a URL (the device confirmation is a form post); everything else uses <see cref="Proves"/>.
    /// </summary>
    public static DateTimeOffset? ProvedAt(ClaimsPrincipal? principal) =>
        principal?.FindAll(ProofClaim).ToList() is [var claim]
        && claim.Value.IndexOf('|', StringComparison.Ordinal) is > 0 and var separator
        && long.TryParse(claim.Value.AsSpan(0, separator), NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;

    private static string Hash(string url) => Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(url)));

    /// <summary>An <c>auth_time</c> claim value (Unix seconds) as a time; null when absent or not a number.</summary>
    public static DateTimeOffset? AuthTime(string? value) =>
        long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) ? DateTimeOffset.FromUnixTimeSeconds(seconds) : null;
}
