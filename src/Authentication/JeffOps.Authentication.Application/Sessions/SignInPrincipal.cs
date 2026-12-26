using System.Globalization;
using System.Security.Claims;
using JeffOps.Authentication.Abstractions.Claims;
using JeffOps.Authentication.Domain.Sessions;

namespace JeffOps.Authentication.Application.Sessions;

/// <summary>
/// The principal the login UI or a federation callback signs in with the sign-in scheme. The authorize endpoint reads it:
/// the account id, how the user authenticated, and when. Use <see cref="Create"/> so the claims match.
/// </summary>
public static class SignInPrincipal
{
    /// <summary>
    /// The provider the user signed in through (a provider name, or <c>local</c>). Kept in the sign-in cookie only, never in
    /// tokens: the authorize endpoint checks it against the client's <c>Providers</c>.
    /// </summary>
    public const string ProviderClaim = "jeffops:idp";

    public static ClaimsPrincipal Create(
        Guid accountId,
        AuthenticationStrength strength,
        DateTimeOffset signedInAt,
        ClaimNames names,
        string authenticationType,
        string? provider = null,
        IEnumerable<Claim>? upstream = null)
    {
        ArgumentNullException.ThrowIfNull(strength);
        ArgumentNullException.ThrowIfNull(names);

        var claims = new List<Claim>
        {
            new(names.Subject, accountId.ToString()),
            new(names.AuthenticationTime, signedInAt.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64),

            // A new session per sign-in: its tokens carry it (sid), and signing out ends exactly this one.
            new(names.SessionId, Guid.NewGuid().ToString("N")),
        };
        claims.AddRange(strength.Methods.Select(method => new Claim(names.AuthenticationMethods, method)));
        if (!string.IsNullOrEmpty(provider))
        {
            claims.Add(new Claim(ProviderClaim, provider));
        }

        // What first-party clients may receive of the provider's answer (Federation.UpstreamIdentity).
        claims.AddRange(upstream ?? []);

        return new ClaimsPrincipal(new ClaimsIdentity(claims, authenticationType, names.Name, "role"));
    }

    /// <summary>The session of a sign-in (or of a token issued for it), or null for one made before sessions had ids.</summary>
    public static string? SessionId(ClaimsPrincipal? principal, ClaimNames names)
    {
        ArgumentNullException.ThrowIfNull(names);
        return principal?.FindFirst(names.SessionId)?.Value is { Length: > 0 and <= 64 } sessionId ? sessionId : null;
    }

    /// <summary>The provider a sign-in came through, or null for one made before sign-ins recorded it.</summary>
    public static string? ProviderOf(ClaimsPrincipal? principal) => principal?.FindFirst(ProviderClaim)?.Value;

    public static DateTimeOffset? SignedInAt(ClaimsPrincipal? principal, ClaimNames names)
    {
        ArgumentNullException.ThrowIfNull(names);
        return long.TryParse(principal?.FindFirst(names.AuthenticationTime)?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;
    }

    /// <summary>
    /// The sign-in cookie's claim for when the user last actually authenticated (D37), as against when this server signed the
    /// browser in (the cookie's <c>auth_time</c>, <see cref="SignedInAt"/>, which the session's lifetime and revocation count
    /// from). A provider's callback sets it from the provider's own authentication time (<c>auth_time</c>, SAML
    /// <c>AuthnInstant</c>), so a callback the provider answered from its single sign-on session doesn't make the user look
    /// freshly authenticated. Absent (local sign-ins, sign-ins from before), it is the sign-in time.
    /// </summary>
    public const string AuthenticatedAtClaim = "jeffops:authenticated_at";

    /// <summary>
    /// The claim issued tokens carry for when the session's sign-in happened (D37): their <c>auth_time</c> is when the user
    /// authenticated, which may be earlier. A refresh counts the session's lifetime and revocation from this one, or from
    /// <c>auth_time</c> for tokens issued before it existed.
    /// </summary>
    public const string SessionSignedInClaim = "jeffops:signed_in";

    /// <summary>Records when the user last actually authenticated (<see cref="AuthenticatedAtClaim"/>), replacing any earlier value.</summary>
    public static ClaimsPrincipal WithAuthenticatedAt(ClaimsPrincipal principal, DateTimeOffset authenticatedAt)
    {
        ArgumentNullException.ThrowIfNull(principal);
        if (principal.Identity is not ClaimsIdentity identity)
        {
            throw new ArgumentException("The sign-in principal has no claims identity.", nameof(principal));
        }

        foreach (var earlier in identity.FindAll(AuthenticatedAtClaim).ToList())
        {
            identity.RemoveClaim(earlier);
        }

        identity.AddClaim(new Claim(AuthenticatedAtClaim, authenticatedAt.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64));
        return principal;
    }

    /// <summary>
    /// When the user last actually authenticated (<see cref="AuthenticatedAtClaim"/>), never later than the sign-in; the sign-in
    /// time when the claim is absent; null without a sign-in time.
    /// </summary>
    public static DateTimeOffset? AuthenticatedAt(ClaimsPrincipal? principal, ClaimNames names)
    {
        if (SignedInAt(principal, names) is not { } signedInAt)
        {
            return null;
        }

        return long.TryParse(principal?.FindFirst(AuthenticatedAtClaim)?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var seconds)
            && DateTimeOffset.FromUnixTimeSeconds(Math.Clamp(seconds, 0, 253402300799)) is var at && at < signedInAt
                ? at
                : signedInAt;
    }

    /// <summary>
    /// When a provider's callback says the user authenticated (D37): the provider's own time when it gives one (never later than
    /// <paramref name="now"/>); without one, now for the answer to a fresh round (the provider was asked to authenticate the
    /// user again), and otherwise no later than <paramref name="existing"/> (the browser's sign-in to the same account), so an
    /// answer that may have come from the provider's session never looks fresher than what was there.
    /// </summary>
    public static DateTimeOffset ProviderAuthenticatedAt(DateTimeOffset? providerAuthenticatedAt, DateTimeOffset now, bool freshRound, DateTimeOffset? existing) =>
        providerAuthenticatedAt is { } at ? (at < now ? at : now)
        : freshRound ? now
        : existing is { } before && before < now ? before
        : now;
}
