using System.Security.Claims;
using JeffOps.Authentication.Abstractions.Claims;
using JeffOps.Authentication.Application.Sessions;
using JeffOps.Authentication.Domain.Accounts;

namespace JeffOps.Authentication.Application.Federation;

/// <summary>
/// The identity a user signed in with at an external provider, for first-party clients that need it
/// (<see cref="ClientDefinition.ForwardUpstreamIdentity"/>, <see cref="ClientDefinition.UpstreamClaims"/>): the provider
/// (<c>idp</c>), its issuer and the user's subject there (<c>idp_iss</c>, <c>idp_sub</c>; for Entra the directory's issuer
/// and the user's <c>oid</c>), and chosen claims of the provider's answer (for example <c>groups</c>, <c>wids</c>). They go
/// into access tokens only, and only for sign-ins through a provider configured on this server: never a provider a tenant
/// registered (its issuer and claims are the tenant's to choose), never a local account. <c>idp</c> comes along with
/// anything forwarded, so a refresh knows where the claims came from.
/// </summary>
public static class UpstreamIdentity
{
    /// <summary>The claim naming the provider the user signed in with.</summary>
    public const string ProviderClaim = "idp";

    /// <summary>The claim with the provider's issuer, as this server links logins (lowercase, no trailing slash).</summary>
    public const string IssuerClaim = "idp_iss";

    /// <summary>The claim with the user's subject at the provider, as this server links logins (lowercase).</summary>
    public const string SubjectClaim = "idp_sub";

    /// <summary>
    /// Added to a claim type the provider left out because there were too many values (Entra's group overage: more than 200
    /// groups, <c>_claim_names</c> points to Graph instead): <c>groups_overage</c> = <c>true</c> tells the client the list is
    /// missing, not empty (AUTHN-21). Forwarded wherever its claim type is.
    /// </summary>
    public const string OverageSuffix = "_overage";

    /// <summary>Whether <paramref name="providerClaims"/> left <paramref name="claimType"/> out for having too many values.</summary>
    public static bool IsOverage(ClaimsPrincipal providerClaims, string claimType)
    {
        ArgumentNullException.ThrowIfNull(providerClaims);
        if (providerClaims.FindFirst(claimType) is not null || providerClaims.FindFirst("_claim_names")?.Value is not { Length: > 0 } names)
        {
            return false;
        }

        try
        {
            using var document = System.Text.Json.JsonDocument.Parse(names);
            return document.RootElement.ValueKind == System.Text.Json.JsonValueKind.Object && document.RootElement.TryGetProperty(claimType, out _);
        }
        catch (System.Text.Json.JsonException)
        {
            return false;
        }
    }

    /// <summary>In the sign-in cookie the upstream claims carry this prefix, so nothing mistakes them for the session's own.</summary>
    private const string SignInPrefix = "jeffops:upstream:";

    /// <summary>Claim types a client can't receive from upstream: they belong to this server's tokens.</summary>
    private static readonly HashSet<string> Protocol = new(StringComparer.Ordinal)
    {
        "iss", "aud", "exp", "nbf", "iat", "jti", "azp", "client_id", "scope", "cnf", "oi_au_id", "oi_tkn_id", "acr", EmailVerifiedClaim.Type,
        ProviderClaim, IssuerClaim, SubjectClaim,
    };

    /// <summary>Whether <paramref name="claimType"/> is this server's own (it can't be taken from a provider).</summary>
    public static bool IsReserved(string claimType, ClaimNames names)
    {
        ArgumentNullException.ThrowIfNull(names);
        return string.IsNullOrWhiteSpace(claimType)
            || claimType.StartsWith("jeffops:", StringComparison.Ordinal)
            || Protocol.Contains(claimType)
            || claimType == names.Subject || claimType == names.Tenant || claimType == names.Organization || claimType == names.Workspace
            || claimType == names.Level || claimType == names.ActingTenant || claimType == names.ServicePermission || claimType == names.PatCeiling
            || claimType == names.DelegationScope || claimType == names.StepUp || claimType == names.AuthenticationMethods
            || claimType == names.AuthenticationTime || claimType == names.AuthenticatedAt || claimType == names.CredentialType || claimType == names.Email || claimType == names.Name
            || claimType == names.SessionId || names.IsImpersonationMarker(claimType);
    }

    /// <summary>
    /// What the sign-in cookie keeps of an external sign-in: the provider's issuer and the user's subject there, and the
    /// provider's claims of <paramref name="claimTypes"/>. Nothing for a provider a tenant registered.
    /// </summary>
    public static IEnumerable<Claim> Capture(string provider, ExternalLoginKey login, ClaimsPrincipal providerClaims, IEnumerable<string> claimTypes)
    {
        ArgumentNullException.ThrowIfNull(login);
        ArgumentNullException.ThrowIfNull(providerClaims);
        ArgumentNullException.ThrowIfNull(claimTypes);
        if (string.IsNullOrEmpty(provider) || TenantProviderNames.IsTenantProvider(provider))
        {
            yield break;
        }

        yield return new Claim(SignInPrefix + IssuerClaim, login.Issuer);
        yield return new Claim(SignInPrefix + SubjectClaim, login.Subject);
        foreach (var type in claimTypes.Distinct(StringComparer.Ordinal))
        {
            foreach (var claim in providerClaims.FindAll(type))
            {
                yield return new Claim(SignInPrefix + type, claim.Value, claim.ValueType);
            }

            if (IsOverage(providerClaims, type))
            {
                yield return new Claim(SignInPrefix + type + OverageSuffix, "true");
            }
        }
    }

    /// <summary>
    /// The sign-in cookie's record of the provider login it came from, for every provider (a tenant's too, whose identity is
    /// otherwise not kept): a SHA-256 of issuer and subject. Cookie only, never in tokens.
    /// </summary>
    public const string LoginClaim = "jeffops:login";

    /// <summary>Records on a sign-in principal the provider login it came from (<see cref="LoginClaim"/>).</summary>
    public static ClaimsPrincipal BindLogin(ClaimsPrincipal signIn, ExternalLoginKey login)
    {
        ArgumentNullException.ThrowIfNull(signIn);
        ArgumentNullException.ThrowIfNull(login);
        if (signIn.Identity is ClaimsIdentity identity && identity.FindFirst(LoginClaim) is null)
        {
            identity.AddClaim(new Claim(LoginClaim, LoginHash(login)));
        }

        return signIn;
    }

    /// <summary>Whether a sign-in (the sign-in cookie's principal) came from <paramref name="login"/> at its provider.</summary>
    public static bool IsLogin(ClaimsPrincipal? signIn, ExternalLoginKey login)
    {
        ArgumentNullException.ThrowIfNull(login);
        if (signIn?.FindFirst(LoginClaim)?.Value is { Length: > 0 } hash)
        {
            return string.Equals(hash, LoginHash(login), StringComparison.Ordinal);
        }

        return signIn?.FindFirst(SignInPrefix + IssuerClaim)?.Value is { Length: > 0 } issuer
            && signIn.FindFirst(SignInPrefix + SubjectClaim)?.Value is { Length: > 0 } subject
            && string.Equals(issuer, login.Issuer, StringComparison.Ordinal)
            && string.Equals(subject, login.Subject, StringComparison.Ordinal);
    }

    /// <summary>
    /// When the browser's current sign-in says the user authenticated, if a provider's new answer may reuse it (D37): only for
    /// the same account, through the same provider and the same login there, and not when the new answer is multi-factor and
    /// the current sign-in wasn't. Otherwise null (unknown): the new answer gets nothing from the cookie.
    /// </summary>
    public static DateTimeOffset? ReusableAuthenticatedAt(ClaimsPrincipal? current, ClaimsPrincipal next, ClaimNames names, ExternalLoginKey login)
    {
        ArgumentNullException.ThrowIfNull(next);
        ArgumentNullException.ThrowIfNull(names);
        ArgumentNullException.ThrowIfNull(login);
        var nextStrength = new Domain.Sessions.AuthenticationStrength(next.FindAll(names.AuthenticationMethods).Select(claim => claim.Value));
        var currentStrength = new Domain.Sessions.AuthenticationStrength((current?.FindAll(names.AuthenticationMethods) ?? []).Select(claim => claim.Value));
        return current is not null
            && current.FindFirst(names.Subject)?.Value is { Length: > 0 } subject
            && string.Equals(subject, next.FindFirst(names.Subject)?.Value, StringComparison.Ordinal)
            && SignInPrincipal.ProviderOf(current) is { } provider
            && string.Equals(provider, SignInPrincipal.ProviderOf(next), StringComparison.Ordinal)
            && IsLogin(current, login)
            && (!nextStrength.IsMultiFactor || currentStrength.IsMultiFactor)
                ? SignInPrincipal.AuthenticatedAt(current, names)
                : null;
    }

    private static string LoginHash(ExternalLoginKey login) =>
        Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes($"{login.Issuer}\n{login.Subject}")));

    /// <summary>The upstream claims <paramref name="client"/> gets from a sign-in (the sign-in cookie's principal).</summary>
    public static IReadOnlyList<Claim> FromSignIn(ClaimsPrincipal? signIn, ClientDefinition? client, ClaimNames names)
    {
        var provider = SignInPrincipal.ProviderOf(signIn);
        if (signIn is null || client is null || !Forwards(provider))
        {
            return [];
        }

        var claims = new List<Claim>();
        if (client.ForwardUpstreamIdentity
            && signIn.FindFirst(SignInPrefix + IssuerClaim)?.Value is { Length: > 0 } issuer
            && signIn.FindFirst(SignInPrefix + SubjectClaim)?.Value is { Length: > 0 } subject)
        {
            claims.Add(new Claim(IssuerClaim, issuer));
            claims.Add(new Claim(SubjectClaim, subject));
        }

        foreach (var type in Allowed(client, names).SelectMany(WithOverage))
        {
            claims.AddRange(signIn.FindAll(SignInPrefix + type).Select(claim => new Claim(type, claim.Value, claim.ValueType)));
        }

        if (claims.Count > 0)
        {
            claims.Insert(0, new Claim(ProviderClaim, provider!));
        }

        return claims;
    }

    /// <summary>
    /// The upstream claims <paramref name="client"/> keeps on a refresh: those the stored grant carries, within what the client
    /// may receive now (its settings may have changed since the sign-in).
    /// </summary>
    public static IReadOnlyList<Claim> FromGrant(ClaimsPrincipal stored, ClientDefinition? client, ClaimNames names)
    {
        ArgumentNullException.ThrowIfNull(stored);
        if (client is null || !Forwards(stored.FindFirst(ProviderClaim)?.Value))
        {
            return [];
        }

        var claims = new List<Claim>();
        if (client.ForwardUpstreamIdentity)
        {
            claims.AddRange(stored.FindAll(claim => claim.Type is IssuerClaim or SubjectClaim).Select(claim => new Claim(claim.Type, claim.Value)));
        }

        foreach (var type in Allowed(client, names).SelectMany(WithOverage))
        {
            claims.AddRange(stored.FindAll(type).Select(claim => new Claim(type, claim.Value, claim.ValueType)));
        }

        if (claims.Count > 0)
        {
            claims.Insert(0, new Claim(ProviderClaim, stored.FindFirst(ProviderClaim)!.Value));
        }

        return claims;
    }

    /// <summary>
    /// The claim types checked again with the provider (<see cref="IProviderSessionChecks"/>): every type a client takes from
    /// upstream, except the authentication contexts (they describe the sign-in, not the user, and a refresh doesn't repeat them).
    /// </summary>
    public static IReadOnlyCollection<string> RefreshableTypes(TokenServerOptions options, ClaimNames names)
    {
        ArgumentNullException.ThrowIfNull(options);
        return [.. options.Clients.SelectMany(client => client.UpstreamClaims)
            .Where(type => !IsReserved(type, names) && !AuthenticationContexts.ProviderClaims.Contains(type))
            .Distinct(StringComparer.Ordinal)];
    }

    /// <summary>
    /// <paramref name="upstream"/> (what a client gets from the sign-in or its grant) with the provider's latest values of
    /// the checked claim types in place of the old ones: a role the provider withdrew is gone, a new one is there. Unchanged
    /// when nothing is forwarded or no check has returned values.
    /// </summary>
    public static IReadOnlyList<Claim> Refreshed(IReadOnlyList<Claim> upstream, IReadOnlyDictionary<string, IReadOnlyList<string>>? latest, ClientDefinition? client, ClaimNames names)
    {
        ArgumentNullException.ThrowIfNull(upstream);
        if (latest is null || client is null || upstream.Count == 0)
        {
            return upstream;
        }

        var allowed = Allowed(client, names).SelectMany(WithOverage).ToHashSet(StringComparer.Ordinal);
        var refreshed = upstream.Where(claim => !latest.ContainsKey(claim.Type)).ToList();
        foreach (var (type, values) in latest)
        {
            if (allowed.Contains(type))
            {
                refreshed.AddRange(values.Select(value => new Claim(type, value)));
            }
        }

        return refreshed;
    }

    /// <summary>The values of the provider's <paramref name="claimType"/> the sign-in cookie kept.</summary>
    public static IEnumerable<string> SignInValues(ClaimsPrincipal? signIn, string claimType) =>
        signIn?.FindAll(SignInPrefix + claimType).Select(claim => claim.Value) ?? [];

    private static IEnumerable<string> WithOverage(string type) => [type, type + OverageSuffix];

    internal static bool Forwards(string? provider) =>
        !string.IsNullOrEmpty(provider) && provider != ClientProviders.Local && !TenantProviderNames.IsTenantProvider(provider);

    private static IEnumerable<string> Allowed(ClientDefinition client, ClaimNames names) =>
        client.UpstreamClaims.Where(type => !IsReserved(type, names)).Distinct(StringComparer.Ordinal);
}
