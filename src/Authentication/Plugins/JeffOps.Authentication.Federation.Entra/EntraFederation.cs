using System.Security.Claims;
using JeffOps.Authentication.Application.DependencyInjection;
using JeffOps.Authentication.Application.Federation;
using JeffOps.Authentication.Domain.Accounts;
using JeffOps.Authentication.Federation.Oidc;
using JeffOps.Authentication.SharedKernel.Results;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace JeffOps.Authentication.Federation.Entra;

/// <summary>Microsoft Entra ID sign-in. Bound from <c>JeffOps:TokenServer:Federation:Providers:{name}</c>.</summary>
public sealed class EntraOptions
{
    /// <summary>The button label on the login page. Default: <c>Microsoft</c>.</summary>
    public string DisplayName { get; set; } = "Microsoft";

    /// <summary>The app registration's client id.</summary>
    public string? ClientId { get; set; }

    /// <summary>The app registration's client secret, when it uses one. Keep it out of source control.</summary>
    public string? ClientSecret { get; set; }

    /// <summary>
    /// Which directories may sign in: <c>organizations</c> (any work or school account, the default), <c>common</c> (also
    /// personal Microsoft accounts), <c>consumers</c>, or one tenant id for a single-tenant deployment.
    /// </summary>
    public string Tenant { get; set; } = "organizations";

    /// <summary>
    /// Scopes to request besides <c>openid</c>. Default (null or empty): <c>email</c> and <c>profile</c>. Use <c>profile</c> alone
    /// with an app registration that tenants consented to without <c>email</c>, so reusing it asks no one for consent again; the
    /// account's email then comes from <c>preferred_username</c>.
    /// </summary>
    public IList<string>? Scopes { get; set; }

    /// <summary>
    /// Check sessions started through this provider with Entra again at most this often, when their tokens are issued or
    /// refreshed: <c>offline_access</c> is requested, Entra's refresh token kept with the session, and when Entra refuses it
    /// (user disabled or deleted, sessions revoked, a Conditional Access condition or sign-in frequency no longer met) the
    /// session ends. Null (the default): never.
    /// </summary>
    public TimeSpan? SessionCheckInterval { get; set; }

    /// <summary>
    /// Refuse a fresh sign-in (<c>prompt=login</c>, <c>max_age</c>) whose ID token has no <c>auth_time</c>
    /// (<see cref="ExternalProviderInfo.RequireAuthTime"/>). Off by default: Entra sends <c>auth_time</c> only when the app
    /// registration lists it as an optional ID token claim; add that claim first, then turn this on.
    /// </summary>
    public bool RequireAuthTime { get; set; }
}

/// <summary>Registers Microsoft Entra ID as an external identity provider.</summary>
public static class EntraFederationExtensions
{
    /// <summary>
    /// Adds Microsoft Entra ID sign-in under <paramref name="name"/> (default <c>entra</c>), redirecting back to
    /// <c>signin/callback/{name}</c> — register that URL on the app registration. Accounts are linked on the directory and
    /// object id (<c>tid</c>, <c>oid</c>), never on email. Add the optional <c>amr</c> claim to the app registration's ID
    /// token so multi-factor sign-ins are recognised, or list the authentication contexts that require MFA in
    /// <c>JeffOps:TokenServer:Federation:MultiFactorAuthenticationContexts</c>.
    /// </summary>
    public static AuthenticationBuilder AddEntra(this AuthenticationBuilder builder, string name = "entra", Action<EntraOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);

        var options = new EntraOptions();
        builder.Configuration.GetSection($"{FederationOptions.SectionName}:Providers:{name}").Bind(options);
        configure?.Invoke(options);

        if (string.IsNullOrWhiteSpace(options.ClientId))
        {
            throw new InvalidOperationException($"Entra provider '{name}' needs a ClientId.");
        }

        if (options.SessionCheckInterval <= TimeSpan.Zero)
        {
            throw new InvalidOperationException($"Entra provider '{name}' needs a positive SessionCheckInterval.");
        }

        builder.AddOpenIddictClient().UseWebProviders().AddMicrosoft(microsoft =>
        {
            microsoft.SetProviderName(name)
                .SetProviderDisplayName(options.DisplayName)
                .SetClientId(options.ClientId)
                .SetTenant(options.Tenant)
                .SetRedirectUri(OidcFederationExtensions.CallbackPathPrefix + name)
                .AddScopes(options.Scopes is { Count: > 0 } scopes ? [.. scopes] : [Scopes.Email, Scopes.Profile]);

            if (options.SessionCheckInterval is not null)
            {
                microsoft.AddScopes(Scopes.OfflineAccess);
            }

            if (!string.IsNullOrEmpty(options.ClientSecret))
            {
                microsoft.SetClientSecret(options.ClientSecret);
            }
        });

        builder.Services.AddSingleton<IExternalIdentityMapper>(provider => new EntraIdentityMapper(
            // Entra's ID tokens, refreshed ones too, carry the roles, groups and account type it is configured to emit.
            new ExternalProviderInfo(name, options.DisplayName) { SessionCheckInterval = options.SessionCheckInterval, IdentityTokenClaims = ["wids", "groups", "roles", "acct"], RequireAuthTime = options.RequireAuthTime },
            provider.GetRequiredService<IOptions<FederationOptions>>()));
        return builder;
    }
}

/// <summary>Maps Entra ID claims to an <see cref="ExternalIdentity"/>.</summary>
public sealed class EntraIdentityMapper(ExternalProviderInfo provider, IOptions<FederationOptions> options) : IExternalIdentityMapper
{
    private const string TenantIdClaim = "tid";
    private const string ObjectIdClaim = "oid";
    private const string DomainOwnerVerifiedClaim = "xms_edov";

    /// <inheritdoc />
    public IReadOnlyCollection<ExternalProviderInfo> Providers { get; } = [provider];

    /// <inheritdoc />
    public Result<ExternalIdentity> Map(string provider, ClaimsPrincipal providerClaims)
    {
        ArgumentNullException.ThrowIfNull(providerClaims);

        var tenant = providerClaims.FindFirst(TenantIdClaim)?.Value;
        var objectId = providerClaims.FindFirst(ObjectIdClaim)?.Value;
        if (string.IsNullOrWhiteSpace(tenant) || string.IsNullOrWhiteSpace(objectId))
        {
            return Error.Unauthorized("provider_response_invalid", "Microsoft did not identify the directory and user (tid, oid).");
        }

        // Entra's email claim isn't verified for every account type, so it is used for contact only, never for linking. It
        // counts as verified (for the domain allow-list) only with the optional claim xms_edov: the domain's owner is verified.
        var email = providerClaims.FindFirst(Claims.Email)?.Value ?? providerClaims.FindFirst(Claims.PreferredUsername)?.Value;
        var domainOwnerVerified = providerClaims.FindFirst(Claims.Email) is not null
            && providerClaims.FindFirst(DomainOwnerVerifiedClaim)?.Value is "true" or "True" or "1";

        return new ExternalIdentity(
            provider,
            new ExternalLoginKey($"https://login.microsoftonline.com/{tenant}/v2.0", objectId),
            email,
            EmailVerified: domainOwnerVerified,
            providerClaims.FindFirst(Claims.Name)?.Value,
            OidcIdentityMapper.Strength(providerClaims, options.Value))
        {
            DirectoryId = tenant,
        };
    }
}
