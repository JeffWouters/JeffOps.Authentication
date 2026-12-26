using System.Globalization;
using System.Security.Claims;
using JeffOps.Authentication.Abstractions.Access;
using JeffOps.Authentication.Abstractions.Claims;
using JeffOps.Authentication.Abstractions.Tenancy;
using JeffOps.Authentication.Domain.Accounts;
using JeffOps.Authentication.Domain.Sessions;
using JeffOps.Authentication.SharedKernel.Results;
using Microsoft.Extensions.Options;

namespace JeffOps.Authentication.Application.Sessions;

/// <summary>The tenant a session is issued in, with what the directory said about it.</summary>
public sealed record TenantStanding(TenantMembership? Membership, TenantInfo? Tenant)
{
    public static TenantStanding None { get; } = new(null, null);

    public Guid? OrganizationId => Membership?.OrganizationId ?? Tenant?.OrganizationId;
}

/// <summary>
/// Builds session claims from live state: the account, its authentication strength and its tenant standing. Every grant that
/// issues a user token goes through here, so claims are never copied from an older token (docs/DESIGN.md §7.6).
/// </summary>
public sealed class SessionBuilder(ITenantDirectory tenants, ClaimNames names, IOptions<TokenServerOptions> options, TimeProvider time)
{
    private MfaPolicy Mfa => new(options.Value.Mfa.RequireForSignIn, options.Value.Mfa.RequireForSensitiveActions, options.Value.Mfa.StepUpMaxAge);

    /// <summary>
    /// The account's tenant standing: in <paramref name="boundTenant"/> when given (it must still hold an active membership
    /// there), otherwise in its first membership whose tenant accepts sessions. No memberships at all is a valid, tenant-less
    /// session.
    /// </summary>
    public async Task<Result<TenantStanding>> StandingAsync(Guid accountId, Guid? boundTenant, CancellationToken cancellationToken)
    {
        var found = await MembershipsAsync(accountId, cancellationToken).ConfigureAwait(false);
        if (found.IsFailure)
        {
            return found.Error;
        }

        var memberships = found.Value;
        if (boundTenant is { } bound)
        {
            var held = memberships.FirstOrDefault(membership => membership.TenantId == bound);
            if (held is null)
            {
                return Error.Unauthorized(GrantErrors.NoMembership, "The account no longer has a membership in this tenant.");
            }

            return await StandingInAsync(held, cancellationToken).ConfigureAwait(false);
        }

        foreach (var membership in memberships)
        {
            var standing = await StandingInAsync(membership, cancellationToken).ConfigureAwait(false);
            if (standing.IsSuccess || standing.Error.Type == ErrorType.Unavailable)
            {
                return standing;
            }
        }

        return memberships.Count == 0
            ? TenantStanding.None
            : Error.Unauthorized(GrantErrors.TenantInactive, "The account's tenant is no longer active.");
    }

    /// <summary>Every active membership of the account, live from the tenant directory.</summary>
    public async Task<Result<IReadOnlyList<TenantMembership>>> MembershipsAsync(Guid accountId, CancellationToken cancellationToken)
    {
        try
        {
            return Result.Success(await tenants.GetMembershipsAsync(accountId, cancellationToken).ConfigureAwait(false));
        }
#pragma warning disable CA1031 // Any directory failure is an outage, reported so clients retry rather than sign out.
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
#pragma warning restore CA1031
        {
            return Unavailable();
        }
    }

    /// <summary>The claims of an interactive user session.</summary>
    public List<Claim> UserClaims(Account account, AuthenticationStrength strength, DateTimeOffset signedInAt, TenantStanding standing) =>
        UserClaims(account, strength, signedInAt, standing, authenticatedAt: null);

    /// <summary>
    /// The claims of an interactive user session (D37): <c>auth_time</c> is this server's sign-in
    /// (<paramref name="signedInAt"/>, which the session's lifetime and revocation count from); when the user actually
    /// authenticated (<paramref name="authenticatedAt"/>, never later than the sign-in; null: the sign-in) goes in
    /// <see cref="SignInPrincipal.AuthenticatedAtClaim"/> and decides step-up. With <paramref name="authenticationTimeUnknown"/>,
    /// that claim is left out and there is no step-up.
    /// </summary>
    public List<Claim> UserClaims(
        Account account, AuthenticationStrength strength, DateTimeOffset signedInAt, TenantStanding standing, DateTimeOffset? authenticatedAt, bool authenticationTimeUnknown = false)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(strength);
        ArgumentNullException.ThrowIfNull(standing);

        var authenticated = authenticatedAt is { } at && at < signedInAt ? at : signedInAt;
        var claims = new List<Claim>
        {
            new(names.Subject, account.Id.ToString()),
            new(names.Email, account.Email),
            new(EmailVerifiedClaim.Type, EmailVerifiedClaim.Value(account.EmailVerified), System.Security.Claims.ClaimValueTypes.Boolean),
            new(names.AuthenticationTime, signedInAt.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64),
        };

        if (!authenticationTimeUnknown)
        {
            claims.Add(new(SignInPrincipal.AuthenticatedAtClaim, authenticated.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64));
        }

        if (!string.IsNullOrEmpty(account.DisplayName))
        {
            claims.Add(new Claim(names.Name, account.DisplayName));
        }

        claims.AddRange(strength.Methods.Select(method => new Claim(names.AuthenticationMethods, method)));

        // Step-up only while the multi-factor sign-in is recent (MfaOptions.StepUpMaxAge): a refresh later drops it.
        if (!authenticationTimeUnknown && Mfa.SatisfiesStepUp(strength, authenticated, time.GetUtcNow()))
        {
            claims.Add(new Claim(names.StepUp, names.StepUpSatisfied));
        }

        AddTenantClaims(claims, standing);
        return claims;
    }

    public void AddTenantClaims(List<Claim> claims, TenantStanding standing)
    {
        ArgumentNullException.ThrowIfNull(claims);
        ArgumentNullException.ThrowIfNull(standing);

        // Service and Delegated describe tokens this server issues (client credentials, tenant switch), never a person's
        // membership: a directory answering them for a user is treated as a plain tenant member.
        var level = standing.Membership?.Level ?? AccessLevel.Tenant;
        if (level is AccessLevel.Service or AccessLevel.Delegated)
        {
            level = AccessLevel.Tenant;
        }

        claims.Add(new Claim(names.Level, level.ToString()));
        if (standing.Membership is { } membership)
        {
            claims.Add(new Claim(names.Tenant, membership.TenantId.ToString()));
            if (membership.WorkspaceId is { } workspace)
            {
                claims.Add(new Claim(names.Workspace, workspace.ToString()));
            }
        }

        if (standing.OrganizationId is { } organization)
        {
            claims.Add(new Claim(names.Organization, organization.ToString()));
        }
    }

    public bool AllowsSignIn(AuthenticationStrength strength) => Mfa.AllowsSignIn(strength);

    public bool SatisfiesStepUp(AuthenticationStrength strength) => Mfa.SatisfiesStepUp(strength);

    private async Task<Result<TenantStanding>> StandingInAsync(TenantMembership membership, CancellationToken cancellationToken)
    {
        TenantInfo? tenant;
        try
        {
            tenant = await tenants.FindTenantAsync(membership.TenantId, cancellationToken).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // See StandingAsync.
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
#pragma warning restore CA1031
        {
            return Unavailable();
        }

        return tenant is { AcceptsSessions: true }
            ? new TenantStanding(membership, tenant)
            : Error.Unauthorized(GrantErrors.TenantInactive, "The account's tenant is no longer active.");
    }

    private static Error Unavailable() =>
        Error.Unavailable(GrantErrors.DirectoryUnavailable, "The tenant directory is unavailable. Try again.");
}
