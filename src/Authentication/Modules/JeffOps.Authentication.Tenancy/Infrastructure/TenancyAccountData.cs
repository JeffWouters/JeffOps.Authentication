using JeffOps.Authentication.Application.Abstractions;
using JeffOps.Authentication.Tenancy.Domain;
using Microsoft.EntityFrameworkCore;

namespace JeffOps.Authentication.Tenancy.Infrastructure;

/// <summary>
/// A deleted account's memberships, and the email address on the invitations it accepted. The only administrator of a tenant
/// that isn't deleted can't be deleted (the tenant would have no one to run it); who created, invited or accepted what stays
/// recorded, by account id. A membership is also access (<see cref="IAccountAccessEvidence"/>): an account with one is never
/// deleted for having received none.
/// </summary>
internal sealed class TenancyAccountData(TenancyDbContext db) : IAccountDataEraser, IAccountAccessEvidence
{
    public const string LastTenantAdmin = "last_tenant_admin";

    public async Task<AccountDeletionBlocker?> BlockerAsync(Guid accountId, CancellationToken cancellationToken)
    {
        var administered = db.Memberships.Where(membership => membership.AccountId == accountId && membership.Role == MembershipRole.Admin)
            .Select(membership => membership.TenantId);
        var alone = await db.Tenants
            .Where(tenant => administered.Contains(tenant.Id)
                && tenant.Status != TenantStatus.Deleted
                && !db.Memberships.Any(other => other.TenantId == tenant.Id && other.Role == MembershipRole.Admin && other.AccountId != accountId))
            .Select(tenant => tenant.Name)
            .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);

        return alone is null
            ? null
            : new AccountDeletionBlocker(LastTenantAdmin, $"This account is the only administrator of {alone}. Make someone else an administrator first.");
    }

    public async Task EraseAsync(Guid accountId, CancellationToken cancellationToken)
    {
        await db.Memberships.Where(membership => membership.AccountId == accountId).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);

        // The address an accepted invitation was sent to is the account's: it goes, the invitation stays (by id) as the record
        // of who joined.
        await db.Invitations.Where(invitation => invitation.AcceptedBy == accountId && invitation.Email != null)
            .ExecuteUpdateAsync(set => set.SetProperty(invitation => invitation.Email, (string?)null), cancellationToken).ConfigureAwait(false);
    }

    public Task<bool> HasAccessAsync(Guid accountId, CancellationToken cancellationToken) =>
        db.Memberships.AnyAsync(membership => membership.AccountId == accountId, cancellationToken);
}
