using JeffOps.Authentication.Application.Abstractions;
using JeffOps.Authentication.Domain.Accounts;
using JeffOps.Authentication.Domain.PersonalAccessTokens;
using JeffOps.Authentication.SharedKernel.Domain;
using Microsoft.EntityFrameworkCore;

namespace JeffOps.Authentication.Infrastructure.Persistence;

internal sealed class AccountRepository(AuthenticationDbContext db) : IAccountRepository
{
    public Task<Account?> FindAsync(Guid accountId, CancellationToken cancellationToken) =>
        db.Accounts.FirstOrDefaultAsync(account => account.Id == accountId, cancellationToken);

    public async Task<Account?> FindByEmailAsync(string email, CancellationToken cancellationToken)
    {
        // Ordered in memory: DateTimeOffset ordering isn't translatable on every provider, and the match set is tiny.
        var normalized = Account.NormalizeEmail(email ?? string.Empty);
        var matches = await db.Accounts.Where(account => account.Email == normalized).ToListAsync(cancellationToken).ConfigureAwait(false);
        return matches.OrderBy(account => account.CreatedAt).FirstOrDefault();
    }

    public async Task<IReadOnlyList<Guid>> FindIdsByEmailAsync(string email, CancellationToken cancellationToken)
    {
        var normalized = Account.NormalizeEmail(email ?? string.Empty);
        var matches = await db.Accounts.Where(account => account.Email == normalized)
            .Select(account => new { account.Id, account.CreatedAt })
            .ToListAsync(cancellationToken).ConfigureAwait(false);
        return [.. matches.OrderBy(account => account.CreatedAt).Select(account => account.Id)];
    }

    public async Task<Account?> FindByExternalLoginAsync(ExternalLoginKey login, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(login);

        var accountId = await db.ExternalLogins
            .Where(link => link.Issuer == login.Issuer && link.Subject == login.Subject)
            .Select(link => (Guid?)link.AccountId)
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);

        return accountId is { } id ? await FindAsync(id, cancellationToken).ConfigureAwait(false) : null;
    }

    public async Task<IReadOnlyDictionary<Guid, string>> FindEmailsAsync(IReadOnlyCollection<Guid> accountIds, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(accountIds);
        return accountIds.Count == 0
            ? new Dictionary<Guid, string>()
            : await db.Accounts.Where(account => accountIds.Contains(account.Id))
                .Select(account => new { account.Id, account.Email })
                .ToDictionaryAsync(account => account.Id, account => account.Email, cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<Account>> ListToWarnOfDeletionAsync(DateTimeOffset inactiveSince, DateTimeOffset queuedBefore, int max, CancellationToken cancellationToken) =>
        await db.Accounts
            .Where(account => account.DeletionNoticeSentAt == null && account.LastActiveAt <= inactiveSince
                && (account.DeletionWarnedAt == null || account.DeletionWarnedAt <= queuedBefore))
            .OrderBy(account => account.LastActiveAt)
            .Take(max)
            .ToListAsync(cancellationToken).ConfigureAwait(false);

    public async Task<IReadOnlyList<Account>> ListDueForDeletionAsync(DateTimeOffset inactiveSince, DateTimeOffset warnedBefore, int max, CancellationToken cancellationToken) =>
        await db.Accounts
            .Where(account => account.DeletionNoticeSentAt != null && account.DeletionNoticeSentAt <= warnedBefore && account.LastActiveAt <= inactiveSince
                && account.DeletionNoticeSentAt >= account.LastActiveAt)
            .OrderBy(account => account.DeletionWarnedAt)
            .Take(max)
            .ToListAsync(cancellationToken).ConfigureAwait(false);

    public async Task<IReadOnlyList<Account>> ListWithoutAccessAsync(DateTimeOffset createdBefore, int max, CancellationToken cancellationToken) =>
        await db.Accounts
            .Where(account => account.AccessSeenAt == null && account.LastActiveAt <= createdBefore)
            .OrderBy(account => account.LastActiveAt)
            .Take(max)
            .ToListAsync(cancellationToken).ConfigureAwait(false);

    public async Task<AccountRetentionState?> ReadRetentionStateAsync(Guid accountId, CancellationToken cancellationToken) =>
        await db.Accounts.AsNoTracking()
            .Where(account => account.Id == accountId)
            .Select(account => new AccountRetentionState(account.LastActiveAt, account.DeletionNoticeSentAt, account.AccessSeenAt))
            .FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);

    public async Task<bool> TryMarkNoticeSentAsync(Guid accountId, DateTimeOffset lastActiveAt, DateTimeOffset now, CancellationToken cancellationToken) =>
        await db.Accounts
            .Where(account => account.Id == accountId && account.DeletionNoticeSentAt == null && account.LastActiveAt == lastActiveAt)
            .ExecuteUpdateAsync(set => set
                .SetProperty(account => account.DeletionNoticeSentAt, now)
                .SetProperty(account => account.DeletionWarnedAt, now), cancellationToken).ConfigureAwait(false) == 1;

    public Task MarkAccessSeenAsync(Guid accountId, DateTimeOffset now, CancellationToken cancellationToken) =>
        db.Accounts
            .Where(account => account.Id == accountId && account.AccessSeenAt == null)
            .ExecuteUpdateAsync(set => set.SetProperty(account => account.AccessSeenAt, now), cancellationToken);

    public async Task<bool> TrySaveUseAsync(Account account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        var lastActiveAt = account.LastActiveAt;
        var warnedAt = account.DeletionWarnedAt;
        var noticeSentAt = account.DeletionNoticeSentAt;
        var accessSeenAt = account.AccessSeenAt;

        // One conditional statement: a sweep that claimed the account (Deleting) or deleted it wins, and this changes nothing.
        var saved = await db.Accounts
            .Where(stored => stored.Id == account.Id && stored.Status == AccountStatus.Active)
            .ExecuteUpdateAsync(set => set
                .SetProperty(stored => stored.LastActiveAt, lastActiveAt)
                .SetProperty(stored => stored.DeletionWarnedAt, warnedAt)
                .SetProperty(stored => stored.DeletionNoticeSentAt, noticeSentAt)
                .SetProperty(stored => stored.AccessSeenAt, accessSeenAt), cancellationToken).ConfigureAwait(false) == 1;

        // Saved (or refused): a later SaveChanges of this unit of work (a PAT's last use, say) doesn't write them again.
        var entry = db.Entry(account);
        if (entry.State == EntityState.Modified)
        {
            foreach (var property in new[] { nameof(Account.LastActiveAt), nameof(Account.DeletionWarnedAt), nameof(Account.DeletionNoticeSentAt), nameof(Account.AccessSeenAt) })
            {
                var tracked = entry.Property(property);
                tracked.OriginalValue = tracked.CurrentValue;
                tracked.IsModified = false;
            }
        }

        return saved;
    }

    public async Task<bool> TryClaimWithoutAccessAsync(Guid accountId, AccountStatus status, DateTimeOffset createdBefore, CancellationToken cancellationToken) =>
        await db.Accounts
            .Where(account => account.Id == accountId && account.Status == status && account.AccessSeenAt == null && account.LastActiveAt <= createdBefore)
            .ExecuteUpdateAsync(set => set.SetProperty(account => account.Status, AccountStatus.Deleting), cancellationToken).ConfigureAwait(false) == 1;

    public async Task<bool> TryClaimInactiveAsync(Guid accountId, AccountStatus status, DateTimeOffset inactiveSince, DateTimeOffset warnedBefore, CancellationToken cancellationToken) =>
        await db.Accounts
            .Where(account => account.Id == accountId && account.Status == status
                && account.DeletionNoticeSentAt != null && account.DeletionNoticeSentAt <= warnedBefore
                && account.LastActiveAt <= inactiveSince && account.DeletionNoticeSentAt >= account.LastActiveAt)
            .ExecuteUpdateAsync(set => set.SetProperty(account => account.Status, AccountStatus.Deleting), cancellationToken).ConfigureAwait(false) == 1;

    public Task ReleaseDeletionClaimAsync(Guid accountId, AccountStatus status, CancellationToken cancellationToken) =>
        db.Accounts
            .Where(account => account.Id == accountId && account.Status == AccountStatus.Deleting)
            .ExecuteUpdateAsync(set => set.SetProperty(account => account.Status, status), cancellationToken);

    public void Forget(Account account) => db.Entry(account).State = EntityState.Detached;

    public void Add(Account account) => db.Accounts.Add(account);

    public void Remove(Account account) => db.Accounts.Remove(account);
}

internal sealed class PersonalAccessTokenRepository(AuthenticationDbContext db) : IPersonalAccessTokenRepository
{
    public Task<PersonalAccessToken?> FindBySecretHashAsync(string secretHash, CancellationToken cancellationToken) =>
        db.PersonalAccessTokens.FirstOrDefaultAsync(token => token.SecretHash == secretHash, cancellationToken);

    public Task<PersonalAccessToken?> FindAsync(Guid tokenId, Guid accountId, CancellationToken cancellationToken) =>
        db.PersonalAccessTokens.FirstOrDefaultAsync(token => token.Id == tokenId && token.AccountId == accountId, cancellationToken);

    public async Task<IReadOnlyList<PersonalAccessToken>> ListForAccountAsync(Guid accountId, CancellationToken cancellationToken) =>
        await db.PersonalAccessTokens.Where(token => token.AccountId == accountId).ToListAsync(cancellationToken).ConfigureAwait(false);

    public void Add(PersonalAccessToken token) => db.PersonalAccessTokens.Add(token);
}

/// <summary>Saves, then dispatches the domain events raised by the saved aggregates.</summary>
internal sealed class EfUnitOfWork(AuthenticationDbContext db, IDomainEventDispatcher dispatcher) : IUnitOfWork
{
    public async Task SaveChangesAsync(CancellationToken cancellationToken)
    {
        var aggregates = db.ChangeTracker.Entries<IHasDomainEvents>()
            .Select(entry => entry.Entity)
            .Where(entity => entity.DomainEvents.Count > 0)
            .ToList();
        var events = aggregates.SelectMany(aggregate => aggregate.DomainEvents).ToList();

        await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

        foreach (var aggregate in aggregates)
        {
            aggregate.ClearDomainEvents();
        }

        await dispatcher.DispatchAsync(events, cancellationToken).ConfigureAwait(false);
    }
}
