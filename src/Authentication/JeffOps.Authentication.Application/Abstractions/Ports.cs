using JeffOps.Authentication.Domain.Accounts;
using JeffOps.Authentication.Domain.PersonalAccessTokens;

namespace JeffOps.Authentication.Application.Abstractions;

/// <summary>Accounts storage.</summary>
public interface IAccountRepository
{
    Task<Account?> FindAsync(Guid accountId, CancellationToken cancellationToken);

    /// <summary>The oldest account with this (normalized) email. Emails are not unique; use only for lookups, never for linking.</summary>
    Task<Account?> FindByEmailAsync(string email, CancellationToken cancellationToken);

    /// <summary>The ids of every account with this (normalized) email, oldest first (no accounts loaded).</summary>
    Task<IReadOnlyList<Guid>> FindIdsByEmailAsync(string email, CancellationToken cancellationToken);

    Task<Account?> FindByExternalLoginAsync(ExternalLoginKey login, CancellationToken cancellationToken);

    /// <summary>The emails of the accounts among <paramref name="accountIds"/> that exist, in one read (no accounts loaded).</summary>
    Task<IReadOnlyDictionary<Guid, string>> FindEmailsAsync(IReadOnlyCollection<Guid> accountIds, CancellationToken cancellationToken);

    /// <summary>
    /// Accounts inactive since <paramref name="inactiveSince"/> (<see cref="Account.LastActiveAt"/>) whose user wasn't told of
    /// their deletion yet, and that aren't queued (<see cref="Account.DeletionWarnedAt"/>) after <paramref name="queuedBefore"/>,
    /// longest inactive first, at most <paramref name="max"/>.
    /// </summary>
    Task<IReadOnlyList<Account>> ListToWarnOfDeletionAsync(DateTimeOffset inactiveSince, DateTimeOffset queuedBefore, int max, CancellationToken cancellationToken);

    /// <summary>
    /// Accounts still inactive since <paramref name="inactiveSince"/> whose user was told (<see cref="Account.DeletionNoticeSentAt"/>)
    /// before <paramref name="warnedBefore"/>, in this period of inactivity (told after their last activity), longest queued first.
    /// </summary>
    Task<IReadOnlyList<Account>> ListDueForDeletionAsync(DateTimeOffset inactiveSince, DateTimeOffset warnedBefore, int max, CancellationToken cancellationToken);

    /// <summary>
    /// Accounts that never received access (<see cref="Account.AccessSeenAt"/>) and were last active at or before
    /// <paramref name="createdBefore"/> (an account without access is only active when it is created, so this is when it was
    /// created, or later), longest first, at most <paramref name="max"/>.
    /// </summary>
    Task<IReadOnlyList<Account>> ListWithoutAccessAsync(DateTimeOffset createdBefore, int max, CancellationToken cancellationToken);

    /// <summary>The account's retention state as stored now, read past any copy this unit of work holds; null when it is gone.</summary>
    Task<AccountRetentionState?> ReadRetentionStateAsync(Guid accountId, CancellationToken cancellationToken);

    /// <summary>
    /// Records that the user was told of the deletion (<see cref="Account.WarnOfDeletion"/>), only if they weren't yet and the
    /// account is still last active at <paramref name="lastActiveAt"/> (a sign-in meanwhile wins). Saved at once; true when it
    /// was recorded.
    /// </summary>
    Task<bool> TryMarkNoticeSentAsync(Guid accountId, DateTimeOffset lastActiveAt, DateTimeOffset now, CancellationToken cancellationToken);

    /// <summary>Records that the account received access, unless that is recorded already. Saved at once.</summary>
    Task MarkAccessSeenAsync(Guid accountId, DateTimeOffset now, CancellationToken cancellationToken);

    /// <summary>
    /// Saves what a sign-in or token use changed on <paramref name="account"/> (<see cref="Account.RecordActivity"/>,
    /// <see cref="Account.RecordAccess"/>), only while the stored account is still active. False when it isn't: it is being
    /// deleted, disabled or gone since it was read; nothing is saved then, and the use is to be refused.
    /// </summary>
    Task<bool> TrySaveUseAsync(Account account, CancellationToken cancellationToken);

    /// <summary>
    /// Claims an account that never received access for deletion (<see cref="AccountStatus.Deleting"/>), atomically and only if,
    /// as stored, its status is still <paramref name="status"/>, it still has no access and was last active at or before
    /// <paramref name="createdBefore"/>. True when this caller holds it.
    /// </summary>
    Task<bool> TryClaimWithoutAccessAsync(Guid accountId, AccountStatus status, DateTimeOffset createdBefore, CancellationToken cancellationToken);

    /// <summary>
    /// Claims an inactive account for deletion (<see cref="AccountStatus.Deleting"/>), atomically and only if, as stored, its
    /// status is still <paramref name="status"/>, it is still inactive since <paramref name="inactiveSince"/> and its user was
    /// told before <paramref name="warnedBefore"/> in this period. True when this caller holds it.
    /// </summary>
    Task<bool> TryClaimInactiveAsync(Guid accountId, AccountStatus status, DateTimeOffset inactiveSince, DateTimeOffset warnedBefore, CancellationToken cancellationToken);

    /// <summary>Gives a claimed account back (its deletion was refused or failed): its status becomes <paramref name="status"/> again.</summary>
    Task ReleaseDeletionClaimAsync(Guid accountId, AccountStatus status, CancellationToken cancellationToken);

    /// <summary>Stops tracking <paramref name="account"/> in this unit of work, after a change to it failed to save.</summary>
    void Forget(Account account);

    void Add(Account account);

    void Remove(Account account);
}

/// <summary>Why an account can't be deleted now, for example the only administrator of a tenant.</summary>
/// <param name="Code">A stable code, such as <c>last_tenant_admin</c>.</param>
/// <param name="Message">For the user.</param>
public sealed record AccountDeletionBlocker(string Code, string Message);

/// <summary>
/// What a module keeps about an account, removed when the account is deleted. Each module with data per account registers
/// one, and so do the token server's own tables. Deletion asks every one for a blocker first, then erases with every one, then
/// deletes the account: a deletion that failed half-way leaves the account, and runs again.
/// </summary>
public interface IAccountDataEraser
{
    /// <summary>Why the account can't be deleted now, or null.</summary>
    Task<AccountDeletionBlocker?> BlockerAsync(Guid accountId, CancellationToken cancellationToken);

    /// <summary>Removes what this module keeps about the account. Safe to repeat.</summary>
    Task EraseAsync(Guid accountId, CancellationToken cancellationToken);
}

/// <summary>What an account's retention depends on, as stored (<see cref="IAccountRepository.ReadRetentionStateAsync"/>).</summary>
public sealed record AccountRetentionState(DateTimeOffset LastActiveAt, DateTimeOffset? DeletionNoticeSentAt, DateTimeOffset? AccessSeenAt);

/// <summary>
/// Evidence a module holds that an account received access without signing in to a client, for example a tenant membership
/// (Tenancy). Asked before an account that never received access is deleted (<see cref="TokenServerOptions.InactiveAccounts"/>);
/// an account with evidence is kept, and from then on counts as having received access.
/// </summary>
public interface IAccountAccessEvidence
{
    /// <summary>Whether this module gave the account access (to a tenant, say).</summary>
    Task<bool> HasAccessAsync(Guid accountId, CancellationToken cancellationToken);
}

/// <summary>
/// The notice that an inactive account will be deleted (<see cref="TokenServerOptions.InactiveAccounts"/>), sent to the account's
/// email address <see cref="InactiveAccountOptions.WarnBefore"/> ahead.
/// </summary>
/// <param name="AccountId">Whose account.</param>
/// <param name="Email">Where to send it.</param>
/// <param name="DeletesOn">The deletion date (UTC); the account goes on that day or soon after, unless they sign in before.</param>
/// <param name="Texts">The text by language (<see cref="InactiveAccountOptions.NoticeTexts"/>), the date filled in.</param>
/// <param name="IdempotencyKey">
/// The same for every attempt at this account's notice in this period of inactivity, and only for it: a channel that dedupes
/// on it sends at most one notice per period even when a pass that crashed after sending sends again.
/// </param>
public sealed record AccountDeletionNotice(Guid AccountId, string Email, DateOnly DeletesOn, IReadOnlyList<KeyValuePair<string, string>> Texts, string IdempotencyKey);

/// <summary>
/// Delivers <see cref="AccountDeletionNotice"/>s, for example by email. None is registered by default, and without one the rule
/// that deletes inactive accounts doesn't run: an account is never deleted for inactivity without its user being told. A
/// failure (an exception) leaves the account untold; it is tried again an hour later.
/// </summary>
public interface IAccountDeletionNotifier
{
    /// <summary>Sends <paramref name="notice"/>; returns once the channel has accepted it.</summary>
    Task SendAsync(AccountDeletionNotice notice, CancellationToken cancellationToken);
}

/// <summary>Personal access token storage.</summary>
public interface IPersonalAccessTokenRepository
{
    Task<PersonalAccessToken?> FindBySecretHashAsync(string secretHash, CancellationToken cancellationToken);

    Task<PersonalAccessToken?> FindAsync(Guid tokenId, Guid accountId, CancellationToken cancellationToken);

    Task<IReadOnlyList<PersonalAccessToken>> ListForAccountAsync(Guid accountId, CancellationToken cancellationToken);

    void Add(PersonalAccessToken token);
}

/// <summary>Commits the changes of one use case atomically and then dispatches the domain events they raised.</summary>
/// <summary>Sign-in sessions ended by signing out at the token server, kept until their tokens can no longer be refreshed.</summary>
public interface IEndedSessions
{
    Task<bool> IsEndedAsync(string sessionId, CancellationToken cancellationToken);

    Task EndAsync(string sessionId, Guid accountId, DateTimeOffset now, CancellationToken cancellationToken);
}

/// <summary>Tells clients that one sign-in session ended (OpenID Connect Back-Channel Logout with <c>sid</c>).</summary>
public interface ISessionLogoutNotifier
{
    Task SessionEndedAsync(Guid accountId, string sessionId, CancellationToken cancellationToken);
}

public interface IUnitOfWork
{
    Task SaveChangesAsync(CancellationToken cancellationToken);
}
