using System.Globalization;
using JeffOps.Authentication.Abstractions.Auditing;
using JeffOps.Authentication.Abstractions.Replay;
using JeffOps.Authentication.Application.Abstractions;
using JeffOps.Authentication.Domain.Accounts;
using JeffOps.Authentication.SharedKernel.Handlers;
using JeffOps.Authentication.SharedKernel.Results;
using Microsoft.Extensions.Options;

namespace JeffOps.Authentication.Application.Features.Accounts;

public static class AccountErrors
{
    public const string NotFound = "account_not_found";
    public const string CannotDisableSelf = "account_cannot_disable_self";
}

/// <summary>Why an account was deleted, as audited and announced (<c>auth.account.deleted.v1</c>).</summary>
public static class AccountDeletionReasons
{
    public const string Requested = "requested";
    public const string Operator = "operator";
    public const string Inactive = "inactive";

    /// <summary>Never received access, and deleted soon after it was created (<see cref="InactiveAccountOptions.DeleteWithoutAccessAfter"/>).</summary>
    public const string NoAccess = "no_access";
}

/// <summary>An account's contact details, for services that notify users.</summary>
public sealed record AccountContact(Guid Id, string Email, string DisplayName, bool EmailVerified);

// ---- SetAccountStatus --------------------------------------------------------------------------------------------------

/// <summary>
/// An operator disables or re-enables an account (the kill switch). The endpoint has authorized the operator. Only an operator
/// enables an account an operator disabled.
/// </summary>
public sealed record SetAccountStatusCommand(Guid ActorId, Guid AccountId, bool Disable);

public sealed class SetAccountStatusHandler(
    IAccountRepository accounts,
    IUnitOfWork unitOfWork,
    IAuditSink audit,
    TimeProvider time) : ICommandHandler<SetAccountStatusCommand>
{
    public async Task<Result> HandleAsync(SetAccountStatusCommand command, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);

        if (command.Disable && command.ActorId == command.AccountId)
        {
            return Error.Failure(AccountErrors.CannotDisableSelf, "You cannot disable your own account.");
        }

        var account = await accounts.FindAsync(command.AccountId, cancellationToken).ConfigureAwait(false);
        if (account is null)
        {
            return Error.NotFound(AccountErrors.NotFound, "No such account.");
        }

        // An operator's disable is recorded as theirs (and audited) even when provisioning had disabled the account already,
        // so provisioning can't enable it again.
        var now = time.GetUtcNow();
        if (command.Disable ? account.Disable(now, byOperator: true) : account.Enable(now, byOperator: true))
        {
            await unitOfWork.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            await audit.WriteAsync(
                new AuditRecord(command.Disable ? "account.disabled" : "account.enabled", "account", account.Id.ToString())
                {
                    ActorId = command.ActorId,
                    OccurredAt = now,
                    Severity = AuditSeverity.Warning,
                },
                cancellationToken).ConfigureAwait(false);
        }

        return Result.Success();
    }
}

// ---- GetAccountContact / FindAccountByEmail ----------------------------------------------------------------------------

/// <summary>
/// Signs an account out everywhere: the user themselves (<paramref name="ActorId"/> equals <paramref name="AccountId"/>), or an
/// operator for someone else (for example after a reported compromise).
/// </summary>
public sealed record RevokeSessionsCommand(Guid ActorId, Guid AccountId);

public sealed class RevokeSessionsHandler(IAccountRepository accounts, IUnitOfWork unitOfWork, IAuditSink audit, TimeProvider time)
    : ICommandHandler<RevokeSessionsCommand>
{
    public async Task<Result> HandleAsync(RevokeSessionsCommand command, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);
        var account = await accounts.FindAsync(command.AccountId, cancellationToken).ConfigureAwait(false);
        if (account is null)
        {
            return Error.NotFound(AccountErrors.NotFound, "No such account.");
        }

        var now = time.GetUtcNow();
        var self = command.ActorId == command.AccountId;
        account.RevokeSessions(now, self ? "signed_out_everywhere" : "revoked_by_operator");
        await unitOfWork.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(new AuditRecord("account.sessions_revoked", "account", account.Id.ToString())
        {
            ActorId = command.ActorId,
            OccurredAt = now,
            Severity = self ? AuditSeverity.Information : AuditSeverity.Warning,
        }, cancellationToken).ConfigureAwait(false);
        return Result.Success();
    }
}

public sealed record GetAccountContactQuery(Guid AccountId);

public sealed class GetAccountContactHandler(IAccountRepository accounts) : IQueryHandler<GetAccountContactQuery, AccountContact>
{
    public async Task<Result<AccountContact>> HandleAsync(GetAccountContactQuery query, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);
        var account = await accounts.FindAsync(query.AccountId, cancellationToken).ConfigureAwait(false);
        return account is null ? Error.NotFound(AccountErrors.NotFound, "No such account.") : Contact(account);
    }

    internal static AccountContact Contact(Account account) =>
        new(account.Id, account.Email, account.DisplayName, account.EmailVerified);
}

public sealed record FindAccountByEmailQuery(string Email);

public sealed class FindAccountByEmailHandler(IAccountRepository accounts) : IQueryHandler<FindAccountByEmailQuery, AccountContact>
{
    public async Task<Result<AccountContact>> HandleAsync(FindAccountByEmailQuery query, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);

        if (string.IsNullOrWhiteSpace(query.Email))
        {
            return Error.NotFound(AccountErrors.NotFound, "No such account.");
        }

        var account = await accounts.FindByEmailAsync(Account.NormalizeEmail(query.Email), cancellationToken).ConfigureAwait(false);
        return account is null ? Error.NotFound(AccountErrors.NotFound, "No such account.") : GetAccountContactHandler.Contact(account);
    }
}

// ---- DeleteAccount -----------------------------------------------------------------------------------------------------

/// <summary>
/// Deletes an account: by its user (<paramref name="ActorId"/> equals <paramref name="AccountId"/>), an operator, or for
/// inactivity (no actor). The endpoint has authorized the caller.
/// </summary>
public sealed record DeleteAccountCommand(Guid? ActorId, Guid AccountId, string Reason);

/// <summary>
/// Every module's data about the account goes first (<see cref="IAccountDataEraser"/>, once none of them objects), then the
/// account and its logins. Clients get a back-channel logout and other services <c>auth.account.deleted.v1</c>. Audit records
/// stay: they name the account by its id only.
/// </summary>
public sealed class DeleteAccountHandler(
    IAccountRepository accounts,
    IEnumerable<IAccountDataEraser> erasers,
    IUnitOfWork unitOfWork,
    IAuditSink audit,
    TimeProvider time) : ICommandHandler<DeleteAccountCommand>
{
    public async Task<Result> HandleAsync(DeleteAccountCommand command, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);
        var account = await accounts.FindAsync(command.AccountId, cancellationToken).ConfigureAwait(false);
        if (account is null)
        {
            return Error.NotFound(AccountErrors.NotFound, "No such account.");
        }

        var all = erasers.ToList();
        foreach (var eraser in all)
        {
            if (await eraser.BlockerAsync(account.Id, cancellationToken).ConfigureAwait(false) is { } blocker)
            {
                return Error.Conflict(blocker.Code, blocker.Message);
            }
        }

        foreach (var eraser in all)
        {
            await eraser.EraseAsync(account.Id, cancellationToken).ConfigureAwait(false);
        }

        var now = time.GetUtcNow();
        account.Delete(now, command.Reason);
        accounts.Remove(account);
        await unitOfWork.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(new AuditRecord("account.deleted", "account", account.Id.ToString())
        {
            ActorId = command.ActorId,
            OccurredAt = now,
            Severity = AuditSeverity.Warning,
            Details = new Dictionary<string, string?> { ["reason"] = command.Reason },
        }, cancellationToken).ConfigureAwait(false);
        return Result.Success();
    }
}

// ---- DeleteInactiveAccounts --------------------------------------------------------------------------------------------

/// <summary>
/// One pass over unused accounts (<see cref="TokenServerOptions.InactiveAccounts"/>): delete those that never received access
/// once due, delete inactive accounts whose notice is over, tell the next.
/// </summary>
public sealed record DeleteInactiveAccountsCommand;

/// <param name="Warned">Users told their account will be deleted.</param>
/// <param name="Deleted">Inactive accounts deleted, after their notice.</param>
/// <param name="Kept">
/// Inactive accounts due, or due to be told, that can't be deleted (<see cref="IAccountDataEraser.BlockerAsync"/>): looked at
/// again a notice period later, without telling the user, so they never hold up the others.
/// </param>
/// <param name="DeletedWithoutAccess">Accounts deleted that never received access.</param>
/// <param name="Failed">
/// Accounts whose deletion or notice failed (an exception): skipped, given back, and tried again at a later pass, so one never
/// holds up the rest.
/// </param>
public sealed record InactiveAccountsResult(int Warned, int Deleted, int Kept, int DeletedWithoutAccess = 0, int Failed = 0);

/// <summary>
/// Safe to run on every instance at once, and again after a crash. An account to delete is held in the replay store
/// (<see cref="IReplayCache"/>, atomic across instances), then claimed in its own row (<see cref="AccountStatus.Deleting"/>,
/// only while still due as stored), and only then erased: a sign-in that got there first keeps it, and one that comes later is
/// refused (its write is conditional on the account being active). A notice is held the same way and marked sent only while
/// still untold and unused. At most <see cref="BatchSize"/> of each kind per pass; an account that fails is skipped.
/// </summary>
public sealed class DeleteInactiveAccountsHandler(
    IAccountRepository accounts,
    IUnitOfWork unitOfWork,
    ICommandHandler<DeleteAccountCommand> delete,
    IEnumerable<IAccountDataEraser> erasers,
    IEnumerable<IAccountAccessEvidence> evidence,
    IEnumerable<IAccountDeletionNotifier> notifiers,
    IReplayCache claims,
    IOptions<TokenServerOptions> options,
    TimeProvider time) : ICommandHandler<DeleteInactiveAccountsCommand, InactiveAccountsResult>
{
    /// <summary>The most accounts deleted without access, deleted for inactivity, and told, each, in one pass.</summary>
    public const int BatchSize = 100;

    /// <summary>The notice's text when the host sets none (<see cref="InactiveAccountOptions.NoticeTexts"/>).</summary>
    public const string DefaultNoticeText = "Your account will be deleted on {date} because it hasn't been used for a long time. Sign in once before then to keep it.";

    /// <summary>How long an instance holds an account it deletes: the others leave it alone meanwhile.</summary>
    public static readonly TimeSpan DeletionClaim = TimeSpan.FromMinutes(10);

    /// <summary>
    /// How long an instance holds an account's notice. A notice whose sending failed, or whose pass stopped before it was
    /// recorded, is tried again after this.
    /// </summary>
    public static readonly TimeSpan NoticeClaim = TimeSpan.FromHours(1);

    private enum Outcome
    {
        Skipped,
        Deleted,
        Blocked,
        Failed,
    }

    public async Task<Result<InactiveAccountsResult>> HandleAsync(DeleteInactiveAccountsCommand command, CancellationToken cancellationToken)
    {
        var settings = options.Value.InactiveAccounts;
        var now = time.GetUtcNow();
        var failed = 0;
        var withoutAccess = 0;
        if (settings.DeleteWithoutAccessAfter is { } after)
        {
            (withoutAccess, failed) = await DeleteWithoutAccessAsync(now - after, settings.NoAccessRuleSince, now, cancellationToken).ConfigureAwait(false);
        }

        // No notice, no deletion for inactivity: without a channel to tell users, the rule doesn't run at all.
        var channels = notifiers.ToList();
        if (!settings.DeletesInactive || channels.Count == 0)
        {
            return new InactiveAccountsResult(0, 0, 0, withoutAccess, failed);
        }

        // Told once inactive until a notice period before they are due; deleted once due and told a notice period ago.
        var inactiveSince = settings.InactiveCutoff(now);
        var noticeOver = now - settings.WarnBefore;
        var deleted = 0;
        var kept = 0;
        foreach (var account in await accounts.ListDueForDeletionAsync(inactiveSince, noticeOver, BatchSize, cancellationToken).ConfigureAwait(false))
        {
            switch (await DeleteClaimedAsync(account, status => accounts.TryClaimInactiveAsync(account.Id, status, inactiveSince, noticeOver, cancellationToken), AccountDeletionReasons.Inactive, now, cancellationToken).ConfigureAwait(false))
            {
                case Outcome.Deleted:
                    deleted++;
                    break;
                case Outcome.Blocked:
                    // Can't be deleted now: back of the queue, the notice void, so a crowd of these never holds up the others and
                    // the user is told afresh before it goes.
                    account.DeferDeletion(now);
                    kept++;
                    break;
                case Outcome.Failed:
                    failed++;
                    break;
            }
        }

        // Those that can't be deleted are queued all the same, but their users aren't told of a deletion that won't happen.
        var toTell = new List<Account>();
        foreach (var account in await accounts.ListToWarnOfDeletionAsync(settings.InactiveCutoff(now + settings.WarnBefore), noticeOver, BatchSize, cancellationToken).ConfigureAwait(false))
        {
            if (await IsBlockedAsync(account.Id, cancellationToken).ConfigureAwait(false))
            {
                account.DeferDeletion(now);
                kept++;
            }
            else
            {
                toTell.Add(account);
            }
        }

        await unitOfWork.SaveChangesAsync(cancellationToken).ConfigureAwait(false);

        var warned = 0;
        foreach (var account in toTell)
        {
            try
            {
                if (await TellAsync(account, channels, settings, now, cancellationToken).ConfigureAwait(false))
                {
                    warned++;
                }
            }
#pragma warning disable CA1031 // One notice that fails (its channel, say) is counted and tried again later; the others still go.
            catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
#pragma warning restore CA1031
            {
                failed++;
            }
        }

        return new InactiveAccountsResult(warned, deleted, kept, withoutAccess, failed);
    }

    /// <summary>
    /// Deletes one account: held in the replay store, checked for blockers, claimed in its row by <paramref name="claim"/> (given
    /// the status read), then deleted. A refused or failed deletion gives the row back; a failure is caught here and counted.
    /// </summary>
    private async Task<Outcome> DeleteClaimedAsync(Account account, Func<AccountStatus, Task<bool>> claim, string reason, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var claimed = false;
        try
        {
            if (!await ClaimDeletionAsync(account.Id, now, cancellationToken).ConfigureAwait(false))
            {
                return Outcome.Skipped;
            }

            // Blockers first: an account that can't go is never marked as going.
            if (await IsBlockedAsync(account.Id, cancellationToken).ConfigureAwait(false))
            {
                return Outcome.Blocked;
            }

            // The row itself: still due as stored now? A sign-in that got there first keeps the account.
            if (!await claim(account.Status).ConfigureAwait(false))
            {
                return Outcome.Skipped;
            }

            claimed = true;
            var result = await delete.HandleAsync(new DeleteAccountCommand(null, account.Id, reason), cancellationToken).ConfigureAwait(false);
            if (result.IsSuccess)
            {
                return Outcome.Deleted;
            }

            await accounts.ReleaseDeletionClaimAsync(account.Id, StatusBefore(account), cancellationToken).ConfigureAwait(false);
            return result.Error.Type == ErrorType.Conflict ? Outcome.Blocked : Outcome.Skipped;
        }
#pragma warning disable CA1031 // One account that fails is counted, given back and skipped; the others still go.
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
#pragma warning restore CA1031
        {
            accounts.Forget(account);
            if (claimed)
            {
                try
                {
                    await accounts.ReleaseDeletionClaimAsync(account.Id, StatusBefore(account), cancellationToken).ConfigureAwait(false);
                }
#pragma warning disable CA1031 // Still claimed: the next pass, once the replay hold is over, claims it again from Deleting.
                catch (Exception releaseFailure) when (releaseFailure is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
#pragma warning restore CA1031
                {
                }
            }

            return Outcome.Failed;
        }
    }

    /// <summary>The status to give a claimed account back: as read, or, for one a failed pass left claimed, as it would be.</summary>
    private static AccountStatus StatusBefore(Account account) =>
        account.Status != AccountStatus.Deleting ? account.Status
        : account.DisabledByOperator ? AccountStatus.Disabled
        : AccountStatus.Active;

    /// <summary>The notice of one account: claimed, sent, then recorded. Once per account and period of inactivity.</summary>
    private async Task<bool> TellAsync(Account account, List<IAccountDeletionNotifier> channels, InactiveAccountOptions settings, DateTimeOffset now, CancellationToken cancellationToken)
    {
        // The period of inactivity is its last activity: a sign-in starts a new one, with a notice of its own.
        var key = ReplayKeys.For("account-deletion-notice", $"{account.Id:N}:{account.LastActiveAt.ToUnixTimeMilliseconds()}");
        if (!await claims.TryAddAsync(key, now + NoticeClaim, cancellationToken).ConfigureAwait(false))
        {
            return false;
        }

        // Claimed: still untold and unused as stored now?
        if (await accounts.ReadRetentionStateAsync(account.Id, cancellationToken).ConfigureAwait(false) is not { DeletionNoticeSentAt: null } state
            || state.LastActiveAt != account.LastActiveAt)
        {
            return false;
        }

        var dueAt = settings.DueAt(account.LastActiveAt);
        var deletesOn = DateOnly.FromDateTime((dueAt > now + settings.WarnBefore ? dueAt : now + settings.WarnBefore).UtcDateTime);
        var notice = new AccountDeletionNotice(account.Id, account.Email, deletesOn, Texts(settings, deletesOn), key);
        foreach (var channel in channels)
        {
            await channel.SendAsync(notice, cancellationToken).ConfigureAwait(false);
        }

        return await accounts.TryMarkNoticeSentAsync(account.Id, account.LastActiveAt, now, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Accounts that never received access, once due: deleted without notice, unless a module gave them access or they were
    /// created before the rule started (<see cref="InactiveAccountOptions.NoAccessRuleSince"/>).
    /// </summary>
    private async Task<(int Deleted, int Failed)> DeleteWithoutAccessAsync(DateTimeOffset createdBefore, DateTimeOffset? since, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var deleted = 0;
        var failed = 0;
        foreach (var account in await accounts.ListWithoutAccessAsync(createdBefore, BatchSize, cancellationToken).ConfigureAwait(false))
        {
            try
            {
                if (account.CreatedAt > createdBefore)
                {
                    continue;
                }

                // Created before the rule started (an instance then may not have recorded its access), or given access by a module
                // (a tenant membership, say): access all the same, and from now on it counts as such.
                if (account.CreatedAt <= (since ?? DateTimeOffset.MaxValue) || await HasAccessAsync(account.Id, cancellationToken).ConfigureAwait(false))
                {
                    await accounts.MarkAccessSeenAsync(account.Id, now, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                switch (await DeleteClaimedAsync(account, status => accounts.TryClaimWithoutAccessAsync(account.Id, status, createdBefore, cancellationToken), AccountDeletionReasons.NoAccess, now, cancellationToken).ConfigureAwait(false))
                {
                    case Outcome.Deleted:
                        deleted++;
                        break;
                    case Outcome.Blocked:
                        // It runs a tenant, or an organization manages it: that is access too.
                        await accounts.MarkAccessSeenAsync(account.Id, now, cancellationToken).ConfigureAwait(false);
                        break;
                    case Outcome.Failed:
                        failed++;
                        break;
                }
            }
#pragma warning disable CA1031 // One account that fails is counted and skipped; the others still go.
            catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
#pragma warning restore CA1031
            {
                failed++;
            }
        }

        return (deleted, failed);
    }

    private async Task<bool> ClaimDeletionAsync(Guid accountId, DateTimeOffset now, CancellationToken cancellationToken) =>
        await claims.TryAddAsync(ReplayKeys.For("account-deletion", accountId.ToString("N")), now + DeletionClaim, cancellationToken).ConfigureAwait(false);

    private static List<KeyValuePair<string, string>> Texts(InactiveAccountOptions settings, DateOnly deletesOn)
    {
        var texts = settings.NoticeTexts.Count > 0 ? settings.NoticeTexts.ToList() : [KeyValuePair.Create("en", DefaultNoticeText)];
        return [.. texts.Select(text => KeyValuePair.Create(text.Key, text.Value.Replace("{date}", FormatDate(deletesOn, text.Key), StringComparison.Ordinal)))];
    }

    /// <summary>The date as people write it in <paramref name="language"/> (25 December 2026, 25 december 2026); ISO when unknown.</summary>
    internal static string FormatDate(DateOnly date, string language)
    {
        try
        {
            return date.ToString("d MMMM yyyy", CultureInfo.GetCultureInfo(language));
        }
        catch (CultureNotFoundException)
        {
            return date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        }
    }

    private async Task<bool> HasAccessAsync(Guid accountId, CancellationToken cancellationToken)
    {
        foreach (var source in evidence)
        {
            if (await source.HasAccessAsync(accountId, cancellationToken).ConfigureAwait(false))
            {
                return true;
            }
        }

        return false;
    }

    private async Task<bool> IsBlockedAsync(Guid accountId, CancellationToken cancellationToken)
    {
        foreach (var eraser in erasers)
        {
            if (await eraser.BlockerAsync(accountId, cancellationToken).ConfigureAwait(false) is not null)
            {
                return true;
            }
        }

        return false;
    }
}
