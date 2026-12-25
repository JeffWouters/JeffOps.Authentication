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
public sealed record InactiveAccountsResult(int Warned, int Deleted, int Kept, int DeletedWithoutAccess = 0);

/// <summary>
/// Safe to run on every instance at once, and again after a crash: each account is claimed before it is deleted or told
/// (<see cref="IReplayCache"/>, atomic across instances), checked again as stored once claimed, and marked told only while
/// still unwarned and unused. At most <see cref="BatchSize"/> of each kind per pass.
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

    public async Task<Result<InactiveAccountsResult>> HandleAsync(DeleteInactiveAccountsCommand command, CancellationToken cancellationToken)
    {
        var settings = options.Value.InactiveAccounts;
        var now = time.GetUtcNow();
        var withoutAccess = settings.DeleteWithoutAccessAfter is { } after
            ? await DeleteWithoutAccessAsync(now - after, now, cancellationToken).ConfigureAwait(false)
            : 0;

        // No notice, no deletion for inactivity: without a channel to tell users, the rule doesn't run at all.
        var channels = notifiers.ToList();
        if (!settings.DeletesInactive || channels.Count == 0)
        {
            return new InactiveAccountsResult(0, 0, 0, withoutAccess);
        }

        // Told once inactive until a notice period before they are due; deleted once due and told a notice period ago.
        var inactiveSince = settings.InactiveCutoff(now);
        var noticeOver = now - settings.WarnBefore;
        var deleted = 0;
        var kept = 0;
        foreach (var account in await accounts.ListDueForDeletionAsync(inactiveSince, noticeOver, BatchSize, cancellationToken).ConfigureAwait(false))
        {
            if (!await ClaimDeletionAsync(account.Id, now, cancellationToken).ConfigureAwait(false))
            {
                continue;
            }

            // Claimed: still due as stored now? A sign-in meanwhile keeps the account.
            if (await accounts.ReadRetentionStateAsync(account.Id, cancellationToken).ConfigureAwait(false) is not { DeletionNoticeSentAt: { } told } state
                || state.LastActiveAt > inactiveSince || told > noticeOver || told < state.LastActiveAt)
            {
                continue;
            }

            var result = await delete.HandleAsync(new DeleteAccountCommand(null, account.Id, AccountDeletionReasons.Inactive), cancellationToken).ConfigureAwait(false);
            if (result.IsSuccess)
            {
                deleted++;
            }
            else if (result.Error.Type == ErrorType.Conflict)
            {
                // Can't be deleted now: back of the queue, the notice void, so a crowd of these never holds up the others and
                // the user is told afresh before it goes.
                account.DeferDeletion(now);
                kept++;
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
            if (await TellAsync(account, channels, settings, now, cancellationToken).ConfigureAwait(false))
            {
                warned++;
            }
        }

        return new InactiveAccountsResult(warned, deleted, kept, withoutAccess);
    }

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

    /// <summary>Accounts that never received access, once due: deleted without notice, unless a module gave them access.</summary>
    private async Task<int> DeleteWithoutAccessAsync(DateTimeOffset createdBefore, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var deleted = 0;
        foreach (var account in await accounts.ListWithoutAccessAsync(createdBefore, BatchSize, cancellationToken).ConfigureAwait(false))
        {
            if (account.CreatedAt > createdBefore)
            {
                continue;
            }

            // A tenant membership, say: access all the same, and from now on it counts as such.
            if (await HasAccessAsync(account.Id, cancellationToken).ConfigureAwait(false))
            {
                await accounts.MarkAccessSeenAsync(account.Id, now, cancellationToken).ConfigureAwait(false);
                continue;
            }

            if (!await ClaimDeletionAsync(account.Id, now, cancellationToken).ConfigureAwait(false))
            {
                continue;
            }

            // Claimed: still without access as stored now? A sign-in to a client meanwhile keeps it.
            if (await accounts.ReadRetentionStateAsync(account.Id, cancellationToken).ConfigureAwait(false) is not { AccessSeenAt: null } state
                || state.LastActiveAt > createdBefore)
            {
                continue;
            }

            var result = await delete.HandleAsync(new DeleteAccountCommand(null, account.Id, AccountDeletionReasons.NoAccess), cancellationToken).ConfigureAwait(false);
            if (result.IsSuccess)
            {
                deleted++;
            }
            else if (result.Error.Type == ErrorType.Conflict)
            {
                // It runs a tenant, or an organization manages it: that is access too.
                await accounts.MarkAccessSeenAsync(account.Id, now, cancellationToken).ConfigureAwait(false);
            }
        }

        return deleted;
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
