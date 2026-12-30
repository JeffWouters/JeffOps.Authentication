using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using JeffOps.Authentication.Abstractions.Contracts;
using JeffOps.Authentication.Abstractions.Messaging;
using JeffOps.Authentication.Application.Abstractions;
using JeffOps.Authentication.Application.Features.Accounts;
using JeffOps.Authentication.SharedKernel.Handlers;
using Microsoft.AspNetCore.Builder;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;

namespace JeffOps.Authentication.Server.Tests;

public sealed class AccountDeletionTests
{
    [Fact]
    public async Task A_user_deletes_their_own_account_and_its_tokens_and_pats_go_with_it()
    {
        var events = new ConcurrentQueue<AccountDeletedEvent>();
        await using var server = await TokenServerHost.StartAsync(configure: builder =>
            builder.Services.AddSingleton<IIntegrationEventHandler<AccountDeletedEvent>>(new Recorder(events)));
        var account = await server.CreateAccountAsync("leaving@example.com");
        var tokens = await server.SignInAsync(account.Id);
        var pat = await server.SendAsync(HttpMethod.Post, "account/pats", tokens.AccessToken, JsonContent.Create(new CreatePersonalAccessTokenRequest("ci", 7, ["reports.read"])));
        var secret = (await pat.Content.ReadFromJsonAsync<CreatePersonalAccessTokenResponse>(TestContext.Current.CancellationToken))!.Secret;

        var deleted = await server.SendAsync(HttpMethod.Delete, "account", tokens.AccessToken);

        deleted.StatusCode.ShouldBe(HttpStatusCode.NoContent, await deleted.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        (await server.FindAccountAsync("leaving@example.com")).ShouldBeNull();
        (await server.RefreshAsync(tokens.RefreshToken!)).Error.ShouldBe("invalid_grant");
        (await server.ExchangePatAsync(secret)).Error.ShouldBe("invalid_grant");
        (await StoredTokensAsync(server, account.Id)).ShouldBe(0, "its tokens are deleted, not only revoked: their payloads hold its claims");
        events.Select(deletion => (deletion.AccountId, deletion.Reason)).ShouldBe([(account.Id, AccountDeletionReasons.Requested)]);
    }

    [Fact]
    public async Task Deleting_an_account_needs_a_recent_multi_factor_sign_in()
    {
        await using var server = await TokenServerHost.StartAsync();
        var account = await server.CreateAccountAsync();
        var tokens = await server.SignInAsync(account.Id, multiFactor: false);

        var refused = await server.SendAsync(HttpMethod.Delete, "account", tokens.AccessToken);

        refused.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await CodeAsync(refused)).ShouldBe("step_up_required");
        (await server.FindAccountAsync(account.Email)).ShouldNotBeNull();
    }

    [Fact]
    public async Task Only_an_operator_deletes_someone_else_s_account()
    {
        await using var server = await TokenServerHost.StartAsync();
        var user = await server.CreateAccountAsync("user@example.com");
        var other = await server.CreateAccountAsync("other@example.com");
        var otherTokens = await server.SignInAsync(other.Id);

        // Without the administration permission, the route is forbidden.
        (await server.SendAsync(HttpMethod.Delete, $"admin/accounts/{user.Id}", otherTokens.AccessToken)).StatusCode.ShouldBe(HttpStatusCode.Forbidden);

        // An operator (permission decided by the host) deletes it.
        await using var scope = server.Services.CreateAsyncScope();
        var result = await scope.ServiceProvider.GetRequiredService<ICommandHandler<DeleteAccountCommand>>()
            .HandleAsync(new DeleteAccountCommand(other.Id, user.Id, AccountDeletionReasons.Operator), TestContext.Current.CancellationToken);
        result.IsSuccess.ShouldBeTrue();
        (await server.FindAccountAsync("user@example.com")).ShouldBeNull();
    }

    // ---- Unused accounts (InactiveAccounts) ------------------------------------------------------------------------------

    private const string En = "Your SeQontrol sign-in account will be deleted on {date} because you have not signed in for 13 months. Sign in once before then to keep it.";
    private const string Nl = "Je SeQontrol-inlogaccount wordt op {date} verwijderd omdat je 13 maanden niet hebt ingelogd. Log vóór die datum één keer in om het te houden.";

    /// <summary>Authn's rules: no access, deleted 30 days after creation; access but unused 13 months, deleted after 14 days' notice.</summary>
    private static Dictionary<string, string?> Rules(bool withAccessRule = true)
    {
        var rules = new Dictionary<string, string?>
        {
            ["JeffOps:TokenServer:InactiveAccounts:DeleteWithoutAccessAfter"] = "30.00:00:00",
            ["JeffOps:TokenServer:InactiveAccounts:NoAccessRuleSince"] = DateTimeOffset.UtcNow.AddMinutes(-5).ToString("O", System.Globalization.CultureInfo.InvariantCulture),
            ["JeffOps:TokenServer:InactiveAccounts:WarnBefore"] = "14.00:00:00",
            ["JeffOps:TokenServer:InactiveAccounts:NoticeTexts:en"] = En,
            ["JeffOps:TokenServer:InactiveAccounts:NoticeTexts:nl"] = Nl,
        };
        if (withAccessRule)
        {
            rules["JeffOps:TokenServer:InactiveAccounts:DeleteAfterMonths"] = "13";
        }

        return rules;
    }

    /// <summary>
    /// A server whose passes run only when a test sweeps, not on the background timers that advancing the clock would fire: neither
    /// the inactive-account pass nor the store's maintenance, whose sweep would otherwise write to the same tables as a test's pass.
    /// </summary>
    private static Task<TokenServerHost> StartSweepingAsync(Dictionary<string, string?> settings, ConcurrentQueue<AccountDeletionNotice>? notices, Action<WebApplicationBuilder>? configure = null) =>
        TokenServerHost.StartAsync(settings, configure: builder =>
        {
            if (notices is not null)
            {
                builder.Services.AddSingleton<IAccountDeletionNotifier>(new NoticeRecorder(notices));
            }

            builder.Services.Remove(builder.Services.Single(service => service.ImplementationType == typeof(Infrastructure.Server.InactiveAccountMaintenance)));
            builder.Services.Remove(builder.Services.Single(service => service.ImplementationType == typeof(Infrastructure.Server.StoreMaintenance)));
            configure?.Invoke(builder);
        });

    [Fact]
    public async Task An_account_that_never_received_access_is_deleted_30_days_after_it_was_created_without_notice()
    {
        var notices = new ConcurrentQueue<AccountDeletionNotice>();
        var events = new ConcurrentQueue<AccountDeletedEvent>();
        await using var server = await StartSweepingAsync(Rules(), notices, builder =>
            builder.Services.AddSingleton<IIntegrationEventHandler<AccountDeletedEvent>>(new Recorder(events)));
        var unused = await server.CreateAccountAsync("unused@example.com");
        var used = await server.CreateAccountAsync("used@example.com");
        await server.SignInAsync(used.Id);

        // What a sign-in at a provider leaves behind, without any client getting a code: its session there.
        await using (var scope = server.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<Application.Federation.IExternalSessions>()
                .RecordAsync("entra", "provider-session", unused.Id, "sid-unused", server.Time.GetUtcNow().AddHours(12), TestContext.Current.CancellationToken);
        }

        // Day 29, and a second short of day 30: kept.
        server.Time.Advance(TimeSpan.FromDays(29));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 0));
        server.Time.Advance(TimeSpan.FromDays(1) - TimeSpan.FromSeconds(1));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 0));

        // Day 30: gone, and everything about it; the account that signed in to a client stays.
        server.Time.Advance(TimeSpan.FromSeconds(1));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 1));
        (await server.FindAccountAsync("unused@example.com")).ShouldBeNull();
        (await server.FindAccountAsync("used@example.com"))!.AccessSeenAt.ShouldNotBeNull();
        await using (var scope = server.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<Infrastructure.Persistence.AuthenticationDbContext>();
            (await db.ExternalSessions.CountAsync(session => session.AccountId == unused.Id, TestContext.Current.CancellationToken)).ShouldBe(0);
            (await db.ExternalLogins.CountAsync(login => login.AccountId == unused.Id, TestContext.Current.CancellationToken)).ShouldBe(0);
        }

        notices.ShouldBeEmpty("no notice for an account that never received access");
        events.Select(deletion => (deletion.AccountId, deletion.Reason)).ShouldBe([(unused.Id, AccountDeletionReasons.NoAccess)]);
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 0));
    }

    [Fact]
    public async Task A_retention_pass_is_a_security_event_with_a_count_and_no_account_ids()
    {
        var logs = new RecordingLogs();
        await using var server = await StartSweepingAsync(Rules(), notices: null, builder =>
            builder.Services.AddSingleton<Microsoft.Extensions.Logging.ILoggerProvider>(logs));
        var unused = await server.CreateAccountAsync("unused@example.com");
        var other = await server.CreateAccountAsync("other@example.com");
        var maintenance = ActivatorUtilities.CreateInstance<Infrastructure.Server.InactiveAccountMaintenance>(server.Services);

        server.Time.Advance(TimeSpan.FromDays(30));
        await maintenance.RunAsync(TestContext.Current.CancellationToken);
        (await server.FindAccountAsync("unused@example.com")).ShouldBeNull();
        (await server.FindAccountAsync("other@example.com")).ShouldBeNull();

        // Deleted on request: audited, but no retention event.
        var later = await server.CreateAccountAsync("later@example.com");
        await using (var scope = server.Services.CreateAsyncScope())
        {
            (await scope.ServiceProvider.GetRequiredService<ICommandHandler<DeleteAccountCommand>>()
                .HandleAsync(new DeleteAccountCommand(later.Id, later.Id, AccountDeletionReasons.Requested), TestContext.Current.CancellationToken)).IsSuccess.ShouldBeTrue();
        }

        var lines = logs.Entries.Where(entry => entry.Category == Application.SecurityEvents.Category).Select(entry => entry.Message).ToList();
        lines.ShouldBe([$"sec:account_deleted_retention rule={AccountDeletionReasons.NoAccess} count=2"]);
        lines.ShouldAllBe(line => !line.Contains(unused.Id.ToString(), StringComparison.Ordinal) && !line.Contains(other.Id.ToString(), StringComparison.Ordinal));
    }
    [Fact]
    public async Task An_account_a_module_gave_access_is_kept_and_counts_as_having_received_access()
    {
        var withAccess = new HashSet<Guid>();
        await using var server = await StartSweepingAsync(Rules(), new(), builder =>
            builder.Services.AddScoped<Application.Abstractions.IAccountAccessEvidence>(_ => new Evidence(withAccess)));
        var member = await server.CreateAccountAsync("member@example.com");
        withAccess.Add(member.Id);

        server.Time.Advance(TimeSpan.FromDays(30));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 0));
        (await server.FindAccountAsync("member@example.com"))!.AccessSeenAt.ShouldNotBeNull();

        // Membership ended: it received access once, so only the inactivity rule applies to it now.
        withAccess.Clear();
        server.Time.Advance(TimeSpan.FromDays(1));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 0));
        (await server.FindAccountAsync("member@example.com")).ShouldNotBeNull();
    }

    [Fact]
    public async Task An_account_unused_for_13_months_is_told_once_14_days_ahead_then_deleted()
    {
        var notices = new ConcurrentQueue<AccountDeletionNotice>();
        await using var server = await StartSweepingAsync(Rules(), notices);
        var account = await server.CreateAccountAsync("idle@example.com");
        await server.SignInAsync(account.Id);
        var lastActive = server.Time.GetUtcNow();
        var due = lastActive.AddMonths(13);

        // 15 days ahead: nothing yet. 14 days ahead: told, in English and Dutch, of the date.
        server.Time.SetUtcNow(due - TimeSpan.FromDays(15));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 0));
        server.Time.SetUtcNow(due - TimeSpan.FromDays(14));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(1, 0, 0, 0));
        var notice = notices.ShouldHaveSingleItem();
        notice.AccountId.ShouldBe(account.Id);
        notice.Email.ShouldBe("idle@example.com");
        notice.DeletesOn.ShouldBe(DateOnly.FromDateTime(due.UtcDateTime));
        notice.Texts.Select(text => text.Key).ShouldBe(["en", "nl"]);
        notice.Texts[0].Value.ShouldBe(En.Replace("{date}", DateOnly.FromDateTime(due.UtcDateTime).ToString("d MMMM yyyy", System.Globalization.CultureInfo.GetCultureInfo("en")), StringComparison.Ordinal));
        notice.Texts[1].Value.ShouldBe(Nl.Replace("{date}", DateOnly.FromDateTime(due.UtcDateTime).ToString("d MMMM yyyy", System.Globalization.CultureInfo.GetCultureInfo("nl")), StringComparison.Ordinal));
        notice.Texts[1].Value.ShouldNotContain("{date}");

        // Once per period: later passes tell no one again.
        server.Time.Advance(TimeSpan.FromHours(2));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 0));
        notices.Count.ShouldBe(1);

        // 13 months less a day: still there. 13 months: gone.
        server.Time.SetUtcNow(due - TimeSpan.FromDays(1));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 0));
        (await server.FindAccountAsync("idle@example.com")).ShouldNotBeNull();
        server.Time.SetUtcNow(due);
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 1, 0, 0));
        (await server.FindAccountAsync("idle@example.com")).ShouldBeNull();
        notices.Count.ShouldBe(1);
    }

    [Fact]
    public async Task One_sign_in_after_the_notice_keeps_the_account()
    {
        var notices = new ConcurrentQueue<AccountDeletionNotice>();
        await using var server = await StartSweepingAsync(Rules(), notices);
        var account = await server.CreateAccountAsync("returning@example.com");
        await server.SignInAsync(account.Id);
        var due = server.Time.GetUtcNow().AddMonths(13);

        server.Time.SetUtcNow(due - TimeSpan.FromDays(14));
        (await SweepAsync(server)).Warned.ShouldBe(1);
        server.Time.Advance(TimeSpan.FromDays(3));
        await server.SignInAsync(account.Id);

        server.Time.SetUtcNow(due + TimeSpan.FromDays(1));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 0));
        var kept = (await server.FindAccountAsync("returning@example.com")).ShouldNotBeNull();
        kept.DeletionNoticeSentAt.ShouldBeNull();
        kept.DeletionWarnedAt.ShouldBeNull();
        notices.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Two_instances_at_once_tell_a_user_once_and_delete_an_account_once()
    {
        var notices = new ConcurrentQueue<AccountDeletionNotice>();
        var events = new ConcurrentQueue<AccountDeletedEvent>();
        await using var server = await StartSweepingAsync(Rules(), notices, builder =>
            builder.Services.AddSingleton<IIntegrationEventHandler<AccountDeletedEvent>>(new Recorder(events)));
        var unused = await server.CreateAccountAsync("unused@example.com");
        var idle = await server.CreateAccountAsync("idle@example.com");
        await server.SignInAsync(idle.Id);
        var due = server.Time.GetUtcNow().AddMonths(13);

        server.Time.Advance(TimeSpan.FromDays(30));
        var first = await Task.WhenAll(SweepAsync(server), SweepAsync(server));
        first.Sum(result => result.DeletedWithoutAccess).ShouldBe(1);

        server.Time.SetUtcNow(due - TimeSpan.FromDays(14));
        var told = await Task.WhenAll(SweepAsync(server), SweepAsync(server));
        told.Sum(result => result.Warned).ShouldBe(1);
        notices.Count.ShouldBe(1);

        server.Time.SetUtcNow(due);
        var deleted = await Task.WhenAll(SweepAsync(server), SweepAsync(server));
        deleted.Sum(result => result.Deleted).ShouldBe(1);
        events.Select(deletion => deletion.AccountId).ShouldBe([unused.Id, idle.Id]);
        notices.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Without_a_notice_channel_no_account_is_deleted_for_inactivity()
    {
        await using var server = await StartSweepingAsync(Rules(), notices: null);
        var account = await server.CreateAccountAsync("idle@example.com");
        await server.SignInAsync(account.Id);

        server.Time.Advance(TimeSpan.FromDays(800));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 0));
        (await server.FindAccountAsync("idle@example.com")).ShouldNotBeNull();
    }

    [Fact]
    public async Task Inactive_accounts_are_warned_then_deleted_and_signing_in_keeps_them()
    {
        var notices = new ConcurrentQueue<AccountDeletionNotice>();
        await using var server = await StartSweepingAsync(new() { ["JeffOps:TokenServer:InactiveAccounts:DeleteAfter"] = "395.00:00:00" }, notices);
        var idle = await server.CreateAccountAsync("idle@example.com");
        var returning = await server.CreateAccountAsync("returning@example.com");

        // Inactive for 13 months less the 30 days' notice: both users are told, in the default text.
        server.Time.Advance(TimeSpan.FromDays(366));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(2, 0, 0));
        notices.Select(notice => notice.AccountId).ShouldBe([idle.Id, returning.Id], ignoreOrder: true);
        notices.First().Texts.ShouldHaveSingleItem().Key.ShouldBe("en");

        // One signs in: that cancels it. A pass meanwhile tells no one again.
        await server.SignInAsync(returning.Id);
        server.Time.Advance(TimeSpan.FromDays(29));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0));

        // The notice is over: the account still unused goes.
        server.Time.Advance(TimeSpan.FromDays(2));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 1, 0));
        (await server.FindAccountAsync("idle@example.com")).ShouldBeNull();
        (await server.FindAccountAsync("returning@example.com")).ShouldNotBeNull();
    }

    [Fact]
    public async Task An_inactive_account_that_can_t_be_deleted_is_kept_untold_and_its_user_is_told_before_it_goes()
    {
        var notices = new ConcurrentQueue<AccountDeletionNotice>();
        var blocked = new HashSet<Guid>();
        await using var server = await StartSweepingAsync(new() { ["JeffOps:TokenServer:InactiveAccounts:DeleteAfter"] = "395.00:00:00" }, notices, builder =>
            builder.Services.AddScoped<Application.Abstractions.IAccountDataEraser>(_ => new Blocking(blocked)));
        var managed = await server.CreateAccountAsync("managed@example.com");
        blocked.Add(managed.Id);

        server.Time.Advance(TimeSpan.FromDays(366));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 1));
        notices.ShouldBeEmpty("its deletion won't happen");

        // Looked at again a notice period later, behind the others.
        server.Time.Advance(TimeSpan.FromDays(31));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 1));
        (await server.FindAccountAsync("managed@example.com"))!.DeletionWarnedAt.ShouldBe(DateTimeOffset.FromUnixTimeMilliseconds(server.Time.GetUtcNow().ToUnixTimeMilliseconds()), "queued again, behind the others");

        // Once it can be deleted, its user is told first, and it goes a notice period later.
        blocked.Clear();
        server.Time.Advance(TimeSpan.FromDays(31));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(1, 0, 0));
        server.Time.Advance(TimeSpan.FromDays(30));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 1, 0));
        notices.ShouldHaveSingleItem().AccountId.ShouldBe(managed.Id);
    }

    [Theory]
    [InlineData("JeffOps:TokenServer:InactiveAccounts:DeleteAfter", "30.00:00:00")]
    [InlineData("JeffOps:TokenServer:InactiveAccounts:DeleteAfter", "10.00:00:00")]
    [InlineData("JeffOps:TokenServer:InactiveAccounts:DeleteAfterMonths", "0")]
    [InlineData("JeffOps:TokenServer:InactiveAccounts:DeleteWithoutAccessAfter", "01:00:00")]
    [InlineData("JeffOps:TokenServer:InactiveAccounts:NoticeTexts:en", "Your account goes soon.")]
    [InlineData("JeffOps:TokenServer:InactiveAccounts:DeleteWithoutAccessAfter", "30.00:00:00")]
    public async Task Unused_accounts_are_deleted_only_on_sound_settings(string setting, string value) =>
        (await Should.ThrowAsync<Microsoft.Extensions.Options.OptionsValidationException>(() => TokenServerHost.StartAsync(new()
        {
            [setting] = value,
        }))).Message.ShouldContain("InactiveAccounts");

    [Theory]
    [InlineData("2026-12-25T00:00:00+01:00")]
    [InlineData("2099-01-01T00:00:00Z")]
    public async Task The_no_access_rule_starts_at_a_utc_time_no_later_than_two_days_from_now(string since) =>
        (await Should.ThrowAsync<Microsoft.Extensions.Options.OptionsValidationException>(() => TokenServerHost.StartAsync(new()
        {
            ["JeffOps:TokenServer:InactiveAccounts:DeleteWithoutAccessAfter"] = "30.00:00:00",
            ["JeffOps:TokenServer:InactiveAccounts:NoAccessRuleSince"] = since,
        }))).Message.ShouldContain("NoAccessRuleSince");

    [Fact]
    public async Task Months_and_a_time_span_are_not_set_together() =>
        (await Should.ThrowAsync<Microsoft.Extensions.Options.OptionsValidationException>(() => TokenServerHost.StartAsync(new()
        {
            ["JeffOps:TokenServer:InactiveAccounts:DeleteAfter"] = "395.00:00:00",
            ["JeffOps:TokenServer:InactiveAccounts:DeleteAfterMonths"] = "13",
        }))).Message.ShouldContain("DeleteAfterMonths");

    [Fact]
    public async Task An_account_created_before_the_rule_started_counts_as_having_received_access()
    {
        var settings = Rules();
        settings["JeffOps:TokenServer:InactiveAccounts:NoAccessRuleSince"] = DateTimeOffset.UtcNow.AddHours(1).ToString("O", System.Globalization.CultureInfo.InvariantCulture);
        await using var server = await StartSweepingAsync(settings, new());
        await server.CreateAccountAsync("before@example.com");
        server.Time.Advance(TimeSpan.FromHours(2));
        await server.CreateAccountAsync("after@example.com");

        server.Time.Advance(TimeSpan.FromDays(30));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 1));
        (await server.FindAccountAsync("before@example.com"))!.AccessSeenAt.ShouldNotBeNull("an instance before the rule may not have recorded its access");
        (await server.FindAccountAsync("after@example.com")).ShouldBeNull();
    }

    [Fact]
    public async Task A_refresh_and_a_pat_exchange_record_access_a_sign_in_on_an_older_instance_didn_t()
    {
        await using var server = await StartSweepingAsync(Rules(), new());
        var account = await server.CreateAccountAsync("older@example.com");
        var tokens = await server.SignInAsync(account.Id);
        var pat = await server.SendAsync(HttpMethod.Post, "account/pats", tokens.AccessToken, JsonContent.Create(new CreatePersonalAccessTokenRequest("ci", 7, ["reports.read"])));
        var secret = (await pat.Content.ReadFromJsonAsync<CreatePersonalAccessTokenResponse>(TestContext.Current.CancellationToken))!.Secret;

        await ForgetAccessAsync(server, account.Id);
        (await server.RefreshAsync(tokens.RefreshToken!)).AccessToken.ShouldNotBeNull();
        (await server.FindAccountAsync("older@example.com"))!.AccessSeenAt.ShouldNotBeNull("a refresh is access too");

        await ForgetAccessAsync(server, account.Id);
        (await server.ExchangePatAsync(secret)).AccessToken.ShouldNotBeNull();
        (await server.FindAccountAsync("older@example.com"))!.AccessSeenAt.ShouldNotBeNull("a PAT exchange is access too");
    }

    [Fact]
    public async Task A_sign_in_that_gets_there_before_the_deletion_keeps_the_account()
    {
        TokenServerHost? host = null;
        await using var server = await StartSweepingAsync(Rules(), new(), builder =>
            builder.Services.AddScoped<IAccountAccessEvidence>(_ => new Evidence(async accountId =>
            {
                // Between the sweep finding the account and claiming it, its user signs in to a client.
                await host!.SignInAsync(accountId);
                return false;
            })));
        host = server;
        var account = await server.CreateAccountAsync("racing@example.com");

        server.Time.Advance(TimeSpan.FromDays(30));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 0));
        (await server.FindAccountAsync("racing@example.com"))!.Status.ShouldBe(Domain.Accounts.AccountStatus.Active);
    }

    [Fact]
    public async Task A_sign_in_that_comes_while_the_account_is_being_deleted_is_refused_not_failed()
    {
        TokenServerHost? host = null;
        Uri? answer = null;
        await using var server = await StartSweepingAsync(Rules(), new(), builder =>
            builder.Services.AddScoped<Application.Abstractions.IAccountDataEraser>(_ => new DuringErase(async accountId =>
                answer = (await host!.AuthorizeAsync(accountId)).Location)));
        host = server;
        await server.CreateAccountAsync("racing@example.com");

        server.Time.Advance(TimeSpan.FromDays(30));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 1));
        answer.ShouldNotBeNull().Query.ShouldContain("error=access_denied", customMessage: "refused like any inactive account, not a server error");
        (await server.FindAccountAsync("racing@example.com")).ShouldBeNull();
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 0));
    }

    [Fact]
    public async Task Of_a_sign_in_and_a_deletion_claim_on_the_same_account_the_first_wins_and_the_other_changes_nothing()
    {
        await using var server = await StartSweepingAsync(Rules(), new());
        var ct = TestContext.Current.CancellationToken;
        var signedInFirst = await server.CreateAccountAsync("first@example.com");
        var claimedFirst = await server.CreateAccountAsync("claimed@example.com");
        var now = server.Time.GetUtcNow();

        // The sign-in first: the claim finds the account has access.
        await using (var signIn = server.Services.CreateAsyncScope())
        await using (var sweep = server.Services.CreateAsyncScope())
        {
            var repository = signIn.ServiceProvider.GetRequiredService<IAccountRepository>();
            var loaded = (await repository.FindAsync(signedInFirst.Id, ct))!;
            loaded.RecordAccess(now);
            (await repository.TrySaveUseAsync(loaded, ct)).ShouldBeTrue();
            (await sweep.ServiceProvider.GetRequiredService<IAccountRepository>().TryClaimWithoutAccessAsync(signedInFirst.Id, Domain.Accounts.AccountStatus.Active, now, ct)).ShouldBeFalse();
        }

        // The claim first: the sign-in read the account before, and its write changes nothing and throws nothing.
        await using (var signIn = server.Services.CreateAsyncScope())
        await using (var sweep = server.Services.CreateAsyncScope())
        {
            var repository = signIn.ServiceProvider.GetRequiredService<IAccountRepository>();
            var loaded = (await repository.FindAsync(claimedFirst.Id, ct))!;
            (await sweep.ServiceProvider.GetRequiredService<IAccountRepository>().TryClaimWithoutAccessAsync(claimedFirst.Id, Domain.Accounts.AccountStatus.Active, now, ct)).ShouldBeTrue();
            loaded.RecordAccess(now);
            (await repository.TrySaveUseAsync(loaded, ct)).ShouldBeFalse();
            await signIn.ServiceProvider.GetRequiredService<IUnitOfWork>().SaveChangesAsync(ct);
        }

        var claimed = (await server.FindAccountAsync("claimed@example.com"))!;
        claimed.Status.ShouldBe(Domain.Accounts.AccountStatus.Deleting);
        claimed.AccessSeenAt.ShouldBeNull();
        (await server.FindAccountAsync("first@example.com"))!.AccessSeenAt.ShouldNotBeNull();
    }

    [Fact]
    public async Task An_account_whose_deletion_fails_is_skipped_and_given_back_and_the_others_still_go()
    {
        var failing = new HashSet<Guid>();
        await using var server = await StartSweepingAsync(Rules(), new(), builder =>
            builder.Services.AddScoped<Application.Abstractions.IAccountDataEraser>(_ => new DuringErase(accountId =>
                failing.Contains(accountId) ? throw new InvalidOperationException("The store failed.") : Task.CompletedTask)));
        var broken = await server.CreateAccountAsync("broken@example.com");
        failing.Add(broken.Id);
        server.Time.Advance(TimeSpan.FromSeconds(1));
        await server.CreateAccountAsync("fine@example.com");

        server.Time.Advance(TimeSpan.FromDays(30));
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 1, 1));
        (await server.FindAccountAsync("fine@example.com")).ShouldBeNull();
        (await server.FindAccountAsync("broken@example.com"))!.Status.ShouldBe(Domain.Accounts.AccountStatus.Active, "given back, not left claimed");

        // Once the store works again, it goes at a later pass.
        failing.Clear();
        server.Time.Advance(DeleteInactiveAccountsHandler.DeletionClaim);
        (await SweepAsync(server)).ShouldBe(new InactiveAccountsResult(0, 0, 0, 1));
        (await server.FindAccountAsync("broken@example.com")).ShouldBeNull();
    }

    private static async Task ForgetAccessAsync(TokenServerHost server, Guid accountId)
    {
        await using var scope = server.Services.CreateAsyncScope();
        await scope.ServiceProvider.GetRequiredService<Infrastructure.Persistence.AuthenticationDbContext>().Accounts
            .Where(account => account.Id == accountId)
            .ExecuteUpdateAsync(set => set.SetProperty(account => account.AccessSeenAt, (DateTimeOffset?)null), TestContext.Current.CancellationToken);
    }

    private static async Task<InactiveAccountsResult> SweepAsync(TokenServerHost server)
    {
        await using var scope = server.Services.CreateAsyncScope();
        var result = await scope.ServiceProvider.GetRequiredService<ICommandHandler<DeleteInactiveAccountsCommand, InactiveAccountsResult>>()
            .HandleAsync(new DeleteInactiveAccountsCommand(), TestContext.Current.CancellationToken);
        return result.Value;
    }

    private static async Task<int> StoredTokensAsync(TokenServerHost server, Guid accountId)
    {
        await using var scope = server.Services.CreateAsyncScope();
        var count = 0;
        await foreach (var _ in scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>().FindBySubjectAsync(accountId.ToString(), TestContext.Current.CancellationToken))
        {
            count++;
        }

        return count;
    }

    private static async Task<string?> CodeAsync(HttpResponseMessage response)
    {
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        return body.RootElement.TryGetProperty("code", out var code) ? code.GetString() : null;
    }

    private sealed class Recorder(ConcurrentQueue<AccountDeletedEvent> events) : IIntegrationEventHandler<AccountDeletedEvent>
    {
        public Task HandleAsync(AccountDeletedEvent integrationEvent, CancellationToken cancellationToken)
        {
            events.Enqueue(integrationEvent);
            return Task.CompletedTask;
        }
    }

    private sealed class Blocking(HashSet<Guid> blocked) : Application.Abstractions.IAccountDataEraser
    {
        public Task<Application.Abstractions.AccountDeletionBlocker?> BlockerAsync(Guid accountId, CancellationToken cancellationToken) =>
            Task.FromResult(blocked.Contains(accountId) ? new Application.Abstractions.AccountDeletionBlocker("managed_by_organization", "Managed.") : null);

        public Task EraseAsync(Guid accountId, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class NoticeRecorder(ConcurrentQueue<AccountDeletionNotice> notices) : IAccountDeletionNotifier
    {
        public Task SendAsync(AccountDeletionNotice notice, CancellationToken cancellationToken)
        {
            notices.Enqueue(notice);
            return Task.CompletedTask;
        }
    }

    private sealed class Evidence(Func<Guid, Task<bool>> hasAccess) : Application.Abstractions.IAccountAccessEvidence
    {
        public Evidence(HashSet<Guid> withAccess)
            : this(accountId => Task.FromResult(withAccess.Contains(accountId)))
        {
        }

        public Task<bool> HasAccessAsync(Guid accountId, CancellationToken cancellationToken) => hasAccess(accountId);
    }

    /// <summary>An eraser that does something while an account is being deleted (after it was claimed).</summary>
    private sealed class DuringErase(Func<Guid, Task> during) : Application.Abstractions.IAccountDataEraser
    {
        public Task<Application.Abstractions.AccountDeletionBlocker?> BlockerAsync(Guid accountId, CancellationToken cancellationToken) =>
            Task.FromResult<Application.Abstractions.AccountDeletionBlocker?>(null);

        public Task EraseAsync(Guid accountId, CancellationToken cancellationToken) => during(accountId);
    }
}
