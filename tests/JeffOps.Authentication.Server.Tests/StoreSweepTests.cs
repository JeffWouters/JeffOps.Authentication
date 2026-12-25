using System.Net;
using JeffOps.Authentication.Infrastructure.Persistence;
using JeffOps.Authentication.Infrastructure.Server;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenIddict.EntityFrameworkCore.Models;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace JeffOps.Authentication.Server.Tests;

/// <summary>What the minute sweep of short-lived tokens (D32) deletes, and what it never touches.</summary>
public sealed class StoreSweepTests
{
    [Fact]
    public async Task A_code_not_yet_expired_is_kept_and_its_replay_still_revokes_what_it_gave()
    {
        await using var host = await TokenServerHost.StartAsync();
        var account = await host.CreateAccountAsync();
        var (location, verifier) = await host.AuthorizeAsync(account.Id, scope: "openid offline_access api");
        var code = QueryHelpers.ParseQuery(location.Query)["code"].ToString();
        var redeem = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = TokenServerHost.BffRedirect,
            ["code_verifier"] = verifier,
            ["client_id"] = TokenServerHost.BffClient,
            ["client_secret"] = TokenServerHost.BffSecret,
        };
        var tokens = await host.TokenAsync(redeem);
        tokens.Status.ShouldBe(HttpStatusCode.OK);

        // A minute on, the redeemed code hasn't expired: the sweep leaves it, so a replay is still recognised as one.
        host.Time.Advance(TimeSpan.FromMinutes(1));
        await SweepAsync(host);
        (await CountAsync(host, TokenTypeIdentifiers.Private.AuthorizationCode)).ShouldBe(1);

        (await host.TokenAsync(redeem)).Error.ShouldBe("invalid_grant");
        (await host.RefreshAsync(tokens.RefreshToken!)).Error.ShouldBe("invalid_grant", "the replay revoked the tokens the code gave");
    }

    [Fact]
    public async Task Refresh_and_access_tokens_are_never_swept()
    {
        await using var host = await TokenServerHost.StartAsync();
        var account = await host.CreateAccountAsync();
        (await host.SignInAsync(account.Id)).Status.ShouldBe(HttpStatusCode.OK);
        var refresh = await CountAsync(host, TokenTypeIdentifiers.RefreshToken);
        var access = await CountAsync(host, TokenTypeIdentifiers.AccessToken);
        refresh.ShouldBeGreaterThan(0);

        // Long past the access token's expiry and the short-lived retention: those are PruneAfter's, not the sweep's.
        host.Time.Advance(TimeSpan.FromHours(2));
        await SweepAsync(host);

        (await CountAsync(host, TokenTypeIdentifiers.RefreshToken)).ShouldBe(refresh);
        (await CountAsync(host, TokenTypeIdentifiers.AccessToken)).ShouldBe(access);
    }

    [Fact]
    public async Task Upstream_sign_in_state_is_swept_once_expired_past_the_retention()
    {
        await using var host = await TokenServerHost.StartAsync();
        var now = host.Time.GetUtcNow().UtcDateTime;
        await using (var scope = host.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
            db.Set<OpenIddictEntityFrameworkCoreToken>().AddRange(
                new OpenIddictEntityFrameworkCoreToken { Type = TokenTypeIdentifiers.Private.StateToken, Status = Statuses.Valid, CreationDate = now.AddMinutes(-30), ExpirationDate = now.AddMinutes(-10) },
                new OpenIddictEntityFrameworkCoreToken { Type = TokenTypeIdentifiers.Private.StateToken, Status = Statuses.Valid, CreationDate = now.AddMinutes(-5), ExpirationDate = now.AddMinutes(-1) },
                new OpenIddictEntityFrameworkCoreToken { Type = TokenTypeIdentifiers.Private.StateToken, Status = Statuses.Valid, CreationDate = now, ExpirationDate = now.AddMinutes(10) });
            await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        await SweepAsync(host);

        (await CountAsync(host, TokenTypeIdentifiers.Private.StateToken)).ShouldBe(2, "only the one expired longer than the 5-minute retention is deleted");
    }

    private static Task SweepAsync(TokenServerHost host) =>
        host.Services.GetServices<IHostedService>().OfType<StoreMaintenance>().Single().SweepAsync(TestContext.Current.CancellationToken);

    private static async Task<int> CountAsync(TokenServerHost host, string type)
    {
        await using var scope = host.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>().Set<OpenIddictEntityFrameworkCoreToken>()
            .CountAsync(token => token.Type == type, TestContext.Current.CancellationToken);
    }
}
