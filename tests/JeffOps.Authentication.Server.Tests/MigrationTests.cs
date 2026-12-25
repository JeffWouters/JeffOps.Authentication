using JeffOps.Authentication.Application.DependencyInjection;
using JeffOps.Authentication.Delegation.Infrastructure;
using JeffOps.Authentication.Delegation.SqlServer;
using JeffOps.Authentication.Enterprise.Infrastructure;
using JeffOps.Authentication.Enterprise.SqlServer;
using JeffOps.Authentication.Infrastructure.DependencyInjection;
using JeffOps.Authentication.Infrastructure.Persistence;
using JeffOps.Authentication.LocalAccounts.Infrastructure;
using JeffOps.Authentication.LocalAccounts.SqlServer;
using JeffOps.Authentication.Persistence.SqlServer;
using JeffOps.Authentication.Tenancy.Infrastructure;
using JeffOps.Authentication.Tenancy.SqlServer;
using JeffOps.Authentication.Tests.Shared;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace JeffOps.Authentication.Server.Tests;

public sealed class MigrationTests
{
    /// <summary>A model change without its migration would ship a schema the code doesn't match. No database needed.</summary>
    [Fact]
    public void Every_model_matches_its_sql_server_migrations()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["ConnectionStrings:authentication"] = "Server=(unused);Database=unused" })
            .Build();
        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(configuration);
        services.AddJeffOpsAuthentication(configuration).AddSqlServerPersistence();
        JeffOps.Authentication.Testing.TestKeyRing.AddTestKeyRing(services);
        var modules = new AuthenticationBuilder(services, configuration);
        modules.AddDelegation().AddSqlServerPersistence();
        modules.AddEnterprise().AddSqlServerPersistence();
        modules.AddLocalAccounts().AddSqlServerPersistence();
        modules.AddTenancy().AddSqlServerPersistence();

        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();
        DbContext[] contexts =
        [
            scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>(),
            scope.ServiceProvider.GetRequiredService<DelegationDbContext>(),
            scope.ServiceProvider.GetRequiredService<EnterpriseDbContext>(),
            scope.ServiceProvider.GetRequiredService<LocalAccountsDbContext>(),
            scope.ServiceProvider.GetRequiredService<TenancyDbContext>(),
        ];

        foreach (var context in contexts)
        {
            context.Database.HasPendingModelChanges().ShouldBeFalse($"{context.GetType().Name} changed without a migration: run dotnet ef migrations add.");
        }
    }

    /// <summary>Accounts from before activity was recorded count as active from the migration on, so none is found inactive at once.</summary>
    [Fact]
    public async Task On_sql_server_existing_accounts_count_as_active_from_the_migration()
    {
        Assert.SkipUnless(TestDatabase.SqlServer, "Runs with JEFFOPS_TEST_DATABASE=SqlServer.");
        var connectionString = await TestDatabase.CreateSqlServerAsync("migration", TestContext.Current.CancellationToken);
        try
        {
            var configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?> { ["ConnectionStrings:authentication"] = connectionString })
                .Build();
            var services = new ServiceCollection();
            services.AddSingleton<IConfiguration>(configuration);
            services.AddJeffOpsAuthentication(configuration).AddSqlServerPersistence();
            JeffOps.Authentication.Testing.TestKeyRing.AddTestKeyRing(services);
            await using var provider = services.BuildServiceProvider();
            await using var scope = provider.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
            var migrator = db.GetInfrastructure().GetRequiredService<Microsoft.EntityFrameworkCore.Migrations.IMigrator>();

            await migrator.MigrateAsync("20261020183413_ProviderSessions", TestContext.Current.CancellationToken);
            await db.Database.ExecuteSqlAsync($"""
                INSERT INTO [auth].[Accounts] ([Id], [Email], [EmailVerified], [DisplayName], [Status], [CreatedAt], [UpdatedAt])
                VALUES ({Guid.NewGuid()}, N'old@example.com', 1, N'Old', N'Active', '2020-01-01T00:00:00+00:00', '2020-01-01T00:00:00+00:00');
                """, TestContext.Current.CancellationToken);
            var before = DateTimeOffset.UtcNow.AddMinutes(-5);

            await migrator.MigrateAsync(cancellationToken: TestContext.Current.CancellationToken);

            var account = await db.Accounts.SingleAsync(TestContext.Current.CancellationToken);
            account.LastActiveAt.ShouldBeGreaterThan(before);
            account.DeletionWarnedAt.ShouldBeNull();
            account.DeletionNoticeSentAt.ShouldBeNull();
            account.AccessSeenAt.ShouldNotBeNull("existing accounts count as having received access: none is deleted for having had none");
        }
        finally
        {
            await TestDatabase.DeleteAsync(connectionString);
        }
    }

    /// <summary>Rows written before names were stored normalized get them from the migration, and stay unique by them.</summary>
    [Fact]
    public async Task On_sql_server_existing_scim_names_are_normalized_by_the_migration()
    {
        Assert.SkipUnless(TestDatabase.SqlServer, "Runs with JEFFOPS_TEST_DATABASE=SqlServer.");
        var connectionString = await TestDatabase.CreateSqlServerAsync("migration", TestContext.Current.CancellationToken);
        try
        {
            var configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?> { ["ConnectionStrings:authentication"] = connectionString })
                .Build();
            var services = new ServiceCollection();
            services.AddSingleton<IConfiguration>(configuration);
            new AuthenticationBuilder(services, configuration).AddEnterprise().AddSqlServerPersistence();
            await using var provider = services.BuildServiceProvider();
            await using var scope = provider.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<EnterpriseDbContext>();
            var migrator = db.GetInfrastructure().GetRequiredService<Microsoft.EntityFrameworkCore.Migrations.IMigrator>();

            await migrator.MigrateAsync("20261017084646_ScimExternalIdCaseExact", TestContext.Current.CancellationToken);
            var tenant = Guid.NewGuid();
            await db.Database.ExecuteSqlAsync($"""
                INSERT INTO [enterprise].[ScimUsers] ([TenantId], [AccountId], [CreatedAccount], [DisabledAccount], [UserName], [Active], [Created], [LastModified], [Version])
                VALUES ({tenant}, {Guid.NewGuid()}, 0, 0, N'Jo.Doe@Contoso.COM', 1, SYSDATETIMEOFFSET(), SYSDATETIMEOFFSET(), 1);
                INSERT INTO [enterprise].[ScimGroups] ([Id], [TenantId], [DisplayName], [Created], [LastModified], [Version])
                VALUES ({Guid.NewGuid()}, {tenant}, N'Engineers EU', SYSDATETIMEOFFSET(), SYSDATETIMEOFFSET(), 1);
                """, TestContext.Current.CancellationToken);

            await migrator.MigrateAsync(cancellationToken: TestContext.Current.CancellationToken);

            (await db.ScimUsers.SingleAsync(TestContext.Current.CancellationToken)).NormalizedUserName.ShouldBe("jo.doe@contoso.com");
            (await db.ScimGroups.SingleAsync(TestContext.Current.CancellationToken)).NormalizedDisplayName.ShouldBe("engineers eu");
            await Should.ThrowAsync<DbUpdateException>(async () =>
            {
                var duplicate = Enterprise.Domain.ScimUser.Provision(tenant, Guid.NewGuid(), createdAccount: false, DateTimeOffset.UtcNow);
                duplicate.Update("JO.DOE@contoso.com", null, null, null, null, active: true, DateTimeOffset.UtcNow);
                db.ScimUsers.Add(duplicate);
                await db.SaveChangesAsync(TestContext.Current.CancellationToken);
            });
        }
        finally
        {
            await TestDatabase.DeleteAsync(connectionString);
        }
    }

    [Fact]
    public async Task On_sql_server_the_hosts_apply_every_migration()
    {
        Assert.SkipUnless(TestDatabase.SqlServer, "Runs with JEFFOPS_TEST_DATABASE=SqlServer.");
        await using var host = await TokenServerHost.StartAsync();

        await using var scope = host.Services.CreateAsyncScope();
        var database = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>().Database;
        database.ProviderName.ShouldBe("Microsoft.EntityFrameworkCore.SqlServer");
        (await database.GetPendingMigrationsAsync(TestContext.Current.CancellationToken)).ShouldBeEmpty();
        (await database.GetAppliedMigrationsAsync(TestContext.Current.CancellationToken)).ShouldNotBeEmpty();
    }

    [Fact]
    public async Task A_start_with_nothing_to_migrate_takes_no_migration_lock_and_rewrites_no_scope()
    {
        var logs = new MalformedRequestTests.LevelledLogs();
        await using var host = await TokenServerHost.StartAsync(configure: builder =>
        {
            builder.Logging.SetMinimumLevel(Microsoft.Extensions.Logging.LogLevel.Debug);
            builder.Services.AddSingleton<Microsoft.Extensions.Logging.ILoggerProvider>(logs);
        });
        var ct = TestContext.Current.CancellationToken;
        var tokens = await ScopeTokensAsync(host);
        var locks = Locks(logs);
        if (TestDatabase.SqlServer)
        {
            locks.ShouldBeGreaterThan(0, "the first start migrated, under the lock");
        }

        // Another replica starting on the same, migrated and seeded, database.
        var startup = Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetServices<Microsoft.Extensions.Hosting.IHostedService>(host.Services)
            .Single(service => service.GetType().Name == "AuthenticationStartup");
        await startup.StartAsync(ct);

        (await ScopeTokensAsync(host)).ShouldBe(tokens, "no scope written: configuration didn't change them");
        Locks(logs).ShouldBe(locks, "no migration lock taken: nothing was pending");
    }

    private static int Locks(MalformedRequestTests.LevelledLogs logs) =>
        logs.Messages.Count(message => message.Contains("exclusive lock for migration", StringComparison.OrdinalIgnoreCase));

    private static async Task<List<string?>> ScopeTokensAsync(TokenServerHost host)
    {
        await using var scope = host.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>()
            .Set<OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreScope>()
            .OrderBy(entry => entry.Name).Select(entry => entry.ConcurrencyToken).ToListAsync(TestContext.Current.CancellationToken);
    }
}
