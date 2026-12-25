using JeffOps.Authentication.Enterprise.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace JeffOps.Authentication.Enterprise.SqlServer;

/// <summary>Registers SQL Server as the enterprise module's database.</summary>
public static class EnterpriseSqlServerExtensions
{
    /// <summary>
    /// Stores verified domains, SSO policies and SCIM data in SQL Server (schema <c>enterprise</c>), using the connection string
    /// <paramref name="connectionStringName"/> — by default the token server's own database. With
    /// <paramref name="migrateOnStartup"/>, pending migrations are applied at startup.
    /// </summary>
    public static EnterpriseBuilder AddSqlServerPersistence(this EnterpriseBuilder builder, string connectionStringName = "authentication", bool migrateOnStartup = false)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionStringName);

        builder.UseDatabase((provider, options) =>
        {
            var connectionString = provider.GetRequiredService<IConfiguration>().GetConnectionString(connectionStringName)
                ?? throw new InvalidOperationException($"The connection string '{connectionStringName}' is not configured.");
            options.UseSqlServer(connectionString, Configure);
        });

        if (migrateOnStartup)
        {
            builder.Services.AddScoped<IEnterpriseDatabaseInitializer, MigrateDatabase>();
        }

        return builder;
    }

    internal static void Configure(Microsoft.EntityFrameworkCore.Infrastructure.SqlServerDbContextOptionsBuilder sql) =>
        sql.MigrationsAssembly(typeof(EnterpriseSqlServerExtensions).Assembly.GetName().Name)
            .MigrationsHistoryTable("__EFMigrationsHistory", EnterpriseDbContext.Schema)
            .EnableRetryOnFailure();

    private sealed class MigrateDatabase(EnterpriseDbContext db) : IEnterpriseDatabaseInitializer
    {
        /// <summary>
        /// Applies pending migrations. When none is pending (every start but the first after a deploy with a migration), one
        /// read of the history table and no migration lock (PERF-AUTHN-12).
        /// </summary>
        public async Task InitializeAsync(CancellationToken cancellationToken)
        {
            if ((await db.Database.GetPendingMigrationsAsync(cancellationToken).ConfigureAwait(false)).Any())
            {
                await db.Database.MigrateAsync(cancellationToken).ConfigureAwait(false);
            }
        }
    }
}

/// <summary>Used by <c>dotnet ef migrations</c> only.</summary>
internal sealed class DesignTimeContextFactory : IDesignTimeDbContextFactory<EnterpriseDbContext>
{
    public EnterpriseDbContext CreateDbContext(string[] args)
    {
        // SqlClient's native networking isn't shipped here (docs/DESIGN.md §6.5, D24): the tools use managed networking.
        AppContext.SetSwitch("Switch.Microsoft.Data.SqlClient.UseManagedNetworkingOnWindows", true);
        var options = new DbContextOptionsBuilder<EnterpriseDbContext>()
            .UseSqlServer("Server=(localdb)\\design-time;Database=JeffOpsAuthentication", EnterpriseSqlServerExtensions.Configure)
            .Options;
        return new EnterpriseDbContext(options);
    }
}
