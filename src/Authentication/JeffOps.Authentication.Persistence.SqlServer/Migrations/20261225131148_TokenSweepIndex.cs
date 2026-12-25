using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace JeffOps.Authentication.Persistence.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class TokenSweepIndex : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // Built online where the edition can (Enterprise or Developer, Azure SQL Database, Managed Instance), so a large
            // token table stays usable while it is built; elsewhere (Express, LocalDB) offline. The model declares the same
            // index (AuthenticationDbContext), which SQLite gets from the model.
            migrationBuilder.Sql("""
                IF CAST(SERVERPROPERTY('EngineEdition') AS int) IN (3, 5, 8)
                    EXEC(N'CREATE INDEX [IX_OpenIddictTokens_Type_ExpirationDate] ON [auth].[OpenIddictTokens] ([Type], [ExpirationDate]) WITH (ONLINE = ON);');
                ELSE
                    EXEC(N'CREATE INDEX [IX_OpenIddictTokens_Type_ExpirationDate] ON [auth].[OpenIddictTokens] ([Type], [ExpirationDate]);');
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_OpenIddictTokens_Type_ExpirationDate",
                schema: "auth",
                table: "OpenIddictTokens");
        }
    }
}
