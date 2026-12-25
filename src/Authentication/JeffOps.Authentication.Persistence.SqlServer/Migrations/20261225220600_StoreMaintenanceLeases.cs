using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace JeffOps.Authentication.Persistence.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class StoreMaintenanceLeases : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "MaintenanceLeases",
                schema: "auth",
                columns: table => new
                {
                    Name = table.Column<string>(type: "nvarchar(100)", maxLength: 100, nullable: false),
                    RanAtUnixMs = table.Column<long>(type: "bigint", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_MaintenanceLeases", x => x.Name);
                });

            // Built online where the edition can (Enterprise or Developer, Azure SQL Database, Managed Instance), as in
            // TokenSweepIndex, so the token tables stay usable while they are built. The model declares the same indexes.
            migrationBuilder.Sql("""
                IF CAST(SERVERPROPERTY('EngineEdition') AS int) IN (3, 5, 8)
                    EXEC(N'CREATE INDEX [IX_OpenIddictTokens_CreationDate] ON [auth].[OpenIddictTokens] ([CreationDate]) WITH (ONLINE = ON);');
                ELSE
                    EXEC(N'CREATE INDEX [IX_OpenIddictTokens_CreationDate] ON [auth].[OpenIddictTokens] ([CreationDate]);');
                """);
            migrationBuilder.Sql("""
                IF CAST(SERVERPROPERTY('EngineEdition') AS int) IN (3, 5, 8)
                    EXEC(N'CREATE INDEX [IX_OpenIddictTokens_Subject] ON [auth].[OpenIddictTokens] ([Subject]) WITH (ONLINE = ON);');
                ELSE
                    EXEC(N'CREATE INDEX [IX_OpenIddictTokens_Subject] ON [auth].[OpenIddictTokens] ([Subject]);');
                """);
            migrationBuilder.Sql("""
                IF CAST(SERVERPROPERTY('EngineEdition') AS int) IN (3, 5, 8)
                    EXEC(N'CREATE INDEX [IX_OpenIddictAuthorizations_CreationDate] ON [auth].[OpenIddictAuthorizations] ([CreationDate]) WITH (ONLINE = ON);');
                ELSE
                    EXEC(N'CREATE INDEX [IX_OpenIddictAuthorizations_CreationDate] ON [auth].[OpenIddictAuthorizations] ([CreationDate]);');
                """);
            migrationBuilder.Sql("""
                IF CAST(SERVERPROPERTY('EngineEdition') AS int) IN (3, 5, 8)
                    EXEC(N'CREATE INDEX [IX_OpenIddictAuthorizations_Subject] ON [auth].[OpenIddictAuthorizations] ([Subject]) WITH (ONLINE = ON);');
                ELSE
                    EXEC(N'CREATE INDEX [IX_OpenIddictAuthorizations_Subject] ON [auth].[OpenIddictAuthorizations] ([Subject]);');
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "MaintenanceLeases",
                schema: "auth");

            migrationBuilder.DropIndex(
                name: "IX_OpenIddictTokens_CreationDate",
                schema: "auth",
                table: "OpenIddictTokens");

            migrationBuilder.DropIndex(
                name: "IX_OpenIddictTokens_Subject",
                schema: "auth",
                table: "OpenIddictTokens");

            migrationBuilder.DropIndex(
                name: "IX_OpenIddictAuthorizations_CreationDate",
                schema: "auth",
                table: "OpenIddictAuthorizations");

            migrationBuilder.DropIndex(
                name: "IX_OpenIddictAuthorizations_Subject",
                schema: "auth",
                table: "OpenIddictAuthorizations");
        }
    }
}
