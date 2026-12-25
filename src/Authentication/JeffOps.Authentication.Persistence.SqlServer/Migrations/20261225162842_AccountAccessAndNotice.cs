using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace JeffOps.Authentication.Persistence.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class AccountAccessAndNotice : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<long>(
                name: "AccessSeenAtUnixMs",
                schema: "auth",
                table: "Accounts",
                type: "bigint",
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "DeletionNoticeSentAtUnixMs",
                schema: "auth",
                table: "Accounts",
                type: "bigint",
                nullable: true);

            // Existing accounts count as having received access: whether one ever did wasn't recorded, so none is deleted for
            // having had none. Nobody counts as told of a deletion: a warning recorded before this may have gone to no one (an
            // account that couldn't be deleted was queued untold), so each user is told afresh first.
            migrationBuilder.Sql("UPDATE [auth].[Accounts] SET [AccessSeenAtUnixMs] = DATEDIFF_BIG(millisecond, '19700101', SYSUTCDATETIME());");

            migrationBuilder.CreateIndex(
                name: "IX_Accounts_AccessSeenAtUnixMs_LastActiveAtUnixMs",
                schema: "auth",
                table: "Accounts",
                columns: new[] { "AccessSeenAtUnixMs", "LastActiveAtUnixMs" });

            migrationBuilder.CreateIndex(
                name: "IX_Accounts_DeletionNoticeSentAtUnixMs",
                schema: "auth",
                table: "Accounts",
                column: "DeletionNoticeSentAtUnixMs");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_Accounts_AccessSeenAtUnixMs_LastActiveAtUnixMs",
                schema: "auth",
                table: "Accounts");

            migrationBuilder.DropIndex(
                name: "IX_Accounts_DeletionNoticeSentAtUnixMs",
                schema: "auth",
                table: "Accounts");

            migrationBuilder.DropColumn(
                name: "AccessSeenAtUnixMs",
                schema: "auth",
                table: "Accounts");

            migrationBuilder.DropColumn(
                name: "DeletionNoticeSentAtUnixMs",
                schema: "auth",
                table: "Accounts");
        }
    }
}
