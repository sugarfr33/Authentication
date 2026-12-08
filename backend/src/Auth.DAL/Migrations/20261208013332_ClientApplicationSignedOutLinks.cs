using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Auth.DAL.Migrations
{
    /// <summary>
    /// Signed-out page app list (schema change approved by the human, 2026-12-08): auth.ClientApplication.HomeUrl
    /// nvarchar(512) NULL and ShowOnSignedOut bit NOT NULL, default 0 (DF_ClientApplication_ShowOnSignedOut). Additive:
    /// existing applications are not listed until an admin sets both.
    /// </summary>
    internal partial class ClientApplicationSignedOutLinks : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "HomeUrl",
                schema: "auth",
                table: "ClientApplication",
                type: "nvarchar(512)",
                maxLength: 512,
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "ShowOnSignedOut",
                schema: "auth",
                table: "ClientApplication",
                type: "bit",
                nullable: false,
                defaultValue: false)
                .Annotation("Relational:DefaultConstraintName", "DF_ClientApplication_ShowOnSignedOut");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "HomeUrl",
                schema: "auth",
                table: "ClientApplication");

            migrationBuilder.DropColumn(
                name: "ShowOnSignedOut",
                schema: "auth",
                table: "ClientApplication")
                .Annotation("Relational:DefaultConstraintName", "DF_ClientApplication_ShowOnSignedOut");
        }
    }
}
