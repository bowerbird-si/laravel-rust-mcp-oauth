use laravel::db::{AnyTransaction, Driver};

use crate::config::migration_table as table_name;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let oauth_clients = table_name("oauth_clients")?;
    let client_foreign = table_name("grant_client_fk")?;
    let user_revoked = table_name("grant_user_revoked_idx")?;
    let mysql = matches!(tx.driver(), Driver::MySql | Driver::MariaDb);
    tx.schema()
        .create(table_name("grants")?, |table| {
            table.ulid("id").primary();
            table
                .foreign_ulid("mcp_oauth_client_id")
                .references(oauth_clients)
                .name(client_foreign)
                .cascade_on_delete();
            // An application's integer, UUID, or string ID is represented as text.
            let user_id = table.string("user_id");
            if mysql {
                user_id.collation("utf8mb4_bin");
                table.charset("utf8mb4");
            }
            table.json("scopes");
            table.string("family").length(32);
            table.timestamp("last_used_at").nullable();
            table.timestamp("revoked_at").nullable();
            table.timestamps();
            table.index(["user_id", "revoked_at"]).name(user_revoked);
        })
        .await
}
