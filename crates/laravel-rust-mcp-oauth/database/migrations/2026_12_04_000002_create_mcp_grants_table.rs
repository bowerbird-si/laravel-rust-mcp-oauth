use laravel::db::{AnyTransaction, Driver};

use crate::config::migration_table as table_name;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let oauth_clients = table_name("oauth_clients")?;
    let client_foreign = table_name("grant_client_fk")?;
    let user_revoked = table_name("grant_user_revoked_idx")?;
    // InnoDB already indexes the referencing column for the foreign key.
    let client_index = match tx.driver() {
        Driver::MySql | Driver::MariaDb => None,
        _ => Some(table_name("grant_client_idx")?),
    };
    let collation = match tx.driver() {
        Driver::MySql => Some("utf8mb4_0900_bin"),
        Driver::MariaDb => Some("utf8mb4_nopad_bin"),
        _ => None,
    };
    tx.schema()
        .create(table_name("grants")?, |table| {
            if let Some(collation) = collation {
                table.charset("utf8mb4");
                table.collation(collation);
            }
            table.ulid("id").primary();
            table
                .foreign_ulid("mcp_oauth_client_id")
                .references(oauth_clients)
                .name(client_foreign)
                .cascade_on_delete();
            if let Some(client_index) = client_index {
                table.index("mcp_oauth_client_id").name(client_index);
            }
            // An application's integer, UUID, or string ID is represented as text.
            table.string("user_id");
            table.json("scopes");
            table.string("family").length(32);
            table.timestamp("last_used_at").nullable();
            table.timestamp("revoked_at").nullable();
            table.timestamps();
            table.index(["user_id", "revoked_at"]).name(user_revoked);
        })
        .await
}
