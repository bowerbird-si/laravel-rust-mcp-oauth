use laravel::db::{AnyTransaction, Driver};

use crate::config::migration_table as table_name;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let oauth_clients = table_name("oauth_clients")?;
    let client_foreign = table_name("request_client_fk")?;
    let expiry_index = table_name("request_expiry_idx")?;
    // InnoDB already indexes the referencing column for the foreign key.
    let client_index = match tx.driver() {
        Driver::MySql | Driver::MariaDb => None,
        _ => Some(table_name("request_client_idx")?),
    };
    let collation = match tx.driver() {
        Driver::MySql => Some("utf8mb4_0900_bin"),
        Driver::MariaDb => Some("utf8mb4_nopad_bin"),
        _ => None,
    };
    tx.schema()
        .create(table_name("authorization_requests")?, |table| {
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
            table.text("redirect_uri");
            table.text("state").nullable();
            table.string("code_challenge").length(128);
            table.json("scopes");
            table.string("resource").length(512).nullable();
            table.timestamp("expires_at");
            table.index("expires_at").name(expiry_index);
            table.timestamps();
        })
        .await
}
