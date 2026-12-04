use laravel::db::{AnyTransaction, Driver};

use crate::config::migration_table as table_name;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let client_id_unique = table_name("oauth_client_id_unique")?;
    let collation = match tx.driver() {
        Driver::MySql => Some("utf8mb4_0900_bin"),
        Driver::MariaDb => Some("utf8mb4_nopad_bin"),
        _ => None,
    };
    tx.schema()
        .create(table_name("oauth_clients")?, |table| {
            if let Some(collation) = collation {
                table.charset("utf8mb4");
                table.collation(collation);
            }
            table.ulid("id").primary();
            table.string("client_id").length(512);
            table.unique("client_id").name(client_id_unique);
            table.string("registration").length(8);
            table.string("name").length(120).nullable();
            table.string("client_uri").length(512).nullable();
            table.string("logo_uri").length(512).nullable();
            table.json("redirect_uris");
            table.string("family").length(32);
            table.timestamp("metadata_fetched_at").nullable();
            table.timestamp("last_used_at").nullable();
            table.timestamps();
        })
        .await
}
