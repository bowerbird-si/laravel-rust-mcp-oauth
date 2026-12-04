use laravel::db::{AnyTransaction, Driver};

use crate::config::migration_table as table_name;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let grants = table_name("grants")?;
    let hash_index = table_name("code_hash_unique")?;
    let grant_foreign = table_name("code_grant_fk")?;
    let expiry_index = table_name("code_expiry_idx")?;
    let collation = match tx.driver() {
        Driver::MySql => Some("utf8mb4_0900_bin"),
        Driver::MariaDb => Some("utf8mb4_nopad_bin"),
        _ => None,
    };
    tx.schema()
        .create(table_name("authorization_codes")?, |table| {
            if let Some(collation) = collation {
                table.charset("utf8mb4");
                table.collation(collation);
            }
            table.id();
            table.char("code_hash").length(64);
            table.unique("code_hash").name(hash_index);
            table
                .foreign_ulid("mcp_grant_id")
                .references(grants)
                .name(grant_foreign)
                .cascade_on_delete();
            table.text("redirect_uri");
            table.string("code_challenge").length(128);
            table.string("resource").length(512).nullable();
            table.json("scopes");
            table.timestamp("expires_at");
            table.index("expires_at").name(expiry_index);
            table.timestamp("used_at").nullable();
            table.timestamps();
        })
        .await
}
