use laravel::db::{AnyTransaction, Driver};

use crate::config::migration_table as table_name;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let grants = table_name("grants")?;
    let authorization_codes = table_name("authorization_codes")?;
    let grant_foreign = table_name("token_grant_fk")?;
    let code_foreign = table_name("token_code_fk")?;
    let access_index = table_name("token_access_unique")?;
    let refresh_index = table_name("token_refresh_unique")?;
    let expiry_index = table_name("token_expiry_idx")?;
    let collation = match tx.driver() {
        Driver::MySql => Some("utf8mb4_0900_bin"),
        Driver::MariaDb => Some("utf8mb4_nopad_bin"),
        _ => None,
    };
    tx.schema()
        .create(table_name("tokens")?, |table| {
            if let Some(collation) = collation {
                table.charset("utf8mb4");
                table.collation(collation);
            }
            table.id();
            table
                .foreign_ulid("mcp_grant_id")
                .references(grants)
                .name(grant_foreign)
                .cascade_on_delete();
            table
                .foreign_id("mcp_authorization_code_id")
                .nullable()
                .references(authorization_codes)
                .name(code_foreign)
                .null_on_delete();
            table.char("access_hash").length(64);
            table.unique("access_hash").name(access_index);
            table.timestamp("access_expires_at");
            table.char("refresh_hash").length(64).nullable();
            table.unique("refresh_hash").name(refresh_index);
            table.timestamp("refresh_expires_at").nullable();
            table.big_integer("replaced_by_id").unsigned().nullable();
            table.timestamp("rotated_at").nullable();
            table.timestamp("revoked_at").nullable();
            table.timestamps();
            table.index("refresh_expires_at").name(expiry_index);
        })
        .await
}
