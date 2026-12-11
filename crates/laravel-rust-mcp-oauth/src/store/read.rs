//! Strict text reads for the SQLite driver in Laravel for Rust 0.3.

use laravel::db::{self, AssertSqlSafe, Builder, Decode, Driver, FromRow, Row};

use super::{Client, Code, Grant, Pending, Token};

pub(super) trait StoredRecord: FromRow {
    const COLUMNS: &'static [&'static str];
}

macro_rules! record {
    ($record:ty, $($column:literal),+ $(,)?) => {
        impl StoredRecord for $record {
            const COLUMNS: &'static [&'static str] = &[$($column),+];
        }
    };
}

record!(
    Client,
    "id",
    "client_id",
    "registration",
    "name",
    "client_uri",
    "logo_uri",
    "redirect_uris",
    "family",
    "metadata_fetched_at",
    "last_used_at",
);
record!(
    Grant,
    "id",
    "mcp_oauth_client_id",
    "user_id",
    "scopes",
    "family",
    "created_at",
    "last_used_at",
    "revoked_at",
);
record!(
    Pending,
    "id",
    "mcp_oauth_client_id",
    "state",
    "redirect_uri",
    "code_challenge",
    "resource",
    "scopes",
    "expires_at",
);
record!(
    Code,
    "id",
    "mcp_grant_id",
    "redirect_uri",
    "code_challenge",
    "resource",
    "scopes",
    "expires_at",
    "used_at",
);
record!(
    Token,
    "id",
    "mcp_grant_id",
    "mcp_authorization_code_id",
    "access_expires_at",
    "refresh_expires_at",
    "replaced_by_id",
    "rotated_at",
    "revoked_at",
    "created_at",
    "updated_at",
);

const ENCODING: &str = "__oauth_text_encoding";
const BYTES: &str = "__oauth_text_bytes_";

// The framework's scalar and tuple FromRow implementations require an exact column
// count. Decode the original positions explicitly when there are validation columns.
pub(super) trait Projected: Sized {
    fn decode(row: &Row) -> laravel::Result<Self>;
}

pub(super) struct Scalar<T>(pub T);

impl<T: Decode> Projected for Scalar<T> {
    fn decode(row: &Row) -> laravel::Result<Self> {
        row.try_get(0).map(Self)
    }
}

macro_rules! projected_tuple {
    ($($type:ident $index:literal),+) => {
        impl<$($type: Decode),+> Projected for ($($type,)+) {
            fn decode(row: &Row) -> laravel::Result<Self> {
                Ok(($(row.try_get::<$type>($index)?,)+))
            }
        }
    };
}

projected_tuple!(A 0, B 1);
projected_tuple!(A 0, B 1, C 2);
projected_tuple!(A 0, B 1, C 2, D 3);
projected_tuple!(A 0, B 1, C 2, D 3, E 4);

struct Record<T>(T);

impl<T: StoredRecord> Projected for Record<T> {
    fn decode(row: &Row) -> laravel::Result<Self> {
        T::from_row(row).map(Self)
    }
}

struct Checked<T>(T);

impl<T: Projected> FromRow for Checked<T> {
    fn from_row(row: &Row) -> laravel::Result<Self> {
        validate_text(row)?;
        T::decode(row).map(Self)
    }
}

pub(super) trait StoredQuery {
    async fn first_record<T: StoredRecord>(&self) -> laravel::Result<Option<T>>;
    async fn get_records<T: StoredRecord>(&self) -> laravel::Result<Vec<T>>;
    async fn first_checked<T: Projected>(&self, columns: &[&'static str]) -> laravel::Result<Option<T>>;
    async fn get_checked<T: Projected>(&self, columns: &[&'static str]) -> laravel::Result<Vec<T>>;
}

impl StoredQuery for Builder {
    async fn first_record<T: StoredRecord>(&self) -> laravel::Result<Option<T>> {
        Ok(self
            .first_checked::<Record<T>>(T::COLUMNS)
            .await?
            .map(|record| record.0))
    }

    async fn get_records<T: StoredRecord>(&self) -> laravel::Result<Vec<T>> {
        Ok(self
            .get_checked::<Record<T>>(T::COLUMNS)
            .await?
            .into_iter()
            .map(|record| record.0)
            .collect())
    }

    async fn first_checked<T: Projected>(&self, columns: &[&'static str]) -> laravel::Result<Option<T>> {
        Ok(projection(self, columns)?
            .first::<Checked<T>>()
            .await?
            .map(|row| row.0))
    }

    async fn get_checked<T: Projected>(&self, columns: &[&'static str]) -> laravel::Result<Vec<T>> {
        Ok(projection(self, columns)?
            .get::<Checked<T>>()
            .await?
            .into_iter()
            .map(|row| row.0)
            .collect())
    }
}

fn projection(query: &Builder, columns: &[&'static str]) -> laravel::Result<Builder> {
    let query = query.clone().select(columns);
    if db::default_connection()?.driver() != Driver::Sqlite {
        return Ok(query);
    }

    // SQLite's TEXT-to-BLOB cast preserves the stored bytes. Include them in the same query so
    // validation and decoding see the same row, without altering integers, NULLs, or JSON BLOBs.
    let mut extra = vec![db::raw!("CAST('A' AS BLOB)").alias(ENCODING)];
    for &column in columns {
        // Only internal column names are supported, never table names or input from a caller.
        if column.is_empty() || !column.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            return Err(laravel::Error::msg("invalid OAuth storage column"));
        }
        let sql = format!("CASE WHEN typeof(\"{column}\") = 'text' THEN CAST(\"{column}\" AS BLOB) END");
        extra.push(db::raw!(AssertSqlSafe(sql)).alias(format!("{BYTES}{column}")));
    }
    Ok(query.add_select(extra))
}

fn validate_text(row: &Row) -> laravel::Result<()> {
    let names = row.column_names();
    if names.contains(&ENCODING) {
        let encoding = row.try_get::<Vec<u8>>(ENCODING)?;
        for name in names {
            let Some(column) = name.strip_prefix(BYTES) else {
                continue;
            };
            let Some(bytes) = row.try_get::<Option<Vec<u8>>>(name)? else {
                continue;
            };
            let text = row.try_get::<String>(column)?;
            // Round-trip against the stored encoding. A real U+FFFD round-trips, but any
            // replacement introduced by the driver loses bytes and rejects the row.
            let exact = match encoding.as_slice() {
                b"A" => text.as_bytes() == bytes,
                b"A\0" => text.encode_utf16().flat_map(u16::to_le_bytes).eq(bytes),
                b"\0A" => text.encode_utf16().flat_map(u16::to_be_bytes).eq(bytes),
                _ => false,
            };
            if !exact {
                return Err(laravel::Error::msg(format!(
                    "invalid Unicode in SQLite OAuth column {column}"
                )));
            }
        }
    }
    Ok(())
}
