//! Writer-backed OAuth persistence and transactional credential claims.

pub(crate) mod read;
mod records;

use read::{Projected, Scalar, StoredQuery};

pub use records::{
    Approval, Authorization, Client, ClientMetadata, Code, CodeExchange, Connection, Digest, Grant, Pending,
    PendingDecision, Pruned, RefreshExchange, Token, TokenPair,
};

use std::collections::HashMap;

use jiff::{SignedDuration, Timestamp};
use laravel::auth::{Authenticatable, UserProvider};
use laravel::db::{self, Builder, Decode, Expr, IntoExpr, Json, Values, any, col, exists, values};
use laravel::event;

use crate::config::McpOAuthConfig;
use crate::error::Result;
use crate::events::{GrantCreated, GrantRevoked, RefreshTokenReplayed, RevocationReason};
use crate::protocol::scope;

const CLIENT: &str = "oauth_clients";
const GRANT: &str = "grants";
const PENDING: &str = "authorization_requests";
const CODE: &str = "authorization_codes";
const TOKEN: &str = "tokens";

/// Writer-backed store for the five OAuth tables.
///
/// Run operations inside Laravel's application context, such as a request or `app.scope`.
///
/// ```
/// use laravel_rust_mcp_oauth::{config::McpOAuthConfig, store::Store};
///
/// let store = Store::new(&McpOAuthConfig::default())?;
/// # Ok::<(), laravel_rust_mcp_oauth::error::Error>(())
/// ```
#[derive(Clone)]
pub struct Store {
    prefix: String,
    integer_user_ids: bool,
    cimd_retention: SignedDuration,
}

impl Store {
    /// Build a store using the configured table prefix.
    pub fn new(config: &McpOAuthConfig) -> Result<Self> {
        config.validate_storage()?;
        Ok(Self {
            prefix: config.table_prefix.clone(),
            integer_user_ids: false,
            cimd_retention: SignedDuration::from_secs(
                (i64::from(config.metadata_cache_hours) + i64::from(config.metadata_max_stale_hours)) * 3600,
            ),
        })
    }

    /// Use a signed integer `user_id` column in application-owned tables.
    ///
    /// The public store API still accepts the account ID in decimal text form.
    #[must_use]
    pub fn with_integer_user_ids(mut self) -> Self {
        self.integer_user_ids = true;
        self
    }

    fn user_id(&self, id: &str) -> laravel::Result<Expr> {
        if self.integer_user_ids {
            id.parse::<i64>()
                .map(IntoExpr::into_expr)
                .map_err(|_| laravel::Error::msg("the OAuth user ID must be a signed integer"))
        } else {
            Ok(id.into_expr())
        }
    }

    fn name(&self, suffix: &str) -> String {
        format!("{}{suffix}", self.prefix)
    }

    fn table(&self, suffix: &str) -> Builder {
        db::table(self.name(suffix)).use_write_connection()
    }

    fn row(&self, suffix: &str, id: impl IntoExpr) -> Builder {
        self.table(suffix).filter(col("id").eq(id))
    }

    /// Find a registration by its public client identifier.
    pub async fn find_client(&self, client_id: &str) -> Result<Option<Client>> {
        Ok(self
            .table(CLIENT)
            .filter(col("client_id").eq(client_id))
            .first_record()
            .await?)
    }

    /// Find a registration by its internal ID.
    pub async fn client(&self, id: &str) -> Result<Option<Client>> {
        Ok(self.row(CLIENT, id).first_record().await?)
    }

    /// Insert or refresh a CIMD client while retaining its internal ID.
    pub async fn upsert_cimd_client(&self, client: &ClientMetadata, now: Timestamp) -> Result<Client> {
        let observed = self.find_client(&client.client_id).await?;
        self.refresh_cimd_client(observed.as_ref(), client, now)
            .await?
            .ok_or_else(|| {
                laravel::Error::msg("the OAuth client ID is already registered through another method").into()
            })
    }

    /// Apply a successful fetch or reconcile its callbacks with a concurrent write.
    pub(crate) async fn refresh_cimd_client(
        &self,
        observed: Option<&Client>,
        metadata: &ClientMetadata,
        now: Timestamp,
    ) -> Result<Option<Client>> {
        let id = metadata.client_id.as_str();
        Ok(db::transaction_with_attempts(3, async |_| {
            let client_row = self
                .table(CLIENT)
                .filter(col("client_id").eq(id))
                .filter(col("registration").eq("cimd"));
            // Establish the write lock before reading. SQLite has no SELECT FOR UPDATE.
            if observed.is_some() {
                Self::lock_sqlite_row(&client_row).await?;
            } else {
                let row = client_values(metadata, "cimd", now)
                    .set("id", laravel::str::ulid().to_string())
                    .set("metadata_fetched_at", now);
                if self.table(CLIENT).insert_or_ignore(row).await? != 0 {
                    return client_row.first_record().await;
                }
            }

            let mut current = client_row
                .clone()
                .lock_for_update()
                .first_record::<Client>()
                .await?
                .filter(|client| client.client_id == id);
            if let Some(client) = current.as_mut() {
                if observed.is_some_and(|previous| {
                    client.id == previous.id && client.metadata_fetched_at == previous.metadata_fetched_at
                }) {
                    client_row
                        .clone()
                        .update(values! {
                            name: metadata.name.as_deref(),
                            client_uri: metadata.client_uri.as_deref(),
                            logo_uri: metadata.logo_uri.as_deref(),
                            redirect_uris: Json(&metadata.redirect_uris),
                            family: metadata.family.as_str(),
                            metadata_fetched_at: next_metadata_version(client.metadata_fetched_at, now)?,
                            updated_at: now,
                        })
                        .await?;
                    return client_row.first_record().await;
                }
                if client.redirect_uris.is_empty() {
                    return Ok(current);
                }
                client
                    .redirect_uris
                    .retain(|uri| metadata.redirect_uris.contains(uri));
                client_row
                    .update(values! {
                        redirect_uris: Json(&client.redirect_uris),
                        metadata_fetched_at: next_metadata_version(client.metadata_fetched_at, now)?,
                        updated_at: now,
                    })
                    .await?;
                return client_row.first_record().await;
            }
            Ok(current)
        })
        .await?)
    }

    /// Persist an invalidation even if this fetch started before the first registration.
    ///
    /// An empty callback array and a new metadata timestamp mark the client unusable until
    /// another successful fetch after the cache period. The internal ID stays stable.
    pub(crate) async fn invalidate_cimd_client(&self, id: &str, now: Timestamp) -> Result<()> {
        Ok(db::transaction(async |_| {
            let clients = self.table(CLIENT);
            let empty_callbacks: &[String] = &[];
            // The no-op conflict update locks the current row through the timestamp update.
            // SQLite takes its write lock here, before any read in the transaction.
            clients
                .upsert(
                    values! {
                        id: laravel::str::ulid().to_string(),
                        client_id: id,
                        registration: "cimd",
                        redirect_uris: Json(empty_callbacks),
                        family: "other",
                        created_at: now,
                        updated_at: now,
                    },
                    ["client_id"],
                    values! { id: col(format!("{}.id", self.name(CLIENT))) },
                )
                .await?;
            let row = clients
                .filter(col("client_id").eq(id))
                .filter(col("registration").eq("cimd"));
            if let Some(client) = row.clone().first_record::<Client>().await? {
                let fetched_at = next_metadata_version(client.metadata_fetched_at, now)?;
                row.update(values! {
                    redirect_uris: Json(empty_callbacks),
                    metadata_fetched_at: fetched_at,
                    updated_at: now,
                })
                .await?;
            }
            Ok(())
        })
        .await?)
    }

    /// Insert a DCR registration. A duplicate public ID is a store error.
    pub async fn insert_dcr_client(&self, client: &ClientMetadata, now: Timestamp) -> Result<String> {
        let row = client_values(client, "dcr", now);
        let id = laravel::str::ulid().to_string();
        self.table(CLIENT).insert(row.set("id", id.as_str())).await?;
        Ok(id)
    }

    /// Record registration usage when its previous timestamp is at least five minutes old.
    pub async fn touch_client(&self, id: &str, now: Timestamp) -> Result<()> {
        self.touch_usage(CLIENT, id, now).await?;
        Ok(())
    }

    /// Create a grant or reuse an active grant with the same account, client and scope set.
    pub async fn create_or_reuse_grant(
        &self,
        user: &str,
        client: &str,
        family: &str,
        scopes: &[String],
        now: Timestamp,
    ) -> Result<Grant> {
        Ok(db::transaction(async |_| self.reuse_grant(user, client, family, scopes, now).await).await?)
    }

    async fn reuse_grant(
        &self,
        user: &str,
        client: &str,
        family: &str,
        scopes: &[String],
        now: Timestamp,
    ) -> laravel::Result<Grant> {
        let user_key = self.user_id(user)?;
        // Serialize approvals of the same account/client pair without requiring an active-only index.
        self.row(CLIENT, client).update(values! { id: col("id") }).await?;
        let candidates = self
            .table(GRANT)
            .filter(col("user_id").eq(user_key.clone()))
            .filter(col("mcp_oauth_client_id").eq(client))
            .filter(col("revoked_at").is_null())
            .order_by(col("id").asc())
            .lock_for_update()
            .get_records::<Grant>()
            .await?;
        if let Some(grant) = candidates
            .into_iter()
            .find(|grant| scope::same_set(&grant.scopes, scopes))
        {
            return Ok(grant);
        }

        let id = laravel::str::ulid().to_string();
        self.table(GRANT)
            .insert(values! {
                id: id.as_str(),
                mcp_oauth_client_id: client,
                user_id: user_key,
                scopes: Json(scopes),
                family: family,
                created_at: now,
                updated_at: now,
            })
            .await?;
        let grant = Grant {
            id: id.clone(),
            client_id: client.to_owned(),
            user_id: user.to_owned(),
            scopes: scopes.to_vec(),
            family: family.to_owned(),
            created_at: Some(now),
            last_used_at: None,
            revoked_at: None,
        };
        db::after_commit(move || event::dispatch(GrantCreated { grant_id: id })).await?;
        Ok(grant)
    }

    /// Read an active grant from the writer.
    pub async fn find_active_grant(&self, id: &str) -> Result<Option<Grant>> {
        Ok(self.active_grant(id).first_record().await?)
    }

    fn active_grant(&self, id: &str) -> Builder {
        self.row(GRANT, id).filter(col("revoked_at").is_null())
    }

    /// Resolve a user on the default database writer using the application's provider.
    ///
    /// Any default-connection queries in `find` join the writer transaction. Providers that use
    /// another connection must themselves read from that connection's writer.
    pub async fn find_user<P: UserProvider>(
        &self,
        provider: &P,
        id: &<P::User as Authenticatable>::Id,
    ) -> Result<Option<P::User>> {
        Ok(db::transaction(async |_| provider.find(id).await).await?)
    }

    /// List an account's current and recently revoked connections.
    pub async fn connections(&self, user: &str) -> Result<Vec<Connection>> {
        let grants = self
            .table(GRANT)
            .filter(col("user_id").eq(self.user_id(user)?))
            .order_by(col("id").desc())
            .get_records::<Grant>()
            .await?;
        let client_ids = grants.iter().map(|grant| grant.client_id.as_str());
        let clients = self
            .table(CLIENT)
            .filter(col("id").is_in(client_ids))
            .get_records::<Client>()
            .await?;
        let clients = clients
            .into_iter()
            .map(|client| (client.id.clone(), client))
            .collect::<HashMap<_, _>>();
        Ok(grants
            .into_iter()
            .filter_map(|grant| {
                let client = clients.get(&grant.client_id)?.clone();
                Some(Connection { grant, client })
            })
            .collect())
    }

    /// Revoke one grant belonging to this account and every token it issued.
    pub async fn revoke(
        &self,
        id: &str,
        user: &str,
        reason: RevocationReason,
        now: Timestamp,
    ) -> Result<bool> {
        let filter = self
            .active_grant(id)
            .filter(col("user_id").eq(self.user_id(user)?));
        Ok(db::transaction(async |_| self.revoke_one(filter, id, reason, now).await).await?)
    }

    /// Revoke all active grants and tokens for this account.
    pub async fn revoke_all(&self, user: &str, reason: RevocationReason, now: Timestamp) -> Result<u64> {
        let query = self
            .table(GRANT)
            .filter(col("user_id").eq(self.user_id(user)?))
            .filter(col("revoked_at").is_null());
        Ok(db::transaction(async |_| {
            query.update(values! { id: col("id") }).await?;
            let ids = query
                .lock_for_update()
                .get_checked::<Scalar<String>>(&["id"])
                .await?;
            let mut count = 0;
            for Scalar(id) in ids {
                count += u64::from(self.revoke_one(self.active_grant(&id), &id, reason, now).await?);
            }
            Ok(count)
        })
        .await?)
    }

    /// Revoke the grant identified by a stored token row.
    pub async fn revoke_token_grant(
        &self,
        token: &Token,
        reason: RevocationReason,
        now: Timestamp,
    ) -> Result<bool> {
        let id = token.grant_id.as_str();
        Ok(db::transaction(async |_| self.revoke_one(self.active_grant(id), id, reason, now).await).await?)
    }

    pub(crate) async fn revoke_live_token_grant(
        &self,
        digest: &Digest,
        client: &str,
        now: Timestamp,
    ) -> Result<()> {
        let hash = digest.as_str();
        let matching = self
            .table(TOKEN)
            .filter(any([col("access_hash").eq(hash), col("refresh_hash").eq(hash)]));
        let Some((id, grant_id)) = matching
            .first_checked::<(i64, String)>(&["id", "mcp_grant_id"])
            .await?
        else {
            return Ok(());
        };
        Ok(db::transaction(async |_| {
            let grant = self
                .active_grant(&grant_id)
                .filter(col("mcp_oauth_client_id").eq(client));
            if Self::lock_grant(grant.clone()).await?.is_none() {
                return Ok(());
            }
            let token = self
                .row(TOKEN, id)
                .lock_for_update()
                .first_checked::<(
                    Option<Timestamp>,
                    String,
                    Timestamp,
                    Option<String>,
                    Option<Timestamp>,
                )>(&[
                    "revoked_at",
                    "access_hash",
                    "access_expires_at",
                    "refresh_hash",
                    "refresh_expires_at",
                ])
                .await?;
            if let Some((None, access, access_expires, refresh, refresh_expires)) = token
                && ((access == hash && access_expires > now)
                    || (refresh.as_deref() == Some(hash)
                        && refresh_expires.is_some_and(|expiry| expiry > now)))
            {
                self.revoke_one(grant, &grant_id, RevocationReason::User, now)
                    .await?;
            }
            Ok(())
        })
        .await?)
    }

    async fn revoke_one(
        &self,
        query: Builder,
        id: &str,
        reason: RevocationReason,
        now: Timestamp,
    ) -> laravel::Result<bool> {
        if query.update(values! { revoked_at: now, updated_at: now }).await? == 0 {
            return Ok(false);
        }
        self.revoke_matching(self.table(TOKEN).filter(col("mcp_grant_id").eq(id)), now)
            .await?;
        let grant_id = id.to_owned();
        db::after_commit(move || event::dispatch(GrantRevoked { grant_id, reason })).await?;
        Ok(true)
    }

    async fn revoke_matching(&self, query: Builder, now: Timestamp) -> laravel::Result<u64> {
        query
            .filter(col("revoked_at").is_null())
            .update(values! { revoked_at: now, updated_at: now })
            .await
    }

    /// Insert a pending request and generate its unpredictable 128-bit approval ID.
    pub async fn insert_pending(
        &self,
        client: &str,
        authorization: &Authorization,
        state: Option<&str>,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> Result<String> {
        let id = random_ulid_string();
        self.table(PENDING)
            .insert(
                authorization_values(authorization)
                    .set("id", id.as_str())
                    .set("mcp_oauth_client_id", client)
                    .set("state", state)
                    .set("expires_at", expires_at)
                    .set("created_at", now)
                    .set("updated_at", now),
            )
            .await?;
        Ok(id)
    }

    /// Read an unexpired pending request by its browser approval ID.
    pub async fn find_live_pending(&self, id: &str, now: Timestamp) -> Result<Option<Pending>> {
        Ok(self
            .row(PENDING, id)
            .first_record::<Pending>()
            .await?
            .filter(|pending| pending.expires_at > now))
    }

    /// Claim a pending approval and either record denial or issue its grant and code.
    ///
    /// An error from `decide` rolls back the claim. Returning `Ok(None)` consumes the request
    /// as a denial. A removed callback consumes the request without a decision or a redirect.
    /// The pending record passed to the decision has its expiry set to the claim time.
    pub async fn decide_pending(
        &self,
        id: &str,
        now: Timestamp,
        decide: impl FnOnce(&Pending) -> laravel::Result<Option<Approval>>,
    ) -> Result<Option<PendingDecision>> {
        Ok(db::transaction(async |_| {
            let row = self.row(PENDING, id);
            Self::lock_sqlite_row(&row).await?;
            let Some(mut pending) = row
                .clone()
                .lock_for_update()
                .first_record::<Pending>()
                .await?
                .filter(|pending| pending.expires_at > now)
            else {
                return Ok(None);
            };
            row.update(values! { expires_at: now }).await?;
            pending.expires_at = now;
            let client = self
                .row(CLIENT, pending.client_id.as_str())
                .lock_for_update()
                .first_record::<Client>()
                .await?;
            if !client.is_some_and(|client| client.matches_redirect(&pending.authorization.redirect_uri)) {
                row.delete().await?;
                return Ok(None);
            }

            let approved = if let Some(approval) = decide(&pending)? {
                let grant = self
                    .reuse_grant(
                        &approval.user_id,
                        &pending.client_id,
                        &approval.family,
                        &pending.authorization.scopes,
                        now,
                    )
                    .await?;
                let id = self
                    .insert_code_row(
                        &grant.id,
                        &approval.code_hash,
                        &pending.authorization,
                        approval.expires_at,
                        now,
                    )
                    .await?;
                Some((grant, id))
            } else {
                None
            };
            row.delete().await?;
            Ok(Some(PendingDecision { pending, approved }))
        })
        .await?)
    }

    /// Insert a hashed code for an existing grant.
    pub async fn insert_code(
        &self,
        grant: &str,
        hash: &Digest,
        authorization: &Authorization,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> Result<i64> {
        Ok(self
            .insert_code_row(grant, hash, authorization, expires_at, now)
            .await?)
    }

    async fn insert_code_row(
        &self,
        grant: &str,
        hash: &Digest,
        authorization: &Authorization,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> laravel::Result<i64> {
        self.table(CODE)
            .insert_get_id(
                authorization_values(authorization)
                    .set("mcp_grant_id", grant)
                    .set("code_hash", hash.as_str())
                    .set("expires_at", expires_at)
                    .set("created_at", now)
                    .set("updated_at", now),
                "id",
            )
            .await
    }

    /// Read a code by row ID, for as long as it is retained.
    pub async fn code(&self, id: i64) -> Result<Option<Code>> {
        Ok(self.row(CODE, id).first_record().await?)
    }

    /// Spend the code by digest and issue a pair in the same transaction.
    ///
    /// The callback validates client, redirect, verifier and resource against the claimed code
    /// and active grant. The store checks that the code's callback is still registered before
    /// calling it. Returning `None` commits a spent code. A second attempt revokes the previously
    /// issued tokens.
    pub async fn exchange_code(
        &self,
        hash: &Digest,
        now: Timestamp,
        issue: impl FnOnce(&Code, &Grant) -> Option<TokenPair>,
    ) -> Result<CodeExchange> {
        Ok(db::transaction(async |_| {
            let row = self.table(CODE).filter(col("code_hash").eq(hash.as_str()));
            Self::lock_sqlite_row(&row).await?;
            let Some(mut code) = row.clone().lock_for_update().first_record::<Code>().await? else {
                return Ok(CodeExchange::Missing);
            };
            if code.used_at.is_some() {
                self.lock_active_grant(&code.grant_id).await?;
                self.revoke_code_token_rows(code.id, now).await?;
                return Ok(CodeExchange::Replayed);
            }
            row.update(values! { used_at: now, updated_at: now }).await?;
            code.used_at = Some(now);
            if code.expires_at <= now {
                return Ok(CodeExchange::Rejected);
            }

            // Lock in the same order as approval: client, then grant.
            let grant_client = self.active_grant(&code.grant_id).select(["mcp_oauth_client_id"]);
            let client = self
                .table(CLIENT)
                .filter(col("id").is_in(grant_client))
                .lock_for_update()
                .first_record::<Client>()
                .await?;
            let pair = match client {
                Some(client) if client.matches_redirect(&code.authorization.redirect_uri) => self
                    .lock_active_grant(&code.grant_id)
                    .await?
                    .filter(|grant| grant.client_id == client.id)
                    .and_then(|grant| issue(&code, &grant)),
                _ => None,
            };
            match pair {
                Some(pair) => Ok(CodeExchange::Issued(
                    self.insert_token_row(&code.grant_id, Some(code.id), &pair, now)
                        .await?,
                )),
                None => Ok(CodeExchange::Rejected),
            }
        })
        .await?)
    }

    /// Revoke all token rows linked to this code.
    pub async fn revoke_code_tokens(&self, code: i64, now: Timestamp) -> Result<u64> {
        Ok(db::transaction(async |_| {
            let row = self.row(CODE, code);
            row.update(values! { id: col("id") }).await?;
            let Some(code) = row.lock_for_update().first_record::<Code>().await? else {
                return Ok(0);
            };
            self.lock_active_grant(&code.grant_id).await?;
            self.revoke_code_token_rows(code.id, now).await
        })
        .await?)
    }

    async fn revoke_code_token_rows(&self, code: i64, now: Timestamp) -> laravel::Result<u64> {
        self.revoke_matching(
            self.table(TOKEN)
                .filter(col("mcp_authorization_code_id").eq(code)),
            now,
        )
        .await
    }

    /// Insert a hashed pair if the grant is active.
    pub async fn insert_pair(
        &self,
        grant: &str,
        code: Option<i64>,
        pair: &TokenPair,
        now: Timestamp,
    ) -> Result<Option<i64>> {
        Ok(db::transaction(async |_| {
            if self.lock_active_grant(grant).await?.is_none() {
                return Ok(None);
            }
            self.insert_token_row(grant, code, pair, now).await.map(Some)
        })
        .await?)
    }

    async fn insert_token_row(
        &self,
        grant: &str,
        code: Option<i64>,
        pair: &TokenPair,
        now: Timestamp,
    ) -> laravel::Result<i64> {
        let (refresh, expiry) = pair.refresh.as_ref().map_or((None, None), |(hash, expiry)| {
            (Some(hash.as_str()), Some(*expiry))
        });
        self.table(TOKEN)
            .insert_get_id(
                values! {
                    mcp_grant_id: grant,
                    mcp_authorization_code_id: code,
                    access_hash: pair.access_hash.as_str(),
                    access_expires_at: pair.access_expires_at,
                    refresh_hash: refresh,
                    refresh_expires_at: expiry,
                    created_at: now,
                    updated_at: now,
                },
                "id",
            )
            .await
    }

    async fn lock_active_grant(&self, id: &str) -> laravel::Result<Option<Grant>> {
        Self::lock_grant(self.active_grant(id)).await
    }

    async fn lock_grant(query: Builder) -> laravel::Result<Option<Grant>> {
        Self::lock_sqlite_row(&query).await?;
        query.lock_for_update().first_record().await
    }

    /// Read a token by its access digest on the writer. Check its expiry and revocation before use.
    pub async fn find_access(&self, digest: &Digest) -> Result<Option<Token>> {
        Ok(self
            .table(TOKEN)
            .filter(col("access_hash").eq(digest.as_str()))
            .first_record()
            .await?)
    }

    /// Read a token by its refresh digest on the writer, including rotated and revoked rows.
    pub async fn find_refresh(&self, digest: &Digest) -> Result<Option<Token>> {
        Ok(self
            .table(TOKEN)
            .filter(col("refresh_hash").eq(digest.as_str()))
            .first_record()
            .await?)
    }

    /// Rotate a refresh token from a caller's observed state and persist its successor atomically.
    ///
    /// The callback validates client, resource, and scopes before the store changes a token.
    /// A retry based on a fresh observation may replace an unused successor inside the grace
    /// window. A competing call based on the same observation gets `Contended`.
    pub async fn rotate_refresh(
        &self,
        observed: &Token,
        now: Timestamp,
        grace_seconds: u32,
        issue: impl FnOnce(&Token, &Grant) -> Option<TokenPair>,
    ) -> Result<RefreshExchange> {
        Ok(db::transaction(async |_| {
            let Some(grant) = self.lock_active_grant(&observed.grant_id).await? else {
                return Ok(RefreshExchange::Rejected);
            };
            let row = self.row(TOKEN, observed.id);
            let Some(token) = row.clone().lock_for_update().first_record::<Token>().await? else {
                return Ok(RefreshExchange::Rejected);
            };
            if token.rotated_at != observed.rotated_at || token.replaced_by_id != observed.replaced_by_id {
                return Ok(RefreshExchange::Contended);
            }
            if token.refresh_expires_at.is_none_or(|expires| expires <= now) {
                return Ok(RefreshExchange::Rejected);
            }
            let Some(pair) = issue(&token, &grant) else {
                return Ok(RefreshExchange::Rejected);
            };

            if let Some(rotated) = token.rotated_at {
                let grace = SignedDuration::from_secs(grace_seconds.into());
                let elapsed = now.duration_since(rotated);
                let within_grace = !elapsed.is_negative() && elapsed <= grace;
                if !within_grace || !self.revoke_successor(&token, now).await? {
                    return self.replay(&token, now).await;
                }
            } else if token.revoked_at.is_some() {
                return self.replay(&token, now).await;
            } else {
                row.update(values! { rotated_at: now, revoked_at: now }).await?;
            }

            let id = self
                .insert_token_row(&grant.id, token.code_id, &pair, now)
                .await?;
            row.update(values! { replaced_by_id: id, updated_at: now })
                .await?;
            Ok(RefreshExchange::Issued(id))
        })
        .await?)
    }

    async fn revoke_successor(&self, token: &Token, now: Timestamp) -> laravel::Result<bool> {
        let Some(id) = token.replaced_by_id else {
            return Ok(false);
        };
        // Equal decoded timestamps mean the successor has not yet been used.
        let row = self
            .row(TOKEN, id)
            .filter(col("mcp_grant_id").eq(token.grant_id.as_str()));
        let Some(successor) = row.clone().lock_for_update().first_record::<Token>().await? else {
            return Ok(false);
        };
        if successor.revoked_at.is_some()
            || successor.rotated_at.is_some()
            || (successor.updated_at.is_some() && successor.updated_at != successor.created_at)
        {
            return Ok(false);
        }
        Ok(self.revoke_matching(row, now).await? == 1)
    }

    async fn replay(&self, token: &Token, now: Timestamp) -> laravel::Result<RefreshExchange> {
        self.revoke_one(
            self.active_grant(&token.grant_id),
            &token.grant_id,
            RevocationReason::Replay,
            now,
        )
        .await?;
        let event = RefreshTokenReplayed {
            grant_id: token.grant_id.clone(),
            token_id: token.id,
        };
        db::after_commit(move || event::dispatch(event)).await?;
        Ok(RefreshExchange::Replayed)
    }

    /// Record successful access on the token, grant, and client at most once per five minutes.
    ///
    /// Returns false if the grant or token became unavailable. The first use marks the
    /// successor as used even when it occurs in the same second as issuance.
    pub async fn touch_access(&self, token: &Token, now: Timestamp) -> Result<bool> {
        let cutoff = usage_cutoff(now);
        let query = self.row(TOKEN, token.id);
        if !access_touch_due(token, cutoff) {
            // Read the token and grant status in the same writer snapshot without taking a write lock.
            let current = query
                .clone()
                .filter(exists(self.active_grant(&token.grant_id)))
                .first_record::<Token>()
                .await?;
            let Some(current) = current.filter(|current| access_is_live(current, now)) else {
                return Ok(false);
            };
            if !access_touch_due(&current, cutoff) {
                return Ok(true);
            }
        }

        let (live, client) = db::transaction(async |_| {
            let Some(grant) = self.lock_active_grant(&token.grant_id).await? else {
                return Ok((false, None));
            };
            let current = query.clone().lock_for_update().first_record::<Token>().await?;
            let Some(current) = current.filter(|current| access_is_live(current, now)) else {
                return Ok((false, None));
            };
            if !access_touch_due(&current, cutoff) {
                return Ok((true, None));
            }
            let mark = current.created_at.map_or(now, |created| {
                now.max(
                    created
                        .saturating_add(SignedDuration::from_secs(1))
                        .unwrap_or(Timestamp::MAX),
                )
            });
            query.update(values! { updated_at: mark }).await?;
            if grant.last_used_at.is_none_or(|last| last <= cutoff) {
                self.row(GRANT, &grant.id)
                    .update(values! { last_used_at: now, updated_at: now })
                    .await?;
            }
            Ok((true, Some(grant.client_id)))
        })
        .await?;
        // Approvals lock the client before the grant, so update the client after releasing the grant.
        if let Some(client) = client {
            self.touch_usage(CLIENT, &client, now).await?;
        }
        Ok(live)
    }

    async fn touch_usage(&self, suffix: &str, id: &str, now: Timestamp) -> laravel::Result<()> {
        db::transaction(async |_| {
            let row = self.row(suffix, id);
            Self::lock_sqlite_row(&row).await?;
            Self::touch_usage_row(row, now).await
        })
        .await
    }

    async fn touch_usage_row(row: Builder, now: Timestamp) -> laravel::Result<()> {
        let last_used = row
            .clone()
            .lock_for_update()
            .first_checked::<Scalar<Option<Timestamp>>>(&["last_used_at"])
            .await?;
        if last_used.is_some_and(|Scalar(last)| last.is_none_or(|last| last <= usage_cutoff(now))) {
            row.update(values! { last_used_at: now, updated_at: now }).await?;
        }
        Ok(())
    }

    async fn lock_sqlite_row(row: &Builder) -> laravel::Result<()> {
        if db::default_connection()?.driver() == db::Driver::Sqlite {
            // Even a write matching no rows takes the transaction's SQLite writer lock.
            row.clone()
                .filter(col("id").is_null())
                .update(values! { id: col("id") })
                .await?;
        }
        Ok(())
    }

    /// List clients with their total grant counts for the administration command.
    pub async fn client_counts(&self) -> Result<Vec<(Client, u64)>> {
        let mut entries = Vec::new();
        for client in self
            .table(CLIENT)
            .order_by(col("client_id").asc())
            .get_records::<Client>()
            .await?
        {
            let count = self
                .table(GRANT)
                .filter(col("mcp_oauth_client_id").eq(client.id.as_str()))
                .count()
                .await?;
            entries.push((client, count));
        }
        Ok(entries)
    }

    /// Prune expired requests and codes, stale tokens and grants, and unused client registrations.
    pub async fn prune(&self, now: Timestamp, retention_days: u32) -> Result<Pruned> {
        let cutoff = days_before(now, 30);
        let cimd_cutoff = now.saturating_sub(self.cimd_retention).unwrap_or(Timestamp::MIN);
        let pending = prune_batches(
            &self.table(PENDING),
            ["id", "expires_at"],
            |(id, expiry): (String, Timestamp)| (id, expiry <= now),
            delete_pruned,
        )
        .await?;
        let codes = prune_batches(
            &self.table(CODE),
            ["id", "expires_at"],
            |(id, expiry): (i64, Timestamp)| (id, expiry <= now),
            delete_pruned,
        )
        .await?;
        let tokens = prune_batches(
            &self.table(TOKEN),
            ["id", "access_expires_at", "refresh_expires_at"],
            |(id, access, refresh): (i64, Timestamp, Option<Timestamp>)| {
                (
                    id,
                    access <= cutoff && refresh.is_none_or(|expires| expires <= cutoff),
                )
            },
            delete_pruned,
        )
        .await?;
        let grant_cutoff = days_before(now, retention_days);
        let grants = prune_batches(
            &self.table(GRANT).filter(col("revoked_at").is_not_null()),
            ["id", "revoked_at"],
            |(id, revoked): (String, Timestamp)| (id, revoked <= grant_cutoff),
            |query, ids: Vec<String>| async move {
                let deleted = delete_pruned(query, ids.iter().cloned()).await?;
                for grant_id in ids {
                    db::after_commit(move || {
                        event::dispatch(GrantRevoked {
                            grant_id,
                            reason: RevocationReason::Prune,
                        })
                    })
                    .await?;
                }
                Ok(deleted)
            },
        )
        .await?;
        let clients = prune_batches(
            &self.table(CLIENT),
            ["id", "registration", "created_at", "metadata_fetched_at"],
            |(id, registration, created, fetched): (String, String, Option<Timestamp>, Option<Timestamp>)| {
                let stale = match registration.as_str() {
                    "dcr" => created.is_some_and(|time| time <= cutoff),
                    "cimd" => fetched.is_some_and(|time| time < cimd_cutoff),
                    _ => false,
                };
                (id, stale)
            },
            |query, ids| self.delete_unused_clients(query, ids),
        )
        .await?;
        Ok(Pruned {
            pending,
            codes,
            tokens,
            grants,
            clients,
        })
    }

    async fn delete_unused_clients(&self, query: Builder, stale: Vec<String>) -> laravel::Result<u64> {
        let client_id = format!("{}.id", self.name(CLIENT));
        let current_read = matches!(
            db::default_connection()?.driver(),
            db::Driver::MySql | db::Driver::MariaDb
        );
        let dependents = |table| {
            let rows = self
                .table(table)
                .filter(col("mcp_oauth_client_id").eq(col(&client_id)));
            // InnoDB locking reads see rows committed after the page read's snapshot.
            if current_read {
                rows.lock_for_update()
            } else {
                rows
            }
        };
        // The client locks prevent concurrent references through the foreign keys. Any surviving
        // pending row, including one created after the expiry sweep, still protects its client.
        delete_pruned(
            query
                .filter(!exists(dependents(GRANT)))
                .filter(!exists(dependents(PENDING))),
            stale,
        )
        .await
    }
}

/// Check decoded times in keyset batches, locking and deleting candidates in each transaction.
///
/// The sweep stops at the highest ID that existed when it started, so rows inserted while it runs
/// can't keep it on one table forever; a later sweep picks them up.
async fn prune_batches<Id, Row, DeleteFuture, const N: usize>(
    query: &Builder,
    columns: [&'static str; N],
    inspect: impl Fn(Row) -> (Id, bool),
    delete: impl Fn(Builder, Vec<Id>) -> DeleteFuture + Sync,
) -> laravel::Result<u64>
where
    Row: Projected + Send,
    DeleteFuture: Future<Output = laravel::Result<u64>> + Send,
    Id: Clone + Decode + IntoExpr + Send + Sync,
{
    let highest = query
        .clone()
        .order_by(col("id").desc())
        .limit(1)
        .first_checked::<Scalar<Id>>(&["id"])
        .await?;
    let Some(Scalar(highest)) = highest else {
        return Ok(0);
    };
    let rows = query
        .clone()
        .filter(col("id").le(highest))
        .order_by(col("id").asc());
    let mut after = None;
    let mut count = 0;
    loop {
        let page = match &after {
            Some(id) => rows.clone().filter(col("id").gt(Id::clone(id))),
            None => rows.clone(),
        };
        let (last, deleted) = db::transaction_with_attempts(3, async |_| {
            // Acquire SQLite's writer lock before reading a page that may be deleted.
            Store::lock_sqlite_row(query).await?;
            let page = page.clone().limit(500).get_checked::<Row>(&columns).await?;
            let mut last = None;
            let mut candidates = Vec::new();
            for row in page {
                let (id, expired) = inspect(row);
                last = Some(id.clone());
                if expired {
                    candidates.push(id);
                }
            }
            if candidates.is_empty() {
                return Ok((last, 0));
            }
            let locked = rows
                .clone()
                .filter(col("id").is_in(candidates))
                .lock_for_update()
                .get_checked::<Row>(&columns)
                .await?;
            let expired: Vec<_> = locked
                .into_iter()
                .map(&inspect)
                .filter_map(|(id, expired)| expired.then_some(id))
                .collect();
            let deleted = if expired.is_empty() {
                0
            } else {
                delete(query.clone(), expired).await?
            };
            Ok((last, deleted))
        })
        .await?;
        let Some(last) = last else {
            return Ok(count);
        };
        after = Some(last);
        count += deleted;
    }
}

async fn delete_pruned<Id: IntoExpr>(
    query: Builder,
    ids: impl IntoIterator<Item = Id>,
) -> laravel::Result<u64> {
    query.filter(col("id").is_in(ids)).delete().await
}

fn access_is_live(token: &Token, now: Timestamp) -> bool {
    token.revoked_at.is_none() && token.access_expires_at > now
}

fn access_touch_due(token: &Token, cutoff: Timestamp) -> bool {
    if token.created_at == token.updated_at {
        return true;
    }
    token.updated_at.is_none_or(|updated| {
        // First use may have advanced the mark one second to distinguish it from issuance.
        let last_used = token
            .created_at
            .filter(|created| updated.duration_since(*created) == SignedDuration::from_secs(1))
            .unwrap_or(updated);
        last_used <= cutoff
    })
}

fn usage_cutoff(now: Timestamp) -> Timestamp {
    now.saturating_sub(SignedDuration::from_secs(300))
        .unwrap_or(Timestamp::MIN)
}

fn days_before(now: Timestamp, days: u32) -> Timestamp {
    now.saturating_sub(SignedDuration::from_secs(i64::from(days) * 86_400))
        .unwrap_or(Timestamp::MIN)
}

fn next_metadata_version(previous: Option<Timestamp>, now: Timestamp) -> laravel::Result<Timestamp> {
    let Some(previous) = previous else {
        return Ok(now);
    };
    // Advance by a stored tick even if multiple workers finish at the same clock reading.
    let precision = db::default_connection()?.configuration().time_precision.min(6);
    let tick = SignedDuration::from_nanos(10_i64.pow(9 - u32::from(precision)));
    Ok(now.max(previous.checked_add(tick).map_err(laravel::Error::from)?))
}

fn client_values(client: &ClientMetadata, registration: &str, now: Timestamp) -> Values {
    values! {
        client_id: client.client_id.as_str(),
        registration: registration,
        name: client.name.as_deref(),
        client_uri: client.client_uri.as_deref(),
        logo_uri: client.logo_uri.as_deref(),
        redirect_uris: Json(&client.redirect_uris),
        family: client.family.as_str(),
        created_at: now,
        updated_at: now,
    }
}

fn authorization_values(authorization: &Authorization) -> Values {
    values! {
        redirect_uri: authorization.redirect_uri.as_str(),
        code_challenge: authorization.code_challenge.as_str(),
        resource: authorization.resource.as_deref(),
        scopes: Json(&authorization.scopes),
    }
}

fn random_ulid_string() -> String {
    const ALPHABET: [char; 32] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f', 'g',
        'h', 'j', 'k', 'm', 'n', 'p', 'q', 'r', 's', 't', 'v', 'w', 'x', 'y', 'z',
    ];
    let mut value = rand::random::<u128>();
    let mut chars = ['0'; 26];
    for slot in chars.iter_mut().rev() {
        *slot = ALPHABET[usize::try_from(value & 0x1f).unwrap_or(0)];
        value >>= 5;
    }
    chars.into_iter().collect()
}
