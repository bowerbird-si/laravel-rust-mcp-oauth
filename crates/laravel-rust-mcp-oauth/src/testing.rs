//! OAuth fixtures backed by the application's real test database.

use std::fmt;

use jiff::{SignedDuration, Timestamp};
use laravel::{auth::Authenticatable, db};

use crate::config::McpOAuthConfig;
use crate::facade::account_key;
use crate::guard::framework_error;
use crate::protocol::secret::{self, TokenKind};
use crate::store::read::StoredQuery;
use crate::store::{Authorization, Client, ClientMetadata, Digest, Grant, Store, TokenPair};

/// Fixture helpers returned by [`McpOAuth::testing`](crate::facade::McpOAuth::testing).
///
/// Call these inside a Laravel test application scope with the OAuth migrations applied.
pub struct McpOAuthTesting;

/// An issued pair of test credentials and the grant they belong to.
///
/// Debug formatting redacts both credentials.
pub struct TestingTokens {
    /// The bearer credential for MCP requests.
    pub access: String,
    /// The credential for testing token refresh.
    pub refresh: String,
    /// The grant that holds the connection.
    pub grant_id: String,
    /// The OAuth `client_id` the tokens were issued to, for refresh and revoke requests.
    pub client_id: String,
}

impl fmt::Debug for TestingTokens {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("TestingTokens")
            .field("access", &"[redacted]")
            .field("refresh", &"[redacted]")
            .field("grant_id", &self.grant_id)
            .field("client_id", &self.client_id)
            .finish()
    }
}

/// How a test client registers with the server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Registration {
    /// A Client ID Metadata Document.
    Cimd,
    /// Dynamic client registration.
    Dcr,
}

impl McpOAuthTesting {
    /// Create a client, grant, access token and refresh token for this account.
    ///
    /// The grant includes the default scope and `offline_access`.
    ///
    /// ```ignore
    /// let token = McpOAuth::testing().token_for(&user).await?;
    /// app.post("/mcp").json(request).token(&token.access).await.assert_ok();
    /// ```
    pub async fn token_for(&self, user: &impl Authenticatable) -> laravel::Result<TestingTokens> {
        let user_id = account_key(user)?;
        let store = laravel::resolve::<Store>().await?;
        let config = laravel::config();
        let config = config.section::<McpOAuthConfig>();
        let now = laravel::now().timestamp();
        let client = ClientMetadata {
            client_id: secret::client_id(&config.client_id_prefix),
            name: Some("Test client".to_owned()),
            client_uri: None,
            logo_uri: None,
            redirect_uris: vec!["https://client.example/callback".to_owned()],
            family: "test-client".to_owned(),
        };
        let mut scopes = config.scopes.first().cloned().into_iter().collect::<Vec<_>>();
        if !scopes.iter().any(|scope| scope == "offline_access") {
            scopes.push("offline_access".to_owned());
        }
        let access = secret::generate(&config.token_prefix, TokenKind::Access);
        let refresh = secret::generate(&config.token_prefix, TokenKind::Refresh);
        let pair = TokenPair {
            access_hash: Digest::from_hex(secret::digest(access.expose())).map_err(framework_error)?,
            access_expires_at: expiry(now, i64::from(config.access_token_ttl_seconds))?,
            refresh: Some((
                Digest::from_hex(secret::digest(refresh.expose())).map_err(framework_error)?,
                expiry(now, i64::from(config.refresh_token_days) * 86_400)?,
            )),
        };

        db::transaction(async |_| {
            let client_id = store
                .insert_dcr_client(&client, now)
                .await
                .map_err(framework_error)?;
            let grant = store
                .create_or_reuse_grant(&user_id, &client_id, &client.family, &scopes, now)
                .await
                .map_err(framework_error)?;
            store
                .insert_pair(&grant.id, None, &pair, now)
                .await
                .map_err(framework_error)?
                .ok_or_else(|| laravel::Error::msg("The test grant is no longer active."))?;

            Ok(TestingTokens {
                access: access.expose().to_owned(),
                refresh: refresh.expose().to_owned(),
                grant_id: grant.id,
                client_id: client.client_id.clone(),
            })
        })
        .await
    }

    /// Store client metadata directly. Supply validated metadata as the fixture.
    ///
    /// ```ignore
    /// let client = McpOAuth::testing().client(Registration::Dcr, &metadata).await?;
    /// ```
    pub async fn client(
        &self,
        registration: Registration,
        metadata: &ClientMetadata,
    ) -> laravel::Result<Client> {
        let store = laravel::resolve::<Store>().await?;
        let now = laravel::now().timestamp();
        match registration {
            Registration::Cimd => store
                .upsert_cimd_client(metadata, now)
                .await
                .map_err(framework_error),
            Registration::Dcr => {
                let id = store
                    .insert_dcr_client(metadata, now)
                    .await
                    .map_err(framework_error)?;
                store
                    .client(&id)
                    .await
                    .map_err(framework_error)?
                    .ok_or_else(|| laravel::Error::msg("The test client could not be found."))
            }
        }
    }

    /// Persist a pending approval using the configured lifetime and the supplied request data.
    ///
    /// ```ignore
    /// let pending_id = McpOAuth::testing().pending(&client, &authorization, Some("state")).await?;
    /// ```
    pub async fn pending(
        &self,
        client: &Client,
        authorization: &Authorization,
        state: Option<&str>,
    ) -> laravel::Result<String> {
        let config = laravel::config();
        let ttl = config.section::<McpOAuthConfig>().pending_ttl_seconds;
        let now = laravel::now().timestamp();
        laravel::resolve::<Store>()
            .await?
            .insert_pending(
                &client.id,
                authorization,
                state,
                expiry(now, i64::from(ttl))?,
                now,
            )
            .await
            .map_err(framework_error)
    }

    /// Serve a document through the current application's fake CIMD fetcher.
    ///
    /// The registry still validates the document when it resolves the client ID.
    ///
    /// ```ignore
    /// McpOAuth::testing().fake_metadata(url, serde_json::json!({
    ///     "client_id": url,
    ///     "redirect_uris": ["https://client.example/callback"]
    /// })).await?;
    /// ```
    pub async fn fake_metadata(
        &self,
        url: impl Into<String>,
        document: serde_json::Value,
    ) -> laravel::Result<()> {
        let registry = laravel::resolve::<crate::clients::ClientRegistry>().await?;
        if registry.fake_metadata(url, Ok(serde_json::to_vec(&document)?)) {
            Ok(())
        } else {
            Err(laravel::Error::msg(
                "The OAuth client registry is not using fake documents.",
            ))
        }
    }

    /// Assert that the grant exists and has been revoked.
    ///
    /// ```ignore
    /// McpOAuth::testing().assert_revoked(&token.grant_id).await?;
    /// ```
    pub async fn assert_revoked(&self, grant_id: &str) -> laravel::Result<()> {
        let config = laravel::config();
        let config = config.section::<McpOAuthConfig>();
        config.validate_storage().map_err(framework_error)?;
        let grant = db::table(format!("{}grants", config.table_prefix))
            .use_write_connection()
            .filter(db::col("id").eq(grant_id))
            .first_record::<Grant>()
            .await?;
        if grant.is_some_and(|grant| grant.revoked_at.is_some()) {
            Ok(())
        } else {
            Err(laravel::Error::msg("Expected an existing, revoked OAuth grant."))
        }
    }
}

fn expiry(now: Timestamp, seconds: i64) -> laravel::Result<Timestamp> {
    now.checked_add(SignedDuration::from_secs(seconds))
        .map_err(laravel::Error::from)
}
