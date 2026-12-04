//! Application-facing connections and revocation operations.

use jiff::Timestamp;
use laravel::auth::Authenticatable;
use serde_json::Value;

use crate::events::RevocationReason;
use crate::guard::framework_error;
use crate::protocol::{
    known_clients::{self, KnownClient, Verdict},
    redirect_uri,
};
use crate::store::{Client, Store};
use crate::testing::McpOAuthTesting;

/// The application's OAuth connections.
///
/// ```ignore
/// let connections = McpOAuth::connections(&user).await?;
/// McpOAuth::revoke(&connections[0].id, &user).await?;
/// ```
pub struct McpOAuth;

impl McpOAuth {
    /// List this account's current and recently revoked connections.
    pub async fn connections(user: &impl Authenticatable) -> laravel::Result<Vec<Connection>> {
        let store = laravel::resolve::<Store>().await?;
        #[cfg(feature = "dev-http")]
        let registry = laravel::resolve::<crate::clients::ClientRegistry>().await?;
        #[cfg(feature = "dev-http")]
        let known = registry.known_clients();
        #[cfg(not(feature = "dev-http"))]
        let known = &known_clients::built_in();

        let connections = store
            .connections(&account_key(user)?)
            .await
            .map_err(framework_error)?;
        Ok(connections
            .into_iter()
            .map(|connection| {
                let grant = connection.grant;
                let client = connection.client;
                let verified_name = verified_name(&client, known);
                Connection {
                    id: grant.id,
                    app_name: verified_name.map_or_else(|| unverified_name(&client), str::to_owned),
                    family: grant.family,
                    verified: verified_name.is_some(),
                    created_at: grant.created_at,
                    last_used_at: grant.last_used_at,
                    revoked_at: grant.revoked_at,
                }
            })
            .collect())
    }

    /// Disconnect a grant owned by this account. Returns false if there was no active match.
    pub async fn revoke(grant_id: &str, user: &impl Authenticatable) -> laravel::Result<bool> {
        laravel::resolve::<Store>()
            .await?
            .revoke(
                grant_id,
                &account_key(user)?,
                RevocationReason::User,
                laravel::now().timestamp(),
            )
            .await
            .map_err(framework_error)
    }

    /// Revoke this account's active grants and return the number revoked.
    pub async fn revoke_all(user: &impl Authenticatable) -> laravel::Result<u64> {
        laravel::resolve::<Store>()
            .await?
            .revoke_all(
                &account_key(user)?,
                RevocationReason::Application,
                laravel::now().timestamp(),
            )
            .await
            .map_err(framework_error)
    }

    /// Access helpers that create real OAuth fixtures in a Laravel test application.
    pub fn testing() -> McpOAuthTesting {
        McpOAuthTesting
    }
}

/// A connection shown to the account that authorized it.
#[derive(Clone, Debug)]
pub struct Connection {
    /// The grant's ID.
    pub id: String,
    /// The known app name or the registration's display host.
    pub app_name: String,
    /// The family recorded when the grant was approved.
    pub family: String,
    /// Whether the registration identifies a known client.
    pub verified: bool,
    /// When the connection was approved.
    pub created_at: Option<Timestamp>,
    /// When the connection was last used, recorded at most once in five minutes.
    pub last_used_at: Option<Timestamp>,
    /// When the connection was revoked, if disconnected.
    pub revoked_at: Option<Timestamp>,
}

pub(crate) fn account_key(user: &impl Authenticatable) -> laravel::Result<String> {
    match serde_json::to_value(user.auth_id())? {
        Value::String(id) => Ok(id),
        value => Ok(value.to_string()),
    }
}

fn verified_name<'a>(registration: &Client, known: &'a [KnownClient]) -> Option<&'a str> {
    known.iter().find_map(|client| {
        let verified = match registration.registration.as_str() {
            "cimd" => client.client_id.as_deref() == Some(registration.client_id.as_str()),
            "dcr" => {
                !registration.redirect_uris.is_empty()
                    && registration.redirect_uris.iter().all(|redirect| {
                        matches!(
                            known_clients::identify("", None, redirect, std::slice::from_ref(client), &[]),
                            Verdict::Verified { .. }
                        )
                    })
            }
            _ => false,
        };
        verified.then_some(client.name.as_str())
    })
}

fn unverified_name(client: &Client) -> String {
    if client.registration == "cimd"
        && let Some(host) = redirect_uri::host_for_display(&client.client_id)
    {
        return host;
    }

    let mut hosts = client
        .redirect_uris
        .iter()
        .filter_map(|uri| redirect_uri::host_for_display(uri));
    match hosts.next() {
        Some(host) if hosts.all(|next| next == host) => host,
        _ => "Unverified app".to_owned(),
    }
}
