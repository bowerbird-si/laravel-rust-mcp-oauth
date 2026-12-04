use std::fmt;

use jiff::Timestamp;
use laravel::db::{AnyRow, FromRow};

use crate::error::{Error, Result};

/// A SHA-256 digest suitable for a credential lookup.
#[derive(Clone, Eq, PartialEq)]
pub struct Digest(String);

impl Digest {
    /// Accept a lowercase SHA-256 hex digest from the protocol layer.
    pub fn from_hex(hex: impl Into<String>) -> Result<Self> {
        let hex = hex.into();
        if hex.len() == 64 && hex.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')) {
            Ok(Self(hex))
        } else {
            Err(Error::InvalidDigest)
        }
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("[redacted]")
    }
}

/// A client's validated registration metadata.
#[derive(Clone)]
pub struct ClientMetadata {
    /// The public client identifier.
    pub client_id: String,
    /// Optional client-supplied name.
    pub name: Option<String>,
    /// Optional home page.
    pub client_uri: Option<String>,
    /// Optional image URL.
    pub logo_uri: Option<String>,
    /// Registered redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Family classification.
    pub family: String,
}

/// A stored client registration.
#[derive(Clone, FromRow)]
pub struct Client {
    /// Internal client row ID.
    pub id: String,
    /// The public client identifier.
    pub client_id: String,
    /// Registration method, either `cimd` or `dcr`.
    pub registration: String,
    /// Optional client-supplied name.
    pub name: Option<String>,
    /// Optional home page.
    pub client_uri: Option<String>,
    /// Optional image URL.
    pub logo_uri: Option<String>,
    /// Registered redirect URIs.
    #[db(json)]
    pub redirect_uris: Vec<String>,
    /// Family classification.
    pub family: String,
    /// When the metadata document was fetched.
    pub metadata_fetched_at: Option<Timestamp>,
    /// When a grant using this client was last used.
    pub last_used_at: Option<Timestamp>,
}

impl Client {
    pub(crate) fn matches_redirect(&self, selected: &str) -> bool {
        self.redirect_uris
            .iter()
            .any(|registered| crate::protocol::redirect_uri::matches(registered, selected))
    }
}

/// A user-approved connection.
#[derive(Clone)]
pub struct Grant {
    /// Grant ID.
    pub id: String,
    /// Internal client row ID.
    pub client_id: String,
    /// Canonical textual representation of the application account ID.
    pub user_id: String,
    /// The scopes approved for this grant.
    pub scopes: Vec<String>,
    /// The client family recorded at approval.
    pub family: String,
    /// When the grant was created.
    pub created_at: Option<Timestamp>,
    /// When the grant was last used.
    pub last_used_at: Option<Timestamp>,
    /// When the grant was revoked.
    pub revoked_at: Option<Timestamp>,
}

/// A grant and its client registration for the connections list.
pub struct Connection {
    /// The user's connection.
    pub grant: Grant,
    /// Registration details for the connected app.
    pub client: Client,
}

/// The redirect and PKCE bindings shared by pending requests and codes.
#[derive(Clone, FromRow)]
pub struct Authorization {
    /// The validated redirect URI.
    pub redirect_uri: String,
    /// The PKCE S256 challenge.
    pub code_challenge: String,
    /// Requested resource identifier.
    pub resource: Option<String>,
    /// Authorized scopes.
    #[db(json)]
    pub scopes: Vec<String>,
}

/// A pending authorization awaiting a browser decision.
#[derive(Clone)]
pub struct Pending {
    /// Random public approval identifier.
    pub id: String,
    /// Internal client row ID.
    pub client_id: String,
    /// Optional client request state.
    pub state: Option<String>,
    /// Validated request data.
    pub authorization: Authorization,
    /// When this authorization expires.
    pub expires_at: Timestamp,
}

/// The account and code details to persist when a pending request is approved.
pub struct Approval {
    /// Canonical textual account ID, including decimal form for integer IDs.
    pub user_id: String,
    /// Client family selected at approval.
    pub family: String,
    /// Digest of the new authorization code.
    pub code_hash: Digest,
    /// When the new code expires.
    pub expires_at: Timestamp,
}

/// The committed result of consuming a pending request.
pub struct PendingDecision {
    /// The consumed request, including the redirect URI and state.
    pub pending: Pending,
    /// The grant and code row ID when approved. A denial produces neither.
    pub approved: Option<(Grant, i64)>,
}

/// A code row without its hash.
#[derive(Clone)]
pub struct Code {
    /// Internal code row ID.
    pub id: i64,
    /// Grant approved for the code.
    pub grant_id: String,
    /// Validated request data.
    pub authorization: Authorization,
    /// When the code expires.
    pub expires_at: Timestamp,
    /// When the first exchange attempt spent the code.
    pub used_at: Option<Timestamp>,
}

/// A pair ready to store. The refresh credential is optional.
#[derive(Debug)]
pub struct TokenPair {
    /// Access credential digest.
    pub access_hash: Digest,
    /// When the access credential expires.
    pub access_expires_at: Timestamp,
    /// Refresh credential digest and expiry, when offline access was approved.
    pub refresh: Option<(Digest, Timestamp)>,
}

/// A stored token row without either credential hash.
#[derive(Clone, FromRow)]
pub struct Token {
    /// Internal token row ID.
    pub id: i64,
    /// The token's grant.
    #[db(rename = "mcp_grant_id")]
    pub grant_id: String,
    /// The originating authorization code row, until pruned.
    #[db(rename = "mcp_authorization_code_id")]
    pub code_id: Option<i64>,
    /// When the access credential expires.
    pub access_expires_at: Timestamp,
    /// When the refresh credential expires.
    pub refresh_expires_at: Option<Timestamp>,
    /// Successor token row ID after rotation.
    pub replaced_by_id: Option<i64>,
    /// When the first rotation took place.
    pub rotated_at: Option<Timestamp>,
    /// When the token pair was revoked.
    pub revoked_at: Option<Timestamp>,
    pub(super) created_at: Option<Timestamp>,
    pub(super) updated_at: Option<Timestamp>,
}

/// The committed result of exchanging a code.
#[derive(Debug, Eq, PartialEq)]
pub enum CodeExchange {
    /// No row matched the digest.
    Missing,
    /// The code had already been used. Its tokens were revoked.
    Replayed,
    /// The exchange failed validation. The code was spent.
    Rejected,
    /// A pair was persisted.
    Issued(i64),
}

/// The committed result of using a refresh token.
#[derive(Debug, Eq, PartialEq)]
pub enum RefreshExchange {
    /// A competing request changed this token since the caller observed it.
    Contended,
    /// Validation rejected the request, or the token or grant is unavailable.
    Rejected,
    /// Replay revoked the grant.
    Replayed,
    /// A new pair was persisted.
    Issued(i64),
}

/// Counts of deleted rows, excluding foreign-key cascades.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Pruned {
    /// Expired pending requests.
    pub pending: u64,
    /// Expired codes.
    pub codes: u64,
    /// Token rows beyond the retention period.
    pub tokens: u64,
    /// Revoked grants beyond the retention period.
    pub grants: u64,
    /// Old DCR registrations with no grants.
    pub clients: u64,
}

impl FromRow for Grant {
    fn from_row(row: &AnyRow) -> laravel::Result<Self> {
        Ok(Self {
            id: row.try_get("id")?,
            client_id: row.try_get("mcp_oauth_client_id")?,
            user_id: row
                .try_get("user_id")
                .or_else(|_| row.try_get::<i64>("user_id").map(|id| id.to_string()))?,
            scopes: row.try_get::<laravel::db::Json<Vec<String>>>("scopes")?.0,
            family: row.try_get("family")?,
            created_at: row.try_get("created_at")?,
            last_used_at: row.try_get("last_used_at")?,
            revoked_at: row.try_get("revoked_at")?,
        })
    }
}

impl FromRow for Pending {
    fn from_row(row: &AnyRow) -> laravel::Result<Self> {
        Ok(Self {
            id: row.try_get("id")?,
            client_id: row.try_get("mcp_oauth_client_id")?,
            state: row.try_get("state")?,
            authorization: Authorization::from_row(row)?,
            expires_at: row.try_get("expires_at")?,
        })
    }
}

impl FromRow for Code {
    fn from_row(row: &AnyRow) -> laravel::Result<Self> {
        Ok(Self {
            id: row.try_get("id")?,
            grant_id: row.try_get("mcp_grant_id")?,
            authorization: Authorization::from_row(row)?,
            expires_at: row.try_get("expires_at")?,
            used_at: row.try_get("used_at")?,
        })
    }
}
