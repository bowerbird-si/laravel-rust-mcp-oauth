//! Package settings loaded from the Laravel environment.

use laravel::config::{
    Section,
    app::{App, Environment},
};
use url::Url;

use crate::{
    error::{Error, Result},
    protocol::scope,
};

/// OAuth routes, storage, and credential lifetimes.
///
/// ```
/// use laravel::config::Env;
/// use laravel_rust_mcp_oauth::config::McpOAuthConfig;
///
/// let settings = McpOAuthConfig::from_env(&Env::default());
/// assert_eq!(settings.resource_path, "/mcp");
/// ```
#[derive(Clone, Debug, Section)]
pub struct McpOAuthConfig {
    /// Path of the protected MCP server.
    #[env("MCP_OAUTH_RESOURCE_PATH", default = "/mcp")]
    pub resource_path: String,
    /// Base path of the OAuth endpoints.
    #[env("MCP_OAUTH_ROUTE_PREFIX", default = "/oauth")]
    pub route_prefix: String,
    /// Space-separated scopes, with the default scope first. Offline access is always offered.
    #[env(with = scopes_from_env, default = vec!["mcp".to_owned()])]
    pub scopes: Vec<String>,
    /// Enable dynamic client registration.
    #[env("MCP_OAUTH_DCR", default = true)]
    pub dynamic_registration: bool,
    /// Enable Client ID Metadata Documents.
    #[env("MCP_OAUTH_CIMD", default = true)]
    pub client_metadata_documents: bool,
    /// Access token lifetime in seconds.
    #[env(with = access_ttl, default = 3600)]
    pub access_token_ttl_seconds: u32,
    /// Refresh token lifetime in days.
    #[env(with = refresh_days, default = 180)]
    pub refresh_token_days: u32,
    /// Refresh retry window in seconds.
    #[env(with = refresh_grace, default = 120)]
    pub refresh_grace_seconds: u32,
    /// Authorization code lifetime in seconds.
    #[env(with = code_ttl, default = 300)]
    pub code_ttl_seconds: u32,
    /// Pending approval lifetime in seconds.
    #[env(with = pending_ttl, default = 1800)]
    pub pending_ttl_seconds: u32,
    /// Fresh client metadata lifetime in hours.
    #[env(with = metadata_cache_hours, default = 24)]
    pub metadata_cache_hours: u32,
    /// Maximum age of cached metadata after a transient refresh failure, in hours.
    #[env(with = metadata_max_stale_hours, default = 168)]
    pub metadata_max_stale_hours: u32,
    /// Number of days to retain revoked grants.
    #[env(with = retention_days, default = 90)]
    pub retention_days: u32,
    /// Prefix shared by access tokens, refresh tokens, and codes.
    #[env("MCP_OAUTH_TOKEN_PREFIX", default = "mcp_")]
    pub token_prefix: String,
    /// Prefix of dynamically registered client IDs.
    #[env("MCP_OAUTH_CLIENT_ID_PREFIX", default = "mcp_c_")]
    pub client_id_prefix: String,
    /// OAuth table prefix. Keep it fixed after the migrations run.
    #[env("MCP_OAUTH_TABLE_PREFIX", default = "mcp_")]
    pub table_prefix: String,
    /// Register the bundled migrations.
    #[env("MCP_OAUTH_MIGRATIONS", default = true)]
    pub migrations: bool,
    /// Schedule daily pruning.
    #[env("MCP_OAUTH_SCHEDULE_PRUNE", default = true)]
    pub schedule_prune: bool,
    /// Authorization attempts per address each hour.
    #[env("MCP_OAUTH_AUTHORIZATIONS_PER_HOUR", default = 60)]
    pub authorizations_per_hour: u32,
    /// Registrations per address each hour.
    #[env("MCP_OAUTH_REGISTRATIONS_PER_HOUR", default = 30)]
    pub registrations_per_hour: u32,
    /// Requests per address each minute for each of the token and revocation endpoints.
    #[env("MCP_OAUTH_TOKENS_PER_MINUTE", default = 60)]
    pub tokens_per_minute: u32,
    /// Approval decisions per account each hour.
    #[env("MCP_OAUTH_APPROVALS_PER_HOUR", default = 10)]
    pub approvals_per_hour: u32,
    /// Error description returned with a 401 response.
    #[env(
        "MCP_OAUTH_UNAUTHORIZED_MESSAGE",
        default = "Connect your account to use this server."
    )]
    pub unauthorized_message: String,
}

macro_rules! env_lifetimes {
    ($($name:ident => $key:literal,)+) => {
        $(
            fn $name(env: &laravel::config::Env) -> Option<u32> {
                env.get::<String>($key).map(|value| value.parse().unwrap_or(0))
            }
        )+
    };
}

env_lifetimes! {
    access_ttl => "MCP_OAUTH_ACCESS_TTL",
    refresh_days => "MCP_OAUTH_REFRESH_DAYS",
    refresh_grace => "MCP_OAUTH_REFRESH_GRACE",
    code_ttl => "MCP_OAUTH_CODE_TTL",
    pending_ttl => "MCP_OAUTH_PENDING_TTL",
    metadata_cache_hours => "MCP_OAUTH_METADATA_CACHE_HOURS",
    metadata_max_stale_hours => "MCP_OAUTH_METADATA_MAX_STALE_HOURS",
    retention_days => "MCP_OAUTH_RETENTION_DAYS",
}

fn scopes_from_env(env: &laravel::config::Env) -> Option<Vec<String>> {
    env.get::<String>("MCP_OAUTH_SCOPES").map(|scopes| {
        scopes
            .split(' ')
            .filter(|scope| !scope.is_empty())
            .map(str::to_owned)
            .collect()
    })
}

impl McpOAuthConfig {
    /// Check the final package configuration and application URL before serving requests.
    pub fn validate(&self, app: &App) -> Result<()> {
        let url =
            Url::parse(&app.url).map_err(|_| Error::Configuration("APP_URL must be an absolute URL"))?;
        let local = matches!(app.env, Environment::Local | Environment::Testing);
        if !(url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && (url.scheme() == "https" || (local && url.scheme() == "http")))
        {
            return Err(Error::Configuration(
                "APP_URL must be HTTPS outside local and testing and have no credentials, query, or fragment",
            ));
        }

        for (value, message) in [
            (
                self.access_token_ttl_seconds,
                "MCP_OAUTH_ACCESS_TTL must be positive",
            ),
            (self.refresh_token_days, "MCP_OAUTH_REFRESH_DAYS must be positive"),
            (
                self.refresh_grace_seconds,
                "MCP_OAUTH_REFRESH_GRACE must be positive",
            ),
            (self.code_ttl_seconds, "MCP_OAUTH_CODE_TTL must be positive"),
            (self.pending_ttl_seconds, "MCP_OAUTH_PENDING_TTL must be positive"),
            (
                self.metadata_cache_hours,
                "MCP_OAUTH_METADATA_CACHE_HOURS must be positive",
            ),
            (
                self.metadata_max_stale_hours,
                "MCP_OAUTH_METADATA_MAX_STALE_HOURS must be positive",
            ),
            (self.retention_days, "MCP_OAUTH_RETENTION_DAYS must be positive"),
        ] {
            if value == 0 {
                return Err(Error::Configuration(message));
            }
        }

        if !is_route(&self.route_prefix) || !is_route(&self.resource_path) {
            return Err(Error::Configuration(
                "OAuth paths must start with / and contain only safe path segments",
            ));
        }
        if !safe_prefix(&self.token_prefix, b"_-") || !safe_prefix(&self.client_id_prefix, b"_-") {
            return Err(Error::Configuration(
                "OAuth credential prefixes must contain only ASCII letters, digits, underscores, and hyphens",
            ));
        }
        if self.scopes.is_empty() || self.scopes.iter().any(|value| !scope::valid_token(value)) {
            return Err(Error::Configuration(
                "MCP_OAUTH_SCOPES must contain at least one valid OAuth scope token",
            ));
        }
        self.validate_storage()?;
        Ok(())
    }

    pub(crate) fn validate_storage(&self) -> Result<()> {
        let prefix = self.table_prefix.as_bytes();
        if !safe_prefix(&self.table_prefix, b"_")
            || !(prefix[0].is_ascii_alphabetic() || prefix[0] == b'_')
            || prefix.len() + "authorization_requests".len() > 63
        {
            return Err(Error::Configuration(
                "MCP_OAUTH_TABLE_PREFIX must make valid SQL identifiers of at most 63 bytes",
            ));
        }
        Ok(())
    }
}

pub(crate) fn safe_prefix(value: &str, extra: &[u8]) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
}

fn is_route(path: &str) -> bool {
    path.strip_prefix('/').is_some_and(|segments| {
        segments
            .split('/')
            .all(|segment| segment != "." && segment != ".." && safe_prefix(segment, b"-._~"))
    })
}

pub(crate) fn migration_table(suffix: &str) -> laravel::Result<String> {
    let settings = laravel::config();
    let oauth = settings.section::<McpOAuthConfig>();
    oauth
        .validate_storage()
        .map_err(|error| laravel::Error::msg(error.to_string()))?;
    Ok(format!("{}{suffix}", oauth.table_prefix))
}
