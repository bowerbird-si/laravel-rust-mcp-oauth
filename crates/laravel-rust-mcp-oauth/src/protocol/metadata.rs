//! OAuth discovery URLs and metadata for a single protected MCP resource.

use serde_json::{Value, json};

const RESOURCE_WELL_KNOWN: &str = "/.well-known/oauth-protected-resource";

/// URLs derived from application configuration for authorization and discovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Urls {
    /// The issuer identifier, with no trailing slash.
    pub issuer: String,
    /// The MCP protected resource identifier.
    pub resource: String,
    /// The RFC 9728 metadata URL for the resource.
    pub resource_metadata: String,
    /// The OAuth authorization endpoint.
    pub authorize: String,
    /// The OAuth token endpoint.
    pub token: String,
    /// The dynamic client registration endpoint when enabled.
    pub register: String,
    /// The OAuth revocation endpoint.
    pub revoke: String,
}

impl Urls {
    /// Construct URLs from a validated base URL and configured path and route prefix.
    ///
    /// ```
    /// use laravel_rust_mcp_oauth::protocol::metadata::Urls;
    /// let urls = Urls::new("https://app.example/", "/mcp", "/oauth");
    /// assert_eq!(urls.resource_metadata, "https://app.example/.well-known/oauth-protected-resource/mcp");
    /// ```
    pub fn new(issuer: &str, resource_path: &str, route_prefix: &str) -> Self {
        let issuer = issuer.trim_end_matches('/');
        let resource = if resource_path.is_empty() || resource_path.starts_with('/') {
            format!("{issuer}{resource_path}")
        } else {
            format!("{issuer}/{resource_path}")
        };
        let resource_metadata = insert_well_known(&resource);
        let prefix = route_prefix.trim_matches('/');
        let endpoints = if prefix.is_empty() {
            issuer.to_owned()
        } else {
            format!("{issuer}/{prefix}")
        };
        Self {
            issuer: issuer.to_owned(),
            resource,
            resource_metadata,
            authorize: format!("{endpoints}/authorize"),
            token: format!("{endpoints}/token"),
            register: format!("{endpoints}/register"),
            revoke: format!("{endpoints}/revoke"),
        }
    }
}

fn insert_well_known(resource: &str) -> String {
    let insertion = resource
        .find("://")
        .map(|scheme_end| scheme_end + 3)
        .and_then(|authority| resource[authority..].find(['/', '?']).map(|end| authority + end))
        .unwrap_or(resource.len());
    let (authority, suffix) = resource.split_at(insertion);
    let suffix = if suffix == "/" { "" } else { suffix };
    format!("{authority}{RESOURCE_WELL_KNOWN}{suffix}")
}

/// Build the RFC 9728 discovery document for the configured resource and scopes.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::metadata::{Urls, protected_resource};
/// let urls = Urls::new("https://app.example", "/mcp", "/oauth");
/// assert_eq!(protected_resource(&urls, &["mcp"])["resource"], "https://app.example/mcp");
/// ```
pub fn protected_resource(urls: &Urls, scopes: &[impl AsRef<str>]) -> Value {
    json!({
        "resource": urls.resource,
        "authorization_servers": [&urls.issuer],
        "scopes_supported": supported_scopes(scopes),
        "bearer_methods_supported": ["header"]
    })
}

/// Build the RFC 8414 discovery document, with registration advertised only when enabled.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::metadata::{Urls, authorization_server};
/// let urls = Urls::new("https://app.example", "/mcp", "/oauth");
/// let metadata = authorization_server(&urls, &["mcp"], false, true);
/// assert!(metadata.get("registration_endpoint").is_none());
/// ```
pub fn authorization_server(urls: &Urls, scopes: &[impl AsRef<str>], dcr: bool, cimd: bool) -> Value {
    let mut metadata = json!({
        "issuer": urls.issuer,
        "authorization_endpoint": urls.authorize,
        "token_endpoint": urls.token,
        "revocation_endpoint": urls.revoke,
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "client_id_metadata_document_supported": cimd,
        "authorization_response_iss_parameter_supported": true,
        "scopes_supported": supported_scopes(scopes)
    });

    if dcr {
        metadata["registration_endpoint"] = json!(urls.register);
    }
    metadata
}

fn supported_scopes<S: AsRef<str>>(scopes: &[S]) -> Vec<&str> {
    scopes
        .iter()
        .map(AsRef::as_ref)
        .filter(|scope| *scope != "offline_access")
        .chain(["offline_access"])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inserts_metadata_path_at_the_authority_and_keeps_the_issuer_path() {
        let urls = Urls::new("https://app.example:8443/tenant/", "/api/mcp/", "/auth/v2/");
        assert_eq!(
            urls,
            Urls {
                issuer: "https://app.example:8443/tenant".into(),
                resource: "https://app.example:8443/tenant/api/mcp/".into(),
                resource_metadata:
                    "https://app.example:8443/.well-known/oauth-protected-resource/tenant/api/mcp/".into(),
                authorize: "https://app.example:8443/tenant/auth/v2/authorize".into(),
                token: "https://app.example:8443/tenant/auth/v2/token".into(),
                register: "https://app.example:8443/tenant/auth/v2/register".into(),
                revoke: "https://app.example:8443/tenant/auth/v2/revoke".into(),
            }
        );
    }

    #[test]
    fn discovers_the_root_resource_without_a_metadata_path_suffix() {
        let urls = Urls::new("https://[::1]:8443/", "/", "/");
        assert_eq!(urls.resource, "https://[::1]:8443/");
        assert_eq!(
            urls.resource_metadata,
            "https://[::1]:8443/.well-known/oauth-protected-resource"
        );
        assert_eq!(urls.authorize, "https://[::1]:8443/authorize");
    }

    #[test]
    fn produces_the_exact_protected_resource_document() {
        let urls = Urls::new("https://app.example", "mcp", "oauth");
        assert_eq!(
            protected_resource(&urls, &["mcp", "offline_access", "mcp:write", "offline_access"]),
            json!({
                "resource": "https://app.example/mcp",
                "authorization_servers": ["https://app.example"],
                "scopes_supported": ["mcp", "mcp:write", "offline_access"],
                "bearer_methods_supported": ["header"]
            })
        );
    }

    #[test]
    fn produces_the_exact_authorization_server_document() {
        let urls = Urls::new("https://app.example", "/mcp", "/oauth");
        let mut expected = json!({
            "issuer": "https://app.example",
            "authorization_endpoint": "https://app.example/oauth/authorize",
            "token_endpoint": "https://app.example/oauth/token",
            "registration_endpoint": "https://app.example/oauth/register",
            "revocation_endpoint": "https://app.example/oauth/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "client_id_metadata_document_supported": true,
            "authorization_response_iss_parameter_supported": true,
            "scopes_supported": ["mcp", "offline_access"]
        });
        assert_eq!(authorization_server(&urls, &["mcp"], true, true), expected);

        expected.as_object_mut().unwrap().remove("registration_endpoint");
        expected["client_id_metadata_document_supported"] = json!(false);
        assert_eq!(authorization_server(&urls, &["mcp"], false, false), expected);
    }
}
