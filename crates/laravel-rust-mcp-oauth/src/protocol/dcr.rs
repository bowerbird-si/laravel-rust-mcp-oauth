//! Parsing and response metadata for OAuth dynamic client registration.

use serde_json::{Value, json};
use thiserror::Error;

use super::cimd::{client_name, https_link, redirects};

const GRANT_TYPES: &[&str] = &["authorization_code", "refresh_token"];
const RESPONSE_TYPES: &[&str] = &["code"];

/// Accepted metadata for a public client registration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Registration {
    /// The cleaned, self-asserted client name, if supplied.
    pub client_name: Option<String>,
    /// The registered callback URIs in request order.
    pub redirect_uris: Vec<String>,
    /// The accepted grant types, defaulting to authorization code.
    pub grant_types: Vec<String>,
    /// The accepted response types, defaulting to code.
    pub response_types: Vec<String>,
    /// An optional HTTPS page about the client.
    pub client_uri: Option<String>,
    /// An optional HTTPS logo URL.
    pub logo_uri: Option<String>,
    /// An optional advertised scope string.
    pub scope: Option<String>,
    /// An optional application type supplied by the client.
    pub application_type: Option<String>,
}

impl Registration {
    /// Build the HTTP 201 response for the issued public client ID and Unix timestamp.
    ///
    /// ```
    /// use laravel_rust_mcp_oauth::protocol::dcr::parse_registration;
    /// let body = br#"{"redirect_uris":["https://client.example/callback"]}"#;
    /// let response = parse_registration(body)?.response("client_01", 42);
    /// assert_eq!(response["token_endpoint_auth_method"], "none");
    /// # Ok::<(), laravel_rust_mcp_oauth::protocol::dcr::DcrError>(())
    /// ```
    pub fn response(&self, client_id: &str, issued_at: i64) -> Value {
        let mut response = json!({
            "client_id": client_id,
            "client_id_issued_at": issued_at,
            "redirect_uris": self.redirect_uris,
            "grant_types": self.grant_types,
            "response_types": self.response_types,
            "token_endpoint_auth_method": "none"
        });
        for (key, value) in [
            ("client_name", &self.client_name),
            ("client_uri", &self.client_uri),
            ("logo_uri", &self.logo_uri),
            ("scope", &self.scope),
            ("application_type", &self.application_type),
        ] {
            if let Some(value) = value {
                response[key] = json!(value);
            }
        }
        response
    }
}

/// A dynamic registration error with an RFC 7591 error code.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DcrError {
    /// The callback list is missing, malformed, too long or contains a forbidden URI.
    #[error("{0}")]
    InvalidRedirectUri(&'static str),
    /// The JSON or a supported metadata field is malformed.
    #[error("{0}")]
    InvalidClientMetadata(&'static str),
}

impl DcrError {
    /// Return the OAuth error code to send to the client.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRedirectUri(_) => "invalid_redirect_uri",
            Self::InvalidClientMetadata(_) => "invalid_client_metadata",
        }
    }

    /// Return the text for the OAuth `error_description`.
    pub fn description(&self) -> &'static str {
        match self {
            Self::InvalidRedirectUri(description) | Self::InvalidClientMetadata(description) => description,
        }
    }
}

/// Read a JSON registration and accept only public authorization code clients.
///
/// Any requested token endpoint authentication method is ignored. The response always sets it to
/// `none`.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::dcr::parse_registration;
/// assert!(parse_registration(br#"{"redirect_uris":["http://127.0.0.1:8080/callback"]}"#).is_ok());
/// ```
pub fn parse_registration(bytes: &[u8]) -> Result<Registration, DcrError> {
    let bad_json = DcrError::InvalidClientMetadata("The registration must be a JSON object.");
    let value: Value = serde_json::from_slice(bytes).map_err(|_| bad_json.clone())?;
    let fields = value.as_object().ok_or(bad_json)?;

    let redirect_uris = redirects(fields.get("redirect_uris"), 10).ok_or(DcrError::InvalidRedirectUri(
        "redirect_uris must contain between 1 and 10 permitted URIs.",
    ))?;
    let grant_types = types(fields.get("grant_types"), GRANT_TYPES, "authorization_code").ok_or(
        DcrError::InvalidClientMetadata("grant_types may contain only authorization_code and refresh_token."),
    )?;
    let response_types = types(fields.get("response_types"), RESPONSE_TYPES, "code").ok_or(
        DcrError::InvalidClientMetadata("response_types may contain only code."),
    )?;

    Ok(Registration {
        client_name: client_name(fields.get("client_name")),
        redirect_uris,
        grant_types,
        response_types,
        client_uri: https_link(fields.get("client_uri")),
        logo_uri: https_link(fields.get("logo_uri")),
        scope: fields.get("scope").and_then(Value::as_str).map(str::to_owned),
        application_type: fields
            .get("application_type")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

fn types(value: Option<&Value>, allowed: &[&str], default: &str) -> Option<Vec<String>> {
    let Some(value) = value else {
        return Some(vec![default.to_owned()]);
    };
    let values = value.as_array()?;
    values
        .iter()
        .map(|value| {
            let item = value.as_str()?;
            allowed.contains(&item).then(|| item.to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const REDIRECT: &str = "https://client.example/callback";

    fn parse(value: Value) -> Result<Registration, DcrError> {
        parse_registration(&serde_json::to_vec(&value).unwrap())
    }

    #[test]
    fn responds_with_accepted_metadata_and_only_public_authentication() {
        let registration = parse(json!({
            "client_name": "  Example\u{200d}   App  ",
            "redirect_uris": [REDIRECT, "http://localhost:9000/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_basic",
            "client_secret": "ignored",
            "client_uri": "https://client.example/",
            "logo_uri": "https://client.example/logo",
            "application_type": "native",
            "scope": "mcp",
            "unknown": "ignored"
        }))
        .unwrap();

        assert_eq!(
            registration.response("client_01", 123),
            json!({
                "client_id": "client_01",
                "client_id_issued_at": 123,
                "client_name": "Example App",
                "redirect_uris": [REDIRECT, "http://localhost:9000/callback"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
                "client_uri": "https://client.example/",
                "logo_uri": "https://client.example/logo",
                "application_type": "native",
                "scope": "mcp"
            })
        );
    }

    #[test]
    fn defaults_omitted_types_and_ignores_invalid_links() {
        let registration = parse(json!({
            "redirect_uris": [REDIRECT],
            "token_endpoint_auth_method": {"requested": "anything"},
            "client_uri": "http://client.example/",
            "logo_uri": "https://user@client.example/logo"
        }))
        .unwrap();

        assert_eq!(
            registration.response("client_01", 0),
            json!({
                "client_id": "client_01",
                "client_id_issued_at": 0,
                "redirect_uris": [REDIRECT],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none"
            })
        );
    }

    #[test]
    fn requires_a_json_object_and_supported_type_arrays() {
        for bytes in [b"[".as_slice(), b"[]", b"null"] {
            assert_eq!(
                parse_registration(bytes).unwrap_err().code(),
                "invalid_client_metadata"
            );
        }
        for (field, invalid) in [
            ("grant_types", json!(["client_credentials"])),
            ("grant_types", json!(["refresh_token", "implicit"])),
            ("grant_types", json!({"0": "authorization_code"})),
            ("response_types", json!("code")),
            ("response_types", json!([null])),
            ("response_types", json!(["token"])),
        ] {
            let mut value = json!({"redirect_uris": [REDIRECT]});
            value[field] = invalid;
            let error = parse(value).unwrap_err();
            assert_eq!(error.code(), "invalid_client_metadata");
            assert!(error.description().contains(field));
        }
    }

    #[test]
    fn reports_a_redirect_error_for_a_missing_or_invalid_array() {
        assert_eq!(parse(json!({})).unwrap_err().code(), "invalid_redirect_uri");
        assert!(parse(json!({"redirect_uris": vec![REDIRECT; 10]})).is_ok());
        for redirects in [
            json!(null),
            json!([]),
            json!(REDIRECT),
            json!({"0": REDIRECT}),
            json!([REDIRECT, null]),
            json!(["http://client.example/callback"]),
            json!(vec![REDIRECT; 11]),
        ] {
            let error = parse(json!({"redirect_uris": redirects})).unwrap_err();
            assert_eq!(error.code(), "invalid_redirect_uri");
            assert!(error.description().contains("redirect_uris"));
        }
    }

    proptest! {
        #[test]
        fn arbitrary_json_string_callbacks_must_pass_redirect_validation(uri in any::<String>()) {
            let value = json!({"redirect_uris": [&uri]});
            if let Ok(registration) = parse(value) {
                prop_assert!(super::super::redirect_uri::validate(&uri).is_ok());
                prop_assert_eq!(registration.redirect_uris, vec![uri]);
            }
        }
    }
}
