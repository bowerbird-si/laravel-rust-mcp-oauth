//! Validation for public OAuth client ID metadata documents.

use serde_json::Value;
use thiserror::Error;
use url::Url;

use super::{names, redirect_uri};

/// Maximum document size accepted by the parser, in bytes.
pub const MAX_DOCUMENT_BYTES: usize = 10 * 1024;

/// Metadata from a validated public client ID metadata document.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientDocument {
    /// The exact HTTPS URL from which the document was fetched.
    pub client_id: String,
    /// The client's cleaned, self-asserted name, if supplied.
    pub client_name: Option<String>,
    /// The callback URIs as registered, in document order.
    pub redirect_uris: Vec<String>,
    /// An optional HTTPS page about the client.
    pub client_uri: Option<String>,
    /// An optional HTTPS logo URL.
    pub logo_uri: Option<String>,
}

/// The reason an OAuth client ID metadata document was refused.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum CimdError {
    /// The client ID fails the document URL rules.
    #[error("client_id must be an HTTPS metadata document URL on port 443")]
    InvalidUrl,
    /// The document is larger than the permitted size.
    #[error("the client metadata document exceeds 10 KB")]
    TooLarge,
    /// The document is malformed or has a non-object root.
    #[error("the client metadata document must be a JSON object")]
    InvalidJson,
    /// The document does not name its own exact URL as client ID.
    #[error("client_id must exactly match the client metadata document URL")]
    ClientIdMismatch,
    /// The document requests a method unavailable to public clients.
    #[error("token_endpoint_auth_method must be none")]
    UnsupportedAuthMethod,
    /// A redirect URI is invalid or the list is missing or out of bounds.
    #[error("redirect_uris must contain between 1 and 20 permitted redirect URIs")]
    InvalidRedirectUris,
}

/// Check the URL shape required for a client ID metadata document.
///
/// Network checks, including resolution to public addresses, belong to the fetcher.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::cimd::is_document_url;
/// assert!(is_document_url("https://client.example/oauth/metadata.json"));
/// assert!(!is_document_url("https://client.example:8443/oauth/metadata.json"));
/// ```
pub fn is_document_url(input: &str) -> bool {
    input.len() <= 512
        && parse_https_url(input).is_some_and(|url| {
            url.path() != "/"
                && url.query().is_none()
                && url.fragment().is_none()
                && url.port_or_known_default() == Some(443)
        })
}

/// Read bounded JSON and validate its exact client ID and registered callbacks.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::cimd::parse_document;
/// let url = "https://client.example/metadata.json";
/// let json = br#"{"client_id":"https://client.example/metadata.json",
///                 "redirect_uris":["https://client.example/callback"]}"#;
/// assert!(parse_document(url, json).is_ok());
/// ```
pub fn parse_document(url: &str, bytes: &[u8]) -> Result<ClientDocument, CimdError> {
    if !is_document_url(url) {
        return Err(CimdError::InvalidUrl);
    }
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(CimdError::TooLarge);
    }

    let value: Value = serde_json::from_slice(bytes).map_err(|_| CimdError::InvalidJson)?;
    let document = value.as_object().ok_or(CimdError::InvalidJson)?;
    if document.get("client_id").and_then(Value::as_str) != Some(url) {
        return Err(CimdError::ClientIdMismatch);
    }
    if document
        .get("token_endpoint_auth_method")
        .is_some_and(|value| value.as_str() != Some("none"))
    {
        return Err(CimdError::UnsupportedAuthMethod);
    }

    Ok(ClientDocument {
        client_id: url.to_owned(),
        client_name: client_name(document.get("client_name")),
        redirect_uris: redirects(document.get("redirect_uris"), 20).ok_or(CimdError::InvalidRedirectUris)?,
        client_uri: https_link(document.get("client_uri")),
        logo_uri: https_link(document.get("logo_uri")),
    })
}

pub(super) fn client_name(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(names::clean)
        .filter(|name| !name.is_empty())
}

pub(super) fn redirects(value: Option<&Value>, max: usize) -> Option<Vec<String>> {
    let values = value?.as_array()?;
    if values.is_empty() || values.len() > max {
        return None;
    }
    values
        .iter()
        .map(|uri| {
            let uri = uri.as_str()?;
            redirect_uri::validate(uri).is_ok().then(|| uri.to_owned())
        })
        .collect()
}

pub(super) fn https_link(value: Option<&Value>) -> Option<String> {
    let value = value?.as_str()?;
    parse_https_url(value)?;
    Some(value.to_owned())
}

fn parse_https_url(input: &str) -> Option<Url> {
    let (scheme, rest) = input.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if !scheme.eq_ignore_ascii_case("https")
        || authority.is_empty()
        || authority.ends_with(':')
        || authority.contains('@')
        || input.contains(|ch: char| ch == '\\' || ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    let url = Url::parse(input).ok()?;
    url.has_host().then_some(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    const URL: &str = "https://client.example/metadata.json";
    const REDIRECT: &str = "https://client.example/callback";

    fn document() -> Value {
        json!({"client_id": URL, "redirect_uris": [REDIRECT]})
    }

    fn parse(value: &Value) -> Result<ClientDocument, CimdError> {
        parse_document(URL, &serde_json::to_vec(value).unwrap())
    }

    #[test]
    fn checks_document_url_shape_before_fetching() {
        for allowed in [URL, "https://client.example:443/a", "https://[::1]:443/a"] {
            assert!(is_document_url(allowed), "{allowed}");
        }
        for refused in [
            "http://client.example/a",
            "https://client.example",
            "https://client.example/",
            "https://client.example/a/..",
            "https://client.example/a?",
            "https://client.example/a#",
            "https://client.example:444/a",
            "https://client.example:/a",
            "https://user@client.example/a",
            "https://@client.example/a",
            "https:///client.example/a",
            "https:/client.example/a",
            "https://client.example\\a",
            "https://client.example/a\t",
        ] {
            assert!(!is_document_url(refused), "{refused}");
        }
        assert!(!is_document_url(&format!(
            "https://client.example/{}",
            "a".repeat(512)
        )));
    }

    #[test]
    fn accepts_the_exact_id_and_cleans_optional_metadata() {
        let mut value = document();
        value["client_name"] = json!(" \u{200d}Example    App ");
        value["client_uri"] = json!("https://client.example/");
        value["logo_uri"] = json!("http://client.example/logo");
        value["token_endpoint_auth_method"] = json!("none");
        assert_eq!(
            parse(&value),
            Ok(ClientDocument {
                client_id: URL.into(),
                client_name: Some("Example App".into()),
                redirect_uris: vec![REDIRECT.into()],
                client_uri: Some("https://client.example/".into()),
                logo_uri: None,
            })
        );
        value["client_id"] = json!("https://CLIENT.example/metadata.json");
        assert_eq!(parse(&value), Err(CimdError::ClientIdMismatch));
    }

    #[test]
    fn refuses_bad_document_shape_and_unsupported_authentication() {
        assert_eq!(parse(&json!([])), Err(CimdError::InvalidJson));
        assert_eq!(parse_document(URL, b"{"), Err(CimdError::InvalidJson));
        assert_eq!(parse(&json!({})), Err(CimdError::ClientIdMismatch));
        for method in [json!("private_key_jwt"), json!(""), json!(null), json!([])] {
            let mut value = document();
            value["token_endpoint_auth_method"] = method;
            assert_eq!(parse(&value), Err(CimdError::UnsupportedAuthMethod));
        }
    }

    #[test]
    fn checks_document_size_including_trailing_whitespace() {
        let mut bytes = serde_json::to_vec(&document()).unwrap();
        bytes.resize(MAX_DOCUMENT_BYTES, b' ');
        assert!(parse_document(URL, &bytes).is_ok());
        bytes.push(b' ');
        assert_eq!(parse_document(URL, &bytes), Err(CimdError::TooLarge));
    }

    #[test]
    fn requires_a_bounded_array_of_permitted_redirects() {
        let mut value = document();
        value["redirect_uris"] = json!(vec![REDIRECT; 20]);
        assert_eq!(parse(&value).unwrap().redirect_uris.len(), 20);
        for redirects in [
            json!(null),
            json!([]),
            json!({"0": REDIRECT}),
            json!([REDIRECT, 3]),
            json!([REDIRECT, "https://client.example/callback?code=pretend"]),
            json!(vec![REDIRECT; 21]),
        ] {
            value["redirect_uris"] = redirects;
            assert_eq!(parse(&value), Err(CimdError::InvalidRedirectUris));
        }
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_bypass_document_validation(bytes in prop::collection::vec(any::<u8>(), 0..11000)) {
            if let Ok(doc) = parse_document(URL, &bytes) {
                prop_assert!(bytes.len() <= MAX_DOCUMENT_BYTES);
                prop_assert_eq!(doc.client_id, URL);
                prop_assert!((1..=20).contains(&doc.redirect_uris.len()));
                prop_assert!(doc.redirect_uris.iter().all(|uri| redirect_uri::validate(uri).is_ok()));
            }
        }
    }
}
