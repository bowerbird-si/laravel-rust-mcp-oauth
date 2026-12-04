//! OAuth bearer challenges and error responses for an MCP route.

use std::collections::HashSet;

use serde_json::{Value, json};
use thiserror::Error;

use super::scope;

/// A bearer challenge attribute contains a control character.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("a bearer challenge attribute contains a control character")]
pub struct ChallengeError;

/// Quote an HTTP authentication attribute, escaping quotes and backslashes.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::challenge::quote;
/// assert_eq!(quote(r#"a "quote""#).unwrap(), r#""a \"quote\"""#);
/// ```
pub fn quote(value: &str) -> Result<String, ChallengeError> {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        if character.is_control() {
            return Err(ChallengeError);
        }
        if matches!(character, '"' | '\\') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    Ok(quoted)
}

/// Build the 401 bearer challenge, appending offline access to the supplied scopes. Pass `None` when no token was sent.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::challenge::unauthorized;
/// let header = unauthorized("https://app.example/metadata", &["mcp".into()], None).unwrap();
/// assert_eq!(header, r#"Bearer resource_metadata="https://app.example/metadata", scope="mcp offline_access""#);
/// ```
pub fn unauthorized(
    metadata_url: &str,
    scopes: &[String],
    error: Option<(&str, &str)>,
) -> Result<String, ChallengeError> {
    let metadata = quote(metadata_url)?;
    let mut seen = HashSet::new();
    let mut scopes: Vec<_> = scopes
        .iter()
        .map(String::as_str)
        .filter(|&value| value != scope::OFFLINE_ACCESS && seen.insert(value))
        .collect();
    scopes.push(scope::OFFLINE_ACCESS);
    let scopes = quote(&scopes.join(" "))?;
    let header = format!("Bearer resource_metadata={metadata}, scope={scopes}");
    if let Some((error, description)) = error {
        let error = quote(error)?;
        let description = quote(description)?;
        Ok(format!(
            "{header}, error={error}, error_description={description}"
        ))
    } else {
        Ok(header)
    }
}

/// Build the 403 bearer challenge with the scopes missing from the token's grant.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::challenge::insufficient_scope;
/// let header = insufficient_scope("https://app.example/metadata", &["write".into()]).unwrap();
/// assert!(header.starts_with(r#"Bearer error="insufficient_scope", scope="write""#));
/// ```
pub fn insufficient_scope(metadata_url: &str, missing_scopes: &[String]) -> Result<String, ChallengeError> {
    let scopes = quote(&scope::join(missing_scopes))?;
    let metadata = quote(metadata_url)?;
    Ok(format!(
        "Bearer error=\"insufficient_scope\", scope={scopes}, resource_metadata={metadata}"
    ))
}

/// Build the JSON body for an OAuth error response.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::challenge::error_body;
/// assert_eq!(error_body("invalid_token", "The token expired.")["error"], "invalid_token");
/// ```
pub fn error_body(error: &str, description: &str) -> Value {
    json!({"error": error, "error_description": description})
}

#[cfg(test)]
mod tests {
    use super::*;

    const METADATA: &str = "https://app.example/.well-known/oauth-protected-resource/mcp";

    #[test]
    fn omits_error_attributes_when_no_token_was_sent() {
        assert_eq!(
            unauthorized(METADATA, &["mcp".into(), "offline_access".into()], None).unwrap(),
            format!(r#"Bearer resource_metadata="{METADATA}", scope="mcp offline_access""#),
        );
    }

    #[test]
    fn includes_the_quoted_error_for_an_invalid_token() {
        let error = ("invalid_token", r#"The "access token" expired at C:\clock."#);
        assert_eq!(
            unauthorized(METADATA, &["mcp".into()], Some(error)).unwrap(),
            format!(
                r#"Bearer resource_metadata="{METADATA}", scope="mcp offline_access", error="invalid_token", error_description="The \"access token\" expired at C:\\clock.""#
            ),
        );
    }

    #[test]
    fn lists_missing_scopes_for_the_insufficient_scope_challenge() {
        assert_eq!(
            insufficient_scope(METADATA, &["mcp:write".into(), "mcp:admin".into()]).unwrap(),
            format!(
                r#"Bearer error="insufficient_scope", scope="mcp:write mcp:admin", resource_metadata="{METADATA}""#
            ),
        );
    }

    #[test]
    fn refuses_controls_in_every_header_attribute() {
        for bad in ["bad\r\nheader", "bad\t", "bad\0", "bad\u{7f}", "bad\u{85}"] {
            assert_eq!(quote(bad), Err(ChallengeError));
            assert_eq!(unauthorized(bad, &[], None), Err(ChallengeError));
            assert_eq!(unauthorized(METADATA, &[bad.into()], None), Err(ChallengeError));
            assert_eq!(
                unauthorized(METADATA, &[], Some((bad, "expired"))),
                Err(ChallengeError)
            );
            assert_eq!(
                unauthorized(METADATA, &[], Some(("invalid_token", bad))),
                Err(ChallengeError)
            );
            assert_eq!(insufficient_scope(bad, &[]), Err(ChallengeError));
            assert_eq!(insufficient_scope(METADATA, &[bad.into()]), Err(ChallengeError));
        }
    }

    #[test]
    fn preserves_the_description_in_the_json_body() {
        let description = "The \"access token\" expired.";
        assert_eq!(
            error_body("invalid_token", description),
            json!({"error": "invalid_token", "error_description": description}),
        );
    }
}
