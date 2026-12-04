//! Detection of guest-callable JSON-RPC messages on an MCP route.

use std::borrow::Cow;

use serde::Deserialize;

/// Whether a request is a single JSON-RPC 2.0 message whose method guests may call.
///
/// The request must be a `POST` with exactly one `Content-Type` value naming `application/json`
/// (parameters are allowed), and a body that is one JSON object with `"jsonrpc": "2.0"` and a
/// `method` in `guest_methods`. The body must be valid UTF-8 throughout. Batches, arrays and every other shape are refused. Pass `None` for
/// `content_type` when the header is missing, repeated or not text.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::guest::is_guest_message;
/// let body = br#"{"jsonrpc":"2.0","method":"server/discover","id":1}"#;
/// let methods = ["server/discover".to_owned()];
/// assert!(is_guest_message("POST", Some("application/json; charset=utf-8"), body, &methods));
/// assert!(!is_guest_message("GET", Some("application/json"), body, &methods));
/// assert!(!is_guest_message("POST", Some("text/plain"), body, &methods));
/// ```
pub fn is_guest_message(
    http_method: &str,
    content_type: Option<&str>,
    body: &[u8],
    guest_methods: &[String],
) -> bool {
    #[derive(Deserialize)]
    struct Message<'a> {
        #[serde(borrow)]
        jsonrpc: Cow<'a, str>,
        #[serde(borrow)]
        method: Cow<'a, str>,
    }

    if guest_methods.is_empty() || http_method != "POST" || !is_json_media_type(content_type) {
        return false;
    }
    // Require an object. Serde also accepts positional arrays for structs.
    if body.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return false;
    }
    // The byte reader skips unknown fields without checking their UTF-8, so a body that a strict
    // JSON-RPC parser rejects could pass. Validate the whole body first.
    let Ok(body) = std::str::from_utf8(body) else {
        return false;
    };
    serde_json::from_str::<Message<'_>>(body).is_ok_and(|message| {
        message.jsonrpc == "2.0"
            && guest_methods
                .iter()
                .any(|method| method.as_str() == message.method)
    })
}

fn is_json_media_type(content_type: Option<&str>) -> bool {
    content_type.is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY: &[u8] = br#"{"jsonrpc":"2.0","method":"server/discover","id":1}"#;

    fn methods() -> Vec<String> {
        vec!["server/discover".to_owned()]
    }

    #[test]
    fn accepts_a_single_json_post_for_a_listed_method() {
        assert!(is_guest_message(
            "POST",
            Some("Application/JSON ; charset=utf-8"),
            BODY,
            &methods()
        ));
    }

    #[test]
    fn refuses_other_verbs_media_types_and_unlisted_methods() {
        assert!(!is_guest_message(
            "GET",
            Some("application/json"),
            BODY,
            &methods()
        ));
        assert!(!is_guest_message(
            "post",
            Some("application/json"),
            BODY,
            &methods()
        ));
        assert!(!is_guest_message("POST", None, BODY, &methods()));
        assert!(!is_guest_message(
            "POST",
            Some("application/jsonx"),
            BODY,
            &methods()
        ));
        assert!(!is_guest_message("POST", Some("application/json"), BODY, &[]));
        assert!(!is_guest_message(
            "POST",
            Some("application/json"),
            BODY,
            &["other".to_owned()]
        ));
    }

    #[test]
    fn refuses_batches_arrays_and_wrong_versions() {
        let batch = [b"[".as_slice(), BODY, b"]"].concat();
        assert!(!is_guest_message(
            "POST",
            Some("application/json"),
            &batch,
            &methods()
        ));
        assert!(!is_guest_message(
            "POST",
            Some("application/json"),
            br#"["2.0","server/discover"]"#,
            &methods()
        ));
        assert!(!is_guest_message(
            "POST",
            Some("application/json"),
            br#"{"jsonrpc":"1.0","method":"server/discover"}"#,
            &methods()
        ));
    }

    #[test]
    fn refuses_a_body_with_invalid_utf8_in_an_ignored_field() {
        let body = b"{\"jsonrpc\":\"2.0\",\"method\":\"server/discover\",\"pa\":{\"uuuuu\x9a\":[1,2]}}";
        assert!(!is_guest_message(
            "POST",
            Some("application/json"),
            body,
            &methods()
        ));
    }
}
