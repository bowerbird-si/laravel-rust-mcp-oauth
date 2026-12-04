//! Checks for the OAuth resource indicator (RFC 8707).

use thiserror::Error;

use super::redirect_uri::Uri;

/// The request does not identify the configured protected resource.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("the resource indicator does not identify this server")]
pub struct ResourceError;

/// Check the optional resource indicator against the configured MCP endpoint.
///
/// Scheme and host are case-insensitive, an explicit default port is equivalent
/// to an absent port, and trailing path slashes are ignored. Fragments are refused.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::resource::check;
/// assert!(check(Some("HTTPS://APP.EXAMPLE:443/mcp/"), "https://app.example/mcp").is_ok());
/// assert!(check(Some("https://app.example"), "https://app.example/mcp").is_err());
/// ```
pub fn check(sent: Option<&str>, configured: &str) -> Result<(), ResourceError> {
    let Some(sent) = sent else {
        return Ok(());
    };

    let sent = Uri::parse(sent).ok_or(ResourceError)?;
    let configured = Uri::parse(configured).ok_or(ResourceError)?;
    let default_port = default_port(sent.scheme).ok_or(ResourceError)?;

    if sent.scheme.eq_ignore_ascii_case(configured.scheme)
        && sent.host.eq_ignore_ascii_case(configured.host)
        && sent.has_web_host()
        && configured.has_web_host()
        && nondefault_port(&sent, default_port) == nondefault_port(&configured, default_port)
        && sent.path.trim_end_matches('/') == configured.path.trim_end_matches('/')
        && sent.query == configured.query
    {
        Ok(())
    } else {
        Err(ResourceError)
    }
}

fn default_port(scheme: &str) -> Option<u16> {
    if scheme.eq_ignore_ascii_case("https") {
        Some(443)
    } else if scheme.eq_ignore_ascii_case("http") {
        Some(80)
    } else {
        None
    }
}

fn nondefault_port<'a>(uri: &Uri<'a>, default: u16) -> Option<&'a str> {
    uri.port.filter(|port| port.parse::<u16>().ok() != Some(default))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESOURCE: &str = "https://app.example/mcp";

    #[test]
    fn accepts_an_absent_or_equivalent_resource_indicator() {
        for request in [None, Some(RESOURCE), Some("HTTPS://APP.example:443/mcp///")] {
            assert_eq!(check(request, RESOURCE), Ok(()));
        }
        assert_eq!(check(Some(RESOURCE), "https://app.example:443/mcp/"), Ok(()));
        assert_eq!(
            check(Some("http://LOCALHOST:80/mcp"), "http://localhost/mcp/"),
            Ok(())
        );
        assert_eq!(check(Some("https://app.example/"), "https://app.example"), Ok(()));
        assert_eq!(
            check(
                Some("https://APP.example/mcp/?tenant=abc"),
                "https://app.example/mcp?tenant=abc"
            ),
            Ok(()),
        );
    }

    #[test]
    fn refuses_fragments_malformed_uris_and_other_resources() {
        for request in [
            "",
            "/mcp",
            "https://app.example",
            "https://app.example/mcp#fragment",
            "https://app.example/mcp#",
            "https://app.example/tenant/../mcp",
            "https://app.example/%6dcp",
            "https://app.example/MCP",
            "https://app.example/mcp?tenant=abc",
            "https://app.example/mcp?",
            "https://app.example:8443/mcp",
            "https://app.example:/mcp",
            "https://app.example:/mcp/",
            "http://app.example/mcp",
            "https://other.example/mcp",
            "https://app.example.evil.example/mcp",
            "https://app.example@other.example/mcp",
            " https://app.example/mcp",
            "https://app.example/mcp\t",
        ] {
            assert_eq!(check(Some(request), RESOURCE), Err(ResourceError), "{request:?}");
        }
        assert_eq!(
            check(Some(RESOURCE), "https://app.example/mcp#"),
            Err(ResourceError)
        );
    }

    #[test]
    fn preserves_nondefault_ports_and_query_spelling() {
        let configured = "https://app.example:8443/mcp?tenant=abc";
        assert_eq!(
            check(Some("https://app.example:8443/mcp/?tenant=abc"), configured),
            Ok(())
        );

        for request in [
            "https://app.example:8443/mcp?tenant=abc/",
            "https://app.example:8443/mcp?tenant=ABC",
            "https://app.example:8443/mcp?tenant=%61bc",
            "https://app.example:08443/mcp?tenant=abc",
            "https://app.example/mcp?tenant=abc",
        ] {
            assert_eq!(check(Some(request), configured), Err(ResourceError), "{request}");
        }
    }
}
