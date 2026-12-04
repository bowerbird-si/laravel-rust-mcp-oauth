//! Registration and matching rules for public-client redirect URIs.

use std::net::Ipv6Addr;

use thiserror::Error;
use url::{Host, form_urlencoded};

const MAX_REDIRECT_URI_LEN: usize = 1024;

/// Why a redirect URI cannot be used.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum RedirectUriError {
    /// The URI exceeds the registration length limit.
    #[error("the redirect URI is too long")]
    TooLong,
    /// The URI has an invalid or ambiguous spelling.
    #[error("the redirect URI is malformed")]
    Malformed,
    /// The scheme is unsupported or HTTP points outside the loopback interface.
    #[error("the redirect URI must use HTTPS, loopback HTTP, or a private-use scheme")]
    Scheme,
    /// The query contains a parameter reserved for the authorization response.
    #[error("the redirect URI query contains an authorization response parameter")]
    ReservedParameter,
}

/// Validate a registered HTTPS, loopback HTTP, or private-use redirect URI.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::redirect_uri::validate;
/// assert!(validate("https://client.example/auth_callback").is_ok());
/// assert!(validate("http://client.example/auth_callback").is_err());
/// ```
pub fn validate(uri: &str) -> Result<(), RedirectUriError> {
    parse_redirect(uri).map(|_| ())
}

/// Compare two valid redirect URIs exactly, allowing only the loopback port to differ.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::redirect_uri::matches;
/// assert!(matches("http://127.0.0.1/callback", "http://127.0.0.1:49152/callback"));
/// assert!(!matches("https://client.example/callback", "https://client.example:443/callback"));
/// ```
pub fn matches(registered: &str, requested: &str) -> bool {
    let (Ok(registered_uri), Ok(requested_uri)) = (parse_redirect(registered), parse_redirect(requested))
    else {
        return false;
    };

    registered == requested
        || (registered_uri.is_loopback()
            && requested_uri.is_loopback()
            && registered_uri.scheme == requested_uri.scheme
            && registered_uri.host == requested_uri.host
            && registered_uri.path == requested_uri.path
            && registered_uri.query == requested_uri.query)
}

/// Whether the URI is a valid HTTP callback on a recognized loopback host.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::redirect_uri::is_loopback;
/// assert!(is_loopback("http://[::1]:49152/callback"));
/// assert!(!is_loopback("https://127.0.0.1/callback"));
/// ```
pub fn is_loopback(uri: &str) -> bool {
    parse_redirect(uri).is_ok_and(|uri| uri.is_loopback())
}

/// Return the display host for a validated URI.
///
/// Loopback callbacks are labelled `this computer`. Native callbacks include
/// their scheme so the approval page can distinguish them from web domains.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::redirect_uri::host_for_display;
/// assert_eq!(host_for_display("cursor://client/callback").as_deref(), Some("cursor://client"));
/// ```
pub fn host_for_display(uri: &str) -> Option<String> {
    let uri = parse_redirect(uri).ok()?;
    if uri.is_loopback() {
        Some("this computer".into())
    } else if uri.scheme.eq_ignore_ascii_case("https") {
        Some(uri.host.to_ascii_lowercase())
    } else if uri.host.is_empty() {
        Some(format!("{}:", uri.scheme.to_ascii_lowercase()))
    } else {
        Some(format!(
            "{}://{}",
            uri.scheme.to_ascii_lowercase(),
            uri.host.to_ascii_lowercase()
        ))
    }
}

fn parse_redirect(raw: &str) -> Result<Uri<'_>, RedirectUriError> {
    if raw.len() > MAX_REDIRECT_URI_LEN {
        return Err(RedirectUriError::TooLong);
    }
    let uri = Uri::parse(raw).ok_or(RedirectUriError::Malformed)?;
    let scheme = uri.scheme.to_ascii_lowercase();
    match scheme.as_str() {
        "http" if uri.is_loopback() => {}
        "https" if uri.has_web_host() => {}
        "http" | "https" | "javascript" | "data" | "file" | "vbscript" | "about" | "blob" | "ftp" | "ws"
        | "wss" | "intent" | "view-source" => return Err(RedirectUriError::Scheme),
        _ => {}
    }

    // Browsers collapse both literal and percent-encoded dot segments.
    if uri.path.split('/').any(is_dot_segment)
        || uri
            .path
            .as_bytes()
            .windows(3)
            .any(|bytes| bytes.eq_ignore_ascii_case(b"%2f") || bytes.eq_ignore_ascii_case(b"%5c"))
    {
        return Err(RedirectUriError::Malformed);
    }

    if uri.query.is_some_and(|query| {
        form_urlencoded::parse(query.as_bytes())
            .any(|(key, _)| matches!(key.as_ref(), "code" | "state" | "iss" | "error"))
    }) {
        return Err(RedirectUriError::ReservedParameter);
    }

    Ok(uri)
}

fn is_dot_segment(segment: &str) -> bool {
    let is_dot = |part: &str| part == "." || part.eq_ignore_ascii_case("%2e");
    is_dot(segment)
        || [1, 3].into_iter().any(|index| {
            segment
                .split_at_checked(index)
                .is_some_and(|(left, right)| is_dot(left) && is_dot(right))
        })
}

// Keep the original components. A web URL parser can silently rewrite the
// authority, path or query before the protocol compares them.
pub(super) struct Uri<'a> {
    pub(super) scheme: &'a str,
    pub(super) host: &'a str,
    pub(super) port: Option<&'a str>,
    pub(super) path: &'a str,
    pub(super) query: Option<&'a str>,
}

impl<'a> Uri<'a> {
    pub(super) fn parse(raw: &'a str) -> Option<Self> {
        let (scheme, rest) = raw.split_once(':')?;
        if !valid_scheme(scheme) {
            return None;
        }
        let (host, port, tail) = if let Some(rest) = rest.strip_prefix("//") {
            let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
            let (authority, tail) = rest.split_at(authority_end);
            let (host, port) = parse_authority(authority)?;
            (host, port, tail)
        } else if rest.starts_with('/') {
            ("", None, rest)
        } else {
            return None;
        };

        let (path, query) = tail
            .split_once('?')
            .map_or((tail, None), |(path, query)| (path, Some(query)));
        if (host.is_empty() && path.starts_with("//"))
            || !valid_component(path, false)
            || query.is_some_and(|value| !valid_component(value, true))
        {
            return None;
        }

        Some(Self {
            scheme,
            host,
            port,
            path,
            query,
        })
    }

    fn is_loopback(&self) -> bool {
        self.scheme.eq_ignore_ascii_case("http")
            && (matches!(self.host, "127.0.0.1" | "[::1]") || self.host.eq_ignore_ascii_case("localhost"))
    }

    pub(super) fn has_web_host(&self) -> bool {
        match Host::parse(self.host) {
            Ok(Host::Domain(host)) => host.eq_ignore_ascii_case(self.host),
            Ok(Host::Ipv4(host)) => host.to_string() == self.host,
            Ok(Host::Ipv6(_)) => true,
            Err(_) => false,
        }
    }
}

fn valid_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
}

fn parse_authority(authority: &str) -> Option<(&str, Option<&str>)> {
    if authority.is_empty() {
        return Some(("", None));
    }

    let (host, port) = if let Some(ipv6) = authority.strip_prefix('[') {
        let (address, suffix) = ipv6.split_once(']')?;
        address.parse::<Ipv6Addr>().ok()?;
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':')?)
        };
        (&authority[..address.len() + 2], port)
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(host, port)| (host, Some(port)));
        if !valid_host_name(host) {
            return None;
        }
        (host, port)
    };

    if port.is_some_and(|port| {
        port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) || port.parse::<u16>().is_err()
    }) {
        return None;
    }

    Some((host, port))
}

fn valid_host_name(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host);
    name.len() <= 253
        && name.split('.').all(|label| {
            let bytes = label.as_bytes();
            bytes.len() <= 63
                && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                && bytes
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        })
}

fn valid_component(component: &str, query: bool) -> bool {
    let mut bytes = component.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'%' => {
                let (Some(high), Some(low)) = (bytes.next(), bytes.next()) else {
                    return false;
                };
                let (Some(high), Some(low)) = (hex_digit(high), hex_digit(low)) else {
                    return false;
                };
                if (high * 16 + low).is_ascii_control() {
                    return false;
                }
            }
            b'?' if query => {}
            b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b','
            | b';' | b'=' | b':' | b'@' | b'/' => {}
            _ if byte.is_ascii_alphanumeric() => {}
            _ => return false,
        }
    }
    true
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn accepts_https_loopback_and_native_callbacks() {
        for uri in [
            "https://client.example/oauth",
            "HTTPS://CLIENT.EXAMPLE:443/auth_callback?client=one%20two",
            "https://client.example/caf%C3%A9",
            "https://client.example/a..b",
            "https://[2001:db8::1]:8443/oauth",
            "http://127.0.0.1/oauth",
            "http://LOCALHOST:49152/oauth",
            "http://[::1]:65535/oauth",
            "cursor://client/oauth",
            "com.example.client:///oauth",
            "com.example.client:/oauth",
        ] {
            assert_eq!(validate(uri), Ok(()), "{uri}");
            assert!(matches(uri, uri), "{uri}");
        }
    }

    #[test]
    fn refuses_unsafe_authorities_and_ports() {
        for uri in [
            "http://127.0.0.1:1@evil.example/cb",
            "http://127.0.0.1:@evil.example/",
            "http://127.0.0.1.evil.example/",
            "http://localhost.evil.example/",
            "http://localhost./",
            "http://[::1%25lo]/",
            "http://[::1]evil.example/",
            "http://127.1/",
            "http://2130706433/",
            "http://%31%32%37.0.0.1/",
            "http://127.0.0.1%40evil.example/",
            "http://[::ffff:127.0.0.1]/",
            "http://localhost:/",
            "http://localhost:+123/",
            "http://localhost:port/",
            "http://localhost:65536/",
            "https://client.example:443:444/",
            "https://@client.example/",
            "https://client.example@evil.example/",
            "https:///client.example/",
            "cursor:////client.example/oauth",
            "https://client.example\\@evil.example/",
        ] {
            assert!(validate(uri).is_err(), "{uri}");
            assert!(!is_loopback(uri), "{uri}");
            assert!(!matches(uri, uri), "{uri}");
            assert_eq!(host_for_display(uri), None, "{uri}");
        }
    }

    #[test]
    fn refuses_non_app_schemes_fragments_and_malformed_paths() {
        for uri in [
            "javascript:alert(1)",
            "javascript://client.example/oauth",
            "DATA://client.example/oauth",
            "file:///etc/hosts",
            "vbscript://client.example/oauth",
            "ftp://client.example/oauth",
            "https://client.example/oauth#fragment",
            "https://client.example/oauth#",
            "https://client.example/callback/../x",
            "https://client.example/callback/./x",
            "https://client.example/callback/.%2E/x",
            "https://client.example/callback/%2E%2e/x",
            "https://client.example/callback/%2fx",
            "https://client.example/callback/%5Cx",
            "https://client.example/callback/%0D%0A",
            "https://client.example/callback/%7f",
            "https://client.example/callback/%G0",
            "https://client.example/callback/%",
            "https://client.example/callback/é",
            "https://client.example/callback/ ",
            "https://client.example/callback/\u{7f}",
        ] {
            assert!(validate(uri).is_err(), "{uri}");
        }
    }

    #[test]
    fn refuses_reserved_response_parameters_after_form_decoding() {
        for query in ["code", "a=1&state=2", "%69ss=one", "err%6fr=two"] {
            let uri = format!("https://client.example/callback?{query}");
            assert_eq!(validate(&uri), Err(RedirectUriError::ReservedParameter));
        }
        assert!(validate("https://client.example/callback?label=code&office=main").is_ok());
    }

    #[test]
    fn accepts_the_maximum_length_and_refuses_a_longer_redirect() {
        let base = "https://client.example/";
        let max = format!("{base}{}", "a".repeat(MAX_REDIRECT_URI_LEN - base.len()));
        assert!(validate(&max).is_ok());
        assert_eq!(validate(&format!("{max}a")), Err(RedirectUriError::TooLong));
    }

    #[test]
    fn varies_only_the_loopback_port_during_matching() {
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            let registered = format!("http://{host}/auth_callback?app=one");
            let requested = format!("http://{host}:49152/auth_callback?app=one");
            assert!(matches(&registered, &requested));
            assert!(matches(&requested, &registered));
            assert!(!matches(
                &registered,
                &format!("http://{host}:49152/auth_callback?app=two")
            ));
        }
        assert!(!matches("http://localhost/cb", "http://LOCALHOST:49152/cb"));
        assert!(!matches("http://localhost/cb", "HTTP://localhost:49152/cb"));
        assert!(!matches("http://localhost/cb", "http://localhost:49152/cb?"));
        assert!(!matches(
            "https://client.example/cb",
            "https://client.example:443/cb"
        ));
        assert!(!matches(
            "https://client.example/cb",
            "https://client.example/%63b"
        ));
        assert!(!matches(
            "https://client.example/auth_callback",
            "https://client.example/auth_callbackEVIL"
        ));
    }

    #[test]
    fn shows_the_validated_web_host_or_native_target() {
        for (uri, display) in [
            ("https://CLIENT.example:443/callback", "client.example"),
            ("http://[::1]:60000/callback", "this computer"),
            ("cursor://CLIENT/callback", "cursor://client"),
            ("com.example.client:///callback", "com.example.client:"),
            ("com.example.client:/callback", "com.example.client:"),
        ] {
            assert_eq!(host_for_display(uri).as_deref(), Some(display));
        }
    }

    proptest! {
        #[test]
        fn rejects_a_different_host_scheme_or_path(
            port in any::<u16>(),
            path in "[a-z0-9]{1,24}",
            label in "[a-z]{1,12}",
        ) {
            let registered = format!("http://localhost/{path}");
            let requested = format!("http://localhost:{port}/{path}");
            prop_assert!(matches(&registered, &requested));
            for changed in [
                format!("http://127.0.0.1:{port}/{path}"),
                format!("http://localhost.{label}:{port}/{path}"),
                format!("https://localhost:{port}/{path}"),
                format!("http://localhost:{port}/{path}extra"),
            ] {
                prop_assert!(!matches(&registered, &changed));
            }

            let registered = format!("https://{label}.example/{path}");
            for changed in [
                format!("https://{label}.example.net/{path}"),
                format!("cursor://{label}.example/{path}"),
                format!("https://{label}.example/{path}extra"),
            ] {
                prop_assert!(!matches(&registered, &changed));
            }
        }

        #[test]
        fn matching_requires_both_inputs_to_validate(raw in any::<String>()) {
            prop_assert_eq!(matches(&raw, &raw), validate(&raw).is_ok());
        }
    }
}
