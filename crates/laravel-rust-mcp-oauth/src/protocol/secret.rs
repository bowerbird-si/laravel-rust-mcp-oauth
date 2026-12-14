//! Opaque OAuth credentials and random identifiers.

use std::fmt;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{Rng, rand_core::UnwrapErr, rngs::SysRng};
use sha2::{Digest, Sha256};

/// Maximum accepted byte length for a presented token or authorization code.
pub const MAX_TOKEN_LEN: usize = 199;

/// Type tag placed after the configured token prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenKind {
    /// An access token, tagged `at_`.
    Access,
    /// A refresh token, tagged `rt_`.
    Refresh,
    /// An authorization code, tagged `ac_`.
    Code,
}

impl TokenKind {
    fn tag(self) -> &'static str {
        match self {
            Self::Access => "at_",
            Self::Refresh => "rt_",
            Self::Code => "ac_",
        }
    }
}

/// A credential that redacts its value in debug output.
pub struct Secret(String);

impl Secret {
    pub(crate) fn presented(value: &str) -> Self {
        Self(value.to_owned())
    }

    /// Expose the credential for delivery, hashing, or verification.
    ///
    /// ```
    /// use laravel_rust_mcp_oauth::protocol::secret::{TokenKind, generate};
    /// let token = generate("mcp_", TokenKind::Access);
    /// assert!(token.expose().starts_with("mcp_at_"));
    /// ```
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[redacted]")
    }
}

/// Generate a prefixed credential with 256 random bits encoded as unpadded base64url.
///
/// The configured prefix must leave room within [`MAX_TOKEN_LEN`] for the
/// three-byte type tag and 43-byte payload.
///
/// # Panics
///
/// Panics if the OS random source fails.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::secret::{TokenKind, generate};
/// let code = generate("mcp_", TokenKind::Code);
/// assert_eq!(format!("{code:?}"), "[redacted]");
/// ```
pub fn generate(prefix: &str, kind: TokenKind) -> Secret {
    Secret(format!("{prefix}{}{}", kind.tag(), random_base64::<32>()))
}

/// Return the lowercase SHA-256 hex digest stored in the database.
///
/// Call [`fits`] first for input from a client.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::secret::digest;
/// assert_eq!(digest("example").len(), 64);
/// ```
pub fn digest(secret: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut hex = String::with_capacity(64);
    for &byte in Sha256::digest(secret).iter() {
        hex.push(char::from(HEX[usize::from(byte >> 4)]));
        hex.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    hex
}

/// Classify a credential by its prefix and type tag.
///
/// The payload must be nonempty and fit the input limit. Authenticity is
/// established separately by the digest lookup.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::secret::{TokenKind, kind_of};
/// assert_eq!(kind_of("mcp_", "mcp_rt_example"), Some(TokenKind::Refresh));
/// ```
pub fn kind_of(prefix: &str, token: &str) -> Option<TokenKind> {
    if !fits(token) {
        return None;
    }

    let tagged = token.strip_prefix(prefix)?;
    [TokenKind::Access, TokenKind::Refresh, TokenKind::Code]
        .into_iter()
        .find(|kind| {
            tagged
                .strip_prefix(kind.tag())
                .is_some_and(|body| !body.is_empty())
        })
}

/// Whether a presented credential is nonempty and within the byte limit.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::secret::fits;
/// assert!(!fits(""));
/// ```
pub fn fits(secret: &str) -> bool {
    !secret.is_empty() && secret.len() <= MAX_TOKEN_LEN
}

/// Generate an unpadded base64url identifier with 128 random bits.
///
/// # Panics
///
/// Panics if the OS random source fails.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::secret::random_id;
/// assert_eq!(random_id().len(), 22);
/// ```
pub fn random_id() -> String {
    random_base64::<16>()
}

/// Generate a dynamic client identifier with the configured prefix.
///
/// # Panics
///
/// Panics if the OS random source fails.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::secret::client_id;
/// assert!(client_id("mcp_c_").starts_with("mcp_c_"));
/// ```
pub fn client_id(prefix: &str) -> String {
    format!("{prefix}{}", random_id())
}

fn random_base64<const N: usize>() -> String {
    let mut bytes = [0; N];
    UnwrapErr(SysRng).fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_and_redacts_each_kind_of_credential() {
        for (kind, tag) in [
            (TokenKind::Access, "demo_at_"),
            (TokenKind::Refresh, "demo_rt_"),
            (TokenKind::Code, "demo_ac_"),
        ] {
            let secret = generate("demo_", kind);
            let payload = secret.expose().strip_prefix(tag).unwrap();
            assert_eq!(URL_SAFE_NO_PAD.decode(payload).unwrap().len(), 32);
            assert_eq!(kind_of("demo_", secret.expose()), Some(kind));
            assert_eq!(format!("{secret:?}"), "[redacted]");
            assert_eq!(format!("{secret:#?}"), "[redacted]");
            assert!(!payload.contains('='));
            assert_ne!(secret.expose(), generate("demo_", kind).expose());
        }
    }

    #[test]
    fn refuses_empty_oversized_and_unrecognized_credentials() {
        assert!(!fits(""));
        assert!(fits(&"x".repeat(MAX_TOKEN_LEN)));
        assert!(!fits(&"x".repeat(MAX_TOKEN_LEN + 1)));
        assert!(!fits(&"é".repeat(MAX_TOKEN_LEN)));
        assert_eq!(
            kind_of("mcp_", &format!("mcp_at_{}", "x".repeat(MAX_TOKEN_LEN))),
            None
        );

        for token in ["mcp_at_", "mcp_c_example", "mcp_xx_example", "other_at_example"] {
            assert_eq!(kind_of("mcp_", token), None);
        }
    }

    #[test]
    fn hashes_a_credential_as_lowercase_sha256_hex() {
        assert_eq!(
            digest("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn creates_distinct_128_bit_pending_and_client_ids() {
        let pending = random_id();
        let client = client_id("demo_c_");
        assert_eq!(URL_SAFE_NO_PAD.decode(&pending).unwrap().len(), 16);
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(client.strip_prefix("demo_c_").unwrap())
                .unwrap()
                .len(),
            16
        );
        assert_ne!(pending, random_id());
        assert_ne!(client, client_id("demo_c_"));
    }
}
