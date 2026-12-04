//! Proof Key for Code Exchange using S256 (RFC 7636).

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const CHALLENGE_LEN: usize = 43;

/// Whether the verifier has 43 to 128 characters from the unreserved URI alphabet.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::pkce::verifier_is_valid;
/// assert!(verifier_is_valid(&"A".repeat(43)));
/// ```
pub fn verifier_is_valid(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

/// Whether the challenge has exactly 43 unpadded base64url characters.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::pkce::challenge_is_valid;
/// assert!(challenge_is_valid("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
/// ```
pub fn challenge_is_valid(challenge: &str) -> bool {
    challenge.len() == CHALLENGE_LEN
        && challenge
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Verify S256 with a constant-time comparison after validating both inputs.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::pkce::verify;
/// assert!(verify(
///     "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
///     "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
/// ));
/// ```
pub fn verify(verifier: &str, challenge: &str) -> bool {
    if !verifier_is_valid(verifier) || !challenge_is_valid(challenge) {
        return false;
    }

    let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier));
    bool::from(expected.as_bytes().ct_eq(challenge.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    #[test]
    fn verifies_the_rfc_7636_example() {
        assert!(verify(VERIFIER, CHALLENGE));
        assert!(!verify(CHALLENGE, CHALLENGE));
        assert!(!verify(VERIFIER, VERIFIER));
    }

    #[test]
    fn checks_the_verifier_length_and_alphabet() {
        for length in [0, 42, 129] {
            assert!(!verifier_is_valid(&"a".repeat(length)));
        }
        for length in [43, 128] {
            assert!(verifier_is_valid(&"~".repeat(length)));
        }
        for invalid in [' ', '\n', '\0', 'é', '+', '/', '=', '%'] {
            let verifier = format!("{}{invalid}", "a".repeat(42));
            assert!(!verifier_is_valid(&verifier));
            assert!(!verify(
                &verifier,
                &URL_SAFE_NO_PAD.encode(Sha256::digest(&verifier))
            ));
        }
    }

    #[test]
    fn checks_the_challenge_length_and_alphabet() {
        for length in [0, 42, 44] {
            assert!(!challenge_is_valid(&"a".repeat(length)));
        }
        for invalid in ['.', '~', '+', '/', '=', ' ', '\n', '\0', 'é'] {
            let challenge = format!("{}{invalid}", &CHALLENGE[..42]);
            assert!(!challenge_is_valid(&challenge));
            assert!(!verify(VERIFIER, &challenge));
        }
    }

    proptest! {
        #[test]
        fn round_trips_unreserved_verifiers_and_refuses_a_changed_challenge(
            verifier in "[A-Za-z0-9._~\\-]{43,128}",
        ) {
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(&verifier));
            prop_assert!(verifier_is_valid(&verifier));
            prop_assert!(challenge_is_valid(&challenge));
            prop_assert!(verify(&verifier, &challenge));

            let replacement = if challenge.starts_with('A') { "B" } else { "A" };
            let modified = format!("{replacement}{}", &challenge[1..]);
            prop_assert!(!verify(&verifier, &modified));
        }
    }
}
