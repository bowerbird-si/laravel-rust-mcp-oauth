#![no_main]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use laravel_rust_mcp_oauth::protocol::{
    pkce::{challenge_is_valid, verifier_is_valid, verify},
    secret::{MAX_TOKEN_LEN, fits, kind_of},
};
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

fuzz_target!(|text: &str| {
    let mut lines = text.split('\n');
    let verifier = lines.next().unwrap_or_default();
    let challenge = lines.next().unwrap_or_default();
    let prefix = lines.next().unwrap_or_default();
    let token = lines.next().unwrap_or(verifier);

    if verify(verifier, challenge) {
        assert!(verifier_is_valid(verifier), "verified an invalid verifier");
        assert!(challenge_is_valid(challenge), "verified an invalid challenge");
    }
    if verifier_is_valid(verifier) {
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier));
        assert!(challenge_is_valid(&expected));
        assert!(verify(verifier, &expected), "a correct pair does not verify");
        if expected != challenge {
            assert!(!verify(verifier, challenge), "a wrong challenge verified");
        }
    }

    assert_eq!(fits(token), !token.is_empty() && token.len() <= MAX_TOKEN_LEN);
    if kind_of(prefix, token).is_some() {
        assert!(fits(token), "classified a token that does not fit");
        assert!(token.len() > prefix.len(), "classified a token with no payload");
        assert!(token.starts_with(prefix), "classified a token without the prefix");
    }
});
