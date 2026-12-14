#![no_main]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use laravel_rust_mcp_oauth::guard::parse_personal_access_authorization;
use laravel_rust_mcp_oauth::protocol::{
    pkce::{challenge_is_valid, verifier_is_valid, verify},
    secret::{MAX_TOKEN_LEN, fits, kind_of},
};
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

fuzz_target!(|data: &[u8]| {
    if let Some(bearer) = parse_personal_access_authorization(data) {
        assert!(data[..7].eq_ignore_ascii_case(b"Bearer "));
        assert_eq!(&data[7..], bearer.as_bytes());
    }

    let mut field = b"bEaReR ".to_vec();
    field.extend_from_slice(data);
    let (token, padding) = data
        .iter()
        .position(|&byte| byte == b'=')
        .map_or((data, &[][..]), |start| data.split_at(start));
    let valid = data.len() <= MAX_TOKEN_LEN
        && !token.is_empty()
        && token.iter().all(|byte| {
            matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
        && padding.iter().all(|&byte| byte == b'=');
    assert_eq!(parse_personal_access_authorization(&field).is_some(), valid);

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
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
