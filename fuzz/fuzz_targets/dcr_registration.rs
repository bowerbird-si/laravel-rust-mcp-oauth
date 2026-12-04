#![no_main]

use laravel_rust_mcp_oauth::protocol::{dcr::parse_registration, redirect_uri::validate};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(registration) = parse_registration(data) else {
        return;
    };
    assert!(
        (1..=10).contains(&registration.redirect_uris.len()),
        "redirect URI count out of bounds"
    );
    for uri in &registration.redirect_uris {
        assert!(validate(uri).is_ok(), "accepted an invalid redirect URI");
    }
    for grant in &registration.grant_types {
        assert!(matches!(grant.as_str(), "authorization_code" | "refresh_token"));
    }
    for response in &registration.response_types {
        assert_eq!(response, "code");
    }
    if let Some(name) = &registration.client_name {
        assert!(!name.is_empty() && name.chars().count() <= 120);
        assert!(!name.chars().any(char::is_control));
    }
    let response = registration.response("client_01", 42);
    assert_eq!(response["token_endpoint_auth_method"], "none");
});
