#![no_main]

use laravel_rust_mcp_oauth::protocol::{
    cimd::{MAX_DOCUMENT_BYTES, is_document_url, parse_document},
    redirect_uri::validate,
};
use libfuzzer_sys::fuzz_target;

const DEFAULT_URL: &str = "https://client.example/metadata.json";

fuzz_target!(|data: &[u8]| {
    let (first, document) = match data.iter().position(|&byte| byte == b'\n') {
        Some(end) => (&data[..end], &data[end + 1..]),
        None => (&[][..], data),
    };
    let Ok(first) = std::str::from_utf8(first) else {
        return;
    };
    let url = if first.is_empty() { DEFAULT_URL } else { first };

    let Ok(parsed) = parse_document(url, document) else {
        return;
    };
    assert!(is_document_url(url), "accepted a document from a bad URL");
    assert!(document.len() <= MAX_DOCUMENT_BYTES, "accepted an oversized document");
    assert_eq!(parsed.client_id, url, "client_id differs from the document URL");
    assert!(
        (1..=20).contains(&parsed.redirect_uris.len()),
        "redirect URI count out of bounds"
    );
    for uri in &parsed.redirect_uris {
        assert!(validate(uri).is_ok(), "accepted an invalid redirect URI");
    }
    if let Some(name) = &parsed.client_name {
        assert!(!name.is_empty() && name.chars().count() <= 120);
        assert!(!name.chars().any(char::is_control));
    }
    for link in [&parsed.client_uri, &parsed.logo_uri].into_iter().flatten() {
        assert!(link.to_ascii_lowercase().starts_with("https://"));
    }
});
