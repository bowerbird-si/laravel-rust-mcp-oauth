#![no_main]

use laravel_rust_mcp_oauth::protocol::redirect_uri::{host_for_display, is_loopback, matches, validate};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let (registered, requested) = text.split_once('\n').unwrap_or((text, text));

    if matches(registered, requested) {
        assert!(validate(registered).is_ok(), "matched an invalid registered URI");
        assert!(validate(requested).is_ok(), "matched an invalid requested URI");
        assert!(matches(requested, registered), "matching is not symmetric");
    }

    for uri in [registered, requested] {
        if validate(uri).is_ok() {
            assert!(matches(uri, uri), "a valid URI does not match itself");
            assert!(host_for_display(uri).is_some(), "a valid URI has no display host");
        } else {
            assert!(!is_loopback(uri), "an invalid URI is loopback");
            assert!(host_for_display(uri).is_none(), "an invalid URI has a display host");
            assert!(!matches(uri, uri), "an invalid URI matches itself");
        }
    }
});
