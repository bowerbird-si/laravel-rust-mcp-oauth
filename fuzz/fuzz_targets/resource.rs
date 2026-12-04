#![no_main]

use laravel_rust_mcp_oauth::protocol::resource::check;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let (sent, configured) = text.split_once('\n').unwrap_or((text, "https://app.example/mcp"));

    assert!(
        check(None, configured).is_ok(),
        "an omitted resource must be accepted"
    );
    let result = check(Some(sent), configured);
    assert_eq!(
        result,
        check(Some(configured), sent),
        "resource matching is not symmetric"
    );
    if result.is_ok() {
        for uri in [sent, configured] {
            assert!(
                check(Some(uri), uri).is_ok(),
                "an accepted resource does not match itself"
            );
            assert!(
                check(Some(&format!("{uri}#")), uri).is_err(),
                "a fragment was accepted"
            );
        }
    }
});
