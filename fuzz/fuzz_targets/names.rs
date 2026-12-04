#![no_main]

use laravel_rust_mcp_oauth::protocol::names::{clean, fold, lookalike_of};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let mut lines = text.split('\n');
    let name = lines.next().unwrap_or_default();
    let protected: Vec<&str> = lines.collect();

    let cleaned = clean(name);
    assert!(cleaned.chars().count() <= 120, "clean output is too long");
    assert!(
        !cleaned.chars().any(char::is_control),
        "clean output has a control character"
    );
    assert_eq!(cleaned.trim(), cleaned, "clean output has outer whitespace");
    assert_eq!(clean(&cleaned), cleaned, "clean is not idempotent");

    let folded = fold(name);
    assert_eq!(fold(&folded), folded, "fold is not idempotent");
    assert!(folded.chars().all(char::is_alphanumeric));

    if let Some(found) = lookalike_of(name, &protected) {
        assert!(
            protected.contains(&found.as_str()),
            "lookalike is not a protected name"
        );
        let fold_found = fold(&found);
        assert!(!fold_found.is_empty() && folded.contains(&fold_found));
        for &other in &protected {
            if lookalike_of(name, &[other]).is_some() {
                assert!(
                    fold(other).chars().count() <= fold_found.chars().count(),
                    "not the longest match"
                );
            }
        }
    }
});
