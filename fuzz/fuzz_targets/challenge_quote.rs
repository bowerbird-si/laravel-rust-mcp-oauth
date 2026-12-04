#![no_main]

use laravel_rust_mcp_oauth::protocol::challenge::{insufficient_scope, quote, unauthorized};
use libfuzzer_sys::fuzz_target;

fn unquote(quoted: &str) -> Option<String> {
    let inner = quoted.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => out.push(chars.next()?),
            '"' => return None,
            other => out.push(other),
        }
    }
    Some(out)
}

fn assert_clean(header: &str) {
    assert!(!header.chars().any(char::is_control), "raw control character in {header:?}");
}

fuzz_target!(|text: &str| {
    let mut lines = text.split('\n');
    let value = lines.next().unwrap_or_default();
    let error = lines.next().unwrap_or_default();
    let description = lines.next().unwrap_or_default();
    let scopes: Vec<String> = lines.next().unwrap_or_default().split(' ').map(str::to_owned).collect();

    match quote(value) {
        Ok(quoted) => {
            assert_clean(&quoted);
            assert_eq!(unquote(&quoted).as_deref(), Some(value), "quoting does not round-trip");
        }
        Err(_) => assert!(value.chars().any(char::is_control), "refused a clean value"),
    }

    for header in [
        unauthorized(value, &scopes, None),
        unauthorized(value, &scopes, Some((error, description))),
        insufficient_scope(value, &scopes),
    ]
    .into_iter()
    .flatten()
    {
        assert_clean(&header);
    }
});
