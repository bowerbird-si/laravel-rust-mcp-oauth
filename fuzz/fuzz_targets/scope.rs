#![no_main]

use std::collections::HashSet;

use laravel_rust_mcp_oauth::protocol::scope::{granted, join, narrow, parse};
use libfuzzer_sys::fuzz_target;

fn words(line: &str) -> Vec<String> {
    line.split(' ')
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

fn assert_unique(scopes: &[String]) {
    let unique: HashSet<_> = scopes.iter().collect();
    assert_eq!(unique.len(), scopes.len(), "duplicate scope in {scopes:?}");
}

fuzz_target!(|text: &str| {
    let mut lines = text.split('\n');
    let requested = lines.next().unwrap_or_default();
    let configured = words(lines.next().unwrap_or_default());
    let previous = words(lines.next().unwrap_or_default());

    if let Ok(parsed) = parse(requested) {
        assert!(!parsed.is_empty());
        assert_unique(&parsed);
        for scope in &parsed {
            assert!(!scope.is_empty() && !scope.contains([' ', '"', '\\']));
            assert!(scope.bytes().all(|byte| (0x21..=0x7e).contains(&byte)));
        }
        assert_eq!(parse(&join(&parsed)).as_deref(), Ok(parsed.as_slice()));
    }

    for request in [Some(requested), None] {
        let chosen = granted(request, &configured);
        let known = request.and_then(|scopes| parse(scopes).ok()).unwrap_or_default();
        for scope in &chosen {
            let allowed = configured.contains(scope)
                || (scope == "offline_access"
                    && (request.is_none_or(str::is_empty) || known.contains(scope)));
            assert!(allowed, "granted unconfigured scope {scope:?}");
        }
        if configured.is_empty() {
            assert!(chosen.iter().all(|scope| scope == "offline_access"));
        } else if configured.iter().any(|scope| scope != "offline_access") {
            assert!(!chosen.is_empty(), "granted nothing despite a default");
        }
        let configured_unique: HashSet<_> = configured.iter().collect();
        if configured_unique.len() == configured.len() {
            assert_unique(&chosen);
        }

        if let Ok(narrowed) = narrow(request, &previous) {
            match request {
                None => assert_eq!(narrowed, previous),
                Some(_) => {
                    assert_unique(&narrowed);
                    for scope in &narrowed {
                        assert!(previous.contains(scope), "narrowed to an ungranted scope");
                    }
                }
            }
        }
    }
});
