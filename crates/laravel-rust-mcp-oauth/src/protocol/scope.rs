//! Scope parsing and selection (RFC 6749).

use std::collections::HashSet;

use thiserror::Error;

pub(crate) const OFFLINE_ACCESS: &str = "offline_access";

/// Why a scope request cannot be used.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ScopeError {
    /// The scope list does not follow the OAuth scope grammar.
    #[error("the scope list is malformed")]
    InvalidSyntax,
    /// The refresh request asks for a scope outside the original grant.
    #[error("the requested scope was not granted")]
    NotGranted,
}

/// Parse a space-delimited scope list, preserving the first occurrence of each scope.
///
/// An empty string, repeated spaces, and leading or trailing spaces violate the
/// grammar. Represent an omitted scope with `None` at the call site.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::scope::parse;
/// assert_eq!(parse("read write read").unwrap(), ["read", "write"]);
/// ```
pub fn parse(scopes: &str) -> Result<Vec<String>, ScopeError> {
    let mut seen = HashSet::new();
    let mut parsed = Vec::new();
    for scope in scopes.split(' ') {
        if !valid_token(scope) {
            return Err(ScopeError::InvalidSyntax);
        }

        if seen.insert(scope) {
            parsed.push(scope.to_owned());
        }
    }

    Ok(parsed)
}

pub(crate) fn valid_token(scope: &str) -> bool {
    !scope.is_empty()
        && scope
            .bytes()
            .all(|byte| matches!(byte, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
}

/// Select known scopes in request order, with the first configured scope as the default.
///
/// An omitted or empty request selects the default and `offline_access`.
/// A list containing no known scopes selects the first configured scope other than `offline_access`.
/// Call [`parse`] on nonempty input first to reject malformed lists.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::scope::granted;
/// assert_eq!(
///     granted(Some("unknown write offline_access"), &["read".into(), "write".into()]),
///     ["write", "offline_access"],
/// );
/// ```
pub fn granted(requested: Option<&str>, configured: &[String]) -> Vec<String> {
    let Some(requested) = requested.filter(|scopes| !scopes.is_empty()) else {
        return configured
            .first()
            .filter(|scope| scope.as_str() != OFFLINE_ACCESS)
            .cloned()
            .into_iter()
            .chain(std::iter::once(OFFLINE_ACCESS.to_owned()))
            .collect();
    };

    let mut scopes = parse(requested).unwrap_or_default();
    scopes.retain(|scope| scope == OFFLINE_ACCESS || configured.contains(scope));
    if scopes.is_empty() {
        scopes.extend(
            configured
                .iter()
                .find(|scope| scope.as_str() != OFFLINE_ACCESS)
                .cloned(),
        );
    }

    scopes
}

pub(crate) fn same_set(left: &[String], right: &[String]) -> bool {
    left.iter().collect::<HashSet<_>>() == right.iter().collect::<HashSet<_>>()
}

/// Keep the grant's scopes when absent, or select a subset for a refresh request.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::scope::narrow;
/// assert_eq!(narrow(Some("read"), &["read".into(), "write".into()]).unwrap(), ["read"]);
/// ```
pub fn narrow(requested: Option<&str>, granted: &[String]) -> Result<Vec<String>, ScopeError> {
    let Some(requested) = requested else {
        return Ok(granted.to_vec());
    };

    let scopes = parse(requested)?;
    if scopes.iter().any(|scope| !granted.contains(scope)) {
        return Err(ScopeError::NotGranted);
    }

    Ok(scopes)
}

/// Serialize a list of validated scope tokens in the supplied order.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::scope::join;
/// assert_eq!(join(&["read".into(), "write".into()]), "read write");
/// ```
pub fn join(scopes: &[String]) -> String {
    scopes.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn keeps_scope_order_and_case_while_removing_duplicates() {
        assert_eq!(
            parse("read offline_access read Read write offline_access").unwrap(),
            ["read", "offline_access", "Read", "write"],
        );
        assert_eq!(
            parse("! #[ ]~ mcp:write").unwrap(),
            ["!", "#[", "]~", "mcp:write"]
        );
    }

    #[test]
    fn refuses_illegal_characters_and_noncanonical_separators() {
        for invalid in [
            "",
            " ",
            "read  write",
            " read",
            "read ",
            "read\twrite",
            "read\nwrite",
            "read\rwrite",
            "read\0",
            "read\u{7f}",
            "é",
            "r\"ead",
            "r\\ead",
        ] {
            assert_eq!(parse(invalid), Err(ScopeError::InvalidSyntax), "{invalid:?}");
        }
    }

    #[test]
    fn falls_back_to_the_default_scope_when_no_known_scope_is_requested() {
        let configured = ["read".into(), "write".into()];
        for request in [Some("unknown"), Some("Read"), Some("write bad\tlist")] {
            assert_eq!(granted(request, &configured), ["read"]);
        }
    }

    #[test]
    fn omitted_and_empty_requests_grant_offline_access_with_the_default() {
        let configured = ["read".into(), "write".into()];
        for request in [None, Some("")] {
            assert_eq!(granted(request, &configured), ["read", OFFLINE_ACCESS]);
            assert_eq!(granted(request, &[OFFLINE_ACCESS.into()]), [OFFLINE_ACCESS]);
        }
        assert_eq!(
            granted(Some("unknown"), &[OFFLINE_ACCESS.into(), "read".into()]),
            ["read"]
        );
    }

    #[test]
    fn selects_only_requested_known_scopes_and_offline_access() {
        let configured = ["read".into(), "write".into()];
        assert_eq!(
            granted(Some("unknown write offline_access write read"), &configured),
            ["write", "offline_access", "read"],
        );
        assert_eq!(granted(Some("offline_access"), &configured), ["offline_access"]);
        assert_eq!(granted(Some("offline_access"), &[]), ["offline_access"]);
    }

    #[test]
    fn narrows_refresh_scopes_without_adding_permissions() {
        let original = ["read".into(), "write".into()];
        assert_eq!(narrow(None, &original).unwrap(), original);
        assert_eq!(narrow(Some("write write"), &original).unwrap(), ["write"]);
        assert_eq!(narrow(Some("write read"), &original).unwrap(), ["write", "read"]);
        assert_eq!(
            narrow(Some("read offline_access"), &original),
            Err(ScopeError::NotGranted)
        );
        assert_eq!(narrow(Some("Read"), &original), Err(ScopeError::NotGranted));
        assert_eq!(narrow(Some(""), &original), Err(ScopeError::InvalidSyntax));
        assert_eq!(
            narrow(Some("read\twrite"), &original),
            Err(ScopeError::InvalidSyntax)
        );
    }

    proptest! {
        #[test]
        fn round_trips_rfc_scope_tokens_in_first_occurrence_order(
            tokens in prop::collection::vec("[!#-\\[\\]-~]{1,12}", 1..25),
        ) {
            let scopes = parse(&join(&tokens)).unwrap();
            let first_occurrences: Vec<_> = tokens.iter().enumerate()
                .filter(|(index, scope)| !tokens[..*index].contains(scope))
                .map(|(_, scope)| scope.clone())
                .collect();

            prop_assert_eq!(&scopes, &first_occurrences);
            prop_assert_eq!(parse(&join(&scopes)).unwrap(), scopes);
        }

        #[test]
        fn rejects_a_refresh_scope_outside_the_grant(
            tokens in prop::collection::vec("[a-z]{1,12}", 0..25),
            extra in "[A-Z]{1,12}",
        ) {
            let mut requested = tokens.clone();
            requested.push(extra);
            prop_assert_eq!(
                narrow(Some(&join(&requested)), &tokens),
                Err(ScopeError::NotGranted),
            );
        }
    }
}
