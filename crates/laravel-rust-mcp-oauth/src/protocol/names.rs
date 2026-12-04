//! Clean client names for display and detect names that imitate protected brands.

use unicode_normalization::UnicodeNormalization;

/// Remove controls and formatting, collapse whitespace and keep at most 120 characters.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::names::clean;
/// assert_eq!(clean("  Example\u{200d}   App  "), "Example App");
/// ```
pub fn clean(name: &str) -> String {
    name.chars()
        .filter(|&ch| !is_format(ch) && (!ch.is_control() || ch.is_whitespace()))
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(120)
        .collect::<String>()
        .trim_end()
        .to_owned()
}

fn is_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00ad}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061c}'
            | '\u{06dd}'
            | '\u{070f}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08e2}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

/// Normalize compatibility forms, lowercase and fold common Latin, Cyrillic and Greek look-alikes.
///
/// This is a warning heuristic for brand names, suitable for neither authentication nor identifiers.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::names::fold;
/// assert_eq!(fold("Ｃhat-G\u{200d}PT"), "chatgpt");
/// ```
pub fn fold(name: &str) -> String {
    name.chars()
        .filter(|&ch| !is_format(ch))
        .nfkc()
        .map(|ch| match ch {
            'Ν' => 'n',
            'Ӏ' => 'i',
            'ӏ' => 'l',
            _ => ch,
        })
        .flat_map(char::to_lowercase)
        .map(|ch| match ch {
            'а' | 'α' => 'a',
            'в' | 'β' => 'b',
            'с' | 'ϲ' | 'ς' | 'σ' => 'c',
            'ԁ' => 'd',
            'е' | 'ε' => 'e',
            'һ' | 'н' | 'η' => 'h',
            'i' | 'l' | '1' | 'і' | 'ι' => 'l',
            'ј' => 'j',
            'к' | 'κ' => 'k',
            'м' | 'μ' => 'm',
            'ν' => 'v',
            '0' | 'о' | 'ο' => 'o',
            'р' | 'ρ' => 'p',
            'ѕ' => 's',
            'т' | 'τ' => 't',
            'х' | 'χ' => 'x',
            'у' | 'υ' => 'y',
            'ζ' => 'z',
            _ => ch,
        })
        .filter(|ch| ch.is_alphanumeric())
        .collect()
}

/// Return the longest protected name whose nonempty fold appears in the supplied name.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::names::lookalike_of;
/// assert_eq!(lookalike_of("Сlaude Code Helper", &["Claude", "Claude Code"]), Some("Claude Code".into()));
/// ```
pub fn lookalike_of(name: &str, protected: &[&str]) -> Option<String> {
    let candidate = fold(name);
    protected
        .iter()
        .map(|&name| (name, fold(name)))
        .filter(|(_, folded)| !folded.is_empty() && candidate.contains(folded))
        .max_by_key(|(_, folded)| folded.chars().count())
        .map(|(name, _)| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn removes_controls_and_formatting_and_collapses_whitespace() {
        assert_eq!(
            clean(" \n\tPro\u{200d}ject\u{202e}\0\u{008f}\u{202f}  Hub "),
            "Project Hub"
        );
        assert_eq!(clean("\u{00ad}\u{feff} \u{1bca1}\u{e0020}"), "");
    }

    #[test]
    fn truncates_multibyte_names_at_a_character_boundary() {
        let input = "界".repeat(121);
        assert_eq!(clean(&input), "界".repeat(120));
        assert_eq!(clean(&format!("{} X", "界".repeat(119))), "界".repeat(119));
    }

    #[test]
    fn recognizes_imitation_in_different_scripts_and_forms() {
        for (name, expected) in [
            ("Сlaude", "Claude"),
            ("Cӏaude", "Claude"),
            ("Ｃｌａｕｄｅ", "Claude"),
            ("C\u{200d}laude", "Claude"),
            ("Claude Helper", "Claude"),
            ("Claude.Code—Helper", "Claude Code"),
            ("ChatGPT", "ChatGPT"),
            ("СΗΑΤ-GΡΤ", "ChatGPT"),
        ] {
            assert_eq!(
                lookalike_of(name, &["Claude", "Claude Code", "ChatGPT"]).as_deref(),
                Some(expected),
                "{name}"
            );
        }
    }

    #[test]
    fn folds_latin_lookalikes_and_digits_without_matching_unrelated_names() {
        let protected = &["Claude", "OpenAI"];
        for (name, canonical) in [
            ("CIaude", "Claude"),
            ("C1aude", "Claude"),
            ("0penAI", "OpenAI"),
            ("openai", "OpenAI"),
        ] {
            assert_eq!(lookalike_of(name, protected).as_deref(), Some(canonical));
        }
        for name in ["C1oud", "C1aud", "0penAPI", "Open Tools 10"] {
            assert_eq!(lookalike_of(name, protected), None, "{name}");
        }
    }

    #[test]
    fn ignores_empty_protected_names_and_unrelated_names() {
        for name in ["Cloud Utility", "Claud", "Chat Bridge", "東京", "—"] {
            assert_eq!(lookalike_of(name, &["Claude", "ChatGPT", "", " … "]), None);
        }
    }

    proptest! {
        #[test]
        fn clean_is_idempotent_and_bounded(name in any::<String>()) {
            let cleaned = clean(&name);
            prop_assert!(cleaned.chars().count() <= 120);
            prop_assert!(cleaned.chars().all(|ch| !ch.is_control() && !is_format(ch)));
            prop_assert_eq!(clean(&cleaned), cleaned);
        }
    }
}
