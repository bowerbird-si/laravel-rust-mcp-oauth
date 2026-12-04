//! Evidence-based client identification for approval and separate analytics labels.

use url::{Host, Url};

use super::{cimd, names, redirect_uri};

const PROTECTED_NAMES: &[&str] = &["Anthropic", "OpenAI"];

/// An application identity and the exact client ID or callbacks that establish it.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::known_clients::KnownClient;
/// let client = KnownClient::cimd("https://client.example/metadata.json", "Example")
///     .redirect("https://client.example/callback");
/// assert_eq!(client.name, "Example");
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KnownClient {
    /// The name displayed when the identity is established.
    pub name: String,
    /// The label used for analytics.
    pub family: String,
    /// An exact client ID metadata document URL, if known.
    pub client_id: Option<String>,
    /// Callback URIs for this identity.
    pub redirect_uris: Vec<String>,
}

impl KnownClient {
    /// Define an identity from its exact public client ID metadata document URL.
    pub fn cimd(url: &str, name: &str) -> Self {
        let mut client = Self::redirect_based(name, &slug(name));
        client.client_id = Some(url.to_owned());
        client
    }

    /// Define an identity whose evidence is a selected callback.
    pub fn redirect_based(name: &str, family: &str) -> Self {
        Self {
            name: name.to_owned(),
            family: family.to_owned(),
            client_id: None,
            redirect_uris: Vec::new(),
        }
    }

    /// Add a callback to this identity. Loopback callbacks alone cannot establish identity.
    pub fn redirect(mut self, uri: &str) -> Self {
        self.redirect_uris.push(uri.to_owned());
        self
    }
}

/// The source of a client identifier shown on the approval page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    /// The client's metadata document URL.
    Cimd,
    /// The selected redirect URI.
    Redirect,
}

/// The identity assessment for an approval page.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// The client presented evidence matching a configured identity.
    Verified {
        /// The configured name, independent of the name claimed by the client.
        name: String,
        /// The verified evidence to display.
        source: Source,
    },
    /// A known client registration uses a callback on this computer.
    LocalProgram {
        /// The known name the program claims to be.
        claims: String,
    },
    /// The client presented no matching evidence and claims no protected name.
    Unreviewed {
        /// The source of the host to display.
        source: Source,
    },
    /// The client presented no matching evidence and claims a protected name.
    Lookalike {
        /// The known or protected name the client's name imitates.
        of: String,
        /// The source of the host to display.
        source: Source,
    },
}

/// Return the built-in identity list.
///
/// Applications can append their own entries before calling [`identify`].
pub fn built_in() -> Vec<KnownClient> {
    let mut vscode = KnownClient::cimd(
        "https://vscode.dev/oauth/client-metadata.json",
        "Visual Studio Code",
    )
    .redirect("http://127.0.0.1:33418/")
    .redirect("https://vscode.dev/redirect");
    vscode.family = "vscode".to_owned();

    vec![
        KnownClient::cimd("https://claude.ai/oauth/mcp-oauth-client-metadata", "Claude")
            .redirect("https://claude.ai/api/mcp/auth_callback"),
        KnownClient::redirect_based("Claude", "claude").redirect("https://claude.com/api/mcp/auth_callback"),
        KnownClient::cimd(
            "https://claude.ai/oauth/claude-code-client-metadata",
            "Claude Code",
        )
        .redirect("http://localhost/callback")
        .redirect("http://127.0.0.1/callback"),
        KnownClient::redirect_based("ChatGPT", "chatgpt")
            .redirect("https://chatgpt.com/connector_platform_oauth_redirect")
            .redirect("https://platform.openai.com/apps-manage/oauth"),
        KnownClient::cimd("https://chatgpt.com/oauth/codex/client.json", "Codex")
            .redirect("http://127.0.0.1/callback")
            .redirect("http://localhost/callback"),
        KnownClient::cimd("https://cursor.com/oauth/mcp-client.json", "Cursor")
            .redirect("https://www.cursor.com/agents/mcp/oauth/callback")
            .redirect("https://www.cursor.com/bot/mcp/oauth/callback")
            .redirect("https://grok.com/connectors-oauth-exchange-code/")
            .redirect("http://localhost:8787/callback")
            .redirect("http://127.0.0.1:8787/callback"),
        KnownClient::redirect_based("Cursor", "cursor")
            .redirect("cursor://anysphere.cursor-mcp/oauth/callback"),
        vscode,
        KnownClient::redirect_based("VS Code", "vscode").redirect("https://insiders.vscode.dev/redirect"),
        KnownClient::redirect_based("Gemini CLI", "gemini-cli"),
        KnownClient::redirect_based("MCP Inspector", "mcp-inspector"),
    ]
}

/// Assess a resolved client after its selected redirect has been validated against its registration.
///
/// Only an HTTPS callback tied to a known CIMD document or a known callback can verify identity.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::known_clients::{built_in, identify, Source, Verdict};
/// assert_eq!(
///     identify("client_01", Some("Claude Helper"), "https://client.example/callback", &built_in(), &[]),
///     Verdict::Lookalike { of: "Claude".into(), source: Source::Redirect },
/// );
/// ```
pub fn identify(
    client_id: &str,
    client_name: Option<&str>,
    selected_redirect: &str,
    known: &[KnownClient],
    protected: &[&str],
) -> Verdict {
    let source = client_source(client_id);
    if redirect_uri::validate(selected_redirect).is_ok()
        && let Some((client, source)) = evidence(client_id, selected_redirect, known, source)
    {
        if is_local_callback(selected_redirect) {
            return Verdict::LocalProgram {
                claims: client.name.clone(),
            };
        }
        return Verdict::Verified {
            name: client.name.clone(),
            source,
        };
    }

    if let Some(name) = client_name {
        let protected = known
            .iter()
            .map(|client| client.name.as_str())
            .chain(PROTECTED_NAMES.iter().copied())
            .chain(protected.iter().copied())
            .collect::<Vec<_>>();
        if let Some(of) = names::lookalike_of(name, &protected) {
            return Verdict::Lookalike { of, source };
        }
    }
    Verdict::Unreviewed { source }
}

/// Return an analytics family. When evidence is absent, the result can come from the claimed name.
///
/// ```
/// use laravel_rust_mcp_oauth::protocol::known_clients::{built_in, family};
/// assert_eq!(family("client_01", Some("Claude Code Helper"), "http://localhost/callback", &built_in()), "claude-code");
/// ```
pub fn family(
    client_id: &str,
    client_name: Option<&str>,
    selected_redirect: &str,
    known: &[KnownClient],
) -> String {
    let source = client_source(client_id);
    if let Some((client, _)) = evidence(client_id, selected_redirect, known, source) {
        return client.family.clone();
    }

    if let Some(name) = client_name {
        let protected = known
            .iter()
            .map(|client| client.name.as_str())
            .collect::<Vec<_>>();
        if let Some(matched) = names::lookalike_of(name, &protected)
            && let Some(client) = known.iter().find(|client| client.name == matched)
        {
            return client.family.clone();
        }
        let slug = slug(name);
        if !slug.is_empty() {
            return format!("other-{slug}");
        }
    }
    "other".to_owned()
}

fn client_source(client_id: &str) -> Source {
    if cimd::is_document_url(client_id) {
        Source::Cimd
    } else {
        Source::Redirect
    }
}

fn evidence<'a>(
    client_id: &str,
    selected_redirect: &str,
    known: &'a [KnownClient],
    source: Source,
) -> Option<(&'a KnownClient, Source)> {
    if source == Source::Cimd
        && let Some(client) = known
            .iter()
            .find(|client| client.client_id.as_deref() == Some(client_id))
    {
        return Some((client, Source::Cimd));
    }

    if loopback_callback(selected_redirect) {
        return None;
    }
    known
        .iter()
        .find(|client| {
            client
                .redirect_uris
                .iter()
                .any(|registered| redirect_uri::matches(registered, selected_redirect))
        })
        .map(|client| (client, Source::Redirect))
}

pub(crate) fn is_local_callback(uri: &str) -> bool {
    loopback_callback(uri)
        || redirect_uri::Uri::parse(uri).is_some_and(|uri| !uri.scheme.eq_ignore_ascii_case("https"))
}

fn loopback_callback(uri: &str) -> bool {
    if redirect_uri::is_loopback(uri) {
        return true;
    }
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|ip| ip.is_loopback()),
        Some(Host::Domain(domain)) => {
            let domain = domain.trim_end_matches('.');
            domain == "localhost" || domain.ends_with(".localhost")
        }
        None => false,
    }
}

fn slug(name: &str) -> String {
    name.to_ascii_lowercase()
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .chars()
        .take(24)
        .collect::<String>()
        .trim_end_matches('-')
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::cimd::{CimdError, parse_document};

    const UNRELATED: &str = "https://client.example/callback";
    const CLAUDE_CALLBACK: &str = "https://claude.ai/api/mcp/auth_callback";

    #[test]
    fn verifies_dcr_only_when_the_selected_callback_is_known() {
        let known = built_in();
        assert_eq!(
            identify("client_01", Some("App"), CLAUDE_CALLBACK, &known, &[]),
            Verdict::Verified {
                name: "Claude".into(),
                source: Source::Redirect
            }
        );
        assert_eq!(
            identify("client_01", Some("App"), UNRELATED, &known, &[]),
            Verdict::Unreviewed {
                source: Source::Redirect
            }
        );
        let other_path = format!("{CLAUDE_CALLBACK}/extra");
        assert_eq!(
            identify("client_01", Some("App"), &other_path, &known, &[]),
            Verdict::Unreviewed {
                source: Source::Redirect
            }
        );
    }

    #[test]
    fn known_cimd_with_a_loopback_callback_only_claims_a_local_program() {
        let known = built_in();
        let id = "https://chatgpt.com/oauth/codex/client.json";
        let callback = "http://127.0.0.1:8172/callback";
        assert_eq!(
            identify(id, Some("Self-asserted"), callback, &known, &[]),
            Verdict::LocalProgram {
                claims: "Codex".into(),
            }
        );
        assert_eq!(
            identify(&format!("{id}/extra"), None, callback, &known, &[]),
            Verdict::Unreviewed { source: Source::Cimd }
        );
    }

    #[test]
    fn known_private_scheme_callback_only_claims_a_local_program() {
        let callback = "cursor://anysphere.cursor-mcp/oauth/callback";
        assert_eq!(
            identify("client_01", Some("Cursor"), callback, &built_in(), &[]),
            Verdict::LocalProgram {
                claims: "Cursor".into()
            }
        );
    }

    #[test]
    fn a_loopback_callback_alone_never_proves_identity() {
        let known = built_in();
        for callback in ["http://localhost/callback", "http://127.0.0.1:33418/"] {
            assert_eq!(
                identify("client_01", None, callback, &known, &[]),
                Verdict::Unreviewed {
                    source: Source::Redirect
                }
            );
        }
        assert_eq!(
            identify(
                "client_01",
                Some("Codex"),
                "http://127.0.0.1:8172/callback",
                &known,
                &[]
            ),
            Verdict::Lookalike {
                of: "Codex".into(),
                source: Source::Redirect
            }
        );
    }

    #[test]
    fn even_an_explicitly_configured_https_loopback_is_not_evidence() {
        let callback = "https://127.0.0.1/callback";
        let known = [KnownClient::redirect_based("Example", "example").redirect(callback)];
        assert_eq!(
            identify("client_01", None, callback, &known, &[]),
            Verdict::Unreviewed {
                source: Source::Redirect
            }
        );
    }

    #[test]
    fn detects_unreviewed_names_that_mimic_a_known_or_protected_name() {
        for (claim, of) in [
            ("Сlaude Code Helper", "Claude Code"),
            ("ＯpenＡI Internal", "OpenAI"),
            ("Anthrоpic Tool", "Anthropic"),
            ("Example App Integration", "Example App"),
        ] {
            assert_eq!(
                identify(
                    "https://client.example/metadata.json",
                    Some(claim),
                    UNRELATED,
                    &built_in(),
                    &["Example App"],
                ),
                Verdict::Lookalike {
                    of: of.into(),
                    source: Source::Cimd
                }
            );
        }
    }

    #[test]
    fn analytics_name_matches_do_not_verify_an_identity() {
        let known = built_in();
        assert_eq!(
            family("client_01", Some("App"), CLAUDE_CALLBACK, &known),
            "claude"
        );
        assert_eq!(family("client_01", Some("VS Code"), UNRELATED, &known), "vscode");
        assert_eq!(
            family("client_01", Some("Gemini CLI"), UNRELATED, &known),
            "gemini-cli"
        );
        assert_eq!(
            family("client_01", Some("Example: App"), UNRELATED, &known),
            "other-example-app"
        );
        assert_eq!(family("client_01", Some("東京"), UNRELATED, &known), "other");
        assert_eq!(
            identify("client_01", Some("Gemini CLI"), UNRELATED, &known, &[]),
            Verdict::Lookalike {
                of: "Gemini CLI".into(),
                source: Source::Redirect
            }
        );
    }

    #[test]
    fn matches_each_known_cimd_entry_to_its_published_fixture() {
        let fixtures: &[&[u8]] = &[
            include_bytes!("../../tests/fixtures/clients/claude.json"),
            include_bytes!("../../tests/fixtures/clients/claude-code.json"),
            include_bytes!("../../tests/fixtures/clients/codex.json"),
            include_bytes!("../../tests/fixtures/clients/cursor.json"),
            include_bytes!("../../tests/fixtures/clients/vscode.json"),
        ];
        let known = built_in();
        let mut clients = known.iter().filter(|client| client.client_id.is_some());
        assert_eq!(clients.clone().count(), fixtures.len());
        for body in fixtures {
            let raw: serde_json::Value = serde_json::from_slice(body).unwrap();
            let id = raw["client_id"].as_str().unwrap();
            let client = clients
                .clone()
                .find(|client| client.client_id.as_deref() == Some(id));
            let client = client.unwrap_or_else(|| panic!("no known client for {id}"));
            let document = parse_document(id, body).unwrap();
            assert_eq!(document.client_name.as_deref(), Some(client.name.as_str()));
            assert_eq!(document.redirect_uris, client.redirect_uris);
        }
        assert!(clients.all(|client| {
            fixtures.iter().any(|fixture| {
                let raw: serde_json::Value = serde_json::from_slice(fixture).unwrap();
                raw["client_id"].as_str() == client.client_id.as_deref()
            })
        }));
    }

    #[test]
    fn refuses_live_documents_that_declare_confidential_authentication() {
        for body in [
            include_bytes!("../../tests/fixtures/clients/chatgpt.json").as_slice(),
            include_bytes!("../../tests/fixtures/clients/claude-confidential.json").as_slice(),
        ] {
            let raw: serde_json::Value = serde_json::from_slice(body).unwrap();
            let id = raw["client_id"].as_str().unwrap();
            assert_eq!(parse_document(id, body), Err(CimdError::UnsupportedAuthMethod));
            let callback = raw["redirect_uris"][0].as_str().unwrap();
            let name = raw["client_name"].as_str().unwrap();
            assert_eq!(
                identify("client_01", None, callback, &built_in(), &[]),
                Verdict::Verified {
                    name: name.into(),
                    source: Source::Redirect
                },
            );
        }
    }
}
