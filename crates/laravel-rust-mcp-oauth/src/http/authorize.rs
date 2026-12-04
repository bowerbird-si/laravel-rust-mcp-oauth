use std::{collections::BTreeMap, sync::Arc};

use laravel::{auth::Auth, routing::Params, session};
use serde::{Deserialize, Serialize};
use url::form_urlencoded::Serializer;

use crate::{
    clients::valid_client_id,
    hooks::Hooks,
    protocol::{
        known_clients::{self, Verdict},
        pkce, redirect_uri, resource, scope,
        secret::{self, TokenKind},
    },
    store::{Approval, Authorization, Client, Pending},
};

use super::*;

const MAX_STATE_BYTES: usize = 1024;

#[derive(Deserialize)]
pub(super) struct PendingPath {
    pending: String,
}

type DisplayAccount<U> = Arc<dyn Fn(&U) -> UserDisplay + Send + Sync>;

pub(crate) struct PageSettings<U> {
    pub(crate) display_account: Option<DisplayAccount<U>>,
    pub(crate) protected_names: Vec<String>,
    pub(crate) scope_labels: BTreeMap<String, String>,
}

impl<U> Clone for PageSettings<U> {
    fn clone(&self) -> Self {
        Self {
            display_account: self.display_account.clone(),
            protected_names: self.protected_names.clone(),
            scope_labels: self.scope_labels.clone(),
        }
    }
}

/// Data available to the namespaced approval view and to application overrides.
#[derive(Serialize)]
pub struct ApprovalView {
    /// This application's name (`APP_NAME`), the service being connected to.
    pub service_name: String,
    /// Display name, evidence and warnings for the selected client and callback.
    pub app: AppDisplay,
    /// The signed-in account, if any.
    pub user: Option<UserDisplay>,
    /// Whether the account may approve the connection.
    pub available: bool,
    /// The approved capabilities to show.
    pub scopes: Vec<ScopeLine>,
    /// The link through the application's normal login flow.
    pub sign_in_url: String,
    /// The create-account link, or an empty string when disabled.
    pub register_url: String,
    /// The URL to which the decision form posts.
    pub decide_url: String,
    /// The session token sent as the form's `_token`.
    pub csrf_token: String,
}

/// Client identity shown to the person making the approval decision.
#[derive(Serialize)]
pub struct AppDisplay {
    /// A known name or the host that identifies this client.
    pub name: String,
    /// Evidence-based identity verdict.
    pub verdict: AppVerdict,
    /// The host that identifies this client.
    pub host: String,
    /// Whether the selected callback points to a program on this computer.
    pub local: bool,
    /// The name claimed by an unverified app or recognised for a local program.
    pub claimed_name: Option<String>,
    /// For a lookalike, the known or protected name it imitates.
    pub imitates: Option<String>,
}

/// The view's client-verification label.
#[derive(Serialize)]
pub enum AppVerdict {
    /// The selected HTTPS callback is tied to a known client.
    Verified,
    /// The selected callback is local and the registration is known.
    LocalProgram,
    /// This client has no known identity.
    Unreviewed,
    /// This client claims a known or protected name without evidence.
    Lookalike,
}

/// The name and email shown to a signed-in person.
///
/// ```
/// use laravel_rust_mcp_oauth::http::UserDisplay;
/// let account = UserDisplay { name: "Jane Van Placeholder".into(), email: "jane@app.example".into() };
/// assert_eq!(account.name, "Jane Van Placeholder");
/// ```
#[derive(Serialize)]
pub struct UserDisplay {
    /// The account's display name.
    pub name: String,
    /// The account's email, or an empty string if unavailable.
    pub email: String,
}

/// One scope and the application's description of it.
#[derive(Serialize)]
pub struct ScopeLine {
    /// The OAuth scope identifier.
    pub scope: String,
    /// Human-readable description.
    pub label: String,
}

pub(super) async fn authorize(
    config: Section<McpOAuthConfig>,
    store: Inject<Store>,
    registry: Inject<ClientRegistry>,
    raw: RawRequest,
) -> Response {
    start(&config, &store, &registry, Request::from_http(raw))
        .await
        .unwrap_or_else(Failure::problem)
}

async fn start(
    config: &McpOAuthConfig,
    store: &Store,
    registry: &ClientRegistry,
    request: Request,
) -> HttpResult<Response> {
    limit("authorize", request.ip(), config.authorizations_per_hour, true).await?;
    let input = parameters(request.uri().query().unwrap_or_default().as_bytes())?;
    let id = argument(&input, "client_id")
        .filter(|id| valid_client_id(id))
        .ok_or_else(|| Failure::request("A valid client_id is required."))?;
    let redirect_uri = argument(&input, "redirect_uri")
        .filter(|uri| redirect_uri::validate(uri).is_ok())
        .ok_or_else(|| Failure::request("A valid redirect_uri is required."))?;
    let state = argument(&input, "state");
    if state.is_some_and(|state| state.len() > MAX_STATE_BYTES || state.chars().any(char::is_control)) {
        return Err(Failure::request("state is invalid."));
    }
    let client = registry
        .resolve(store, config, id, now())
        .await?
        .ok_or_else(Failure::client)?;
    if !matches_client(&client, redirect_uri) {
        return Err(Failure::request(
            "This callback is not registered for the client.",
        ));
    }

    let urls = urls(config);
    let callback = Callback {
        uri: redirect_uri,
        state,
        issuer: &urls.issuer,
    };
    let authorization = match authorization_data(&input, config, &urls, redirect_uri) {
        Ok(authorization) => authorization,
        Err(failure) => return Ok(callback.error(failure)),
    };
    let now = now();
    match store
        .insert_pending(
            &client.id,
            &authorization,
            state,
            expires(now, config.pending_ttl_seconds.into()),
            now,
        )
        .await
    {
        Ok(id) => Ok(redirect(pending_url(config, &id))),
        Err(_) => Ok(callback.error(Failure::unavailable())),
    }
}

fn authorization_data(
    input: &Parameters,
    config: &McpOAuthConfig,
    urls: &Urls,
    redirect: &str,
) -> HttpResult<Authorization> {
    match argument(input, "response_type") {
        Some("code") => {}
        Some(_) => {
            return Err(Failure::new(
                StatusCode::BAD_REQUEST,
                "unsupported_response_type",
                "Only the code response type is supported.",
            ));
        }
        None => return Err(Failure::request("response_type is required.")),
    }
    let challenge = argument(input, "code_challenge")
        .filter(|value| {
            pkce::challenge_is_valid(value) && argument(input, "code_challenge_method") == Some("S256")
        })
        .ok_or_else(|| Failure::request("A valid S256 code challenge is required."))?;
    resource::check(argument(input, "resource"), &urls.resource).map_err(|_| Failure::target())?;
    let requested = argument(input, "scope");
    if requested.is_some_and(|value| scope::parse(value).is_err()) {
        return Err(Failure::scope());
    }
    Ok(Authorization {
        redirect_uri: redirect.to_owned(),
        code_challenge: challenge.to_owned(),
        resource: Some(urls.resource.clone()),
        scopes: scope::granted(requested, &config.scopes),
    })
}

pub(super) async fn show<U: Authenticatable>(
    config: Section<McpOAuthConfig>,
    store: Inject<Store>,
    registry: Inject<ClientRegistry>,
    hooks: Inject<Hooks<U>>,
    settings: Inject<PageSettings<U>>,
    auth: Auth<U>,
    Params(path): Params<PendingPath>,
) -> Response {
    let result = async {
        let (pending, client) = live_pending(&store, &path.pending).await?;
        let user = auth.user().await?;
        let available = match user.clone() {
            Some(user) => hooks.can_approve(user).await?,
            None => false,
        };
        let user = user.as_ref().map(|user| {
            settings.display_account.as_ref().map_or_else(
                || UserDisplay {
                    name: "Your account".into(),
                    email: String::new(),
                },
                |display| display(user),
            )
        });
        let decide_url = pending_url(&config, &pending.id);
        let view = ApprovalView {
            service_name: laravel::config().app.name.clone(),
            app: display_client(
                &registry,
                &settings.protected_names,
                &client,
                &pending.authorization.redirect_uri,
            ),
            user,
            available,
            scopes: pending
                .authorization
                .scopes
                .into_iter()
                .map(|scope| {
                    let label = settings
                        .scope_labels
                        .get(&scope)
                        .cloned()
                        .unwrap_or_else(|| default_label(&scope));
                    ScopeLine { scope, label }
                })
                .collect(),
            sign_in_url: format!("{decide_url}/continue"),
            register_url: hooks.register_url().unwrap_or_default().to_owned(),
            decide_url,
            csrf_token: session::csrf_token()?,
        };
        Ok(Response::new(laravel::view("mcp-oauth::approve", view)))
    }
    .await;

    approval_headers(result.unwrap_or_else(Failure::problem))
}

pub(super) async fn decide<U: Authenticatable>(
    config: Section<McpOAuthConfig>,
    store: Inject<Store>,
    registry: Inject<ClientRegistry>,
    hooks: Inject<Hooks<U>>,
    auth: Auth<U>,
    Params(path): Params<PendingPath>,
    raw: RawRequest,
) -> Response {
    let result = async {
        let input = form(Request::from_http(raw)).await?;
        let decision = argument(&input, "decision");
        if !matches!(decision, Some("approve" | "deny" | "switch")) {
            return Err(Failure::request("Choose an approval decision."));
        }
        let (pending, client) = live_pending(&store, &path.pending).await?;
        let user = auth.user().await?;
        let user_id = user.as_ref().map(account_id).transpose()?;
        if let Some(id) = &user_id {
            limit("approval", id, config.approvals_per_hour, true).await?;
        }
        if decision == Some("switch") {
            auth.logout().await?;
            return Ok(redirect(pending_url(&config, &pending.id)));
        }

        let approval = if decision == Some("approve") {
            let Some((user, user_id)) = user.zip(user_id) else {
                return Ok(redirect(format!(
                    "{}/continue",
                    pending_url(&config, &pending.id)
                )));
            };
            if !hooks.can_approve(user).await? {
                return Err(Failure::new(
                    StatusCode::FORBIDDEN,
                    "access_denied",
                    "This account cannot approve the connection.",
                ));
            }
            let code = secret::generate(&config.token_prefix, TokenKind::Code);
            let approval = Approval {
                user_id,
                family: known_clients::family(
                    &client.client_id,
                    client.name.as_deref(),
                    &pending.authorization.redirect_uri,
                    registry.known_clients(),
                ),
                code_hash: digest(code.expose())?,
                expires_at: expires(now(), config.code_ttl_seconds.into()),
            };
            Some((approval, code))
        } else {
            None
        };
        let (approval, code) = approval.map_or((None, None), |(approval, code)| (Some(approval), Some(code)));
        let decided = store
            .decide_pending(&pending.id, now(), |_| Ok(approval))
            .await?
            .ok_or_else(expired_pending)?;
        let urls = urls(&config);
        let callback = Callback {
            uri: &decided.pending.authorization.redirect_uri,
            state: decided.pending.state.as_deref(),
            issuer: &urls.issuer,
        };
        if let Some((grant, _)) = decided.approved
            && let Some(code) = code
        {
            hooks.granted(grant).await?;
            return Ok(callback.finish([("code", code.expose())]));
        }
        Ok(callback.error(Failure::new(
            StatusCode::FORBIDDEN,
            "access_denied",
            "The connection was declined.",
        )))
    }
    .await;
    result.unwrap_or_else(|failure: Failure| approval_headers(failure.problem()))
}

pub(super) async fn resume(config: Section<McpOAuthConfig>, Params(path): Params<PendingPath>) -> Response {
    if !valid_pending_id(&path.pending) {
        return approval_headers(expired_pending().problem());
    }
    redirect(pending_url(&config, &path.pending))
}

fn valid_pending_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn pending_url(config: &McpOAuthConfig, id: &str) -> String {
    format!("{}/authorize/{id}", config.route_prefix)
}

fn expired_pending() -> Failure {
    Failure::new(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "This connection request has expired or was already decided.",
    )
}

async fn live_pending(store: &Store, id: &str) -> HttpResult<(Pending, Client)> {
    if !valid_pending_id(id) {
        return Err(expired_pending());
    }
    let pending = store
        .find_live_pending(id, now())
        .await?
        .ok_or_else(expired_pending)?;
    let client = store
        .client(&pending.client_id)
        .await?
        .filter(|client| matches_client(client, &pending.authorization.redirect_uri))
        .ok_or_else(expired_pending)?;
    Ok((pending, client))
}

fn matches_client(client: &Client, selected: &str) -> bool {
    client
        .redirect_uris
        .iter()
        .any(|registered| redirect_uri::matches(registered, selected))
}

fn account_id<U: Authenticatable>(user: &U) -> HttpResult<String> {
    let id = serde_json::to_value(user.auth_id()).map_err(|_| Failure::unavailable())?;
    Ok(match id {
        Value::String(id) => id,
        value => value.to_string(),
    })
}

fn default_label(scope: &str) -> String {
    match scope {
        "mcp" => "Use this server on your behalf.".to_owned(),
        "offline_access" => "Keep access when you are away.".to_owned(),
        _ => scope.to_owned(),
    }
}

fn display_client(
    registry: &ClientRegistry,
    protected: &[String],
    client: &Client,
    selected: &str,
) -> AppDisplay {
    let local = known_clients::is_local_callback(selected);
    let protected = protected.iter().map(String::as_str).collect::<Vec<_>>();
    let verdict = known_clients::identify(
        &client.client_id,
        client.name.as_deref(),
        selected,
        registry.known_clients(),
        &protected,
    );
    let host = if client.registration == "cimd"
        && !matches!(
            &verdict,
            Verdict::Verified {
                source: known_clients::Source::Redirect,
                ..
            }
        ) {
        url::Url::parse(&client.client_id)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
    } else {
        redirect_uri::host_for_display(selected)
    }
    .unwrap_or_else(|| "Local application".into());
    let claimed = client
        .name
        .as_deref()
        .map(crate::protocol::names::clean)
        .filter(|name| !name.is_empty());
    let (name, verdict, claimed_name, imitates) = match verdict {
        Verdict::Verified { name, .. } => (name, AppVerdict::Verified, None, None),
        Verdict::LocalProgram { claims } => (host.clone(), AppVerdict::LocalProgram, Some(claims), None),
        Verdict::Unreviewed { .. } => (host.clone(), AppVerdict::Unreviewed, claimed, None),
        Verdict::Lookalike { of, .. } => (host.clone(), AppVerdict::Lookalike, claimed, Some(of)),
    };
    AppDisplay {
        name,
        verdict,
        host,
        local,
        claimed_name,
        imitates,
    }
}

fn approval_headers(response: Response) -> Response {
    private(response)
        .with_header(header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'")
        .with_header(header::X_FRAME_OPTIONS, "DENY")
        .with_header(header::REFERRER_POLICY, "same-origin")
}

struct Callback<'a> {
    uri: &'a str,
    state: Option<&'a str>,
    issuer: &'a str,
}

impl Callback<'_> {
    fn finish<'a>(&self, parameters: impl IntoIterator<Item = (&'static str, &'a str)>) -> Response {
        let mut query = Serializer::new(String::new());
        let mut carries_code = false;
        for (key, value) in parameters {
            carries_code |= key == "code";
            query.append_pair(key, value);
        }
        query.append_pair("iss", self.issuer);
        if let Some(state) = self.state {
            query.append_pair("state", state);
        }
        let join = if self.uri.contains('?') { "&" } else { "?" };
        let mut response = redirect(format!("{}{join}{}", self.uri, query.finish()))
            .with_header(header::REFERRER_POLICY, "no-referrer");
        if carries_code && let Some(location) = response.headers_mut().get_mut(header::LOCATION) {
            location.set_sensitive(true);
        }
        response
    }

    fn error(&self, failure: Failure) -> Response {
        self.finish([
            ("error", failure.code),
            ("error_description", failure.description),
        ])
    }
}
