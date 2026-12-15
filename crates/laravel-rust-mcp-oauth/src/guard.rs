//! Authentication middleware and request extractors for MCP routes.

use std::{collections::HashSet, fmt, future::Future, marker::PhantomData, ops::Deref, pin::Pin};

use laravel::auth::{Authenticatable, RequestGuard, UserProvider};
use laravel::axum::{extract::FromRequestParts, http::request::Parts};
use laravel::container::Inject;
use laravel::http::{Json, Method, Middleware, Next, Request, Response, StatusCode, header};
use url::Url;

use crate::config::McpOAuthConfig;
use crate::facade::account_key;
use crate::hooks::{Hooks, PersonalAccessToken};
use crate::protocol::{challenge, guest, metadata::Urls, scope, secret};
use crate::store::{Digest, Store, Token};

/// Protect an MCP route with OAuth or opt-in personal access bearer tokens.
///
/// For either credential source, an invalid token returns 401 `invalid_token` and missing
/// scopes return 403 `insufficient_scope`. Both responses carry an RFC 9728
/// `WWW-Authenticate` challenge. An unavailable store or resolver returns 503
/// `temporarily_unavailable` with `Retry-After: 5` and no challenge. These errors use
/// OAuth JSON bodies and `Cache-Control: no-store`.
///
/// ```ignore
/// route.any("/mcp", mcp_endpoint).middleware(
///     McpAuthenticate::<User>::new()
///         .allow_guest_methods(["server/discover"])
///         .require_scopes(["mcp"]),
/// );
/// ```
pub struct McpAuthenticate<U> {
    guest_methods: Vec<String>,
    scopes: Vec<String>,
    origins: Vec<String>,
    user: PhantomData<fn() -> U>,
}

impl<U> Default for McpAuthenticate<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> McpAuthenticate<U> {
    /// Require authentication for all requests except preflights, with no extra scopes or origins.
    #[must_use]
    pub fn new() -> Self {
        Self {
            guest_methods: Vec::new(),
            scopes: Vec::new(),
            origins: Vec::new(),
            user: PhantomData,
        }
    }

    /// Allow these single-message JSON-RPC methods in JSON POST requests from guests.
    #[must_use]
    pub fn allow_guest_methods(mut self, methods: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.guest_methods.extend(methods.into_iter().map(Into::into));
        self
    }

    /// Require every listed scope before invoking the route.
    #[must_use]
    pub fn require_scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        for scope in scopes.into_iter().map(Into::into) {
            if !self.scopes.contains(&scope) {
                self.scopes.push(scope);
            }
        }
        self
    }

    /// Allow additional serialized HTTP origins, such as `https://client.example`.
    #[must_use]
    pub fn allowed_origins(mut self, origins: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.origins.extend(origins.into_iter().map(Into::into));
        self
    }

    fn is_guest_message(&self, request: &Request) -> bool {
        let Some(body) = request.content() else {
            return false;
        };
        guest::is_guest_message(
            request.method().as_str(),
            single_content_type(request),
            body,
            &self.guest_methods,
        )
    }
}

impl<U: Authenticatable> Middleware for McpAuthenticate<U> {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let config = laravel::config();
        let allowed = origin_allowed(&request, &config.app.url, &self.origins);
        if request.method() == Method::OPTIONS {
            let origin = request.headers().get(header::ORIGIN).filter(|_| allowed);
            return Ok(preflight(origin));
        }
        if !allowed {
            return Ok(oauth_error(
                StatusCode::FORBIDDEN,
                "invalid_origin",
                "The request origin is not allowed.",
            ));
        }
        if let Err(error) = request.load_input().await {
            return Ok(oauth_error(
                error.status(),
                "invalid_request",
                "The request body could not be loaded.",
            ));
        }
        if self.is_guest_message(&request) {
            return Ok(next.run(request).await);
        }

        let settings = config.section::<McpOAuthConfig>();
        let urls = Urls::new(&config.app.url, &settings.resource_path, &settings.route_prefix);
        let challenge_scopes = if self.scopes.is_empty() {
            &settings.scopes[..settings.scopes.len().min(1)]
        } else {
            &self.scopes
        };
        let invalid = || unauthorized(&urls, challenge_scopes, settings, true);
        let Some(bearer) = access_bearer(&request) else {
            return unauthorized(
                &urls,
                challenge_scopes,
                settings,
                request.headers().contains_key(header::AUTHORIZATION),
            );
        };

        let accepted = match check_access::<U>(&request, bearer).await {
            Ok(Some(value)) => value,
            Ok(None) => return invalid(),
            Err(AccessError::OAuth(_)) => return Ok(store_unavailable()),
            Err(AccessError::PersonalAccessToken) => {
                return Ok(authentication_unavailable(PERSONAL_ACCESS_UNAVAILABLE));
            }
        };
        let missing: Vec<_> = self
            .scopes
            .iter()
            .filter(|scope| !accepted.grant.can(scope))
            .cloned()
            .collect();
        if !missing.is_empty() {
            let header = challenge::insufficient_scope(&urls.resource_metadata, &missing)
                .map_err(laravel::Error::from)?;
            return Ok(oauth_error(
                StatusCode::FORBIDDEN,
                "insufficient_scope",
                "The grant does not include every required scope.",
            )
            .with_header(header::WWW_AUTHENTICATE, header));
        }
        match accepted.record_use().await {
            Ok(true) => {}
            Ok(false) => return invalid(),
            Err(_) => return Ok(store_unavailable()),
        }
        request.extensions_mut().insert(accepted.grant);
        request.extensions_mut().insert(McpUser(accepted.user));
        Ok(next.run(request).await)
    }
}

/// The checked bearer grant made available to a handler by [`McpAuthenticate`].
///
/// ```
/// use laravel_rust_mcp_oauth::guard::McpGrant;
///
/// async fn can_write(grant: McpGrant) -> bool {
///     grant.can("mcp:write")
/// }
/// ```
#[derive(Clone)]
pub struct McpGrant {
    id: String,
    client_id: Option<String>,
    client_family: String,
    scopes: Vec<String>,
    user_id: String,
}

impl fmt::Debug for McpGrant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = formatter.debug_struct("McpGrant");
        if let Some(client_id) = &self.client_id {
            debug
                .field("id", &self.id)
                .field("client_id", client_id)
                .field("client_family", &self.client_family)
                .field("scopes", &self.scopes)
                .field("user_id", &self.user_id)
                .finish()
        } else {
            debug
                .field("personal_access_token", &true)
                .finish_non_exhaustive()
        }
    }
}

impl McpGrant {
    /// The OAuth grant ID or the application-supplied personal access token ID.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The client's public OAuth identifier. Empty for personal access tokens.
    pub fn client_id(&self) -> &str {
        self.client_id.as_deref().unwrap_or_default()
    }

    /// Whether this grant came from the application's personal access token resolver.
    ///
    /// ```
    /// use laravel_rust_mcp_oauth::McpGrant;
    ///
    /// fn has_oauth_client(grant: &McpGrant) -> bool {
    ///     !grant.is_personal_access_token()
    /// }
    /// ```
    pub fn is_personal_access_token(&self) -> bool {
        self.client_id.is_none()
    }

    /// The analytics family recorded at OAuth approval. Empty for personal access tokens.
    /// Use the grant ID or user for enforcement.
    pub fn client_family(&self) -> &str {
        &self.client_family
    }

    /// Scopes granted to this credential.
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    /// Whether this grant includes the named scope.
    pub fn can(&self, scope: &str) -> bool {
        self.scopes.iter().any(|approved| approved == scope)
    }

    /// The canonical text of the account ID.
    pub fn user_id(&self) -> &str {
        &self.user_id
    }
}

impl<S: Send + Sync> FromRequestParts<S> for McpGrant {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> laravel::Result<Self> {
        parts
            .extensions
            .get::<Self>()
            .cloned()
            .ok_or_else(missing_middleware)
    }
}

/// The user that [`McpAuthenticate`] checked, without another account lookup.
#[derive(Clone)]
pub struct McpUser<U>(
    /// The authenticated application user.
    pub U,
);

impl<U> Deref for McpUser<U> {
    type Target = U;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<U: Authenticatable, S: Send + Sync> FromRequestParts<S> for McpUser<U> {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> laravel::Result<Self> {
        parts
            .extensions
            .get::<Self>()
            .cloned()
            .ok_or_else(missing_middleware)
    }
}

fn missing_middleware() -> laravel::Error {
    laravel::abort_with(
        StatusCode::INTERNAL_SERVER_ERROR,
        "An OAuth grant is missing. Run this handler behind McpAuthenticate on an authenticated route.",
    )
}

type FindUser<U> = for<'a> fn(
    &'a Store,
    <U as Authenticatable>::Id,
) -> Pin<Box<dyn Future<Output = laravel::Result<Option<U>>> + Send + 'a>>;

/// A bearer-token guard for `Authenticate::via::<McpTokens<User>>()`.
///
/// The provider registers this guard. On these routes the framework's `Auth<User>` can
/// read the user. Both credential sources follow Laravel's [`RequestGuard`] contract.
/// Missing or invalid credentials return `Ok(None)`, which produces Laravel's standard
/// unauthenticated response without an OAuth JSON body or `WWW-Authenticate` challenge.
/// An unavailable store or resolver returns a Laravel 503 error with `Retry-After: 5`
/// and `Cache-Control: no-store`.
///
/// Use [`McpAuthenticate`] for OAuth challenges, guest methods, required scopes, or the
/// `McpGrant` and `McpUser` extractors.
///
/// ```ignore
/// route.get("/api/user", show).middleware(Authenticate::via::<McpTokens<User>>());
/// ```
pub struct McpTokens<U: Authenticatable> {
    find_user: FindUser<U>,
    pub(crate) personal_access_token_prefix: Option<String>,
}

impl<U: Authenticatable> McpTokens<U> {
    /// Build a guard that finds users with the container's provider `P`.
    #[must_use]
    pub fn for_provider<P: UserProvider<User = U>>() -> Self {
        Self {
            personal_access_token_prefix: None,
            find_user: |store, id| {
                Box::pin(async move {
                    let provider = laravel::resolve::<P>().await?;
                    store
                        .find_user(&*provider, &id)
                        .await
                        .map_err(store_unavailable_error)
                })
            },
        }
    }
}

impl<U: Authenticatable> RequestGuard for McpTokens<U> {
    type User = U;

    async fn user(&self, request: &mut Request) -> laravel::Result<Option<U>> {
        let config = laravel::config();
        if !origin_allowed(request, &config.app.url, &[]) {
            return Ok(None);
        }
        let Some(bearer) = access_bearer(request) else {
            return Ok(None);
        };
        let Some(accepted) = self
            .check_access(request, bearer)
            .await
            .map_err(AccessError::into_framework)?
        else {
            return Ok(None);
        };
        let touched = accepted.record_use().await.map_err(store_unavailable_error)?;
        Ok(touched.then_some(accepted.user))
    }
}

struct Accepted<U> {
    oauth: Option<(Inject<Store>, Token)>,
    grant: McpGrant,
    user: U,
}

impl<U> Accepted<U> {
    async fn record_use(&self) -> crate::error::Result<bool> {
        match &self.oauth {
            Some((store, token)) => store.touch_access(token, laravel::now().timestamp()).await,
            None => Ok(true),
        }
    }
}

enum AccessError {
    OAuth(laravel::Error),
    PersonalAccessToken,
}

impl AccessError {
    fn into_framework(self) -> laravel::Error {
        match self {
            Self::OAuth(error) => error,
            Self::PersonalAccessToken => {
                laravel::abort_with(StatusCode::SERVICE_UNAVAILABLE, PERSONAL_ACCESS_UNAVAILABLE)
                    .with_header(header::RETRY_AFTER, "5")
                    .with_header(header::CACHE_CONTROL, "no-store")
            }
        }
    }
}

impl<U: Authenticatable> McpTokens<U> {
    async fn check_access(
        &self,
        request: &Request,
        bearer: &str,
    ) -> Result<Option<Accepted<U>>, AccessError> {
        if let Some(prefix) = &self.personal_access_token_prefix
            && bearer.starts_with(prefix)
        {
            // `access_bearer` has already checked that there is exactly one field.
            let Some(bearer) = request
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|value| parse_personal_access_authorization(value.as_bytes()))
            else {
                return Ok(None);
            };
            return check_personal_access(bearer)
                .await
                .map_err(|_| AccessError::PersonalAccessToken);
        }
        self.check_oauth_access(bearer).await.map_err(AccessError::OAuth)
    }

    async fn check_oauth_access(&self, bearer: &str) -> laravel::Result<Option<Accepted<U>>> {
        let store = laravel::resolve::<Store>().await?;
        let digest = Digest::from_hex(secret::digest(bearer)).map_err(framework_error)?;
        let Some(token) = store
            .find_access(&digest)
            .await
            .map_err(store_unavailable_error)?
        else {
            return Ok(None);
        };
        if token.revoked_at.is_some() || token.access_expires_at <= laravel::now().timestamp() {
            return Ok(None);
        }
        // This authorization server issues tokens for its single configured resource.
        let Some(grant) = store
            .find_active_grant(&token.grant_id)
            .await
            .map_err(store_unavailable_error)?
        else {
            return Ok(None);
        };
        let user_id = serde_json::from_value(serde_json::Value::String(grant.user_id.clone()))
            .or_else(|_| serde_json::from_str(&grant.user_id))
            .map_err(|_| laravel::Error::msg("The stored OAuth account ID cannot be decoded."))?;
        let Some(user) = (self.find_user)(&store, user_id).await? else {
            return Ok(None);
        };
        let hooks = laravel::resolve::<Hooks<U>>().await?;
        if !hooks.can_use(user.clone()).await? {
            return Ok(None);
        }
        let Some(client) = store
            .client(&grant.client_id)
            .await
            .map_err(store_unavailable_error)?
        else {
            return Ok(None);
        };
        let grant = McpGrant {
            id: grant.id,
            client_id: Some(client.client_id),
            client_family: grant.family,
            scopes: grant.scopes,
            user_id: grant.user_id,
        };
        Ok(Some(Accepted {
            oauth: Some((store, token)),
            grant,
            user,
        }))
    }
}

async fn check_personal_access<U: Authenticatable>(bearer: &str) -> laravel::Result<Option<Accepted<U>>> {
    let hooks = laravel::resolve::<Hooks<U>>().await?;
    let resolve = hooks
        .resolve_personal_access_token
        .as_ref()
        .ok_or_else(|| laravel::Error::msg("Missing personal access token resolver."))?;
    let Some(PersonalAccessToken { id, user, scopes }) = resolve(secret::Secret::presented(bearer)).await?
    else {
        return Ok(None);
    };
    if !hooks.can_use(user.clone()).await? {
        return Ok(None);
    }
    if id.trim().is_empty() || id == bearer || scopes.iter().any(|value| !scope::valid_token(value)) {
        return Err(laravel::Error::msg("Invalid personal access token grant."));
    }
    let mut seen = HashSet::new();
    let scopes = scopes
        .iter()
        .filter(|value| seen.insert(*value))
        .cloned()
        .collect();
    let grant = McpGrant {
        id,
        client_id: None,
        client_family: String::new(),
        scopes,
        user_id: account_key(&user)?,
    };
    Ok(Some(Accepted {
        oauth: None,
        grant,
        user,
    }))
}

async fn check_access<U: Authenticatable>(
    request: &Request,
    bearer: &str,
) -> Result<Option<Accepted<U>>, AccessError> {
    laravel::resolve::<McpTokens<U>>()
        .await
        .map_err(AccessError::OAuth)?
        .check_access(request, bearer)
        .await
}

fn single_content_type(request: &Request) -> Option<&str> {
    let mut types = request.headers().get_all(header::CONTENT_TYPE).iter();
    let value = types.next()?.to_str().ok()?;
    types.next().is_none().then_some(value)
}

fn preflight(origin: Option<&laravel::http::HeaderValue>) -> Response {
    const METHODS: &str = "GET, POST, DELETE, OPTIONS";
    let response = Response::new(())
        .with_status(StatusCode::NO_CONTENT)
        .with_header(header::ALLOW, METHODS)
        .with_header(header::VARY, "Origin");
    if let Some(origin) = origin {
        response
            .with_header(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone())
            .with_header(header::ACCESS_CONTROL_ALLOW_METHODS, METHODS)
            .with_header(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                "authorization, content-type, mcp-protocol-version, mcp-session-id, last-event-id",
            )
            .with_header(header::ACCESS_CONTROL_MAX_AGE, "600")
    } else {
        response
    }
}

fn origin_allowed(request: &Request, app_url: &str, extra: &[String]) -> bool {
    let mut values = request.headers().get_all(header::ORIGIN).iter();
    let Some(value) = values.next() else {
        return true;
    };
    if values.next().is_some() {
        return false;
    }
    value.to_str().is_ok_and(|origin| {
        Url::parse(app_url).is_ok_and(|url| url.origin().ascii_serialization() == origin)
            || extra.iter().any(|allowed| allowed == origin)
    })
}

fn access_bearer(request: &Request) -> Option<&str> {
    if request.headers().get_all(header::AUTHORIZATION).iter().count() != 1 {
        return None;
    }
    let bearer = request.bearer_token()?;
    // The digest only needs to fit the limit. Existing access credentials can have an
    // older prefix, and only the access-hash column is looked up.
    secret::fits(bearer).then_some(bearer)
}

/// Parse a single raw personal access token Authorization field for the fuzz harness.
///
/// ```
/// use laravel_rust_mcp_oauth::guard::parse_personal_access_authorization;
/// assert_eq!(parse_personal_access_authorization(b"Bearer pat_read"), Some("pat_read"));
/// assert_eq!(parse_personal_access_authorization(b"Bearer  pat_read"), None);
/// ```
#[doc(hidden)]
pub fn parse_personal_access_authorization(value: &[u8]) -> Option<&str> {
    let (scheme, token) = std::str::from_utf8(value).ok()?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") || !secret::fits(token) {
        return None;
    }

    // RFC 6750 b64token allows padding only after at least one token character.
    let unpadded = token.trim_end_matches('=');
    (!unpadded.is_empty()
        && unpadded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte)))
    .then_some(token)
}

fn unauthorized(
    urls: &Urls,
    scopes: &[String],
    settings: &McpOAuthConfig,
    invalid: bool,
) -> laravel::Result<Response> {
    let error = if invalid { "invalid_token" } else { "unauthorized" };
    let description = &settings.unauthorized_message;
    let header_description: String = description
        .chars()
        .map(|character| if character.is_control() { ' ' } else { character })
        .collect();
    let header = challenge::unauthorized(
        &urls.resource_metadata,
        scopes,
        invalid.then_some((error, header_description.as_str())),
    )
    .map_err(laravel::Error::from)?;
    Ok(oauth_error(StatusCode::UNAUTHORIZED, error, description)
        .with_header(header::WWW_AUTHENTICATE, header))
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    Response::new(Json(challenge::error_body(error, description)))
        .with_status(status)
        .with_header(header::CACHE_CONTROL, "no-store")
}

const PERSONAL_ACCESS_UNAVAILABLE: &str = "Personal access token verification is temporarily unavailable.";

fn store_unavailable() -> Response {
    authentication_unavailable("The OAuth token store is temporarily unavailable.")
}

fn authentication_unavailable(description: &str) -> Response {
    oauth_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        description,
    )
    .with_header(header::RETRY_AFTER, "5")
}

fn store_unavailable_error(error: crate::error::Error) -> laravel::Error {
    laravel::Error::new(StatusCode::SERVICE_UNAVAILABLE, error)
        .with_header(header::RETRY_AFTER, "5")
        .with_header(header::CACHE_CONTROL, "no-store")
}

pub(crate) fn framework_error(error: crate::error::Error) -> laravel::Error {
    laravel::Error::from(error)
}
