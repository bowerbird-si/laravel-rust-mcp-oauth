//! HTTP integration tests for the OAuth guard and application facade.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use jiff::Timestamp;
use laravel::Application;
use laravel::auth::{Auth, Authenticatable, Authenticate, UserProvider};
use laravel::config::database::{ConnectionConfig, Endpoint};
use laravel::db::{self, col, values};
use laravel::event;
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::http::{HeaderValue, Json, Method, Next, Request, Response, header, middleware::LimitBody};
use laravel::testing::{MakesConsoleRequests, MakesHttpRequests, TestRequest, TestResponse};
use laravel_rust_mcp_oauth::PersonalAccessToken;
use laravel_rust_mcp_oauth::events::{GrantCreated, GrantRevoked, RevocationReason};
use laravel_rust_mcp_oauth::facade::McpOAuth;
use laravel_rust_mcp_oauth::guard::{McpAuthenticate, McpGrant, McpTokens, McpUser};
use laravel_rust_mcp_oauth::protocol::{known_clients, secret};
use laravel_rust_mcp_oauth::provider::McpOAuthServiceProvider;
use laravel_rust_mcp_oauth::store::{Authorization, ClientMetadata, Digest, Store};
use laravel_rust_mcp_oauth::testing::{Registration, TestingTokens};
use serde_json::{Value, json};

const ORIGIN: &str = "https://app.example:8443";
const METADATA: &str = "https://app.example:8443/.well-known/oauth-protected-resource/tenant/api/mcp";
const DESCRIPTION: &str = r#"Connect your "account" at C:\app."#;
const CALL: &str = r#"{"jsonrpc":"2.0","method":"tools/list","id":1}"#;
const DISCOVER: &str = r#"{ "jsonrpc": "2.0", "method": "server\/discover", "id": 2 }"#;

#[derive(Clone)]
struct User(u64);

impl Authenticatable for User {
    type Id = u64;

    fn auth_id(&self) -> Self::Id {
        self.0
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

struct Users;

impl UserProvider for Users {
    type User = User;

    async fn find(&self, id: &u64) -> laravel::Result<Option<User>> {
        let found = match *id {
            1..=3 => true,
            4 => {
                db::table("writer_only_users")
                    .filter(col("id").eq(4))
                    .exists()
                    .await?
            }
            _ => false,
        };
        Ok(found.then_some(User(*id)))
    }

    async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> {
        Ok(None)
    }

    async fn update_password(&self, _: &User, _: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }

    async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> {
        Ok(())
    }
}

fn application() -> Application {
    builder().refresh_database().create()
}

fn builder() -> ApplicationBuilder {
    builder_with_provider(
        McpOAuthServiceProvider::<Users>::new().can_use(|user| async move { Ok(user.0 != 3) }),
    )
}

fn builder_with_provider(provider: McpOAuthServiceProvider<Users>) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", "sqlite::memory:")
        .with_env("APP_URL", format!("{ORIGIN}/tenant/"))
        .with_env("MCP_OAUTH_RESOURCE_PATH", "/api/mcp")
        .with_env("MCP_OAUTH_UNAUTHORIZED_MESSAGE", DESCRIPTION)
        .with_services(|app| {
            app.instance(Users);
        })
        .with_providers(move |providers| {
            providers.add(provider);
        })
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route.any("/mcp", echo).middleware(
                    McpAuthenticate::<User>::new()
                        .allow_guest_methods(["server/discover"])
                        .require_scopes(["mcp"])
                        .allowed_origins(["https://client.example"]),
                );
                route
                    .post("/bounded", echo)
                    .middleware(LimitBody::bytes(16))
                    .middleware(McpAuthenticate::<User>::new().allow_guest_methods(["server/discover"]));
                route
                    .post("/scoped", echo)
                    .middleware(McpAuthenticate::<User>::new().require_scopes(["mcp", "mcp:write"]));
                route
                    .post("/identity", identity)
                    .middleware(McpAuthenticate::<User>::new());
                route.get("/missing-grant", |_: McpGrant| async {});
                route.get("/missing-user", |_: McpUser<User>| async {});
                route
                    .get("/via", via)
                    .middleware(Authenticate::via::<McpTokens<User>>());
            });
        })
}

async fn echo(request: Request) -> Json<Value> {
    let bytes = request.content().map_or(&[][..], |bytes| bytes.as_ref());
    Json(json!({ "jsonrpc": "2.0", "result": String::from_utf8_lossy(bytes), "id": 1 }))
}

async fn identity(grant: McpGrant, McpUser(user): McpUser<User>) -> Json<Value> {
    Json(json!({
        "grant": grant.id(),
        "client": grant.client_id(),
        "family": grant.client_family(),
        "scopes": grant.scopes(),
        "can_write": grant.can("mcp:write"),
        "user": user.0,
        "grant_user": grant.user_id(),
        "personal_access_token": grant.is_personal_access_token(),
    }))
}

async fn via(auth: Auth<User>) -> laravel::Result<Json<Value>> {
    Ok(Json(json!({ "user": auth.user().await?.map(|user| user.0) })))
}

fn rpc(app: &Application, uri: &str, body: &'static str) -> TestRequest {
    app.post(uri)
        .header("content-type", "application/json")
        .header("accept", "application/json")
        .body(body)
}

async fn token(user: u64) -> TestingTokens {
    McpOAuth::testing().token_for(&User(user)).await.unwrap()
}

fn error(response: &TestResponse, status: u16, code: &str) {
    response
        .assert_status(status)
        .assert_header("cache-control", "no-store")
        .assert_json_path("error", code);
    assert!(response.json()["error_description"].is_string());
}

fn invalid_token(response: &TestResponse) {
    error(response, 401, "invalid_token");
    response.assert_header(
        "www-authenticate",
        &format!(
            r#"Bearer resource_metadata="{METADATA}", scope="mcp offline_access", error="invalid_token", error_description="Connect your \"account\" at C:\\app.""#
        ),
    )
    .assert_json_path("error_description", DESCRIPTION);
}

fn via_unauthorized(response: &TestResponse) {
    response
        .assert_unauthorized()
        .assert_header_missing("www-authenticate")
        .assert_header_missing("retry-after")
        .assert_json_path("message", "Unauthenticated.");
    assert!(response.json().get("error").is_none());
}

fn unavailable(response: &TestResponse) {
    response
        .assert_status(503)
        .assert_header("retry-after", "5")
        .assert_header("cache-control", "no-store")
        .assert_header_missing("www-authenticate");
}

async fn take_oauth_store_offline() {
    db::query!("alter table mcp_tokens rename to unavailable_tokens")
        .statement()
        .await
        .unwrap();
}

#[laravel::test(app = application)]
async fn options_is_answered_by_the_guard_and_only_allows_trusted_origins(app: Application) {
    const METHODS: &str = "GET, POST, DELETE, OPTIONS";
    const HEADERS: &str = "authorization, content-type, mcp-protocol-version, mcp-session-id, last-event-id";
    for origin in [ORIGIN, "https://client.example"] {
        app.request(Method::OPTIONS, "/mcp")
            .header("origin", origin)
            .await
            .assert_no_content()
            .assert_header("allow", METHODS)
            .assert_header("vary", "Origin")
            .assert_header("access-control-allow-origin", origin)
            .assert_header("access-control-allow-methods", METHODS)
            .assert_header("access-control-allow-headers", HEADERS)
            .assert_header("access-control-max-age", "600");
    }
    for origin in [None, Some("https://elsewhere.example")] {
        let mut request = app.request(Method::OPTIONS, "/mcp");
        if let Some(origin) = origin {
            request = request.header("origin", origin);
        }
        request
            .await
            .assert_no_content()
            .assert_header("allow", METHODS)
            .assert_header_missing("access-control-allow-origin")
            .assert_header_missing("access-control-allow-methods")
            .assert_header_missing("access-control-allow-headers")
            .assert_header_missing("access-control-max-age");
    }
}

#[laravel::test(app = application)]
async fn guest_discovery_requires_a_json_post(app: Application) {
    for method in [Method::GET, Method::DELETE, Method::PUT] {
        let response = app
            .request(method, "/mcp")
            .header("content-type", "application/json")
            .body(DISCOVER)
            .await;
        error(&response, 401, "unauthorized");
    }
    for content_type in [None, Some("text/plain"), Some("application/mcp+json")] {
        let mut request = app.post("/mcp").body(DISCOVER);
        if let Some(content_type) = content_type {
            request = request.header("content-type", content_type);
        }
        error(&request.await, 401, "unauthorized");
    }
    app.post("/mcp")
        .header("content-type", "application/json; charset=utf-8")
        .body(DISCOVER)
        .await
        .assert_ok()
        .assert_json_path("result", DISCOVER);
}

#[laravel::test(app = application)]
async fn guest_discovery_preserves_the_original_json_bytes(app: Application) {
    for origin in [None, Some(ORIGIN), Some("https://client.example")] {
        let mut request = rpc(&app, "/mcp", DISCOVER);
        if let Some(origin) = origin {
            request = request.header("origin", origin);
        }
        request.await.assert_ok().assert_json_path("result", DISCOVER);
    }
}

#[laravel::test(app = application)]
async fn an_untrusted_origin_is_refused_before_body_loading_or_guest_access(app: Application) {
    for body in ["{", DISCOVER] {
        let response = rpc(&app, "/mcp", body)
            .header("origin", "https://elsewhere.example")
            .header("host", "elsewhere.example")
            .await;
        error(&response, 403, "invalid_origin");
        response.assert_header_missing("www-authenticate");
    }
}

#[laravel::test(app = application)]
async fn non_objects_and_ambiguous_methods_never_get_guest_access(app: Application) {
    for body in [
        r#"[{"jsonrpc":"2.0","method":"server/discover"}]"#,
        r#"["server/discover"]"#,
        r#"{"method":"server/discover"}"#,
        r#"{"jsonrpc":"1.0","method":"server/discover"}"#,
        r#"{"method":"server/discover","method":"tools/list"}"#,
    ] {
        error(&rpc(&app, "/mcp", body).await, 401, "unauthorized");
    }
    error(
        &rpc(&app, "/mcp?method=server%2Fdiscover", CALL).await,
        401,
        "unauthorized",
    );
}

#[laravel::test(app = application)]
async fn the_missing_token_challenge_uses_config_and_omits_error_attributes(app: Application) {
    let response = rpc(&app, "/mcp", CALL)
        .header("host", "elsewhere.example")
        .header("x-forwarded-host", "forwarded.example")
        .header("x-forwarded-proto", "http")
        .await;
    error(&response, 401, "unauthorized");
    response
        .assert_header(
            "www-authenticate",
            &format!(r#"Bearer resource_metadata="{METADATA}", scope="mcp offline_access""#),
        )
        .assert_json_path("error_description", DESCRIPTION);
}

#[tokio::test]
async fn challenges_offer_only_the_default_or_required_scopes_and_offline_access() {
    let app = builder()
        .with_env(
            "MCP_OAUTH_SCOPES",
            "workspace:read mcp:write mcp:admin offline_access",
        )
        .refresh_database()
        .create();
    for (route, scopes) in [
        ("/identity", "workspace:read offline_access"),
        ("/scoped", "mcp mcp:write offline_access"),
    ] {
        let header = format!(r#"Bearer resource_metadata="{METADATA}", scope="{scopes}""#);
        rpc(&app, route, CALL)
            .await
            .assert_unauthorized()
            .assert_header("www-authenticate", &header);
        rpc(&app, route, CALL)
            .token("forged")
            .await
            .assert_unauthorized()
            .assert_header(
                "www-authenticate",
                &format!(r#"{header}, error="invalid_token", error_description="Connect your \"account\" at C:\\app.""#),
            );
    }
}

#[laravel::test(app = application)]
async fn malformed_forged_and_refresh_credentials_are_invalid_with_an_escaped_description(app: Application) {
    let tokens = token(1).await;
    for authorization in [
        "Bearer".to_owned(),
        "Basic example".to_owned(),
        "Bearer mcp_at_forged".to_owned(),
        format!("Bearer {}", tokens.refresh),
        format!("Bearer {}", "x".repeat(secret::MAX_TOKEN_LEN + 1)),
    ] {
        invalid_token(
            &rpc(&app, "/mcp", CALL)
                .header("authorization", authorization)
                .await,
        );
    }
}

fn expiry_application() -> Application {
    let expiry = "2026-12-04T13:00:00Z".parse::<Timestamp>().unwrap();
    builder_with_provider(
        McpOAuthServiceProvider::<Users>::new().can_use(move |_| async move {
            assert!(
                laravel::now().timestamp() < expiry,
                "the eligibility hook ran for an expired token"
            );
            Ok(true)
        }),
    )
    .refresh_database()
    .create()
}

#[laravel::test(app = expiry_application)]
async fn issued_tokens_reach_the_handler_until_the_exact_expiry(app: Application) {
    app.travel_to("2026-12-04T12:00:00Z".parse::<Timestamp>().unwrap());
    let tokens = token(1).await;
    rpc(&app, "/mcp", CALL)
        .token(&tokens.access)
        .await
        .assert_ok()
        .assert_json_path("result", CALL);
    app.travel_to("2026-12-04T12:59:59Z".parse::<Timestamp>().unwrap());
    rpc(&app, "/mcp", CALL).token(&tokens.access).await.assert_ok();
    app.travel_to("2026-12-04T13:00:00Z".parse::<Timestamp>().unwrap());
    invalid_token(&rpc(&app, "/mcp", CALL).token(&tokens.access).await);
}

#[laravel::test(app = application)]
async fn revoked_tokens_and_revoked_grants_are_refused_independently(app: Application) {
    let token_revoked = token(1).await;
    let grant_revoked = token(1).await;
    let now = laravel::now().timestamp();
    db::table("mcp_tokens")
        .filter(col("mcp_grant_id").eq(&token_revoked.grant_id))
        .update(values! { revoked_at: now })
        .await
        .unwrap();
    db::table("mcp_grants")
        .filter(col("id").eq(&grant_revoked.grant_id))
        .update(values! { revoked_at: now })
        .await
        .unwrap();
    for revoked in [token_revoked, grant_revoked] {
        invalid_token(&rpc(&app, "/mcp", CALL).token(&revoked.access).await);
    }
}

#[laravel::test(app = application)]
async fn missing_and_ineligible_users_are_refused(app: Application) {
    for user in [3, 99] {
        let tokens = token(user).await;
        invalid_token(&rpc(&app, "/mcp", CALL).token(&tokens.access).await);
    }
}

#[laravel::test(app = application)]
async fn missing_scopes_are_challenged_before_the_handler_or_usage_update(app: Application) {
    let tokens = token(1).await;
    let response = rpc(&app, "/scoped", CALL).token(&tokens.access).await;
    error(&response, 403, "insufficient_scope");
    response.assert_header(
        "www-authenticate",
        &format!(r#"Bearer error="insufficient_scope", scope="mcp:write", resource_metadata="{METADATA}""#),
    );
    assert!(
        McpOAuth::connections(&User(1)).await.unwrap()[0]
            .last_used_at
            .is_none()
    );
}

#[tokio::test]
async fn both_guards_request_retry_during_oauth_store_outages() {
    let app = builder()
        .with_env("APP_DEBUG", "false")
        .refresh_database()
        .create();
    let tokens = app.scope(async || token(1).await).await;
    app.scope(take_oauth_store_offline).await;
    let response = rpc(&app, "/mcp", CALL).token(&tokens.access).await;
    unavailable(&response);
    response
        .assert_exact_json(json!({
            "error": "temporarily_unavailable",
            "error_description": "The OAuth token store is temporarily unavailable.",
        }))
        .assert_dont_see(&tokens.access)
        .assert_dont_see("mcp_tokens");

    let response = app
        .get("/via")
        .header("accept", "application/json")
        .token(&tokens.access)
        .await;
    unavailable(&response);
    response
        .assert_exact_json(json!({ "message": "Server Error" }))
        .assert_dont_see(&tokens.access)
        .assert_dont_see("mcp_tokens");
}

#[laravel::test(app = application)]
async fn grant_and_client_usage_advance_only_every_five_minutes(app: Application) {
    let start = "2026-12-04T12:00:00Z".parse::<Timestamp>().unwrap();
    app.travel_to(start);
    let tokens = token(1).await;
    let store = laravel::resolve::<Store>().await.unwrap();
    for (wait, recorded) in [(0, 0), (299, 0), (1, 300)] {
        app.travel(Duration::from_secs(wait));
        rpc(&app, "/mcp", CALL).token(&tokens.access).await.assert_ok();
        let connections = store.connections("1").await.unwrap();
        let expected = start.checked_add(Duration::from_secs(recorded)).unwrap();
        assert_eq!(connections[0].grant.last_used_at, Some(expected));
        assert_eq!(connections[0].client.last_used_at, Some(expected));
    }
}

#[laravel::test(app = application)]
async fn authenticated_handlers_receive_the_checked_grant_and_user(app: Application) {
    let tokens = token(1).await;
    let store = laravel::resolve::<Store>().await.unwrap();
    let registration = store.connections("1").await.unwrap().remove(0).client;
    rpc(&app, "/identity", CALL)
        .token(&tokens.access)
        .await
        .assert_ok()
        .assert_exact_json(json!({
            "grant": tokens.grant_id,
            "client": registration.client_id,
            "family": "test-client",
            "scopes": ["mcp", "offline_access"],
            "can_write": false,
            "user": 1,
            "grant_user": "1",
            "personal_access_token": false,
        }));
}

#[laravel::test(app = application)]
async fn extractors_name_the_missing_middleware(app: Application) {
    for path in ["/missing-grant", "/missing-user"] {
        app.get(path)
            .header("accept", "application/json")
            .await
            .assert_status(500)
            .assert_see("McpAuthenticate");
    }
}

#[laravel::test(app = application)]
async fn authenticate_via_resolves_the_same_checked_user(app: Application) {
    let good = token(1).await;
    let denied = token(3).await;
    via_unauthorized(&app.get("/via").header("accept", "application/json").await);
    let response = app
        .get("/via")
        .header("accept", "application/json")
        .token(&denied.access)
        .await;
    via_unauthorized(&response);
    response.assert_dont_see(&denied.access);
    app.get("/via")
        .token(&good.access)
        .await
        .assert_ok()
        .assert_json_path("user", 1);
}

fn dual_auth_builder(calls: Arc<AtomicUsize>) -> ApplicationBuilder {
    builder_with_provider(
        McpOAuthServiceProvider::<Users>::new()
            .personal_access_tokens("pat_", move |bearer| {
                calls.fetch_add(1, Ordering::Relaxed);
                async move {
                    assert_eq!(format!("{bearer:?}"), "[redacted]");
                    match bearer.expose() {
                        "pat_write" | "pat_-._~+/9==" => Ok(Some(PersonalAccessToken::new(
                            "record-42",
                            User(2),
                            ["mcp", "mcp:write", "mcp"],
                        ))),
                        "pat_read" => Ok(Some(PersonalAccessToken::new("record-43", User(2), ["mcp"]))),
                        "pat_denied" => Ok(Some(PersonalAccessToken::new("record-44", User(3), ["mcp"]))),
                        "pat_invalid_scopes" => Ok(Some(PersonalAccessToken::new(
                            "record-45",
                            User(2),
                            ["mcp mcp:write"],
                        ))),
                        "pat_outage" => Err(laravel::Error::msg(format!(
                            "internal resolver failure for {}",
                            bearer.expose()
                        ))),
                        _ => Ok(None),
                    }
                }
            })
            .can_use(|user| async move { Ok(user.0 != 3) }),
    )
}

#[laravel::test(app = application)]
async fn personal_access_tokens_require_opt_in(app: Application) {
    invalid_token(&rpc(&app, "/mcp", CALL).token("pat_write").await);
    app.get("/via").token("pat_write").await.assert_unauthorized();
}

#[tokio::test]
async fn oauth_bearers_with_whitespace_still_reach_the_store() {
    let calls = Arc::new(AtomicUsize::new(0));
    for (builder, bearer) in [
        (builder(), "pat_legacy credential"),
        (dual_auth_builder(calls.clone()), "mcp_at_legacy credential"),
    ] {
        let app = builder.refresh_database().create();
        app.scope(take_oauth_store_offline).await;

        let response = rpc(&app, "/mcp", CALL).token(bearer).await;
        error(&response, 503, "temporarily_unavailable");
        unavailable(&response);
        unavailable(
            &app.get("/via")
                .header("accept", "application/json")
                .token(bearer)
                .await,
        );
    }
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn dual_auth_checks_both_credentials_and_exposes_the_grant_source() {
    let calls = Arc::new(AtomicUsize::new(0));
    let app = dual_auth_builder(calls.clone()).refresh_database().create();
    let oauth = app.scope(async || token(1).await).await;

    rpc(&app, "/identity", CALL)
        .token(&oauth.access)
        .await
        .assert_ok()
        .assert_json_path("personal_access_token", false)
        .assert_json_path("user", 1);
    app.get("/via")
        .token(&oauth.access)
        .await
        .assert_ok()
        .assert_json_path("user", 1);
    app.get("/via")
        .header("origin", "https://elsewhere.example")
        .token(&oauth.access)
        .await
        .assert_unauthorized();
    assert_eq!(calls.load(Ordering::Relaxed), 0);

    rpc(&app, "/identity", CALL)
        .token("pat_write")
        .await
        .assert_ok()
        .assert_exact_json(json!({
            "grant": "record-42",
            "client": "",
            "family": "",
            "scopes": ["mcp", "mcp:write"],
            "can_write": true,
            "user": 2,
            "grant_user": "2",
            "personal_access_token": true,
        }));
    rpc(&app, "/scoped", CALL)
        .header("authorization", "bEaReR pat_-._~+/9==")
        .await
        .assert_ok();
    let missing = rpc(&app, "/scoped", CALL).token("pat_read").await;
    error(&missing, 403, "insufficient_scope");
    missing
        .assert_header(
            "www-authenticate",
            &format!(
                r#"Bearer error="insufficient_scope", scope="mcp:write", resource_metadata="{METADATA}""#
            ),
        )
        .assert_dont_see("pat_read");
    app.get("/via")
        .header("origin", ORIGIN)
        .token("pat_read")
        .await
        .assert_ok()
        .assert_json_path("user", 2);

    let response = rpc(&app, "/mcp", CALL).token("pat_denied").await;
    invalid_token(&response);
    response.assert_dont_see("pat_denied");
    let response = app
        .get("/via")
        .header("accept", "application/json")
        .token("pat_denied")
        .await;
    via_unauthorized(&response);
    response.assert_dont_see("pat_denied");
    assert_eq!(calls.load(Ordering::Relaxed), 6);
}

#[tokio::test]
async fn personal_access_tokens_never_fall_through_to_oauth_storage() {
    let calls = Arc::new(AtomicUsize::new(0));
    let app = dual_auth_builder(calls.clone()).refresh_database().create();
    let oauth = app.scope(async || token(1).await).await;
    app.scope(take_oauth_store_offline).await;

    // Any OAuth access lookup now returns 503. A resolver miss still returns 401.
    error(
        &rpc(&app, "/mcp", CALL).token(&oauth.access).await,
        503,
        "temporarily_unavailable",
    );
    let response = rpc(&app, "/mcp", CALL).token("pat_unknown").await;
    invalid_token(&response);
    response.assert_dont_see("pat_unknown");
    let response = app
        .get("/via")
        .header("accept", "application/json")
        .token("pat_unknown")
        .await;
    via_unauthorized(&response);
    response.assert_dont_see("pat_unknown");
    rpc(&app, "/mcp", CALL).token("pat_read").await.assert_ok();
    assert_eq!(calls.load(Ordering::Relaxed), 3);
}

#[tokio::test]
async fn personal_access_token_resolver_errors_are_redacted() {
    let app = dual_auth_builder(Arc::new(AtomicUsize::new(0))).create();
    for bearer in ["pat_outage", "pat_invalid_scopes"] {
        let response = rpc(&app, "/mcp", CALL).token(bearer).await;
        unavailable(&response);
        response
            .assert_exact_json(json!({
                "error": "temporarily_unavailable",
                "error_description": "Personal access token verification is temporarily unavailable.",
            }))
            .assert_dont_see(bearer)
            .assert_dont_see("internal resolver failure");

        let response = app
            .get("/via")
            .header("accept", "application/json")
            .token(bearer)
            .await;
        unavailable(&response);
        assert!(response.json().get("error_description").is_none());
        response
            .assert_json_path(
                "message",
                "Personal access token verification is temporarily unavailable.",
            )
            .assert_dont_see("temporarily_unavailable")
            .assert_dont_see(bearer)
            .assert_dont_see("internal resolver failure");
    }
}

#[tokio::test]
async fn guest_methods_and_disallowed_origins_never_reach_the_resolver() {
    let calls = Arc::new(AtomicUsize::new(0));
    let app = dual_auth_builder(calls.clone()).create();
    let response = rpc(&app, "/mcp", CALL)
        .header("origin", "https://elsewhere.example")
        .token("pat_write")
        .await;
    error(&response, 403, "invalid_origin");
    app.get("/via")
        .header("origin", "https://elsewhere.example")
        .token("pat_write")
        .await
        .assert_unauthorized();
    rpc(&app, "/mcp", DISCOVER).token("pat_write").await.assert_ok();
    app.request(Method::OPTIONS, "/mcp")
        .header("origin", ORIGIN)
        .token("pat_write")
        .await
        .assert_no_content();
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

#[laravel::http::middleware]
async fn append_duplicate_authorization(mut request: Request, next: Next) -> laravel::Result<Response> {
    // TestRequest::header replaces a field, so append the second field before the guards run.
    if request.headers().contains_key("x-test-duplicate-authorization") {
        request
            .headers_mut()
            .append(header::AUTHORIZATION, HeaderValue::from_static("Bearer pat_read"));
    }
    Ok(next.run(request).await)
}

#[tokio::test]
async fn malformed_personal_access_headers_never_reach_either_verifier() {
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let oauth_queries = Arc::new(AtomicUsize::new(0));
    let app = dual_auth_builder(resolver_calls.clone())
        .with_middleware(|middleware, _| {
            middleware.prepend(append_duplicate_authorization);
        })
        .refresh_database()
        .create();
    let observed_queries = oauth_queries.clone();
    app.scope(async || {
        db::listen(move |query| {
            if query.sql.contains("access_hash") {
                observed_queries.fetch_add(1, Ordering::Relaxed);
            }
        });
    })
    .await;

    let oversized = format!("Bearer pat_{}", "a".repeat(secret::MAX_TOKEN_LEN));
    for store_offline in [false, true] {
        if store_offline {
            app.scope(take_oauth_store_offline).await;
        }
        for (authorization, duplicate) in [
            ("Bearer \tpat_write", false),
            ("Bearer  pat_write", false),
            ("Bearer pat_write", true),
            ("Bearer pat_write, Bearer other", false),
            ("Bearer pat_write ", false),
            ("Bearer pat_write\tx", false),
            ("Bearer pat_write=xyz", false),
            ("Bearer pat_write:xyz", false),
            (oversized.as_str(), false),
        ] {
            let with_authorization = |request: TestRequest| {
                let request = request.header("authorization", authorization);
                if duplicate {
                    request.header("x-test-duplicate-authorization", "1")
                } else {
                    request
                }
            };
            let response = with_authorization(rpc(&app, "/mcp", CALL)).await;
            invalid_token(&response);
            response
                .assert_header_missing("retry-after")
                .assert_dont_see("pat_write");
            let response = with_authorization(app.get("/via").header("accept", "application/json")).await;
            via_unauthorized(&response);
            response.assert_dont_see("pat_write");
        }
        assert_eq!(resolver_calls.load(Ordering::Relaxed), 0);
        assert_eq!(oauth_queries.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn boot_requires_safe_and_disjoint_personal_access_token_prefixes() {
    for prefix in ["", "pat.", "pat é", "pat_é", "mcp_", "mcp", "mcp_pat_"] {
        let app = builder_with_provider(
            McpOAuthServiceProvider::<Users>::new().personal_access_tokens(prefix, |_| async { Ok(None) }),
        )
        .create();
        let error = app.boot().await.unwrap_err();
        assert!(
            error.to_string().contains("personal access token prefix"),
            "{prefix:?}"
        );
    }
    let app = dual_auth_builder(Arc::new(AtomicUsize::new(0)))
        .with_env("MCP_OAUTH_TOKEN_PREFIX", "pat_custom_")
        .create();
    assert!(
        app.boot()
            .await
            .unwrap_err()
            .to_string()
            .contains("personal access token prefix")
    );
}

#[laravel::test(app = application)]
async fn issue_and_revoke_helpers_use_real_credentials_and_commit_events(app: Application) {
    let events = event::fake();
    let first = token(1).await;
    let second = token(1).await;
    let other = token(2).await;
    assert_eq!(events.dispatched::<GrantCreated>().len(), 3);
    assert!(first.access.starts_with("mcp_at_"));
    assert!(first.refresh.starts_with("mcp_rt_"));
    let debug = format!("{first:?}");
    assert!(!debug.contains(&first.access) && !debug.contains(&first.refresh));
    let store = laravel::resolve::<Store>().await.unwrap();
    let access = store
        .find_access(&Digest::from_hex(secret::digest(&first.access)).unwrap())
        .await
        .unwrap()
        .unwrap();
    let refresh = store
        .find_refresh(&Digest::from_hex(secret::digest(&first.refresh)).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(access.id, refresh.id);
    assert_eq!(access.grant_id, first.grant_id);
    assert!(!McpOAuth::revoke(&other.grant_id, &User(1)).await.unwrap());
    assert!(!McpOAuth::revoke("absent", &User(1)).await.unwrap());

    let rolled_back: laravel::Result<()> = db::transaction(async |_| {
        assert!(McpOAuth::revoke(&first.grant_id, &User(1)).await?);
        assert!(events.dispatched::<GrantRevoked>().is_empty());
        Err(laravel::Error::msg("roll back"))
    })
    .await;
    assert!(rolled_back.is_err());
    assert!(events.dispatched::<GrantRevoked>().is_empty());

    assert!(McpOAuth::revoke(&first.grant_id, &User(1)).await.unwrap());
    assert!(!McpOAuth::revoke(&first.grant_id, &User(1)).await.unwrap());
    assert_eq!(McpOAuth::revoke_all(&User(1)).await.unwrap(), 1);
    assert_eq!(McpOAuth::revoke_all(&User(1)).await.unwrap(), 0);
    let revoked = events.dispatched::<GrantRevoked>();
    assert_eq!(revoked.len(), 2);
    assert_eq!(revoked[0].grant_id, first.grant_id);
    assert_eq!(revoked[0].reason, RevocationReason::User);
    assert_eq!(revoked[1].grant_id, second.grant_id);
    assert_eq!(revoked[1].reason, RevocationReason::Application);
    let testing = McpOAuth::testing();
    testing.assert_revoked(&first.grant_id).await.unwrap();
    testing.assert_revoked(&second.grant_id).await.unwrap();
    assert!(testing.assert_revoked(&other.grant_id).await.is_err());
    assert!(testing.assert_revoked("absent").await.is_err());
    for id in [access.id, refresh.id] {
        assert!(
            db::table("mcp_tokens")
                .filter(col("id").eq(id))
                .filter(col("revoked_at").is_not_null())
                .exists()
                .await
                .unwrap()
        );
    }
    let history = McpOAuth::connections(&User(1)).await.unwrap();
    assert_eq!(history.len(), 2);
    assert!(history.iter().all(|connection| connection.revoked_at.is_some()));
    rpc(&app, "/mcp", CALL).token(&other.access).await.assert_ok();
}

#[laravel::test(app = application)]
async fn connection_verification_requires_known_registration_evidence() {
    let fixtures = McpOAuth::testing();
    let store = laravel::resolve::<Store>().await.unwrap();
    let known = known_clients::built_in().remove(0);
    for (kind, client_id, redirects, verified, name) in [
        (
            Registration::Cimd,
            known.client_id.clone().unwrap(),
            vec!["https://client.example/callback".into()],
            true,
            known.name.as_str(),
        ),
        (
            Registration::Cimd,
            "https://chatgpt.com/oauth/codex/client.json".into(),
            vec!["http://127.0.0.1/callback".into()],
            false,
            "chatgpt.com",
        ),
        (
            Registration::Dcr,
            "mcp_c_native".into(),
            vec!["cursor://anysphere.cursor-mcp/oauth/callback".into()],
            false,
            "cursor://anysphere.cursor-mcp",
        ),
        (
            Registration::Dcr,
            "mcp_c_known".into(),
            known.redirect_uris.clone(),
            true,
            known.name.as_str(),
        ),
        (
            Registration::Dcr,
            "mcp_c_mixed".into(),
            [
                known.redirect_uris[0].clone(),
                "https://client.example/callback".into(),
            ]
            .to_vec(),
            false,
            "Unverified app",
        ),
        (
            Registration::Dcr,
            "mcp_c_unique".into(),
            vec!["https://client.example/callback".into()],
            false,
            "client.example",
        ),
    ] {
        let metadata = ClientMetadata {
            client_id,
            family: known.family.clone(),
            name: Some(known.name.clone()),
            redirect_uris: redirects,
            client_uri: None,
            logo_uri: None,
        };
        let client = fixtures.client(kind, &metadata).await.unwrap();
        let grant = store
            .create_or_reuse_grant("1", &client.id, &client.family, &[], laravel::now().timestamp())
            .await
            .unwrap();
        let connections = McpOAuth::connections(&User(1)).await.unwrap();
        let connection = connections
            .into_iter()
            .find(|connection| connection.id == grant.id)
            .unwrap();
        assert_eq!(connection.verified, verified);
        assert_eq!(connection.app_name, name);
        assert_eq!(connection.family, known.family);
        assert!(connection.created_at.is_some());
    }
}

#[laravel::test(app = application)]
async fn pending_helper_records_the_authorization_and_state() {
    let fixtures = McpOAuth::testing();
    let client = fixtures
        .client(
            Registration::Dcr,
            &ClientMetadata {
                client_id: "mcp_c_pending".into(),
                family: "example".into(),
                redirect_uris: vec!["https://client.example/callback".into()],
                name: None,
                client_uri: None,
                logo_uri: None,
            },
        )
        .await
        .unwrap();
    let authorization = Authorization {
        redirect_uri: client.redirect_uris[0].clone(),
        code_challenge: "A".repeat(43),
        scopes: vec!["mcp".into()],
        resource: Some(format!("{ORIGIN}/tenant/api/mcp")),
    };
    let id = fixtures
        .pending(&client, &authorization, Some("keep"))
        .await
        .unwrap();
    let store = laravel::resolve::<Store>().await.unwrap();
    let pending = store
        .find_live_pending(&id, laravel::now().timestamp())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.state.as_deref(), Some("keep"));
    assert_eq!(pending.client_id, client.id);
    assert_eq!(pending.authorization.resource, authorization.resource);
    assert_eq!(pending.authorization.code_challenge, authorization.code_challenge);
}

#[laravel::test(app = application)]
async fn malformed_or_oversized_input_cannot_reach_the_handler(app: Application) {
    error(&rpc(&app, "/mcp", "{").await, 400, "invalid_request");
    rpc(&app, "/bounded", DISCOVER)
        .await
        .assert_status(413)
        .assert_header_missing("www-authenticate");
}

#[tokio::test]
async fn the_token_grant_client_and_user_are_read_from_the_writer() {
    let directory = tempfile::tempdir().unwrap();
    let writer = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("writer.sqlite").display()
    );
    let reader = format!(
        "sqlite://{}?mode=rwc",
        directory.path().join("reader.sqlite").display()
    );
    let app = builder()
        .with_config(move |config, _| {
            let mut connection = ConnectionConfig::new(writer.clone());
            connection.write = Some(Endpoint::new(writer));
            connection.read = Some(Endpoint::new(reader));
            connection.sticky = false;
            config.database.default = "primary".to_owned();
            config
                .database
                .connections
                .insert("primary".to_owned(), connection);
        })
        .create();
    app.command("migrate").await.assert_successful();
    let tokens = app
        .scope(async || {
            db::query!("create table writer_only_users (id integer primary key)")
                .statement()
                .await
                .unwrap();
            db::table("writer_only_users")
                .insert(values! { id: 4 })
                .await
                .unwrap();
            assert!(db::table("writer_only_users").exists().await.is_err());
            token(4).await
        })
        .await;
    rpc(&app, "/identity", CALL)
        .token(&tokens.access)
        .await
        .assert_ok()
        .assert_json_path("user", 4);
}
#[laravel::test(app = application)]
async fn fake_metadata_uses_the_registry_and_validates_the_document(app: Application) {
    use laravel_rust_mcp_oauth::{clients::ClientRegistry, config::McpOAuthConfig};

    let registry = laravel::resolve::<ClientRegistry>().await.unwrap();
    let store = laravel::resolve::<Store>().await.unwrap();
    let config = laravel::config();
    let config = config.section::<McpOAuthConfig>();
    let url = "https://client.example/oauth/metadata.json";
    let fixtures = McpOAuth::testing();
    fixtures
        .fake_metadata(url, json!({ "client_id": "https://wrong.example/metadata.json" }))
        .await
        .unwrap();
    let now = "2026-12-04T12:00:00Z".parse::<Timestamp>().unwrap();
    app.travel_to(now);
    assert!(
        registry
            .resolve(&store, config, url, now)
            .await
            .unwrap()
            .is_none()
    );

    fixtures
        .fake_metadata(
            url,
            json!({ "client_id": url, "redirect_uris": ["https://client.example/callback"] }),
        )
        .await
        .unwrap();
    app.travel(Duration::from_secs(86_400));
    let registration = registry
        .resolve(&store, config, url, laravel::now().timestamp())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(registration.client_id, url);
    assert_eq!(registration.registration, "cimd");
}
