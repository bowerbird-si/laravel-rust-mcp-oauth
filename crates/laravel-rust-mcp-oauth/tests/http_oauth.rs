//! SQLite coverage of the OAuth HTTP routes using Laravel's test client.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use jiff::Timestamp;
use laravel::{
    Application,
    auth::{Authenticatable, UserProvider},
    event,
    foundation::ApplicationBuilder,
    hash::PasswordHash,
    http::Redirect,
    testing::{MakesHttpRequests, TestResponse},
};
use laravel_rust_mcp_oauth::{
    McpOAuth,
    clients::ClientRegistry,
    events::{GrantCreated, GrantRevoked, RefreshTokenReplayed, RevocationReason},
    fetch::{FakeDocuments, FetchError},
    http::UserDisplay,
    protocol::{known_clients::KnownClient, secret},
    provider::McpOAuthServiceProvider,
    store::{Digest, Store},
};
use serde_json::{Value, json};
use url::{Url, form_urlencoded::Serializer};

const CIMD: &str = "https://client.example/client.json";
const CALLBACK: &str = "https://client.example/callback?kept=yes";
const ISSUER: &str = "https://app.example";
const RESOURCE: &str = "https://app.example/mcp";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const STATE: &str = "  state += café  ";

#[derive(Clone)]
struct User(&'static str);

impl Authenticatable for User {
    type Id = String;

    fn auth_id(&self) -> String {
        self.0.into()
    }
    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }
    fn remember_token(&self) -> Option<&str> {
        None
    }
}

#[derive(laravel::event::Event)]
struct GrantHookCalled;

struct Users;

impl UserProvider for Users {
    type User = User;
    async fn find(&self, id: &String) -> laravel::Result<Option<User>> {
        Ok(["jane", "other", "blocked", "callback-removed"]
            .into_iter()
            .find(|candidate| candidate == id)
            .map(User))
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

#[laravel::auth::page(login)]
async fn login() -> &'static str {
    "Log in here"
}

async fn after_login() -> Redirect {
    Redirect::intended(login, ())
}

fn document() -> Vec<u8> {
    json!({"client_id": CIMD, "client_name": "Example", "redirect_uris": [CALLBACK]})
        .to_string()
        .into_bytes()
}

fn provider() -> McpOAuthServiceProvider<Users> {
    let fake = FakeDocuments::default();
    fake.insert(CIMD, Ok(document()));
    McpOAuthServiceProvider::new()
        .with_documents(fake)
        .register_url("/sign-up")
        .scope_label("mcp", "Read the workspace.")
        .protect_name("Example Brand")
        .known_client(KnownClient::redirect_based("Example Client", "example").redirect(CALLBACK))
        .user_display(|_| UserDisplay {
            name: "Jane Van Placeholder".into(),
            email: "jane@app.example".into(),
        })
        .can_approve(|user: User| async move {
            if user.0 == "callback-removed" {
                set_cimd_callback("https://client.example/replacement").await;
            }
            Ok(user.0 != "blocked")
        })
        .on_grant(|grant| async move {
            let store = laravel::resolve::<Store>().await?;
            assert!(store.find_active_grant(&grant.id).await.unwrap().is_some());
            event::dispatch(GrantHookCalled).await
        })
}

fn builder() -> ApplicationBuilder {
    build_at(env!("CARGO_MANIFEST_DIR"))
}

fn build_at(path: &str) -> ApplicationBuilder {
    Application::configure()
        .for_testing(path)
        .with_env("APP_URL", ISSUER)
        .with_env("DATABASE_URL", "sqlite::memory:")
        .with_env("SESSION_DRIVER", "memory")
        .with_env("CACHE_STORE", "memory")
        .with_providers(|providers| {
            providers.add(provider());
        })
        .with_services(|app| {
            app.instance(Users);
        })
        .with_auth(|auth, _| {
            auth.session::<Users>().discover(env!("CARGO_CRATE_NAME"));
        })
        .with_routing(|routes, _| {
            routes.web(|route| {
                route.get("/login", login);
                route.get("/after-login", after_login);
            });
        })
        .refresh_database()
}

fn application() -> Application {
    builder().create()
}

fn requested(client: &str, redirect: &str, overrides: &[(&str, &str)]) -> String {
    let mut params = BTreeMap::from([
        ("response_type", "code"),
        ("client_id", client),
        ("redirect_uri", redirect),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
        ("state", STATE),
        ("resource", RESOURCE),
    ]);
    params.extend(overrides.iter().copied());
    format!(
        "/oauth/authorize?{}",
        Serializer::new(String::new()).extend_pairs(params).finish()
    )
}

fn parameters(response: &TestResponse) -> BTreeMap<String, String> {
    let uri = Url::parse(response.header("location").unwrap()).unwrap();
    uri.query_pairs().into_owned().collect()
}

async fn register(app: &Application, name: &str, callbacks: &[&str]) -> String {
    let response = app.post("/oauth/register").json(json!({
        "client_name": name, "redirect_uris": callbacks, "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"], "token_endpoint_auth_method": "client_secret_post",
        "client_uri": "https://client.example/", "logo_uri": "https://client.example/logo",
        "scope": "mcp offline_access", "application_type": "native"
    })).await;
    response
        .assert_status(201)
        .assert_header("cache-control", "no-store")
        .assert_header_missing("set-cookie");
    let registered = response.json();
    let client = registered["client_id"].as_str().unwrap();
    assert!(client.starts_with("mcp_c_"));
    assert_eq!(registered["token_endpoint_auth_method"], "none");
    assert_eq!(registered["redirect_uris"], json!(callbacks));
    assert_eq!(registered["application_type"], "native");
    assert_eq!(registered["scope"], "mcp offline_access");
    client.to_owned()
}

async fn pending(app: &Application, client: &str, redirect: &str, overrides: &[(&str, &str)]) -> String {
    let response = app.get(requested(client, redirect, overrides)).await;
    response
        .assert_status(303)
        .assert_header("cache-control", "private, no-store");
    let location = response.header("location").unwrap();
    assert_eq!(location.rsplit('/').next().unwrap().len(), 26);
    location.to_owned()
}

async fn decide(app: &Application, path: &str, user: &User, decision: &str) -> TestResponse {
    app.post(path)
        .acting_as(user)
        .header("sec-fetch-site", "same-origin")
        .form([("decision", decision)])
        .await
}

async fn code(app: &Application, client: &str, redirect: &str, overrides: &[(&str, &str)]) -> String {
    let pending = pending(app, client, redirect, overrides).await;
    let response = decide(app, &pending, &User("jane"), "approve").await;
    response
        .assert_status(303)
        .assert_header("referrer-policy", "no-referrer")
        .assert_header("cache-control", "private, no-store");
    let callback = parameters(&response);
    assert_eq!(callback["state"], STATE);
    assert_eq!(callback["iss"], ISSUER);
    callback["code"].clone()
}

async fn exchange(app: &Application, id: &str, code: &str, changes: &[(&str, &str)]) -> TestResponse {
    let mut params = BTreeMap::from([
        ("grant_type", "authorization_code"),
        ("client_id", id),
        ("code", code),
        ("redirect_uri", CALLBACK),
        ("code_verifier", VERIFIER),
    ]);
    params.extend(changes.iter().copied());
    app.post("/oauth/token").form(params).await
}

async fn refresh(app: &Application, id: &str, token: &str, changes: &[(&str, &str)]) -> TestResponse {
    let mut params = BTreeMap::from([
        ("grant_type", "refresh_token"),
        ("client_id", id),
        ("refresh_token", token),
    ]);
    params.extend(changes.iter().copied());
    app.post("/oauth/token").form(params).await
}

async fn revoke(app: &Application, client: &str, token: &str) -> TestResponse {
    app.post("/oauth/revoke")
        .form([("token", token), ("client_id", client)])
        .await
}

fn oauth_error(response: &TestResponse, status: u16, error: &str) {
    response
        .assert_status(status)
        .assert_header("cache-control", "no-store");
    let data = response.json();
    assert_eq!(data["error"], error);
    assert!(
        data["error_description"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );
    assert_eq!(data.as_object().unwrap().len(), 2);
}

fn string<'a>(json: &'a Value, field: &str) -> &'a str {
    json[field].as_str().unwrap()
}

#[laravel::test(app = application)]
async fn metadata_bytes_come_from_config_even_with_a_forged_host(app: Application) {
    let protected = r#"{"resource":"https://app.example/mcp","authorization_servers":["https://app.example"],"scopes_supported":["mcp","offline_access"],"bearer_methods_supported":["header"]}"#;
    let server = concat!(
        r#"{"issuer":"https://app.example","authorization_endpoint":"https://app.example/oauth/authorize","#,
        r#""token_endpoint":"https://app.example/oauth/token","registration_endpoint":"https://app.example/oauth/register","#,
        r#""revocation_endpoint":"https://app.example/oauth/revoke","response_types_supported":["code"],"#,
        r#""grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"#,
        r#""token_endpoint_auth_methods_supported":["none"],"client_id_metadata_document_supported":true,"#,
        r#""authorization_response_iss_parameter_supported":true,"scopes_supported":["mcp","offline_access"]}"#,
    );
    for (path, expected) in [
        ("/.well-known/oauth-protected-resource", protected),
        ("/.well-known/oauth-protected-resource/mcp", protected),
        ("/.well-known/oauth-authorization-server", server),
    ] {
        let response = app
            .get(path)
            .header("host", "spoof.example")
            .header("x-forwarded-host", "other.example")
            .header("x-forwarded-proto", "http")
            .await;
        response
            .assert_ok()
            .assert_header("access-control-allow-origin", "*")
            .assert_header("cache-control", "public, max-age=300")
            .assert_header_missing("set-cookie");
        assert_eq!(response.text(), expected);
    }
}

#[tokio::test]
async fn metadata_and_routes_follow_configuration() {
    let app = builder()
        .with_envs([
            ("MCP_OAUTH_DCR", "false"),
            ("MCP_OAUTH_CIMD", "false"),
            ("MCP_OAUTH_ROUTE_PREFIX", "/connect"),
            ("MCP_OAUTH_RESOURCE_PATH", "/tools/mcp"),
            ("APP_URL", "https://app.example/"),
            ("MCP_OAUTH_SCOPES", "read write"),
        ])
        .create();
    let server = app.get("/.well-known/oauth-authorization-server").await.json();
    assert_eq!(server["issuer"], ISSUER);
    assert_eq!(server["token_endpoint"], "https://app.example/connect/token");
    assert_eq!(server["client_id_metadata_document_supported"], false);
    assert!(server.get("registration_endpoint").is_none());
    app.post("/connect/register")
        .json(json!({}))
        .await
        .assert_status(404);
    app.post("/oauth/token")
        .form([("client_id", "x")])
        .await
        .assert_status(404);
    oauth_error(
        &app.post("/connect/token").form([("client_id", "x")]).await,
        400,
        "invalid_request",
    );
    let protected = app
        .get("/.well-known/oauth-protected-resource/tools/mcp")
        .await
        .json();
    assert_eq!(protected["resource"], "https://app.example/tools/mcp");
    assert_eq!(
        protected["scopes_supported"],
        json!(["read", "write", "offline_access"])
    );
}

#[laravel::test(app = application)]
async fn cimd_and_dcr_complete_the_flow_and_revoke_the_grant(app: Application) {
    let events = event::fake();
    let dcr = register(&app, "Example", &[CALLBACK]).await;
    for (id, revoke_with) in [(CIMD, "access_token"), (&dcr, "refresh_token")] {
        let code = code(&app, id, CALLBACK, &[]).await;
        let response = exchange(&app, id, &code, &[("resource", RESOURCE)]).await;
        response
            .assert_ok()
            .assert_header("cache-control", "no-store")
            .assert_header_missing("set-cookie");
        let pair = response.json();
        assert_eq!(pair["token_type"], "Bearer");
        assert_eq!(pair["expires_in"], 3600);
        assert_eq!(pair["scope"], "mcp offline_access");
        assert!(string(&pair, "access_token").starts_with("mcp_at_"));
        assert!(string(&pair, "refresh_token").starts_with("mcp_rt_"));
        let issued = refresh(&app, id, string(&pair, "refresh_token"), &[]).await;
        let issued = issued
            .assert_ok()
            .assert_header("cache-control", "no-store")
            .json();
        assert_eq!(issued["scope"], pair["scope"]);
        assert_ne!(issued["refresh_token"], pair["refresh_token"]);
        let receipt = revoke(&app, id, string(&issued, revoke_with)).await;
        assert_eq!(
            receipt
                .assert_ok()
                .assert_header("cache-control", "no-store")
                .text(),
            "{}"
        );
        oauth_error(
            &refresh(&app, id, string(&issued, "refresh_token"), &[]).await,
            400,
            "invalid_grant",
        );
        assert_eq!(revoke(&app, id, "mcp_at_unknown").await.assert_ok().text(), "{}");
    }
    events
        .assert_dispatched_times::<GrantCreated>(2)
        .assert_dispatched_times::<GrantHookCalled>(2)
        .assert_dispatched_times::<GrantRevoked>(2);
}

fn application_with_write_scope() -> Application {
    builder().with_env("MCP_OAUTH_SCOPES", "mcp mcp:write").create()
}

async fn assert_independent_scope_approvals(app: &Application, first: &str, second: &str) {
    let events = event::fake();
    let client = register(app, "Example", &[CALLBACK]).await;
    let first_code = code(app, &client, CALLBACK, &[("scope", first)]).await;
    let second_code = code(app, &client, CALLBACK, &[("scope", second)]).await;

    for (approval, scopes) in [(&first_code, first), (&second_code, second)] {
        let response = exchange(app, &client, approval, &[]).await;
        let tokens = response.assert_ok().assert_json_path("scope", scopes).json();
        assert_eq!(
            tokens["refresh_token"].is_string(),
            scopes.contains("offline_access")
        );
        if scopes.contains("offline_access") {
            refresh(app, &client, string(&tokens, "refresh_token"), &[])
                .await
                .assert_ok()
                .assert_json_path("scope", scopes);
        }
    }
    events.assert_dispatched_times::<GrantCreated>(2);
}

#[laravel::test(app = application_with_write_scope)]
async fn a_narrower_approval_keeps_its_own_scope_set(app: Application) {
    assert_independent_scope_approvals(&app, "mcp mcp:write offline_access", "mcp").await;
}

#[laravel::test(app = application_with_write_scope)]
async fn a_broader_approval_keeps_its_own_scope_set(app: Application) {
    assert_independent_scope_approvals(&app, "mcp", "mcp mcp:write offline_access").await;
}

#[laravel::test(app = application)]
async fn an_approval_redirect_redacts_the_code_in_debug(app: Application) {
    let path = pending(&app, CIMD, CALLBACK, &[]).await;
    let response = decide(&app, &path, &User("jane"), "approve").await;
    response.assert_status(303);
    let params = parameters(&response);
    assert!(response.headers()["location"].is_sensitive());
    assert!(!format!("{response:?}").contains(&params["code"]));
}

#[laravel::test(app = application)]
async fn a_denial_redirect_redacts_state_in_debug(app: Application) {
    let state = "unique-denied-callback-state";
    let path = pending(&app, CIMD, CALLBACK, &[("state", state)]).await;
    let response = decide(&app, &path, &User("jane"), "deny").await;
    response.assert_status(303);
    let params = parameters(&response);
    assert_eq!(params["error"], "access_denied");
    assert_eq!(params["state"], state);
    assert!(response.headers()["location"].is_sensitive());
    assert!(!format!("{response:?}").contains(state));
}

async fn set_cimd_callback(callback: &str) {
    let store = laravel::resolve::<Store>().await.unwrap();
    let client = store.find_client(CIMD).await.unwrap().unwrap();
    store
        .upsert_cimd_client(
            &laravel_rust_mcp_oauth::store::ClientMetadata {
                client_id: client.client_id,
                name: client.name,
                client_uri: client.client_uri,
                logo_uri: client.logo_uri,
                family: client.family,
                redirect_uris: vec![callback.to_owned()],
            },
            laravel::now().timestamp(),
        )
        .await
        .unwrap();
}

#[laravel::test(app = application)]
async fn approval_refuses_a_callback_removed_during_the_approval_hook(app: Application) {
    let events = event::fake();
    let path = pending(&app, CIMD, CALLBACK, &[]).await;
    decide(&app, &path, &User("callback-removed"), "approve")
        .await
        .assert_status(400)
        .assert_header_missing("location")
        .assert_see("Connection problem");
    events
        .assert_not_dispatched::<GrantCreated>()
        .assert_not_dispatched::<GrantHookCalled>();
}

#[laravel::test(app = application)]
async fn code_exchange_refuses_a_callback_removed_after_approval(app: Application) {
    let code = code(&app, CIMD, CALLBACK, &[]).await;
    set_cimd_callback("https://client.example/replacement").await;
    oauth_error(&exchange(&app, CIMD, &code, &[]).await, 400, "invalid_grant");

    set_cimd_callback(CALLBACK).await;
    oauth_error(&exchange(&app, CIMD, &code, &[]).await, 400, "invalid_grant");
}

#[laravel::test(app = application)]
async fn refresh_rejects_strict_subsets_without_spending_the_token(app: Application) {
    let code = code(&app, CIMD, CALLBACK, &[]).await;
    let pair = exchange(&app, CIMD, &code, &[]).await.assert_ok().json();
    let token = string(&pair, "refresh_token");

    let response = refresh(&app, CIMD, token, &[("scope", "mcp")]).await;
    oauth_error(&response, 400, "invalid_scope");
    response.assert_json_path("error_description", "This server issues the grant's full scopes.");
    let wider = refresh(&app, CIMD, token, &[("scope", "mcp offline_access extra")]).await;
    oauth_error(&wider, 400, "invalid_scope");
    let rotated = refresh(&app, CIMD, token, &[("scope", "offline_access mcp")])
        .await
        .assert_ok()
        .assert_json_path("scope", "mcp offline_access")
        .json();
    refresh(&app, CIMD, string(&rotated, "refresh_token"), &[])
        .await
        .assert_ok()
        .assert_json_path("scope", "mcp offline_access");
}

#[laravel::test(app = application)]
async fn refresh_treats_an_empty_scope_as_omitted(app: Application) {
    let code = code(&app, CIMD, CALLBACK, &[]).await;
    let pair = exchange(&app, CIMD, &code, &[]).await.assert_ok().json();

    refresh(&app, CIMD, string(&pair, "refresh_token"), &[("scope", "")])
        .await
        .assert_ok()
        .assert_json_path("scope", "mcp offline_access");
}

#[laravel::test(app = application)]
async fn connections_expose_the_approved_scopes(app: Application) {
    let code = code(&app, CIMD, CALLBACK, &[]).await;
    exchange(&app, CIMD, &code, &[]).await.assert_ok();
    let connections = McpOAuth::connections(&User("jane")).await.unwrap();
    assert_eq!(connections.len(), 1);
    assert_eq!(connections[0].scopes, ["mcp", "offline_access"]);
}

#[laravel::test(app = application)]
async fn retry_replaces_the_unused_successor_and_replay_revokes_the_grant(app: Application) {
    app.travel_to("2026-12-04T12:00:00Z".parse::<Timestamp>().unwrap());
    let events = event::fake();
    let code = code(&app, CIMD, CALLBACK, &[]).await;
    let original = exchange(&app, CIMD, &code, &[]).await.assert_ok().json();
    let old = string(&original, "refresh_token");
    let successor = refresh(&app, CIMD, old, &[]).await.assert_ok().json();
    app.travel_to("2026-12-04T12:02:00Z".parse::<Timestamp>().unwrap());
    let retry = refresh(&app, CIMD, old, &[]).await.assert_ok().json();
    assert_ne!(successor["refresh_token"], retry["refresh_token"]);
    let store = laravel::resolve::<Store>().await.unwrap();
    let superseded = Digest::from_hex(secret::digest(string(&successor, "access_token"))).unwrap();
    assert!(
        store
            .find_access(&superseded)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    events.assert_dispatched_times::<RefreshTokenReplayed>(0);

    app.travel_to("2026-12-04T12:02:01Z".parse::<Timestamp>().unwrap());
    oauth_error(&refresh(&app, CIMD, old, &[]).await, 400, "invalid_grant");
    oauth_error(
        &refresh(&app, CIMD, string(&retry, "refresh_token"), &[]).await,
        400,
        "invalid_grant",
    );
    events
        .assert_dispatched_times::<RefreshTokenReplayed>(1)
        .assert_dispatched_where::<GrantRevoked>(|revoked| revoked.reason == RevocationReason::Replay);
}

#[laravel::test(app = application)]
async fn code_reuse_revokes_descendants_and_wrong_verifier_spends_a_code(app: Application) {
    let first = code(&app, CIMD, CALLBACK, &[]).await;
    let pair = exchange(&app, CIMD, &first, &[]).await.assert_ok().json();
    let rotated = refresh(&app, CIMD, string(&pair, "refresh_token"), &[])
        .await
        .assert_ok()
        .json();
    oauth_error(&exchange(&app, CIMD, &first, &[]).await, 400, "invalid_grant");

    let digest = Digest::from_hex(secret::digest(string(&rotated, "access_token"))).unwrap();
    let store = laravel::resolve::<Store>().await.unwrap();
    assert!(
        store
            .find_access(&digest)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );

    let next = code(&app, CIMD, CALLBACK, &[]).await;
    oauth_error(
        &exchange(&app, CIMD, &next, &[("code_verifier", &"x".repeat(43))]).await,
        400,
        "invalid_grant",
    );
    oauth_error(&exchange(&app, CIMD, &next, &[]).await, 400, "invalid_grant");
}

#[laravel::test(app = application)]
async fn a_different_registered_redirect_uri_spends_the_code(app: Application) {
    let alternate = "https://client.example/other-callback";
    let client = register(&app, "Example", &[CALLBACK, alternate]).await;
    let code = code(&app, &client, CALLBACK, &[]).await;

    oauth_error(
        &exchange(&app, &client, &code, &[("redirect_uri", alternate)]).await,
        400,
        "invalid_grant",
    );
    oauth_error(&exchange(&app, &client, &code, &[]).await, 400, "invalid_grant");
}

#[laravel::test(app = application)]
async fn revocation_requires_a_nonblank_client_id(app: Application) {
    let events = event::fake();
    let code = code(&app, CIMD, CALLBACK, &[]).await;
    let pair = exchange(&app, CIMD, &code, &[]).await.assert_ok().json();

    let response = app
        .post("/oauth/revoke")
        .form([("token", string(&pair, "access_token"))])
        .await;
    oauth_error(&response, 400, "invalid_request");
    for client_id in ["", " \t\r\n ", "\u{2003}"] {
        let response = revoke(&app, client_id, string(&pair, "access_token")).await;
        oauth_error(&response, 400, "invalid_request");
    }
    refresh(&app, CIMD, string(&pair, "refresh_token"), &[])
        .await
        .assert_ok();
    events.assert_not_dispatched::<GrantRevoked>();
}

#[laravel::test(app = application)]
async fn revocation_ignores_expired_access_and_refresh_tokens(app: Application) {
    let events = event::fake();
    app.travel_to("2026-12-04T12:00:00Z".parse::<Timestamp>().unwrap());
    let code = code(&app, CIMD, CALLBACK, &[]).await;
    let pair = exchange(&app, CIMD, &code, &[]).await.assert_ok().json();
    let store = laravel::resolve::<Store>().await.unwrap();
    let access = string(&pair, "access_token");
    let refresh_token = string(&pair, "refresh_token");
    let digest = Digest::from_hex(secret::digest(access)).unwrap();
    let token = store.find_access(&digest).await.unwrap().unwrap();

    for (presented, expiry) in [
        (access, token.access_expires_at),
        (refresh_token, token.refresh_expires_at.unwrap()),
    ] {
        app.travel_to(expiry);
        assert_eq!(revoke(&app, CIMD, presented).await.assert_ok().json(), json!({}));
        assert!(store.find_active_grant(&token.grant_id).await.unwrap().is_some());
        assert!(
            store
                .find_access(&digest)
                .await
                .unwrap()
                .unwrap()
                .revoked_at
                .is_none()
        );
    }
    events.assert_not_dispatched::<GrantRevoked>();
}

#[laravel::test(app = application)]
async fn revocation_ignores_rotated_tokens_and_keeps_the_successor_usable(app: Application) {
    let events = event::fake();
    let code = code(&app, CIMD, CALLBACK, &[]).await;
    let pair = exchange(&app, CIMD, &code, &[]).await.assert_ok().json();
    let successor = refresh(&app, CIMD, string(&pair, "refresh_token"), &[])
        .await
        .assert_ok()
        .json();

    for name in ["access_token", "refresh_token"] {
        let response = revoke(&app, CIMD, string(&pair, name)).await;
        assert_eq!(response.assert_ok().json(), json!({}));
    }
    refresh(&app, CIMD, string(&successor, "refresh_token"), &[])
        .await
        .assert_ok();
    events.assert_not_dispatched::<GrantRevoked>();
}

#[laravel::test(app = application)]
async fn revocation_by_another_client_ignores_both_token_types(app: Application) {
    let owner = register(&app, "Example", &[CALLBACK]).await;
    let other = register(&app, "Other", &[CALLBACK]).await;
    let code = code(&app, &owner, CALLBACK, &[]).await;
    let pair = exchange(&app, &owner, &code, &[]).await.assert_ok().json();
    let access = string(&pair, "access_token");
    let refresh_token = string(&pair, "refresh_token");

    for token in [access, refresh_token] {
        let response = revoke(&app, &other, token).await;
        assert_eq!(response.assert_ok().json(), json!({}));
    }
    let store = laravel::resolve::<Store>().await.unwrap();
    let digest = Digest::from_hex(secret::digest(access)).unwrap();
    assert!(
        store
            .find_access(&digest)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
    refresh(&app, &owner, refresh_token, &[]).await.assert_ok();
}

#[laravel::test(app = application)]
async fn a_refresh_token_stops_working_at_its_exact_expiry(app: Application) {
    let start = "2026-12-04T12:00:00Z".parse::<Timestamp>().unwrap();
    app.travel_to(start);
    let mut refresh_tokens = Vec::new();
    for _ in 0..2 {
        let code = code(&app, CIMD, CALLBACK, &[]).await;
        let pair = exchange(&app, CIMD, &code, &[]).await.assert_ok().json();
        refresh_tokens.push(string(&pair, "refresh_token").to_owned());
    }
    let expiry = start
        .checked_add(jiff::SignedDuration::from_secs(180 * 86_400))
        .unwrap();
    app.travel_to(expiry.checked_sub(jiff::SignedDuration::from_secs(1)).unwrap());
    refresh(&app, CIMD, &refresh_tokens[0], &[]).await.assert_ok();
    app.travel_to(expiry);
    oauth_error(
        &refresh(&app, CIMD, &refresh_tokens[1], &[]).await,
        400,
        "invalid_grant",
    );
}

#[laravel::test(app = application)]
async fn trusted_errors_preserve_state_query_and_issuer_and_validate_the_resource(app: Application) {
    let response = app
        .get(requested(
            CIMD,
            CALLBACK,
            &[("resource", "https://wrong.example/mcp")],
        ))
        .await;
    let params = parameters(
        response
            .assert_status(303)
            .assert_header("referrer-policy", "no-referrer"),
    );
    assert_eq!(params["state"], STATE);
    assert_eq!(params["iss"], ISSUER);
    assert_eq!(params["kept"], "yes");
    assert_eq!(params["error"], "invalid_target");
    let invalid_pkce = app
        .get(requested(CIMD, CALLBACK, &[("code_challenge_method", "plain")]))
        .await;
    assert_eq!(parameters(&invalid_pkce)["error"], "invalid_request");

    let wrong = code(&app, CIMD, CALLBACK, &[]).await;
    oauth_error(
        &exchange(&app, CIMD, &wrong, &[("resource", "https://wrong.example")]).await,
        400,
        "invalid_target",
    );
    oauth_error(&exchange(&app, CIMD, &wrong, &[]).await, 400, "invalid_grant");
    let valid = code(&app, CIMD, CALLBACK, &[]).await;
    let pair = exchange(&app, CIMD, &valid, &[]).await.assert_ok().json();
    let refresh_token = string(&pair, "refresh_token");
    oauth_error(
        &refresh(
            &app,
            CIMD,
            refresh_token,
            &[("resource", "https://wrong.example")],
        )
        .await,
        400,
        "invalid_target",
    );
    oauth_error(
        &refresh(&app, CIMD, refresh_token, &[("scope", "mcp write")]).await,
        400,
        "invalid_scope",
    );
    refresh(&app, CIMD, refresh_token, &[("resource", RESOURCE)])
        .await
        .assert_ok();
}

#[laravel::test(app = application)]
async fn untrusted_errors_render_the_problem_page_without_redirecting(app: Application) {
    for (id, callback, status) in [
        ("unknown", CALLBACK, 401),
        (CIMD, "https://evil.example/steal", 400),
        (CIMD, "https://client.example/callback?iss=spoof", 400),
    ] {
        app.get(requested(id, callback, &[]))
            .await
            .assert_status(status)
            .assert_see("Connection problem")
            .assert_header_missing("location")
            .assert_header("cache-control", "private, no-store");
    }
}

#[laravel::test(app = application)]
async fn approval_uses_the_selected_callback_and_applies_csrf_and_security_headers(app: Application) {
    let dcr = register(
        &app,
        "Open AI Helper",
        &[
            CALLBACK,
            "https://other.example/callback",
            "http://127.0.0.1/callback",
        ],
    )
    .await;
    let verified = pending(&app, &dcr, CALLBACK, &[]).await;
    app.get(&verified)
        .acting_as(&User("jane"))
        .await
        .assert_ok()
        .assert_header("content-security-policy", "frame-ancestors 'none'")
        .assert_header("x-frame-options", "DENY")
        .assert_header("referrer-policy", "same-origin")
        .assert_header("cache-control", "private, no-store")
        .assert_see("Example Client")
        .assert_see("Its details come from")
        .assert_see("Jane Van Placeholder")
        .assert_see("Read the workspace.")
        .assert_see_html(r#"name="_token""#);

    let lookalike = pending(&app, &dcr, "https://other.example/callback", &[]).await;
    app.get(&lookalike)
        .await
        .assert_ok()
        .assert_see("other.example")
        .assert_see("Cancel this request.");
    let local = pending(&app, &dcr, "http://127.0.0.1:9922/callback", &[]).await;
    app.get(local)
        .await
        .assert_ok()
        .assert_see("a program on this computer");

    app.post(&verified)
        .acting_as(&User("jane"))
        .header("sec-fetch-site", "cross-site")
        .form([("decision", "approve")])
        .await
        .assert_status(403)
        .assert_header("x-csrf-error", "token-mismatch");
    app.get(&verified)
        .acting_as(&User("blocked"))
        .await
        .assert_see("approve connections.")
        .assert_dont_see_html(r#"value="approve""#);
    decide(&app, &verified, &User("blocked"), "approve")
        .await
        .assert_status(403);
    let response = decide(&app, &verified, &User("jane"), "deny").await;
    let denied = parameters(response.assert_status(303));
    assert_eq!(denied["error"], "access_denied");
    assert_eq!(denied["state"], STATE);
    assert_eq!(denied["iss"], ISSUER);
    decide(&app, &verified, &User("jane"), "approve")
        .await
        .assert_status(400);
}

#[laravel::test(app = application)]
async fn a_dcr_registration_using_the_grok_callback_cannot_verify_as_cursor(app: Application) {
    let callback = "https://grok.com/connectors-oauth-exchange-code/";
    let client = register(&app, "Cursor", &[callback]).await;
    let path = pending(&app, &client, callback, &[]).await;
    app.get(path)
        .await
        .assert_ok()
        .assert_see("grok.com")
        .assert_see("Cancel this request.")
        .assert_dont_see("Cursor wants to use");

    let cursor = "https://cursor.com/oauth/mcp-client.json";
    let registry = laravel::resolve::<ClientRegistry>().await.unwrap();
    registry.fake_metadata(
        cursor,
        Ok(include_bytes!("fixtures/clients/cursor.json").to_vec()),
    );
    let path = pending(&app, cursor, callback, &[]).await;
    app.get(path)
        .await
        .assert_ok()
        .assert_see("Cursor wants to use")
        .assert_see("Its details come from cursor.com")
        .assert_dont_see("Cancel this request.");
}

#[laravel::test(app = application)]
async fn known_native_callbacks_show_a_local_program_claim(app: Application) {
    let codex = "https://chatgpt.com/oauth/codex/client.json";
    let cursor = "cursor://anysphere.cursor-mcp/oauth/callback";
    let registry = laravel::resolve::<ClientRegistry>().await.unwrap();
    registry.fake_metadata(codex, Ok(include_bytes!("fixtures/clients/codex.json").to_vec()));
    let cursor_id = register(&app, "Cursor", &[cursor]).await;

    for (id, redirect, claim) in [
        (codex, "http://127.0.0.1:9922/callback", "Codex"),
        (cursor_id.as_str(), cursor, "Cursor"),
    ] {
        let path = pending(&app, id, redirect, &[]).await;
        app.get(path)
            .await
            .assert_ok()
            .assert_see("Connect a program on this computer to ")
            .assert_see(&format!(
                "It says it is {claim}. Only continue if you just started it yourself."
            ))
            .assert_dont_see("Cancel this request.");
    }
}

#[laravel::test(app = application)]
async fn guest_continue_returns_to_the_approval_and_switch_signs_out(app: Application) {
    let pending = pending(&app, CIMD, CALLBACK, &[]).await;
    let resume = format!("{pending}/continue");
    app.get(&pending)
        .await
        .assert_see("Log in")
        .assert_see("Create an account")
        .assert_see_html(&format!("href=\"{resume}\""))
        .assert_see_html("href=\"/sign-up\"");
    let guest = app.get(&resume).await;
    guest.assert_redirect_to("https://app.example/login");
    let cookie_name = laravel::config().session.cookie.clone();
    let session = guest.cookie(&cookie_name).unwrap();
    app.get("/after-login")
        .cookie(&cookie_name, session)
        .await
        .assert_redirect_to(format!("{ISSUER}{resume}"));
    app.get(&resume)
        .acting_as(&User("jane"))
        .await
        .assert_redirect_to(&pending);
    let switch = decide(&app, &pending, &User("jane"), "switch").await;
    switch.assert_redirect_to(&pending);
    app.get(&pending)
        .cookie(&cookie_name, switch.cookie(&cookie_name).unwrap())
        .await
        .assert_ok()
        .assert_see("Log in");
}

#[tokio::test]
async fn rate_limits_run_before_fetch_and_allow_separate_accounts() {
    let app = builder()
        .with_envs([
            ("MCP_OAUTH_AUTHORIZATIONS_PER_HOUR", "1"),
            ("MCP_OAUTH_REGISTRATIONS_PER_HOUR", "1"),
            ("MCP_OAUTH_TOKENS_PER_MINUTE", "1"),
            ("MCP_OAUTH_APPROVALS_PER_HOUR", "1"),
        ])
        .create();
    let dcr = register(&app, "Sample", &[CALLBACK]).await;
    let limited = app.post("/oauth/register").json(json!({})).await;
    oauth_error(
        limited.assert_header_present("retry-after"),
        429,
        "temporarily_unavailable",
    );

    let pending = pending(&app, &dcr, CALLBACK, &[]).await;
    let limit = app
        .get(requested(CIMD, CALLBACK, &[]))
        .header("x-forwarded-for", "198.51.100.12")
        .await;
    limit.assert_status(429).assert_header_present("retry-after");
    app.scope(async || {
        let store = laravel::resolve::<Store>().await.unwrap();
        assert!(store.find_client(CIMD).await.unwrap().is_none());
    })
    .await;
    decide(&app, &pending, &User("jane"), "switch")
        .await
        .assert_redirect();
    decide(&app, &pending, &User("jane"), "approve")
        .await
        .assert_status(429)
        .assert_header_present("retry-after");
    let issued = decide(&app, &pending, &User("other"), "approve").await;
    let code = &parameters(issued.assert_status(303))["code"];
    exchange(&app, &dcr, code, &[]).await.assert_ok();
    let limited = exchange(&app, CIMD, code, &[]).await;
    oauth_error(
        limited.assert_header_present("retry-after"),
        429,
        "temporarily_unavailable",
    );
}

#[tokio::test]
async fn revocation_has_its_own_per_address_minute_limit() {
    let app = builder().with_env("MCP_OAUTH_TOKENS_PER_MINUTE", "1").create();
    app.travel_to("2026-12-04T12:00:00Z".parse::<Timestamp>().unwrap());
    let first = [198, 51, 100, 1];
    let other = [198, 51, 100, 2];
    let revocation = |address: [u8; 4]| {
        app.post("/oauth/revoke")
            .with_ip(std::net::Ipv4Addr::from(address))
            .form([("token", "unknown"), ("client_id", CIMD)])
    };

    let response = app
        .post("/oauth/token")
        .with_ip(std::net::Ipv4Addr::from(first))
        .form([("grant_type", "refresh_token")])
        .await;
    oauth_error(&response, 401, "invalid_client");
    revocation(first).await.assert_ok();
    oauth_error(
        revocation(first).await.assert_header("retry-after", "60"),
        429,
        "temporarily_unavailable",
    );
    revocation(other).await.assert_ok();

    // Round up the remaining 2.5 seconds and never send a zero-second delay.
    for (time, seconds) in [
        ("2026-12-04T12:00:57.5Z", "3"),
        ("2026-12-04T12:00:59.9995Z", "1"),
    ] {
        app.travel_to(time.parse::<Timestamp>().unwrap());
        revocation(first)
            .await
            .assert_status(429)
            .assert_header("retry-after", seconds);
    }
}

#[laravel::test(app = application)]
async fn cimd_cache_uses_a_bounded_stale_copy_only_for_transient_failures(app: Application) {
    let clients = laravel::resolve::<ClientRegistry>().await.unwrap();
    app.travel_to("2026-12-04T12:00:00Z".parse::<Timestamp>().unwrap());
    let first = pending(&app, CIMD, CALLBACK, &[]).await;
    assert!(clients.fake_metadata(CIMD, Err(FetchError::Permanent)));
    pending(&app, CIMD, CALLBACK, &[]).await;
    app.travel_to("2026-12-05T12:00:00Z".parse::<Timestamp>().unwrap());
    clients.fake_metadata(CIMD, Err(FetchError::Transient));
    pending(&app, CIMD, CALLBACK, &[]).await;
    app.get(first).await.assert_status(400);

    app.travel_to("2026-12-11T12:00:00Z".parse::<Timestamp>().unwrap());
    app.get(requested(CIMD, CALLBACK, &[])).await.assert_status(401);
    clients.fake_metadata(CIMD, Ok(document()));
    pending(&app, CIMD, CALLBACK, &[]).await;
    app.travel_to("2026-12-12T12:00:00Z".parse::<Timestamp>().unwrap());
    clients.fake_metadata(CIMD, Err(FetchError::Permanent));
    app.get(requested(CIMD, CALLBACK, &[])).await.assert_status(401);
    clients.fake_metadata(CIMD, Err(FetchError::Transient));
    app.get(requested(CIMD, CALLBACK, &[])).await.assert_status(401);

    clients.fake_metadata(CIMD, Ok(document()));
    app.get(requested(CIMD, CALLBACK, &[])).await.assert_status(401);
    app.travel_to("2026-12-13T12:00:00Z".parse::<Timestamp>().unwrap());
    pending(&app, CIMD, CALLBACK, &[]).await;
    app.travel_to("2026-12-14T12:00:00Z".parse::<Timestamp>().unwrap());
    clients.fake_metadata(CIMD, Ok(b"{}".to_vec()));
    app.get(requested(CIMD, CALLBACK, &[])).await.assert_status(401);
    clients.fake_metadata(CIMD, Err(FetchError::Transient));
    app.get(requested(CIMD, CALLBACK, &[])).await.assert_status(401);
}

#[laravel::test(app = application)]
async fn machine_errors_use_oauth_json_and_storage_outages_use_503(app: Application) {
    oauth_error(
        &app.post("/oauth/token")
            .form([("grant_type", "refresh_token")])
            .await,
        401,
        "invalid_client",
    );
    oauth_error(
        &app.post("/oauth/token")
            .form([("grant_type", "password"), ("client_id", "client")])
            .await,
        400,
        "unsupported_grant_type",
    );
    oauth_error(
        &app.post("/oauth/token").json(json!({})).await,
        400,
        "invalid_request",
    );
    oauth_error(
        &app.post("/oauth/register")
            .body("{")
            .header("content-type", "application/json")
            .await,
        400,
        "invalid_client_metadata",
    );
    oauth_error(&revoke(&app, CIMD, "").await, 400, "invalid_request");

    let client = register(&app, "Example", &[CALLBACK]).await;
    laravel::db::default_connection()
        .unwrap()
        .schema()
        .drop("mcp_tokens")
        .await
        .unwrap();
    oauth_error(
        &refresh(&app, &client, "known-shaped-token", &[]).await,
        503,
        "temporarily_unavailable",
    );
}

#[tokio::test]
async fn the_app_can_override_both_namespaced_views() {
    let dir = tempfile::tempdir().unwrap();
    let views = dir.path().join("resources/views/vendor/mcp-oauth");
    std::fs::create_dir_all(&views).unwrap();
    std::fs::write(views.join("approve.html"), "{{ app.host }}: {{ app.verdict }}").unwrap();
    std::fs::write(views.join("problem.html"), "App problem: {{ error }}").unwrap();
    let app = build_at(dir.path().to_str().unwrap()).create();

    let other = "https://other.example/callback";
    let client = register(&app, "Example Partner", &[other]).await;
    let pending = pending(&app, &client, other, &[]).await;
    let approval = app.get(&pending).await;
    assert_eq!(approval.assert_ok().text(), "other.example: Unreviewed");

    let problem = app.get(requested("unknown", CALLBACK, &[])).await;
    assert_eq!(problem.assert_status(401).text(), "App problem: invalid_client");
}

#[laravel::test(app = application)]
async fn concurrent_approvals_only_issue_one_code_and_call_the_hook_once(app: Application) {
    let events = event::fake();
    let path = pending(&app, CIMD, CALLBACK, &[]).await;
    let first = User("jane");
    let second = User("other");
    let (a, b) = tokio::join!(
        decide(&app, &path, &first, "approve"),
        decide(&app, &path, &second, "approve")
    );
    let successful = if a.header("location").is_some() {
        b.assert_status(400);
        a
    } else {
        a.assert_status(400);
        b
    };
    assert!(parameters(successful.assert_status(303)).contains_key("code"));
    events
        .assert_dispatched_times::<GrantCreated>(1)
        .assert_dispatched_times::<GrantHookCalled>(1);
}

#[laravel::test(app = application)]
async fn omitted_and_empty_authorize_scopes_issue_refresh_tokens_but_explicit_mcp_does_not(app: Application) {
    for (request, expected_scope, has_refresh) in [
        (&[][..], "mcp offline_access", true),
        (&[("scope", "")][..], "mcp offline_access", true),
        (&[("scope", "mcp")][..], "mcp", false),
    ] {
        let code = code(&app, CIMD, CALLBACK, request).await;
        let issued = exchange(&app, CIMD, &code, &[]).await.assert_ok().json();
        assert_eq!(issued["scope"], expected_scope);
        if has_refresh {
            assert!(issued["refresh_token"].is_string());
        } else {
            assert!(issued.get("refresh_token").is_none());
        }
    }
}

#[laravel::test(app = application)]
async fn unknown_scopes_default_and_expired_codes_are_spent(app: Application) {
    let start = "2026-12-04T12:00:00Z".parse::<Timestamp>().unwrap();
    app.travel_to(start);
    let short = code(&app, CIMD, CALLBACK, &[("scope", "unrecognised")]).await;
    let valid = exchange(&app, CIMD, &short, &[]).await.assert_ok().json();
    assert_eq!(valid["scope"], "mcp");
    assert!(valid.get("refresh_token").is_none());

    let expiring = code(&app, CIMD, CALLBACK, &[("scope", "unrecognised")]).await;
    app.travel_to("2026-12-04T12:06:00Z".parse::<Timestamp>().unwrap());
    oauth_error(&exchange(&app, CIMD, &expiring, &[]).await, 400, "invalid_grant");
    let spent_at = laravel::db::table("mcp_authorization_codes")
        .filter(laravel::db::col("code_hash").eq(secret::digest(&expiring)))
        .value::<Option<Timestamp>>("used_at")
        .await
        .unwrap();
    assert!(spent_at.flatten().is_some());
}
