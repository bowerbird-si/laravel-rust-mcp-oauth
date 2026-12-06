//! Verified recipes from `docs/cookbook.md`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use laravel::Application;
use laravel::auth::{Authenticatable, UserProvider};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::http::{Json, Request};
use laravel::testing::MakesHttpRequests;
use laravel_rust_mcp_oauth::{
    McpAuthenticate, McpGrant, McpOAuth, McpOAuthServiceProvider, McpUser, UserDisplay,
    protocol::known_clients::KnownClient,
};
use serde_json::{Value, json};

#[derive(Clone)]
struct User {
    id: u64,
    display_name: String,
    account_handle: String,
    active: bool,
}

impl Authenticatable for User {
    type Id = u64;

    fn auth_id(&self) -> Self::Id {
        self.id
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
        Ok(match *id {
            1 => Some(User {
                id: 1,
                display_name: "Example User".into(),
                account_handle: "example-account".into(),
                active: true,
            }),
            2 => Some(User {
                id: 2,
                display_name: "Disabled".into(),
                account_handle: "disabled-account".into(),
                active: false,
            }),
            _ => None,
        })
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

async fn mcp_handler(request: Request) -> Json<Value> {
    let body = request.content().map_or(&[][..], |bytes| bytes.as_ref());
    Json(json!({ "jsonrpc": "2.0", "ok": !body.is_empty(), "id": 1 }))
}

async fn whoami(grant: McpGrant, McpUser(user): McpUser<User>) -> Json<Value> {
    Json(json!({
        "user_id": user.id,
        "client_id": grant.client_id(),
        "scopes": grant.scopes(),
        "can_write": grant.can("mcp:write"),
    }))
}

async fn write_handler(grant: McpGrant) -> Json<Value> {
    Json(json!({ "written_by": grant.user_id() }))
}

fn builder() -> ApplicationBuilder {
    let provider = McpOAuthServiceProvider::<Users>::new()
        .user_display(|user: &User| UserDisplay {
            name: user.display_name.clone(),
            email: user.account_handle.clone(),
        })
        .scope_label("mcp", "Read your workspace items")
        .scope_label("mcp:write", "Create and edit workspace items")
        .protect_name("Acme Workspace")
        .known_client(KnownClient::cimd(
            "https://assistant.example/client.json",
            "Example Assistant",
        ))
        .can_approve(|user: User| async move { Ok(user.active) })
        .can_use(|user: User| async move { Ok(user.active) });

    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", "sqlite::memory:")
        .with_env("APP_URL", "https://app.example")
        .with_services(|app| {
            app.instance(Users);
        })
        .with_providers(move |providers| {
            providers.add(provider);
        })
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route.post("/mcp", mcp_handler).middleware(
                    McpAuthenticate::<User>::new()
                        .allow_guest_methods(["server/discover"])
                        .require_scopes(["mcp"]),
                );
                route
                    .post("/mcp/whoami", whoami)
                    .middleware(McpAuthenticate::<User>::new());
                route
                    .post("/mcp/write", write_handler)
                    .middleware(McpAuthenticate::<User>::new().require_scopes(["mcp", "mcp:write"]));
            });
        })
}

fn app() -> Application {
    builder().refresh_database().create()
}

fn active_user() -> User {
    User {
        id: 1,
        display_name: "Example User".into(),
        account_handle: "example-account".into(),
        active: true,
    }
}

#[laravel::test(app = app)]
async fn recipe_discovery_challenge_guest_method_and_scopes(app: Application) {
    // Unauthenticated tools/list receives a 401 discovery challenge.
    app.post("/mcp")
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","method":"tools/list","id":1}"#)
        .await
        .assert_status(401)
        .assert_header_contains("www-authenticate", "resource_metadata=");

    // Allowed guest method passes without a token.
    app.post("/mcp")
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","method":"server/discover","id":2}"#)
        .await
        .assert_ok()
        .assert_json_path("ok", true);

    let tokens = McpOAuth::testing().token_for(&active_user()).await.unwrap();

    // Authenticated request populates McpGrant and McpUser.
    app.post("/mcp/whoami")
        .token(&tokens.access)
        .await
        .assert_ok()
        .assert_json_path("user_id", 1)
        .assert_json_path("can_write", false);

    // Default token lacks mcp:write, so /mcp/write rejects with 403.
    app.post("/mcp/write")
        .token(&tokens.access)
        .await
        .assert_status(403)
        .assert_header_contains("www-authenticate", r#"error="insufficient_scope""#);
}

#[laravel::test(app = app)]
async fn recipe_connections_and_revocation(_app: Application) {
    let user = active_user();
    let tokens = McpOAuth::testing().token_for(&user).await.unwrap();

    let connections = McpOAuth::connections(&user).await.unwrap();
    assert_eq!(connections.len(), 1);
    assert_eq!(connections[0].id, tokens.grant_id);

    assert!(McpOAuth::revoke(&tokens.grant_id, &user).await.unwrap());
    McpOAuth::testing()
        .assert_revoked(&tokens.grant_id)
        .await
        .unwrap();
    assert_eq!(McpOAuth::revoke_all(&user).await.unwrap(), 0);
}

#[laravel::test(app = app)]
async fn recipe_expiry_and_refresh_replay(app: Application) {
    let user = active_user();
    let tokens = McpOAuth::testing().token_for(&user).await.unwrap();

    // First refresh succeeds and rotates the token pair.
    let first = app
        .post("/oauth/token")
        .form([
            ("grant_type", "refresh_token"),
            ("refresh_token", tokens.refresh.as_str()),
            ("client_id", tokens.client_id.as_str()),
        ])
        .await;
    first.assert_ok();
    let rotated_access = first.json()["access_token"].as_str().unwrap().to_owned();

    // Advance past the 120-second retry grace window and replay the old refresh token.
    app.travel(Duration::from_secs(180));
    app.post("/oauth/token")
        .form([
            ("grant_type", "refresh_token"),
            ("refresh_token", tokens.refresh.as_str()),
            ("client_id", tokens.client_id.as_str()),
        ])
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant");

    McpOAuth::testing()
        .assert_revoked(&tokens.grant_id)
        .await
        .unwrap();

    // The rotated access token is also invalidated once the grant is revoked.
    app.post("/mcp/whoami")
        .token(&rotated_access)
        .await
        .assert_status(401);
}
