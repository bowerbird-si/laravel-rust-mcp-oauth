//! Compatibility with independently managed OAuth tables.
#![allow(clippy::unwrap_used)]

use std::{fmt::Write, time::Duration};

use jiff::Timestamp;
use laravel::Application;
use laravel::auth::{Authenticatable, UserProvider};
use laravel::db::{self, col};
use laravel::hash::PasswordHash;
use laravel::http::Json;
use laravel::testing::{MakesConsoleRequests, MakesHttpRequests, TestResponse};
use laravel_rust_mcp_oauth::store::Store;
use laravel_rust_mcp_oauth::{McpAuthenticate, McpGrant, McpOAuth, McpOAuthServiceProvider, McpUser};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const CLIENT_ULID: &str = "01KBDQ3S000000000000000001";
const GRANT_ULID: &str = "01KBDQ3S000000000000000002";
const CLIENT_ID: &str = "acme_c_example";
const ACCOUNT: i64 = 42;
const ACCESS: &str = "acme_at_example_external_access";
const REFRESH: &str = "acme_rt_example_external_refresh";
const CREATED: &str = "2026-12-04 11:00:00";
const RECENT_USE: &str = "2026-12-04 11:59:00";
const EXPIRES: &str = "2026-12-04 13:00:00";

#[derive(Clone)]
struct User(i64);

impl Authenticatable for User {
    type Id = i64;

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

    async fn find(&self, id: &i64) -> laravel::Result<Option<User>> {
        let exists = db::table("users").filter(col("id").eq(*id)).exists().await?;
        Ok(exists.then_some(User(*id)))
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

async fn mcp(grant: McpGrant, McpUser(user): McpUser<User>) -> Json<Value> {
    Json(json!({ "grant": grant.id(), "user": user.0 }))
}

fn external_digest(plaintext: &str) -> String {
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(plaintext.as_bytes()) {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

async fn install_external_schema() {
    // SQLite DDL for the application-owned tables, including the integer user foreign key.
    let statements = [
        "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT)",
        "CREATE TABLE acme_oauth_clients (
            id CHAR(26) NOT NULL PRIMARY KEY,
            client_id VARCHAR(512) NOT NULL UNIQUE,
            registration VARCHAR(8) NOT NULL,
            name VARCHAR(120),
            client_uri VARCHAR(512),
            logo_uri VARCHAR(512),
            redirect_uris JSON NOT NULL,
            family VARCHAR(32) NOT NULL,
            metadata_fetched_at DATETIME,
            last_used_at DATETIME,
            created_at DATETIME,
            updated_at DATETIME
        )",
        "CREATE TABLE acme_grants (
            id CHAR(26) NOT NULL PRIMARY KEY,
            mcp_oauth_client_id CHAR(26) NOT NULL REFERENCES acme_oauth_clients(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            scopes JSON NOT NULL,
            family VARCHAR(32) NOT NULL,
            last_used_at DATETIME,
            revoked_at DATETIME,
            created_at DATETIME,
            updated_at DATETIME
        )",
        "CREATE INDEX acme_grants_user_revoked_index ON acme_grants (user_id, revoked_at)",
        "CREATE TABLE acme_authorization_requests (
            id CHAR(26) NOT NULL PRIMARY KEY,
            mcp_oauth_client_id CHAR(26) NOT NULL REFERENCES acme_oauth_clients(id) ON DELETE CASCADE,
            redirect_uri TEXT NOT NULL,
            state TEXT,
            code_challenge VARCHAR(128) NOT NULL,
            scopes JSON NOT NULL,
            resource VARCHAR(512),
            expires_at DATETIME NOT NULL,
            created_at DATETIME,
            updated_at DATETIME
        )",
        "CREATE INDEX acme_requests_expiry_index ON acme_authorization_requests (expires_at)",
        "CREATE TABLE acme_authorization_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code_hash CHAR(64) NOT NULL UNIQUE,
            mcp_grant_id CHAR(26) NOT NULL REFERENCES acme_grants(id) ON DELETE CASCADE,
            redirect_uri TEXT NOT NULL,
            code_challenge VARCHAR(128) NOT NULL,
            resource VARCHAR(512),
            scopes JSON NOT NULL,
            expires_at DATETIME NOT NULL,
            used_at DATETIME,
            created_at DATETIME,
            updated_at DATETIME
        )",
        "CREATE INDEX acme_codes_expiry_index ON acme_authorization_codes (expires_at)",
        "CREATE TABLE acme_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mcp_grant_id CHAR(26) NOT NULL REFERENCES acme_grants(id) ON DELETE CASCADE,
            mcp_authorization_code_id INTEGER REFERENCES acme_authorization_codes(id) ON DELETE SET NULL,
            access_hash CHAR(64) NOT NULL UNIQUE,
            access_expires_at DATETIME NOT NULL,
            refresh_hash CHAR(64) UNIQUE,
            refresh_expires_at DATETIME,
            replaced_by_id INTEGER,
            rotated_at DATETIME,
            revoked_at DATETIME,
            created_at DATETIME,
            updated_at DATETIME
        )",
        "CREATE INDEX acme_tokens_expiry_index ON acme_tokens (refresh_expires_at)",
    ];
    let connection = db::default_connection().unwrap();
    for sql in statements {
        connection.query(sql).statement().await.unwrap();
    }
}

async fn seed_external_grant(expires: &str) {
    let access_hash = external_digest(ACCESS);
    let refresh_hash = external_digest(REFRESH);
    db::query!("INSERT INTO users (id) VALUES ({ACCOUNT})")
        .insert()
        .await
        .unwrap();
    db::query!(
        "INSERT INTO acme_oauth_clients
         (id, client_id, registration, name, redirect_uris, family, created_at, updated_at, last_used_at)
         VALUES ({CLIENT_ULID}, {CLIENT_ID}, 'dcr', 'Acme', '[\"https://client.example/callback\"]',
                 'acme', {CREATED}, {CREATED}, {RECENT_USE})"
    )
    .insert()
    .await
    .unwrap();
    db::query!(
        "INSERT INTO acme_grants
         (id, mcp_oauth_client_id, user_id, scopes, family, created_at, updated_at, last_used_at)
         VALUES ({GRANT_ULID}, {CLIENT_ULID}, {ACCOUNT}, '[\"mcp\",\"offline_access\"]',
                 'acme', {CREATED}, {CREATED}, {RECENT_USE})"
    )
    .insert()
    .await
    .unwrap();
    db::query!(
        "INSERT INTO acme_tokens
         (id, mcp_grant_id, access_hash, access_expires_at, refresh_hash, refresh_expires_at,
          created_at, updated_at)
         VALUES (1, {GRANT_ULID}, {access_hash}, {expires}, {refresh_hash}, {expires}, {CREATED}, {CREATED})"
    )
    .insert()
    .await
    .unwrap();
}

async fn refresh(app: &Application, token: &str) -> TestResponse {
    app.post("/oauth/token")
        .form([
            ("grant_type", "refresh_token"),
            ("client_id", CLIENT_ID),
            ("refresh_token", token),
        ])
        .await
}

async fn assert_grant_revoked(grant: &str, at: Timestamp) {
    let rows = db::query!("SELECT revoked_at FROM acme_grants WHERE id = {grant}")
        .select()
        .await
        .unwrap();
    assert_eq!(rows[0].try_get::<Timestamp>("revoked_at").unwrap(), at);
    let rows = db::query!("SELECT revoked_at FROM acme_tokens WHERE mcp_grant_id = {grant}")
        .select()
        .await
        .unwrap();
    assert!(!rows.is_empty());
    assert!(
        rows.iter()
            .all(|row| row.try_get::<Option<Timestamp>>("revoked_at").unwrap().is_some())
    );
}

async fn application_with_external_grant(expires: &str) -> Application {
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", "sqlite::memory:")
        .with_env("DB_MAX_CONNECTIONS", "1")
        .with_env("APP_URL", "https://app.example")
        .with_env("CACHE_STORE", "memory")
        .with_env("MCP_OAUTH_MIGRATIONS", "false")
        .with_env("MCP_OAUTH_TABLE_PREFIX", "acme_")
        .with_env("MCP_OAUTH_TOKEN_PREFIX", "acme_")
        .with_env("MCP_OAUTH_CLIENT_ID_PREFIX", "acme_c_")
        .with_providers(|providers| {
            providers.add(McpOAuthServiceProvider::<Users>::new().with_integer_user_ids());
        })
        .with_services(|app| {
            app.instance(Users);
        })
        .with_routing(|routes, _| {
            routes.routes(|route| {
                route
                    .post("/mcp", mcp)
                    .middleware(McpAuthenticate::<User>::new().require_scopes(["mcp"]));
            });
        })
        .create();
    app.travel_to("2026-12-04T12:00:00Z".parse::<Timestamp>().unwrap());
    app.scope(async || {
        install_external_schema().await;
        seed_external_grant(expires).await;
    })
    .await;
    app.command("migrate --force").await.assert_successful();
    app
}

#[tokio::test]
async fn php_style_tables_support_route_authentication_rotation_replay_and_revocation() {
    let expired = application_with_external_grant("2026-12-04 11:30:00").await;
    expired.post("/mcp").token(ACCESS).await.assert_unauthorized();
    refresh(&expired, REFRESH)
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant");

    let app = application_with_external_grant(EXPIRES).await;
    let rotation: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();

    app.post("/mcp")
        .token(ACCESS)
        .await
        .assert_ok()
        .assert_exact_json(json!({ "grant": GRANT_ULID, "user": ACCOUNT }));
    app.scope(async || {
        let store = laravel::resolve::<Store>().await.unwrap();
        let connections = store.connections(&ACCOUNT.to_string()).await.unwrap();
        let recent = "2026-12-04T11:59:00Z".parse::<Timestamp>().unwrap();
        assert_eq!(connections[0].grant.last_used_at, Some(recent));
        assert_eq!(connections[0].client.last_used_at, Some(recent));
    })
    .await;
    let response = refresh(&app, REFRESH).await;
    response
        .assert_ok()
        .assert_json_path("scope", "mcp offline_access");
    let issued = response.json();
    let access = issued["access_token"].as_str().unwrap();
    let next_refresh = issued["refresh_token"].as_str().unwrap();
    assert!(access.starts_with("acme_at_"));
    assert!(next_refresh.starts_with("acme_rt_"));

    app.scope(async || {
        let rows = db::query!(
            "SELECT id, mcp_grant_id, mcp_authorization_code_id, access_hash, access_expires_at,
                    refresh_hash, refresh_expires_at, replaced_by_id, rotated_at, revoked_at,
                    created_at, updated_at
             FROM acme_tokens ORDER BY id"
        )
        .select()
        .await
        .unwrap();
        assert_eq!(rows.len(), 2);
        let original = &rows[0];
        let successor = &rows[1];
        let next_id = successor.try_get::<i64>("id").unwrap();
        assert_eq!(
            original.try_get::<Option<i64>>("replaced_by_id").unwrap(),
            Some(next_id)
        );
        for field in ["rotated_at", "revoked_at"] {
            assert_eq!(
                original.try_get::<Option<Timestamp>>(field).unwrap(),
                Some(rotation)
            );
        }
        assert_eq!(successor.try_get::<String>("mcp_grant_id").unwrap(), GRANT_ULID);
        assert_eq!(
            successor.try_get::<String>("access_hash").unwrap(),
            external_digest(access)
        );
        assert_eq!(
            successor.try_get::<String>("refresh_hash").unwrap(),
            external_digest(next_refresh)
        );
        assert_eq!(
            successor
                .try_get::<Option<i64>>("mcp_authorization_code_id")
                .unwrap(),
            None
        );
        assert_eq!(successor.try_get::<Option<i64>>("replaced_by_id").unwrap(), None);
        for field in ["rotated_at", "revoked_at"] {
            assert_eq!(successor.try_get::<Option<Timestamp>>(field).unwrap(), None);
        }
        for field in ["created_at", "updated_at"] {
            assert_eq!(successor.try_get::<Timestamp>(field).unwrap(), rotation);
        }
        let access_expiry = rotation.checked_add(Duration::from_secs(3_600)).unwrap();
        let refresh_expiry = rotation.checked_add(Duration::from_secs(180 * 86_400)).unwrap();
        assert_eq!(
            successor.try_get::<Timestamp>("access_expires_at").unwrap(),
            access_expiry
        );
        assert_eq!(
            successor.try_get::<Timestamp>("refresh_expires_at").unwrap(),
            refresh_expiry
        );
    })
    .await;
    app.post("/mcp").token(ACCESS).await.assert_unauthorized();
    app.post("/mcp").token(access).await.assert_ok();

    let revocation = rotation.checked_add(Duration::from_secs(1)).unwrap();
    app.travel_to(revocation);
    refresh(&app, REFRESH)
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant");
    app.scope(async || assert_grant_revoked(GRANT_ULID, revocation).await)
        .await;
    app.post("/mcp").token(access).await.assert_unauthorized();
    refresh(&app, next_refresh).await.assert_status(400);

    let independent = app
        .scope(async || McpOAuth::testing().token_for(&User(ACCOUNT)).await.unwrap())
        .await;
    app.post("/mcp").token(&independent.access).await.assert_ok();
    app.post("/oauth/revoke")
        .form([
            ("client_id", independent.client_id.as_str()),
            ("token", independent.refresh.as_str()),
        ])
        .await
        .assert_ok()
        .assert_exact_json(json!({}));
    app.scope(async || assert_grant_revoked(&independent.grant_id, revocation).await)
        .await;
    app.scope(async || {
        let connections = McpOAuth::connections(&User(ACCOUNT)).await.unwrap();
        assert_eq!(connections.len(), 2);
        let rows = db::query!(
            "SELECT c.client_id FROM acme_oauth_clients c
             JOIN acme_grants g ON g.mcp_oauth_client_id = c.id WHERE g.id = {independent.grant_id}"
        )
        .select()
        .await
        .unwrap();
        assert!(
            rows[0]
                .try_get::<String>("client_id")
                .unwrap()
                .starts_with("acme_c_")
        );
    })
    .await;
    app.post("/mcp")
        .token(&independent.access)
        .await
        .assert_unauthorized();
}
