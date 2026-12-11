//! Integration tests of the Laravel OAuth foundation on all supported databases.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support_db;

use std::future::Future;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use laravel::auth::{Authenticatable, UserProvider};
use laravel::config::{
    Env,
    app::{App, Environment},
};
use laravel::db::{self, col, values};
use laravel::event;
use laravel::hash::PasswordHash;
use laravel::testing::{MakesConsoleRequests, MakesHttpRequests};
use laravel::{Application, foundation::ApplicationBuilder};
use laravel_rust_mcp_oauth::McpOAuth;
use laravel_rust_mcp_oauth::config::McpOAuthConfig;
use laravel_rust_mcp_oauth::events::{GrantCreated, GrantRevoked, RefreshTokenReplayed, RevocationReason};
use laravel_rust_mcp_oauth::provider::McpOAuthServiceProvider;
use laravel_rust_mcp_oauth::store::{
    Approval, Authorization, ClientMetadata, CodeExchange, Digest, RefreshExchange, Store, TokenPair,
};
use support_db::{Backend, TABLES};

#[derive(Clone)]
struct User;

impl Authenticatable for User {
    type Id = String;

    fn auth_id(&self) -> String {
        "an-account".to_owned()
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

    async fn find(&self, id: &String) -> laravel::Result<Option<User>> {
        let exists = db::table("writer_only_users")
            .filter(col("id").eq(id))
            .exists()
            .await?;
        Ok(exists.then_some(User))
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

fn builder() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", "sqlite::memory:")
        .with_providers(|providers| {
            providers.add(McpOAuthServiceProvider::<Users>::new());
        })
}

fn application() -> Application {
    builder().refresh_database().create()
}

fn now() -> Timestamp {
    "2026-12-04T12:00:00Z".parse().unwrap()
}

fn seconds(base: Timestamp, seconds: i64) -> Timestamp {
    base.saturating_add(SignedDuration::from_secs(seconds)).unwrap()
}

fn digest(index: u64) -> Digest {
    Digest::from_hex(format!("{index:064x}")).unwrap()
}

fn authorization() -> Authorization {
    Authorization {
        redirect_uri: "https://client.example/callback".into(),
        code_challenge: "challenge".into(),
        resource: Some("https://app.example/mcp".into()),
        scopes: vec!["mcp".into()],
    }
}

fn client(id: &str) -> ClientMetadata {
    ClientMetadata {
        client_id: id.into(),
        name: Some("Example".into()),
        client_uri: None,
        logo_uri: None,
        redirect_uris: vec![authorization().redirect_uri],
        family: "example".into(),
    }
}

fn pair(index: u64, now: Timestamp) -> TokenPair {
    TokenPair {
        access_hash: digest(index),
        access_expires_at: seconds(now, 3600),
        refresh: Some((digest(index + 1), seconds(now, 86_400))),
    }
}

async fn migrations_and_commands(app: Application) {
    app.scope(async || {
        for name in TABLES {
            assert!(
                db::default_connection()
                    .unwrap()
                    .schema()
                    .has_table(name)
                    .await
                    .unwrap()
            );
        }
    })
    .await;
    app.command("mcp-oauth:clients")
        .await
        .assert_successful()
        .assert_output_contains("Registration");
    app.command("mcp-oauth:prune")
        .await
        .assert_successful()
        .assert_output_contains("Removed 0 pending requests");
    app.command("schedule:list")
        .await
        .assert_successful()
        .assert_output_contains("mcp-oauth:prune");
}

#[tokio::test]
async fn a_custom_prefix_changes_migrations_and_queries() {
    let app = builder()
        .with_env("MCP_OAUTH_TABLE_PREFIX", "shared_")
        .refresh_database()
        .create();
    let result = app
        .scope(async || {
            let store = laravel::resolve::<Store>().await.unwrap();
            store
                .insert_dcr_client(&client("mcp_c_custom"), now())
                .await
                .unwrap();
            assert!(store.find_client("mcp_c_custom").await.unwrap().is_some());
            db::default_connection()
                .unwrap()
                .schema()
                .has_table("mcp_oauth_clients")
                .await
                .unwrap()
        })
        .await;
    assert!(!result);
}

#[tokio::test]
async fn migrations_and_scheduling_can_be_disabled_independently_of_commands() {
    let app = builder()
        .with_env("MCP_OAUTH_MIGRATIONS", "false")
        .with_env("MCP_OAUTH_SCHEDULE_PRUNE", "false")
        .refresh_database()
        .create();
    let table_exists = app
        .scope(async || {
            db::default_connection()
                .unwrap()
                .schema()
                .has_table("mcp_grants")
                .await
                .unwrap()
        })
        .await;
    assert!(!table_exists);
    app.command("mcp-oauth:prune --help").await.assert_successful();
    app.command("mcp-oauth:clients --help").await.assert_successful();
    app.command("schedule:list")
        .await
        .assert_successful()
        .assert_output_missing("mcp-oauth:prune");
}

#[test]
fn config_reads_defaults_and_overrides_and_rejects_invalid_values() {
    let settings = McpOAuthConfig::from_env(&Env::default());
    assert_eq!(settings.resource_path, "/mcp");
    assert_eq!(settings.route_prefix, "/oauth");
    assert_eq!(settings.scopes, ["mcp"]);
    assert_eq!(settings.retention_days, 90);
    assert_eq!(settings.metadata_max_stale_hours, 168);
    assert!(
        settings.dynamic_registration
            && settings.client_metadata_documents
            && settings.migrations
            && settings.schedule_prune
    );
    assert!(!settings.unauthorized_message.is_empty());

    let env = Env::from_iter([
        ("MCP_OAUTH_SCOPES", "mcp  read write"),
        ("MCP_OAUTH_RETENTION_DAYS", "50"),
        ("APP_URL", "https://app.example"),
    ]);
    let mut settings = McpOAuthConfig::from_env(&env);
    let mut app = App::from_env(&env);
    assert_eq!(settings.scopes, ["mcp", "read", "write"]);
    assert_eq!(settings.retention_days, 50);
    assert!(settings.validate(&app).is_ok());
    app.url = "http://app.example".into();
    assert!(settings.validate(&app).is_err());
    app.env = Environment::Testing;
    assert!(settings.validate(&app).is_ok());
    settings.access_token_ttl_seconds = 0;
    assert!(settings.validate(&app).is_err());
    settings.access_token_ttl_seconds = 3600;
    settings.table_prefix = "unsafe;".into();
    assert!(settings.validate(&app).is_err());
}

#[tokio::test]
async fn boot_requires_at_least_one_rfc_scope_token_and_adds_offline_access_implicitly() {
    for invalid in [
        " ",
        "mcp\twrite",
        "mcp\nwrite",
        "mcp\"write",
        "mcp\\write",
        "mcp\u{7f}",
        "é",
    ] {
        let app = builder().with_env("MCP_OAUTH_SCOPES", invalid).create();
        assert!(
            app.boot()
                .await
                .unwrap_err()
                .to_string()
                .contains("MCP_OAUTH_SCOPES"),
            "{invalid:?}"
        );
    }
    for scopes in [vec![], vec!["mcp write".to_owned()]] {
        let app = builder()
            .with_config(move |config, _| config.section_mut::<McpOAuthConfig>().scopes = scopes)
            .create();
        assert!(
            app.boot()
                .await
                .unwrap_err()
                .to_string()
                .contains("MCP_OAUTH_SCOPES")
        );
    }
    for configured in ["", "mcp mcp:write"] {
        builder()
            .with_env("MCP_OAUTH_SCOPES", configured)
            .create()
            .boot()
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_non_https_production_url_stops_boot() {
    let app = builder()
        .with_env("APP_ENV", "production")
        .with_env("APP_URL", "http://app.example")
        .create();
    assert!(app.boot().await.unwrap_err().to_string().contains("APP_URL"));
}

#[laravel::test(app = application)]
async fn cimd_upsert_retains_its_id_and_does_not_replace_a_dcr_registration() {
    let store = laravel::resolve::<Store>().await.unwrap();
    let mut metadata = client("https://client.example/id.json");
    let registered = store.upsert_cimd_client(&metadata, now()).await.unwrap();
    metadata.name = Some("Changed".into());
    let updated = store
        .upsert_cimd_client(&metadata, seconds(now(), 300))
        .await
        .unwrap();
    assert_eq!(registered.id, updated.id);
    assert_eq!(updated.name.as_deref(), Some("Changed"));
    assert_eq!(updated.metadata_fetched_at, Some(seconds(now(), 300)));

    let dcr = client("mcp_c_dcr");
    store.insert_dcr_client(&dcr, now()).await.unwrap();
    assert!(store.upsert_cimd_client(&dcr, now()).await.is_err());
    assert_eq!(
        store
            .find_client(&dcr.client_id)
            .await
            .unwrap()
            .unwrap()
            .registration,
        "dcr"
    );
}

async fn grant_reuse_and_revoke_all() {
    let store = laravel::resolve::<Store>().await.unwrap();
    let events = event::fake();
    let first = store
        .insert_dcr_client(&client("mcp_c_one"), now())
        .await
        .unwrap();
    let second = store
        .insert_dcr_client(&client("mcp_c_two"), now())
        .await
        .unwrap();
    let one = store
        .create_or_reuse_grant(
            "42",
            &first,
            "example",
            &["mcp".into(), "offline_access".into()],
            now(),
        )
        .await
        .unwrap();
    let reused = store
        .create_or_reuse_grant(
            "42",
            &first,
            "example",
            &["offline_access".into(), "mcp".into()],
            now(),
        )
        .await
        .unwrap();
    assert_eq!(one.id, reused.id);
    assert_eq!(reused.scopes, ["mcp", "offline_access"]);
    store
        .create_or_reuse_grant("42", &second, "example", &[], now())
        .await
        .unwrap();
    let other = store
        .create_or_reuse_grant(
            "a6f3a5b1-abf6-4b9b-aa40-aae5c70a5bb8",
            &first,
            "example",
            &[],
            now(),
        )
        .await
        .unwrap();
    store
        .insert_pair(&one.id, None, &pair(10, now()), now())
        .await
        .unwrap();
    assert_eq!(store.connections("42").await.unwrap().len(), 2);

    assert!(
        !store
            .revoke(&one.id, "different-account", RevocationReason::User, now())
            .await
            .unwrap()
    );
    assert_eq!(
        store
            .revoke_all("42", RevocationReason::Application, now())
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        store
            .revoke_all("42", RevocationReason::Application, now())
            .await
            .unwrap(),
        0
    );
    assert!(store.find_active_grant(&other.id).await.unwrap().is_some());
    assert!(
        store
            .find_access(&digest(10))
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    assert_eq!(events.dispatched::<GrantCreated>().len(), 3);
    assert_eq!(events.dispatched::<GrantRevoked>().len(), 2);
}

async fn trailing_spaces_are_significant(app: Application) {
    app.scope(async || {
        let store = laravel::resolve::<Store>().await.unwrap();
        let public_id = format!("mcp_c_{}", laravel::str::ulid());
        let padded_id = format!("{public_id} ");
        let client_id = store.insert_dcr_client(&client(&public_id), now()).await.unwrap();
        assert!(store.find_client(&padded_id).await.unwrap().is_none());
        let padded_client = store.insert_dcr_client(&client(&padded_id), now()).await.unwrap();
        assert_ne!(client_id, padded_client);

        let account = format!("account-{}", laravel::str::ulid());
        let padded = format!("{account} ");
        let first = store
            .create_or_reuse_grant(&account, &client_id, "example", &[], now())
            .await
            .unwrap();
        let second = store
            .create_or_reuse_grant(&padded, &client_id, "example", &[], now())
            .await
            .unwrap();
        assert_ne!(first.id, second.id);
        for (key, grant) in [(&account, first), (&padded, second.clone())] {
            let connections = store.connections(key).await.unwrap();
            assert_eq!(connections.len(), 1);
            assert_eq!(connections[0].grant.id, grant.id);
        }
        assert_eq!(
            store
                .revoke_all(&account, RevocationReason::Application, now())
                .await
                .unwrap(),
            1
        );
        assert!(store.find_active_grant(&second.id).await.unwrap().is_some());
    })
    .await;
}

#[laravel::test(app = application)]
async fn rollback_preserves_the_pending_request_and_discards_the_grant_event() {
    let store = laravel::resolve::<Store>().await.unwrap();
    let events = event::fake();
    let client = store
        .insert_dcr_client(&client("mcp_c_rollback"), now())
        .await
        .unwrap();
    let pending = store
        .insert_pending(&client, &authorization(), None, seconds(now(), 600), now())
        .await
        .unwrap();

    let result: laravel::Result<()> = db::transaction(async |_| {
        store
            .decide_pending(&pending, now(), |_| {
                Ok(Some(Approval {
                    user_id: "42".into(),
                    family: "example".into(),
                    code_hash: digest(1),
                    expires_at: seconds(now(), 300),
                }))
            })
            .await
            .map_err(|error| laravel::Error::msg(error.to_string()))?;
        assert!(events.dispatched::<GrantCreated>().is_empty());
        Err(laravel::Error::msg("roll back"))
    })
    .await;
    assert!(result.is_err());
    assert!(store.find_live_pending(&pending, now()).await.unwrap().is_some());
    assert!(store.connections("42").await.unwrap().is_empty());
    assert!(events.dispatched::<GrantCreated>().is_empty());
}

async fn race<T: Send + 'static, F: Future<Output = T> + Send + 'static>(
    attempt: impl Fn(u64) -> F,
) -> (T, T) {
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let launch = |future: F| {
        let barrier = barrier.clone();
        tokio::spawn(async move {
            barrier.wait().await;
            future.await
        })
    };
    let (first, second) = tokio::join!(launch(attempt(10)), launch(attempt(20)));
    (first.unwrap(), second.unwrap())
}

async fn competing_pending_decisions(app: Application) {
    let pending = app
        .scope(async || {
            let store = laravel::resolve::<Store>().await.unwrap();
            let client = store
                .insert_dcr_client(&client("mcp_c_parallel"), now())
                .await
                .unwrap();
            store
                .insert_pending(&client, &authorization(), None, seconds(now(), 300), now())
                .await
                .unwrap()
        })
        .await;

    let (a, b) = race(|index| {
        let app = app.clone();
        let pending = pending.clone();
        async move {
            app.scope(async || {
                let store = laravel::resolve::<Store>().await.unwrap();
                store
                    .decide_pending(&pending, now(), |_| {
                        Ok(Some(Approval {
                            user_id: "42".into(),
                            family: "example".into(),
                            code_hash: digest(index),
                            expires_at: seconds(now(), 300),
                        }))
                    })
                    .await
                    .unwrap()
            })
            .await
        }
    })
    .await;
    assert_ne!(a.is_some(), b.is_some());
    let (grant, code_id) = a.or(b).unwrap().approved.unwrap();

    app.scope(async || {
        let store = laravel::resolve::<Store>().await.unwrap();
        assert!(store.find_live_pending(&pending, now()).await.unwrap().is_none());
        assert_eq!(store.connections("42").await.unwrap().len(), 1);
        assert_eq!(store.code(code_id).await.unwrap().unwrap().grant_id, grant.id);
        assert_eq!(db::table("mcp_authorization_codes").count().await.unwrap(), 1);
    })
    .await;
}

async fn race_grant(store: &Store) -> String {
    let client = store
        .insert_dcr_client(&client("mcp_c_parallel"), now())
        .await
        .unwrap();
    store
        .create_or_reuse_grant("42", &client, "example", &authorization().scopes, now())
        .await
        .unwrap()
        .id
}

async fn competing_code_exchanges(app: Application) {
    app.scope(async || {
        let store = laravel::resolve::<Store>().await.unwrap();
        let grant = race_grant(&store).await;
        store
            .insert_code(&grant, &digest(1), &authorization(), seconds(now(), 300), now())
            .await
            .unwrap();
    })
    .await;
    let (a, b) = race(|index| {
        let app = app.clone();
        async move {
            app.scope(async || {
                let store = laravel::resolve::<Store>().await.unwrap();
                let result = store
                    .exchange_code(&digest(1), now(), |_, _| Some(pair(index, now())))
                    .await
                    .unwrap();
                (index, result)
            })
            .await
        }
    })
    .await;
    let (issued_access, losing_access) = match (a, b) {
        ((winner, CodeExchange::Issued(_)), (loser, CodeExchange::Replayed))
        | ((loser, CodeExchange::Replayed), (winner, CodeExchange::Issued(_))) => (winner, loser),
        _ => panic!("a code exchange must issue once and replay once"),
    };
    app.scope(async || {
        let store = laravel::resolve::<Store>().await.unwrap();
        assert_eq!(
            store
                .find_access(&digest(issued_access))
                .await
                .unwrap()
                .unwrap()
                .revoked_at,
            Some(now())
        );
        assert!(store.find_access(&digest(losing_access)).await.unwrap().is_none());
    })
    .await;
}

async fn competing_refresh_rotations(app: Application) {
    app.scope(async || {
        let store = laravel::resolve::<Store>().await.unwrap();
        let grant = race_grant(&store).await;
        store
            .insert_pair(&grant, None, &pair(100, now()), now())
            .await
            .unwrap()
            .unwrap();
    })
    .await;

    let mut previous_successor = None;
    for (offset, at) in [(0, now()), (100, seconds(now(), 1))] {
        let observed = app
            .scope(async || {
                let store = laravel::resolve::<Store>().await.unwrap();
                store.find_refresh(&digest(101)).await.unwrap().unwrap()
            })
            .await;
        let (a, b) = race(|index| {
            let app = app.clone();
            let observed = observed.clone();
            async move {
                app.scope(async || {
                    let result = laravel::resolve::<Store>()
                        .await
                        .unwrap()
                        .rotate_refresh(&observed, at, 120, |_, _| Some(pair(index + offset, at)))
                        .await
                        .unwrap();
                    (index + offset, result)
                })
                .await
            }
        })
        .await;
        let (winner, successor, loser) = match (a, b) {
            ((winner, RefreshExchange::Issued(id)), (loser, RefreshExchange::Contended))
            | ((loser, RefreshExchange::Contended), (winner, RefreshExchange::Issued(id))) => {
                (winner, id, loser)
            }
            _ => panic!("a refresh rotation must issue once and contend once"),
        };
        app.scope(async || {
            let store = laravel::resolve::<Store>().await.unwrap();
            let original = store.find_refresh(&digest(101)).await.unwrap().unwrap();
            assert_eq!(original.replaced_by_id, Some(successor));
            assert_eq!(original.revoked_at, Some(now()));
            assert!(store.find_access(&digest(loser)).await.unwrap().is_none());
            assert!(
                store
                    .find_access(&digest(winner))
                    .await
                    .unwrap()
                    .unwrap()
                    .revoked_at
                    .is_none()
            );
            if let Some(previous) = previous_successor {
                assert_eq!(
                    store
                        .find_access(&digest(previous))
                        .await
                        .unwrap()
                        .unwrap()
                        .revoked_at,
                    Some(at)
                );
            }
        })
        .await;
        previous_successor = Some(winner);
    }
}

#[laravel::test(app = application)]
async fn a_bad_exchange_spends_the_code_and_replay_of_a_used_successor_revokes_the_grant() {
    let store = laravel::resolve::<Store>().await.unwrap();
    let events = event::fake();
    let client = store
        .insert_dcr_client(&client("mcp_c_replay"), now())
        .await
        .unwrap();
    let grant = store
        .create_or_reuse_grant("42", &client, "example", &[], now())
        .await
        .unwrap();
    store
        .insert_code(
            &grant.id,
            &digest(1),
            &authorization(),
            seconds(now(), 300),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(
        store.exchange_code(&digest(1), now(), |_, _| None).await.unwrap(),
        CodeExchange::Rejected
    );
    assert_eq!(
        store
            .exchange_code(&digest(1), now(), |_, _| unreachable!())
            .await
            .unwrap(),
        CodeExchange::Replayed
    );

    store
        .insert_pair(&grant.id, None, &pair(10, now()), now())
        .await
        .unwrap()
        .unwrap();
    for index in [20, 30] {
        let before = store.find_refresh(&digest(11)).await.unwrap().unwrap();
        assert!(matches!(
            store
                .rotate_refresh(&before, now(), 120, |_, _| Some(pair(index, now())))
                .await
                .unwrap(),
            RefreshExchange::Issued(_)
        ));
    }
    assert!(
        store
            .find_access(&digest(10))
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    assert!(
        store
            .find_access(&digest(20))
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    let successor = store.find_access(&digest(30)).await.unwrap().unwrap();
    assert!(successor.revoked_at.is_none());
    let latest = store.find_refresh(&digest(11)).await.unwrap().unwrap();
    assert_eq!(latest.replaced_by_id, Some(successor.id));
    assert!(store.touch_access(&successor, now()).await.unwrap());
    assert!(store.touch_access(&successor, seconds(now(), 60)).await.unwrap());
    assert_eq!(
        store
            .find_active_grant(&grant.id)
            .await
            .unwrap()
            .unwrap()
            .last_used_at,
        Some(now())
    );

    let used_successor = store.find_access(&digest(30)).await.unwrap().unwrap();
    let original = store.find_refresh(&digest(11)).await.unwrap().unwrap();
    assert_eq!(
        store
            .rotate_refresh(&original, now(), 120, |_, _| Some(pair(40, now())))
            .await
            .unwrap(),
        RefreshExchange::Replayed
    );
    assert!(store.find_active_grant(&grant.id).await.unwrap().is_none());
    assert!(
        store
            .find_access(&digest(30))
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    assert!(
        !store
            .touch_access(&used_successor, seconds(now(), 2))
            .await
            .unwrap()
    );
    assert_eq!(events.dispatched::<RefreshTokenReplayed>().len(), 1);
    assert_eq!(events.dispatched::<GrantRevoked>().len(), 1);
}

#[laravel::test(app = application)]
async fn a_replaced_refresh_token_past_expiry_is_rejected_without_revoking_the_grant() {
    let store = laravel::resolve::<Store>().await.unwrap();
    let events = event::fake();
    let grant = race_grant(&store).await;
    store
        .insert_pair(&grant, None, &pair(10, now()), now())
        .await
        .unwrap()
        .unwrap();

    let expiry = seconds(now(), 86_400);
    let before_expiry = seconds(expiry, -1);
    let observed = store.find_refresh(&digest(11)).await.unwrap().unwrap();
    assert!(matches!(
        store
            .rotate_refresh(&observed, before_expiry, 120, |_, _| Some(pair(
                20,
                before_expiry
            )))
            .await
            .unwrap(),
        RefreshExchange::Issued(_)
    ));

    let replaced = store.find_refresh(&digest(11)).await.unwrap().unwrap();
    assert_eq!(
        store
            .rotate_refresh(&replaced, seconds(expiry, 1), 120, |_, _| unreachable!())
            .await
            .unwrap(),
        RefreshExchange::Rejected,
    );
    assert!(store.find_active_grant(&grant).await.unwrap().is_some());
    assert!(
        store
            .find_access(&digest(20))
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
    events.assert_dispatched_times::<RefreshTokenReplayed>(0);
}

fn foreign_timestamp(text: &str) -> db::Expr {
    if db::default_connection().unwrap().driver() == db::Driver::Postgres {
        db::expr(db::raw!("CAST({text} AS timestamp)"))
    } else {
        db::expr(text)
    }
}

async fn revoke_honors_foreign_access_and_refresh_expiry(app: Application) {
    app.travel_to(now());
    for (use_access, expiry, revoked) in [
        (true, "2026-12-04 12:00:00", false),
        (false, "2026-12-04 11:00:00", false),
        (true, "2026-12-04 13:00:00", true),
        (false, "2026-12-04 13:00:00", true),
    ] {
        let pair = app
            .scope(async || {
                let pair = McpOAuth::testing().token_for(&User).await.unwrap();
                let expiry = foreign_timestamp(expiry);
                db::table("mcp_tokens")
                    .filter(col("mcp_grant_id").eq(&pair.grant_id))
                    .update(values! { access_expires_at: expiry.clone(), refresh_expires_at: expiry })
                    .await
                    .unwrap();
                pair
            })
            .await;
        let credential = if use_access { &pair.access } else { &pair.refresh };
        app.post("/oauth/revoke")
            .form([
                ("client_id", pair.client_id.as_str()),
                ("token", credential.as_str()),
            ])
            .await
            .assert_ok()
            .assert_exact_json(serde_json::json!({}));
        app.scope(async || {
            let store = laravel::resolve::<Store>().await.unwrap();
            assert_eq!(
                store.find_active_grant(&pair.grant_id).await.unwrap().is_none(),
                revoked
            );
        })
        .await;
    }
}

async fn pending_and_code_claims_honor_foreign_expiry() {
    let store = laravel::resolve::<Store>().await.unwrap();
    let client = store
        .insert_dcr_client(&client("mcp_c_foreign"), now())
        .await
        .unwrap();
    let grant = store
        .create_or_reuse_grant("42", &client, "example", &[], now())
        .await
        .unwrap();
    let auth = authorization();

    for (index, live, expires) in [
        (1, true, "2026-12-04 13:00:00"),
        (2, false, "2026-12-04 11:00:00"),
    ] {
        let pending = store
            .insert_pending(&client, &auth, None, now(), now())
            .await
            .unwrap();
        db::table("mcp_authorization_requests")
            .filter(col("id").eq(&pending))
            .update(values! { expires_at: foreign_timestamp(expires) })
            .await
            .unwrap();
        assert_eq!(
            store.find_live_pending(&pending, now()).await.unwrap().is_some(),
            live
        );
        let decision = store
            .decide_pending(&pending, now(), |_| {
                assert!(live);
                Ok(None)
            })
            .await
            .unwrap();
        assert_eq!(decision.is_some(), live);
        if let Some(decision) = decision {
            assert_eq!(decision.pending.expires_at, now());
        }

        let hash = digest(index);
        let code = store
            .insert_code(&grant.id, &hash, &auth, now(), now())
            .await
            .unwrap();
        db::table("mcp_authorization_codes")
            .filter(col("id").eq(code))
            .update(values! { expires_at: foreign_timestamp(expires) })
            .await
            .unwrap();
        let exchange = store
            .exchange_code(&hash, now(), |_, _| {
                assert!(live);
                Some(pair(10, now()))
            })
            .await
            .unwrap();
        if live {
            assert!(matches!(exchange, CodeExchange::Issued(_)));
        } else {
            assert_eq!(exchange, CodeExchange::Rejected);
        }
        assert_eq!(store.code(code).await.unwrap().unwrap().used_at, Some(now()));
    }
}

async fn cimd_replaces_metadata_written_with_a_foreign_timestamp() {
    let store = laravel::resolve::<Store>().await.unwrap();
    let mut metadata = client("https://client.example/foreign.json");
    let registered = store.upsert_cimd_client(&metadata, now()).await.unwrap();
    db::table("mcp_oauth_clients")
        .filter(col("id").eq(&registered.id))
        .update(values! { metadata_fetched_at: foreign_timestamp("2026-12-04 11:00:00") })
        .await
        .unwrap();

    metadata.redirect_uris.push("https://client.example/added".into());
    let refreshed = store.upsert_cimd_client(&metadata, now()).await.unwrap();
    assert_eq!(refreshed.redirect_uris, metadata.redirect_uris);
    assert_eq!(refreshed.metadata_fetched_at, Some(now()));
}

async fn prune_keeps_live_foreign_rows_and_removes_expired_ones() {
    let store = laravel::resolve::<Store>().await.unwrap();
    let old = seconds(now(), -45 * 86_400);
    let auth = authorization();
    let mut rows = Vec::new();
    for (index, keep, expiry, retention) in [
        (1, true, "2026-12-04 12:00:00.000001", "2026-11-04 13:00:00"),
        (2, false, "2026-12-04 11:00:00", "2026-11-04 11:00:00"),
    ] {
        let registration = format!("mcp_c_foreign_pending_{index}");
        let client_id = store
            .insert_dcr_client(&client(&registration), old)
            .await
            .unwrap();
        let pending = store
            .insert_pending(&client_id, &auth, None, now(), now())
            .await
            .unwrap();
        db::table("mcp_authorization_requests")
            .filter(col("id").eq(&pending))
            .update(values! { expires_at: foreign_timestamp(expiry) })
            .await
            .unwrap();

        let registration_with_grant = format!("mcp_c_foreign_grant_{index}");
        let grant_client = store
            .insert_dcr_client(&client(&registration_with_grant), old)
            .await
            .unwrap();
        let grant = store
            .create_or_reuse_grant("42", &grant_client, "example", &[], now())
            .await
            .unwrap();
        let code = store
            .insert_code(&grant.id, &digest(index), &auth, now(), now())
            .await
            .unwrap();
        db::table("mcp_authorization_codes")
            .filter(col("id").eq(code))
            .update(values! { expires_at: foreign_timestamp(expiry) })
            .await
            .unwrap();
        let token = store
            .insert_pair(&grant.id, None, &pair(index * 10, now()), now())
            .await
            .unwrap()
            .unwrap();
        db::table("mcp_tokens")
            .filter(col("id").eq(token))
            .update(values! {
                access_expires_at: foreign_timestamp("2026-11-04 11:00:00"),
                refresh_expires_at: foreign_timestamp(retention),
            })
            .await
            .unwrap();

        rows.push((registration, pending, code, digest(index * 10), keep));
    }
    let counts = store.prune(now(), 90).await.unwrap();
    assert_eq!(
        (counts.pending, counts.codes, counts.tokens, counts.clients),
        (1, 1, 1, 1)
    );
    for (registration, pending, code, digest, kept) in rows {
        assert_eq!(store.find_client(&registration).await.unwrap().is_some(), kept);
        assert_eq!(
            store.find_live_pending(&pending, now()).await.unwrap().is_some(),
            kept
        );
        assert_eq!(store.code(code).await.unwrap().is_some(), kept);
        assert_eq!(store.find_access(&digest).await.unwrap().is_some(), kept);
    }
}

async fn pruning_uses_each_record_types_own_cutoff() {
    let store = laravel::resolve::<Store>().await.unwrap();
    let old = seconds(now(), -100 * 86_400);
    let active = store
        .insert_dcr_client(&client("mcp_c_active"), old)
        .await
        .unwrap();
    let idle = store.insert_dcr_client(&client("mcp_c_idle"), old).await.unwrap();
    let revoked = store
        .insert_dcr_client(&client("mcp_c_revoked"), old)
        .await
        .unwrap();
    store
        .upsert_cimd_client(&client("https://client.example/id.json"), old)
        .await
        .unwrap();
    let cimd_active = store
        .upsert_cimd_client(&client("https://client.example/active.json"), old)
        .await
        .unwrap();
    let cimd_revoked = store
        .upsert_cimd_client(&client("https://client.example/revoked.json"), old)
        .await
        .unwrap();
    let cimd_refreshed = client("https://client.example/refreshed.json");
    store.upsert_cimd_client(&cimd_refreshed, old).await.unwrap();
    store.upsert_cimd_client(&cimd_refreshed, now()).await.unwrap();
    store
        .create_or_reuse_grant("42", &cimd_active.id, "example", &[], old)
        .await
        .unwrap();
    let cimd_revoked_grant = store
        .create_or_reuse_grant("42", &cimd_revoked.id, "example", &[], old)
        .await
        .unwrap();
    store
        .revoke(&cimd_revoked_grant.id, "42", RevocationReason::User, now())
        .await
        .unwrap();
    let grant = store
        .create_or_reuse_grant("42", &active, "example", &[], old)
        .await
        .unwrap();
    let revoked_grant = store
        .create_or_reuse_grant("42", &revoked, "example", &[], old)
        .await
        .unwrap();
    store
        .revoke(&revoked_grant.id, "42", RevocationReason::User, old)
        .await
        .unwrap();
    store
        .insert_pending(&idle, &authorization(), None, old, old)
        .await
        .unwrap();
    store
        .insert_code(&grant.id, &digest(1), &authorization(), old, old)
        .await
        .unwrap();
    store
        .insert_pair(&grant.id, None, &pair(10, old), old)
        .await
        .unwrap();
    store
        .insert_pair(&grant.id, None, &pair(20, now()), now())
        .await
        .unwrap();

    let counts = store.prune(now(), 90).await.unwrap();
    assert_eq!(
        (
            counts.pending,
            counts.codes,
            counts.tokens,
            counts.grants,
            counts.clients
        ),
        (1, 1, 1, 1, 3)
    );
    assert!(store.find_access(&digest(20)).await.unwrap().is_some());
    assert!(store.find_active_grant(&grant.id).await.unwrap().is_some());
    assert!(
        store
            .find_client("https://client.example/id.json")
            .await
            .unwrap()
            .is_none()
    );
    for id in [
        &cimd_active.client_id,
        &cimd_revoked.client_id,
        &cimd_refreshed.client_id,
    ] {
        assert!(store.find_client(id).await.unwrap().is_some(), "{id} was pruned");
    }
}

async fn pruning_preserves_clients_until_their_pending_approvals_expire() {
    let store = laravel::resolve::<Store>().await.unwrap();
    let created = seconds(now(), -45 * 86_400);
    let expiry = seconds(created, 60 * 86_400);
    let cimd = client("https://client.example/pending.json");
    let dcr = client("mcp_c_pending");
    let cimd_row = store.upsert_cimd_client(&cimd, created).await.unwrap();
    let dcr_row = store.insert_dcr_client(&dcr, created).await.unwrap();
    let metadata_pending = store
        .insert_pending(&cimd_row.id, &authorization(), None, expiry, created)
        .await
        .unwrap();
    let dynamic_pending = store
        .insert_pending(&dcr_row, &authorization(), None, expiry, created)
        .await
        .unwrap();

    let pruned = store.prune(now(), 90).await.unwrap();
    assert_eq!((pruned.clients, pruned.pending), (0, 0));
    for pending in [&metadata_pending, &dynamic_pending] {
        assert!(store.find_live_pending(pending, now()).await.unwrap().is_some());
    }

    let pruned = store.prune(expiry, 90).await.unwrap();
    assert_eq!((pruned.clients, pruned.pending), (2, 2));
    for client in [&cimd.client_id, &dcr.client_id] {
        assert!(store.find_client(client).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn sqlite_rejects_malformed_oauth_text_without_rejecting_real_replacement_characters() {
    Backend::Sqlite
        .run(builder(), false, |app| async move {
            app.scope(async || {
                let store = laravel::resolve::<Store>().await.unwrap();
                let client = store
                    .insert_dcr_client(&client("mcp_c_sqlite_text"), now())
                    .await
                    .unwrap();
                let account = "account-\u{fffd}";
                let grant = store
                    .create_or_reuse_grant(account, &client, "example", &[], now())
                    .await
                    .unwrap();
                let grants = db::table("mcp_grants").filter(col("id").eq(grant.id.as_str()));
                let read = store.find_active_grant(&grant.id).await.unwrap().unwrap();
                assert_eq!(read.user_id, account);

                let invalid = b"account-\xff".as_slice();
                grants
                    .update(values! {
                        user_id: db::expr(db::raw!("CAST({invalid} AS TEXT)")),
                    })
                    .await
                    .unwrap();
                assert!(matches!(
                    store.find_active_grant(&grant.id).await,
                    Err(laravel_rust_mcp_oauth::error::Error::Store(error))
                        if error.to_string().contains("invalid Unicode in SQLite OAuth column user_id")
                ));

                let invalid_scopes = b"[\"\xff\"]".as_slice();
                grants
                    .update(values! {
                        user_id: account,
                        scopes: db::expr(db::raw!("CAST({invalid_scopes} AS TEXT)")),
                    })
                    .await
                    .unwrap();
                assert!(matches!(
                    store.find_active_grant(&grant.id).await,
                    Err(laravel_rust_mcp_oauth::error::Error::Store(error))
                        if error.to_string().contains("invalid Unicode in SQLite OAuth column scopes")
                ));
            })
            .await;
        })
        .await;
}

#[tokio::test]
async fn prune_pages_through_fresh_clients_without_checking_dependencies() {
    Backend::Sqlite
        .run(builder(), false, |app| async move {
            app.scope(async || {
                let store = laravel::resolve::<Store>().await.unwrap();
                db::transaction(async |_| {
                    for index in 0..2_000 {
                        store
                            .insert_dcr_client(&client(&format!("mcp_c_fresh_{index}")), now())
                            .await?;
                    }
                    Ok(())
                })
                .await
                .unwrap();

                db::listen(|query| {
                    if query.sql.contains("mcp_oauth_clients") {
                        assert!(!query.sql.contains("mcp_grants"));
                        assert!(!query.sql.contains("mcp_authorization_requests"));
                    }
                });

                let pruned = store.prune(now(), 90).await.unwrap();
                assert_eq!(pruned, Default::default());
                assert_eq!(db::table("mcp_oauth_clients").count().await.unwrap(), 2_000);
            })
            .await;
        })
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prune_releases_the_writer_between_batches_and_keeps_a_new_pending_approval() {
    use std::time::Duration;

    use tokio::{sync::Notify, time::timeout};

    let grant_batch_committed = Arc::new(Notify::new());
    let writer_finished = Arc::new(Notify::new());
    let app_builder = builder().with_events({
        let grant_batch_committed = grant_batch_committed.clone();
        let writer_finished = writer_finished.clone();
        move |events, _| {
            events.listen(move |event: event::Event<GrantRevoked>| {
                let grant_batch_committed = grant_batch_committed.clone();
                let writer_finished = writer_finished.clone();
                async move {
                    if event.reason == RevocationReason::Prune {
                        grant_batch_committed.notify_one();
                        timeout(Duration::from_secs(10), writer_finished.notified())
                            .await
                            .map_err(|_| laravel::Error::msg("the concurrent writer did not finish"))?;
                    }
                    Ok::<(), laravel::Error>(())
                }
            });
        }
    });
    Backend::Sqlite
        .run(app_builder, false, |app| async move {
            let (store, approval, stale_client) = app
                .scope(async || {
                    let store = laravel::resolve::<Store>().await.unwrap();
                    let old = seconds(now(), -91 * 86_400);
                    let stale_client = store
                        .insert_dcr_client(&client("mcp_c_new_pending"), old)
                        .await
                        .unwrap();
                    let approval_client = store
                        .insert_dcr_client(&client("mcp_c_approval"), now())
                        .await
                        .unwrap();
                    let expires = seconds(now(), 300);
                    let approval = store
                        .insert_pending(&approval_client, &authorization(), None, expires, now())
                        .await
                        .unwrap();
                    let grant = store
                        .create_or_reuse_grant("42", &approval_client, "example", &["mcp".into()], old)
                        .await
                        .unwrap();
                    assert!(
                        store
                            .revoke(&grant.id, "42", RevocationReason::Application, old)
                            .await
                            .unwrap()
                    );
                    (store, approval, stale_client)
                })
                .await;

            let writer = tokio::spawn({
                let app = app.clone();
                let store = store.clone();
                async move {
                    timeout(Duration::from_secs(10), grant_batch_committed.notified())
                        .await
                        .expect("prune did not commit its grant batch");
                    let outcome = timeout(
                        Duration::from_secs(4),
                        app.scope(async || {
                            let expires = seconds(now(), 300);
                            let decision = store
                                .decide_pending(&approval, now(), |_| {
                                    Ok(Some(Approval {
                                        user_id: "42".into(),
                                        family: "example".into(),
                                        code_hash: digest(1),
                                        expires_at: expires,
                                    }))
                                })
                                .await?;
                            let pending = store
                                .insert_pending(&stale_client, &authorization(), None, expires, now())
                                .await?;
                            Ok::<_, laravel_rust_mcp_oauth::error::Error>((decision, pending))
                        }),
                    )
                    .await;
                    writer_finished.notify_one();
                    outcome.expect("approval and insertion waited for prune's writer lock")
                }
            });
            let pruned = app.scope(async || store.prune(now(), 90).await).await.unwrap();
            let (decision, pending) = writer.await.unwrap().unwrap();
            assert!(decision.unwrap().approved.is_some());
            assert_eq!((pruned.grants, pruned.clients), (1, 0));
            app.scope(async || {
                assert!(store.find_live_pending(&pending, now()).await.unwrap().is_some());
                assert!(store.find_client("mcp_c_new_pending").await.unwrap().is_some());
            })
            .await;
        })
        .await;
}

#[laravel::test(app = application)]
async fn application_owned_integer_columns_accept_decimal_ids() {
    db::default_connection()
        .unwrap()
        .schema()
        .create("external_grants", |table| {
            table.ulid("id").primary();
            table.big_integer("user_id");
            table.ulid("mcp_oauth_client_id");
            table.json("scopes");
            table.string("family");
            table.timestamp("last_used_at").nullable();
            table.timestamp("revoked_at").nullable();
            table.timestamps();
        })
        .await
        .unwrap();
    db::table("external_grants")
        .insert(values! {
            id: "existed", user_id: 42_i64, mcp_oauth_client_id: "unused",
            scopes: laravel::db::Json(["mcp"]), family: "example",
        })
        .await
        .unwrap();
    let settings = McpOAuthConfig {
        table_prefix: "external_".into(),
        migrations: false,
        ..McpOAuthConfig::default()
    };
    let store = Store::new(&settings).unwrap().with_integer_user_ids();
    let found = store.find_active_grant("existed").await.unwrap().unwrap();
    assert_eq!(found.user_id, "42");
    assert!(
        db::table("external_grants")
            .filter(col("user_id").eq(42_i64))
            .exists()
            .await
            .unwrap()
    );
}

async fn reads_use_the_writer(app: Application) {
    app.scope(async || {
        let store = laravel::resolve::<Store>().await.unwrap();
        db::query!("CREATE TABLE writer_only_users (id VARCHAR(255) PRIMARY KEY)")
            .statement()
            .await
            .unwrap();
        let user_id = User.auth_id();
        db::table("writer_only_users")
            .insert(values! { id: &user_id })
            .await
            .unwrap();
        let registration = client("mcp_c_writer");
        let client_id = store.insert_dcr_client(&registration, now()).await.unwrap();
        let grant = store
            .create_or_reuse_grant(&user_id, &client_id, "example", &[], now())
            .await
            .unwrap();
        let tokens = store
            .insert_pair(&grant.id, None, &pair(10, now()), now())
            .await
            .unwrap()
            .unwrap();

        // The reader can answer queries but cannot see any of the writer's tables.
        db::query!("SELECT 1").select().await.unwrap();
        for table in [
            "writer_only_users",
            "mcp_oauth_clients",
            "mcp_grants",
            "mcp_tokens",
        ] {
            assert!(
                db::table(table).exists().await.is_err(),
                "{table} was visible to the reader"
            );
        }
        assert_eq!(
            store
                .find_client(&registration.client_id)
                .await
                .unwrap()
                .unwrap()
                .id,
            client_id
        );
        assert_eq!(
            store.find_active_grant(&grant.id).await.unwrap().unwrap().id,
            grant.id
        );
        assert_eq!(store.find_access(&digest(10)).await.unwrap().unwrap().id, tokens);
        assert_eq!(store.find_refresh(&digest(11)).await.unwrap().unwrap().id, tokens);
        assert_eq!(
            store
                .find_user(&Users, &user_id)
                .await
                .unwrap()
                .unwrap()
                .auth_id(),
            user_id
        );
    })
    .await;
}

macro_rules! storage_tests {
    ($module:ident, $backend:expr) => {
        mod $module {
            use super::*;

            #[tokio::test]
            async fn bundled_migrations_create_five_tables_and_commands_run() {
                $backend
                    .run(builder(), false, migrations_and_commands)
                    .await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn two_pending_decisions_have_one_winner() {
                $backend
                    .run(builder(), false, competing_pending_decisions)
                    .await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn two_code_exchanges_have_one_winner() {
                $backend
                    .run(builder(), false, competing_code_exchanges)
                    .await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn two_refresh_rotations_have_one_winner_before_and_during_grace() {
                $backend
                    .run(builder(), false, competing_refresh_rotations)
                    .await;
            }

            #[tokio::test]
            async fn grants_are_reused_and_revoke_all_is_scoped_to_the_account() {
                $backend
                    .run(builder(), false, |app| async move {
                        app.scope(grant_reuse_and_revoke_all).await;
                    })
                    .await;
            }

            #[tokio::test]
            async fn account_keys_and_client_ids_keep_their_trailing_spaces() {
                $backend
                    .run(builder(), false, trailing_spaces_are_significant)
                    .await;
            }

            #[tokio::test]
            async fn revocation_honors_foreign_access_and_refresh_expiries() {
                $backend
                    .run(
                        builder(),
                        false,
                        revoke_honors_foreign_access_and_refresh_expiry,
                    )
                    .await;
            }

            #[tokio::test]
            async fn pending_and_code_expiry_uses_foreign_timestamps() {
                $backend
                    .run(builder(), false, |app| async move {
                        app.scope(pending_and_code_claims_honor_foreign_expiry)
                            .await;
                    })
                    .await;
            }

            #[tokio::test]
            async fn cimd_refresh_accepts_a_foreign_metadata_timestamp() {
                $backend
                    .run(builder(), false, |app| async move {
                        app.scope(cimd_replaces_metadata_written_with_a_foreign_timestamp)
                            .await;
                    })
                    .await;
            }

            #[tokio::test]
            async fn prune_compares_foreign_timestamps_chronologically() {
                $backend
                    .run(builder(), false, |app| async move {
                        app.scope(prune_keeps_live_foreign_rows_and_removes_expired_ones)
                            .await;
                    })
                    .await;
            }

            #[tokio::test]
            async fn prune_applies_each_record_types_cutoff() {
                $backend
                    .run(builder(), false, |app| async move {
                        app.scope(pruning_uses_each_record_types_own_cutoff).await;
                    })
                    .await;
            }

            #[tokio::test]
            async fn prune_keeps_clients_with_live_pending_approvals() {
                $backend
                    .run(builder(), false, |app| async move {
                        app.scope(pruning_preserves_clients_until_their_pending_approvals_expire)
                            .await;
                    })
                    .await;
            }

            #[tokio::test]
            async fn client_grant_token_and_user_reads_use_the_writer() {
                $backend.run(builder(), true, reads_use_the_writer).await;
            }
        }
    };
}

storage_tests!(sqlite, Backend::Sqlite);
#[cfg(feature = "postgres")]
storage_tests!(postgres, Backend::Postgres);
#[cfg(feature = "mysql")]
storage_tests!(mysql, Backend::Mysql);

#[tokio::test]
async fn a_prune_sweep_stops_at_the_rows_that_existed_when_it_started() {
    use std::sync::atomic::{AtomicU32, Ordering};

    let inserted = Arc::new(AtomicU32::new(0));
    let app_builder = builder().with_events({
        let inserted = inserted.clone();
        move |events, _| {
            events.listen(move |event: event::Event<GrantRevoked>| {
                let inserted = inserted.clone();
                async move {
                    // Each pruned grant makes a newer stale grant appear, as a busy server would.
                    // An unbounded sweep would keep chasing them; cap it so a regression fails fast.
                    let round = if event.reason == RevocationReason::Prune {
                        inserted.fetch_add(1, Ordering::SeqCst)
                    } else {
                        u32::MAX
                    };
                    if round < 20 {
                        // ULIDs only order across milliseconds: make the newcomer strictly newer.
                        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                        let store = laravel::resolve::<Store>().await?;
                        let old = seconds(now(), -91 * 86_400);
                        let client = store
                            .insert_dcr_client(&client(&format!("mcp_c_newcomer_{round}")), now())
                            .await
                            .map_err(|error| laravel::Error::msg(error.to_string()))?;
                        let grant = store
                            .create_or_reuse_grant("43", &client, "example", &["mcp".into()], old)
                            .await
                            .map_err(|error| laravel::Error::msg(error.to_string()))?;
                        store
                            .revoke(&grant.id, "43", RevocationReason::Application, old)
                            .await
                            .map_err(|error| laravel::Error::msg(error.to_string()))?;
                    }
                    Ok::<(), laravel::Error>(())
                }
            });
        }
    });
    Backend::Sqlite
        .run(app_builder, false, |app| async move {
            app.scope(async || {
                let store = laravel::resolve::<Store>().await.unwrap();
                let old = seconds(now(), -91 * 86_400);
                let client = store
                    .insert_dcr_client(&client("mcp_c_seed"), now())
                    .await
                    .unwrap();
                let grant = store
                    .create_or_reuse_grant("42", &client, "example", &["mcp".into()], old)
                    .await
                    .unwrap();
                assert!(
                    store
                        .revoke(&grant.id, "42", RevocationReason::Application, old)
                        .await
                        .unwrap()
                );

                let pruned = store.prune(now(), 90).await.unwrap();

                assert_eq!(
                    pruned.grants, 1,
                    "the sweep must not chase grants inserted while it runs"
                );
                assert_eq!(inserted.load(Ordering::SeqCst), 1);
            })
            .await;
        })
        .await;
}
