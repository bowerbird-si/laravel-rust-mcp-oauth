//! Resolves public client IDs and maintains the validated metadata cache.

use jiff::{SignedDuration, Timestamp};
use laravel::{cache, time::ToSpan};

use crate::{
    config::McpOAuthConfig,
    error::Result,
    fetch::{Documents, FakeDocuments, FetchError, HttpDocuments},
    protocol::{
        cimd,
        known_clients::{self, KnownClient},
        redirect_uri, secret,
    },
    store::{Client, ClientMetadata, Store},
};

enum Backend {
    Http(HttpDocuments),
    Fake(FakeDocuments),
}

/// Resolves registrations using the writer and the application's document fetcher.
///
/// The OAuth service provider registers one registry per application.
pub struct ClientRegistry {
    backend: Backend,
    known: Vec<KnownClient>,
}

impl ClientRegistry {
    pub(crate) fn new(
        additional: Vec<KnownClient>,
        fake: Option<FakeDocuments>,
    ) -> std::result::Result<Self, FetchError> {
        let backend = match fake {
            Some(fake) => Backend::Fake(fake),
            None => Backend::Http(HttpDocuments::new()?),
        };
        let mut known = additional;
        known.extend(known_clients::built_in());
        Ok(Self { backend, known })
    }

    /// The effective client identities, including application-supplied definitions.
    pub fn known_clients(&self) -> &[KnownClient] {
        &self.known
    }

    /// Change a canned fetch response. Returns false when this registry uses the network.
    ///
    /// ```ignore
    /// registry.fake_metadata("https://client.example/client.json", Ok(document_bytes));
    /// ```
    pub fn fake_metadata(
        &self,
        url: impl Into<String>,
        response: std::result::Result<Vec<u8>, FetchError>,
    ) -> bool {
        if let Backend::Fake(fake) = &self.backend {
            fake.insert(url, response);
            return true;
        }
        false
    }

    /// Resolve a client ID, refreshing its metadata when the cached copy is no longer fresh.
    ///
    /// The result is absent if the client is unknown or its metadata failed validation.
    pub async fn resolve(
        &self,
        store: &Store,
        config: &McpOAuthConfig,
        id: &str,
        now: Timestamp,
    ) -> Result<Option<Client>> {
        if !valid_client_id(id) {
            return Ok(None);
        }
        if !cimd::is_document_url(id) {
            return Ok(store
                .find_client(id)
                .await?
                .filter(|client| client.registration == "dcr" && client.client_id == id));
        }
        if !config.client_metadata_documents {
            return Ok(None);
        }

        match &self.backend {
            Backend::Http(http) => self.resolve_cimd(http, store, config, id, now).await,
            Backend::Fake(fake) => self.resolve_cimd(fake, store, config, id, now).await,
        }
    }

    async fn resolve_cimd(
        &self,
        documents: &impl Documents,
        store: &Store,
        config: &McpOAuthConfig,
        id: &str,
        now: Timestamp,
    ) -> Result<Option<Client>> {
        let cached = store.find_client(id).await?;
        if let Some(client) = &cached {
            if !is_cimd(client, id) {
                return Ok(None);
            }
            if fresh(client, now, config.metadata_cache_hours) {
                return Ok(cached.filter(has_callbacks));
            }
        }

        let key = format!("mcp-oauth:{}:cimd:{}", config.table_prefix, secret::digest(id));
        let lock = cache::lock(&key, 15.seconds())?;
        let refreshed = lock
            .get(async || {
                self.fetch_and_store(documents, store, config, id)
                    .await
                    .map_err(laravel::Error::from)
            })
            .await?;
        if let Some(result) = refreshed {
            return Ok(result);
        }

        let stale = Self::usable_stale(store, config, id).await?;
        if stale.is_none() {
            return Err(laravel::Error::msg("the OAuth client metadata refresh is in progress").into());
        }
        Ok(stale)
    }

    async fn usable_stale(store: &Store, config: &McpOAuthConfig, id: &str) -> Result<Option<Client>> {
        let cached = store.find_client(id).await?;
        let now = laravel::now().timestamp();
        Ok(cached.filter(|client| {
            is_cimd(client, id)
                && has_callbacks(client)
                && fresh(client, now, config.metadata_max_stale_hours)
        }))
    }

    async fn fetch_and_store(
        &self,
        documents: &impl Documents,
        store: &Store,
        config: &McpOAuthConfig,
        id: &str,
    ) -> Result<Option<Client>> {
        // A worker may have refreshed the row between our first read and acquisition.
        let observed = store.find_client(id).await?;
        if let Some(client) = &observed {
            if !is_cimd(client, id) {
                return Ok(None);
            }
            if fresh(client, laravel::now().timestamp(), config.metadata_cache_hours) {
                return Ok(observed.filter(has_callbacks));
            }
        }

        let document = match documents.get(id).await {
            Ok(bytes) => cimd::parse_document(id, &bytes).ok(),
            Err(FetchError::Transient) => return Self::usable_stale(store, config, id).await,
            Err(_) => None,
        };
        let now = laravel::now().timestamp();
        let Some(document) = document.filter(|document| {
            observed.as_ref().is_none_or(|client| {
                client.redirect_uris.iter().all(|previous| {
                    document
                        .redirect_uris
                        .iter()
                        .any(|current| redirect_uri::matches(current, previous))
                })
            })
        }) else {
            store.invalidate_cimd_client(id, now).await?;
            return Ok(None);
        };

        let metadata = ClientMetadata {
            family: known_clients::family(id, None, "", &self.known),
            client_id: document.client_id,
            name: document.client_name,
            client_uri: document.client_uri,
            logo_uri: document.logo_uri,
            redirect_uris: document.redirect_uris,
        };
        Ok(store
            .refresh_cimd_client(observed.as_ref(), &metadata, now)
            .await?
            .filter(has_callbacks))
    }
}

pub(crate) fn valid_client_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 512 && !id.chars().any(char::is_control)
}

fn is_cimd(client: &Client, id: &str) -> bool {
    client.registration == "cimd" && client.client_id == id
}

fn has_callbacks(client: &Client) -> bool {
    !client.redirect_uris.is_empty()
}

fn fresh(client: &Client, now: Timestamp, hours: u32) -> bool {
    hours > 0
        && client.metadata_fetched_at.is_some_and(|fetched| {
            let age = now.duration_since(fetched);
            (age >= SignedDuration::from_secs(-1) || !has_callbacks(client))
                && age < SignedDuration::from_secs(i64::from(hours) * 3600)
        })
}

#[cfg(test)]
#[path = "../tests/support_db/mod.rs"]
mod support_db;

#[cfg(test)]
mod tests {
    use std::future::Future;

    use laravel::{
        Application,
        auth::{Authenticatable, UserProvider},
        container::Inject,
        hash::PasswordHash,
        testing::{MakesConsoleRequests, MakesHttpRequests, TestResponse},
    };
    use tokio::sync::Barrier;

    use super::*;
    use crate::{
        provider::McpOAuthServiceProvider,
        store::{Authorization, Digest},
    };

    #[derive(Clone)]
    struct User;

    impl Authenticatable for User {
        type Id = String;

        fn auth_id(&self) -> String {
            "test-account".to_owned()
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

        async fn find(&self, _: &String) -> laravel::Result<Option<User>> {
            Ok(Some(User))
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

    struct DelayedDocument<'a> {
        started: &'a Barrier,
        resume: &'a Barrier,
        response: std::result::Result<Vec<u8>, FetchError>,
    }

    impl Documents for DelayedDocument<'_> {
        async fn get(&self, _: &str) -> std::result::Result<Vec<u8>, FetchError> {
            self.started.wait().await;
            self.resume.wait().await;
            self.response.clone()
        }
    }

    fn document(redirects: &[&str]) -> Vec<u8> {
        named_document(redirects, "Example")
    }

    fn named_document(redirects: &[&str], name: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "client_id": ID,
            "redirect_uris": redirects,
            "client_name": name,
        }))
        .unwrap()
    }

    const ID: &str = "https://client.example/client.json";
    const OLD: &str = "https://client.example/original";
    const NEW: &str = "https://client.example/current";
    const KEEP: &str = "https://client.example/keep";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    struct RefreshTest {
        app: Application,
        config: McpOAuthConfig,
        registry: Inject<ClientRegistry>,
        store: Store,
        now: Timestamp,
    }

    impl RefreshTest {
        async fn run<F>(cache_store: &str, test: impl FnOnce(Self) -> F + Clone + Send + 'static)
        where
            F: Future<Output = ()> + Send + 'static,
        {
            use support_db::Backend;

            let backends = [
                Some(Backend::Sqlite),
                #[cfg(feature = "postgres")]
                std::env::var_os("TEST_POSTGRES_URL").map(|_| Backend::Postgres),
                #[cfg(feature = "mysql")]
                std::env::var_os("TEST_MYSQL_URL").map(|_| Backend::Mysql),
            ];
            for backend in backends.into_iter().flatten() {
                let builder = Application::configure()
                    .for_testing(env!("CARGO_MANIFEST_DIR"))
                    .with_env("APP_URL", "https://app.example")
                    .with_env("SESSION_DRIVER", "memory")
                    .with_env("CACHE_STORE", cache_store)
                    .with_env("MCP_OAUTH_METADATA_CACHE_HOURS", "1")
                    .with_providers(|providers| {
                        providers.add(McpOAuthServiceProvider::<Users>::new());
                    });
                let test = test.clone();
                backend
                    .run(builder, false, async |app| {
                        let (config, registry) = app
                            .scope(async || {
                                (
                                    laravel::config().section::<McpOAuthConfig>().clone(),
                                    laravel::resolve::<ClientRegistry>().await.unwrap(),
                                )
                            })
                            .await;
                        let now = "2026-12-04T12:00:00Z".parse().unwrap();
                        app.travel_to(now);
                        Box::pin(test(Self {
                            app,
                            store: Store::new(&config).unwrap(),
                            config,
                            registry,
                            now,
                        }))
                        .await;
                    })
                    .await;
            }
        }

        fn advance(&mut self, seconds: i64) {
            self.now = self.now.checked_add(SignedDuration::from_secs(seconds)).unwrap();
            self.app.travel_to(self.now);
        }

        async fn assert_invalidated(&self) -> Client {
            let client = self.store.find_client(ID).await.unwrap().unwrap();
            assert!(client.redirect_uris.is_empty());
            assert!(client.metadata_fetched_at.is_some());
            client
        }

        async fn write(&self, callback: &str) -> Client {
            self.store
                .upsert_cimd_client(
                    &ClientMetadata {
                        client_id: ID.to_owned(),
                        name: None,
                        client_uri: None,
                        logo_uri: None,
                        family: "other".to_owned(),
                        redirect_uris: vec![callback.to_owned()],
                    },
                    self.now,
                )
                .await
                .unwrap()
        }

        async fn race<T>(
            &self,
            response: std::result::Result<Vec<u8>, FetchError>,
            while_fetching: impl Future<Output = T>,
        ) -> (Result<Option<Client>>, T) {
            let started = Barrier::new(2);
            let resume = Barrier::new(2);
            let slow = DelayedDocument {
                started: &started,
                resume: &resume,
                response,
            };
            tokio::time::timeout(std::time::Duration::from_secs(60), async {
                tokio::join!(
                    self.app.scope(async || self
                        .registry
                        .resolve_cimd(&slow, &self.store, &self.config, ID, self.now)
                        .await),
                    async {
                        started.wait().await;
                        let result = self.app.scope(async || while_fetching.await).await;
                        resume.wait().await;
                        result
                    },
                )
            })
            .await
            .expect("the metadata fetch race must finish")
        }

        async fn resolve(
            &self,
            response: std::result::Result<Vec<u8>, FetchError>,
        ) -> Result<Option<Client>> {
            let documents = FakeDocuments::default();
            documents.insert(ID, response);
            self.registry
                .resolve_cimd(&documents, &self.store, &self.config, ID, self.now)
                .await
        }

        async fn resolve_after_lease_loss(&self, document: Vec<u8>) -> Result<Option<Client>> {
            let key = format!(
                "mcp-oauth:{}:cimd:{}",
                self.config.table_prefix,
                secret::digest(ID)
            );
            cache::lock(&key, 15.seconds())
                .unwrap()
                .force_release()
                .await
                .unwrap();
            Box::pin(self.resolve(Ok(document))).await
        }

        async fn authorize(&self, redirect: &str) -> TestResponse {
            let query = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("response_type", "code"),
                    ("client_id", ID),
                    ("redirect_uri", redirect),
                    ("code_challenge", CHALLENGE),
                    ("code_challenge_method", "S256"),
                ])
                .finish();
            self.app.get(format!("/oauth/authorize?{query}")).await
        }

        async fn code_for(&self, client: &Client, redirect_uri: &str) -> secret::Secret {
            let scopes = vec!["mcp".to_owned()];
            let grant = self
                .store
                .create_or_reuse_grant(&User.auth_id(), &client.id, &client.family, &scopes, self.now)
                .await
                .unwrap();
            let code = secret::generate(&self.config.token_prefix, secret::TokenKind::Code);
            self.store
                .insert_code(
                    &grant.id,
                    &Digest::from_hex(secret::digest(code.expose())).unwrap(),
                    &Authorization {
                        redirect_uri: redirect_uri.to_owned(),
                        code_challenge: CHALLENGE.to_owned(),
                        scopes,
                        resource: None,
                    },
                    self.now.checked_add(SignedDuration::from_secs(300)).unwrap(),
                    self.now,
                )
                .await
                .unwrap();
            code
        }

        async fn exchange(&self, code: &secret::Secret, redirect: &str) -> TestResponse {
            self.app
                .post("/oauth/token")
                .form([
                    ("grant_type", "authorization_code"),
                    ("client_id", ID),
                    ("code", code.expose()),
                    ("redirect_uri", redirect),
                    ("code_verifier", VERIFIER),
                ])
                .await
        }
    }

    #[tokio::test]
    async fn first_invalidation_blocks_an_in_flight_positive_fetch_with_discard_cache() {
        RefreshTest::run("discard", async |mut test| {
            let (positive, invalid) = test
                .race(Ok(document(&[OLD])), test.resolve(Err(FetchError::Permanent)))
                .await;
            assert!(invalid.unwrap().is_none());
            assert!(positive.unwrap().is_none());
            test.app
                .scope(async || {
                    test.assert_invalidated().await;
                    assert!(test.resolve(Ok(document(&[NEW]))).await.unwrap().is_none());
                })
                .await;

            test.advance(3600);
            test.app
                .scope(async || {
                    let recovered = test.resolve(Ok(document(&[NEW]))).await.unwrap().unwrap();
                    assert_eq!(recovered.redirect_uris, [NEW]);
                })
                .await;
        })
        .await;
    }

    #[tokio::test]
    async fn first_invalidation_clears_a_positive_fetch_that_wrote_first() {
        RefreshTest::run("discard", async |test| {
            let (invalid, positive) = test
                .race(Ok(b"{}".to_vec()), test.resolve(Ok(document(&[OLD]))))
                .await;
            let registered = positive.unwrap().unwrap();
            assert_eq!(registered.redirect_uris, [OLD]);
            assert!(invalid.unwrap().is_none());

            test.app
                .scope(async || {
                    let marker = test.assert_invalidated().await;
                    assert_eq!(marker.id, registered.id);
                    assert!(marker.metadata_fetched_at > registered.metadata_fetched_at);
                })
                .await;
        })
        .await;
    }

    #[tokio::test]
    async fn callback_removal_beats_an_in_flight_refresh_of_an_existing_client() {
        RefreshTest::run("discard", async |mut test| {
            let registered = test.app.scope(async || test.write(OLD).await).await;
            test.advance(3600);
            let (positive, removal) = test
                .race(Ok(document(&[OLD])), test.resolve(Ok(document(&[NEW]))))
                .await;
            assert!(removal.unwrap().is_none());
            assert!(positive.unwrap().is_none());

            test.app
                .scope(async || {
                    assert_eq!(test.assert_invalidated().await.id, registered.id);
                })
                .await;
        })
        .await;
    }

    async fn assert_removal_after_race(test: &RefreshTest, old_commits_first: bool) {
        let old = named_document(&[OLD, KEEP, NEW], "Old document");
        let new = named_document(&[NEW, KEEP], "New document");
        let (first, last, expected, name) = if old_commits_first {
            (old, new, [KEEP, NEW], "Old document")
        } else {
            (new, old, [NEW, KEEP], "New document")
        };
        let (reconciled, (committed, old_code)) = test
            .race(Ok(last), async {
                let committed = test.resolve_after_lease_loss(first).await.unwrap().unwrap();
                // Use a stored code fixture even when the new document commits first.
                let old_code = test.code_for(&committed, OLD).await;
                (committed, old_code)
            })
            .await;
        let reconciled = reconciled.unwrap().unwrap();
        assert_eq!(reconciled.id, committed.id);
        assert!(reconciled.metadata_fetched_at > committed.metadata_fetched_at);
        assert_eq!(reconciled.redirect_uris, expected);
        assert_eq!(reconciled.name.as_deref(), Some(name));

        test.authorize(OLD)
            .await
            .assert_status(400)
            .assert_header_missing("location");
        test.authorize(KEEP).await.assert_status(303);
        test.exchange(&old_code, OLD)
            .await
            .assert_status(400)
            .assert_json_path("error", "invalid_grant");
        let kept_code = test
            .app
            .scope(async || test.code_for(&reconciled, KEEP).await)
            .await;
        test.exchange(&kept_code, KEEP).await.assert_ok();
    }

    #[tokio::test]
    async fn first_registration_reconciles_callback_removal_in_both_commit_orders() {
        for old_commits_first in [true, false] {
            RefreshTest::run("memory", move |test| async move {
                assert_removal_after_race(&test, old_commits_first).await;
            })
            .await;
        }
    }

    #[tokio::test]
    async fn an_existing_registration_reconciles_callback_removal_in_both_commit_orders() {
        for old_commits_first in [true, false] {
            RefreshTest::run("memory", move |mut test| async move {
                test.app.scope(async || test.write(KEEP).await).await;
                test.advance(3600);
                assert_removal_after_race(&test, old_commits_first).await;
            })
            .await;
        }
    }

    #[tokio::test]
    async fn a_callback_seen_by_only_one_fetch_requires_a_later_clean_refresh() {
        RefreshTest::run("discard", async |mut test| {
            test.app.scope(async || test.write(KEEP).await).await;
            test.advance(3600);
            let expanded = document(&[KEEP, NEW]);
            let (reconciled, first) = test
                .race(Ok(document(&[KEEP])), test.resolve(Ok(expanded.clone())))
                .await;
            assert_eq!(first.unwrap().unwrap().redirect_uris, [KEEP, NEW]);
            assert_eq!(reconciled.unwrap().unwrap().redirect_uris, [KEEP]);
            assert!(test.registry.fake_metadata(ID, Ok(expanded)));
            test.authorize(NEW)
                .await
                .assert_status(400)
                .assert_header_missing("location");

            // The reconciliation advances the stored timestamp by one tick.
            test.advance(3601);
            test.authorize(NEW).await.assert_status(303);
        })
        .await;
    }

    #[tokio::test]
    async fn disjoint_exact_callback_lists_leave_an_invalidation_marker() {
        RefreshTest::run("discard", async |test| {
            let (reconciled, first) = test
                .race(
                    Ok(document(&["http://localhost:9001/callback"])),
                    test.resolve(Ok(document(&["http://localhost:9000/callback"]))),
                )
                .await;
            assert!(reconciled.unwrap().is_none());
            let first = first.unwrap().unwrap();
            test.app
                .scope(async || {
                    let marker = test.assert_invalidated().await;
                    assert_eq!(marker.id, first.id);
                    assert!(marker.metadata_fetched_at > first.metadata_fetched_at);
                })
                .await;
        })
        .await;
    }

    #[tokio::test]
    async fn agreeing_fetches_keep_the_first_writers_callbacks_and_metadata() {
        RefreshTest::run("discard", async |test| {
            let (reconciled, first) = test
                .race(
                    Ok(named_document(&[KEEP, NEW], "Second")),
                    test.resolve(Ok(named_document(&[NEW, KEEP], "First"))),
                )
                .await;
            let first = first.unwrap().unwrap();
            let reconciled = reconciled.unwrap().unwrap();
            assert_eq!(reconciled.redirect_uris, first.redirect_uris);
            assert_eq!(reconciled.name, first.name);
            assert!(reconciled.metadata_fetched_at > first.metadata_fetched_at);
        })
        .await;
    }

    #[tokio::test]
    async fn an_unused_invalidation_marker_is_pruned_and_can_register_again() {
        RefreshTest::run("discard", async |mut test| {
            assert!(test.registry.fake_metadata(ID, Err(FetchError::Permanent)));
            test.authorize(KEEP).await.assert_status(401);
            let marker = test.app.scope(async || test.assert_invalidated().await).await;

            let retention_hours =
                i64::from(test.config.metadata_cache_hours) + i64::from(test.config.metadata_max_stale_hours);
            test.advance(retention_hours * 3600);
            test.app
                .command("mcp-oauth:prune")
                .await
                .assert_successful()
                .assert_output_contains("and 0 clients");
            test.advance(1);
            test.app
                .command("mcp-oauth:prune")
                .await
                .assert_successful()
                .assert_output_contains("and 1 clients");
            test.app
                .scope(async || assert!(test.store.find_client(ID).await.unwrap().is_none()))
                .await;

            assert!(test.registry.fake_metadata(ID, Ok(document(&[KEEP]))));
            test.authorize(KEEP).await.assert_status(303);
            let registered = test
                .app
                .scope(async || test.store.find_client(ID).await.unwrap().unwrap())
                .await;
            assert_ne!(registered.id, marker.id);
            assert_eq!(registered.redirect_uris, [KEEP]);
        })
        .await;
    }

    #[tokio::test]
    async fn a_contended_refresh_uses_only_a_bounded_stale_copy() {
        RefreshTest::run("memory", async |mut test| {
            test.app.scope(async || test.write(OLD).await).await;
            test.advance(3600);

            let (fresh, contender) = test
                .race(Ok(document(&[OLD])), test.resolve(Err(FetchError::Permanent)))
                .await;
            assert_eq!(contender.unwrap().unwrap().redirect_uris, [OLD]);
            assert_eq!(fresh.unwrap().unwrap().redirect_uris, [OLD]);

            test.advance(8 * 86400);
            let (invalid, contender) = test
                .race(Err(FetchError::Permanent), test.resolve(Ok(document(&[OLD]))))
                .await;
            assert!(contender.is_err());
            assert!(invalid.unwrap().is_none());
        })
        .await;
    }

    #[tokio::test]
    async fn transient_failure_checks_stale_age_when_the_fetch_finishes() {
        RefreshTest::run("memory", async |mut test| {
            test.app.scope(async || test.write(OLD).await).await;
            let stale_lifetime = i64::from(test.config.metadata_max_stale_hours) * 3600;
            test.advance(stale_lifetime - 1);

            let (transient, ()) = test
                .race(Err(FetchError::Transient), async {
                    test.app.travel(std::time::Duration::from_secs(1));
                })
                .await;
            assert!(transient.unwrap().is_none());
        })
        .await;
    }
}
