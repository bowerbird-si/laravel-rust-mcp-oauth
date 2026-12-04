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

    use laravel::Application;
    use tokio::sync::Barrier;

    use super::*;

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
        serde_json::json!({ "client_id": ID, "redirect_uris": redirects })
            .to_string()
            .into_bytes()
    }

    const ID: &str = "https://client.example/client.json";
    const OLD: &str = "https://client.example/original";
    const NEW: &str = "https://client.example/current";

    struct RefreshTest {
        app: Application,
        config: McpOAuthConfig,
        registry: ClientRegistry,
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
                    .with_env("CACHE_STORE", cache_store)
                    .with_config(|config, env| {
                        config.discover(env!("CARGO_CRATE_NAME"), env);
                    })
                    .with_migrations(crate::provider::migrations());
                let test = test.clone();
                backend
                    .run(builder, false, async |app| {
                        let config = McpOAuthConfig {
                            metadata_cache_hours: 1,
                            ..McpOAuthConfig::default()
                        };
                        let now = "2026-12-04T12:00:00Z".parse().unwrap();
                        app.travel_to(now);
                        Box::pin(test(Self {
                            app,
                            store: Store::new(&config).unwrap(),
                            config,
                            registry: ClientRegistry::new(vec![], Some(FakeDocuments::default())).unwrap(),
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
            tokio::time::timeout(std::time::Duration::from_secs(15), async {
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
            .expect("both metadata fetches must reach the barriers")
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

        async fn resolve_after_lease_loss(&self, callbacks: &[&str]) -> Result<Option<Client>> {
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
            Box::pin(self.resolve(Ok(document(callbacks)))).await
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

    #[tokio::test]
    async fn competing_positive_fetches_return_the_first_committed_version_after_lease_loss() {
        RefreshTest::run("memory", async |mut test| {
            let (loser, winner) = test
                .race(Ok(document(&[OLD])), test.resolve_after_lease_loss(&[NEW]))
                .await;
            assert_eq!(loser.unwrap().unwrap().redirect_uris, [NEW]);
            let winner = winner.unwrap().unwrap();

            test.advance(3600);
            let (loser, winner_refresh) = test
                .race(Ok(document(&[NEW])), test.resolve_after_lease_loss(&[NEW, OLD]))
                .await;
            let committed = winner_refresh.unwrap().unwrap();
            assert!(committed.metadata_fetched_at > winner.metadata_fetched_at);
            let observed = loser.unwrap().unwrap();
            assert_eq!(observed.metadata_fetched_at, committed.metadata_fetched_at);
            assert_eq!(observed.redirect_uris, [NEW, OLD]);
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
