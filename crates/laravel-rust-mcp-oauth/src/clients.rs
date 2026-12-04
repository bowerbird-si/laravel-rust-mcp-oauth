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
        secret,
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
                return Ok(cached);
            }
        }

        let key = format!("mcp-oauth:{}:cimd:{}", config.table_prefix, secret::digest(id));
        let lock = cache::lock(&key, 15.seconds())?;
        let refreshed = lock
            .get(async || {
                self.fetch_and_store(documents, store, config, id, now, &lock)
                    .await
                    .map_err(laravel::Error::from)
            })
            .await?;
        if let Some(result) = refreshed {
            return Ok(result);
        }

        let stale = Self::usable_stale(store, config, id, now).await?;
        if stale.is_none() {
            return Err(laravel::Error::msg("the OAuth client metadata refresh is in progress").into());
        }
        Ok(stale)
    }

    async fn usable_stale(
        store: &Store,
        config: &McpOAuthConfig,
        id: &str,
        now: Timestamp,
    ) -> Result<Option<Client>> {
        Ok(store
            .find_client(id)
            .await?
            .filter(|client| is_cimd(client, id) && fresh(client, now, config.metadata_max_stale_hours)))
    }

    async fn fetch_and_store(
        &self,
        documents: &impl Documents,
        store: &Store,
        config: &McpOAuthConfig,
        id: &str,
        now: Timestamp,
        lock: &cache::Lock,
    ) -> Result<Option<Client>> {
        // A worker may have refreshed the row between our first read and acquisition.
        let observed = store.find_client(id).await?;
        if let Some(client) = &observed {
            if !is_cimd(client, id) {
                return Ok(None);
            }
            if fresh(client, now, config.metadata_cache_hours) {
                return Ok(observed);
            }
        }

        let document = match documents.get(id).await {
            Ok(bytes) => cimd::parse_document(id, &bytes).ok(),
            Err(FetchError::Transient) => {
                return Self::usable_stale(store, config, id, now).await;
            }
            Err(_) => None,
        };
        // Verify this worker still owns the lease before applying the fetch result.
        if !lock.refresh().await? {
            return Err(laravel::Error::msg("the OAuth client metadata refresh lost its lock").into());
        }
        let metadata = document.map(|document| ClientMetadata {
            family: known_clients::family(id, None, "", &self.known),
            client_id: document.client_id,
            name: document.client_name,
            client_uri: document.client_uri,
            logo_uri: document.logo_uri,
            redirect_uris: document.redirect_uris,
        });
        Ok(store
            .refresh_cimd_client(id, observed.as_ref(), metadata.as_ref(), now)
            .await?
            .filter(|client| !client.redirect_uris.is_empty()))
    }
}

pub(crate) fn valid_client_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 512 && !id.chars().any(char::is_control)
}

fn is_cimd(client: &Client, id: &str) -> bool {
    client.registration == "cimd" && client.client_id == id
}

fn fresh(client: &Client, now: Timestamp, hours: u32) -> bool {
    hours > 0
        && !client.redirect_uris.is_empty()
        && client.metadata_fetched_at.is_some_and(|fetched| {
            let age = now.duration_since(fetched);
            age >= SignedDuration::from_secs(-1) && age < SignedDuration::from_secs(i64::from(hours) * 3600)
        })
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use laravel::{Application, testing::MakesConsoleRequests};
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

    fn document(id: &str, redirect: &str) -> Vec<u8> {
        serde_json::json!({ "client_id": id, "redirect_uris": [redirect] })
            .to_string()
            .into_bytes()
    }

    fn application(directory: &tempfile::TempDir) -> Application {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_env(
                "DATABASE_URL",
                format!(
                    "sqlite://{}?mode=rwc&journal_mode=wal",
                    directory.path().join("oauth.sqlite").display()
                ),
            )
            .with_env("CACHE_STORE", "memory")
            .with_config(|config, env| {
                config.discover(env!("CARGO_CRATE_NAME"), env);
            })
            .with_migrations(crate::provider::migrations())
            .create()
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
        _directory: tempfile::TempDir,
    }

    impl RefreshTest {
        async fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let app = application(&directory);
            app.command("migrate --force").await.assert_successful();
            let config = McpOAuthConfig {
                metadata_cache_hours: 0,
                ..McpOAuthConfig::default()
            };
            Self {
                _directory: directory,
                app,
                store: Store::new(&config).unwrap(),
                config,
                registry: ClientRegistry::new(vec![], Some(FakeDocuments::default())).unwrap(),
                now: "2026-12-04T12:00:00Z".parse().unwrap(),
            }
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
    }

    #[tokio::test]
    async fn first_cimd_invalidation_excludes_a_competing_positive_fetch() {
        let test = RefreshTest::new().await;
        let (invalid, contender) = test
            .race(Err(FetchError::Permanent), test.resolve(Ok(document(ID, OLD))))
            .await;
        assert!(contender.is_err());
        assert!(invalid.unwrap().is_none());
        test.app
            .scope(async || {
                assert!(test.store.find_client(ID).await.unwrap().is_none());
                assert!(test.resolve(Err(FetchError::Permanent)).await.unwrap().is_none());
            })
            .await;
    }

    #[tokio::test]
    async fn a_first_success_releases_the_lock_for_later_invalidation() {
        let test = RefreshTest::new().await;
        let (valid, contender) = test
            .race(Ok(document(ID, OLD)), test.resolve(Err(FetchError::Permanent)))
            .await;
        assert!(contender.is_err());
        assert_eq!(valid.unwrap().unwrap().redirect_uris, [OLD]);
        test.app
            .scope(async || {
                assert!(test.resolve(Err(FetchError::Permanent)).await.unwrap().is_none());
                assert!(
                    test.store
                        .find_client(ID)
                        .await
                        .unwrap()
                        .unwrap()
                        .redirect_uris
                        .is_empty()
                );
            })
            .await;
    }

    #[tokio::test]
    async fn a_contended_refresh_uses_only_a_bounded_stale_copy() {
        let mut test = RefreshTest::new().await;
        test.app.scope(async || test.write(OLD).await).await;

        let (fresh, contender) = test
            .race(Ok(document(ID, NEW)), test.resolve(Err(FetchError::Permanent)))
            .await;
        assert_eq!(contender.unwrap().unwrap().redirect_uris, [OLD]);
        assert_eq!(fresh.unwrap().unwrap().redirect_uris, [NEW]);

        test.now = test
            .now
            .checked_add(SignedDuration::from_secs(8 * 86400))
            .unwrap();
        let (invalid, contender) = test
            .race(Err(FetchError::Permanent), test.resolve(Ok(document(ID, OLD))))
            .await;
        assert!(contender.is_err());
        assert!(invalid.unwrap().is_none());
    }

    #[tokio::test]
    async fn losing_conditional_cimd_writes_use_the_winner_in_both_orders() {
        let test = RefreshTest::new().await;
        let (loser, inserted) = test.race(Ok(document(ID, OLD)), test.write(NEW)).await;
        assert_eq!(loser.unwrap().unwrap().redirect_uris, inserted.redirect_uris);
        for (in_flight, winner) in [
            (Ok(document(ID, OLD)), vec![]),
            (Err(FetchError::Permanent), vec![NEW]),
        ] {
            let (loser, ()) = test
                .race(in_flight, async {
                    let observed = test.store.find_client(ID).await.unwrap().unwrap();
                    if let [callback] = winner.as_slice() {
                        test.write(callback).await;
                    } else {
                        test.store
                            .refresh_cimd_client(ID, Some(&observed), None, test.now)
                            .await
                            .unwrap();
                    }
                })
                .await;
            let stored = loser
                .unwrap()
                .map_or_else(Vec::new, |client| client.redirect_uris);
            assert_eq!(stored, winner);
        }
    }
}
