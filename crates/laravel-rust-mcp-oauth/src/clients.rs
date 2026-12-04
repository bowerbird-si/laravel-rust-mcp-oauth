//! Resolves public client IDs and maintains the validated metadata cache.

use jiff::{SignedDuration, Timestamp};

use crate::{
    config::McpOAuthConfig,
    error::Result,
    fetch::{Documents, FakeDocuments, FetchError, HttpDocuments},
    protocol::{
        cimd,
        known_clients::{self, KnownClient},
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
        if cached.as_ref().is_some_and(|client| !is_cimd(client, id)) {
            return Ok(None);
        }
        if cached
            .as_ref()
            .is_some_and(|client| fresh(client, now, config.metadata_cache_hours))
        {
            return Ok(cached);
        }

        let document = match documents.get(id).await {
            Ok(bytes) => cimd::parse_document(id, &bytes).ok(),
            Err(FetchError::Transient) => {
                return Ok(store.find_client(id).await?.filter(|client| {
                    is_cimd(client, id) && fresh(client, now, config.metadata_max_stale_hours)
                }));
            }
            Err(_) => None,
        };
        let metadata = document.map(|document| ClientMetadata {
            family: known_clients::family(id, document.client_name.as_deref(), "", &self.known),
            client_id: document.client_id,
            name: document.client_name,
            client_uri: document.client_uri,
            logo_uri: document.logo_uri,
            redirect_uris: document.redirect_uris,
        });
        Ok(store
            .refresh_cimd_client(id, cached.as_ref(), metadata.as_ref(), now)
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

    async fn assert_winning_refresh(
        app: &Application,
        id: &str,
        now: Timestamp,
        slow_result: std::result::Result<Vec<u8>, FetchError>,
        fast_result: std::result::Result<Vec<u8>, FetchError>,
        expected: &[&str],
    ) {
        let config = McpOAuthConfig {
            metadata_cache_hours: 0,
            ..McpOAuthConfig::default()
        };
        let store = Store::new(&config).unwrap();
        let registry = ClientRegistry::new(vec![], Some(FakeDocuments::default())).unwrap();
        let started = Barrier::new(2);
        let resume = Barrier::new(2);
        let slow = DelayedDocument {
            started: &started,
            resume: &resume,
            response: slow_result,
        };
        let fast = FakeDocuments::default();
        fast.insert(id, fast_result);
        let (slow, fast) = tokio::join!(
            app.scope(async || registry
                .resolve_cimd(&slow, &store, &config, id, now)
                .await
                .unwrap()),
            async {
                started.wait().await;
                let result = app
                    .scope(async || {
                        registry
                            .resolve_cimd(&fast, &store, &config, id, now)
                            .await
                            .unwrap()
                    })
                    .await;
                resume.wait().await;
                result
            },
        );
        let stored = app
            .scope(async || store.find_client(id).await.unwrap().unwrap())
            .await;
        assert_eq!(stored.redirect_uris, expected);
        for result in [slow, fast] {
            match result {
                Some(client) => {
                    assert!(!expected.is_empty());
                    assert_eq!(client.redirect_uris, expected);
                    assert_eq!(client.id, stored.id);
                }
                None => assert!(expected.is_empty()),
            }
        }
    }

    #[tokio::test]
    async fn concurrent_cimd_refreshes_use_only_the_winning_snapshot() {
        let directory = tempfile::tempdir().unwrap();
        let sqlite = format!(
            "sqlite://{}?mode=rwc&journal_mode=wal",
            directory.path().join("oauth.sqlite").display()
        );
        let mut urls = vec![sqlite];
        if cfg!(feature = "postgres") {
            urls.extend(std::env::var("TEST_POSTGRES_URL").ok());
        }

        for url in urls {
            let app = Application::configure()
                .for_testing(env!("CARGO_MANIFEST_DIR"))
                .with_env("DATABASE_URL", url)
                .with_config(|config, env| {
                    config.discover(env!("CARGO_CRATE_NAME"), env);
                })
                .with_migrations(crate::provider::migrations())
                .create();
            app.command("migrate --force").await.assert_successful();

            let id = format!("https://client.example/{}.json", laravel::str::ulid());
            let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();
            let original = "https://client.example/original";
            let current = "https://client.example/current";
            let initial_document = document(&id, original);
            let current_document = document(&id, current);

            // Both reads originally found no row. Only the first insertion applies.
            assert_winning_refresh(
                &app,
                &id,
                now,
                Ok(initial_document.clone()),
                Ok(current_document.clone()),
                &[current],
            )
            .await;
            // Keep the clock fixed even across successive writes to exercise timestamp collisions.
            assert_winning_refresh(
                &app,
                &id,
                now,
                Ok(initial_document.clone()),
                Err(FetchError::Permanent),
                &[],
            )
            .await;
            assert_winning_refresh(
                &app,
                &id,
                now,
                Ok(initial_document),
                Err(FetchError::Permanent),
                &[],
            )
            .await;
            assert_winning_refresh(
                &app,
                &id,
                now,
                Err(FetchError::Permanent),
                Ok(current_document),
                &[current],
            )
            .await;
        }
    }
}
