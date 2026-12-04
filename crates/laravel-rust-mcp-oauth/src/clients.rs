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

        let cached = store
            .find_client(id)
            .await?
            .filter(|client| client.registration == "cimd" && client.client_id == id);
        if cached
            .as_ref()
            .is_some_and(|client| fresh(client, now, config.metadata_cache_hours))
        {
            return Ok(cached);
        }

        let response = match &self.backend {
            Backend::Http(http) => http.get(id).await,
            Backend::Fake(fake) => fake.get(id).await,
        };
        let document = match response {
            Ok(bytes) => cimd::parse_document(id, &bytes).ok(),
            Err(FetchError::Transient) => {
                // A concurrent refresh may already have invalidated this entry.
                return Ok(store.find_client(id).await?.filter(|client| {
                    client.registration == "cimd"
                        && client.client_id == id
                        && fresh(client, now, config.metadata_max_stale_hours)
                }));
            }
            Err(_) => None,
        };
        let Some(document) = document else {
            if let Some(client) = cached {
                store.invalidate_cimd_client(&client, now).await?;
            }
            return Ok(None);
        };

        let metadata = ClientMetadata {
            family: known_clients::family(id, document.client_name.as_deref(), "", &self.known),
            client_id: document.client_id,
            name: document.client_name,
            client_uri: document.client_uri,
            logo_uri: document.logo_uri,
            redirect_uris: document.redirect_uris,
        };
        store.upsert_cimd_client(&metadata, now).await.map(Some)
    }
}

pub(crate) fn valid_client_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 512 && !id.chars().any(char::is_control)
}

fn fresh(client: &Client, now: Timestamp, hours: u32) -> bool {
    client.metadata_fetched_at.is_some_and(|fetched| {
        let age = now.duration_since(fetched);
        !age.is_negative() && age < SignedDuration::from_secs(i64::from(hours) * 3600)
    })
}
