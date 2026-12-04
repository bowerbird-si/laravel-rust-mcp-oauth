//! Fetch client ID metadata documents from public HTTPS endpoints.

use std::{
    collections::HashMap,
    error::Error as _,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use reqwest::{
    Client, Response, StatusCode,
    dns::{Addrs, Name, Resolve, Resolving},
    header::{ACCEPT, ACCEPT_ENCODING, CONTENT_LENGTH},
    redirect::Policy,
};
use rustls::{ClientConfig, RootCertStore, crypto::ring};
use thiserror::Error;
use url::{Host, Url};

const HTTPS_PORT: u16 = 443;
const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BYTES: usize = 10 * 1024;

/// A failure to fetch a client ID metadata document.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum FetchError {
    /// The URL or its resolved addresses are outside the fetch policy.
    #[error("client metadata URL or address refused")]
    Refused,
    /// The request failed temporarily. A caller may use a still-valid cached copy.
    #[error("client metadata temporarily unavailable")]
    Transient,
    /// The response was unsuitable or the HTTP client could not be configured.
    #[error("client metadata could not be fetched as a JSON document")]
    Permanent,
}

/// A source of client ID metadata documents.
pub trait Documents: Send + Sync {
    /// Fetch the raw bytes for a URL. The caller validates the metadata inside them.
    fn get(&self, url: &str) -> impl Future<Output = Result<Vec<u8>, FetchError>> + Send;
}

/// Fetches client ID metadata over HTTPS using only checked addresses.
#[derive(Clone)]
pub struct HttpDocuments {
    client: Client,
}

impl HttpDocuments {
    /// Build a client with its own TLS configuration and a public-address resolver.
    ///
    /// ```
    /// use laravel_rust_mcp_oauth::fetch::HttpDocuments;
    ///
    /// let documents = HttpDocuments::new()?;
    /// # Ok::<_, laravel_rust_mcp_oauth::fetch::FetchError>(())
    /// ```
    pub fn new() -> Result<Self, FetchError> {
        Self::with_resolver(SystemResolver)
    }

    fn with_resolver(resolver: impl Resolve + 'static) -> Result<Self, FetchError> {
        let client = Client::builder()
            .tls_backend_preconfigured(tls_config()?)
            .https_only(true)
            .dns_resolver(Arc::new(PublicResolver(resolver)))
            .redirect(Policy::none())
            .no_proxy()
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .retry(reqwest::retry::never())
            .pool_max_idle_per_host(0)
            .timeout(TIMEOUT)
            .user_agent(concat!("laravel-rust-mcp-oauth/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| FetchError::Permanent)?;

        Ok(Self { client })
    }
}

fn tls_config() -> Result<ClientConfig, FetchError> {
    // Rustls deprecates ring because it lacks post-quantum algorithms.
    #[allow(deprecated)]
    let provider = ring::default_provider();
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| FetchError::Permanent)?
        .with_root_certificates(RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
        .with_no_client_auth();
    Ok(config)
}

impl Documents for HttpDocuments {
    async fn get(&self, url: &str) -> Result<Vec<u8>, FetchError> {
        let url = checked_url(url)?;
        let response = self
            .client
            .get(url)
            .header(ACCEPT, "application/json")
            .header(ACCEPT_ENCODING, "identity")
            .send()
            .await
            .map_err(request_error)?;

        read_document(response).await
    }
}

type FakeResponses = HashMap<String, Result<Vec<u8>, FetchError>>;

/// A shared map of canned documents and errors for tests. An unknown URL returns
/// [`FetchError::Permanent`].
///
/// ```
/// use laravel_rust_mcp_oauth::fetch::{Documents, FakeDocuments, FetchError};
///
/// # async fn example() -> Result<(), FetchError> {
/// let documents = FakeDocuments::default();
/// let url = "https://client.example/metadata";
/// documents.insert(url, Ok(b"{}".to_vec()));
/// assert_eq!(documents.get(url).await?, b"{}");
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Default)]
pub struct FakeDocuments {
    responses: Arc<Mutex<FakeResponses>>,
}

impl FakeDocuments {
    /// Set or replace the response for an exact URL across all clones.
    pub fn insert(&self, url: impl Into<String>, response: Result<Vec<u8>, FetchError>) {
        let url = url.into();
        self.responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(url, response);
    }
}

impl Documents for FakeDocuments {
    async fn get(&self, url: &str) -> Result<Vec<u8>, FetchError> {
        self.responses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(url)
            .cloned()
            .unwrap_or(Err(FetchError::Permanent))
    }
}

/// Whether the fetcher's URL policy accepts a client ID URL, before any address resolution.
///
/// Only HTTPS on port 443 without userinfo passes, and never an IP literal outside the public
/// ranges or a local name such as `localhost` or `*.internal`.
///
/// ```
/// use laravel_rust_mcp_oauth::fetch::is_fetchable_url;
/// assert!(is_fetchable_url("https://client.example/metadata.json"));
/// assert!(!is_fetchable_url("https://localhost/metadata.json"));
/// assert!(!is_fetchable_url("https://user@client.example/metadata.json"));
/// ```
pub fn is_fetchable_url(input: &str) -> bool {
    checked_url(input).is_ok()
}

fn checked_url(input: &str) -> Result<Url, FetchError> {
    let (_, remainder) = input.split_once("://").ok_or(FetchError::Refused)?;
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or_default();
    // URL parsing discards empty userinfo and normalizes backslashes and some controls.
    if authority.is_empty()
        || authority.contains('@')
        || input.contains('\\')
        || input.bytes().any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(FetchError::Refused);
    }

    let url = Url::parse(input).map_err(|_| FetchError::Refused)?;
    if url.scheme() != "https"
        || url.port_or_known_default() != Some(HTTPS_PORT)
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(FetchError::Refused);
    }

    let allowed = match url.host() {
        Some(Host::Domain(host)) => !is_local_name(host),
        Some(Host::Ipv4(ip)) => is_public(ip.into()),
        Some(Host::Ipv6(ip)) => is_public(ip.into()),
        None => false,
    };

    if allowed {
        Ok(url)
    } else {
        Err(FetchError::Refused)
    }
}

fn is_local_name(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    ["localhost", "local", "internal", "home.arpa"]
        .into_iter()
        .any(|suffix| {
            host == suffix
                || host
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
}

/// Whether an IP address is eligible for a public HTTPS connection.
///
/// Mapped IPv4, well-known NAT64, and 6to4 addresses are checked against the
/// embedded IPv4 address.
///
/// ```
/// use std::net::{IpAddr, Ipv4Addr};
/// use laravel_rust_mcp_oauth::fetch::is_public;
///
/// assert!(!is_public(IpAddr::V4(Ipv4Addr::LOCALHOST)));
/// ```
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_public_v4(mapped);
    }

    match ip.segments() {
        [0x64, 0xff9b, 0, 0, 0, 0, _, _] => {
            let [.., a, b, c, d] = ip.octets();
            is_public_v4(Ipv4Addr::new(a, b, c, d))
        }
        [0x2002, ..] => {
            let [_, _, a, b, c, d, ..] = ip.octets();
            is_public_v4(Ipv4Addr::new(a, b, c, d))
        }
        [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x3fff, 0..=0xfff, ..] => false,
        [0x2000..=0x3fff, ..] => true,
        _ => false,
    }
}

struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let addresses = tokio::net::lookup_host((name.as_str().to_owned(), HTTPS_PORT)).await?;
            Ok(Box::new(addresses) as Addrs)
        })
    }
}

struct PublicResolver<R>(R);

impl<R: Resolve> Resolve for PublicResolver<R> {
    fn resolve(&self, name: Name) -> Resolving {
        let resolution = self.0.resolve(name);
        Box::pin(async move {
            let mut addresses = resolution
                .await?
                .filter(|address: &SocketAddr| is_public(address.ip()))
                .peekable();
            if addresses.peek().is_none() {
                return Err(FetchError::Refused.into());
            }

            // Reqwest connects using this iterator without resolving the name again.
            Ok(Box::new(addresses) as Addrs)
        })
    }
}

fn request_error(error: reqwest::Error) -> FetchError {
    let mut cause = error.source();
    while let Some(error) = cause {
        if error.downcast_ref::<FetchError>() == Some(&FetchError::Refused) {
            return FetchError::Refused;
        }

        cause = error.source();
    }

    if error.is_builder() {
        FetchError::Permanent
    } else {
        FetchError::Transient
    }
}

async fn read_document(mut response: Response) -> Result<Vec<u8>, FetchError> {
    match response.status() {
        StatusCode::OK => {}
        status if status.is_server_error() => return Err(FetchError::Transient),
        _ => return Err(FetchError::Permanent),
    }

    for value in response.headers().get_all(CONTENT_LENGTH) {
        let value = value.to_str().map_err(|_| FetchError::Permanent)?;
        for length in value.split(',') {
            let length = length
                .trim()
                .parse::<usize>()
                .map_err(|_| FetchError::Permanent)?;
            if length > MAX_BYTES {
                return Err(FetchError::Permanent);
            }
        }
    }

    let mut body = Vec::with_capacity(MAX_BYTES);
    let mut starts_with_object = false;
    while let Some(chunk) = response.chunk().await.map_err(request_error)? {
        if chunk.len() > MAX_BYTES - body.len() {
            return Err(FetchError::Permanent);
        }

        if !starts_with_object {
            let first_token = chunk
                .iter()
                .copied()
                .find(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'));
            match first_token {
                Some(b'{') => starts_with_object = true,
                Some(_) => return Err(FetchError::Permanent),
                None => {}
            }
        }

        body.extend_from_slice(&chunk);
    }

    if starts_with_object {
        Ok(body)
    } else {
        Err(FetchError::Permanent)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io::{BufRead, BufReader, Write};

    use proptest::prelude::*;
    use tokio::{net::TcpListener, time::timeout};

    use super::*;

    #[test]
    fn refuses_non_public_ipv4_and_ipv6_addresses() {
        for address in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.0",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.0",
            "172.31.255.255",
            "192.0.0.9",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.0.1",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::8.8.8.8",
            "::ffff:127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::808:808",
            "2001::1",
            "2001:1ff::1",
            "2001:db8::1",
            "2002:a00:1::",
            "3fff:fff::1",
            "4000::1",
            "fc00::1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_public(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn accepts_public_ipv4_and_ipv6_addresses() {
        for address in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.1",
            "198.17.255.255",
            "198.20.0.0",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2001:200::1",
            "2002:808:808::",
            "2606:4700:4700::1111",
            "3fff:1000::1",
        ] {
            assert!(is_public(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn refuses_disallowed_urls_before_resolution() {
        for url in [
            "/metadata",
            "http://client.example/metadata",
            "https:///metadata",
            "https://",
            "https://client.example:8443/metadata",
            "https://client.example:bad/metadata",
            "https://user@client.example/metadata",
            "https://user:password@client.example/metadata",
            "https://@client.example/metadata",
            "https://client.example\\metadata",
            "https://local\nhost/metadata",
            "https://LOCALHOST./metadata",
            "https://foo.localhost/metadata",
            "https://desk.local./metadata",
            "https://node.internal/metadata",
            "https://device.home.arpa./metadata",
            "https://home.arpa/metadata",
            "https://127.0.0.1/metadata",
            "https://169.254.169.254/metadata",
            "https://[::1]/metadata",
            "https://[::ffff:127.0.0.1]/metadata",
        ] {
            assert_eq!(checked_url(url), Err(FetchError::Refused), "{url}");
        }
    }

    #[test]
    fn accepts_public_https_urls_on_the_default_or_explicit_port() {
        for url in [
            "https://client.example/metadata",
            "https://client.example.:443/metadata",
            "HTTPS://notlocalhost.example/metadata",
            "https://client.example/metadata@v1",
            "https://8.8.8.8/metadata",
            "https://[2606:4700:4700::1111]:443/metadata",
        ] {
            assert!(checked_url(url).is_ok(), "{url}");
        }
    }

    proptest! {
        #[test]
        fn refuses_any_userinfo_in_the_authority(userinfo in "[a-z0-9._:-]{0,40}") {
            let url = format!("https://{userinfo}@client.example/metadata");
            prop_assert_eq!(checked_url(&url), Err(FetchError::Refused));
        }
    }

    struct FixedResolver(Vec<SocketAddr>);

    impl Resolve for FixedResolver {
        fn resolve(&self, _: Name) -> Resolving {
            let addresses = Box::new(self.0.clone().into_iter()) as Addrs;
            Box::pin(std::future::ready(Ok(addresses)))
        }
    }

    #[tokio::test]
    async fn filters_the_system_resolvers_localhost_addresses() {
        let name = "localhost".parse().unwrap();
        let error = PublicResolver(SystemResolver).resolve(name).await.err().unwrap();
        assert_eq!(error.downcast_ref::<FetchError>(), Some(&FetchError::Refused));
    }

    #[tokio::test]
    async fn keeps_only_public_addresses_from_a_mixed_answer() {
        let public: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let resolver = PublicResolver(FixedResolver(vec![local, public]));
        let result = resolver.resolve("client.example".parse().unwrap()).await.unwrap();

        assert_eq!(result.collect::<Vec<_>>(), [public]);
    }

    #[tokio::test]
    async fn never_connects_to_a_non_public_address_from_dns() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let documents = HttpDocuments::with_resolver(FixedResolver(vec![address])).unwrap();

        assert_eq!(
            documents.get("https://client.example/metadata").await,
            Err(FetchError::Refused)
        );
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn never_connects_to_a_loopback_literal_on_an_explicit_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/metadata", listener.local_addr().unwrap());
        let documents = HttpDocuments::new().unwrap();

        assert_eq!(documents.get(&url).await, Err(FetchError::Refused));
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn reads_replaced_fake_responses_across_clones() {
        let documents = FakeDocuments::default();
        let clone = documents.clone();
        let url = "https://client.example/metadata";

        assert_eq!(clone.get(url).await, Err(FetchError::Permanent));
        documents.insert(url, Ok(b"{}".to_vec()));
        assert_eq!(clone.get(url).await, Ok(b"{}".to_vec()));
        documents.insert(url, Err(FetchError::Transient));
        assert_eq!(clone.get(url).await, Err(FetchError::Transient));
    }

    async fn read_local_response(headers: &str, body: Vec<u8>) -> Result<Vec<u8>, FetchError> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/metadata", listener.local_addr().unwrap());
        let headers = headers.to_owned();

        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            tokio::task::spawn_blocking(move || {
                let mut socket = socket.into_std().unwrap();
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(Some(TIMEOUT)).unwrap();
                socket.set_write_timeout(Some(TIMEOUT)).unwrap();
                let mut reader = BufReader::new(&socket);
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
                    line.clear();
                }
                socket.write_all(headers.as_bytes()).unwrap();
                socket.write_all(&body).unwrap();
            })
            .await
            .unwrap();
        });

        let response = Client::builder()
            .tls_backend_preconfigured(tls_config().unwrap())
            .no_proxy()
            .redirect(Policy::none())
            .timeout(TIMEOUT)
            .build()
            .unwrap()
            .get(url)
            .send()
            .await
            .unwrap();

        let result = read_document(response).await;
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn classifies_non_ok_statuses_without_reading_the_body() {
        for (status, error) in [
            ("201 Created", FetchError::Permanent),
            ("302 Found", FetchError::Permanent),
            ("404 Not Found", FetchError::Permanent),
            ("503 Service Unavailable", FetchError::Transient),
        ] {
            let headers = format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\n\r\n");
            assert_eq!(read_local_response(&headers, b"{}".to_vec()).await, Err(error));
        }
    }

    #[tokio::test]
    async fn refuses_an_oversized_content_length_before_polling_the_body() {
        let headers = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", MAX_BYTES + 1);
        assert_eq!(
            read_local_response(&headers, Vec::new()).await,
            Err(FetchError::Permanent)
        );
    }

    #[tokio::test]
    async fn caps_a_streamed_body_without_a_content_length() {
        let headers = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
        let mut document = b"{}".to_vec();
        document.resize(MAX_BYTES, b' ');
        assert_eq!(
            read_local_response(headers, document.clone()).await,
            Ok(document.clone())
        );

        document.push(b' ');
        assert_eq!(
            read_local_response(headers, document).await,
            Err(FetchError::Permanent)
        );
    }

    #[tokio::test]
    async fn requires_a_json_object_after_optional_json_whitespace() {
        let headers = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
        let document = b" \t\r\n{}\n".to_vec();
        assert_eq!(read_local_response(headers, document.clone()).await, Ok(document));

        for invalid in [b"".as_slice(), b" \r\n", b"<html>", b"[]"] {
            assert_eq!(
                read_local_response(headers, invalid.to_vec()).await,
                Err(FetchError::Permanent)
            );
        }
    }
}
