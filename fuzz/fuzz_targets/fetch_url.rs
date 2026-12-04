#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use laravel_rust_mcp_oauth::{
    fetch::{is_fetchable_url, is_public},
    protocol::cimd::is_document_url,
};
use libfuzzer_sys::fuzz_target;
use url::{Host, Url};

fn is_local_name(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    ["localhost", "local", "internal", "home.arpa"]
        .into_iter()
        .any(|suffix| host == suffix || host.ends_with(&format!(".{suffix}")))
}

fn assert_never_public(ip: IpAddr) {
    let local = match ip {
        IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_multicast()
                || ip.is_documentation()
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.to_ipv4_mapped().is_some_and(|mapped| {
                    mapped.is_loopback() || mapped.is_private() || mapped.is_link_local() || mapped.is_unspecified()
                })
        }
    };
    if local {
        assert!(!is_public(ip), "{ip} is accepted as public");
    }
}

fn assert_url(input: &str) {
    if is_document_url(input) {
        let url = Url::parse(input).expect("document URL does not parse");
        assert_eq!(url.scheme(), "https");
        assert_eq!(url.port_or_known_default(), Some(443));
        assert!(url.query().is_none() && url.fragment().is_none() && url.path() != "/");
    }
    if !is_fetchable_url(input) {
        return;
    }
    let url = Url::parse(input).expect("fetchable URL does not parse");
    assert_eq!(url.scheme(), "https", "fetchable URL is not https");
    assert_eq!(url.port_or_known_default(), Some(443), "fetchable URL is not on 443");
    assert!(url.username().is_empty() && url.password().is_none(), "fetchable URL has userinfo");
    let authority = input.split_once("://").map(|(_, rest)| rest).unwrap_or_default();
    let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
    assert!(!authority.contains('@'), "fetchable URL has userinfo");
    match url.host() {
        Some(Host::Domain(host)) => assert!(!is_local_name(host), "fetchable local name {host}"),
        Some(Host::Ipv4(ip)) => assert!(is_public(ip.into()), "fetchable address {ip}"),
        Some(Host::Ipv6(ip)) => assert!(is_public(ip.into()), "fetchable address {ip}"),
        None => panic!("fetchable URL has no host"),
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        assert_url(text);
    }
    if let Some(octets) = data.first_chunk::<4>() {
        let ip = Ipv4Addr::from(*octets);
        assert_never_public(ip.into());
        assert_url(&format!("https://{ip}/metadata.json"));
    }
    if let Some(octets) = data.first_chunk::<16>() {
        let ip = Ipv6Addr::from(*octets);
        assert_never_public(ip.into());
        assert_url(&format!("https://[{ip}]/metadata.json"));
    }
});
