//! TLS client configuration for all of sesa's HTTP and websocket clients: ring provider and
//! compiled-in `webpki-roots` (independent of the system CA store), no client authentication.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore};

/// The crate's only provider. rustls deprecated `ring::default_provider` with no replacement;
/// switching providers is a separate decision.
#[expect(deprecated, reason = "the ring provider is kept; see the doc comment")]
fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Configuration without ALPN protocols.
fn base_config() -> Result<ClientConfig, rustls::Error> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    Ok(ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// HTTP client configuration; offers ALPN itself because `reqwest` does not add it to a
/// preconfigured one.
///
/// # Errors
///
/// Only if the provider supports none of the safe default protocol versions.
pub fn http_client_config() -> Result<ClientConfig, rustls::Error> {
    let mut config = base_config()?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// Configuration for websocket clients: no ALPN (the upgrade handshake needs HTTP/1.1).
///
/// # Errors
///
/// Only if the provider supports none of the safe default protocol versions.
pub fn websocket_client_config() -> Result<ClientConfig, rustls::Error> {
    base_config()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configs_use_ring_and_the_expected_alpn() {
        let http = http_client_config().unwrap();
        assert_eq!(http.alpn_protocols, [b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert_eq!(
            websocket_client_config().unwrap().alpn_protocols,
            [] as [Vec<u8>; 0]
        );
        let provider = http.crypto_provider();
        let names = |g: &[&dyn rustls::crypto::SupportedKxGroup]| {
            g.iter().map(|g| g.name()).collect::<Vec<_>>()
        };
        assert_eq!(
            names(&provider.kx_groups),
            names(rustls::crypto::ring::ALL_KX_GROUPS)
        );
        assert_eq!(
            provider.cipher_suites,
            rustls::crypto::ring::ALL_CIPHER_SUITES
        );
    }

    #[test]
    fn a_reqwest_client_builds_from_the_http_config() {
        let config = http_client_config().unwrap();
        assert!(
            reqwest::Client::builder()
                .tls_backend_preconfigured(config)
                .build()
                .is_ok()
        );
    }
}
