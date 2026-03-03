/// TLS MITM helpers: CA-backed leaf-cert server config and system-roots client config.
///
/// The actual inner-HTTP proxy loop lives in `proxy.rs::run_mitm`, which uses
/// these helpers after the CONNECT upgrade to establish the two TLS legs.
use std::sync::{Arc, OnceLock};

use rustls::{ClientConfig, RootCertStore, ServerConfig};

use crate::{ca::CaConfig, error::ProxyError};

/// Install the ring CryptoProvider exactly once (idempotent).
pub fn install_crypto_provider() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Build a `rustls::ServerConfig` that presents a per-domain leaf cert signed by `ca`.
/// Advertises H2 and HTTP/1.1 via ALPN — the client's negotiated choice determines
/// which protocol the inner MITM loop uses.
pub fn server_config_for_domain(
    ca: &CaConfig,
    domain: &str,
) -> Result<Arc<ServerConfig>, ProxyError> {
    install_crypto_provider();
    let leaf = ca.cert_for_domain(domain)?;
    let key_der = leaf.private_key_der();
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.cert_der], key_der)
        .map_err(|e| ProxyError::Hyper(format!("tls server config: {e}")))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Build a `rustls::ClientConfig` that trusts both the Mozilla root store and system roots.
///
/// - `webpki-roots`: the Mozilla-curated root store — comprehensive coverage of public CAs.
/// - `rustls-native-certs`: system/corporate CAs installed on this machine.
///
/// Using both ensures public internet TLS works even when the system bundle is
/// incomplete (e.g., Red Hat corporate images that omit some public roots).
pub fn client_config() -> Result<Arc<ClientConfig>, ProxyError> {
    install_crypto_provider();
    let mut roots = RootCertStore::empty();
    // Mozilla root store (webpki-roots) — broad public CA coverage.
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // System/corporate CAs on top (custom internal CAs, corp intermediate CAs, etc.).
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_config_builds() {
        let ca = CaConfig::generate().unwrap();
        let cfg = server_config_for_domain(&ca, "api.example.com");
        assert!(cfg.is_ok(), "server_config should succeed: {:?}", cfg.err());
    }

    #[test]
    fn client_config_builds() {
        let cfg = client_config();
        assert!(cfg.is_ok(), "client_config should succeed: {:?}", cfg.err());
    }
}
