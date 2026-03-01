/// TLS MITM interception for HTTPS CONNECT tunnels.
///
/// When the proxy receives an HTTP CONNECT request it:
///  1. Connects to the upstream.
///  2. Responds `200 Connection established`.
///  3. Wraps the client side with a TLS acceptor using a per-domain leaf cert.
///  4. Wraps the upstream side with a TLS connector (verifying the real cert).
///  5. Decrypts both sides and routes the inner HTTP through the zone enforcement
///     logic (including secret substitution for Zone 1, auth-header stripping for Zone 2).
///
/// For now (Step 6) we implement steps 1-4 and pipe the traffic.
/// Secret substitution (Step 7) is layered on top in `proxy.rs`.
use std::sync::{Arc, OnceLock};

use rustls::{ClientConfig, RootCertStore, ServerConfig};

/// Install the ring CryptoProvider exactly once.
pub fn install_crypto_provider() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        // Ignore error — already installed by another call site.
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::debug;

use crate::{ca::CaConfig, error::ProxyError};

/// Build a `rustls::ServerConfig` that presents a leaf cert for `domain`.
pub fn server_config_for_domain(
    ca: &CaConfig,
    domain: &str,
) -> Result<Arc<ServerConfig>, ProxyError> {
    install_crypto_provider();
    let leaf = ca.cert_for_domain(domain)?;

    let key_der = leaf.private_key_der();
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.cert_der], key_der)
        .map_err(|e| ProxyError::Hyper(format!("tls server config: {e}")))?;

    Ok(Arc::new(config))
}

/// Build a `rustls::ClientConfig` that trusts the system roots.
/// Used to connect to the real upstream server.
pub fn client_config() -> Result<Arc<ClientConfig>, ProxyError> {
    install_crypto_provider();
    let mut roots = RootCertStore::empty();
    // Load native system roots; ignore individual parse errors.
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Perform TLS MITM on an upgraded CONNECT tunnel.
///
/// - `upgraded`: the raw TCP stream from the client (already past the CONNECT exchange).
/// - `upstream`: freshly connected TCP stream to the real server.
/// - `domain`: SNI / host name to use for both the leaf cert and the upstream TLS handshake.
///
/// Returns after the tunnel is fully closed.
pub async fn mitm_tunnel(
    upgraded: tokio::io::DuplexStream,
    upstream: TcpStream,
    domain: String,
    ca: Arc<CaConfig>,
    client_cfg: Arc<ClientConfig>,
) -> Result<(), ProxyError> {
    // Accept TLS from the client using our forged leaf cert.
    let server_cfg = server_config_for_domain(&ca, &domain)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let client_tls = acceptor
        .accept(upgraded)
        .await
        .map_err(|e| ProxyError::Hyper(format!("tls accept: {e}")))?;

    // Connect TLS to the real upstream.
    let server_name = ServerName::try_from(domain.as_str())
        .map_err(|_| ProxyError::Hyper(format!("invalid server name: {domain}")))?
        .to_owned();
    let connector = TlsConnector::from(client_cfg);
    let upstream_tls = connector
        .connect(server_name, upstream)
        .await
        .map_err(|e| ProxyError::Hyper(format!("tls connect upstream: {e}")))?;

    // Pipe decrypted traffic bidirectionally.
    // (Step 7 will intercept here to do secret substitution.)
    let (mut client_r, mut client_w) = tokio::io::split(client_tls);
    let (mut upstream_r, mut upstream_w) = tokio::io::split(upstream_tls);

    let c2u = tokio::io::copy(&mut client_r, &mut upstream_w);
    let u2c = tokio::io::copy(&mut upstream_r, &mut client_w);

    match tokio::try_join!(c2u, u2c) {
        Ok((c, u)) => debug!(domain, c2u = c, u2c = u, "tunnel closed"),
        Err(e) => debug!(domain, "tunnel io error: {e}"),
    }
    Ok(())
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
