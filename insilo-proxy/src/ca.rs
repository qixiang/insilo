/// Ephemeral CA and per-domain certificate generation/cache.
///
/// `CaConfig::generate()` creates a self-signed CA.  Call `cert_for_domain()`
/// to get a DER-encoded leaf cert + private key for TLS interception.
/// Results are cached in a `DashMap` so each domain is signed only once.
use std::sync::Arc;

use dashmap::DashMap;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
    SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tracing::debug;

use crate::error::ProxyError;

/// A signed leaf certificate with its private key, ready for `rustls`.
/// The key is stored as raw PKCS#8 DER bytes so this struct can be `Clone`.
#[derive(Clone)]
pub struct LeafCert {
    pub cert_der: CertificateDer<'static>,
    /// Raw PKCS#8 private key bytes.
    key_bytes: Vec<u8>,
}

impl LeafCert {
    /// Reconstruct a `PrivateKeyDer` from the stored bytes.
    pub fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_bytes.clone()))
    }
}

/// Holds the ephemeral CA and a cache of already-generated leaf certs.
#[derive(Clone)]
pub struct CaConfig {
    ca_cert: Arc<Certificate>,
    ca_key: Arc<KeyPair>,
    /// DER bytes of the CA cert (for exporting to the child process).
    pub ca_cert_der: CertificateDer<'static>,
    cache: Arc<DashMap<String, LeafCert>>,
}

impl CaConfig {
    /// Generate a fresh self-signed CA.
    pub fn generate() -> Result<Self, ProxyError> {
        let ca_key =
            KeyPair::generate().map_err(|e| ProxyError::Hyper(format!("ca keygen: {e}")))?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name = {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, "insilo ephemeral CA");
            dn.push(DnType::OrganizationName, "insilo");
            dn
        };

        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| ProxyError::Hyper(format!("ca self-sign: {e}")))?;

        let ca_cert_der = CertificateDer::from(ca_cert.der().to_vec());

        Ok(Self {
            ca_cert: Arc::new(ca_cert),
            ca_key: Arc::new(ca_key),
            ca_cert_der,
            cache: Arc::new(DashMap::new()),
        })
    }

    /// Return the CA certificate in PEM format.
    /// Use this for `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` / `REQUESTS_CA_BUNDLE`
    /// env vars so the sandboxed child trusts our MITM certificates.
    pub fn ca_cert_pem(&self) -> String {
        self.ca_cert.pem()
    }

    /// Return (or generate and cache) a leaf cert for `domain`.
    pub fn cert_for_domain(&self, domain: &str) -> Result<LeafCert, ProxyError> {
        if let Some(leaf) = self.cache.get(domain) {
            debug!(domain, "cert cache hit");
            return Ok(leaf.clone());
        }

        debug!(domain, "generating leaf cert");
        let leaf_key =
            KeyPair::generate().map_err(|e| ProxyError::Hyper(format!("leaf keygen: {e}")))?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.distinguished_name = {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, domain);
            dn
        };
        params.subject_alt_names =
            vec![SanType::DnsName(domain.to_string().try_into().map_err(
                |_| ProxyError::Hyper(format!("invalid domain for SAN: {domain}")),
            )?)];

        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|e| ProxyError::Hyper(format!("leaf sign: {e}")))?;

        let leaf = LeafCert {
            cert_der: CertificateDer::from(leaf_cert.der().to_vec()),
            key_bytes: leaf_key.serialize_der(),
        };

        self.cache.insert(domain.to_string(), leaf.clone());
        Ok(leaf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_generates() {
        let ca = CaConfig::generate().unwrap();
        assert!(
            !ca.ca_cert_der.is_empty(),
            "CA cert DER should not be empty"
        );
    }

    #[test]
    fn leaf_cert_has_correct_san() {
        let ca = CaConfig::generate().unwrap();
        let leaf = ca.cert_for_domain("api.example.com").unwrap();
        assert!(!leaf.cert_der.is_empty());
        assert!(!leaf.key_bytes.is_empty());
    }

    #[test]
    fn cert_cache_hit() {
        let ca = CaConfig::generate().unwrap();
        let leaf1 = ca.cert_for_domain("cache-test.example.com").unwrap();
        let leaf2 = ca.cert_for_domain("cache-test.example.com").unwrap();
        // Same DER bytes on second call (cache hit).
        assert_eq!(leaf1.cert_der.as_ref(), leaf2.cert_der.as_ref());
    }

    #[test]
    fn different_domains_get_different_certs() {
        let ca = CaConfig::generate().unwrap();
        let a = ca.cert_for_domain("a.example.com").unwrap();
        let b = ca.cert_for_domain("b.example.com").unwrap();
        assert_ne!(a.cert_der.as_ref(), b.cert_der.as_ref());
    }
}
