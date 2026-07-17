//! Certificate Authority: generates a root CA and issues per-host leaf
//! certificates on the fly so the proxy can transparently MITM TLS traffic.
//!
//! This mirrors how Burp Suite works: the user installs the generated root CA
//! into their browser/OS trust store once, and thereafter the proxy mints a
//! certificate for every host it intercepts, signed by that trusted root.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::PrivateKeyDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

type AnyError = Box<dyn std::error::Error + Send + Sync>;

/// Holds the root CA material and issues leaf certificates.
pub struct CertAuthority {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_cert_pem: String,
}

impl CertAuthority {
    /// Load an existing CA from `dir` or generate and persist a new one.
    pub fn load_or_generate(dir: &Path) -> Result<Self, AnyError> {
        let cert_path = dir.join("freeburp-ca.pem");
        let key_path = dir.join("freeburp-ca.key");

        if cert_path.exists() && key_path.exists() {
            // The on-disk PEM is the cert the user installed; keep it for download.
            // Rebuild an in-memory signing cert from the same fixed params + saved key:
            // its subject DN and public key match the installed root, so leaves chain.
            let ca_cert_pem = std::fs::read_to_string(&cert_path)?;
            let ca_key_pem = std::fs::read_to_string(&key_path)?;
            let ca_key = KeyPair::from_pem(&ca_key_pem)?;
            let ca_cert = Self::ca_params()?.self_signed(&ca_key)?;
            return Ok(Self {
                ca_cert,
                ca_key,
                ca_cert_pem,
            });
        }

        let ca = Self::generate()?;
        std::fs::create_dir_all(dir)?;
        std::fs::write(&cert_path, ca.ca_cert_pem.as_bytes())?;
        std::fs::write(&key_path, ca.ca_key.serialize_pem().as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(ca)
    }

    /// The fixed parameters describing the FreeBurp root CA.
    fn ca_params() -> Result<CertificateParams, AnyError> {
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params
            .distinguished_name
            .push(DnType::CommonName, "FreeBurp Proxy CA");
        params
            .distinguished_name
            .push(DnType::OrganizationName, "FreeBurp");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.not_before = rcgen::date_time_ymd(2023, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 12, 31);
        Ok(params)
    }

    /// Generate a fresh in-memory root CA.
    pub fn generate() -> Result<Self, AnyError> {
        let ca_key = KeyPair::generate()?;
        let ca_cert = Self::ca_params()?.self_signed(&ca_key)?;
        let ca_cert_pem = ca_cert.pem();

        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_pem,
        })
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Issue a leaf certificate for `host`, returning a rustls `CertifiedKey`.
    pub fn certified_key(&self, host: &str) -> Result<CertifiedKey, AnyError> {
        let leaf_key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![host.to_string()])?;
        params.distinguished_name.push(DnType::CommonName, host);
        params.not_before = rcgen::date_time_ymd(2023, 1, 1);
        params.not_after = rcgen::date_time_ymd(2035, 12, 31);
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let leaf = params.signed_by(&leaf_key, &self.ca_cert, &self.ca_key)?;
        let cert_der = leaf.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into());

        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)?;
        Ok(CertifiedKey::new(vec![cert_der], signing_key))
    }
}

/// A rustls certificate resolver that lazily mints (and caches) a leaf
/// certificate for each SNI hostname it is asked about.
pub struct DynamicCertResolver {
    ca: Arc<CertAuthority>,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl DynamicCertResolver {
    pub fn new(ca: Arc<CertAuthority>) -> Self {
        Self {
            ca,
            cache: Mutex::new(HashMap::new()),
        }
    }

    fn get(&self, host: &str) -> Option<Arc<CertifiedKey>> {
        if let Some(ck) = self.cache.lock().unwrap().get(host) {
            return Some(ck.clone());
        }
        match self.ca.certified_key(host) {
            Ok(ck) => {
                let arc = Arc::new(ck);
                self.cache
                    .lock()
                    .unwrap()
                    .insert(host.to_string(), arc.clone());
                Some(arc)
            }
            Err(e) => {
                eprintln!("[ca] failed to mint cert for {host}: {e}");
                None
            }
        }
    }
}

impl std::fmt::Debug for DynamicCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DynamicCertResolver")
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        let host = client_hello
            .server_name()
            .map(|s| s.to_string())
            .unwrap_or_else(|| "localhost".to_string());
        self.get(&host)
    }
}
