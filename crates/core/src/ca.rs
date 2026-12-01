//! The certificate authority: one root per machine, a leaf per host on the fly.
//!
//! rcgen 0.14.10, as read in its source (the calls this file relies on):
//!
//! - `KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256) -> Result<KeyPair, Error>`,
//!   `KeyPair::from_pem(&str)`, `KeyPair::serialize_pem() -> String` (PKCS#8),
//!   `KeyPair::serialize_der() -> Vec<u8>` (PKCS#8).
//! - `CertificateParams::default()` / `CertificateParams::new(Vec<String>)`; public fields
//!   `not_before`, `not_after`, `distinguished_name`, `subject_alt_names`, `is_ca`,
//!   `key_usages`, `extended_key_usages`, `use_authority_key_identifier_extension`.
//! - `params.self_signed(&key) -> Result<Certificate, Error>` for the root.
//! - `Issuer::from_ca_cert_pem(&str, KeyPair) -> Result<Issuer<'static, KeyPair>, Error>`
//!   (features `pem` + `x509-parser`): the issuer is rebuilt from the stored certificate, so
//!   a leaf's issuer name is the root's subject byte for byte even if the hostname changed.
//! - `leaf_params.signed_by(&leaf_key, &issuer) -> Result<Certificate, Error>`.
//! - `Certificate::pem() -> String`, `Certificate::der() -> &CertificateDer<'static>`.

use std::collections::HashMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use time::{Duration, OffsetDateTime};

const CERT_FILE: &str = "ca.pem";
const KEY_FILE: &str = "ca.key";

const CA_VALID: Duration = Duration::days(3650);
const LEAF_VALID: Duration = Duration::days(7);
/// A leaf this close to its end is issued anew rather than served from the cache, so a proxy
/// left running for a week does not start handing out expired certificates.
const LEAF_RENEW_BEFORE: Duration = Duration::days(1);

/// The proxy's own certificate authority. The private key stays in `dir/ca.key` (mode 0600)
/// and in this process; nothing here prints it or hands it out.
pub struct Ca {
    cert_pem: String,
    /// The same certificate in DER: sent after every leaf ([`Ca::leaf`]).
    cert_der: CertificateDer<'static>,
    common_name: String,
    issuer: Issuer<'static, KeyPair>,
    leaves: Mutex<HashMap<String, Leaf>>,
    warnings: Vec<String>,
}

struct Leaf {
    key: Arc<CertifiedKey>,
    not_after: OffsetDateTime,
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

impl Ca {
    /// Whether `dir` holds a CA (both the certificate and its key).
    pub fn exists(dir: &Path) -> bool {
        dir.join(CERT_FILE).is_file() && dir.join(KEY_FILE).is_file()
    }

    /// Loads the CA in `dir`, creating it first if there is none.
    ///
    /// A missing directory is created with mode 0700; one that exists is left as it is. A
    /// certificate without its key is an error (it may already be trusted somewhere, and
    /// cannot be replaced silently); a key without a certificate was never usable and is
    /// replaced.
    pub fn load_or_create(dir: &Path) -> io::Result<Ca> {
        let cert_path = dir.join(CERT_FILE);
        let key_path = dir.join(KEY_FILE);
        if cert_path.is_file() {
            if !key_path.is_file() {
                return Err(other(format!(
                    "{} exists but {} is missing: remove the certificate (and untrust it) to start over",
                    cert_path.display(),
                    key_path.display()
                )));
            }
            let cert_pem = fs::read_to_string(&cert_path)?;
            let key_pem = fs::read_to_string(&key_path)?;
            let mut ca = Ca::from_pem(cert_pem, &key_pem)?;
            // Found, not made here: say when others on this machine can get at it. Whoever
            // can read the key can sign for any site towards every client that trusts the CA.
            let others = |path: &Path| fs::metadata(path).map(|m| m.permissions().mode() & 0o077).unwrap_or(0);
            if others(dir) != 0 {
                let mode = fs::metadata(dir).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
                ca.warnings.push(format!(
                    "the certificate authority's directory {} is open to other users (mode {mode:o}): the CA key in it is \
                     only as private as the directory. `chmod 700` it, or make a new CA elsewhere",
                    dir.display()
                ));
            }
            if others(&key_path) != 0 {
                ca.warnings.push(format!(
                    "the CA key {} can be read by other users: whoever has it can pose as any site to every client that \
                     trusts this CA. `chmod 600` it; if others may have read it, make a new CA and untrust this one",
                    key_path.display()
                ));
            }
            return Ok(ca);
        }

        if !dir.is_dir() {
            DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
            // The mode given to mkdir is cut by the umask only downwards; say it outright.
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(other)?;
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::default();
        params.not_before = now - Duration::days(1);
        params.not_after = now + CA_VALID;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, new_common_name());
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert_pem = params.self_signed(&key).map_err(other)?.pem();

        // The key first: a crash between the two leaves a key nobody trusts, not a
        // certificate nobody can sign for.
        let _ = fs::remove_file(&key_path);
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&key_path)?;
        f.write_all(key.serialize_pem().as_bytes())?;
        f.sync_all()?;
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o644).open(&cert_path)?;
        f.write_all(cert_pem.as_bytes())?;
        f.sync_all()?;

        Ca::from_pem(cert_pem, &key.serialize_pem())
    }

    fn from_pem(cert_pem: String, key_pem: &str) -> io::Result<Ca> {
        let key = KeyPair::from_pem(key_pem).map_err(|e| other(format!("{KEY_FILE}: {e}")))?;
        let common_name = read_common_name(&cert_pem)?;
        // A key that is not this certificate's signs leaves no client will accept, and
        // nothing would say why.
        if read_public_key(&cert_pem)? != rcgen::PublicKeyData::subject_public_key_info(&key) {
            return Err(other(format!(
                "{KEY_FILE} and {CERT_FILE} do not belong together: the key is not the one the certificate was made for. \
                 Restore the pair, or remove both (and untrust the certificate) to start over"
            )));
        }
        let issuer = Issuer::from_ca_cert_pem(&cert_pem, key).map_err(|e| other(format!("{CERT_FILE}: {e}")))?;
        let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|e| other(format!("{CERT_FILE}: {e}")))?;
        Ok(Ca { cert_pem, cert_der, common_name, issuer, leaves: Mutex::new(HashMap::new()), warnings: Vec::new() })
    }

    /// What whoever runs the proxy should be told about the CA as it was found on disk:
    /// a directory or key file that others on this machine can get at. Nothing is changed
    /// here on their account; the caller prints these.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// The root certificate, PEM. Public: this is what gets trusted and exported.
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// The pin of the CA's key, as `--ignore-certificate-errors-spki-list` takes it: the
    /// base64 SHA-256 of its SubjectPublicKeyInfo (DER). Empty when the certificate cannot
    /// be read, which a loaded CA's always can.
    pub fn spki_pin(&self) -> String {
        use base64::Engine as _;
        use sha2::Digest as _;
        read_public_key(&self.cert_pem).map(|spki| base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(spki))).unwrap_or_default()
    }

    /// `Geist CA (<hostname>)`, as it stands in the certificate.
    pub fn common_name(&self) -> &str {
        &self.common_name
    }

    /// The certificate and key to answer a TLS handshake for `host` with. Issued on first
    /// use and kept for the life of the process (or until it nears its end).
    ///
    /// The chain is the leaf and, after it, this CA's own certificate. A client that trusts
    /// the CA does not need it there; one that pins the CA's key does (Chrome launched with
    /// `--ignore-certificate-errors-spki-list` hashes only what the server sends).
    pub fn leaf(&self, host: &str) -> Arc<CertifiedKey> {
        self.leaf_of(host.to_string(), host, None)
    }

    /// [`Ca::leaf`] for a client that named no host in its handshake and is known to mean
    /// `name` at `address`: a certificate for the name that is good for the address as
    /// well, so that the client is satisfied whichever of the two it checks against.
    pub fn leaf_at(&self, name: &str, address: IpAddr) -> Arc<CertifiedKey> {
        // (No host name has a space in it: the key is no other leaf's.)
        self.leaf_of(format!("{name} {address}"), name, Some(address))
    }

    fn leaf_of(&self, kept_as: String, host: &str, also: Option<IpAddr>) -> Arc<CertifiedKey> {
        let now = OffsetDateTime::now_utc();
        let mut leaves = self.leaves.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(leaf) = leaves.get(&kept_as)
            && leaf.not_after - now > LEAF_RENEW_BEFORE
        {
            return leaf.key.clone();
        }
        let not_after = now - Duration::days(1) + LEAF_VALID;
        let key = Arc::new(self.issue(host, also, now - Duration::days(1), not_after));
        leaves.insert(kept_as, Leaf { key: key.clone(), not_after });
        key
    }

    fn issue(&self, host: &str, also: Option<IpAddr>, not_before: OffsetDateTime, not_after: OffsetDateTime) -> CertifiedKey {
        // Nothing below depends on input other than `host`, and a host that cannot be put in
        // a certificate gets one without a name, which its client will refuse.
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate a P-256 key");
        let mut params = CertificateParams::default();
        params.not_before = not_before;
        params.not_after = not_after;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, host);
        let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        } else if let Ok(name) = host.to_string().try_into() {
            params.subject_alt_names.push(SanType::DnsName(name));
        }
        if let Some(address) = also
            && !params.subject_alt_names.contains(&SanType::IpAddress(address))
        {
            params.subject_alt_names.push(SanType::IpAddress(address));
        }
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&key, &self.issuer).expect("sign a leaf certificate");
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let signer = rustls::crypto::ring::sign::any_ecdsa_type(&key_der).expect("a P-256 key rustls can sign with");
        CertifiedKey::new(vec![cert.der().clone(), self.cert_der.clone()], signer)
    }
}

fn new_common_name() -> String {
    let host = gethostname::gethostname().to_string_lossy().trim().to_string();
    let host = if host.is_empty() { "unknown".to_string() } else { host };
    format!("Geist CA ({host})")
}

fn read_common_name(cert_pem: &str) -> io::Result<String> {
    let bad = |e: String| other(format!("{CERT_FILE}: {e}"));
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).map_err(|e| bad(e.to_string()))?;
    let cert = pem.parse_x509().map_err(|e| bad(e.to_string()))?;
    let cn = cert.subject().iter_common_name().next().and_then(|cn| cn.as_str().ok()).map(str::to_string);
    cn.ok_or_else(|| bad("no common name".to_string()))
}

/// The certificate's public key, as its SubjectPublicKeyInfo in DER.
fn read_public_key(cert_pem: &str) -> io::Result<Vec<u8>> {
    let bad = |e: String| other(format!("{CERT_FILE}: {e}"));
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).map_err(|e| bad(e.to_string()))?;
    let cert = pem.parse_x509().map_err(|e| bad(e.to_string()))?;
    Ok(cert.public_key().raw.to_vec())
}

/// Where the CA lives unless told otherwise: `<config dir>/geist`.
pub fn default_config_dir() -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    let base = if cfg!(target_os = "macos") {
        home.join("Library").join("Application Support")
    } else {
        match std::env::var_os("XDG_CONFIG_HOME") {
            Some(dir) if !dir.is_empty() => PathBuf::from(dir),
            _ => home.join(".config"),
        }
    };
    base.join("geist")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// Verifies `ca.leaf(issued_for)` the way a TLS client trusting only this CA would, as a
    /// certificate for `asked`.
    fn verify(ca: &Ca, issued_for: &str, asked: &str) -> Result<(), rustls::Error> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(ca.cert_pem().as_bytes()).unwrap()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build().unwrap();
        let leaf = ca.leaf(issued_for);
        let name = ServerName::try_from(asked.to_string()).unwrap();
        verifier.verify_server_cert(&leaf.cert[0], &leaf.cert[1..], &name, &[], UnixTime::now()).map(|_| ())
    }

    #[test]
    fn creates_ca_with_private_key_mode_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("config").join("geist");
        assert!(!Ca::exists(&dir));
        Ca::load_or_create(&dir).unwrap();
        assert!(dir.join("ca.pem").is_file());
        assert!(dir.join("ca.key").is_file());
        assert_eq!(mode(&dir.join("ca.key")), 0o600);
        assert_eq!(mode(&dir), 0o700);
        assert!(Ca::exists(&dir));
    }

    #[test]
    fn load_returns_the_same_ca() {
        let tmp = tempfile::tempdir().unwrap();
        let first = Ca::load_or_create(tmp.path()).unwrap();
        let key = std::fs::read(tmp.path().join("ca.key")).unwrap();
        let second = Ca::load_or_create(tmp.path()).unwrap();
        assert_eq!(first.cert_pem(), second.cert_pem());
        assert_eq!(first.common_name(), second.common_name());
        assert_eq!(std::fs::read(tmp.path().join("ca.key")).unwrap(), key);
        // The loaded CA signs with the same key: its leaf verifies against the first's root.
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(first.cert_pem().as_bytes()).unwrap()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build().unwrap();
        let leaf = second.leaf("example.com");
        let name = ServerName::try_from("example.com").unwrap();
        verifier.verify_server_cert(&leaf.cert[0], &[], &name, &[], UnixTime::now()).unwrap();
    }

    #[test]
    fn a_key_that_is_not_the_certificates_is_refused() {
        let (one, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        Ca::load_or_create(one.path()).unwrap();
        Ca::load_or_create(other.path()).unwrap();
        // A certificate from one CA beside the key of another: every leaf signed with it
        // would be refused by every client, with nothing here to say why.
        std::fs::copy(other.path().join("ca.key"), one.path().join("ca.key")).unwrap();
        let error = Ca::load_or_create(one.path()).err().expect("loaded a CA whose key is another's").to_string();
        assert!(error.contains("ca.key") && error.contains("ca.pem") && error.contains("do not belong together"), "{error}");
    }

    #[test]
    fn a_ca_others_can_get_at_is_warned_about() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("ca");
        let made = Ca::load_or_create(&dir).unwrap();
        assert!(made.warnings().is_empty(), "{:?}", made.warnings());
        assert!(Ca::load_or_create(&dir).unwrap().warnings().is_empty());

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let warnings = Ca::load_or_create(&dir).unwrap().warnings().to_vec();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains(dir.to_str().unwrap()) && warnings[0].contains("755") && warnings[0].contains("chmod 700"), "{warnings:?}");
        // Warned about, not changed: the directory may be somebody's on purpose.
        assert_eq!(mode(&dir), 0o755);

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(dir.join("ca.key"), std::fs::Permissions::from_mode(0o644)).unwrap();
        let warnings = Ca::load_or_create(&dir).unwrap().warnings().to_vec();
        assert!(warnings.len() == 1 && warnings[0].contains("ca.key") && warnings[0].contains("chmod 600"), "{warnings:?}");
    }

    #[test]
    fn leaf_verifies_against_ca_for_its_host() {
        let tmp = tempfile::tempdir().unwrap();
        let ca = Ca::load_or_create(tmp.path()).unwrap();
        verify(&ca, "example.com", "example.com").unwrap();
        assert!(verify(&ca, "example.com", "other.com").is_err());
        // And a leaf from another CA does not verify against this one.
        let tmp2 = tempfile::tempdir().unwrap();
        let other = Ca::load_or_create(tmp2.path()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(ca.cert_pem().as_bytes()).unwrap()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build().unwrap();
        let leaf = other.leaf("example.com");
        let name = ServerName::try_from("example.com").unwrap();
        assert!(verifier.verify_server_cert(&leaf.cert[0], &[], &name, &[], UnixTime::now()).is_err());
    }

    #[test]
    fn leaf_for_ip_has_ip_san() {
        let tmp = tempfile::tempdir().unwrap();
        let ca = Ca::load_or_create(tmp.path()).unwrap();
        verify(&ca, "127.0.0.1", "127.0.0.1").unwrap();
        assert!(verify(&ca, "127.0.0.1", "127.0.0.2").is_err());
        verify(&ca, "::1", "::1").unwrap();
    }

    /// The CA's own certificate goes after the leaf, so that a client that pins the CA's
    /// key finds it in what is sent.
    #[test]
    fn the_chain_is_the_leaf_and_then_the_ca() {
        let tmp = tempfile::tempdir().unwrap();
        let ca = Ca::load_or_create(tmp.path()).unwrap();
        let chain = &ca.leaf("example.com").cert;
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[1], CertificateDer::from_pem_slice(ca.cert_pem().as_bytes()).unwrap());
        assert_ne!(chain[0], chain[1]);
        verify(&ca, "example.com", "example.com").unwrap();
    }

    #[test]
    fn leaf_is_cached() {
        let tmp = tempfile::tempdir().unwrap();
        let ca = Ca::load_or_create(tmp.path()).unwrap();
        let a = ca.leaf("example.com");
        let b = ca.leaf("example.com");
        assert!(Arc::ptr_eq(&a, &b));
        assert!(!Arc::ptr_eq(&a, &ca.leaf("example.org")));
    }

    #[test]
    fn common_name_names_the_machine() {
        let tmp = tempfile::tempdir().unwrap();
        let ca = Ca::load_or_create(tmp.path()).unwrap();
        assert!(ca.common_name().starts_with("Geist CA ("), "{}", ca.common_name());
        assert!(ca.common_name().ends_with(')'));
        assert_ne!(ca.common_name(), "Geist CA ()");
    }

    /// A CA made before the rename has the earlier name in its certificate, and may be
    /// trusted somewhere under it: it is used as it is, by the name it has.
    #[test]
    fn a_ca_made_under_the_earlier_name_keeps_its_name() {
        let tmp = tempfile::tempdir().unwrap();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, "Earlier Proxy CA (old-mac)");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert_pem = params.self_signed(&key).unwrap().pem();
        std::fs::write(tmp.path().join("ca.pem"), &cert_pem).unwrap();
        std::fs::write(tmp.path().join("ca.key"), key.serialize_pem()).unwrap();
        std::fs::set_permissions(tmp.path().join("ca.key"), std::fs::Permissions::from_mode(0o600)).unwrap();

        let ca = Ca::load_or_create(tmp.path()).unwrap();
        assert_eq!(ca.common_name(), "Earlier Proxy CA (old-mac)");
        assert_eq!(ca.cert_pem(), cert_pem);
        assert_eq!(std::fs::read_to_string(tmp.path().join("ca.pem")).unwrap(), cert_pem);
        verify(&ca, "example.com", "example.com").unwrap();
        // `ca uninstall` looks for it by the name it has.
        #[cfg(target_os = "macos")]
        assert!(crate::trust::uninstall_command(&ca).unwrap().args.contains(&"Earlier Proxy CA (old-mac)".to_string()));
    }
}
