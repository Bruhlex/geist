//! Client certificates towards sites (`--client-cert HOST_PATTERN=CERT.pem,KEY.pem`): offered
//! to the sites whose host matches and to no other, by the mirrored identity as by a fixed
//! profile, said in the record; a key file others can read stops the start. Every
//! certificate here is made in a temporary directory by the test.

mod common;
#[path = "common/site.rs"]
mod site;

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use geist_core::upstream::{ClientCert, Identity};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use common::start_proxy;
use site::browser;

/// A CA of its own and a certificate of it named `name`, written to `dir`: `cert.pem` (the
/// certificate, then the CA's), `key.pem` (PKCS#8) with `mode`. Returns the two paths and the
/// CA's certificate.
fn client_certificate(dir: &Path, name: &str, mode: u32) -> (PathBuf, PathBuf, String) {
    std::fs::create_dir_all(dir).unwrap();
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::default();
    ca.distinguished_name.push(DnType::CommonName, format!("client CA for {name}"));
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    let cert = params.signed_by(&key, &issuer).unwrap();
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, format!("{}{ca_pem}", cert.pem())).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(mode)).unwrap();
    (cert_path, key_path, ca_pem)
}

/// A TLS site on 127.0.0.1 (a certificate for `localhost` and `127.0.0.1`) that asks every
/// client for a certificate of `client_ca` (and takes one without) and answers each request
/// with what it was shown: `client: <common name>`, or `client: none`. Returns where it is
/// and the root its own certificate is of.
fn asking_site(client_ca: &str) -> (SocketAddr, String) {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for cert in <CertificateDer as rustls::pki_types::pem::PemObject>::pem_slice_iter(client_ca.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).allow_unauthenticated().build().unwrap();
    let site_key = KeyPair::generate().unwrap();
    let mut site_ca = CertificateParams::default();
    site_ca.distinguished_name.push(DnType::CommonName, "asking site CA");
    site_ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root_pem = site_ca.self_signed(&site_key).unwrap().pem();
    let issuer = Issuer::new(site_ca, site_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap().signed_by(&leaf_key, &issuer).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![leaf.der().clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())))
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let listener = TcpListener::from_std(listener).unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else { return };
                let shown = tls.get_ref().1.peer_certificates().and_then(|certs| certs.first()).map(|cert| common_name(cert)).unwrap_or_else(|| "none".to_string());
                let mut io = BufReader::new(tls);
                loop {
                    let mut line = String::new();
                    if io.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if line == "\r\n" {
                        let body = format!("client: {shown}");
                        let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                        if io.write_all(answer.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    (addr, root_pem)
}

fn common_name(cert: &[u8]) -> String {
    use x509_parser::prelude::*;
    let (_, cert) = X509Certificate::from_der(cert).unwrap();
    cert.subject().iter_common_name().next().and_then(|cn| cn.as_str().ok()).unwrap_or_default().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_site_that_asks_for_a_client_certificate_gets_the_configured_one() {
    let tmp = tempfile::tempdir().unwrap();
    let (cert, key, client_ca) = client_certificate(&tmp.path().join("mine"), "client.test", 0o600);
    let (site, root) = asking_site(&client_ca);
    let given = ClientCert { pattern: "localhost".into(), cert: cert.clone(), key: key.clone() };
    for identity in [Identity::Mirror, Identity::Profile("chrome_149".into())] {
        let proxy = start_proxy(|cfg| {
            cfg.upstream.extra_roots_pem = Some(root.clone());
            cfg.upstream.identity = identity.clone();
            cfg.upstream.client_certs = vec![given.clone()];
        })
        .await;
        let chrome = browser(&proxy, "chrome_149").build().unwrap();
        // A host the pattern names: the site is shown the certificate.
        let res = chrome.get(format!("https://localhost:{}/a", site.port())).send().await.unwrap();
        assert_eq!(res.text().await.unwrap(), "client: client.test", "{identity:?}");
        // Another host (the same site by its address): nothing is offered.
        let res = chrome.get(format!("https://127.0.0.1:{}/b", site.port())).send().await.unwrap();
        assert_eq!(res.text().await.unwrap(), "client: none", "{identity:?}");
        drop(chrome);

        let entries = proxy.entries(2).await;
        let reader = proxy.reader();
        let offered = reader.raw(entries[0].seq).unwrap();
        let note = offered.notes.iter().find(|note| note.starts_with("client certificate")).unwrap_or_else(|| panic!("{identity:?}: no note of it: {:?}", offered.notes));
        assert!(note.contains("CN=client.test") && note.contains(&cert.display().to_string()) && note.contains("localhost"), "{note}");
        // The identity the request went out with carried it: the mirror, or the profile.
        let shown = offered.identity.clone().unwrap();
        match &identity {
            Identity::Mirror => assert_eq!(shown, "mirrored", "{:?}", offered.notes),
            _ => assert_eq!(shown, "profile:chrome_149"),
        }
        let other = reader.raw(entries[1].seq).unwrap();
        assert!(!other.notes.iter().any(|note| note.contains("client certificate")), "{:?}", other.notes);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_file_others_can_read_is_refused_at_start() {
    let tmp = tempfile::tempdir().unwrap();
    let refused = |cert: &PathBuf, key: &PathBuf, n: u32| {
        let dir = tmp.path().join(format!("run-{n}"));
        let mut cfg = common::test_config(&dir);
        cfg.upstream.client_certs = vec![ClientCert { pattern: "*.shop.test".into(), cert: cert.clone(), key: key.clone() }];
        let session = cfg.session_dir.clone();
        async move {
            let started = geist_core::Proxy::start(cfg).await;
            let refused = started.err().map(|e| e.to_string());
            assert!(refused.is_none() || !session.exists(), "a refused start left a session behind");
            refused
        }
    };
    // Others may read it, or its group may: the key is not used, and the start is refused.
    for (n, mode) in [(1, 0o644), (2, 0o640), (3, 0o604)] {
        let (cert, key, _) = client_certificate(&tmp.path().join(format!("k{n}")), "client.test", mode);
        let said = refused(&cert, &key, n).await.unwrap_or_else(|| panic!("mode {mode:o}: started"));
        assert!(said.contains(&key.display().to_string()) && said.contains("can be read by others") && said.contains("chmod 600"), "{said}");
    }
    // Its own: started.
    let (cert, key, _) = client_certificate(&tmp.path().join("k4"), "client.test", 0o600);
    assert_eq!(refused(&cert, &key, 4).await, None);
    // A key that is not PKCS#8, a certificate that is none, a key of another certificate:
    // said, and refused.
    let sec1 = tmp.path().join("k4/sec1.pem");
    std::fs::write(&sec1, "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n").unwrap();
    std::fs::set_permissions(&sec1, std::fs::Permissions::from_mode(0o600)).unwrap();
    let said = refused(&cert, &sec1, 5).await.expect("a key that is not PKCS#8 was taken");
    assert!(said.contains("PKCS#8") && said.contains("openssl pkcs8"), "{said}");
    let not_a_cert = tmp.path().join("k4/none.pem");
    std::fs::write(&not_a_cert, "not a certificate").unwrap();
    let said = refused(&not_a_cert, &key, 6).await.expect("a certificate that is none was taken");
    assert!(said.contains(&not_a_cert.display().to_string()), "{said}");
    let (other_cert, _, _) = client_certificate(&tmp.path().join("k7"), "other.test", 0o600);
    let said = refused(&other_cert, &key, 7).await.expect("a key of another certificate was taken");
    assert!(said.contains("do not belong together"), "{said}");
}
