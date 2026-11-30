//! The CA's certificate for other devices: a page with the steps for iOS, Android and
//! macOS, and the certificate as PEM, as DER and as an iOS configuration profile.
//!
//! Served three ways, from the same routes: by `geist ca serve` on a port of its
//! own ([`serve`]), by a running proxy to whoever asks it for `http://geist.proxy/`
//! ([`MAGIC_HOST`]: a device that is set to use the proxy needs nothing but that name),
//! and to a device in the proxy's WireGuard tunnel, where that name is the proxy's own
//! address and the page says which peer the device is ([`respond_to_peer`]).
//!
//! Only the certificate, which is public, is ever read here: [`Ca::cert_pem`] is all this
//! file asks the CA for. The private key is not reachable from it, by any path.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use crate::ca::Ca;
use crate::http1::{self, Header};

/// The name a running proxy answers itself, on port 80 over plain HTTP.
pub const MAGIC_HOST: &str = "geist.proxy";

pub const PEM_ROUTE: &str = "/geist-ca.pem";
/// DER, the form Android installs.
pub const DER_ROUTE: &str = "/geist-ca.cer";
/// An iOS configuration profile, unsigned.
pub const PROFILE_ROUTE: &str = "/geist-ca.mobileconfig";
/// Everything that is served. Any other path is a 404.
pub const ROUTES: [&str; 4] = ["/", PEM_ROUTE, DER_ROUTE, PROFILE_ROUTE];

/// How long a client of [`serve`] may take to send its request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// How many clients [`serve`] answers at once.
const MAX_CLIENTS: usize = 32;

/// Whether `url` is one the proxy answers itself: `http://geist.proxy/…`, port 80, the
/// name in any spelling. Not `https://`: there is no certificate for the name that a
/// device which does not trust the CA yet would accept.
pub fn is_magic(url: &str) -> bool {
    url.get(..7).is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
        && !url[7..].split(['/', '?', '#']).next().unwrap_or_default().contains('@')
        && crate::tls::url_target(url, "http").is_some_and(|(host, port)| port == 80 && host.eq_ignore_ascii_case(MAGIC_HOST))
}

/// The certificate in DER.
pub fn cert_der(ca: &Ca) -> Vec<u8> {
    let b64: String = ca.cert_pem().lines().filter(|line| !line.starts_with("-----")).map(str::trim).collect();
    // The CA was loaded from this very text: it is a certificate.
    base64::engine::general_purpose::STANDARD.decode(b64).expect("the CA certificate is PEM")
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// A UUID that is the same every time for the same certificate and `what`, so that a
/// profile downloaded twice is one profile to the device.
fn uuid(der: &[u8], what: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(what.as_bytes());
    hash.update(der);
    let h = hash.finalize();
    let hex: String = h[..16].iter().map(|b| format!("{b:02X}")).collect();
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

/// The certificate as an iOS (and macOS) configuration profile: a property list with the
/// certificate in it as a root. Unsigned, so the device shows it as "Not Signed"; installing
/// it does not yet make the device trust the certificate for websites, see [`page`].
pub fn mobileconfig(ca: &Ca) -> Vec<u8> {
    let der = cert_der(ca);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
    let wrapped: Vec<&str> = b64.as_bytes().chunks(64).map(|line| std::str::from_utf8(line).unwrap_or_default()).collect();
    let name = escape(ca.common_name());
    let (cert_uuid, profile_uuid) = (uuid(&der, "certificate"), uuid(&der, "profile"));
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadCertificateFileName</key>
			<string>geist-ca.cer</string>
			<key>PayloadContent</key>
			<data>
			{data}
			</data>
			<key>PayloadDescription</key>
			<string>Adds the root certificate of Geist</string>
			<key>PayloadDisplayName</key>
			<string>{name}</string>
			<key>PayloadIdentifier</key>
			<string>proxy.geist.ca.{cert_uuid}</string>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadUUID</key>
			<string>{cert_uuid}</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>Lets this device accept the certificates Geist shows it. Remove it when you are done.</string>
	<key>PayloadDisplayName</key>
	<string>{name}</string>
	<key>PayloadIdentifier</key>
	<string>proxy.geist.profile.{profile_uuid}</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>{profile_uuid}</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
"#,
        data = wrapped.join("\n\t\t\t"),
    )
    .into_bytes()
}

/// Who is given the page, as far as the page says it.
#[derive(Clone, Copy)]
enum Reader<'a> {
    /// A client of the running proxy at this address, which answers under [`MAGIC_HOST`].
    Client(SocketAddr),
    /// A device that joined the proxy's WireGuard tunnel as the peer of this name.
    Peer(&'a str),
    /// Somebody who asked `ca serve`: whether a proxy runs is not known.
    Unknown,
}

/// The page: where the certificate is, and what to do with it on each system. `proxy` is
/// the running proxy that answers (under [`MAGIC_HOST`]); `None` for `ca serve`, where
/// whether a proxy runs is not known.
pub fn page(ca: &Ca, proxy: Option<SocketAddr>) -> String {
    page_for(ca, proxy.map_or(Reader::Unknown, Reader::Client))
}

/// [`page`] as a device is given it that joined the proxy's WireGuard tunnel as the peer
/// named `peer`: it says so, in one line more.
pub fn page_for_peer(ca: &Ca, peer: &str) -> String {
    page_for(ca, Reader::Peer(peer))
}

fn page_for(ca: &Ca, reader: Reader<'_>) -> String {
    let name = escape(ca.common_name());
    let through = match reader {
        Reader::Peer(peer) => format!(
            "<p class=\"ok\">This page was answered by Geist itself: this device's traffic goes through it.</p>\n\
             <p class=\"ok\">This device is connected through WireGuard as peer <strong>{}</strong>.</p>",
            escape(peer)
        ),
        Reader::Client(addr) if addr.ip().is_unspecified() => format!(
            "<p class=\"ok\">This page was answered by Geist itself, on port {}: this device's traffic goes through it.</p>",
            addr.port()
        ),
        Reader::Client(addr) => format!(
            "<p class=\"ok\">This page was answered by Geist itself, at {addr}: this device's traffic goes through it.</p>"
        ),
        Reader::Unknown => format!(
            "<p>To send a device's traffic through the proxy, start it with <code>geist run --lan</code> and set this \
             machine's address and the proxy's port (9999 unless told otherwise) as the HTTP proxy of the device's Wi-Fi \
             network. This page is then also at <code>http://{MAGIC_HOST}/</code>.</p>"
        ),
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Geist: trust its certificate</title>
<style>
:root {{ color-scheme: light dark; }}
body {{ font: 16px/1.5 -apple-system, system-ui, sans-serif; max-width: 42rem; margin: 0 auto; padding: 1rem; }}
h1 {{ font-size: 1.4rem; }} h2 {{ font-size: 1.15rem; margin-top: 2rem; }}
code {{ font: 0.9em ui-monospace, monospace; }}
a.file {{ display: inline-block; margin: 0.25rem 0; padding: 0.5rem 0.9rem; border: 1px solid; border-radius: 0.5rem; text-decoration: none; }}
li {{ margin: 0.4rem 0; }}
.ok {{ border-left: 4px solid #2a9d5c; padding-left: 0.75rem; }}
.warn {{ border-left: 4px solid #d08a00; padding-left: 0.75rem; }}
</style>
</head>
<body>
<h1>Geist: trust its certificate</h1>
{through}
<p>To read HTTPS, the proxy shows each program a certificate signed by its own certificate authority,
<strong>{name}</strong>. A device accepts those only once it trusts that authority. Only the public
certificate is handed out here; its private key never leaves the machine the proxy runs on.</p>
<p class="warn">Whoever holds that private key can read this device's HTTPS traffic wherever it passes them.
Trust the certificate on devices you test with, and remove it when you are done.</p>

<h2>iPhone and iPad</h2>
<p><a class="file" href="{profile}">Download the profile</a></p>
<ol>
<li>Open this page in Safari, tap the link and allow the download.</li>
<li>Install the profile: Settings → General → VPN &amp; Device Management (or “Profile Downloaded” at the top of
Settings) → {name} → Install. It is shown as “Not Signed”; that is expected.</li>
<li><strong>Then switch on full trust — the step that is missed most.</strong> Settings → General → About →
Certificate Trust Settings → switch on {name}. Until this is done the profile is installed and Safari and apps
still refuse the proxy's certificates.</li>
</ol>
<p>Apps that pin their certificates refuse the proxy whatever is trusted here.</p>

<h2>Android</h2>
<p><a class="file" href="{der}">Download the certificate (.cer)</a></p>
<ol>
<li>Download the file, then install it from Settings: Security &amp; privacy → More security settings → Encryption
&amp; credentials → Install a certificate → CA certificate (the names differ between makers and versions; searching
Settings for “CA certificate” finds it). Opening the downloaded file directly does not work on recent versions.</li>
<li>Confirm the warning, and pick the file.</li>
</ol>
<p><strong>Apps only trust user certificates if they were built to.</strong> Since Android 7 an app ignores the
certificates a user installs unless its network security configuration says otherwise: Chrome and other browsers
accept this one, most other apps do not, and nothing on this page changes that. For your own app, allow user
certificates in a debug build's <code>network_security_config.xml</code>.</p>

<h2>macOS</h2>
<p><a class="file" href="{pem}">Download the certificate (.pem)</a></p>
<ul>
<li>On the machine the proxy runs on: <code>geist ca install</code> adds it to the login keychain as a trusted
root (macOS asks you to confirm), and <code>geist ca uninstall</code> removes it.</li>
<li>On another Mac: download the file, open it in Keychain Access, then open the certificate there and set
“When using this certificate” to “Always Trust”.</li>
<li>Firefox keeps its own list: Settings → Privacy &amp; Security → Certificates → View Certificates → Authorities →
Import.</li>
</ul>
</body>
</html>
"#,
        profile = PROFILE_ROUTE,
        der = DER_ROUTE,
        pem = PEM_ROUTE,
    )
}

/// An answer of [`respond`]: a whole response, ready to be written and recorded.
pub struct Answer {
    pub status: u16,
    pub reason: &'static str,
    /// Lower case, `content-length` and `connection: close` among them.
    pub headers: Vec<Header>,
    /// Empty for `HEAD`, whose `content-length` still says what `GET` would send.
    pub body: Vec<u8>,
}

impl Answer {
    /// The response as it goes on the wire.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {} {}\r\n", self.status, self.reason).into_bytes();
        for header in &self.headers {
            out.extend_from_slice(header.name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(&header.value);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }
}

/// The answer to `method` for `target` (a path, or an absolute URL whose path counts; a
/// query is ignored). `GET` and `HEAD` of the four [`ROUTES`]; nothing else exists.
pub fn respond(ca: &Ca, proxy: Option<SocketAddr>, method: &str, target: &str) -> Answer {
    respond_for(ca, proxy.map_or(Reader::Unknown, Reader::Client), method, target)
}

/// [`respond`] to a device that joined the proxy's WireGuard tunnel as the peer named
/// `peer`: the same four routes, the page being [`page_for_peer`].
pub fn respond_to_peer(ca: &Ca, peer: &str, method: &str, target: &str) -> Answer {
    respond_for(ca, Reader::Peer(peer), method, target)
}

fn respond_for(ca: &Ca, reader: Reader<'_>, method: &str, target: &str) -> Answer {
    let path = match target.split_once("://") {
        Some((_, rest)) => rest.find(['/', '?', '#']).map_or("/", |at| &rest[at..]),
        None => target,
    };
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let path = if path.is_empty() { "/" } else { path };
    let head = method.eq_ignore_ascii_case("HEAD");
    let text = |status: u16, reason: &'static str, say: &str| (status, reason, "text/plain; charset=utf-8", None, format!("geist: {say}\n").into_bytes());
    let (status, reason, kind, file, body) = if !head && !method.eq_ignore_ascii_case("GET") {
        text(405, "Method Not Allowed", "only GET and HEAD are answered here")
    } else {
        match path {
            "/" => (200, "OK", "text/html; charset=utf-8", None, page_for(ca, reader).into_bytes()),
            PEM_ROUTE => (200, "OK", "application/x-pem-file", Some("geist-ca.pem"), ca.cert_pem().as_bytes().to_vec()),
            DER_ROUTE => (200, "OK", "application/x-x509-ca-cert", Some("geist-ca.cer"), cert_der(ca)),
            // No file name: iOS offers to install what comes with this type as it is.
            PROFILE_ROUTE => (200, "OK", "application/x-apple-aspen-config", None, mobileconfig(ca)),
            _ => text(404, "Not Found", "there is nothing here but /, /geist-ca.pem, /geist-ca.cer and /geist-ca.mobileconfig"),
        }
    };
    let mut headers = vec![Header::new("content-type", kind.as_bytes()), Header::new("content-length", body.len().to_string().as_bytes())];
    if let Some(file) = file {
        headers.push(Header::new("content-disposition", format!("attachment; filename=\"{file}\"").as_bytes()));
    }
    if status == 405 {
        headers.push(Header::new("allow", b"GET, HEAD"));
    }
    headers.push(Header::new("cache-control", b"no-store"));
    headers.push(Header::new("x-content-type-options", b"nosniff"));
    headers.push(Header::new("connection", b"close"));
    Answer { status, reason, headers, body: if head { Vec::new() } else { body } }
}

/// What `ca serve` says on stderr when it is opened to the network.
pub fn network_warning(addr: SocketAddr) -> String {
    format!(
        "warning: serving the CA certificate on {addr} without authentication. Anyone who can reach that address can \
         download the certificate (public: it lets a device trust this proxy, and tells whoever fetches it that a Geist \
         proxy with this certificate authority is in use here) and read the page with the steps. Nothing else is served: \
         not the CA's private key, no session, no traffic."
    )
}

/// A running [`serve`].
pub struct CaServer {
    addr: SocketAddr,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl CaServer {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Closes the port and waits until it is closed.
    pub async fn stop(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for CaServer {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// Serves the page and the certificate on `addr`, which must be this machine's own: a
/// loopback address. Any other is refused; [`serve_on_network`] is the way to say that the
/// network is meant.
pub async fn serve(addr: SocketAddr, ca: Arc<Ca>) -> io::Result<CaServer> {
    if !addr.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{addr} is reachable from other machines; serving the certificate to the network must be asked for on \
                 purpose: pass --lan as well, or use a 127.0.0.1 address"
            ),
        ));
    }
    serve_on_network(addr, ca).await
}

/// [`serve`] on any address (`ca serve --lan`): every machine that can reach it gets the
/// page and the certificate. The caller says so first, see [`network_warning`].
pub async fn serve_on_network(addr: SocketAddr, ca: Arc<Ca>) -> io::Result<CaServer> {
    let listener = TcpListener::bind(addr).await.map_err(|e| io::Error::new(e.kind(), format!("cannot listen on {addr}: {e}")))?;
    let addr = listener.local_addr()?;
    let places = Arc::new(tokio::sync::Semaphore::new(MAX_CLIENTS));
    let task = tokio::spawn(async move {
        // The clients are this task's own: when it is ended, so are they.
        let mut clients = tokio::task::JoinSet::new();
        loop {
            let Ok(place) = places.clone().acquire_owned().await else { return };
            let Ok((tcp, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            while clients.try_join_next().is_some() {}
            let ca = ca.clone();
            clients.spawn(async move {
                let _place = place;
                let (read, mut write) = tcp.into_split();
                let mut read = BufReader::new(read);
                let answer = match tokio::time::timeout(HEAD_TIMEOUT, http1::read_request_head(&mut read)).await {
                    Ok(Ok(head)) => respond(&ca, None, &head.method, &head.target).to_bytes(),
                    Ok(Err(http1::HeadError::Closed)) | Err(_) => return,
                    Ok(Err(e)) => crate::listener::simple_response(400, "Bad Request", &e.to_string(), true),
                };
                let _ = write.write_all(&answer).await;
                let _ = write.shutdown().await;
            });
        }
    });
    Ok(CaServer { addr, task: Some(task) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_http_to_the_name_on_port_80_is_the_proxys_own() {
        for url in ["http://geist.proxy/", "http://geist.proxy", "HTTP://Geist.Proxy:80/geist-ca.pem?x=1", "http://geist.proxy/a/b"] {
            assert!(is_magic(url), "{url}");
        }
        for url in [
            "https://geist.proxy/",
            "http://geist.proxy:8080/",
            "http://geist.proxy:443/",
            "http://geist.proxy.example.com/",
            "http://example.com/geist.proxy",
            "http://example.com/?http://geist.proxy/",
            "http://user@geist.proxy/",
            "http://geist.proxy@example.com/",
            "http://xgeist.proxy/",
            "ws://geist.proxy/",
            "geist.proxy",
            "",
        ] {
            assert!(!is_magic(url), "{url}");
        }
    }

    #[test]
    fn a_profile_names_the_ca_and_keeps_its_identifiers() {
        let tmp = tempfile::tempdir().unwrap();
        let ca = Ca::load_or_create(tmp.path()).unwrap();
        let der = cert_der(&ca);
        assert_eq!(der[0], 0x30);
        let id = uuid(&der, "profile");
        assert_eq!(id.len(), 36);
        assert_eq!(id.split('-').map(str::len).collect::<Vec<_>>(), [8, 4, 4, 4, 12]);
        assert_ne!(id, uuid(&der, "certificate"));
        assert_eq!(id, uuid(&der, "profile"));
        let other = Ca::load_or_create(&tmp.path().join("other")).unwrap();
        assert_ne!(mobileconfig(&ca), mobileconfig(&other));
        assert_eq!(escape("a<b>&\"c\""), "a&lt;b&gt;&amp;&quot;c&quot;");
    }

    #[test]
    fn a_peers_page_is_the_page_with_one_line_more() {
        let tmp = tempfile::tempdir().unwrap();
        let ca = Ca::load_or_create(tmp.path()).unwrap();
        let (plain, peers) = (page(&ca, Some("127.0.0.1:8888".parse().unwrap())), page_for_peer(&ca, "Anna_s iPad 2.0-x"));
        assert!(peers.contains("<p class=\"ok\">This device is connected through WireGuard as peer <strong>Anna_s iPad 2.0-x</strong>.</p>"), "{peers}");
        assert!(!plain.contains("WireGuard"));
        // From the heading of the certificate steps on it is the same page.
        let steps = |page: &str| page[page.find("<p>To read HTTPS").unwrap()..].to_string();
        assert_eq!(steps(&plain), steps(&peers));
        // A name is put in as text, whatever it is. (New names cannot be such; old state
        // files can hold them.)
        let odd = page_for_peer(&ca, "<script>alert(1)</script>&\"");
        assert!(odd.contains("&lt;script&gt;alert(1)&lt;/script&gt;&amp;&quot;") && !odd.contains("<script>"), "{odd}");
        let answer = respond_to_peer(&ca, "iPhone", "GET", "http://geist.proxy/");
        assert_eq!((answer.status, String::from_utf8(answer.body).unwrap()), (200, page_for_peer(&ca, "iPhone")));
        assert_eq!(respond_to_peer(&ca, "iPhone", "GET", "/ca.key").status, 404);
    }

    #[test]
    fn a_path_is_matched_whole_and_a_query_does_not_count() {
        let tmp = tempfile::tempdir().unwrap();
        let ca = Ca::load_or_create(tmp.path()).unwrap();
        let status = |method: &str, target: &str| respond(&ca, None, method, target).status;
        assert_eq!(status("GET", "/"), 200);
        assert_eq!(status("GET", "http://geist.proxy"), 200);
        assert_eq!(status("GET", "http://geist.proxy/geist-ca.cer?download"), 200);
        assert_eq!(status("get", "/geist-ca.pem#x"), 200);
        assert_eq!(status("GET", "/geist-ca.pem/"), 404);
        assert_eq!(status("GET", "/geist-ca.key"), 404);
        assert_eq!(status("GET", "*"), 404);
        assert_eq!(status("DELETE", "/"), 405);
        let head = respond(&ca, None, "HEAD", "/geist-ca.pem");
        assert!(head.body.is_empty());
        assert_eq!(http1::header(&head.headers, "content-length"), Some(ca.cert_pem().len().to_string().as_bytes()));
    }
}
