//! The parser against hellos of real TLS clients on this machine: `curl` and
//! `openssl s_client`, each connecting once to a loopback listener that answers nothing.
//! A tool that is not installed is skipped, with a line saying so.

use std::io::Read;
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use geist_fingerprint::{ClientHello, Hello, client_hello, is_grease};

/// Accepts one connection on `listener` and reads until the client's first flight holds a
/// whole ClientHello. `None` when the tool cannot be started.
fn first_hello(listener: TcpListener, mut client: Command) -> Option<ClientHello> {
    let program = client.get_program().to_string_lossy().into_owned();
    let mut child: Child = match client.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
        Ok(child) => child,
        Err(e) => {
            eprintln!("skipped: {program} cannot be started ({e})");
            return None;
        }
    };
    // The client has ten seconds to connect; the listener must not wait for ever on one
    // that died first.
    listener.set_nonblocking(true).unwrap();
    let started = std::time::Instant::now();
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(started.elapsed() < Duration::from_secs(10), "{program} never connected");
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("accept: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut flight = Vec::new();
    let mut buf = [0u8; 4096];
    let hello = loop {
        match client_hello(&flight) {
            Hello::Complete(hello) => break hello,
            Hello::Invalid(why) => panic!("{program} sent what is no ClientHello: {why}"),
            Hello::Incomplete => {}
        }
        let n = stream.read(&mut buf).unwrap_or_else(|e| panic!("reading from {program}: {e}"));
        assert!(n > 0, "{program} closed after {} bytes without a whole hello", flight.len());
        flight.extend_from_slice(&buf[..n]);
    };
    drop(stream);
    let _ = child.kill();
    let _ = child.wait();
    Some(hello)
}

fn check(hello: &ClientHello, sni: &str, alpn: &[&str]) {
    assert_eq!(hello.sni().as_deref(), Some(sni));
    assert_eq!(hello.alpn(), alpn);

    let ja3 = hello.ja3();
    let fields: Vec<&str> = ja3.text.split(',').collect();
    assert_eq!(fields.len(), 5, "{}", ja3.text);
    assert_eq!(fields[0], hello.legacy_version.to_string());
    let ciphers = hello.cipher_suites.iter().filter(|c| !is_grease(**c)).count();
    assert!(ciphers > 0);
    assert_eq!(fields[1].split('-').count(), ciphers, "{}", ja3.text);
    let extensions = hello.extensions.iter().filter(|e| !is_grease(e.id)).count();
    assert_eq!(fields[2].split('-').count(), extensions, "{}", ja3.text);
    assert_eq!(ja3.hash.len(), 32);

    let ja4 = hello.ja4();
    let first = alpn[0];
    let expected = format!(
        "t{}d{:02}{:02}{}{}_",
        if hello.supported_versions().contains(&0x0304) { "13" } else { "12" },
        ciphers.min(99),
        extensions.min(99),
        &first[..1],
        &first[first.len() - 1..],
    );
    assert!(ja4.ja4.starts_with(&expected), "{} does not start with {expected}", ja4.ja4);
    assert_eq!(ja4.ja4.len(), expected.len() + 12 + 1 + 12);
    assert!(ja4.ja4_r.starts_with(&expected));
    // The raw message is the hello: parsing it again from a record gives the same.
    let mut record = vec![0x16, 0x03, 0x01, (hello.raw.len() >> 8) as u8, hello.raw.len() as u8];
    record.extend(&hello.raw);
    if hello.raw.len() <= 16384 {
        assert_eq!(client_hello(&record), Hello::Complete(hello.clone()));
    }
    eprintln!("ja3 {} {}\nja4 {}\n    {}", ja3.hash, ja3.text, ja4.ja4, ja4.ja4_r);
}

#[test]
fn curl() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut curl = Command::new("curl");
    // --resolve keeps the name off DNS; --noproxy keeps a configured proxy out of the way.
    curl.args(["-sk", "--http1.1", "--max-time", "8", "--noproxy", "*"])
        .args(["--resolve", &format!("fingerprint.test:{port}:127.0.0.1")])
        .arg(format!("https://fingerprint.test:{port}/"));
    let Some(hello) = first_hello(listener, curl) else { return };
    check(&hello, "fingerprint.test", &["http/1.1"]);
}

#[test]
fn openssl_s_client() {
    let program = ["/opt/homebrew/bin/openssl", "/usr/local/bin/openssl"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
        .unwrap_or("openssl");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut openssl = Command::new(program);
    openssl
        .args(["s_client", "-connect", &format!("127.0.0.1:{port}")])
        .args(["-servername", "fingerprint.test", "-alpn", "h2,http/1.1"]);
    let Some(hello) = first_hello(listener, openssl) else { return };
    check(&hello, "fingerprint.test", &["h2", "http/1.1"]);
}
