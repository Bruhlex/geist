//! The whole thing as a user runs it: the binary, real `curl`, a local TLS site. curl
//! trusts the test CA through `--cacert` only; nothing system-wide is touched.

#[path = "../../core/tests/common/mod.rs"]
mod common;

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::Duration;

fn curl_is_there() -> bool {
    Command::new("curl").arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

#[tokio::test(flavor = "multi_thread")]
async fn curl_through_the_proxy_end_to_end() {
    if !curl_is_there() {
        println!("skipped: curl is not on PATH");
        return;
    }
    let origin = common::origin_tls(&["h2", "http/1.1"]);
    let tmp = tempfile::tempdir().unwrap();
    let path = |name: &str| tmp.path().join(name).to_str().unwrap().to_string();
    std::fs::write(path("origin-root.pem"), &origin.root_pem).unwrap();

    let bin = env!("CARGO_BIN_EXE_geist");
    let mut run = Command::new(bin)
        .args(["run", "--listen", "127.0.0.1:0", "--no-socks"])
        .args(["--ca-dir", &path("ca"), "--session", &path("session"), "--control", &path("c.sock")])
        .args(["--upstream-ca", &path("origin-root.pem")])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut printed = BufReader::new(run.stdout.take().unwrap()).lines();
    let proxy = loop {
        let line = printed.next().expect("`run` ended before saying where it listens").unwrap();
        if let Some(addr) = line.strip_prefix("http proxy") {
            break addr.trim().to_string();
        }
    };
    // Keep reading what it prints, or it would block on a full pipe.
    std::thread::spawn(move || printed.for_each(drop));

    let url = format!("https://127.0.0.1:{}/hello", origin.addr.port());
    let curl = |extra: &[&str]| {
        let out = Command::new("curl")
            .args(["-sS", "--max-time", "30", "--noproxy", "", "-x", &format!("http://{proxy}")])
            .args(["--cacert", &path("ca/ca.pem")])
            .args([url.as_str(), "-H", "X-Test: 1", "-w", "\n%{http_version}"])
            .args(extra)
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY")
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .unwrap();
        assert!(out.status.success(), "curl {extra:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    };
    // The origin's body, and which HTTP version curl itself says it spoke.
    assert_eq!(curl(&[]), "ok\n2");
    assert_eq!(curl(&["--http1.1"]), "ok\n1.1");

    // Without the CA, curl refuses the certificate it is shown: it is ours, not the site's.
    let refused = Command::new("curl")
        .args(["-sS", "--max-time", "30", "--noproxy", "", "-x", &format!("http://{proxy}"), "--cacert", &path("origin-root.pem"), &url])
        .output()
        .unwrap();
    assert!(!refused.status.success(), "curl accepted the proxy's certificate while trusting only the site's root");

    let versions: Vec<String> = origin.seen().iter().map(|s| s.version.clone()).collect();
    assert_eq!(versions, ["HTTP/2.0", "HTTP/1.1"]);

    let geist = |args: &[&str]| {
        let out = Command::new(bin).args(args).output().unwrap();
        assert!(out.status.success(), "geist {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    };
    // The exchanges are written when they end; give the last one a moment.
    let mut listing = String::new();
    for _ in 0..200 {
        listing = geist(&["show", &path("session")]);
        if listing.lines().filter(|l| !l.contains("tunnel")).count() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let exchanges: Vec<&str> = listing.lines().filter(|l| !l.contains("tunnel")).collect();
    assert_eq!(exchanges.len(), 2, "{listing}");
    assert!(exchanges[0].ends_with("HTTP/2.0") && exchanges[0].contains(" 200 ") && exchanges[0].contains("/hello"), "{listing}");
    assert!(exchanges[1].ends_with("HTTP/1.1") && exchanges[1].contains(" 200 "), "{listing}");
    // The refused handshake is on record too.
    assert!(listing.lines().any(|l| l.contains("tunnel") && l.contains("tls handshake failed")), "{listing}");

    // HTTP/1.1: the header as curl spelled it. HTTP/2: lower case on the wire, in curl's order.
    let h1: serde_json::Value = serde_json::from_str(&geist(&["show", &path("session"), "2", "--raw"])).unwrap();
    assert!(h1["req_headers"].as_array().unwrap().contains(&serde_json::json!(["X-Test", "1"])), "{h1}");
    assert_eq!(h1["req_headers_normalised"], false);
    let h2: serde_json::Value = serde_json::from_str(&geist(&["show", &path("session"), "1", "--raw"])).unwrap();
    assert!(h2["req_headers"].as_array().unwrap().contains(&serde_json::json!(["x-test", "1"])), "{h2}");
    assert_eq!(h2["req_headers_normalised"], false);
    // curl's own order of pseudo-headers, first.
    assert_eq!(h2["req_headers"][0][0], ":method", "{h2}");
    assert!(geist(&["grep", &path("session"), "X-Test: 1"]).contains("HTTP/1.1"));

    // What the proxy knows about curl itself: three connections (HTTP/2, HTTP/1.1, and the
    // handshake curl broke off), each with the JA4 of its hello; the HTTP/2 one with the
    // fingerprint of its SETTINGS.
    assert_eq!((h2["conn"].as_u64(), h2["stream"].as_u64()), (Some(1), Some(1)), "{h2}");
    assert_eq!(h1["conn"], 2, "{h1}");
    assert!(geist(&["show", &path("session"), "1"]).contains("\nconn 1  stream 1  identity plain  (tls/000001.txt)\n"));
    let conns = geist(&["show", &path("session"), "--conns"]);
    let conns: Vec<Vec<&str>> = conns.lines().map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(conns.len(), 3, "{conns:?}");
    for (at, conn) in conns.iter().enumerate() {
        assert_eq!(conn[0], (at + 1).to_string());
        assert!(conn[1].starts_with("127.0.0.1:") && conn[2].starts_with("127.0.0.1"), "{conn:?}");
        assert!(conn[3].starts_with("t1") && conn[3].len() == 36, "not a JA4: {conn:?}");
    }
    // settings | window update | priorities | pseudo-header order
    assert_eq!(conns[0][4].split('|').count(), 4, "{conns:?}");
    assert!(conns[0][4].ends_with("|m,p,s,a") || conns[0][4].ends_with("|m,s,a,p") || conns[0][4].ends_with("|m,a,s,p"), "{conns:?}");
    assert_eq!((conns[1][4], conns[2][4]), ("-", "-"));
    let text = geist(&["show", &path("session"), "--conn", "1"]);
    assert_eq!(text, std::fs::read_to_string(tmp.path().join("session/tls/000001.txt")).unwrap());
    assert!(text.starts_with("conn 1  client 127.0.0.1:") && text.contains(">>> CLIENT HELLO") && text.contains("=== HTTP/2"), "{text}");
    assert!(geist(&["show", &path("session"), "--conn", "3"]).contains(">>> CLIENT HELLO"));

    assert!(geist(&["stop", "--control", &path("c.sock")]).contains("stopped"));
    let status = tokio::task::spawn_blocking(move || run.wait().unwrap()).await.unwrap();
    assert_eq!(status.code(), Some(0));
}
