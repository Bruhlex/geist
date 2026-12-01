//! `--mirror DIR`: every file written into the session reaches `DIR/<session name>`, while
//! the proxy runs and whole when it stops, and a mirror that fails costs the recording
//! nothing. Everything is in temporary directories.

mod common;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

use geist_core::replica::Mirror;
use geist_core::rules::Rules;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

use common::{connect_through, origin_raw_h1, origin_tls, proxied_client, raw_exchange, read_response, start_proxy, tls_connect};

/// Every file under `root` by its path relative to it, with its content and mode: what a
/// mirror must have of a session. The temporary files of a write in progress (`*.tmp`)
/// are not files of the session.
fn tree(root: &Path) -> BTreeMap<String, (Vec<u8>, u32)> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, (Vec<u8>, u32)>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries {
            let entry = entry.unwrap();
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                out.insert(format!("{}/", path.strip_prefix(root).unwrap().display()), (Vec::new(), meta.permissions().mode() & 0o777));
                walk(root, &path, out);
            } else if !path.to_string_lossy().ends_with(".tmp") {
                let content = std::fs::read(&path).unwrap_or_default();
                out.insert(path.strip_prefix(root).unwrap().display().to_string(), (content, meta.permissions().mode() & 0o777));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// What differs between two trees, by name.
fn differences(a: &BTreeMap<String, (Vec<u8>, u32)>, b: &BTreeMap<String, (Vec<u8>, u32)>) -> Vec<String> {
    let mut names: Vec<&String> = a.keys().chain(b.keys()).collect();
    names.sort();
    names.dedup();
    names.into_iter().filter(|name| a.get(*name) != b.get(*name)).map(|name| format!("{name}: {:?} / {:?}", a.get(name).map(|(c, m)| (c.len(), m)), b.get(name).map(|(c, m)| (c.len(), m)))).collect()
}

/// Waits until the mirror holds exactly what the session holds; panics with what differs
/// after `within`.
async fn until_mirrored(session: &Path, mirror: &Path, within: Duration) {
    let deadline = Instant::now() + within;
    loop {
        let (ours, theirs) = (tree(session), tree(mirror));
        if ours == theirs {
            return;
        }
        assert!(Instant::now() < deadline, "the mirror is not the session: {:#?}", differences(&ours, &theirs));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn index_lines(dir: &Path, kind: &str) -> Vec<serde_json::Value> {
    std::fs::read_to_string(dir.join("index.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|line| line["kind"] == kind)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn every_file_reaches_the_mirror() {
    let share = tempfile::tempdir().unwrap();
    let plain = origin_raw_h1();
    let tls = origin_tls(&["h2", "http/1.1"]);
    let echo = common::origin_upgrade_echo(false);
    let proxy = start_proxy(|cfg| {
        cfg.upstream.extra_roots_pem = Some(tls.root_pem.clone());
        // `localhost` is passed through unread: a tunnel. (The TLS origin answers to it and to
        // 127.0.0.1, by which it is read.)
        cfg.passthrough = vec!["localhost".to_string()];
        cfg.mirror = Some(Mirror { dir: share.path().join("share"), retry: Duration::from_millis(500) });
    })
    .await;
    // A rule that changes a response body: the body as delivered is a file of its own.
    proxy
        .running()
        .set_rules(Rules::from_json(&json!({"version": 1, "rewrite": [{"match": {"path": "/changed"}, "steps": [{"where": "response", "what": "body", "op": "replace", "find": "ok", "value": "changed"}]}]})).unwrap())
        .unwrap();
    let session = proxy.session_dir();
    let mirror = proxy.running().mirror_to().expect("a mirror").to_path_buf();
    assert_eq!(mirror, share.path().join("share").join(session.file_name().unwrap()));

    // Plain HTTP/1 with bodies both ways (raw/….reqhead, .req, .res, .json, http/….txt).
    let posted = raw_exchange(proxy.addr, "POST", format!("POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\nhello", plain.url("/post"), plain.authority()).as_bytes()).await;
    assert_eq!(posted.status, 200);
    let changed = raw_exchange(proxy.addr, "GET", format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", plain.url("/changed"), plain.authority()).as_bytes()).await;
    assert_eq!(changed.body, b"changed");
    // HTTPS over HTTP/1 (a connection record, its events and its text in tls/; the two
    // plain connections before it have records without events).
    let tcp = connect_through(proxy.addr, &tls.authority()).await;
    let mut secure = BufReader::new(tls_connect(tcp, &proxy.ca_pem(), "127.0.0.1", &["http/1.1"]).await.unwrap());
    secure.write_all(format!("GET /tls HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", tls.authority()).as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut secure, "GET").await.unwrap().status, 200);
    drop(secure);
    // HTTP/2 (frames in the event log).
    let client = proxied_client(&format!("http://{}", proxy.addr), &proxy.ca_pem(), true);
    assert_eq!(client.get(tls.url("/h2")).send().await.unwrap().status().as_u16(), 200);
    drop(client);
    // A tunnel that is not read.
    let tcp = connect_through(proxy.addr, &format!("localhost:{}", tls.addr.port())).await;
    let mut passed = BufReader::new(tls_connect(tcp, &tls.root_pem, "localhost", &["http/1.1"]).await.unwrap());
    passed.write_all(b"GET /through HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
    assert_eq!(read_response(&mut passed, "GET").await.unwrap().status, 200);
    drop(passed);
    // A WebSocket (its frames in raw/ws/).
    let mut ws = tokio::net::TcpStream::connect(proxy.addr).await.unwrap();
    let authority = echo.addr.to_string();
    ws.write_all(format!("GET http://{authority}/ws HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").as_bytes()).await.unwrap();
    let mut head = vec![0u8; 256];
    let n = ws.read(&mut head).await.unwrap();
    assert!(head[..n].starts_with(b"HTTP/1.1 101"), "{}", String::from_utf8_lossy(&head[..n]));
    // One masked text frame, "hi"; the echo sends it back.
    ws.write_all(&[0x81, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2]).await.unwrap();
    let mut back = [0u8; 8];
    ws.read_exact(&mut back).await.unwrap();
    drop(ws);
    // Marks, as the window and the command line write them beside a running proxy.
    geist_core::marks::update(&session, |marks| {
        marks.entries.insert(1, geist_core::marks::Mark { bookmark: true, ..Default::default() });
    })
    .unwrap();

    // While the proxy runs, all of it arrives, as it is in the session.
    proxy.entries(6).await;
    until_mirrored(&session, &mirror, Duration::from_secs(15)).await;
    let files = tree(&session);
    for wanted in ["index.jsonl", "marks.json", "raw/000001.reqhead", "raw/000001.req", "raw/000001.res", "raw/000001.json", "http/000001.txt", "raw/000002.res.delivered.bin", "raw/conn/000001.json", "tls/000001.txt", "raw/conn/000003.events.jsonl", "tls/000003.txt"] {
        assert!(files.contains_key(wanted), "the session has no {wanted}: {:#?}", files.keys().collect::<Vec<_>>());
    }
    assert!(files.keys().any(|name| name.starts_with("raw/ws/") && name.ends_with(".jsonl")), "{:#?}", files.keys().collect::<Vec<_>>());
    // Private like the session: directories 0700, files 0600.
    let copy = tree(&mirror);
    assert!(copy.iter().all(|(name, (_, mode))| *mode == if name.ends_with('/') { 0o700 } else { 0o600 }), "{copy:#?}");

    // Stopped, the copy is whole: the last lines (ends of connections, the close of the
    // WebSocket) are in it too.
    let mut proxy = proxy;
    proxy.running.take().unwrap().stop().await;
    assert_eq!(tree(&session), tree(&mirror), "{:#?}", differences(&tree(&session), &tree(&mirror)));
    assert!(index_lines(&session, "mirror").is_empty(), "a mirror that works says nothing");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mirror_that_fails_does_not_stop_recording() {
    let tmp = tempfile::tempdir().unwrap();
    // The mirror's directory cannot be made: a file is in its way.
    let share = tmp.path().join("share");
    std::fs::write(&share, b"not a directory").unwrap();
    let site = origin_raw_h1();
    let proxy = start_proxy(|cfg| cfg.mirror = Some(Mirror { dir: share.clone(), retry: Duration::from_millis(300) })).await;
    let session = proxy.session_dir();

    // Traffic goes on, and is recorded, as fast as ever.
    let began = Instant::now();
    for n in 0..20 {
        let answer = raw_exchange(proxy.addr, "GET", format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", site.url(&format!("/{n}")), site.authority()).as_bytes()).await;
        assert_eq!(answer.status, 200);
    }
    assert!(began.elapsed() < Duration::from_secs(10), "20 exchanges took {:?}", began.elapsed());
    assert_eq!(proxy.entries(20).await.len(), 20);
    // Tried again meanwhile, said once.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let said = index_lines(&session, "mirror");
    assert_eq!(said.len(), 1, "{said:#?}");
    assert_eq!(said[0]["ok"], false);
    assert!(said[0]["error"].as_str().unwrap().contains("share"), "{}", said[0]);

    // The way cleared, the next attempt copies all of it, and the index says so.
    std::fs::remove_file(&share).unwrap();
    let mirror = share.join(session.file_name().unwrap());
    for _ in 0..100 {
        if index_lines(&session, "mirror").len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let said = index_lines(&session, "mirror");
    assert_eq!(said.len(), 2, "{said:#?}");
    assert_eq!(said[1]["ok"], true);
    until_mirrored(&session, &mirror, Duration::from_secs(10)).await;
}

/// Whether `path` is a link (not followed).
fn is_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

/// Every name under `dir`, links not followed.
fn names_under(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = tree(dir).into_keys().collect();
    names.extend(std::fs::read_dir(dir).into_iter().flatten().flatten().map(|entry| entry.file_name().to_string_lossy().into_owned()));
    names.sort();
    names.dedup();
    names
}

/// The copy is in a folder others may write into (a team share): a link somebody plants
/// in it is never followed — not as the temporary name of a file that is written whole,
/// not as a file that is appended to, not as a directory. Nothing outside the copy is
/// written; a link where a directory of the copy belongs stops the mirror, and the
/// session's index says so.
#[tokio::test(flavor = "multi_thread")]
async fn links_planted_in_the_copy_are_never_followed() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(outside.join("dir")).unwrap();
    let victims = [("whole", "a file of the user's\n"), ("appended", "export PATH=/bin\n")];
    for (name, content) in victims {
        std::fs::write(outside.join(name), content).unwrap();
    }
    let unchanged = || {
        for (name, content) in victims {
            assert_eq!(std::fs::read_to_string(outside.join(name)).unwrap(), content, "{name}: a file outside the copy was written through a link planted in it");
        }
        assert_eq!(names_under(&outside.join("dir")), Vec::<String>::new(), "files were written into a directory outside the copy, through a link planted in it");
    };
    let site = origin_raw_h1();
    let proxy = start_proxy(|cfg| cfg.mirror = Some(Mirror { dir: tmp.path().join("share"), retry: Duration::from_millis(300) })).await;
    let session = proxy.session_dir();
    let mirror = proxy.running().mirror_to().expect("a mirror").to_path_buf();
    let get = |n: u32| {
        let request = format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", site.url(&format!("/{n}")), site.authority());
        async move { raw_exchange(proxy.addr, "GET", request.as_bytes()).await.status }
    };
    assert_eq!(get(1).await, 200);
    proxy.entries(1).await;
    until_mirrored(&session, &mirror, Duration::from_secs(15)).await;

    // The temporary name `marks.json` is written to before it is renamed, and the index
    // (appended to) replaced by links to files of the user's.
    std::os::unix::fs::symlink(outside.join("whole"), mirror.join("marks.json.tmp")).unwrap();
    std::fs::remove_file(mirror.join("index.jsonl")).unwrap();
    std::os::unix::fs::symlink(outside.join("appended"), mirror.join("index.jsonl")).unwrap();
    geist_core::marks::update(&session, |marks| {
        marks.entries.insert(1, geist_core::marks::Mark { bookmark: true, ..Default::default() });
    })
    .unwrap();
    assert_eq!(get(2).await, 200);
    proxy.entries(2).await;
    // Until the copy is whole again (both links replaced by the files they stand in for),
    // or a file outside it was written.
    let changed = || victims.iter().any(|(name, content)| std::fs::read_to_string(outside.join(name)).unwrap() != *content);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !changed() && (is_link(&mirror.join("index.jsonl")) || is_link(&mirror.join("marks.json")) || !mirror.join("marks.json").exists()) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    unchanged();
    assert!(!is_link(&mirror.join("index.jsonl")) && !is_link(&mirror.join("marks.json")) && !is_link(&mirror.join("marks.json.tmp")), "{:#?}", names_under(&mirror));
    until_mirrored(&session, &mirror, Duration::from_secs(15)).await;
    assert!(index_lines(&session, "mirror").is_empty(), "{:#?}", index_lines(&session, "mirror"));

    // A directory of the copy replaced by a link to one outside it: nothing is written
    // there; the mirror fails, and says so.
    std::fs::remove_dir_all(mirror.join("http")).unwrap();
    std::os::unix::fs::symlink(outside.join("dir"), mirror.join("http")).unwrap();
    assert_eq!(get(3).await, 200);
    proxy.entries(3).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while index_lines(&session, "mirror").is_empty() && names_under(&outside.join("dir")).is_empty() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Tried again meanwhile (every 300 ms here), and never through the link.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    unchanged();
    let said = index_lines(&session, "mirror");
    assert_eq!(said.len(), 1, "{said:#?}");
    assert_eq!(said[0]["ok"], false);
    let error = said[0]["error"].as_str().unwrap();
    assert!(error.contains("http") && error.contains("link"), "{error}");
    let mut proxy = proxy;
    proxy.running.take().unwrap().stop().await;
    unchanged();
}

/// A copy is never merged into another: `DIR/<session name>` that is there already and
/// holds anything (the copy of an earlier session of the same name) is refused at start,
/// as is a session path without a name of its own (`--session .`, whose copy would be
/// `DIR` itself). An empty directory is taken.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_is_there_already_is_never_merged_into() {
    let tmp = tempfile::tempdir().unwrap();
    let share = tmp.path().join("share");
    let earlier = share.join("session");
    std::fs::create_dir_all(&earlier).unwrap();
    let theirs = "{\"seq\":1,\"kind\":\"http\"}\n";
    std::fs::write(earlier.join("index.jsonl"), theirs).unwrap();
    let config = || {
        let mut cfg = common::test_config(tmp.path());
        cfg.mirror = Some(Mirror::to(share.clone()));
        cfg
    };
    let refused = geist_core::Proxy::start(config()).await.err().expect("the session was mirrored into an earlier session's copy");
    let said = refused.to_string();
    assert!(said.contains(&earlier.display().to_string()) && said.contains("already"), "{said}");
    assert_eq!(std::fs::read_to_string(earlier.join("index.jsonl")).unwrap(), theirs);
    assert!(!tmp.path().join("session").exists(), "a session was begun");

    // A link in its place is not taken either, not even to an empty directory.
    std::fs::remove_dir_all(&earlier).unwrap();
    std::fs::create_dir_all(tmp.path().join("empty")).unwrap();
    std::os::unix::fs::symlink(tmp.path().join("empty"), &earlier).unwrap();
    let refused = geist_core::Proxy::start(config()).await.err().expect("a link was taken as the copy");
    assert!(refused.to_string().contains("link"), "{refused}");
    std::fs::remove_file(&earlier).unwrap();

    // An empty directory is taken, and so is none.
    std::fs::create_dir_all(&earlier).unwrap();
    let running = geist_core::Proxy::start(config()).await.unwrap();
    assert_eq!(running.mirror_to(), Some(earlier.as_path()));
    running.stop().await;
    assert!(earlier.join("index.jsonl").is_file());
    assert_eq!(std::fs::metadata(&earlier).unwrap().permissions().mode() & 0o777, 0o700, "the copy taken is not private");

    // A session without a name of its own.
    let mut cfg = config();
    cfg.session_dir = tmp.path().join("session/..");
    let refused = geist_core::Proxy::start(cfg).await.err().expect("a session without a name was mirrored");
    assert!(refused.to_string().contains("no name"), "{refused}");
}

/// The copy of a session the proxy made in its own sessions directory does not carry its
/// auto-save marker: another proxy whose sessions directory is the share must not take
/// the copy for one of its own sessions, and remove it while it is being written.
#[tokio::test(flavor = "multi_thread")]
async fn the_copy_carries_no_auto_save_marker() {
    use geist_core::autosave::{self, AutoSave, MARKER};
    let tmp = tempfile::tempdir().unwrap();
    let (sessions, share) = (tmp.path().join("sessions"), tmp.path().join("share"));
    let site = origin_raw_h1();
    let proxy = start_proxy(|cfg| {
        cfg.session_dir = sessions.join("2026-12-01T10-00-00-1");
        cfg.auto_save = AutoSave { dir: sessions.clone(), own: true, ..AutoSave::default() };
        cfg.mirror = Some(Mirror { dir: share.clone(), retry: Duration::from_millis(300) });
    })
    .await;
    let session = proxy.session_dir();
    assert!(session.join(MARKER).is_file());
    let mirror = proxy.running().mirror_to().expect("a mirror").to_path_buf();
    let answer = raw_exchange(proxy.addr, "GET", format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", site.url("/"), site.authority()).as_bytes()).await;
    assert_eq!(answer.status, 200);
    proxy.entries(1).await;
    let without_marker = |root: &Path| {
        let mut files = tree(root);
        files.remove(MARKER);
        files
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    while without_marker(&session) != tree(&mirror) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!mirror.join(MARKER).exists(), "the copy carries the marker");
    assert_eq!(without_marker(&session), tree(&mirror), "{:#?}", differences(&without_marker(&session), &tree(&mirror)));

    // Another proxy that keeps no sessions at all in the share removes nothing of it.
    let pruned = autosave::prune(&share, None, Some(0), Some(0)).unwrap();
    assert!(pruned.removed.is_empty() && pruned.failed.is_empty(), "{:?} {:?}", pruned.removed, pruned.failed);
    assert!(mirror.join("index.jsonl").is_file());

    // Nor does the last pass copy it.
    let mut proxy = proxy;
    proxy.running.take().unwrap().stop().await;
    assert!(!mirror.join(MARKER).exists(), "the copy carries the marker");
    assert_eq!(without_marker(&session), tree(&mirror));
}
