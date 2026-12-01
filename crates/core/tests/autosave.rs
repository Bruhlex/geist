//! Auto-save limits on a running proxy: its own session is marked as such, the old sessions
//! it made are removed, oldest first, when it starts and while it runs, and what is not its
//! own is never touched. Everything happens in a temporary sessions directory.

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use geist_core::autosave::{self, AutoSave, MARKER};
use geist_core::session::Session;

use common::{origin_raw_h1, raw_exchange, start_proxy};

/// A session the proxy made earlier and has ended: its directory, a body of `bytes`, its
/// marker (started on day `day` of November), not locked.
fn earlier(sessions: &Path, name: &str, day: u8, bytes: usize) -> PathBuf {
    let dir = sessions.join(name);
    std::fs::create_dir_all(dir.join("raw")).unwrap();
    std::fs::write(dir.join("raw/000001.res"), vec![b'x'; bytes]).unwrap();
    drop(autosave::mark(&dir, &format!("2026-11-{day:02}T10:00:00.000+01:00")).unwrap());
    dir
}

fn names(sessions: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(sessions).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    names
}

fn auto_save_lines(dir: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(dir.join("index.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|line| line["kind"] == "auto-save")
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_marks_its_own_session_and_keeps_to_the_limits_at_start_and_while_it_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    earlier(&sessions, "2026-11-27T10-00-00-11", 27, 100);
    earlier(&sessions, "2026-11-28T10-00-00-12", 28, 100);
    // Given by path long ago, beside them: no marker, never removed.
    let given = sessions.join("given");
    drop(Session::create(&given).unwrap());
    let running = sessions.join("2026-12-01T10-00-00-13");
    let site = origin_raw_h1();
    let proxy = start_proxy(|cfg| {
        cfg.session_dir = running.clone();
        cfg.auto_save = AutoSave { dir: sessions.clone(), own: true, keep: Some(2), max_bytes: None, every: Duration::from_millis(200) };
    })
    .await;

    // At the start (beside the listeners, which serve meanwhile) the oldest went: two are
    // kept, the running one among them.
    let gone: Vec<String> = proxy.running().removed_at_start().await.iter().map(|r| r.dir.file_name().unwrap().to_string_lossy().into_owned()).collect();
    assert_eq!(gone, ["2026-11-27T10-00-00-11"]);
    assert_eq!(names(&sessions), ["2026-11-28T10-00-00-12", "2026-12-01T10-00-00-13", "given"]);
    let lines = auto_save_lines(&running);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!((&lines[0]["removed"], &lines[0]["at_start"]), (&serde_json::json!("2026-11-27T10-00-00-11"), &serde_json::json!(true)));
    assert!(lines[0]["bytes"].as_u64().unwrap() > 100, "{}", lines[0]);
    assert_eq!(lines[0]["started"], "2026-11-27T10:00:00.000+01:00");
    // Its own session is marked, and in use while it runs.
    let marker: serde_json::Value = serde_json::from_slice(&std::fs::read(running.join(MARKER)).unwrap()).unwrap();
    assert_eq!(marker["pid"], std::process::id());
    assert!(marker["started"].as_str().unwrap().starts_with("20"), "{marker}");

    // Traffic goes on as ever.
    let answer = raw_exchange(proxy.addr, "GET", format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", site.url("/"), site.authority()).as_bytes()).await;
    assert_eq!(answer.status, 200);

    // Another session of the proxy's own appears (a run that has ended meanwhile, started
    // before this one): while running, the limits remove the oldest again.
    earlier(&sessions, "2026-11-30T10-00-00-14", 30, 100);
    for _ in 0..100 {
        if !sessions.join("2026-11-28T10-00-00-12").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(names(&sessions), ["2026-11-30T10-00-00-14", "2026-12-01T10-00-00-13", "given"]);
    let lines = auto_save_lines(&running);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[1]["removed"], "2026-11-28T10-00-00-12");
    assert!(lines[1].get("at_start").is_none(), "{}", lines[1]);
    assert_eq!(proxy.entries(1).await[0].json["status"], 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_given_by_path_is_not_marked_and_one_of_the_proxys_own_must_be_in_its_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    earlier(&sessions, "a", 1, 10);
    earlier(&sessions, "b", 2, 10);
    // `--session` elsewhere: the limits still apply to the sessions directory, and the
    // running session (not in it) is not counted there.
    let given = tmp.path().join("given");
    let proxy = start_proxy(|cfg| {
        cfg.session_dir = given.clone();
        cfg.auto_save = AutoSave { dir: sessions.clone(), own: false, keep: Some(1), ..AutoSave::default() };
    })
    .await;
    assert!(!given.join(MARKER).exists(), "a session given by path was marked");
    proxy.running().removed_at_start().await;
    assert_eq!(names(&sessions), ["b"]);
    drop(proxy);

    // Marked as the proxy's own, a session must be one of its directory.
    let mut cfg = common::test_config(tmp.path());
    cfg.session_dir = tmp.path().join("elsewhere/s");
    cfg.auto_save = AutoSave { dir: sessions.clone(), own: true, ..AutoSave::default() };
    let refused = geist_core::Proxy::start(cfg).await.err().expect("started with its own session outside its directory");
    assert!(refused.to_string().contains("not directly in its sessions directory"), "{refused}");
    assert!(!tmp.path().join("elsewhere/s").exists());
}
