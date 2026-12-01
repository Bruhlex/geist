//! The status line says how the proxy keeps its sessions: the auto-save limits, and the
//! mirror and whether it works, as the proxy's `status` says them.

use serde_json::json;

use crate::window::WinState;

#[test]
fn the_status_line_says_how_auto_save_and_the_mirror_stand() {
    let mut s = WinState::default();
    // A proxy that says nothing of either: nothing is shown.
    s.apply_status(Some(&json!({"ok": true})));
    assert_eq!((s.status.auto_save.clone(), s.status.mirror.clone()), (None, None));

    s.apply_status(Some(&json!({
        "ok": true,
        "auto_save": {"dir": "/c/geist/sessions", "keep": 10, "max_bytes": 20_000_000_000u64, "own": true, "marked": true, "removed": 3, "removed_bytes": 1_200_000, "error": null},
        "mirror": {"to": "/Volumes/share/2026-12-01T10-00-00-42", "ok": true, "error": null, "pending": 0, "copied": 12},
    })));
    let auto_save = s.status.auto_save.clone().expect("the limits");
    assert_eq!(auto_save.line(), "Auto-save: keep 10 · 20 GB");
    assert_eq!(auto_save.help(), "Old sessions in /c/geist/sessions beyond keep 10 sessions, at most 20 GB are removed, the oldest first: 3 so far (1.2 MB)");
    assert!(!auto_save.failing());
    let mirror = s.status.mirror.clone().expect("the mirror");
    assert_eq!(mirror.line(), "Mirror: share/2026-12-01T10-00-00-42");
    assert_eq!(mirror.help(), "Every file of the session is copied to /Volumes/share/2026-12-01T10-00-00-42 as well");
    assert!(mirror.ok);

    // The mirror fails, the limits could not be applied: both say so.
    s.apply_status(Some(&json!({
        "ok": true,
        "auto_save": {"dir": "/c/s", "keep": null, "max_bytes": 5_000_000_000u64, "own": false, "marked": false, "removed": 0, "removed_bytes": 0, "error": "/c/s: Permission denied"},
        "mirror": {"to": "/Volumes/share/s", "ok": false, "error": "/Volumes/share/s: No such file or directory", "pending": 3, "copied": 0},
    })));
    let auto_save = s.status.auto_save.clone().unwrap();
    assert_eq!(auto_save.line(), "Auto-save: 5 GB · failing");
    assert!(auto_save.failing() && auto_save.help().ends_with("The last time they could not be applied: /c/s: Permission denied"), "{}", auto_save.help());
    let mirror = s.status.mirror.clone().unwrap();
    assert_eq!(mirror.line(), "Mirror failing: share/s");
    assert_eq!(mirror.help(), "Copying the session to /Volumes/share/s fails: /Volumes/share/s: No such file or directory. Recording goes on; the mirror is tried again");

    // Without a proxy there is neither.
    s.apply_status(Some(&json!({"ok": true, "auto_save": null, "mirror": null})));
    assert_eq!((s.status.auto_save.clone(), s.status.mirror.clone()), (None, None));
}
