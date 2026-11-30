//! Held exchanges as the window shows them and lets them go, against a proxy started here
//! with breakpoints in its rule file, a site on loopback, and clients that ask through the
//! proxy and wait. Every command the window sends is kept by the tap of `rules_tests`.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};

use crate::breakpoint_ui::{BodyState, BreakEdit, HeldItem, epoch_ms, left_label};
use crate::compose::live_tests::pump_until;
use crate::model::{HeldMark, HoldPhase};
use crate::rules_tests::{Bench, bench_with, known, through};
use crate::rules_ui::Kind;
use crate::window::{Screen, WinState};

/// Holds requests whose path has `bp` in it at the request, and those with `rp` at the
/// response.
fn both_kinds() -> Value {
    json!({"version": 1, "breakpoints": [{"match": {"path": "*bp*"}, "request": true, "response": false}, {"match": {"path": "*rp*"}, "request": false, "response": true}]})
}

fn post(b: &Bench, path: &str, body: &str) -> std::thread::JoinHandle<String> {
    let request = format!("POST {} HTTP/1.1\r\nHost: {}\r\nX-Trace: abc\r\nAccept: */*\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", b.site.url(path), b.site.addr, body.len());
    through(b.running.http_addr(), request)
}

fn get(b: &Bench, path: &str) -> std::thread::JoinHandle<String> {
    through(b.running.http_addr(), format!("GET {} HTTP/1.1\r\nHost: {}\r\n\r\n", b.site.url(path), b.site.addr))
}

/// Waits until the window knows of exactly `n` held exchanges: by their rows' marks and by
/// what the proxy listed.
fn held(s: &mut WinState, n: usize) {
    pump_until(s, &format!("{n} held exchange(s)"), |s| s.model.held_count() == n && s.held.list.len() == n);
}

/// The exchange that was recorded last, selected as a press on its row selects it; when
/// it is held, once its pane has the body it asked the proxy for.
fn select_last(s: &mut WinState) -> u64 {
    let seq = s.rows().iter().filter_map(|row| if let crate::model::Row::Entry { seq, .. } = row { Some(*seq) } else { None }).next_back().expect("a row");
    s.screen = Screen::Traffic;
    s.select(Some(seq));
    opened(s);
    seq
}

/// Waits until the pane that is shown, if one is, has the body it asked the proxy for.
fn opened(s: &mut WinState) {
    pump_until(s, "the held body", |s| s.shown_hold().is_none_or(|pane| !pane.wants_body()));
}

fn b64(text: &str) -> String {
    BASE64.encode(text)
}

#[test]
fn executing_a_held_exchange_sends_resume_with_the_edit() {
    let mut b = bench_with(both_kinds(), None);
    known(&mut b.s);
    let client = post(&b, "/bp/pay", "{\"amount\":5}");
    // The index says it is held, and the window asks the proxy what is held: by itself.
    held(&mut b.s, 1);
    let seq = select_last(&mut b.s);
    assert_eq!(b.s.model.held(seq), Some(&HeldMark { id: 1, phase: HoldPhase::Request }));
    assert_eq!((b.s.held_count(), b.s.model.entry(seq).unwrap().in_flight), (1, true));
    assert!(b.site.heads().is_empty(), "the site saw a request that is held");

    // Its pane: what is held, by which rule, with its head and body as they came.
    let pane = b.s.shown_hold().expect("the pane of the selected held exchange");
    let item = pane.item.clone();
    assert_eq!((item.id, item.seq, item.phase, item.rule.as_str(), item.method.as_str(), item.url.as_str()), (1, seq, HoldPhase::Request, "breakpoints#0", "POST", b.site.url("/bp/pay").as_str()));
    assert_eq!(item.timeout_ms, Some(300_000));
    assert!(item.left_ms(crate::breakpoint_ui::now_ms()).is_some_and(|left| left > 240_000 && left <= 300_000), "{:?} since {}", item.left_ms(crate::breakpoint_ui::now_ms()), item.since);
    assert_eq!(b.s.rules.describe_id(&item.rule).as_deref(), Some("**bp* → hold the request"));
    let names: Vec<&str> = pane.headers.iter().map(|line| line.name.as_str()).collect();
    assert_eq!(names, ["Host", "X-Trace", "Accept", "Content-Type", "Content-Length"]);
    assert_eq!((pane.method.text.as_str(), pane.url.text.as_str(), pane.body.text.as_str(), pane.body_state, pane.json), ("POST", b.site.url("/bp/pay").as_str(), "{\"amount\":5}", BodyState::Text, true));
    assert!(!pane.changed() && pane.edit() == Ok(None));
    // The list the window asks for every two seconds carries no body: the pane asked for
    // its body once, and keeps it however often the list is read again.
    assert_eq!((item.body_length, b.tap.sent("breakpoints", "body")), (Some(12), vec![json!({"cmd": "breakpoints", "op": "body", "id": item.id})]));
    for _ in 0..3 {
        b.s.read_held();
        pump_until(&mut b.s, "the list", |s| !s.held.list.is_empty());
    }
    assert_eq!(b.tap.sent("breakpoints", "body").len(), 1);
    assert_eq!(b.s.shown_hold().unwrap().body.text, "{\"amount\":5}");

    // Changed in the pane: the URL, a line taken out, a line changed, one added, the body.
    let id = item.id;
    let pane = b.s.held.edits.get_mut(&id).unwrap();
    pane.url.replace_text(b.site.url("/bp/pay?edited=1"));
    pane.toggle_row(2);
    pane.header_edits[1].value.replace_text("changed");
    pane.absorb();
    pane.add_row();
    pane.header_edits[5].name.replace_text("X-Edited");
    pane.header_edits[5].value.replace_text("yes");
    pane.absorb();
    // The new line goes before the length.
    pane.move_row(5, -1);
    pane.body.replace_text("{\"amount\":1}");
    assert!(pane.changed());
    let authority = b.site.addr.to_string();
    let expected = json!({
        "url": b.site.url("/bp/pay?edited=1"),
        "headers": [["Host", authority], ["X-Trace", "changed"], ["Content-Type", "application/json"], ["X-Edited", "yes"], ["Content-Length", "12"]],
        "body_b64": b64("{\"amount\":1}"),
    });
    assert_eq!(pane.edit(), Ok(Some(expected.clone())), "what differs from what is held, and nothing else: the method is not named");

    b.s.execute_held(id);
    // Asked on a worker: nothing was waited for, and a second press asks nothing more.
    assert!(b.s.held.edits[&id].busy && b.s.model.held(seq).is_some());
    b.s.execute_held(id);
    held(&mut b.s, 0);
    let resumes = b.tap.sent("breakpoints", "resume");
    assert_eq!(resumes, [json!({"cmd": "breakpoints", "op": "resume", "id": 1, "edit": expected})]);
    assert!(b.tap.sent("breakpoints", "abort").is_empty());

    // It went on as edited, and the client has its answer.
    let answer = client.join().unwrap();
    assert!(answer.starts_with("HTTP/1.1 200") && answer.ends_with("{\"ok\":true,\"path\":\"/bp/pay?edited=1\"}"), "{answer}");
    let (head, body) = b.site.seen.lock().unwrap()[0].clone();
    assert_eq!(head, format!("POST /bp/pay?edited=1 HTTP/1.1\r\nHost: {}\r\nX-Trace: changed\r\nContent-Type: application/json\r\nX-Edited: yes\r\nContent-Length: 12\r\n", b.site.addr));
    assert_eq!(body, b"{\"amount\":1}");
    pump_until(&mut b.s, "the exchange to end", |s| s.model.entry(seq).is_some_and(|entry| !entry.in_flight));
    // The row is an ordinary one again: no mark, no pane, and nothing to say about a
    // hold this window ended itself.
    assert_eq!((b.s.model.held(seq), b.s.model.released(seq), b.s.held_count()), (None, Some((1, "edited")), 0));
    assert!(b.s.shown_hold().is_none() && b.s.held.edits.is_empty() && b.s.held.notice.is_none());
    assert_eq!(b.s.model.entry(seq).unwrap().rules, ["breakpoints#0"]);
    b.stop();
}

#[test]
fn an_untouched_held_exchange_resumes_with_edit_null() {
    let mut b = bench_with(both_kinds(), None);
    known(&mut b.s);
    let client = post(&b, "/bp/a", "hello");
    held(&mut b.s, 1);
    let seq = select_last(&mut b.s);
    let id = b.s.shown_hold().unwrap().item.id;
    // Typed into and put back as it was: that is no change either.
    let pane = b.s.held.edits.get_mut(&id).unwrap();
    pane.method.replace_text("PUT");
    pane.header_edits[0].value.replace_text("other.test");
    pane.absorb();
    pane.toggle_row(1);
    pane.body.replace_text("hello!");
    assert!(pane.changed());
    pane.method.replace_text("POST");
    pane.header_edits[0].value.replace_text(b.site.addr.to_string());
    pane.absorb();
    pane.toggle_row(1);
    pane.body.replace_text("hello");
    assert_eq!((pane.changed(), pane.edit()), (false, Ok(None)));

    b.s.execute_held(id);
    held(&mut b.s, 0);
    assert!(b.tap.lines("breakpoints", "resume")[0].contains("\"edit\":null"), "{:?}", b.tap.lines("breakpoints", "resume"));
    assert_eq!(b.tap.sent("breakpoints", "resume"), [json!({"cmd": "breakpoints", "op": "resume", "id": 1, "edit": null})]);
    assert!(client.join().unwrap().ends_with("{\"ok\":true,\"path\":\"/bp/a\"}"));
    let (head, body) = b.site.seen.lock().unwrap()[0].clone();
    assert!(head.starts_with("POST /bp/a HTTP/1.1\r\n") && head.contains("X-Trace: abc") && body == b"hello", "{head}");
    // The index says it went on as it was.
    pump_until(&mut b.s, "the end of the hold", |s| s.model.released(seq).is_some());
    assert_eq!(b.s.model.released(seq), Some((1, "resumed")));

    // A response, held and let go untouched: its pane has the status and the site's lines.
    let client = get(&b, "/rp/b");
    held(&mut b.s, 1);
    let seq = select_last(&mut b.s);
    let pane = b.s.shown_hold().unwrap();
    assert_eq!((pane.item.phase, pane.item.status, pane.status.text.as_str(), pane.body.text.as_str()), (HoldPhase::Response, Some(200), "200", "{\"ok\":true,\"path\":\"/rp/b\"}"));
    assert_eq!(b.s.rules.describe_id(&pane.item.rule).as_deref(), Some("**rp* → hold the response"));
    assert_eq!(b.site.heads().len(), 2, "the request has left: it is the response that waits");
    let id = pane.item.id;
    // `mod+enter` is Execute while a held exchange is shown.
    assert!(b.s.shortcut(&rune::KeyEvent { key: rune::Key::Enter, mods: rune::Mods { cmd: true, ..rune::Mods::default() } }));
    held(&mut b.s, 0);
    assert_eq!(b.tap.sent("breakpoints", "resume")[1], json!({"cmd": "breakpoints", "op": "resume", "id": id, "edit": null}));
    assert!(client.join().unwrap().ends_with("{\"ok\":true,\"path\":\"/rp/b\"}"));
    pump_until(&mut b.s, "the end of the hold", |s| s.model.released(seq).is_some());
    assert_eq!(b.s.model.released(seq), Some((id, "resumed")));
    b.stop();
}

#[test]
fn a_refused_edit_shows_the_proxys_reason_and_the_exchange_stays_held() {
    let mut b = bench_with(both_kinds(), None);
    let client = get(&b, "/rp/x");
    held(&mut b.s, 1);
    let seq = select_last(&mut b.s);
    let id = b.s.shown_hold().unwrap().item.id;

    // A status no response can have: only the proxy says so.
    let pane = b.s.held.edits.get_mut(&id).unwrap();
    pane.status.replace_text("99");
    pane.body.replace_text("changed");
    b.s.execute_held(id);
    pump_until(&mut b.s, "the proxy's refusal", |s| s.held.edits.get(&id).is_some_and(|pane| !pane.busy));
    let pane = b.s.shown_hold().expect("it is still held, and its pane is still there");
    assert!(pane.error.contains("status 99") && pane.error.contains("still held"), "the proxy's words: {}", pane.error);
    // What was typed is still there to be put right.
    assert_eq!((pane.status.text.as_str(), pane.body.text.as_str()), ("99", "changed"));
    assert_eq!((b.s.model.held(seq).map(|mark| mark.id), b.s.held.list.len(), b.s.held_count()), (Some(id), 1, 1));
    assert_eq!(b.tap.sent("breakpoints", "resume").len(), 1);
    // What cannot be said as an edit at all is said here, and nothing is sent.
    b.s.held.edits.get_mut(&id).unwrap().status.replace_text("okay");
    b.s.execute_held(id);
    assert!(b.s.shown_hold().unwrap().error.contains("not a number") && !b.s.shown_hold().unwrap().busy);
    assert_eq!(b.tap.sent("breakpoints", "resume").len(), 1);

    // Put right, it goes: the client gets the edited response.
    let pane = b.s.held.edits.get_mut(&id).unwrap();
    pane.status.replace_text("404");
    b.s.execute_held(id);
    held(&mut b.s, 0);
    let edit = &b.tap.sent("breakpoints", "resume")[1]["edit"];
    assert_eq!(edit, &json!({"status": 404, "body_b64": b64("changed")}));
    let answer = client.join().unwrap();
    assert!(answer.starts_with("HTTP/1.1 404") && answer.ends_with("changed"), "{answer}");

    // Abort: the exchange ends where it is held, and the site never sees it.
    let client = get(&b, "/bp/never");
    held(&mut b.s, 1);
    let seq = select_last(&mut b.s);
    let id = b.s.shown_hold().unwrap().item.id;
    let seen = b.site.heads().len();
    b.s.abort_held(id);
    held(&mut b.s, 0);
    assert_eq!(b.tap.sent("breakpoints", "abort"), [json!({"cmd": "breakpoints", "op": "abort", "id": id})]);
    assert!(!client.join().unwrap().contains("200"));
    assert_eq!(b.site.heads().len(), seen);
    pump_until(&mut b.s, "the end of the hold", |s| s.model.released(seq).is_some());
    assert_eq!(b.s.model.released(seq), Some((id, "aborted")));
    assert!(b.s.held.notice.is_none() && b.s.shown_hold().is_none());
    b.stop();
}

#[test]
fn a_held_exchange_released_elsewhere_leaves_the_pane() {
    // Resumed from the command line while its pane is open.
    let mut b = bench_with(both_kinds(), None);
    let client = post(&b, "/bp/a", "hello");
    held(&mut b.s, 1);
    let seq = select_last(&mut b.s);
    let id = b.s.shown_hold().unwrap().item.id;
    b.s.held.edits.get_mut(&id).unwrap().body.replace_text("typed and never sent");
    assert_eq!(b.elsewhere(json!({"cmd": "breakpoints", "op": "resume", "id": id, "edit": null}))["ok"], true);
    held(&mut b.s, 0);
    assert!(b.s.shown_hold().is_none() && b.s.held.edits.is_empty(), "the pane is gone with the hold");
    let (of, said) = b.s.hold_notice().expect("a word about why");
    assert_eq!(of, seq);
    assert_eq!(said, format!("Exchange {seq} is not held any more: it was resumed from somewhere else, as it was."));
    assert!(b.tap.sent("breakpoints", "resume").is_empty(), "the window sent nothing");
    assert!(client.join().unwrap().ends_with("{\"ok\":true,\"path\":\"/bp/a\"}"));
    assert_eq!(b.site.seen.lock().unwrap()[0].1, b"hello");
    // The notice is that exchange's: it goes when another is selected.
    b.s.select(None);
    assert!(b.s.held.notice.is_none());

    // Aborted from the command line.
    let client = get(&b, "/bp/b");
    held(&mut b.s, 1);
    let seq = select_last(&mut b.s);
    let id = b.s.shown_hold().unwrap().item.id;
    assert_eq!(b.elsewhere(json!({"cmd": "breakpoints", "op": "abort", "id": id}))["ok"], true);
    held(&mut b.s, 0);
    assert!(b.s.shown_hold().is_none());
    assert_eq!(b.s.hold_notice().unwrap(), (seq, format!("Exchange {seq} is not held any more: it was aborted from somewhere else, or its client went away.")));
    let _ = client.join();
    // An Execute that comes too late says so, in the proxy's words, and nothing is held.
    b.s.execute_held(id);
    pump_until(&mut b.s, "the proxy's answer", |s| !s.held.error.is_empty());
    assert!(b.s.held.error.contains(&format!("nothing is held under id {id}")), "{}", b.s.held.error);
    b.s.pump();
    assert!(!b.s.held.error.is_empty(), "it stays said until the next thing is let go");

    // The proxy stops: everything it holds goes on, and the pane with it.
    let client = get(&b, "/rp/c");
    held(&mut b.s, 1);
    let seq = select_last(&mut b.s);
    assert!(b.s.shown_hold().is_some());
    let Bench { runtime, running, mut s, tmp, .. } = b;
    runtime.block_on(running.stop());
    pump_until(&mut s, "the window to see the stop", |s| s.model.stopped());
    assert!(s.shown_hold().is_none() && s.held.list.is_empty());
    assert_eq!((s.model.held_count(), s.held_count()), (0, 0));
    assert_eq!(s.hold_notice().unwrap(), (seq, format!("Exchange {seq} is not held any more: the proxy stopped, and it went on as it was.")));
    let _ = client.join();
    drop(s);
    drop(tmp);

    // Nobody answers in time: it goes on by itself, and the pane says so. The time is long
    // enough for the window to see the hold under a full parallel run (the feed, then a
    // worker's round trip to the proxy), and the end is waited for as the index says it,
    // not by a clock of the test's own.
    let mut b = bench_with(both_kinds(), Some(Duration::from_secs(5)));
    let client = post(&b, "/bp/slow", "hello");
    held(&mut b.s, 1);
    let seq = select_last(&mut b.s);
    let pane = b.s.shown_hold().unwrap();
    let id = pane.item.id;
    assert_eq!(pane.item.timeout_ms, Some(5000));
    assert!(pane.item.left_ms(crate::breakpoint_ui::now_ms()).is_some_and(|left| left <= 5000));
    // The index says it ended; the window asks what is held now.
    pump_until(&mut b.s, "the index to say the hold timed out", |s| s.model.released(seq) == Some((id, "timeout")));
    held(&mut b.s, 0);
    assert!(b.s.shown_hold().is_none());
    assert_eq!(b.s.hold_notice().unwrap(), (seq, format!("Exchange {seq} is not held any more: nobody answered in time, and it went on as it was.")));
    assert!(client.join().unwrap().ends_with("{\"ok\":true,\"path\":\"/bp/slow\"}"));
    b.stop();
}

#[test]
fn several_held_exchanges_are_gone_through_and_executed_together() {
    let mut b = bench_with(both_kinds(), None);
    known(&mut b.s);
    assert!(b.s.rules.breakpoints_on() && b.s.watches_holds(), "a breakpoint is on: the proxy is asked now and then what it holds");
    let first = post(&b, "/bp/1", "one");
    held(&mut b.s, 1);
    let second = post(&b, "/bp/2", "two");
    held(&mut b.s, 2);
    // Not recorded (recording is paused): held all the same, without a line in the
    // index and without a row. The proxy's list has it.
    assert_eq!(b.elsewhere(json!({"cmd": "record", "on": false}))["ok"], true);
    let third = post(&b, "/bp/3", "three");
    // Nothing in the index says so: the window asks now and then, as its frame does
    // while a breakpoint is switched on.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while b.s.held.list.len() != 3 {
        assert!(std::time::Instant::now() < deadline, "the proxy never listed the unrecorded one: {:?}", b.s.held.list);
        b.s.read_held();
        std::thread::sleep(Duration::from_millis(20));
        b.s.pump();
    }
    assert_eq!((b.s.model.held_count(), b.s.held_count()), (2, 3));
    assert_eq!(b.s.held.list.iter().map(|item| (item.id, item.seq)).collect::<Vec<_>>(), [(1, 1), (2, 2), (3, 0)]);

    // "Held" in the bar goes from one to the next: a row where there is one, else pinned.
    assert!(b.s.shown_hold().is_none());
    b.s.show_next_held();
    assert_eq!((b.s.selected, b.s.shown_hold().map(|pane| pane.item.id), b.s.held.pinned), (Some(1), Some(1), None));
    b.s.show_next_held();
    opened(&mut b.s);
    assert_eq!((b.s.selected, b.s.shown_hold().map(|pane| pane.item.id)), (Some(2), Some(2)));
    b.s.held.edits.get_mut(&2).unwrap().body.replace_text("two, changed");
    b.s.show_next_held();
    assert_eq!((b.s.shown_hold().map(|pane| (pane.item.id, pane.item.seq)), b.s.held.pinned), (Some((3, 0)), Some(3)));
    b.s.show_next_held();
    assert_eq!((b.s.selected, b.s.shown_hold().map(|pane| pane.item.id), b.s.held.pinned), (Some(1), Some(1), None));
    // What was typed into another one's pane is still there when it is come back to.
    b.s.select(Some(2));
    assert_eq!(b.s.shown_hold().unwrap().body.text, "two, changed");

    // Execute all: each goes on, the changed one with its change, the others as they came.
    b.s.execute_all_held();
    pump_until(&mut b.s, "everything to be let go", |s| s.held.list.is_empty() && s.model.held_count() == 0);
    let mut resumes = b.tap.sent("breakpoints", "resume");
    resumes.sort_by_key(|resume| resume["id"].as_u64());
    assert_eq!(resumes, [
        json!({"cmd": "breakpoints", "op": "resume", "id": 1, "edit": null}),
        json!({"cmd": "breakpoints", "op": "resume", "id": 2, "edit": {"body_b64": b64("two, changed")}}),
        json!({"cmd": "breakpoints", "op": "resume", "id": 3, "edit": null}),
    ]);
    for client in [first, second, third] {
        assert!(client.join().unwrap().starts_with("HTTP/1.1 200"));
    }
    let mut bodies: Vec<Vec<u8>> = b.site.seen.lock().unwrap().iter().map(|(_, body)| body.clone()).collect();
    bodies.sort();
    assert_eq!(bodies, [b"one".to_vec(), b"three".to_vec(), b"two, changed".to_vec()]);
    assert!(b.s.shown_hold().is_none() && b.s.held.pinned.is_none() && b.s.held.notice.is_none());
    b.stop();
}

#[test]
fn a_breakpoint_made_from_a_row_holds_the_next_request_to_that_url() {
    let mut b = bench_with(json!({"version": 1}), None);
    known(&mut b.s);
    assert!(!b.s.watches_holds());
    let first = crate::compose::live_tests::get(&mut b.s, &b.site.url("/checkout?step=1"));
    b.s.rule_from_entry(first, crate::rules_ui::Preset::Breakpoint);
    let form = b.s.rules.form_mut().unwrap();
    form.response = true;
    form.request = false;
    b.s.save_rule();
    pump_until(&mut b.s, "the breakpoint to be set", |s| !s.rules.busy);
    assert_eq!((b.s.rules.label(Kind::Breakpoints), b.s.rules.form().is_none()), ("Breakpoints (1)".to_string(), true));
    b.s.close_rules();
    let client = get(&b, "/checkout?step=2");
    held(&mut b.s, 1);
    select_last(&mut b.s);
    let pane = b.s.shown_hold().unwrap();
    assert_eq!((pane.item.phase, pane.item.rule.as_str()), (HoldPhase::Response, "breakpoints#0"));
    assert_eq!(b.s.rules.describe_id("breakpoints#0").unwrap(), format!("http://{}/checkout → hold the response", b.site.addr));
    let id = pane.item.id;
    b.s.execute_held(id);
    held(&mut b.s, 0);
    assert!(client.join().unwrap().starts_with("HTTP/1.1 200"));
    b.stop();
}

/// What the proxy lists of a hold, read; and what an edit is made of.
#[test]
fn a_listed_hold_is_read_and_an_edit_names_only_what_differs() {
    let listed = json!({
        "id": 7, "seq": 12, "phase": "response", "since": "2026-11-30T10:14:02.150+01:00",
        "head": {"status": 200, "headers": [["content-type", "application/json"], ["x-bin", {"base64": "/w=="}], ["content-length", "9"]]},
        "body_b64": b64("{\"a\":1}"), "body_too_large": false, "rule": "breakpoints#1", "method": "GET", "url": "https://shop.example.com/api/cart",
        "body_decoded_from": "gzip", "timeout_ms": 300_000});
    let item = HeldItem::from_json(&listed).unwrap();
    assert_eq!((item.id, item.seq, item.phase, item.status, item.rule.as_str(), item.decoded_from.as_deref()), (7, 12, HoldPhase::Response, Some(200), "breakpoints#1", Some("gzip")));
    assert_eq!(item.headers[1], ("x-bin".to_string(), vec![0xff]));
    assert_eq!(item.body.as_deref(), Some(&b"{\"a\":1}"[..]));
    // When it goes on by itself: five minutes after it was held.
    let since = epoch_ms(&item.since).unwrap();
    assert_eq!(since, 1_796_030_042_150);
    assert_eq!((item.left_ms(since), item.left_ms(since + 48_000), item.left_ms(since + 400_000)), (Some(300_000), Some(252_000), Some(0)));
    assert_eq!((left_label(300_000), left_label(252_000), left_label(59_001), left_label(900)), ("5 min 0 s".to_string(), "4 min 12 s".to_string(), "1 min 0 s".to_string(), "1 s".to_string()));
    assert_eq!((epoch_ms("1970-01-01T00:00:00Z"), epoch_ms("2000-03-01T00:00:00.5-02:30"), epoch_ms("yesterday")), (Some(0), Some(951_877_800_500), None));
    // A proxy that does not say how long it holds: no countdown is made up.
    let mut silent = listed.clone();
    silent.as_object_mut().unwrap().remove("timeout_ms");
    assert_eq!(HeldItem::from_json(&silent).unwrap().left_ms(since), None);
    assert_eq!(HeldItem::from_json(&json!({"id": 1, "phase": "sideways", "head": {"headers": []}})), None);

    // Untouched, nothing is named; and a value that is not text goes back as its bytes.
    let mut pane = BreakEdit::of(item.clone());
    assert_eq!((pane.edit(), pane.json, pane.body_state), (Ok(None), true, BodyState::Text));
    pane.move_row(2, -1);
    assert_eq!(pane.edit(), Ok(Some(json!({"headers": [["content-type", "application/json"], ["content-length", "9"], ["x-bin", {"base64": "/w=="}]]}))));
    pane.move_row(1, 1);
    pane.status.replace_text(" 201 ");
    assert_eq!(pane.edit(), Ok(Some(json!({"status": 201}))));
    pane.status.replace_text("200");
    // The body as JSON, indented where it stands; what is not JSON is left as typed.
    pane.format_json().unwrap();
    assert_eq!(pane.body.text, "{\n  \"a\": 1\n}");
    assert_eq!(pane.edit(), Ok(Some(json!({"body_b64": b64("{\n  \"a\": 1\n}")}))));
    pane.body.replace_text("{\"a\":");
    assert!(pane.format_json().unwrap_err().contains("not JSON") && pane.body.text == "{\"a\":");
    // A line nothing was typed into is no line.
    let mut pane = BreakEdit::of(item.clone());
    pane.add_row();
    assert_eq!(pane.edit(), Ok(None));
    pane.remove_row(3);
    pane.remove_row(0);
    assert_eq!(pane.edit(), Ok(Some(json!({"headers": [["x-bin", {"base64": "/w=="}], ["content-length", "9"]]}))));

    // A body the proxy did not read whole, and one that is no text, cannot be changed
    // here: no edit ever names them.
    let mut large = listed.clone();
    (large["body_b64"], large["body_too_large"]) = (Value::Null, json!(true));
    let mut pane = BreakEdit::of(HeldItem::from_json(&large).unwrap());
    assert_eq!(pane.body_state, BodyState::TooLarge);
    pane.body.replace_text("typed anyway");
    assert_eq!(pane.edit(), Ok(None));
    let mut binary = listed.clone();
    binary["body_b64"] = json!(BASE64.encode([0u8, 159, 146, 150]));
    let pane = BreakEdit::of(HeldItem::from_json(&binary).unwrap());
    assert_eq!((pane.body_state, pane.edit()), (BodyState::Binary(4), Ok(None)));
    // None at all: one can be typed, and is then named.
    let mut none = listed.clone();
    none["body_b64"] = Value::Null;
    let mut pane = BreakEdit::of(HeldItem::from_json(&none).unwrap());
    assert_eq!((pane.body_state, pane.edit()), (BodyState::Text, Ok(None)));
    pane.body.replace_text("x");
    assert_eq!(pane.edit(), Ok(Some(json!({"body_b64": b64("x")}))));
}

/// Two header values that are not text and look the same once shown (each byte that is no
/// UTF-8 is shown as U+FFFD) keep each their own bytes: a pane nobody touched names no
/// change, and a line that was moved goes back with the bytes it came with.
#[test]
fn header_values_that_look_alike_keep_their_own_bytes() {
    let listed = json!({
        "id": 7, "seq": 12, "phase": "request", "since": "2026-11-30T10:14:02.150+01:00",
        "head": {"method": "GET", "url": "https://shop.example.com/", "headers": [["x-a", {"base64": BASE64.encode([0xff, b'a'])}], ["x-b", {"base64": BASE64.encode([0xfe, b'a'])}]]},
        "body_length": null, "body_too_large": false, "rule": "breakpoints#0", "method": "GET", "url": "https://shop.example.com/"});
    let item = HeldItem::from_json(&listed).unwrap();
    let mut pane = BreakEdit::of(item);
    assert_eq!(pane.header_edits[0].value.text, pane.header_edits[1].value.text, "they look alike");
    assert_eq!(pane.edit(), Ok(None), "an untouched pane offers a change");
    pane.move_row(1, -1);
    assert_eq!(pane.edit(), Ok(Some(json!({"headers": [["x-b", {"base64": BASE64.encode([0xfe, b'a'])}], ["x-a", {"base64": BASE64.encode([0xff, b'a'])}]]}))));
    // A value that is typed over is what was typed.
    pane.header_edits[0].value.replace_text("plain");
    pane.absorb();
    assert_eq!(pane.edit(), Ok(Some(json!({"headers": [["x-b", "plain"], ["x-a", {"base64": BASE64.encode([0xff, b'a'])}]]}))));
}

/// A held HTTP/2 request: its pseudo-headers are no rows to edit. They are shown as what
/// the method and the URL make of them, and go back as they came (the proxy has them say
/// what method and URL say); an edit of the URL alone names the URL alone.
#[test]
fn the_pseudo_headers_of_a_held_http2_request_are_shown_not_edited() {
    let listed = json!({
        "id": 3, "seq": 4, "phase": "request", "since": "2026-11-30T10:14:02.150+01:00",
        "head": {"method": "GET", "url": "https://shop.example.com/a?x=1", "headers": [[":method", "GET"], [":scheme", "https"], [":authority", "shop.example.com"], [":path", "/a?x=1"], ["accept", "*/*"]]},
        "body_length": null, "body_too_large": false, "rule": "breakpoints#0", "method": "GET", "url": "https://shop.example.com/a?x=1"});
    let mut pane = BreakEdit::of(HeldItem::from_json(&listed).unwrap());
    assert_eq!(pane.headers.iter().map(|line| line.name.as_str()).collect::<Vec<_>>(), ["accept"], "pseudo-headers are not rows");
    let shown = |pane: &BreakEdit| pane.pseudo_shown().into_iter().map(|(n, v)| format!("{n}: {v}")).collect::<Vec<_>>();
    assert_eq!(shown(&pane), [":method: GET", ":scheme: https", ":authority: shop.example.com", ":path: /a?x=1"]);
    assert_eq!(pane.edit(), Ok(None));
    // Moving the only row there is, or removing it, never moves a pseudo-header.
    pane.move_row(0, -1);
    assert_eq!(pane.edit(), Ok(None));
    pane.method.replace_text("POST");
    pane.url.replace_text("https://other.test:8443/b");
    assert_eq!(shown(&pane), [":method: POST", ":scheme: https", ":authority: other.test:8443", ":path: /b"]);
    assert_eq!(pane.edit(), Ok(Some(json!({"method": "POST", "url": "https://other.test:8443/b"}))));
    // With a line changed too, the lines go back with the pseudo-headers first, as held.
    pane.header_edits[0].value.replace_text("text/html");
    pane.absorb();
    assert_eq!(pane.edit().unwrap().unwrap()["headers"], json!([[":method", "GET"], [":scheme", "https"], [":authority", "shop.example.com"], [":path", "/a?x=1"], ["accept", "text/html"]]));
}
