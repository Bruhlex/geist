//! The rules as the window shows and changes them, against a proxy started here and a
//! site that listens on loopback. Between the window and the proxy's control socket stands
//! a tap that keeps every command the window sends, so that "one `rules set`, with only
//! that change" is something a test can see. Nothing leaves the machine, and the rule file
//! is in a temporary directory.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use geist_core::rules::rewrite::{Takes, step_shape};
use geist_core::rules::{Match, Op, Rules, What, Where, check_step};
use geist_core::{Proxy, RunningProxy, control};

use crate::compose::AnswerState;
use crate::compose::draft::{Body, Field};
use crate::compose::live_tests::{Site, config, get, pump_until};
use crate::demo;
use crate::detail::Loaded;
use crate::model::{Filter, Row, View};
use crate::rules_ui::{Change, Kind, MatchForm, NO_PROXY, OPS, Preset, RuleForm, Slot, StepForm, Switch, WHATS, WHERES, apply, describe};
use crate::viewers::{Content, Page, Viewer};
use crate::window::{Screen, Tab, WinState};

/// Stands between the window and the proxy's control socket: every line the window sends
/// is kept, then handed on; what the proxy answers goes back untouched.
pub(crate) struct Tap {
    pub(crate) path: PathBuf,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Tap {
    pub(crate) fn start(proxy: &Path, at: &Path) -> Tap {
        Tap::answering(proxy, at, |_| None)
    }

    /// A tap that answers a command itself, with what `instead` says, rather than hand it
    /// on: the proxy never sees it. Every line is kept all the same.
    pub(crate) fn answering(proxy: &Path, at: &Path, instead: fn(&Value) -> Option<Value>) -> Tap {
        let listener = UnixListener::bind(at).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (log, proxy) = (seen.clone(), proxy.to_path_buf());
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let (Ok(client), Ok(server)) = (client, UnixStream::connect(&proxy)) else { return };
                let (asked, mut hand_on, log) = (BufReader::new(client.try_clone().unwrap()), server.try_clone().unwrap(), log.clone());
                let mut answer = client.try_clone().unwrap();
                std::thread::spawn(move || {
                    for line in asked.lines() {
                        let Ok(line) = line else { break };
                        log.lock().unwrap().push(line.clone());
                        if let Some(said) = serde_json::from_str::<Value>(&line).ok().as_ref().and_then(instead) {
                            let _ = answer.write_all(format!("{said}\n").as_bytes());
                            continue;
                        }
                        if hand_on.write_all(format!("{line}\n").as_bytes()).is_err() {
                            break;
                        }
                    }
                    let _ = hand_on.shutdown(std::net::Shutdown::Both);
                });
                std::thread::spawn(move || {
                    let (mut server, mut client) = (server, client);
                    let _ = std::io::copy(&mut server, &mut client);
                    let _ = client.shutdown(std::net::Shutdown::Both);
                });
            }
        });
        Tap { path: at.to_path_buf(), seen }
    }

    /// The lines the window sent that are command `cmd` with this `op`, as written.
    pub(crate) fn lines(&self, cmd: &str, op: &str) -> Vec<String> {
        self.seen.lock().unwrap().iter().filter(|line| serde_json::from_str::<Value>(line).is_ok_and(|said| said["cmd"] == cmd && said["op"] == op)).cloned().collect()
    }

    /// The same, read.
    pub(crate) fn sent(&self, cmd: &str, op: &str) -> Vec<Value> {
        self.lines(cmd, op).iter().map(|line| serde_json::from_str(line).unwrap()).collect()
    }
}

/// A proxy on loopback with these rules in its rule file, a site, and the window attached
/// to the proxy through a tap.
pub(crate) struct Bench {
    pub(crate) tmp: tempfile::TempDir,
    pub(crate) runtime: tokio::runtime::Runtime,
    pub(crate) running: RunningProxy,
    pub(crate) site: Site,
    pub(crate) tap: Tap,
    pub(crate) s: WinState,
}

impl Bench {
    /// The proxy's own control socket: where "somebody else" (the command line) asks.
    pub(crate) fn control(&self) -> PathBuf {
        self.tmp.path().join("c.sock")
    }

    /// Asks the proxy as the command line would, past the window.
    pub(crate) fn elsewhere(&self, command: Value) -> Value {
        control::request_json(&self.control(), &command).unwrap()
    }

    /// The rule set in force, as the proxy says it.
    pub(crate) fn in_force(&self) -> Value {
        self.elsewhere(json!({"cmd": "rules", "op": "get"}))["rules"].clone()
    }

    pub(crate) fn stop(self) {
        let Bench { runtime, running, s, tmp, .. } = self;
        drop(s);
        runtime.block_on(running.stop());
        drop(tmp);
    }
}

pub(crate) fn bench_with(rules: Value, breakpoint_timeout: Option<Duration>) -> Bench {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = config(tmp.path());
    cfg.breakpoint_timeout = breakpoint_timeout;
    // The rule file of this proxy: in the test's own directory, never the user's.
    let file = tmp.path().join("rules.json");
    std::fs::write(&file, rules.to_string()).unwrap();
    cfg.rules = Some(file);
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let running = runtime.block_on(Proxy::start(cfg)).unwrap();
    let tap = Tap::start(&tmp.path().join("c.sock"), &tmp.path().join("tap.sock"));
    let mut s = WinState::attached(&tap.path, || {}).unwrap();
    s.compose.dir = Some(tmp.path().join("config"));
    s.detail.patient = true;
    Bench { tmp, runtime, running, site: Site::start(), tap, s }
}

/// Waits until the window has what the proxy says its rules are.
pub(crate) fn known(s: &mut WinState) -> Value {
    s.read_rules();
    pump_until(s, "the proxy's rules", |s| s.rules.known.is_some());
    s.rules.known.clone().unwrap()
}

/// Waits until the change that is with the proxy has been answered.
fn settled(s: &mut WinState) {
    pump_until(s, "the proxy's answer to the change", |s| !s.rules.busy);
}

fn three_blocks() -> Value {
    json!({"version": 1,
        "block": [
            {"on": true, "match": {"host": "*.ads.example"}, "action": "403"},
            {"on": true, "match": {"scheme": "https", "host": "t.example", "port": 8443, "path": "/p/*", "query": "*id=*", "method": "POST"}, "action": "drop"},
            {"on": false, "match": {"host": "old.example"}}],
        "map_local": [{"match": {"host": "cdn.example", "path": "/app.js"}, "path": "/tmp/site/app.js", "content_type": "text/javascript"}],
        "rewrite": [{"match": {"host": "shop.example"}, "steps": [
            {"where": "request", "what": "header", "op": "set", "name": "X-Debug", "value": "1"},
            {"where": "response", "what": "body", "op": "replace", "find": "price\":(\\d+)", "regex": true, "value": "price\":1"}]}],
        "no_caching": {"on": true, "match": [{"host": "*.example"}]}})
}

#[test]
fn toggling_a_rule_sends_one_rules_set_with_only_that_change() {
    let mut b = bench_with(three_blocks(), None);
    let before = known(&mut b.s);
    // As the proxy reports them, every field written out; and counted for the bar.
    assert_eq!(before, b.in_force());
    assert_eq!(before["block"][2], json!({"on": false, "match": {"scheme": null, "host": "old.example", "port": null, "path": null, "query": null, "method": null}, "action": "403"}));
    let labels = |s: &WinState| Kind::ALL.map(|kind| s.rules.label(kind)).join("  ");
    assert_eq!(labels(&b.s), "Block (2/3)  Map Local (1)  Map Remote (0)  Rewrite (1)  Breakpoints (0)");
    assert_eq!((b.s.rules.switched(Switch::NoCaching), b.s.rules.switched(Switch::BlockCookies)), (Some(true), Some(false)));
    assert!(b.tap.sent("rules", "set").is_empty(), "reading sets nothing");

    b.s.toggle_rule(Kind::Block, 1);
    // Nothing was waited for, and nothing is changed here before the proxy has answered.
    assert!(b.s.rules.busy);
    assert_eq!(b.s.rules.known.as_ref(), Some(&before));
    // A second press while the first is on its way asks nothing more.
    b.s.toggle_rule(Kind::Block, 1);
    settled(&mut b.s);

    let sets = b.tap.sent("rules", "set");
    assert_eq!(sets.len(), 1, "one press, one `rules set`: {sets:#?}");
    let mut expected = before.clone();
    expected["block"][1]["on"] = json!(false);
    assert_eq!(sets[0], json!({"cmd": "rules", "op": "set", "rules": expected}));
    // Everything else went back as it came, to the byte.
    let line = &b.tap.lines("rules", "set")[0];
    for untouched in [&before["block"][0], &before["block"][2], &before["map_local"], &before["rewrite"], &before["no_caching"], &before["block_cookies"]] {
        assert!(line.contains(&untouched.to_string()), "{untouched} is not in {line}");
    }
    // The window shows what the proxy says is in force now, and the rule file has it.
    assert_eq!((b.s.rules.known.as_ref(), b.in_force()), (Some(&expected), expected.clone()));
    assert_eq!(Rules::load(&b.tmp.path().join("rules.json")).unwrap().to_json(), expected);
    assert_eq!(labels(&b.s), "Block (1/3)  Map Local (1)  Map Remote (0)  Rewrite (1)  Breakpoints (0)");
    assert_eq!((b.s.rules.error.as_str(), b.s.status.error.as_str()), ("", ""));

    // The two switches of the bar switch at once: one set each, with only that change.
    b.s.switch_rules(Switch::NoCaching);
    settled(&mut b.s);
    b.s.switch_rules(Switch::BlockCookies);
    settled(&mut b.s);
    let sets = b.tap.sent("rules", "set");
    assert_eq!(sets.len(), 3);
    expected["no_caching"]["on"] = json!(false);
    assert_eq!(sets[1]["rules"], expected);
    expected["block_cookies"]["on"] = json!(true);
    assert_eq!(sets[2]["rules"], expected);
    assert_eq!(expected["no_caching"]["match"], before["no_caching"]["match"], "what a switch is for stays");
    assert_eq!((b.s.rules.switched(Switch::NoCaching), b.s.rules.switched(Switch::BlockCookies)), (Some(false), Some(true)));
    assert_eq!(b.in_force(), expected);

    // Somebody else changes the rules (the command line): the next reading shows it.
    let mut theirs = expected.clone();
    theirs["block"].as_array_mut().unwrap().insert(0, json!({"on": true, "match": {"host": "new.example"}, "action": "drop"}));
    assert_eq!(b.elsewhere(json!({"cmd": "rules", "op": "set", "rules": theirs}))["ok"], true);
    let theirs = b.in_force();
    assert_ne!(b.s.rules.known.as_ref(), Some(&theirs), "the window has not asked yet");
    // A change asked for on what the window still shows is not made to another rule: the
    // rule at that place is not the one that was shown. Nothing is set, and the list is
    // what the proxy has.
    b.s.open_rules(Kind::Block);
    pump_until(&mut b.s, "the reading the panel asked for", |s| s.rules.known.as_ref() == Some(&theirs));
    b.s.rules.known = Some(expected.clone());
    b.s.remove_rule(Kind::Block, 0);
    settled(&mut b.s);
    assert_eq!(b.tap.sent("rules", "set").len(), 3, "nothing was set");
    assert!(b.s.rules.error.contains("changed from somewhere else"), "{}", b.s.rules.error);
    assert_eq!((b.s.rules.known.as_ref(), b.in_force()), (Some(&theirs), theirs.clone()));
    assert_eq!(b.s.rules.label(Kind::Block), "Block (2/4)");
    b.stop();
}

#[test]
fn reorder_remove_and_duplicate_keep_the_other_rules_byte_identical() {
    let mut b = bench_with(three_blocks(), None);
    let before = known(&mut b.s);
    b.s.open_rules(Kind::Block);
    let text = |rule: &Value| rule.to_string();
    let (first, second, third) = (text(&before["block"][0]), text(&before["block"][1]), text(&before["block"][2]));
    // What a set is, read: the window sends the rule set as it got it, changed.
    let set = |blocks: &[&Value]| {
        let mut rules = before.clone();
        rules["block"] = Value::Array(blocks.iter().map(|rule| (*rule).clone()).collect());
        json!({"cmd": "rules", "op": "set", "rules": rules})
    };
    let block = |at: usize| &before["block"][at];
    let read = |line: &str| serde_json::from_str::<Value>(line).unwrap();
    // Every rule that was not the one changed is in the line as the proxy wrote it.
    let holds = |line: &str, rules: &[&String]| rules.iter().all(|rule| line.contains(rule.as_str()));
    let others = [before["map_local"].to_string(), before["rewrite"].to_string(), before["no_caching"].to_string(), before["block_cookies"].to_string()];

    // Down: the first rule is asked after the second from now on.
    b.s.move_rule(Kind::Block, 0, 1);
    settled(&mut b.s);
    let lines = b.tap.lines("rules", "set");
    assert_eq!(lines.len(), 1);
    assert_eq!(read(&lines[0]), set(&[block(1), block(0), block(2)]));
    assert!(holds(&lines[0], &[&first, &second, &third]) && holds(&lines[0], &others.iter().collect::<Vec<_>>()), "{}", lines[0]);
    assert!(lines[0].find(second.as_str()) < lines[0].find(first.as_str()));
    assert_eq!(b.s.rules.list(Kind::Block).iter().map(text).collect::<Vec<_>>(), [second.clone(), first.clone(), third.clone()]);
    // Up again, from the list as it now is.
    b.s.move_rule(Kind::Block, 1, -1);
    settled(&mut b.s);
    assert_eq!(read(&b.tap.lines("rules", "set")[1]), set(&[block(0), block(1), block(2)]));
    assert_eq!(b.s.rules.known.as_ref(), Some(&before));
    // Past either end there is nowhere to go: nothing is set, and it is said.
    b.s.move_rule(Kind::Block, 0, -1);
    settled(&mut b.s);
    b.s.move_rule(Kind::Block, 2, 1);
    settled(&mut b.s);
    assert_eq!(b.tap.lines("rules", "set").len(), 2);
    assert!(b.s.rules.error.contains("at the end"), "{}", b.s.rules.error);

    // Duplicate: the copy stands after its rule; the others where they were.
    b.s.duplicate_rule(Kind::Block, 1);
    settled(&mut b.s);
    let line = &b.tap.lines("rules", "set")[2];
    assert_eq!(read(line), set(&[block(0), block(1), block(1), block(2)]));
    assert!(holds(line, &[&first, &second, &third]) && line.matches(second.as_str()).count() == 2, "{line}");
    assert_eq!((b.s.rules.error.as_str(), b.s.rules.label(Kind::Block)), ("", "Block (3/4)".to_string()));
    // Remove: only that rule goes.
    b.s.remove_rule(Kind::Block, 0);
    settled(&mut b.s);
    let line = &b.tap.lines("rules", "set")[3];
    assert_eq!(read(line), set(&[block(1), block(1), block(2)]));
    assert!(!line.contains(first.as_str()) && holds(line, &[&second, &third]) && holds(line, &others.iter().collect::<Vec<_>>()), "{line}");
    b.s.remove_rule(Kind::Block, 1);
    settled(&mut b.s);
    assert_eq!(b.in_force()["block"], json!([before["block"][1], before["block"][2]]));
    assert_eq!((&b.in_force()["rewrite"], &b.in_force()["map_local"]), (&before["rewrite"], &before["map_local"]));
    b.stop();
}

/// The change itself, without a proxy: what it touches and what it leaves.
#[test]
fn a_change_touches_what_it_names_and_nothing_else() {
    let rules = Rules::from_json(&three_blocks()).unwrap().to_json();
    let block = |at: usize| rules["block"][at].clone();
    let made = |change: Change| {
        let mut after = rules.clone();
        apply(&mut after, &change).map(|()| after)
    };
    let mut expected = rules.clone();
    expected["block"][2]["on"] = json!(true);
    assert_eq!(made(Change::Toggle { kind: Kind::Block, at: 2, shown: block(2) }), Ok(expected));
    let moved = made(Change::Move { kind: Kind::Block, at: 2, by: -1, shown: block(2) }).unwrap();
    assert_eq!(moved["block"], json!([block(0), block(2), block(1)]));
    assert_eq!((&moved["rewrite"], &moved["map_local"], &moved["no_caching"]), (&rules["rewrite"], &rules["map_local"], &rules["no_caching"]));
    let new = json!({"on": true, "match": {"host": "x.test"}, "to": "http://127.0.0.1:3000", "keep_host": false});
    let added = made(Change::Add { kind: Kind::MapRemote, rule: new.clone() }).unwrap();
    assert_eq!((&added["map_remote"], &added["block"]), (&json!([new]), &rules["block"]));
    let replaced = made(Change::Replace { kind: Kind::Block, at: 0, shown: block(0), rule: block(2) }).unwrap();
    assert_eq!(replaced["block"], json!([block(2), block(1), block(2)]));
    // The rule at that place is not the one that was shown: nothing is changed.
    for stale in [
        Change::Toggle { kind: Kind::Block, at: 0, shown: block(1) },
        Change::Remove { kind: Kind::Block, at: 3, shown: block(2) },
        Change::Move { kind: Kind::Block, at: 1, by: 1, shown: block(0) },
        Change::Duplicate { kind: Kind::Rewrite, at: 0, shown: block(0) },
        Change::Replace { kind: Kind::Block, at: 1, shown: block(0), rule: block(0) },
    ] {
        let mut after = rules.clone();
        let said = apply(&mut after, &stale).unwrap_err();
        assert!(said.contains("changed from somewhere else") && after == rules, "{stale:?}: {said}");
    }
    assert!(apply(&mut json!(null), &Change::Switch { switch: Switch::NoCaching, on: true }).is_err());

    // A rule on one line: its pattern, an arrow, what it does.
    assert_eq!(describe(Kind::Block, &block(0)), "*.ads.example → 403");
    assert_eq!(describe(Kind::Block, &block(1)), "POST https://t.example:8443/p/*?*id=* → close the connection");
    assert_eq!(describe(Kind::MapLocal, &rules["map_local"][0]), "cdn.example/app.js → /tmp/site/app.js (text/javascript)");
    assert_eq!(describe(Kind::MapRemote, &new), "x.test → http://127.0.0.1:3000");
    assert_eq!(describe(Kind::Rewrite, &rules["rewrite"][0]), "shop.example → 2 steps: request header set X-Debug; response body replace /regex/ \"price\\\":(\\\\d+)\"");
    assert_eq!(describe(Kind::Breakpoints, &json!({"on": true, "match": {}, "request": true, "response": true})), "every request → hold request and response");
    assert_eq!(Kind::of_id("map_remote#12"), Some((Kind::MapRemote, 12)));
    assert_eq!((Kind::of_id("no_caching"), Kind::of_id("blocks#1"), Kind::of_id("block#x")), (None, None, None));
}

#[test]
fn a_form_with_a_bad_pattern_shows_the_proxys_error_and_changes_nothing() {
    let mut b = bench_with(three_blocks(), None);
    let before = known(&mut b.s);
    b.s.open_rules(Kind::Block);
    b.s.add_rule();
    let form = b.s.rules.form_mut().unwrap();
    // A host no request can have: only the proxy says so.
    form.m.host.replace_text("exa mple.com");
    form.typed(Slot::Host);
    assert_eq!((form.m.pattern.text.as_str(), form.m.error.as_str()), ("exa mple.com", ""));
    b.s.save_rule();
    assert!(b.s.rules.form().unwrap().saving, "the proxy is asked on a worker");
    settled(&mut b.s);

    let form = b.s.rules.form().expect("the rule stays open: it was not taken");
    assert!(form.error.starts_with("block#3: ") && form.error.contains("host") && form.error.contains("exa mple.com"), "the proxy's words: {}", form.error);
    assert!(!form.saving);
    // One set was sent, and refused whole: nothing changed, there or here.
    assert_eq!(b.tap.sent("rules", "set").len(), 1);
    assert_eq!((b.in_force(), b.s.rules.known.as_ref()), (before.clone(), Some(&before)));
    assert_eq!(b.s.rules.label(Kind::Block), "Block (2/3)");

    // A pattern line that cannot be read is said at the line, in the core's words, and
    // nothing is sent while it stands: the fields would not be what the line says.
    let form = b.s.rules.form_mut().unwrap();
    form.m.pattern.replace_text("ftp://example.com");
    form.typed(Slot::Pattern);
    assert!(form.m.error.contains("scheme"), "{}", form.m.error);
    assert_eq!(form.m.host.text, "exa mple.com", "the fields stay as they were");
    b.s.save_rule();
    assert!(b.s.rules.form().unwrap().error.contains("pattern cannot be read"));
    assert!(!b.s.rules.busy && b.tap.sent("rules", "set").len() == 1);

    // What is wrong in the rest of a rule is the proxy's to say too: a Map Local path
    // that is not absolute, a regular expression that does not compile.
    b.s.open_rules(Kind::MapLocal);
    b.s.add_rule();
    let form = b.s.rules.form_mut().unwrap();
    form.m.host.replace_text("cdn.example");
    form.path.replace_text("site/files");
    b.s.save_rule();
    settled(&mut b.s);
    let said = &b.s.rules.form().unwrap().error;
    assert!(said.starts_with("map_local#1: ") && said.contains("absolute"), "{said}");
    b.s.rules.form_mut().unwrap().status.replace_text("two hundred");
    b.s.save_rule();
    assert!(b.s.rules.form().unwrap().error.contains("not a number"), "{}", b.s.rules.form().unwrap().error);

    b.s.open_rules(Kind::Rewrite);
    b.s.edit_rule(0);
    let form = b.s.rules.form_mut().unwrap();
    assert_eq!((form.steps.len(), form.steps[1].find.text.as_str(), form.steps[1].regex), (2, "price\":(\\d+)", true));
    form.steps[1].find.replace_text("price\":(\\d+");
    b.s.save_rule();
    settled(&mut b.s);
    let said = &b.s.rules.form().unwrap().error;
    assert!(said.starts_with("rewrite#0: step 1: ") && said.contains("regular expression"), "{said}");
    assert_eq!(b.in_force(), before);

    // Put right, it is taken: the editor closes and the list has it, as the proxy says it.
    b.s.rules.form_mut().unwrap().steps[1].find.replace_text("cost\":(\\d+)");
    b.s.save_rule();
    settled(&mut b.s);
    assert!(b.s.rules.form().is_none() && b.s.rules.panel.is_some(), "back at the list");
    assert_eq!(b.in_force()["rewrite"][0]["steps"][1]["find"], "cost\":(\\d+)");
    assert_eq!(b.in_force()["rewrite"][0]["steps"][0], before["rewrite"][0]["steps"][0]);
    assert_eq!(b.s.rules.known, Some(b.in_force()));
    // Cancel sets nothing.
    let sets = b.tap.sent("rules", "set").len();
    b.s.edit_rule(0);
    b.s.rules.form_mut().unwrap().on = false;
    b.s.cancel_rule();
    assert!(b.s.rules.form().is_none() && b.tap.sent("rules", "set").len() == sets && !b.s.rules.busy);
    b.stop();
}

#[test]
fn pattern_fields_and_pattern_line_stay_in_step() {
    let text = |t: &str| Some(t.to_string());
    let mut form = MatchForm::of(&Match::default());
    assert_eq!((form.pattern.text.as_str(), form.to_match()), ("", Ok(Match::default())));

    // The line is typed: the fields say what it says.
    let fields = |form: &MatchForm| [form.scheme.unwrap_or("").to_string(), form.host.text.to_string(), form.port.text.to_string(), form.path.text.to_string(), form.query.text.to_string(), form.method.text.to_string()];
    for (line, wanted) in [
        ("*.ads.example", ["", "*.ads.example", "", "", "", ""]),
        ("example.com:8443", ["", "example.com", "8443", "", "", ""]),
        ("https://example.com/api/*?debug=*", ["https", "example.com", "", "/api/*", "debug=*", ""]),
        ("POST https://example.com/api/*", ["https", "example.com", "", "/api/*", "", "POST"]),
        ("  http://*:*/track/*  ", ["http", "", "", "/track/*", "", ""]),
        ("[::1]:9000/x", ["", "[::1]", "9000", "/x", "", ""]),
        ("*", ["", "", "", "", "", ""]),
        ("", ["", "", "", "", "", ""]),
    ] {
        form.pattern.replace_text(line);
        form.pattern_typed();
        assert_eq!((fields(&form), form.error.as_str()), (wanted.map(str::to_string), ""), "{line:?}");
        // And it is what the core reads the line as.
        let core = match line.trim() {
            "" => Match::default(),
            line => {
                let (method, pattern) = line.split_once(' ').map_or((None, line), |(method, pattern)| (Some(method.to_string()), pattern));
                Match { method, ..Match::from_pattern(pattern).unwrap() }
            }
        };
        assert_eq!(form.to_match(), Ok(core), "{line:?}");
    }

    // A field is typed: the line says what the fields say, as the core writes it.
    form.host.replace_text("shop.example.com");
    form.fields_typed();
    assert_eq!(form.pattern.text, "shop.example.com");
    form.path.replace_text("/cart/*");
    form.fields_typed();
    form.set_scheme(Some("https"));
    form.port.replace_text("8443");
    form.fields_typed();
    form.query.replace_text("*id=*");
    form.method.replace_text("POST");
    form.fields_typed();
    let made = Match { scheme: text("https"), host: text("shop.example.com"), port: Some(8443), path: text("/cart/*"), query: text("*id=*"), method: text("POST") };
    assert_eq!((form.pattern.text.as_str(), form.to_match()), ("POST https://shop.example.com:8443/cart/*?*id=*", Ok(made.clone())));
    assert_eq!(form.pattern.text, made.describe());
    // The line typed back gives the same fields.
    let line = form.pattern.text.to_string();
    form.pattern.replace_text(format!("{line} "));
    form.pattern_typed();
    assert_eq!(form.to_match(), Ok(made.clone()));
    // An existing rule opens with both.
    let opened = MatchForm::of(&made);
    assert_eq!((opened.pattern.text.as_str(), fields(&opened)), (line.as_str(), ["https", "shop.example.com", "8443", "/cart/*", "*id=*", "POST"].map(str::to_string)));

    // A line that cannot be read says why and leaves the fields alone; put right, it
    // fills them again.
    form.pattern.replace_text("example.com:port");
    form.pattern_typed();
    assert!(form.error.contains("port"), "{}", form.error);
    assert_eq!(form.to_match(), Ok(made));
    form.pattern.replace_text("example.com:81");
    form.pattern_typed();
    assert_eq!((form.error.as_str(), form.to_match()), ("", Ok(Match { host: text("example.com"), port: Some(81), ..Match::default() })));
    // A port that is no number cannot be said as a rule at all; the line waits.
    form.port.replace_text("eighty");
    form.fields_typed();
    assert!(form.to_match().unwrap_err().contains("eighty"));
    assert_eq!(form.pattern.text, "example.com:81");
    form.port.replace_text("");
    form.fields_typed();
    assert_eq!(form.pattern.text, "example.com");
    // The one-character wildcard in a path can only be said in the field (in a line, the
    // first `?` begins the query): the fields are what the rule is made from.
    form.path.replace_text("/v?/items");
    form.fields_typed();
    assert_eq!(form.to_match().unwrap().path, text("/v?/items"));
}

#[test]
fn only_valid_rewrite_step_combinations_can_be_built() {
    let sample = |what: What, op: Op| match (what, op) {
        (What::Url, Op::Set) => "https://b.test/x",
        (What::Status, Op::Set) => "404",
        _ => "v",
    };
    // Whatever is chosen, in whatever order, the three together are a step the core takes.
    let mut step = StepForm::new();
    let mut seen = std::collections::HashSet::new();
    for round in 0..3 {
        for where_ in WHERES {
            for what in WHATS {
                for op in OPS {
                    match round {
                        0 => (step.set_where(where_), step.set_what(what), step.set_op(op)),
                        1 => (step.set_op(op), step.set_what(what), step.set_where(where_)),
                        _ => (step.set_what(what), step.set_where(where_), step.set_op(op)),
                    };
                    let shape = step_shape(step.where_, step.what, step.op).unwrap_or_else(|| panic!("{:?} {:?} {:?} was built from {where_:?} {what:?} {op:?}", step.where_, step.what, step.op));
                    assert_eq!(step.shape(), shape);
                    seen.insert((format!("{:?}", step.where_), format!("{:?}", step.what), format!("{:?}", step.op)));
                    // Filled in, it passes the check the proxy runs when rules are set;
                    // and a text the step does not have is not sent along.
                    step.name.replace_text("X-A");
                    step.find.replace_text("a");
                    step.value.replace_text(sample(step.what, step.op));
                    step.regex = true;
                    let made = step.to_step();
                    assert_eq!(check_step(&made), Ok(()), "{made:?}");
                    assert_eq!((made.name.is_some(), made.find.is_some(), made.value.is_some()), (shape.name != Takes::No, shape.find != Takes::No, shape.value != Takes::No), "{made:?}");
                    assert_eq!(made.regex, shape.find != Takes::No);
                    // What a step may have is left out when nothing was typed.
                    for edit in [&mut step.name, &mut step.find, &mut step.value] {
                        edit.replace_text("");
                    }
                    let bare = step.to_step();
                    assert_eq!((bare.name.is_some(), bare.find.is_some(), bare.value.is_some(), bare.regex), (shape.name == Takes::Must, shape.find == Takes::Must, shape.value == Takes::Must, shape.find == Takes::Must), "{bare:?}");
                }
            }
        }
    }
    // Every step the core takes can be built, and the choices offered are exactly those.
    let possible: usize = WHERES.iter().map(|where_| WHATS.iter().map(|what| OPS.iter().filter(|op| step_shape(*where_, *what, **op).is_some()).count()).sum::<usize>()).sum();
    assert_eq!((seen.len(), possible), (24, 24));
    for where_ in WHERES {
        let whats = StepForm::whats(where_);
        assert_eq!(whats, WHATS.into_iter().filter(|what| OPS.iter().any(|op| step_shape(where_, *what, *op).is_some())).collect::<Vec<_>>());
        for what in WHATS {
            assert_eq!(StepForm::ops(where_, what), OPS.into_iter().filter(|op| step_shape(where_, what, *op).is_some()).collect::<Vec<_>>());
        }
    }
    assert_eq!(StepForm::whats(Where::Request), [What::Header, What::Url, What::Query, What::Body]);
    assert_eq!(StepForm::whats(Where::Response), [What::Header, What::Body, What::Status]);
    assert_eq!(StepForm::ops(Where::Response, What::Status), [Op::Set, Op::Replace]);
    // A choice that cannot be is not made: the step stays what it was.
    let mut step = StepForm::new();
    step.set_what(What::Status);
    assert_eq!(step.what, What::Header);
    step.set_what(What::Url);
    step.set_op(Op::Add);
    assert_eq!((step.what, step.op), (What::Url, Op::Set));
    // What depends on a choice gives way to it: a header that is added becomes a URL
    // (which cannot be added to, and is set), a URL step moves to the response.
    let mut added = StepForm::new();
    added.set_op(Op::Add);
    added.set_what(What::Url);
    assert_eq!((added.what, added.op), (What::Url, Op::Set));
    added.set_what(What::Body);
    added.set_op(Op::Remove);
    added.set_what(What::Query);
    assert_eq!((added.what, added.op), (What::Query, Op::Remove), "what can stay, stays");
    added.set_where(Where::Response);
    added.set_what(What::Status);
    assert_eq!((added.where_, added.what, added.op), (Where::Response, What::Status, Op::Set));
    step.set_where(Where::Response);
    assert_eq!((step.where_, step.what, step.op), (Where::Response, What::Header, Op::Set));

    // A whole rule made of every kind of step is one the core validates.
    let mut form = RuleForm::new(Kind::Rewrite, &Match { host: Some("shop.example".into()), ..Match::default() });
    form.steps.clear();
    for where_ in WHERES {
        for what in StepForm::whats(where_) {
            for op in StepForm::ops(where_, what) {
                form.add_step();
                let step = form.steps.last_mut().unwrap();
                (step.set_where(where_), step.set_what(what), step.set_op(op));
                step.name.replace_text("X-A");
                step.find.replace_text("a");
                step.value.replace_text(sample(what, op));
            }
        }
    }
    assert_eq!(form.steps.len(), 24);
    let rule = form.to_json().unwrap();
    Rules::from_json(&json!({"version": 1, "rewrite": [rule.clone()]})).unwrap().validate().unwrap();
    // And read back into the editor, it is the same rule.
    assert_eq!(RuleForm::of(Kind::Rewrite, 0, &rule).unwrap().to_json(), Ok(rule.clone()));
    // Steps keep the order they are given, and move.
    form.move_step(0, 1);
    form.remove_step(2);
    let moved = form.to_json().unwrap();
    assert_eq!(moved["steps"].as_array().unwrap().len(), 23);
    assert_eq!((&moved["steps"][0], &moved["steps"][1], &moved["steps"][2]), (&rule["steps"][1], &rule["steps"][0], &rule["steps"][3]));
}

/// Every kind of rule goes through its editor and comes out as the rule file has it.
#[test]
fn a_rule_of_every_kind_round_trips_through_its_editor() {
    let rules = Rules::from_json(&json!({"version": 1,
        "block": [{"on": false, "match": {"host": "a.test", "method": "POST"}, "action": "drop"}],
        "map_local": [{"match": {"host": "cdn.test", "path": "/x/*"}, "path": "/tmp/site", "status": 404, "content_type": "text/css"}],
        "map_remote": [{"match": {"scheme": "https", "host": "api.test"}, "to": "http://127.0.0.1:3000/v2", "keep_host": true}],
        "rewrite": [{"match": {"query": "*debug*"}, "steps": [{"where": "request", "what": "query", "op": "remove", "name": "debug"}]}],
        "breakpoints": [{"match": {"path": "/pay/*"}, "request": false, "response": true}]}))
    .unwrap()
    .to_json();
    for kind in Kind::ALL {
        let rule = &rules[kind.list()][0];
        let form = RuleForm::of(kind, 0, rule).unwrap();
        assert_eq!(form.to_json().as_ref(), Ok(rule), "{kind:?}");
        assert_eq!(form.editing, Some((0, rule.clone())));
    }
    // A new one is switched on, for every request until it says otherwise.
    let new = RuleForm::new(Kind::Breakpoints, &Match::default()).to_json().unwrap();
    assert_eq!(new, json!({"on": true, "match": {"scheme": null, "host": null, "port": null, "path": null, "query": null, "method": null}, "request": true, "response": false}));
    assert_eq!(RuleForm::new(Kind::Block, &Match::default()).to_json().unwrap()["action"], "403");
    // What cannot be read as a rule of this version is said, not guessed at.
    assert!(RuleForm::of(Kind::Block, 4, &json!({"match": {}, "acton": "drop"})).err().unwrap().starts_with("block#4 "));
}

fn shown(s: &WinState, filter: &str) -> Vec<u64> {
    s.model.rows(View::Sequence, &Filter::parse(filter)).into_iter().filter_map(|row| if let Row::Entry { seq, .. } = row { Some(seq) } else { None }).collect()
}

/// The page of `tab` of exchange `seq` as the detail pane shows it now.
fn page(s: &WinState, seq: u64, tab: Tab) -> Arc<Page> {
    match s.detail.page(s.model.dir(), seq, None, tab) {
        Loaded::Ready(page) => page,
        Loaded::Loading { .. } => panic!("the page of {tab:?} is not there"),
    }
}

fn text_of(page: &Page) -> String {
    match &page.content {
        Content::Text(text) | Content::Head(text) => text.clone(),
        other => panic!("{other:?}"),
    }
}

fn rules_of(page: &Page) -> Option<Vec<[String; 3]>> {
    let Content::Table(groups) = &page.content else { panic!("{:?}", page.content) };
    groups.iter().find(|group| group.title == "Rules").map(|group| group.rows.clone())
}

#[test]
fn a_rule_made_from_a_row_is_prefilled_and_set_only_when_saved() {
    let mut b = bench_with(json!({"version": 1}), None);
    known(&mut b.s);
    let url = b.site.url("/api/cart?x=1");
    let first = get(&mut b.s, &url);
    let port = b.site.addr.port().to_string();
    b.s.screen = Screen::Traffic;
    b.s.select(Some(first));

    // Each entry of the row's menu opens the editor of its kind, filled in from the
    // exchange. Nothing is set by that.
    let fields = |s: &WinState| {
        let form = s.rules.form().expect("the editor is open");
        (form.kind, form.m.pattern.text.to_string(), form.m.scheme, form.m.host.text.to_string(), form.m.port.text.to_string(), form.m.path.text.to_string(), form.m.query.text.to_string())
    };
    let whole = format!("http://127.0.0.1:{port}/api/cart");
    for (preset, kind, pattern, scheme, path) in [
        (Preset::BlockHost, Kind::Block, format!("127.0.0.1:{port}"), None, ""),
        (Preset::BlockUrl, Kind::Block, whole.clone(), Some("http"), "/api/cart"),
        (Preset::MapLocal, Kind::MapLocal, whole.clone(), Some("http"), "/api/cart"),
        (Preset::MapRemote, Kind::MapRemote, format!("127.0.0.1:{port}"), None, ""),
        (Preset::Rewrite, Kind::Rewrite, whole.clone(), Some("http"), "/api/cart"),
        (Preset::Breakpoint, Kind::Breakpoints, whole.clone(), Some("http"), "/api/cart"),
    ] {
        b.s.context = Some(rune::PointerPress { x: 10.0, y: 10.0 });
        b.s.rule_from_entry(first, preset);
        assert_eq!(fields(&b.s), (kind, pattern, scheme, "127.0.0.1".to_string(), port.clone(), path.to_string(), String::new()), "{preset:?}");
        assert!(b.s.context.is_none() && b.s.rules.form().unwrap().editing.is_none() && b.s.rules.form().unwrap().on);
    }
    assert_eq!((b.s.rules.form().unwrap().request, b.s.rules.form().unwrap().response), (true, false));
    b.s.close_rules();
    b.s.pump();
    assert!(b.tap.sent("rules", "set").is_empty() && b.in_force() == Rules::default().to_json(), "nothing is set until it is saved");
    // What a preset is made from: the host alone, or the URL without its query.
    assert_eq!(Preset::BlockHost.pattern("https://Shop.Example.com/a?b=1"), Some(Match { host: Some("shop.example.com".into()), ..Match::default() }));
    assert_eq!(Preset::Breakpoint.pattern("https://shop.example.com:8443/a/b?c=1").unwrap().describe(), "https://shop.example.com:8443/a/b");
    assert_eq!(Preset::BlockHost.pattern("pinned.example.net:8443"), Some(Match { host: Some("pinned.example.net".into()), port: Some(8443), ..Match::default() }));
    assert_eq!(Preset::MapLocal.pattern("http://[::1]:9000/x").unwrap().host.as_deref(), Some("[::1]"));
    assert_eq!(Preset::BlockUrl.pattern(""), None);

    // "Block this URL", saved: one set, the rule at the end of its list, the editor gone.
    b.s.rule_from_entry(first, Preset::BlockUrl);
    b.s.save_rule();
    settled(&mut b.s);
    assert!(b.s.rules.form().is_none(), "{}", b.s.rules.error);
    assert_eq!(b.tap.sent("rules", "set").len(), 1);
    assert_eq!(b.in_force()["block"], json!([{"on": true, "match": {"scheme": "http", "host": "127.0.0.1", "port": b.site.addr.port(), "path": "/api/cart", "query": null, "method": null}, "action": "403"}]));
    assert_eq!(b.s.rules.label(Kind::Block), "Block (1)");
    b.s.close_rules();
    // And a rewrite for the same host, through its editor.
    b.s.rule_from_entry(first, Preset::Rewrite);
    let form = b.s.rules.form_mut().unwrap();
    form.m.path.replace_text("/free/*");
    form.typed(Slot::Path);
    form.steps[0].name.replace_text("X-Debug");
    form.steps[0].value.replace_text("1");
    b.s.save_rule();
    settled(&mut b.s);
    assert!(b.s.rules.form().is_none(), "{}", b.s.rules.error);
    b.s.close_rules();

    // The next request to that URL is answered by the rule, and says so in its row.
    let blocked = get(&mut b.s, &url);
    let free = get(&mut b.s, &b.site.url("/free/1"));
    let plain = get(&mut b.s, &b.site.url("/other"));
    let entry = |seq: u64| b.s.model.entry(seq).unwrap();
    assert_eq!((entry(blocked).status, entry(blocked).rules.clone()), (Some(403), vec!["block#0".to_string()]));
    assert_eq!((entry(free).status, entry(free).rules.clone()), (Some(200), vec!["rewrite#0".to_string()]));
    assert!(entry(first).rules.is_empty() && entry(plain).rules.is_empty());
    assert_eq!(b.site.heads().len(), 3, "the blocked one never reached the site");
    assert!(b.site.heads()[1].contains("X-Debug: 1"), "{}", b.site.heads()[1]);
    // The filter finds what the rules touched, by list and by rule.
    assert_eq!(shown(&b.s, "is:ruled"), [blocked, free]);
    assert_eq!(shown(&b.s, "rule:block"), [blocked]);
    assert_eq!(shown(&b.s, "rule:rewrite#0"), [free]);
    assert_eq!(shown(&b.s, "-is:ruled"), [first, plain]);
    // What the mark of a row says: the rule's id and what the rule is.
    assert_eq!(b.s.rules.describe_id("block#0").as_deref(), Some(format!("{whole} → 403").as_str()));
    assert_eq!(b.s.rules.describe_id("rewrite#0").as_deref(), Some(format!("http://127.0.0.1:{port}/free/* → request header set X-Debug").as_str()));
    assert_eq!((b.s.rules.describe_id("no_caching").as_deref(), b.s.rules.describe_id("block#7")), (Some("No Caching"), None));

    // Overview lists the rules with what they are.
    assert_eq!(rules_of(&page(&b.s, blocked, Tab::Overview)).unwrap(), [["block#0".to_string(), format!("{whole} → 403"), "as the rules are now".to_string()]]);
    let rules = rules_of(&page(&b.s, free, Tab::Overview)).unwrap();
    assert_eq!((rules[0][0].as_str(), rules[1][0].as_str(), rules[1][1].as_str()), ("rewrite#0", "Request", "changed before it left: head"));
    assert_eq!(rules_of(&page(&b.s, plain, Tab::Overview)), None);
    b.stop();
}

#[test]
fn original_and_changed_show_the_right_bytes() {
    let rules = json!({"version": 1, "rewrite": [{"match": {"path": "/api/*"}, "steps": [
        {"where": "request", "what": "header", "op": "set", "name": "X-Debug", "value": "on"},
        {"where": "request", "what": "body", "op": "replace", "find": "l1", "value": "listing-two"},
        {"where": "response", "what": "status", "op": "set", "value": "202"},
        {"where": "response", "what": "body", "op": "replace", "find": "true", "value": "\"rewritten\""}]}]});
    let mut b = bench_with(rules, None);
    known(&mut b.s);
    let sent_body = "{\"listing_id\":\"l1\"}";
    let open = b.s.compose.new_draft();
    open.draft.method = "POST".into();
    open.draft.set_url(&b.site.url("/api/cart"));
    open.draft.headers = vec![Field::new("Content-Type", "application/json")];
    open.draft.body = Body::Text(sent_body.into());
    open.refresh();
    b.s.send_draft();
    let begun = |s: &WinState| match s.compose.current().and_then(|open| open.answer.as_ref()).map(|answer| &answer.state) {
        Some(AnswerState::Begun(seq)) => Some(*seq),
        _ => None,
    };
    pump_until(&mut b.s, "the rewritten exchange", |s| begun(s).is_some_and(|seq| s.model.entry(seq).is_some_and(|entry| !entry.in_flight)));
    let seq = begun(&b.s).unwrap();
    let plain = get(&mut b.s, &b.site.url("/other"));
    b.s.screen = Screen::Traffic;
    b.s.select(Some(seq));
    assert_eq!(b.s.model.entry(seq).unwrap().rules, ["rewrite#0"]);
    // What really happened, for what the pages are held against.
    let (site_head, site_body) = b.site.seen.lock().unwrap()[0].clone();
    assert!(site_head.contains("X-Debug: on") && site_body == b"{\"listing_id\":\"listing-two\"}", "{site_head}");
    let reader = geist_core::session::Session::open(b.s.model.dir()).unwrap();
    assert_eq!(std::fs::read(reader.sent_body_path(seq)).unwrap(), site_body);
    let delivered = std::fs::read(reader.delivered_body_path(seq)).unwrap();
    let answered = std::fs::read(reader.response_body_path(seq)).unwrap();
    assert_eq!((String::from_utf8_lossy(&answered).into_owned(), String::from_utf8_lossy(&delivered).into_owned()), ("{\"ok\":true,\"path\":\"/api/cart\"}".to_string(), "{\"ok\":\"rewritten\",\"path\":\"/api/cart\"}".to_string()));

    // Request, as it opens: Original, the client's own, with a note that says which of
    // the two the site saw.
    b.s.tab = Tab::Request;
    b.s.detail.view.request = Viewer::Headers;
    let original = page(&b.s, seq, Tab::Request);
    assert_eq!(original.changed, Some(false));
    assert!(!text_of(&original).contains("X-Debug") && text_of(&original).contains("Content-Type: application/json"), "{}", text_of(&original));
    assert!(original.notes[0].starts_with("Original: what the client sent. The site saw the Changed one"), "{:?}", original.notes);
    b.s.detail.view.request = Viewer::Text;
    assert_eq!(text_of(&page(&b.s, seq, Tab::Request)), sent_body);
    // Changed: the head and the body that left.
    b.s.detail.view.request_changed = true;
    let changed = page(&b.s, seq, Tab::Request);
    assert_eq!((changed.changed, text_of(&changed).as_str()), (Some(true), "{\"listing_id\":\"listing-two\"}"));
    assert!(changed.notes[0].starts_with("Changed: this is what the rules made of it (head and body). The site saw this one."), "{:?}", changed.notes);
    b.s.detail.view.request = Viewer::Headers;
    let head = text_of(&page(&b.s, seq, Tab::Request));
    assert!(head.starts_with(&format!("POST {}\n", b.site.url("/api/cart"))) && head.contains("X-Debug: on") && head.to_ascii_lowercase().contains("content-length: 28"), "{head}");

    // Response: the site's own first; Changed is what the client got.
    b.s.detail.view.response = Viewer::Text;
    let original = page(&b.s, seq, Tab::Response);
    assert_eq!((original.changed, text_of(&original).as_str()), (Some(false), "{\"ok\":true,\"path\":\"/api/cart\"}"));
    assert!(original.notes[0].starts_with("Original: what the site sent. The client got the Changed one"), "{:?}", original.notes);
    b.s.detail.view.response_changed = true;
    let changed = page(&b.s, seq, Tab::Response);
    assert_eq!((changed.changed, text_of(&changed).as_str()), (Some(true), "{\"ok\":\"rewritten\",\"path\":\"/api/cart\"}"));
    assert!(changed.notes[0].contains("The client got this one."), "{:?}", changed.notes);
    b.s.detail.view.response = Viewer::Headers;
    assert!(text_of(&page(&b.s, seq, Tab::Response)).starts_with("202\n"));
    b.s.detail.view.response_changed = false;
    assert!(text_of(&page(&b.s, seq, Tab::Response)).starts_with("200\n"));

    // An exchange no rule touched has one version, and no switch; and another exchange
    // is first shown as it came.
    b.s.detail.view.request_changed = true;
    b.s.select(Some(plain));
    assert!(!b.s.detail.view.request_changed && !b.s.detail.view.response_changed);
    b.s.detail.view.request_changed = true;
    assert_eq!((page(&b.s, plain, Tab::Request).changed, page(&b.s, plain, Tab::Response).changed), (None, None));
    assert!(page(&b.s, plain, Tab::Request).notes.iter().all(|note| !note.contains("Changed")));
    b.stop();
}

#[test]
fn a_session_that_is_only_read_shows_the_marks_and_offers_nothing_to_set() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    demo::ruled(&dir).unwrap();
    let mut s = WinState::of_session(&dir).unwrap();
    s.detail.patient = true;
    // The marks and the filters are the session's own: they need no proxy.
    assert_eq!(shown(&s, "is:ruled"), demo::RULED);
    assert_eq!(shown(&s, "rule:block"), [demo::BLOCKED]);
    assert_eq!(s.model.entry(demo::BLOCKED).unwrap().rules, ["block#0"]);
    // Nothing is held in a session nobody records into, whatever its index began to say.
    assert!(std::fs::read_to_string(dir.join("index.jsonl")).unwrap().contains("\"kind\":\"breakpoint\""));
    assert_eq!((s.model.held_count(), s.held_count(), shown(&s, "is:held")), (0, 0, vec![]));

    // The bar has names and no numbers; a panel says why and offers nothing.
    s.read_rules();
    assert_eq!(Kind::ALL.map(|kind| s.rules.label(kind)).join("  "), "Block  Map Local  Map Remote  Rewrite  Breakpoints");
    assert_eq!((s.rules.switched(Switch::NoCaching), s.rules.count(Kind::Block)), (None, None));
    s.open_rules(Kind::Block);
    assert!(s.rules.panel.is_some() && s.rules.known.is_none() && NO_PROXY.contains("No proxy is running"));
    s.add_rule();
    assert!(s.rules.form().is_none(), "nothing to fill in");
    s.toggle_rule(Kind::Block, 0);
    s.close_rules();
    s.switch_rules(Switch::NoCaching);
    assert!(!s.rules.busy && s.status.error.contains("no proxy is running"), "{}", s.status.error);
    s.select(Some(demo::BLOCKED));
    s.rule_from_entry(demo::BLOCKED, Preset::BlockHost);
    assert!(s.rules.panel.as_ref().is_some_and(|panel| panel.kind == Kind::Block && panel.form.is_none()));
    // The ids stand without what the rules were: nobody can be asked.
    assert_eq!(rules_of(&page(&s, demo::BLOCKED, Tab::Overview)).unwrap()[0], ["block#0".to_string(), "touched this exchange".to_string(), String::new()]);
    // The changed versions are the session's own too.
    s.detail.view.response_changed = true;
    assert_eq!(page(&s, demo::REWRITTEN, Tab::Response).changed, Some(true));
    s.pump();
    assert!(s.rules.known.is_none());
}

/// A client that asks through the proxy on a connection of its own; what it got is read
/// when the thread is joined. For exchanges that are to be held.
pub(crate) fn through(proxy: SocketAddr, request: String) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut stream = std::net::TcpStream::connect(proxy).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        // The head, then as much body as it says; or whatever came before the end.
        let (mut got, mut byte) = (Vec::new(), [0u8]);
        while !got.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => got.push(byte[0]),
                _ => return String::from_utf8_lossy(&got).into_owned(),
            }
        }
        let head = String::from_utf8_lossy(&got).to_ascii_lowercase();
        let length = head.lines().find_map(|line| line.strip_prefix("content-length:").and_then(|n| n.trim().parse::<usize>().ok())).unwrap_or(0);
        let mut body = vec![0; length];
        let _ = stream.read_exact(&mut body);
        got.extend_from_slice(&body);
        String::from_utf8_lossy(&got).into_owned()
    })
}

/// An editor whose rule was changed from somewhere else while it was open: its Save is
/// refused once, said in the editor, which then stands on the rule as it now is; a second
/// Save puts what was typed over that. A Save that cannot be asked is said in the editor too.
#[test]
fn an_editor_whose_rule_changed_elsewhere_can_save_over_it_once_told() {
    let mut b = bench_with(three_blocks(), None);
    known(&mut b.s);
    b.s.open_rules(Kind::Block);
    b.s.edit_rule(0);
    let form = b.s.rules.form_mut().unwrap();
    form.m.host.replace_text("mine.example");
    form.typed(Slot::Host);
    let mut theirs = b.in_force();
    theirs["block"][0]["match"]["host"] = json!("theirs.example");
    assert_eq!(b.elsewhere(json!({"cmd": "rules", "op": "set", "rules": theirs}))["ok"], true);

    b.s.save_rule();
    settled(&mut b.s);
    let form = b.s.rules.form().expect("the editor stays open");
    assert!(form.error.contains("changed from somewhere else") && form.error.contains("Save again"), "{}", form.error);
    assert_eq!(form.m.host.text, "mine.example", "what was typed is kept");
    assert_eq!(b.in_force()["block"][0]["match"]["host"], "theirs.example", "nothing was set");
    b.s.save_rule();
    settled(&mut b.s);
    assert!(b.s.rules.form().is_none(), "a second Save was refused too: {:?}", b.s.rules.form().map(|form| form.error.clone()));
    let now = b.in_force();
    assert_eq!((now["block"][0]["match"]["host"].as_str(), now["block"].as_array().unwrap().len()), (Some("mine.example"), 3));

    // Another change is still with the proxy: Save says so where it was pressed.
    b.s.edit_rule(1);
    b.s.rules.busy = true;
    b.s.save_rule();
    let form = b.s.rules.form().unwrap();
    assert!(!form.saving && !form.error.is_empty(), "the editor said nothing");
    b.s.rules.busy = false;
    b.stop();
}
