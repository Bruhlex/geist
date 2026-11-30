//! The Devices panel against a proxy on loopback: its WireGuard endpoint bound to
//! 127.0.0.1 on a port the system picks, its state, certificate authority and session in a
//! temporary directory, and the window attached to it through a tap that keeps every
//! command the window sends. No device is real and nothing is sent anywhere. Nothing binds
//! an address others can reach: the requests for 0.0.0.0 are answered by the tap and never
//! reach the proxy.

use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use rune::TextEdit;
use serde_json::{Value, json};
use geist_core::wg::{Peers, WgConfig};
use geist_core::{Proxy, RunningProxy, control, wg};

use crate::compose::live_tests::{config, pump_until};
use crate::devices_ui::{Asked, Page, Profile, WgState, ago, remove_question};
use crate::devices_view::{module_size, qr_rects};
use crate::rules_tests::Tap;
use crate::window::{Origin, WgStatus, WinState};

/// The host the test proxy's profiles name: an address set aside for documentation.
const HOST: &str = "192.0.2.10";

struct Bench {
    tmp: tempfile::TempDir,
    runtime: tokio::runtime::Runtime,
    running: RunningProxy,
    tap: Tap,
    s: WinState,
}

impl Bench {
    /// A proxy, with WireGuard on (on loopback) or off, and the window attached to it
    /// through a tap that answers what `instead` answers itself.
    fn start(wireguard: bool, instead: fn(&Value) -> Option<Value>) -> Bench {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = config(tmp.path());
        if wireguard {
            cfg.wireguard = Some(WgConfig { listen: "127.0.0.1:0".parse().unwrap(), state: cfg.ca_dir.join("wireguard.json"), host: Some(HOST.into()) });
        }
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let running = runtime.block_on(Proxy::start(cfg)).unwrap();
        let tap = Tap::answering(&tmp.path().join("c.sock"), &tmp.path().join("tap.sock"), instead);
        let mut s = WinState::attached(&tap.path, || {}).unwrap();
        // What the window keeps of its own, in a directory of the test's: nothing of the
        // proxy's is there.
        let mine = tmp.path().join("window");
        std::fs::create_dir_all(&mine).unwrap();
        (s.layout_dir, s.compose.dir) = (Some(mine.clone()), Some(mine));
        Bench { tmp, runtime, running, tap, s }
    }

    /// Asks the proxy as the command line would, past the window.
    fn elsewhere(&self, command: Value) -> Value {
        control::request_json(&self.tmp.path().join("c.sock"), &command).unwrap()
    }

    /// The devices as the proxy lists them.
    fn devices(&self) -> Vec<String> {
        self.elsewhere(json!({"cmd": "wireguard", "op": "peers"}))["peers"].as_array().unwrap().iter().map(|peer| peer["name"].as_str().unwrap().to_string()).collect()
    }

    fn stop(self) {
        let Bench { runtime, running, s, tmp, .. } = self;
        drop(s);
        runtime.block_on(running.stop());
        drop(tmp);
    }
}

/// The panel, open, once the proxy has said how its WireGuard stands.
fn opened(s: &mut WinState) {
    s.open_devices();
    pump_until(s, "how WireGuard stands", |s| s.devices.state != WgState::Unknown && !s.devices.reading);
}

/// The devices the panel lists.
fn listed(s: &WinState) -> Vec<String> {
    match &s.devices.state {
        WgState::On(devices) => devices.list.iter().map(|device| device.name.clone()).collect(),
        _ => Vec::new(),
    }
}

/// Reads the devices again, as the panel does every few seconds, and waits for the answer.
fn read_again(s: &mut WinState) {
    s.read_devices();
    pump_until(s, "the devices read again", |s| !s.devices.reading);
}

/// Takes what the workers brought for a while, waiting for nothing in particular.
fn pump_for(s: &mut WinState, wait: Duration) {
    let until = Instant::now() + wait;
    while Instant::now() < until {
        s.pump();
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The page's profile, when the page of a code shows one.
fn shown_profile(s: &WinState) -> Option<String> {
    match &s.devices.page {
        Some(Page::Code { profile: Some(profile), .. }) => Some(profile.text().to_string()),
        _ => None,
    }
}

fn private_key(profile: &str) -> String {
    profile.lines().find_map(|line| line.strip_prefix("PrivateKey = ")).expect("no private key in the profile").to_string()
}

/// "Add device", the name typed, "Add".
fn add(s: &mut WinState, name: &str) {
    s.ask_add_device();
    *s.devices.name_edit() = TextEdit::new(name);
    s.confirm_add_device();
}

#[test]
fn adding_a_device_shows_its_profile_once_and_only_on_request() {
    let mut b = Bench::start(true, |_| None);
    opened(&mut b.s);
    assert_eq!(listed(&b.s), Vec::<String>::new());
    assert!(b.tap.sent("wireguard", "profile").is_empty(), "a profile was asked for before anybody wanted to see one");

    // Added: the device's page opens with its code, asked for once.
    add(&mut b.s, "iPhone");
    pump_until(&mut b.s, "the new device's code", |s| s.devices.holds_profile());
    let profile = shown_profile(&b.s).unwrap();
    assert!(matches!(&b.s.devices.page, Some(Page::Code { name, .. }) if name == "iPhone"));
    let port = b.running.wireguard().unwrap().monitor().addr().port();
    assert!(profile.starts_with("[Interface]\nPrivateKey = ") && profile.contains(&format!("\nEndpoint = {HOST}:{port}\n")), "{profile}");
    assert_eq!(b.tap.sent("wireguard", "add"), [json!({"cmd": "wireguard", "op": "add", "name": "iPhone"})]);
    assert_eq!(b.tap.sent("wireguard", "profile"), [json!({"cmd": "wireguard", "op": "profile", "name": "iPhone"})]);
    let key = private_key(&profile);

    // The panel reads the devices again and again while it is open: never the profile.
    let peers_before = b.tap.sent("wireguard", "peers").len();
    for _ in 0..3 {
        read_again(&mut b.s);
    }
    assert!(b.tap.sent("wireguard", "peers").len() >= peers_before + 3);
    assert_eq!(b.tap.sent("wireguard", "profile").len(), 1, "the profile was asked for again without anybody asking");
    assert_eq!(listed(&b.s), ["iPhone"]);
    // What the proxy says when it is not asked for the profile holds no key.
    for said in [b.elsewhere(json!({"cmd": "status"})), b.elsewhere(json!({"cmd": "wireguard", "op": "peers"}))] {
        assert!(!said.to_string().contains(&key), "{said}");
    }

    // Closed, the code is gone; shown again, it is asked for again.
    b.s.devices_back();
    assert!(!b.s.devices.holds_profile());
    assert!(matches!(b.s.devices.page, Some(Page::List)));
    pump_for(&mut b.s, Duration::from_millis(200));
    assert_eq!(b.tap.sent("wireguard", "profile").len(), 1);
    b.s.show_device_code("iPhone");
    pump_until(&mut b.s, "the code shown again", |s| s.devices.holds_profile());
    assert_eq!(b.tap.sent("wireguard", "profile").len(), 2);
    assert_eq!(shown_profile(&b.s).map(|again| private_key(&again)), Some(key));
    b.s.close_devices();
    assert!(!b.s.devices.holds_profile() && b.s.devices.page.is_none());
    b.stop();
}

/// After a whole round (added, shown, closed, the window quit) the profile is in no state
/// of the window and in no file but the proxy's own state file: not in `layout.json`, the
/// drafts, the session, the status line.
#[test]
fn the_profile_is_gone_when_its_page_closes_and_was_written_nowhere() {
    let mut b = Bench::start(true, |_| None);
    opened(&mut b.s);
    add(&mut b.s, "iPhone");
    pump_until(&mut b.s, "the new device's code", |s| s.devices.holds_profile());
    let key = private_key(&shown_profile(&b.s).unwrap());
    assert!(b.s.device_profile_text().is_some_and(|(name, text)| name == "iPhone" && text.contains(&key)));
    // What `Debug` makes of the page has no key in it.
    let Some(Page::Code { profile, .. }) = &b.s.devices.page else { unreachable!() };
    assert!(!format!("{profile:?}").contains(&key));

    // A profile that arrives for a page that has closed meanwhile is not kept.
    b.s.devices_back();
    b.s.show_device_code("iPhone");
    b.s.devices_back();
    let deadline = Instant::now() + Duration::from_secs(10);
    while b.tap.sent("wireguard", "profile").len() < 2 {
        assert!(Instant::now() < deadline, "the profile was never asked for again");
        b.s.pump();
        std::thread::sleep(Duration::from_millis(5));
    }
    pump_for(&mut b.s, Duration::from_millis(300));
    assert!(!b.s.devices.holds_profile() && b.s.device_profile_text().is_none());

    b.s.close_devices();
    for said in [&b.s.status.notice, &b.s.status.error, &b.s.devices.error] {
        assert!(!said.contains(&key), "{said}");
    }
    // Everything the window writes when it goes, written.
    b.s.toggle_column(crate::layout::Col::Client);
    let _ = b.s.quit(Duration::from_secs(4));
    assert!(b.tmp.path().join("window/layout.json").is_file(), "the layout was not written, so this proves nothing");

    // Every file of the test's directory: the proxy's state file holds the key, by design,
    // and nothing else does.
    let state = b.tmp.path().join("ca/wireguard.json");
    assert!(std::fs::read_to_string(&state).unwrap().contains(&key));
    let mut files = vec![b.tmp.path().to_path_buf()];
    let mut read = Vec::new();
    while let Some(path) = files.pop() {
        if path.is_dir() {
            files.extend(std::fs::read_dir(&path).unwrap().map(|entry| entry.unwrap().path()));
        } else if path.is_file() && path != state {
            let bytes = std::fs::read(&path).unwrap();
            assert!(!String::from_utf8_lossy(&bytes).contains(&key), "{} holds the device's private key", path.display());
            read.push(path.strip_prefix(b.tmp.path()).unwrap().to_string_lossy().into_owned());
        }
    }
    for looked_at in ["window/layout.json", "session/index.jsonl", "ca/ca.pem"] {
        assert!(read.iter().any(|path| path == looked_at), "{looked_at} was not among the files read: {read:?}");
    }
    b.stop();
}

#[test]
fn the_proxys_refusal_of_a_bad_name_is_shown_and_nothing_is_added() {
    let mut b = Bench::start(true, |_| None);
    opened(&mut b.s);
    let long = "x".repeat(33);
    for name in ["a/b", "", long.as_str()] {
        add(&mut b.s, name);
        pump_until(&mut b.s, "the proxy's answer", |s| matches!(&s.devices.page, Some(Page::Add { busy: false, error, .. }) if !error.is_empty()));
        let Some(Page::Add { error, .. }) = &b.s.devices.page else { unreachable!() };
        // In the proxy's own words.
        assert_eq!(error, &wg::check_peer_name(name).unwrap_err(), "{name:?}");
        assert_eq!(b.devices(), Vec::<String>::new());
    }
    assert!(b.tap.sent("wireguard", "profile").is_empty());

    // A name that is taken.
    add(&mut b.s, "iPhone");
    pump_until(&mut b.s, "the new device's code", |s| s.devices.holds_profile());
    b.s.devices_back();
    add(&mut b.s, "iPhone");
    pump_until(&mut b.s, "the proxy's answer", |s| matches!(&s.devices.page, Some(Page::Add { busy: false, error, .. }) if !error.is_empty()));
    let Some(Page::Add { error, .. }) = &b.s.devices.page else { unreachable!() };
    assert_eq!(error, "there is a device named \"iPhone\" already");
    assert_eq!(b.devices(), ["iPhone"]);
    assert_eq!(b.tap.sent("wireguard", "profile").len(), 1);
    b.stop();
}

#[test]
fn removing_a_device_asks_first() {
    let mut b = Bench::start(true, |_| None);
    b.elsewhere(json!({"cmd": "wireguard", "op": "add", "name": "iPhone"}));
    opened(&mut b.s);
    assert_eq!(listed(&b.s), ["iPhone"]);

    // "Remove" asks, and nothing is done until the answer is yes.
    b.s.ask_remove_device("iPhone");
    assert!(matches!(&b.s.devices.page, Some(Page::Remove { name, .. }) if name == "iPhone"));
    assert_eq!(remove_question("iPhone"), "Remove iPhone? It is cut off at once.");
    pump_for(&mut b.s, Duration::from_millis(200));
    assert!(b.tap.sent("wireguard", "remove").is_empty());
    assert_eq!(b.devices(), ["iPhone"]);
    // No.
    b.s.devices_back();
    assert!(matches!(b.s.devices.page, Some(Page::List)));
    pump_for(&mut b.s, Duration::from_millis(200));
    assert!(b.tap.sent("wireguard", "remove").is_empty());

    // Yes (pressed twice): removed, once, and the list says so.
    b.s.ask_remove_device("iPhone");
    b.s.confirm_remove_device();
    b.s.confirm_remove_device();
    pump_until(&mut b.s, "the device gone from the list", |s| matches!(s.devices.page, Some(Page::List)) && listed(s).is_empty() && !s.devices.reading);
    assert_eq!(b.tap.sent("wireguard", "remove"), [json!({"cmd": "wireguard", "op": "remove", "name": "iPhone"})]);
    assert_eq!(b.devices(), Vec::<String>::new());
    b.stop();
}

/// A change that lands while the panel's reading is under way: what that reading brings
/// may be from before the change, so it is not shown, and the devices are read again.
#[test]
fn a_reading_under_way_during_a_change_is_read_again() {
    let mut b = Bench::start(true, |_| None);
    opened(&mut b.s);
    b.s.devices.reading = true;
    b.elsewhere(json!({"cmd": "wireguard", "op": "add", "name": "iPhone"}));
    // What a change asks for when it is through.
    b.s.read_devices();
    let control = b.tap.path.clone();
    b.s.wireguard_answered(&control, Asked::Read, Ok(json!({"addr": "127.0.0.1:1", "peers": []})));
    assert!(b.s.devices.reading, "the stale reading was taken and nothing was read again");
    pump_until(&mut b.s, "the reading again", |s| !s.devices.reading);
    assert_eq!(listed(&b.s), ["iPhone"]);
    b.stop();
}

/// What the tap answers itself: a request to switch WireGuard on that would bind an
/// address others can reach never reaches the proxy.
fn not_to_the_network(asked: &Value) -> Option<Value> {
    let listen = asked["listen"].as_str()?.parse::<std::net::SocketAddr>().ok()?;
    (asked["cmd"] == "wireguard" && asked["op"] == "on" && !listen.ip().is_loopback())
        .then(|| json!({"ok": false, "error": "wireguard: (the test's tap) this would listen where others can reach it, and is not passed on"}))
}

#[test]
fn the_network_warning_is_confirmed_before_wireguard_is_switched_on() {
    let mut b = Bench::start(false, not_to_the_network);
    // The switch is offered for the window's own proxy, and only for that: this one is
    // reached through the tap, which a proxy of the window's own cannot be given.
    b.s.status.origin = Origin::Own;
    assert_eq!(b.s.devices.listen.to_string(), "0.0.0.0:51820", "the panel switches on where `run --wireguard` does");
    opened(&mut b.s);
    assert_eq!(b.s.devices.state, WgState::Off);

    // A host that would be another line of every profile is refused here.
    b.s.devices.host = TextEdit::new("a b");
    b.s.switch_wireguard_on();
    assert!(b.s.devices.error.contains("not a host name"), "{}", b.s.devices.error);
    assert!(matches!(b.s.devices.page, Some(Page::List)));
    b.s.devices.host = TextEdit::new(HOST);

    // "Switch on": the warning first, and nothing is asked.
    b.s.switch_wireguard_on();
    let Some(Page::Warn { text }) = &b.s.devices.page else { panic!("no warning") };
    assert_eq!(text, wg::network_warning("0.0.0.0:51820".parse().unwrap(), false).unwrap().strip_prefix("warning: ").unwrap());
    assert!(text.contains("open to the network"), "{text}");
    pump_for(&mut b.s, Duration::from_millis(200));
    assert!(b.tap.sent("wireguard", "on").is_empty(), "switched on before the warning was confirmed");
    // Cancelled, and asked again: the warning again.
    b.s.devices_back();
    b.s.switch_wireguard_on();
    assert!(matches!(b.s.devices.page, Some(Page::Warn { .. })));
    pump_for(&mut b.s, Duration::from_millis(200));
    assert!(b.tap.sent("wireguard", "on").is_empty());

    // Confirmed: asked, with the address and the host.
    b.s.confirm_wireguard_on();
    pump_until(&mut b.s, "the answer to on", |s| !s.devices.switching);
    assert_eq!(b.tap.sent("wireguard", "on"), [json!({"cmd": "wireguard", "op": "on", "listen": "0.0.0.0:51820", "host": HOST})]);
    assert!(b.s.devices.error.contains("is not passed on"), "the refusal is not shown: {:?}", b.s.devices.error);
    // Once in a run: the next time it is asked at once.
    b.s.switch_wireguard_on();
    assert!(matches!(b.s.devices.page, Some(Page::List)));
    pump_until(&mut b.s, "the second answer to on", |s| !s.devices.switching);
    assert_eq!(b.tap.sent("wireguard", "on").len(), 2);

    // On loopback there is nothing to warn of: it is switched on for real, and off.
    (b.s.devices.listen, b.s.devices.warned) = ("127.0.0.1:0".parse().unwrap(), false);
    b.s.switch_wireguard_on();
    assert!(matches!(b.s.devices.page, Some(Page::List)), "a warning for loopback");
    pump_until(&mut b.s, "WireGuard on", |s| matches!(s.devices.state, WgState::On(_)) && !s.devices.reading);
    let addr = b.running.wireguard().expect("the proxy's WireGuard is not on").monitor().addr();
    assert!(addr.ip().is_loopback());
    let WgState::On(devices) = &b.s.devices.state else { unreachable!() };
    assert_eq!((devices.addr.clone(), devices.endpoint.clone()), (addr.to_string(), Some(format!("{HOST}:{}", addr.port()))));
    assert_eq!(b.s.status.wireguard.as_ref().map(|wg| (wg.chip(), wg.line())), Some(("WireGuard · 0 devices".to_string(), format!("WireGuard :{}", addr.port()))));
    b.s.switch_wireguard_off();
    pump_until(&mut b.s, "WireGuard off", |s| s.devices.state == WgState::Off && !s.devices.switching && !s.devices.reading);
    assert!(b.running.wireguard().is_none());
    assert_eq!(b.s.status.wireguard, None);
    assert_eq!(b.elsewhere(json!({"cmd": "status"}))["wireguard"], Value::Null);
    b.stop();
}

#[test]
fn a_proxy_the_window_only_follows_is_not_switched_from_here() {
    let mut b = Bench::start(false, not_to_the_network);
    opened(&mut b.s);
    assert_eq!((b.s.status.origin, &b.s.devices.state), (Origin::Attached, &WgState::Off));
    assert!(!b.s.can_switch_wireguard());
    b.s.switch_wireguard_on();
    assert!(b.s.devices.error.contains("run --wireguard"), "{}", b.s.devices.error);
    assert!(matches!(b.s.devices.page, Some(Page::List)));
    pump_for(&mut b.s, Duration::from_millis(200));
    assert!(b.tap.sent("wireguard", "on").is_empty());
    b.stop();
}

#[test]
fn a_saved_code_is_a_png_only_the_user_can_read() {
    let mut b = Bench::start(true, |_| None);
    opened(&mut b.s);
    add(&mut b.s, "iPhone");
    pump_until(&mut b.s, "the new device's code", |s| s.devices.holds_profile());
    let out = b.tmp.path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    // A file that was there, open to everybody, is closed to them.
    let path = out.join(WinState::device_code_file_name("iPhone"));
    std::fs::write(&path, b"old").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    b.s.save_device_code(&path);
    let saved = std::fs::read(&path).unwrap();
    assert_eq!(&saved[..8], b"\x89PNG\r\n\x1a\n");
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(b.s.status.notice.contains("only you can read it"), "{}", b.s.status.notice);
    assert_eq!(WinState::device_code_file_name("Anna iPad 2.0"), "Anna-iPad-2-0-wireguard.png");

    // With the page closed there is nothing to save.
    b.s.devices_back();
    std::fs::remove_file(&path).unwrap();
    b.s.save_device_code(&path);
    assert!(!path.exists());
    b.stop();
}

/// The code as the panel draws it — whole points a module, the quiet zone, dark on a white
/// card on the window's dark ground — read by a decoder that is neither the panel's nor the
/// encoder's (`rqrr`), at the two scales a screen has.
#[test]
fn the_drawn_code_decodes_at_the_size_it_is_drawn() {
    let tmp = tempfile::tempdir().unwrap();
    // An invented device of a state made here: nobody's key.
    let peers = Peers::load(&tmp.path().join("wireguard.json")).unwrap();
    peers.add("iPhone").unwrap();
    for endpoint in ["192.168.1.20:51820".to_string(), format!("{}.example:51820", "a".repeat(60))] {
        let text = peers.profile("iPhone", &endpoint).unwrap();
        let profile = Profile::new(text.clone()).unwrap();
        let (side, dark) = profile.modules();
        let module = module_size(side);
        assert!(module.fract() == 0.0 && module >= 3.0 && side as f32 * module <= 264.0, "{side} modules of {module} points");
        let rects = qr_rects(side, dark, module);
        // Each dark module is in exactly one rectangle; no light one is in any.
        let covered: usize = rects.iter().map(|[_, _, w, _]| (*w / module) as usize).sum();
        assert_eq!(covered, dark.iter().filter(|dark| **dark).count());
        for scale in [1.0f32, 2.0] {
            let (card, margin) = ((side as f32 * module * scale) as usize, 24usize);
            let width = card + 2 * margin;
            // The window's ground, then the white card, then the modules.
            let mut pixels = vec![10u8; width * width];
            for y in 0..card {
                for x in 0..card {
                    pixels[(y + margin) * width + x + margin] = 255;
                }
            }
            for [x, y, w, h] in &rects {
                let (x0, y0, x1, y1) = ((x * scale) as usize, (y * scale) as usize, ((x + w) * scale) as usize, ((y + h) * scale) as usize);
                for py in y0..y1 {
                    for px in x0..x1 {
                        pixels[(py + margin) * width + px + margin] = 0;
                    }
                }
            }
            let mut image = rqrr::PreparedImage::prepare_from_greyscale(width, width, |x, y| pixels[y * width + x]);
            let grids = image.detect_grids();
            assert_eq!(grids.len(), 1, "at scale {scale}: the decoder found {} codes", grids.len());
            let (_, read) = grids[0].decode().unwrap_or_else(|e| panic!("at scale {scale}: found and not read: {e:?}"));
            assert_eq!(read, text, "at scale {scale}");
        }
    }
}

#[test]
fn the_toolbar_and_the_status_line_say_how_wireguard_stands() {
    let mut s = WinState::default();
    let peer = |name: &str| json!({"name": name, "address": "10.77.0.2", "last_handshake": null, "rx": 0, "tx": 0});
    s.apply_status(Some(&json!({"ok": true, "wireguard": {"addr": "0.0.0.0:51820", "peers": [peer("iPhone"), peer("Pixel 8")]}})));
    let wireguard = s.status.wireguard.clone().unwrap();
    assert_eq!((wireguard.chip(), wireguard.line()), ("WireGuard · 2 devices".to_string(), "WireGuard :51820".to_string()));
    assert_eq!(WgStatus { addr: "127.0.0.1:4500".into(), devices: 1 }.chip(), "WireGuard · 1 device");
    s.apply_status(Some(&json!({"ok": true, "wireguard": null})));
    assert_eq!(s.status.wireguard, None);

    // How long ago a device last shook hands.
    let now = crate::breakpoint_ui::epoch_ms("2026-11-30T10:20:00.000+01:00").unwrap();
    assert_eq!(ago(None, now), "never");
    assert_eq!(ago(Some("2026-11-30T10:18:00.000+01:00"), now), "2 min ago");
    assert_eq!(ago(Some("2026-11-30T09:19:59.000Z"), now), "just now");
    assert_eq!(ago(Some("2026-11-30T10:19:20.000+01:00"), now), "40 s ago");
    assert_eq!(ago(Some("2026-11-30T07:20:00.000+01:00"), now), "3 h ago");
    assert_eq!(ago(Some("yesterday"), now), "at an unknown time");
}

/// The code as the toolkit really painted it: a picture rendered with
/// `--scene proxy-device-qr --snap FILE --crop device-qr`, named in `GEIST_QR_PNG`,
/// read back by `rqrr`. Ignored unless asked for (`cargo test -- --ignored`): it needs a
/// picture that only a render makes. The scene's keys are made when it is rendered, so the
/// profile is checked for its shape, not its key.
#[test]
#[ignore = "reads a rendered picture named in GEIST_QR_PNG"]
fn the_rendered_code_of_the_scene_decodes() {
    use std::io::Read as _;
    let path = std::env::var_os("GEIST_QR_PNG").expect("GEIST_QR_PNG names no picture");
    let png = std::fs::read(path).unwrap();
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
    // The chunks: the header, and the compressed rows.
    let (mut at, mut header, mut packed) = (8, Vec::new(), Vec::new());
    while at < png.len() {
        let len = u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
        let (kind, data) = (&png[at + 4..at + 8], &png[at + 8..at + 8 + len]);
        match kind {
            b"IHDR" => header = data.to_vec(),
            b"IDAT" => packed.extend_from_slice(data),
            _ => {}
        }
        at += 12 + len;
    }
    let (width, height) = (u32::from_be_bytes(header[..4].try_into().unwrap()) as usize, u32::from_be_bytes(header[4..8].try_into().unwrap()) as usize);
    // Eight bits a channel, RGB or RGBA, not interlaced: what the toolkit writes.
    let channels = match (header[8], header[9], header[12]) {
        (8, 2, 0) => 3,
        (8, 6, 0) => 4,
        other => panic!("a PNG this reader does not take: {other:?}"),
    };
    let mut rows = Vec::new();
    flate2::read::ZlibDecoder::new(&packed[..]).read_to_end(&mut rows).unwrap();
    let stride = width * channels;
    let mut pixels = vec![0u8; stride * height];
    for y in 0..height {
        let (filter, line) = (rows[y * (stride + 1)], &rows[y * (stride + 1) + 1..(y + 1) * (stride + 1)]);
        for x in 0..stride {
            let left = if x >= channels { pixels[y * stride + x - channels] } else { 0 };
            let up = if y > 0 { pixels[(y - 1) * stride + x] } else { 0 };
            let corner = if x >= channels && y > 0 { pixels[(y - 1) * stride + x - channels] } else { 0 };
            let guess = match filter {
                0 => 0,
                1 => left,
                2 => up,
                3 => ((u16::from(left) + u16::from(up)) / 2) as u8,
                4 => {
                    let p = i16::from(left) + i16::from(up) - i16::from(corner);
                    let (a, b, c) = ((p - i16::from(left)).abs(), (p - i16::from(up)).abs(), (p - i16::from(corner)).abs());
                    if a <= b && a <= c { left } else if b <= c { up } else { corner }
                }
                other => panic!("filter {other}"),
            };
            pixels[y * stride + x] = line[x].wrapping_add(guess);
        }
    }
    let luma = |x: usize, y: usize| {
        let at = y * stride + x * channels;
        ((u32::from(pixels[at]) * 299 + u32::from(pixels[at + 1]) * 587 + u32::from(pixels[at + 2]) * 114) / 1000) as u8
    };
    // As the camera sees it: the card on the window's dark ground.
    let margin = 24;
    let (w, h) = (width + 2 * margin, height + 2 * margin);
    let mut image = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| {
        if (margin..margin + width).contains(&x) && (margin..margin + height).contains(&y) { luma(x - margin, y - margin) } else { 10 }
    });
    let grids = image.detect_grids();
    assert_eq!(grids.len(), 1, "the decoder found {} codes in the picture", grids.len());
    let (_, read) = grids[0].decode().expect("the code was found and could not be read");
    assert!(read.starts_with("[Interface]\nPrivateKey = ") && read.contains("\nEndpoint = 192.168.1.20:51820\n") && read.contains("AllowedIPs = 0.0.0.0/0"), "{read}");
    println!("decoded {} bytes from {width}x{height} pixels", read.len());
}
