//! A canned session, so the window can be looked at without a proxy and without traffic:
//! `cargo run -p geist-window -- --scene proxy-sequence --snap out.png`.
//!
//! The session is written by the core itself into a temporary directory, so its files are
//! what a real one has. Everything in it is invented: the hosts are `example.*` names, the
//! programs and their numbers are made up, and no cookie or credential is anybody's.

use std::collections::HashMap;
use std::io::{self, Write as _};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

use rune::TextEdit;
use serde_json::{Value, json};
use geist_core::http1::Header;
use geist_core::marks;
use geist_core::render;
use geist_core::session::{ExchangeMeta, Outcome, Session, TunnelRecord};
use geist_core::upstream::UpstreamConfig;
use geist_core::{Config, Control, Limits, LocalTargets, Probe, Proxy};

use crate::compose::draft::{Body, Draft, Identity};
use crate::compose::store::{Folder, Sent};
use crate::compose::{Answer, AnswerState, DirectAnswer, List, Popup, Section, Target, curl, now};
use crate::devices_ui::{Device, Devices, Page, Profile, WgState};
use crate::find::Place;
use crate::layout::{Col, Split};
use crate::breakpoint_ui::HeldItem;
use crate::menu::{Certificate, Extension};
use crate::rules_ui::{Kind, Preset};
use crate::model::View;
use crate::viewers::Viewer;
use crate::window::{AutoSaveStatus, BridgeStatus, MirrorStatus, Origin, RepeatDialog, Screen, Status, Tab, WgStatus, WinState};

pub const SCENES: &[(&str, fn(&mut WinState))] = &[
    // The window's own proxy has just started and nothing has gone through it yet.
    ("proxy-empty", |s| {
        s.status = Status { origin: Origin::Own, address: "127.0.0.1:9999".into(), ..Status::default() };
    }),
    ("proxy-sequence", |s| {
        fill(s);
        s.select(Some(4));
    }),
    ("proxy-structure", |s| {
        fill(s);
        s.view = View::Structure;
        s.model.toggle("host:Google Chrome (pid 4211)/cdn.example.net");
        s.model.toggle("client:192.168.1.23");
        s.select(Some(7));
        s.tab = Tab::Response;
    }),
    ("proxy-filtered", |s| {
        fill(s);
        s.filter = TextEdit::new("is:error -host:captcha");
    }),
    ("proxy-marks", |s| {
        fill(s);
        marked(s);
        s.select(Some(3));
    }),
    // Every column the list has, beside the path: the titles over their cells.
    ("proxy-columns", |s| {
        fill(s);
        all_columns(s);
        s.layout.list_w = Split { size: 960.0, of: 1360.0 };
        s.select(Some(4));
    }),
    ("proxy-columns-structure", |s| {
        fill(s);
        all_columns(s);
        s.layout.list_w = Split { size: 960.0, of: 1360.0 };
        s.view = View::Structure;
        s.select(Some(7));
    }),
    // A narrow list: what has no room is left out, the least needed first.
    ("proxy-columns-narrow", |s| {
        fill(s);
        all_columns(s);
        s.layout.list_w = Split { size: 420.0, of: 1360.0 };
        s.select(Some(4));
    }),
    // The proxy the window was attached to has gone; what it recorded is still there.
    ("proxy-stopped", |s| {
        fill(s);
        s.status.origin = Origin::Attached;
        s.model.set_stopped();
        s.select(Some(15));
    }),
    // A run that keeps ten sessions and 20 GB of them, and copies its session to a share:
    // both said in the status line.
    ("proxy-auto-save", |s| {
        fill(s);
        s.select(Some(4));
        s.status.auto_save = Some(AutoSaveStatus {
            dir: "/Users/you/Library/Caches/geist/sessions".into(),
            keep: Some(10),
            max_bytes: Some(20_000_000_000),
            removed: 3,
            removed_bytes: 1_840_000_000,
            error: None,
        });
        s.status.mirror = Some(MirrorStatus { to: "/Volumes/team-share/2026-12-01T09-41-07-4211".into(), ok: true, error: None });
    }),
    // The share went away: the mirror says so, and recording goes on.
    ("proxy-mirror-failing", |s| {
        fill(s);
        s.select(Some(4));
        s.status.mirror = Some(MirrorStatus {
            to: "/Volumes/team-share/2026-12-01T09-41-07-4211".into(),
            ok: false,
            error: Some("/Volumes/team-share/2026-12-01T09-41-07-4211: No such file or directory (os error 2)".into()),
        });
    }),
    // An exchange whose site was offered a client certificate (`--client-cert`): its
    // Overview says which, among its notes, as the proxy writes it.
    ("proxy-client-cert", |s| {
        fill(s);
        let path = s.model.dir().join(format!("raw/{CART:06}.json"));
        if let Ok(mut raw) = std::fs::read(&path).map_err(|e| e.to_string()).and_then(|bytes| serde_json::from_slice::<Value>(&bytes).map_err(|e| e.to_string())) {
            if let Some(notes) = raw["notes"].as_array_mut() {
                notes.push(json!(
                    "client certificate CN=shop-tester (/Users/you/certs/shop-client.pem), for hosts matching *.example.com (--client-cert), was offered on this request's TLS connection to shop.example.com: the site gets it when it asks for one"
                ));
            }
            let _ = std::fs::write(&path, serde_json::to_vec_pretty(&raw).unwrap_or_default());
        }
        s.select(Some(CART));
        s.tab = Tab::Overview;
    }),
    // The tabs of the detail pane, each on the exchange that has most to show there.
    ("proxy-overview", |s| show(s, CART, Tab::Overview)),
    ("proxy-request-headers", |s| show(s, LISTINGS, Tab::Request)),
    ("proxy-request-json", |s| {
        show(s, CART, Tab::Request);
        s.detail.view.request = Viewer::Json;
    }),
    // Sent gzipped, shown decoded and indented.
    ("proxy-response-json", |s| {
        show(s, LISTINGS, Tab::Response);
        s.detail.view.response = Viewer::Json;
    }),
    ("proxy-response-hex", |s| {
        show(s, FONT, Tab::Response);
        s.detail.view.response = Viewer::Hex;
    }),
    ("proxy-image", |s| {
        show(s, HERO, Tab::Response);
        s.detail.view.response = Viewer::Image;
    }),
    ("proxy-cookies", |s| show(s, CART, Tab::Cookies)),
    ("proxy-tls", |s| show(s, CART, Tab::Tls)),
    ("proxy-http2", |s| show(s, CART, Tab::Http2)),
    ("proxy-websocket", |s| {
        show(s, SOCKET, Tab::WebSocket);
        s.detail.view.message = Some(2);
    }),
    ("proxy-timing", |s| show(s, CART, Tab::Timing)),
    // The Compose tab. Nothing open yet: what it is for and how to begin.
    ("proxy-compose-empty", |s| {
        fill(s);
        s.screen = Screen::Compose;
    }),
    // A recorded request, opened to be changed: its query as rows.
    ("proxy-compose-draft", |s| compose(s, LISTINGS, Section::Params)),
    ("proxy-compose-headers", |s| {
        compose(s, LISTINGS, Section::Headers);
        if let Some(open) = s.compose.current_mut() {
            // The cookie is left out of this sending.
            open.toggle_row(List::Headers, 3);
        }
    }),
    ("proxy-compose-body-json", |s| {
        compose(s, CART, Section::Body);
        if let Some(open) = s.compose.current_mut() {
            let _ = open.format_json();
        }
    }),
    // Sent, and answered: the same viewers as the list's detail pane.
    ("proxy-compose-answer", |s| {
        compose(s, CART, Section::Body);
        answered(s, CART, None);
    }),
    ("proxy-compose-saved", |s| {
        compose(s, CART, Section::Headers);
        saved(s);
        answered(s, CART, None);
    }),
    ("proxy-compose-identity", |s| {
        compose(s, CART, Section::Identity);
        if let Some(open) = s.compose.current_mut() {
            open.set_identity(Identity::MirrorOf(3));
        }
        answered(s, CART, None);
    }),
    // What the proxy refused, in its words.
    ("proxy-compose-refused", |s| {
        compose(s, CART, Section::Identity);
        if let Some(open) = s.compose.current_mut() {
            open.set_identity(Identity::Profile("netscape_4".into()));
            open.answer = Some(Answer {
                state: AnswerState::Refused("unknown profile \"netscape_4\"; valid names include chrome_149, firefox_151 (and more)".into()),
                session: Default::default(),
                said: None,
            });
        }
    }),
    // A cURL command was pasted into the empty URL field: offered, not taken.
    ("proxy-compose-curl-offer", |s| {
        fill(s);
        s.screen = Screen::Compose;
        s.compose.new_draft();
        s.compose.offer_curl("curl 'https://shop.example.com/api/cart' -H 'content-type: application/json' --data-raw '{\"listing_id\":\"l1\"}'");
    }),
    ("proxy-compose-form", |s| {
        fill(s);
        s.screen = Screen::Compose;
        let made = curl::parse("curl https://shop.example.com/login -d 'user=demo&remember=1&next=%2Faccount'");
        if let Ok(draft) = made {
            let open = s.compose.open_draft(draft);
            open.set_body_kind(crate::compose::BodyKind::Form);
            open.section = Section::Body;
        }
    }),
    ("proxy-compose-menus", |s| {
        compose(s, CART, Section::Headers);
        saved(s);
        s.compose.popup = Some(Popup::Item(Target::Saved(101), None));
    }),
    ("proxy-compose-method", |s| {
        compose(s, CART, Section::Params);
        s.compose.popup = Some(Popup::Method);
    }),
    // The menu of the list's rows, on two selected exchanges.
    ("proxy-traffic-repeat-menu", |s| {
        fill(s);
        s.select(Some(CART));
        s.toggle_selected(LISTINGS);
        s.context = Some(rune::PointerPress { x: 330.0, y: 176.0 });
    }),
    ("proxy-repeat-dialog", |s| {
        fill(s);
        s.select(Some(CART));
        s.repeat_dialog = Some(RepeatDialog::of(vec![CART]));
    }),
    // Find, open under the list: the whole session searched, and a hit in a body opened.
    ("proxy-find", |s| {
        fill(s);
        find(s, "listing");
        let hit = s.find.as_ref().and_then(|find| find.hits.iter().position(|hit| hit.seq == LISTINGS && hit.place == Place::ResponseBody));
        s.open_hit(hit.unwrap_or(0));
    }),
    // The menu of the list's rows on three selected exchanges, two of them marked.
    ("proxy-context-menu", |s| {
        fill(s);
        marked(s);
        s.select_many(&[CART, LISTINGS, 7]);
        s.context = Some(rune::PointerPress { x: 300.0, y: 206.0 });
    }),
    // The same, asked for in the window's last corner: it opens where there is room.
    ("proxy-context-menu-edge", |s| {
        fill(s);
        s.select(Some(15));
        s.context = Some(rune::PointerPress { x: 1340.0, y: 780.0 });
    }),
    // The toolbar's menu, for the window's own proxy: one that runs here, on a loopback
    // port the system picked, with everything it writes in the scene's own directory.
    ("proxy-menu", |s| {
        own(s);
        s.menu = true;
    }),
    // Menu, "Listeners…": every port of a proxy that has them all, two reverse proxies (one
    // open to the network, the client's Host kept) and a port forward among them.
    ("proxy-listeners", |s| {
        fill(s);
        s.select(Some(CART));
        s.status.socks = Some("127.0.0.1:8889".into());
        s.status.api = Some("http://127.0.0.1:7777".into());
        s.status.bridge = Some(BridgeStatus { addr: "127.0.0.1:7778".into(), connected: true, browser: Some("Chrome 149".into()) });
        s.status.wireguard = Some(WgStatus { addr: "0.0.0.0:51820".into(), devices: 2 });
        s.status.h3 = Some("127.0.0.1:9999".into());
        s.status.reverse = vec![
            ("127.0.0.1:8443".into(), "https://api.shop.example.com".into(), false),
            ("0.0.0.0:8080".into(), "http://localhost:3000".into(), true),
        ];
        s.status.forward = vec![("127.0.0.1:5433".into(), "db.internal.example:5432".into())];
        s.listeners = true;
    }),
    ("proxy-certificate", |s| {
        fill(s);
        s.select(Some(CART));
        // As the real window says it; the directory is not looked into from a scene.
        let mut panel = Certificate::of(None);
        (panel.path, panel.exists) = (Some("/Users/you/Library/Application Support/geist/ca.pem".into()), true);
        s.certificate = Some(panel);
    }),
    // "Chrome extension…" with an extension connected. The paths are said, not looked into.
    ("proxy-extension-panel", |s| {
        fill(s);
        s.select(Some(CART));
        chrome(s);
        s.extension = Some(Extension {
            folder: Some("/Users/you/geist/extension".into()),
            config_dir: Some("/Users/you/Library/Application Support/geist".into()),
        });
    }),
    // The same before anything is connected: what the person does first.
    ("proxy-extension-panel-waiting", |s| {
        fill(s);
        s.status.bridge = Some(BridgeStatus { addr: "127.0.0.1:7778".into(), connected: false, browser: None });
        s.extension = Some(Extension { folder: Some("/Users/you/geist/extension".into()), config_dir: Some("/Users/you/Library/Application Support/geist".into()) });
    }),
    // Identity with Chrome chosen: what Chrome will not send as written, before sending.
    ("proxy-compose-chrome-identity", |s| {
        compose(s, CART, Section::Identity);
        chrome(s);
        if let Some(open) = s.compose.current_mut() {
            open.set_identity(Identity::Chrome);
        }
    }),
    // The same with no extension connected: the way is there and cannot be chosen.
    ("proxy-compose-chrome-unavailable", |s| {
        compose(s, CART, Section::Identity);
        s.status.bridge = Some(BridgeStatus { addr: "127.0.0.1:7778".into(), connected: false, browser: None });
    }),
    // Headers after "Use Chrome's cookies".
    ("proxy-compose-chrome-cookies", |s| {
        compose(s, CART, Section::Headers);
        chrome(s);
        if let Some(open) = s.compose.current_mut() {
            open.draft.set_cookie_header("session=demo-0000; cart=c-18f2; theme=dark; _chips=p-77");
            open.refresh();
        }
        s.compose.notice = "Cookie holds the 4 cookies Chrome would send to this URL. Left out: admin (its path /admin does not match /api/cart), embedded (it is partitioned for https://news.example).".into();
    }),
    // An answer Chrome got while it was not going through the proxy.
    ("proxy-compose-chrome-direct", |s| {
        compose(s, CART, Section::Headers);
        chrome(s);
        let session = s.model.dir().to_path_buf();
        if let Some(open) = s.compose.current_mut() {
            open.set_identity(Identity::Chrome);
            let direct = DirectAnswer {
                status: 200,
                status_text: "OK".into(),
                url: "https://shop.example.com/api/cart".into(),
                headers: vec![("cache-control".into(), "no-store".into()), ("content-type".into(), "application/json".into()), ("x-request-id".into(), "demo-7f3a".into())],
                body: br#"{"cart_id":"c-18f2","items":[{"listing_id":"l1","quantity":2}],"total":"184.00"}"#.to_vec(),
                truncated: false,
            };
            open.answer = Some(Answer {
                state: AnswerState::Direct(Box::new(direct)),
                session,
                said: Some("Sent by Chrome, through the extension: the head is Chrome's own but for what the draft could set. Not sent as written: cookie (Chrome sends the cookies it holds for the URL).".into()),
            });
        }
    }),
    // The rules bar under the list, with every list in use; rows the rules touched and
    // rows a breakpoint holds; and Overview naming the rules of the selected exchange.
    ("proxy-rules-bar", |s| {
        ruled_live(s);
        s.select(Some(REWRITTEN));
    }),
    // Only what a rule touched, by the filter; a blocked request selected.
    ("proxy-ruled-rows", |s| {
        ruled_live(s);
        s.filter = TextEdit::new("is:ruled");
        s.select(Some(BLOCKED));
    }),
    ("proxy-block-list", |s| {
        ruled_live(s);
        s.select(Some(BLOCKED));
        s.open_rules(Kind::Block);
    }),
    ("proxy-rewrite-editor", |s| {
        ruled_live(s);
        s.open_rules(Kind::Rewrite);
        s.edit_rule(0);
    }),
    ("proxy-map-local-editor", |s| {
        ruled_live(s);
        s.open_rules(Kind::MapLocal);
        s.edit_rule(0);
    }),
    // A row's menu makes a rule from its exchange: the editor opens filled in.
    ("proxy-breakpoint-editor", |s| {
        ruled_live(s);
        s.select(Some(CART));
        s.rule_from_entry(CART, Preset::Breakpoint);
    }),
    // The rules bar's throttle: its menu of Chrome DevTools' presets, Slow 4G on.
    ("proxy-throttle-menu", |s| {
        ruled_live(s);
        s.select(Some(CART));
        s.open_throttle_menu();
    }),
    // "Custom…": numbers of one's own, for one host, its connections together.
    ("proxy-throttle-editor", |s| {
        ruled_live(s);
        s.select(Some(CART));
        s.edit_throttle();
        if let Some(form) = s.rules.throttle_form.as_mut() {
            form.down.replace_text("1600");
            form.up.replace_text("750");
            form.latency.replace_text("150");
            form.only.replace_text("shop.example.com  *.cdn.example.net");
            form.per_host = true;
        }
    }),
    // Menu, "DNS…": the names the proxy resolves itself.
    ("proxy-dns", |s| {
        ruled_live(s);
        s.select(Some(CART));
        s.open_dns();
    }),
    // A DNS rule being added.
    ("proxy-dns-editor", |s| {
        ruled_live(s);
        s.open_dns();
        s.add_rule();
        s.rules.edit(crate::rules_ui::Slot::DnsHost).replace_text("*.shop.example.com");
        s.rules.edit(crate::rules_ui::Slot::To).replace_text("192.168.1.20");
    }),
    // Menu, "Export HAR…", with three exchanges selected and a filter typed.
    ("proxy-export-har", |s| {
        fill(s);
        s.select_many(&[CART, LISTINGS, 7]);
        s.filter = TextEdit::new("host:shop");
        s.ask_export_har();
    }),
    // Menu, "Open HAR…": the canned session written out as HAR and read back in, shown as
    // a session of its own, read-only; an exchange of it open on Overview.
    ("proxy-open-har", |s| {
        fill_from(s, canned_from_har);
        s.status.origin = Origin::Session;
        s.status.address.clear();
        s.status.api = None;
        s.status.notice = "14 exchanges from canned.har, read into a session of their own: read-only.".into();
        s.select(Some(CART));
        s.tab = Tab::Overview;
    }),
    // A request held before it leaves: its head and body, to be changed and let go.
    ("proxy-breakpoint", |s| {
        ruled_live(s);
        s.select(Some(HELD_REQUEST));
    }),
    // A response held before it is delivered, its body shown decoded.
    ("proxy-breakpoint-response", |s| {
        ruled_live(s);
        s.select(Some(HELD_RESPONSE));
    }),
    // What the client got in place of what the site sent.
    ("proxy-original-changed", |s| {
        ruled_live(s);
        s.select(Some(REWRITTEN));
        s.tab = Tab::Response;
        s.detail.view.response = Viewer::Json;
        s.detail.view.response_changed = true;
    }),
    // The same exchange's request, as the client sent it: the switch, on Original.
    ("proxy-original-request", |s| {
        ruled_live(s);
        s.select(Some(REWRITTEN));
        s.tab = Tab::Request;
    }),
    // Menu, Devices…: WireGuard on for the window's own proxy, three devices, one of which
    // never shook hands; the UDP the phone sent past the proxy, under it.
    ("proxy-devices", |s| devices_live(s)),
    // Off: where devices would reach this Mac, to be changed before it is switched on.
    ("proxy-devices-off", |s| {
        own(s);
        s.devices.host = TextEdit::new("192.168.1.20");
        s.open_devices();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while s.devices.state == WgState::Unknown && std::time::Instant::now() < deadline {
            s.pump();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }),
    // What switching it on opens to the network, said first.
    ("proxy-devices-warning", |s| {
        own(s);
        s.devices.host = TextEdit::new("192.168.1.20");
        s.devices.state = WgState::Off;
        s.devices.page = Some(Page::List);
        s.switch_wireguard_on();
    }),
    // A device's code: a real code of an invented profile, made here from keys made here.
    ("proxy-device-qr", |s| {
        devices_live(s);
        let made = s.scene.as_ref().ok_or_else(|| "no scene directory".to_string()).and_then(|tmp| {
            let peers = geist_core::wg::Peers::load(&tmp.path().join("invented").join("wireguard.json")).map_err(|e| e.to_string())?;
            peers.add("iPhone").map_err(|e| e.to_string())?;
            Profile::new(peers.profile("iPhone", "192.168.1.20:51820").ok_or("no profile")?)
        });
        match made {
            Ok(profile) => s.devices.page = Some(Page::Code { name: "iPhone".into(), profile: Some(profile), error: String::new() }),
            Err(why) => s.status.error = why,
        }
    }),
    // "Add device", with a name the proxy refuses, in its words.
    ("proxy-device-add", |s| {
        devices_live(s);
        let name = "Anna's iPad";
        s.devices.page = Some(Page::Add { name: TextEdit::new(name), error: geist_core::wg::check_peer_name(name).err().unwrap_or_default(), busy: false });
    }),
    ("proxy-device-remove", |s| {
        devices_live(s);
        s.devices.page = Some(Page::Remove { name: "Pixel 8".into(), error: String::new(), busy: false });
    }),
    // The structure view of a run with devices: each a client named after it, with its
    // mark; the phone's exchange open, its Overview saying how its client came.
    ("proxy-structure-peer", |s| {
        fill_from(s, canned_with_devices);
        s.view = View::Structure;
        s.model.toggle("host:Google Chrome (pid 4211)/shop.example.com");
        s.status.wireguard = Some(WgStatus { addr: "0.0.0.0:51820".into(), devices: 2 });
        s.select(Some(12));
        s.tab = Tab::Overview;
    }),
    // HTTP/3 from a browser on this machine, read at the `--h3` listener: `h3` in the list
    // and among the facts, and the Overview saying how the request went on to the site.
    ("proxy-h3-exchange", |s| {
        fill_from(s, canned_with_h3);
        s.select(Some(H3_MANIFEST));
        s.tab = Tab::Overview;
    }),
    // The same exchange's connection: its QUIC Initial, the `q` JA4, the transport
    // parameters by name.
    ("proxy-quic-tls", |s| {
        fill_from(s, canned_with_h3);
        s.select(Some(H3_MANIFEST));
        s.tab = Tab::Tls;
    }),
    // The tab that is "HTTP/2" for HTTP/2: the QUIC packets of the connection.
    ("proxy-h3-tab", |s| {
        fill_from(s, canned_with_h3);
        s.select(Some(H3_MANIFEST));
        s.tab = Tab::Http2;
    }),
    // The structure view with the launched browser's node: its QUIC at the `--h3` listener
    // filed under it, whichever of its processes it was.
    ("proxy-structure-browser", |s| {
        fill_from(s, canned_with_h3);
        s.view = View::Structure;
        s.model.toggle("host:Google Chrome (pid 4211)/shop.example.com");
        s.model.toggle("client:192.168.1.23");
        s.select(Some(H3_MANIFEST));
        s.tab = Tab::Overview;
    }),
    // Menu, "Open a browser through the proxy…", before a launch: as the scene's own proxy
    // answers it, with the browser and hosts as a person would have them.
    ("proxy-browser-sheet", |s| browser_sheet(s, false)),
    // The same while the browser it launched runs: said, with the way to quit it.
    ("proxy-browser-running", |s| browser_sheet(s, true)),
    // A session that is only read: the marks are its own, the rules are nobody's.
    ("proxy-rules-read-only", |s| {
        let made = tempfile::tempdir().and_then(|tmp| {
            let dir = tmp.path().join("session");
            ruled(&dir)?;
            Ok((WinState::of_session(&dir)?, tmp))
        });
        if let Ok((shown, tmp)) = made {
            *s = shown;
            (s.detail.patient, s.scene) = (true, Some(tmp));
            s.select(Some(BLOCKED));
            s.open_rules(Kind::Block);
        }
    }),
];

/// The exchanges of the canned session that rules touched ([`ruled`]), by their numbers.
pub const RULED: [u64; 5] = [2, REWRITTEN, BLOCKED, 9, 12];
pub const REWRITTEN: u64 = LISTINGS;
pub const BLOCKED: u64 = 7;
/// The two exchanges that are held: one at its response, one at its request.
pub const HELD_RESPONSE: u64 = 15;
pub const HELD_REQUEST: u64 = 16;

/// The rules the scenes' proxy has: invented, like the session they are shown beside.
fn demo_rules() -> Value {
    json!({"version": 1,
        "block": [
            {"match": {"host": "shop.example.com", "path": "/event/*/checkout"}},
            {"match": {"host": "*.ads.example"}, "action": "drop"},
            {"on": false, "match": {"host": "telemetry.example.net", "method": "POST"}}],
        "map_local": [{"match": {"scheme": "https", "host": "shop.example.com", "path": "/assets/app.*.js"}, "path": "/Users/you/site/dist/app.js", "content_type": "text/javascript"}],
        "map_remote": [{"match": {"host": "api.example.org", "path": "/v1/*"}, "to": "http://127.0.0.1:3000/v1"}],
        "rewrite": [{"match": {"host": "shop.example.com", "path": "/api/event/*/listings"}, "steps": [
            {"where": "request", "what": "header", "op": "set", "name": "X-Debug", "value": "1"},
            {"where": "request", "what": "query", "op": "set", "name": "quantity", "value": "4"},
            {"where": "response", "what": "body", "op": "replace", "find": "\"price\":\\d+", "regex": true, "value": "\"price\":1"},
            {"where": "response", "what": "header", "op": "remove", "name": "vary"}]}],
        "breakpoints": [{"match": {"host": "shop.example.com", "path": "/api/checkout/*"}, "request": true, "response": true}],
        "no_caching": {"on": true, "match": [{"host": "m.example.com"}]},
        "throttle": {"on": true, "preset": "slow-4g", "down_kbps": 1600, "up_kbps": 750, "latency_ms": 150, "match": [{"host": "shop.example.com"}]},
        "dns": [
            {"host": "api.example.org", "to": "127.0.0.1"},
            {"host": "staging.example.com", "to": "shop.example.com"},
            {"on": false, "host": "*.cdn.example.net", "to": "10.0.0.5"}]})
}

/// The body the held request carries.
const PAYING: &str = r#"{"cart_id":"c-18f2","method":"card","amount":"184.00","currency":"EUR"}"#;

/// What the scenes' proxy "holds": as `breakpoints list` words it.
fn demo_held() -> Vec<HeldItem> {
    let status = br#"{"state":"pending","cart_id":"c-18f2","expires_in":412,"steps":["address","payment","review"]}"#;
    [
        json!({"id": 2, "seq": HELD_RESPONSE, "phase": "response", "since": stamp(21_340), "rule": "breakpoints#0", "timeout_ms": 300_000,
            "method": "GET", "url": "https://shop.example.com/api/checkout/status",
            "head": {"status": 200, "headers": [["content-type", "application/json"], ["content-encoding", "gzip"], ["cache-control", "private, max-age=30"], ["set-cookie", "checkout=demo-2222; Path=/api/checkout; Secure; HttpOnly"], ["x-request-id", "demo-41c7"]]},
            "body_b64": BASE64.encode(status), "body_too_large": false, "body_decoded_from": "gzip"}),
        json!({"id": 3, "seq": HELD_REQUEST, "phase": "request", "since": stamp(23_400), "rule": "breakpoints#0", "timeout_ms": 300_000,
            "method": "POST", "url": "https://shop.example.com/api/checkout/pay",
            "head": {"method": "POST", "url": "https://shop.example.com/api/checkout/pay", "headers": [["Host", "shop.example.com"], ["User-Agent", "curl/8.7.1"], ["Accept", "*/*"], ["Cookie", "session=demo-0000; cart=c-18f2"], ["Content-Type", "application/json"], ["Content-Length", PAYING.len().to_string()]]},
            "body_b64": BASE64.encode(PAYING), "body_too_large": false, "body_decoded_from": null}),
    ]
    .iter()
    .filter_map(HeldItem::from_json)
    .collect()
}

/// The canned session with what the rules did to it ([`ruled`]), beside a proxy of the
/// scene's own that has the rules of [`demo_rules`]: on loopback, on a port the system
/// picks, with its rule file, its certificate authority and its session in a temporary
/// directory. Nothing is sent through it. The rules shown are what that proxy answers;
/// what is held is said to the window as the proxy would list it.
fn ruled_live(s: &mut WinState) {
    let made = tempfile::tempdir().and_then(|tmp| {
        let dir = tmp.path().join("session");
        ruled(&dir)?;
        std::fs::write(tmp.path().join("rules.json"), demo_rules().to_string())?;
        let cfg = Config {
            listen: "127.0.0.1:0".parse().map_err(io::Error::other)?,
            socks: None,
            ca_dir: tmp.path().join("config"),
            session_dir: tmp.path().join("own"),
            upstream: UpstreamConfig::default(),
            passthrough: Vec::new(),
            focus: Vec::new(),
            probe: Probe::Off,
            control: Control::At(tmp.path().join("control.sock")),
            limits: Limits::default(),
            local_targets: LocalTargets::default(),
            api: None,
            bridge: None,
            rules: Some(tmp.path().join("rules.json")),
            breakpoint_timeout: None,
            wireguard: None,
            quic: geist_core::QuicConfig::default(),
            auto_save: Default::default(),
            mirror: None,
            reverse: Vec::new(),
            forward: Vec::new(),
            allow: Vec::new(),
        };
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        let running = runtime.block_on(Proxy::start(cfg))?;
        let mut shown = WinState::own(running, runtime, || {})?;
        // The list is the canned session's; the proxy beside it has recorded nothing.
        shown.model = crate::model::Model::open(&dir)?;
        Ok((shown, tmp))
    });
    let (shown, tmp) = match made {
        Ok(made) => made,
        Err(e) => return s.status.error = format!("the scene's proxy could not be started: {e}"),
    };
    *s = shown;
    s.status.address = "127.0.0.1:9999".into();
    (s.detail.patient, s.compose.patient) = (true, true);
    s.runners = Some(std::sync::Arc::new(|| Err(io::Error::other("a scene switches nothing"))));
    // What is held, as of a moment 48 seconds after the first of them was: before
    // anything is pumped, so that the proxy is never asked for it.
    s.held.now = crate::breakpoint_ui::epoch_ms(&stamp(21_340 + 48_000));
    s.held.list = demo_held();
    s.scene = Some(tmp);
    // The rules: asked of the proxy, and waited for (a picture is taken once).
    s.read_rules();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while s.rules.known.is_none() && std::time::Instant::now() < deadline {
        s.pump();
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// The canned session ([`canned`]) with what rules would have left in it: exchanges that
/// name the rules that touched them, the request that left and the response that was
/// delivered where those differ from what came, and two exchanges that are held at a
/// breakpoint. Written by hand in the core's formats, since no proxy ran: invented, like
/// the rest.
pub fn ruled(dir: &Path) -> io::Result<()> {
    canned(dir)?;
    let read = |name: &str| -> io::Result<Value> { serde_json::from_str(&std::fs::read_to_string(dir.join(name))?).map_err(io::Error::other) };
    let write = |name: &str, value: &Value| std::fs::write(dir.join(name), serde_json::to_vec_pretty(value).map_err(io::Error::other)?);
    let with = |headers: &Value, change: &dyn Fn(&mut Vec<Value>)| {
        let mut lines = headers.as_array().cloned().unwrap_or_default();
        change(&mut lines);
        Value::Array(lines)
    };
    let named = |line: &Value, name: &str| line[0].as_str().is_some_and(|have| have.eq_ignore_ascii_case(name));
    let touched: [(u64, &[&str]); 5] = [(RULED[0], &["map_local#0"]), (RULED[1], &["rewrite#0"]), (RULED[2], &["block#0"]), (RULED[3], &["map_remote#0"]), (RULED[4], &["no_caching"])];

    // Every record names its rules; some have another request or response beside their own.
    for (seq, rules) in touched {
        let name = format!("raw/{seq:06}.json");
        let mut record = read(&name)?;
        record["rules"] = json!(rules);
        match seq {
            REWRITTEN => {
                // A header set and a query parameter set on the way out; on the way back
                // the prices replaced in the body (decoded, so it is delivered without its
                // coding) and a header removed.
                let url = record["url"].as_str().unwrap_or_default().replace("quantity=2", "quantity=4");
                let sent = with(&record["req_headers"], &|lines| {
                    for line in lines.iter_mut().filter(|line| named(line, ":path")) {
                        line[1] = line[1].as_str().unwrap_or_default().replace("quantity=2", "quantity=4").into();
                    }
                    lines.push(json!(["X-Debug", "1"]));
                });
                record["sent"] = json!({"method": record["method"], "url": url, "headers": sent});
                let body = String::from_utf8_lossy(&json_body(3_482 * 4)).into_owned();
                let mut changed = String::with_capacity(body.len());
                // "price":157.5 becomes "price":1.5: the whole part is what the rule finds.
                let mut rest = body.as_str();
                while let Some(at) = rest.find("\"price\":") {
                    let (before, after) = rest.split_at(at + 8);
                    changed.push_str(before);
                    changed.push('1');
                    rest = after.trim_start_matches(|c: char| c.is_ascii_digit());
                }
                changed.push_str(rest);
                std::fs::write(dir.join(format!("raw/{seq:06}.res.delivered.bin")), &changed)?;
                let delivered = with(&record["res_headers"], &|lines| {
                    lines.retain(|line| !named(line, "content-encoding") && !named(line, "vary"));
                    lines.push(json!(["content-length", changed.len().to_string()]));
                });
                record["delivered"] = json!({"status": record["status"], "headers": delivered});
            }
            9 => {
                let sent = with(&record["req_headers"], &|lines| {
                    for line in lines.iter_mut().filter(|line| named(line, "host")) {
                        line[1] = "127.0.0.1:3000".into();
                    }
                });
                record["sent"] = json!({"method": record["method"], "url": "http://127.0.0.1:3000/v1/status", "headers": sent});
            }
            12 => {
                let sent = with(&record["req_headers"], &|lines| lines.extend([json!(["cache-control", "no-cache"]), json!(["pragma", "no-cache"])]));
                record["sent"] = json!({"method": record["method"], "url": record["url"], "headers": sent});
                let delivered = with(&record["res_headers"], &|lines| lines.push(json!(["cache-control", "no-store"])));
                record["delivered"] = json!({"status": record["status"], "headers": delivered});
            }
            _ => {}
        }
        write(&name, &record)?;
    }

    // An exchange that is held at its request: begun, and nothing more on record.
    let mut held = read("raw/000010.json")?;
    let url = "https://shop.example.com/api/checkout/pay";
    for (key, value) in [
        ("seq", json!(HELD_REQUEST)),
        ("url", json!(url)),
        ("host", json!("shop.example.com")),
        ("start", json!(stamp(23_400))),
        ("end", Value::Null),
        ("headers_at", Value::Null),
        ("status", json!(0)),
        ("res_headers", json!([])),
        ("res_bytes", json!(0)),
        ("req_bytes", json!(PAYING.len())),
        ("outcome", json!("in flight")),
        ("remote_addr", Value::Null),
        ("timings", json!({"blocked": 2.0, "dns": null, "connect": null, "tls": null, "send": null, "wait": null, "receive": null})),
    ] {
        held[key] = value;
    }
    held["req_headers"] = json!([["Host", "shop.example.com"], ["User-Agent", "curl/8.7.1"], ["Accept", "*/*"], ["Cookie", "session=demo-0000; cart=c-18f2"], ["Content-Type", "application/json"], ["Content-Length", PAYING.len().to_string()]]);
    if let Some(record) = held.as_object_mut() {
        record.remove("req_head");
        record.remove("remote_addr");
    }
    write(&format!("raw/{HELD_REQUEST:06}.json"), &held)?;
    std::fs::write(dir.join(format!("raw/{HELD_REQUEST:06}.req")), PAYING)?;

    // The index: the rules on the lines of the exchanges they touched, the beginning of
    // the held request, and the holds themselves — the one at the response after the same
    // exchange was held at its request and let go.
    let path = dir.join("index.jsonl");
    let mut index = String::new();
    for line in std::fs::read_to_string(&path)?.lines() {
        let rules = touched.iter().find(|(seq, _)| line.starts_with(&format!("{{\"seq\":{seq},")) && line.contains("\"kind\":\"http\"")).map(|(_, rules)| rules);
        match rules {
            Some(rules) => index.push_str(&format!("{},\"rules\":{}}}\n", &line[..line.len() - 1], json!(rules))),
            None => index.push_str(&format!("{line}\n")),
        }
    }
    let hold = |seq: u64, id: u64, phase: &str, event: &str| json!({"kind": "breakpoint", "seq": seq, "id": id, "phase": phase, "event": event}).to_string();
    index.push_str(&format!("{}\n{}\n{}\n", hold(HELD_RESPONSE, 1, "request", "hit"), hold(HELD_RESPONSE, 1, "request", "resumed"), hold(HELD_RESPONSE, 2, "response", "hit")));
    index.push_str(&format!(
        "{{\"seq\":{HELD_REQUEST},\"t\":\"{}\",\"kind\":\"begin\",\"client\":\"{CURL_TLS}\",\"host\":\"shop.example.com\",\"method\":\"POST\",\"url\":\"{url}\",\"proto\":\"HTTP/1.1\",\"upstream\":\"mirror\",\"conn\":4,\"raw\":\"raw/{HELD_REQUEST:06}.json\"}}\n",
        stamp(23_400)
    ));
    index.push_str(&format!("{}\n", hold(HELD_REQUEST, 3, "request", "hit")));
    std::fs::write(path, index)
}

/// A proxy's bridge with an extension connected, as its status would say.
fn chrome(s: &mut WinState) {
    s.status.bridge = Some(BridgeStatus { addr: "127.0.0.1:7778".into(), connected: true, browser: Some("Chrome 149".into()) });
}

/// Opens Find on what is shown and waits until the session has been searched for `needle`.
fn find(s: &mut WinState, needle: &str) {
    s.open_find();
    if let Some(find) = &mut s.find {
        find.query = TextEdit::new(needle);
    }
    s.find_changed();
    // A picture is taken once: the search has to be through by then.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while s.find.as_ref().is_some_and(|find| !find.done()) && std::time::Instant::now() < deadline {
        s.pump();
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// A proxy of the scene's own, as the window starts one when none is running: on loopback,
/// on a port the system picks, with its certificate authority, its session and its control
/// socket in a temporary directory. Nothing is sent through it. The system proxy is "run"
/// by something that refuses: a scene changes no setting of the machine.
fn own(s: &mut WinState) {
    let made = tempfile::tempdir().and_then(|tmp| {
        let cfg = Config {
            listen: "127.0.0.1:0".parse().map_err(io::Error::other)?,
            socks: None,
            ca_dir: tmp.path().join("config"),
            session_dir: tmp.path().join("session"),
            upstream: UpstreamConfig::default(),
            passthrough: Vec::new(),
            focus: Vec::new(),
            probe: Probe::Off,
            control: Control::At(tmp.path().join("control.sock")),
            limits: Limits::default(),
            local_targets: LocalTargets::default(),
            api: None,
            bridge: None,
            rules: None,
            breakpoint_timeout: None,
            wireguard: None,
            quic: geist_core::QuicConfig::default(),
            auto_save: Default::default(),
            mirror: None,
            reverse: Vec::new(),
            forward: Vec::new(),
            allow: Vec::new(),
        };
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        let running = runtime.block_on(Proxy::start(cfg))?;
        Ok((WinState::own(running, runtime, || {})?, tmp))
    });
    match made {
        Ok((shown, tmp)) => {
            *s = shown;
            s.config_dir = Some(tmp.path().join("config"));
            s.runners = Some(std::sync::Arc::new(|| Err(io::Error::other("a scene switches nothing"))));
            s.scene = Some(tmp);
        }
        Err(e) => s.status.error = format!("the scene's proxy could not be started: {e}"),
    }
}

/// The browser sheet over the canned session with HTTP/3, for a proxy of the scene's own
/// ([`own`]), which is asked what a launch would take; nothing is launched. What depends on
/// this machine (the browser installed, the profile's place, the port) is said as for
/// anybody. `running`: as it stands while a browser it launched runs.
fn browser_sheet(s: &mut WinState, running: bool) {
    own(s);
    let opened = s.scene.as_ref().map(|tmp| tmp.path().join("h3")).ok_or_else(|| io::Error::other("no scene directory")).and_then(|dir| {
        canned_with_h3(&dir)?;
        crate::model::Model::open(&dir)
    });
    match opened {
        Ok(model) => s.model = model,
        Err(e) => return s.status.error = format!("the canned session could not be written: {e}"),
    }
    s.status.address = "127.0.0.1:9999".into();
    s.detail.patient = true;
    s.select(Some(H3_MANIFEST));
    s.open_browser();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while s.browser.sheet.as_ref().is_some_and(|sheet| !sheet.read) && std::time::Instant::now() < deadline {
        s.pump();
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    let Some(sheet) = &mut s.browser.sheet else { return };
    sheet.executable = TextEdit::new("/Applications/Google Chrome.app");
    sheet.default_executable = Some("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into());
    sheet.hosts = TextEdit::new("video.example.com, www.example.org");
    sheet.profile = "/Users/you/Library/Application Support/geist/browser-profile".into();
    sheet.port = Some(9999);
    if running {
        sheet.running = Some(crate::browser_ui::RunningBrowser {
            pid: 6230,
            executable: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into(),
            mode: "hosts".into(),
            hosts: vec!["video.example.com".into(), "www.example.org".into()],
        });
        sheet.said = vec!["the --h3 listener was switched on: 127.0.0.1:9999 (UDP), beside the HTTP port".into()];
        s.browser.started = true;
    }
}

/// The window's own proxy (a scene's, as [`own`]: on loopback, without WireGuard) beside
/// the canned session with devices, and the Devices panel as such a proxy fills it when its
/// WireGuard is on: what it would say is said to the window, nothing is asked.
fn devices_live(s: &mut WinState) {
    own(s);
    let opened = s.scene.as_ref().map(|tmp| tmp.path().join("devices")).ok_or_else(|| io::Error::other("no scene directory")).and_then(|dir| {
        canned_with_devices(&dir)?;
        crate::model::Model::open(&dir)
    });
    match opened {
        Ok(model) => s.model = model,
        Err(e) => return s.status.error = format!("the canned session could not be written: {e}"),
    }
    s.status.address = "127.0.0.1:9999".into();
    s.detail.patient = true;
    // "Now" is a while after the canned session: the handshakes are that long ago.
    let now = crate::breakpoint_ui::epoch_ms(&stamp(150_000)).unwrap_or(0);
    let device = |name: &str, address: &str, ago_ms: Option<u64>, rx: u64, tx: u64| Device {
        name: name.into(),
        address: address.into(),
        last_handshake: ago_ms.map(|ago| stamp(150_000 - ago)),
        rx,
        tx,
    };
    let list = vec![
        device("iPhone", "10.77.0.2", Some(124_000), 1_482_113, 9_904_220),
        device("Pixel 8", "10.77.0.3", Some(41_000), 220_480, 1_310_007),
        device("iPad", "10.77.0.4", None, 0, 0),
    ];
    s.status.wireguard = Some(WgStatus { addr: "0.0.0.0:51820".into(), devices: list.len() });
    s.devices.now = Some(now);
    s.devices.state = WgState::On(Devices {
        addr: "0.0.0.0:51820".into(),
        endpoint: Some("192.168.1.20:51820".into()),
        endpoint_chosen: Some("this machine's address on the network with the default route".into()),
        list,
    });
    s.devices.page = Some(Page::List);
}

/// Marks on the canned session: every colour, bookmarks, and lines struck through.
fn marked(s: &mut WinState) {
    let marked = marks::update(s.model.dir(), |m| {
        m.entries.entry(1).or_default().highlight = Some("blue".into());
        m.entries.entry(3).or_default().bookmark = true;
        let cart = m.entries.entry(4).or_default();
        (cart.bookmark, cart.highlight) = (true, Some("green".into()));
        m.entries.entry(5).or_default().strike = true;
        m.entries.entry(6).or_default().strike = true;
        m.entries.entry(7).or_default().highlight = Some("red".into());
        m.entries.entry(8).or_default().highlight = Some("orange".into());
        m.entries.entry(9).or_default().highlight = Some("yellow".into());
        let failed = m.entries.entry(10).or_default();
        (failed.bookmark, failed.highlight, failed.strike) = (true, Some("purple".into()), true);
        m.entries.entry(11).or_default().highlight = Some("pink".into());
        m.entries.entry(12).or_default().highlight = Some("gray".into());
    });
    if let Ok(marked) = marked {
        s.model.set_marks(marked);
    }
}

/// The exchanges of the canned session the scenes open, by their numbers.
const LISTINGS: u64 = 3;
const CART: u64 = 4;
const HERO: u64 = 5;
const FONT: u64 = 6;
const SOCKET: u64 = 14;

/// The canned session, and the request of exchange `seq` opened in Compose.
fn compose(s: &mut WinState, seq: u64, section: Section) {
    fill(s);
    s.select(Some(seq));
    s.edit_in_compose(seq);
    if let Some(open) = s.compose.current_mut() {
        open.section = section;
    }
}

/// The draft in front as if it had been sent and exchange `seq` were what came of it.
fn answered(s: &mut WinState, seq: u64, said: Option<&str>) {
    let session = s.model.dir().to_path_buf();
    if let Some(open) = s.compose.current_mut() {
        open.answer = Some(Answer { state: AnswerState::Begun(seq), session, said: said.map(str::to_string) });
    }
}

/// Saved requests in folders, and a history: invented, like everything here.
fn saved(s: &mut WinState) {
    let session = s.model.dir().to_path_buf();
    let made = |id: u64, name: &str, command: &str| {
        let mut draft = curl::parse(command).unwrap_or_else(|_| Draft::new(id));
        (draft.id, draft.name) = (id, name.to_string());
        draft
    };
    let shop = vec![
        made(100, "Listings, cheapest first", "curl 'https://shop.example.com/api/event/5521904/listings?sort=price&quantity=2' -H 'accept: application/json'"),
        made(101, "Add to cart", "curl https://shop.example.com/api/cart -H 'content-type: application/json' --data-raw '{\"listing_id\":\"l1\",\"quantity\":2}'"),
        made(102, "Change quantity", "curl -X PATCH https://shop.example.com/api/cart/l1 -H 'content-type: application/json' --data-raw '{\"quantity\":4}'"),
        made(103, "Empty the cart", "curl -X DELETE https://shop.example.com/api/cart"),
        made(104, "Checkout status", "curl https://shop.example.com/api/checkout/status"),
    ];
    let captcha = vec![made(110, "Interstitial", "curl https://geo.captcha.example.org/interstitial/ -d 'cid=demo&hash=0000'")];
    s.compose.saved.folders = vec![
        Folder { name: "Shop".into(), drafts: shop.clone() },
        Folder { name: "Captcha".into(), drafts: captcha.clone() },
        Folder { name: "Scratch".into(), drafts: Vec::new() },
    ];
    let moment = now();
    let sent = |draft: &Draft, seq: u64, ago: u64, status: Option<u16>| Sent { draft: draft.clone(), seq, session: session.clone(), at: moment - ago, status, body_dropped: None };
    s.compose.history.sent = vec![
        sent(&shop[1], 4, 20, Some(201)),
        sent(&shop[0], 3, 140, Some(200)),
        sent(&shop[4], 7, 900, Some(403)),
        sent(&captcha[0], 8, 4_000, Some(200)),
        sent(&shop[3], 10, 9_000, Some(500)),
        sent(&shop[2], 11, 100_000, Some(0)),
    ];
    // One of the saved requests is open beside the draft, unchanged; one is new.
    s.compose.open_saved(100);
    s.compose.new_draft().draft.body = Body::None;
    s.compose.active = 0;
}

/// The canned session with exchange `seq` selected and `tab` of it open.
fn show(s: &mut WinState, seq: u64, tab: Tab) {
    fill(s);
    s.select(Some(seq));
    s.tab = tab;
}

/// The canned session in a temporary directory of the scene's own, as a proxy the window
/// is attached to would be showing it.
fn fill(s: &mut WinState) {
    fill_from(s, canned);
}

/// The canned session written out as HAR and read back into `dir`: what "Open HAR…" shows.
fn canned_from_har(dir: &Path) -> io::Result<()> {
    let recorded = dir.with_file_name("recorded");
    canned(&recorded)?;
    let mut out = Vec::new();
    geist_core::har::export(&Session::open(&recorded)?, None, &mut out)?;
    let file = dir.with_file_name("canned.har");
    std::fs::write(&file, out)?;
    geist_core::har::import(&file, dir, &geist_core::har::ImportLimits::default()).map(|_| ())
}

/// Every column of the list switched on.
fn all_columns(s: &mut WinState) {
    for col in Col::ALL {
        if !s.layout.columns.is_on(col) {
            s.layout.columns.toggle(col);
        }
    }
}

/// [`fill`], with the session `write` writes.
fn fill_from(s: &mut WinState, write: fn(&Path) -> io::Result<()>) {
    let made = tempfile::tempdir().and_then(|tmp| {
        let dir = tmp.path().join("session");
        write(&dir)?;
        let shown = WinState::of_session(&dir)?;
        Ok((tmp, shown))
    });
    match made {
        Ok((tmp, shown)) => {
            *s = shown;
            s.status = Status { origin: Origin::Attached, address: "127.0.0.1:9999".into(), api: Some("http://127.0.0.1:7777".into()), ..Status::default() };
            // A picture is taken once: whatever the pane shows has to be there by then.
            s.detail.patient = true;
            s.compose.patient = true;
            s.scene = Some(tmp);
        }
        Err(e) => s.status.error = format!("the canned session could not be written: {e}"),
    }
}

/// What one canned exchange is: who asked, what for, and how it went.
#[derive(Clone, Copy)]
struct Canned {
    conn: Option<u64>,
    client: &'static str,
    method: &'static str,
    url: &'static str,
    h1: bool,
    /// `0`: it failed before any answer came.
    status: u16,
    content_type: &'static str,
    /// How long the body is that is made for it. A body that is made from what it shows (a
    /// picture, a compressed list) is as long as it comes out.
    res_bytes: usize,
    ms: u64,
    /// Milliseconds after the session began.
    at: u64,
}

const CHROME: &str = "127.0.0.1:52011";
const CHROME_CDN: &str = "127.0.0.1:52012";
const CHROME_CAPTCHA: &str = "127.0.0.1:52013";
const CHROME_SOCKET: &str = "127.0.0.1:52014";
const CURL: &str = "127.0.0.1:52040";
const CURL_TLS: &str = "127.0.0.1:52041";
const PHONE: &str = "192.168.1.23:61002";
/// The same phone as a device that joined the proxy's WireGuard endpoint, and a second
/// device: tunnel addresses, as the proxy gives them out.
const IPHONE: &str = "10.77.0.2:61002";
const IPHONE_API: &str = "10.77.0.2:61010";
const IPHONE_PLAIN: &str = "10.77.0.2:61020";
const PIXEL: &str = "10.77.0.3:40112";

#[rustfmt::skip]
const EXCHANGES: [Canned; 12] = [
    Canned { conn: Some(1), client: CHROME, method: "GET", url: "https://shop.example.com/", h1: false, status: 200, content_type: "text/html; charset=utf-8", res_bytes: 49_254, ms: 310, at: 0 },
    Canned { conn: Some(1), client: CHROME, method: "GET", url: "https://shop.example.com/assets/app.3f9a1c.js", h1: false, status: 200, content_type: "text/javascript", res_bytes: 217_088, ms: 88, at: 340 },
    Canned { conn: Some(1), client: CHROME, method: "GET", url: "https://shop.example.com/api/event/5521904/listings?sort=price&quantity=2", h1: false, status: 200, content_type: "application/json", res_bytes: 3_482, ms: 128, at: 610 },
    Canned { conn: Some(1), client: CHROME, method: "POST", url: "https://shop.example.com/api/cart", h1: false, status: 201, content_type: "application/json", res_bytes: 1_240, ms: 182, at: 2_150 },
    Canned { conn: Some(2), client: CHROME_CDN, method: "GET", url: "https://cdn.example.net/img/hero.png", h1: false, status: 200, content_type: "image/png", res_bytes: 0, ms: 61, at: 2_180 },
    Canned { conn: Some(2), client: CHROME_CDN, method: "GET", url: "https://cdn.example.net/fonts/inter-var.woff2", h1: false, status: 200, content_type: "font/woff2", res_bytes: 18_432, ms: 22, at: 2_195 },
    Canned { conn: Some(1), client: CHROME, method: "GET", url: "https://shop.example.com/event/5521904/checkout", h1: false, status: 403, content_type: "application/json", res_bytes: 1_126, ms: 95, at: 4_020 },
    Canned { conn: Some(3), client: CHROME_CAPTCHA, method: "POST", url: "https://geo.captcha.example.org/interstitial/", h1: false, status: 200, content_type: "application/json", res_bytes: 412, ms: 140, at: 4_300 },
    Canned { conn: None, client: CURL, method: "GET", url: "http://api.example.org/v1/status", h1: true, status: 200, content_type: "application/json", res_bytes: 87, ms: 35, at: 6_000 },
    Canned { conn: Some(4), client: CURL_TLS, method: "POST", url: "https://api.example.org/v1/orders", h1: true, status: 500, content_type: "text/plain", res_bytes: 21, ms: 1_412, at: 7_250 },
    Canned { conn: Some(4), client: CURL_TLS, method: "GET", url: "https://api.example.org/v1/orders/7781", h1: true, status: 0, content_type: "", res_bytes: 0, ms: 30_002, at: 9_100 },
    Canned { conn: Some(5), client: PHONE, method: "GET", url: "https://m.example.com/feed?page=1", h1: false, status: 200, content_type: "application/json", res_bytes: 18_730, ms: 240, at: 11_400 },
];

/// What the devices did beside what the phone does in the plain canned session: an app's
/// API, a check for a captive portal in plain HTTP (no connection line is written for
/// that), and the second device.
#[rustfmt::skip]
const DEVICE_EXCHANGES: [Canned; 4] = [
    Canned { conn: Some(8), client: IPHONE_API, method: "GET", url: "https://api.example.app/v2/session", h1: false, status: 200, content_type: "application/json", res_bytes: 2_210, ms: 96, at: 21_400 },
    Canned { conn: Some(8), client: IPHONE_API, method: "GET", url: "https://api.example.app/v2/inbox?limit=20", h1: false, status: 200, content_type: "application/json", res_bytes: 9_804, ms: 133, at: 21_520 },
    Canned { conn: None, client: IPHONE_PLAIN, method: "GET", url: "http://captive.example.net/hotspot-detect.html", h1: true, status: 200, content_type: "text/html", res_bytes: 68, ms: 41, at: 22_010 },
    Canned { conn: Some(9), client: PIXEL, method: "GET", url: "https://m.example.com/feed?page=1", h1: false, status: 200, content_type: "application/json", res_bytes: 18_730, ms: 212, at: 22_600 },
];

/// The body every canned POST sends.
const POSTED: &[u8] = br#"{"listing_id":"l1","quantity":2,"fees":true}"#;

fn meta(client: &str, conn: Option<u64>, stream: Option<u32>, method: &str, url: &str, h1: bool) -> ExchangeMeta {
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let host = rest.split(['/', '?']).next().unwrap_or_default().to_string();
    let path = &rest[host.len()..];
    let mut headers = if h1 {
        vec![Header::new("Host", host.as_bytes()), Header::new("User-Agent", b"curl/8.7.1"), Header::new("Accept", b"*/*")]
    } else {
        vec![
            Header::new(":method", method.as_bytes()),
            Header::new(":authority", host.as_bytes()),
            Header::new(":scheme", scheme.as_bytes()),
            Header::new(":path", if path.is_empty() { b"/" } else { path.as_bytes() }),
            Header::new("sec-ch-ua-platform", b"\"macOS\""),
            Header::new("user-agent", b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"),
            Header::new("accept", b"application/json, text/plain, */*"),
            Header::new("cookie", b"session=demo-0000; theme=dark"),
            Header::new("accept-encoding", b"gzip, deflate, br, zstd"),
        ]
    };
    if method == "POST" {
        headers.push(Header::new("content-type", b"application/json"));
    }
    ExchangeMeta {
        client: client.into(),
        host,
        method: method.into(),
        url: url.into(),
        proto: if h1 { "HTTP/1.1" } else { "HTTP/2.0" }.into(),
        upstream: "mirror".into(),
        req_headers: headers,
        req_headers_normalised: false,
        req_head_raw: None,
        conn,
        stream: stream.map(u64::from),
    }
}

/// A list of listings as JSON, `len` bytes of it.
fn json_body(len: usize) -> Vec<u8> {
    const END: &str = r#"],"pad":""#;
    let mut out = String::from(r#"{"listings":["#);
    for n in 0.. {
        let item = format!(r#"{}{{"id":"l{n}","row":"{}","price":{}.5,"fees":true}}"#, if n > 0 { "," } else { "" }, 12 + n % 9, 150 + n * 7 % 90);
        if out.len() + item.len() + END.len() + 2 > len {
            break;
        }
        out.push_str(&item);
    }
    out.push_str(END);
    while out.len() + 2 < len {
        out.push('x');
    }
    out.push_str("\"}");
    out.into_bytes()
}

/// A picture of `width` by `height` as a PNG file: eight bits each of red, green and blue.
fn png(width: u32, height: u32, pixel: impl Fn(u32, u32) -> [u8; 3]) -> Vec<u8> {
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        let mut crc = flate2::Crc::new();
        crc.update(kind);
        crc.update(data);
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        out.extend_from_slice(&crc.sum().to_be_bytes());
    }
    let mut lines = Vec::with_capacity(((width * 3 + 1) * height) as usize);
    for y in 0..height {
        // Each line as it is, unfiltered.
        lines.push(0);
        for x in 0..width {
            lines.extend_from_slice(&pixel(x, y));
        }
    }
    let mut packed = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    // Writing into a vector does not fail.
    let _ = packed.write_all(&lines);
    let packed = packed.finish().unwrap_or_default();
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    let mut header = Vec::new();
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &header);
    chunk(&mut out, b"IDAT", &packed);
    chunk(&mut out, b"IEND", &[]);
    out
}

/// The shop's picture: an evening sky, a sun, and the rows of a stand.
fn hero() -> Vec<u8> {
    png(480, 270, |x, y| {
        let (fx, fy) = (x as f32, y as f32);
        let down = fy / 270.0;
        let sky = [(28.0 + 150.0 * down) as u8, (30.0 + 60.0 * down) as u8, (86.0 + 40.0 * (1.0 - down)) as u8];
        if (fx - 350.0).hypot(fy - 96.0) < 38.0 {
            [246, 178, 72]
        } else if y > 170 && (y - 170) % 20 < 12 && x % 26 < 18 {
            // A seat; the nearer rows are lighter.
            let near = ((y - 170) / 20) as u8;
            [52 + near * 14, 96 + near * 12, 150 + near * 10]
        } else if y > 164 {
            [20, 22, 30]
        } else {
            sky
        }
    })
}

/// Bytes that are no text and no picture: a font file's signature and noise after it.
fn font_file(len: usize) -> Vec<u8> {
    let mut out = b"wOF2\0\x01\0\0".to_vec();
    let mut state = 0x2545_f491_u32;
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out.push((state >> 11) as u8);
    }
    out
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let _ = packed.write_all(bytes);
    packed.finish().unwrap_or_default()
}

/// The headers and the body of a canned exchange's answer.
fn answer(c: &Canned) -> (Vec<Header>, Vec<u8>) {
    let mut headers = vec![Header::new("content-type", c.content_type.as_bytes())];
    let unit: &[u8] = match c.content_type {
        "image/png" => return (headers, hero()),
        "font/woff2" => return (headers, font_file(c.res_bytes)),
        "video/mp4" => {
            let mut body = b"\0\0\0\x18ftypiso5\0\0\x02\0iso6mp41".to_vec();
            body.extend(font_file(c.res_bytes.saturating_sub(body.len())).into_iter().skip(8));
            return (headers, body);
        }
        t if t.contains("json") => {
            if c.url.contains("/listings") {
                // The one answer that came compressed.
                headers.push(Header::new("content-encoding", b"gzip"));
                headers.push(Header::new("vary", b"accept-encoding"));
                return (headers, gzip(&json_body(c.res_bytes * 4)));
            }
            if c.status == 201 {
                headers.push(Header::new("set-cookie", b"cart=demo-1111; Path=/; Secure; HttpOnly"));
                headers.push(Header::new("set-cookie", b"seen_fees=1; Max-Age=86400; Path=/api; SameSite=Lax"));
            }
            return (headers, json_body(c.res_bytes));
        }
        t if t.contains("html") => b"<li class=\"listing\">Row 12, two seats</li>\n",
        t if t.contains("javascript") => b"export const listing=(row,price)=>({row,price});\n",
        _ => b"internal server error\n",
    };
    (headers, unit.iter().copied().cycle().take(c.res_bytes).collect())
}

fn stamp(ms: u64) -> String {
    format!("2026-11-30T10:{:02}:{:02}.{:03}+01:00", 14 + ms / 60_000, ms / 1000 % 60, ms % 1000)
}

/// How a canned exchange's time is spent: blocked, send, wait, receive.
fn spent(c: &Canned) -> [f64; 4] {
    let (blocked, send) = (2.0, if c.method == "POST" { 1.5 } else { 0.5 });
    let receive = (c.ms as f64 * 0.1).round() + 0.5;
    [blocked, send, c.ms as f64 - blocked - send - receive, receive]
}

fn pairs(headers: &[Header]) -> Value {
    headers.iter().map(|h| json!([h.name, String::from_utf8_lossy(&h.value)])).collect()
}

/// The frames and stream states of one canned HTTP/2 exchange, as its connection's event
/// log has them, each with the moment it is written at.
fn frames(c: &Canned, stream: u32, request: &[Header], response: &[Header], body: usize, events: &mut Vec<(u64, Value)>) {
    let frame = |at: u64, dir: &str, kind: &str, flags: &[&str], length: usize| json!({"t": stamp(at), "kind": "h2", "dir": dir, "stream": stream, "type": kind, "flags": flags, "length": length});
    let state = |at: u64, state: &str| json!({"t": stamp(at), "kind": "h2", "stream": stream, "state": state});
    let posts = c.method == "POST";
    let head_size = |headers: &[Header]| headers.iter().map(|h| h.name.len() + h.value.len()).sum::<usize>() * 2 / 3;
    let mut head = frame(c.at, "in", "HEADERS", if posts { &["END_HEADERS", "PRIORITY"] } else { &["END_STREAM", "END_HEADERS", "PRIORITY"] }, head_size(request));
    head["headers"] = pairs(request);
    head["priority"] = json!({"exclusive": true, "depends_on": 0, "weight": 255});
    events.push((c.at, head));
    if posts {
        events.push((c.at, state(c.at, "open")));
        let mut data = frame(c.at + 1, "in", "DATA", &["END_STREAM"], POSTED.len());
        data["end_stream"] = true.into();
        events.push((c.at + 1, data));
        events.push((c.at + 1, state(c.at + 1, "half_closed_remote")));
    } else {
        events.push((c.at, state(c.at, "half_closed_remote")));
    }
    if response.is_empty() {
        return;
    }
    let [blocked, send, wait, _] = spent(c);
    let answered = c.at + (blocked + send + wait) as u64;
    let mut head = frame(answered, "out", "HEADERS", &["END_HEADERS"], head_size(response) + 4);
    let mut fields = vec![Header::new(":status", c.status.to_string().as_bytes())];
    fields.extend_from_slice(response);
    head["headers"] = pairs(&fields);
    head["priority"] = Value::Null;
    events.push((answered, head));
    // A body goes out in frames of at most 16,384 bytes.
    let pieces = body.div_ceil(16_384).max(1);
    for piece in 0..pieces {
        let last = piece + 1 == pieces;
        let at = answered + (c.at + c.ms - answered) * (piece as u64 + 1) / pieces as u64;
        let mut data = frame(at, "out", "DATA", if last { &["END_STREAM"] } else { &[] }, if last { body - piece * 16_384 } else { 16_384 });
        data["end_stream"] = last.into();
        events.push((at, data));
    }
    events.push((c.at + c.ms, state(c.at + c.ms, "closed")));
}

/// One client connection of the canned session.
#[derive(Clone, Copy)]
struct Connection {
    id: u64,
    client: &'static str,
    process: Option<(u32, &'static str)>,
    /// The device, when the client is a WireGuard peer.
    peer: Option<&'static str>,
    /// Read (TLS intercepted), or passed through.
    intercepted: bool,
    host: &'static str,
    h2: bool,
    /// `mirrored`, `nearest`, `plain`; the profile where there is one; and why.
    identity: (&'static str, Option<&'static str>, &'static str),
    /// Milliseconds after the session began.
    at: u64,
}

#[rustfmt::skip]
const CONNECTIONS: [Connection; 6] = [
    Connection { id: 1, client: CHROME, process: Some((4211, "Google Chrome")), peer: None, intercepted: true, host: "shop.example.com", h2: true, identity: ("mirrored", None, ""), at: 0 },
    Connection { id: 2, client: CHROME_CDN, process: Some((4211, "Google Chrome")), peer: None, intercepted: true, host: "cdn.example.net", h2: true, identity: ("mirrored", None, ""), at: 2_170 },
    Connection { id: 3, client: CHROME_CAPTCHA, process: Some((4211, "Google Chrome")), peer: None, intercepted: true, host: "geo.captcha.example.org", h2: true, identity: ("nearest", Some("chrome_149"), "the client's ClientHello has an extension the upstream client cannot send"), at: 4_290 },
    Connection { id: 4, client: CURL_TLS, process: Some((5120, "curl")), peer: None, intercepted: true, host: "api.example.org", h2: false, identity: ("plain", None, "the client is not a browser: it is sent on as it came"), at: 7_240 },
    Connection { id: 5, client: PHONE, process: None, peer: None, intercepted: true, host: "m.example.com", h2: true, identity: ("nearest", Some("safari_ios_18"), "the client's cipher suite order cannot be mirrored exactly"), at: 11_390 },
    Connection { id: 6, client: CHROME_SOCKET, process: Some((4211, "Google Chrome")), peer: None, intercepted: true, host: "live.example.com", h2: false, identity: ("mirrored", None, ""), at: 12_040 },
];

/// The devices' connections beside the phone's own (number 5): the tunnel that is passed
/// through, the app's API, and the second device.
#[rustfmt::skip]
const DEVICE_CONNECTIONS: [Connection; 3] = [
    Connection { id: 7, client: "10.77.0.2:61003", process: None, peer: Some("iPhone"), intercepted: false, host: "pinned.example.net", h2: false, identity: ("plain", None, "passed through: the host is not intercepted"), at: 11_880 },
    Connection { id: 8, client: IPHONE_API, process: None, peer: Some("iPhone"), intercepted: true, host: "api.example.app", h2: true, identity: ("nearest", Some("safari_ios_18"), "the client's cipher suite order cannot be mirrored exactly"), at: 21_390 },
    Connection { id: 9, client: PIXEL, process: None, peer: Some("Pixel 8"), intercepted: true, host: "m.example.com", h2: true, identity: ("nearest", Some("chrome_149"), "the client's ClientHello has an extension the upstream client cannot send"), at: 22_590 },
];

const JA3_HASH: &str = "0f3b6ad1e4f1c0d6a2b1c7e9d8f4a3b2";
const JA4: &str = "t13d1516h2_8daaf6152771_02713d6af862";
const H2_SETTINGS: [[u64; 2]; 4] = [[1, 65_536], [2, 0], [4, 6_291_456], [6, 262_144]];
const H2_WINDOW: u64 = 15_663_105;
const H2_FINGERPRINT: &str = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p";

impl Connection {
    fn identity(&self) -> String {
        match self.identity {
            (kind, Some(profile), _) => format!("{kind}:{profile}"),
            (kind, None, _) => kind.to_string(),
        }
    }

    /// Its line of the index. Only a device's says how its client came.
    fn line(&self) -> Value {
        let mut line = json!({"kind": "conn", "conn": self.id, "client": self.client,
            "process": self.process.map(|(pid, name)| json!({"pid": pid, "name": name, "path": format!("/Applications/{name}.app/Contents/MacOS/{name}")})),
            "host": self.host, "ja3": JA3_HASH, "ja4": JA4,
            "h2": self.h2.then_some(H2_FINGERPRINT), "identity": self.identity(), "file": format!("tls/{:06}.txt", self.id)});
        if self.peer.is_some() {
            line["via"] = self.via();
        }
        line
    }

    /// How its client came: a word, or for a device the device.
    fn via(&self) -> Value {
        match self.peer {
            Some(peer) => json!({"kind": "wireguard", "peer": peer}),
            None if self.process.is_some() => "connect".into(),
            None => "socks5".into(),
        }
    }

    /// `raw/conn/NNNNNN.json`: a ClientHello as a browser sends one, taken apart. The
    /// numbers are real ones of TLS; the bytes behind them are made up.
    fn record(&self) -> Value {
        let alpn = if self.h2 { "h2" } else { "http/1.1" };
        let extensions: Vec<Value> = [
            (6682, None, 0),
            (0, Some("server_name"), self.host.len() + 5),
            (23, Some("extended_master_secret"), 0),
            (65281, Some("renegotiation_info"), 1),
            (10, Some("supported_groups"), 12),
            (11, Some("ec_point_formats"), 2),
            (35, Some("session_ticket"), 0),
            (16, Some("application_layer_protocol_negotiation"), 14),
            (5, Some("status_request"), 5),
            (13, Some("signature_algorithms"), 18),
            (18, Some("signed_certificate_timestamp"), 0),
            (51, Some("key_share"), 1263),
            (45, Some("psk_key_exchange_modes"), 2),
            (43, Some("supported_versions"), 7),
            (27, Some("compress_certificate"), 3),
            (17613, Some("application_settings"), 5),
            (65037, Some("encrypted_client_hello"), 186),
        ]
        .iter()
        .map(|(id, name, len): &(u64, Option<&str>, usize)| json!({"id": id, "name": name, "data": BASE64.encode(vec![0u8; *len])}))
        .collect();
        let (kind, profile, why) = self.identity;
        json!({
            "conn": self.id,
            "start": stamp(self.at),
            "end": Value::Null,
            "client": self.client,
            "process": self.process.map(|(pid, name)| json!({"pid": pid, "name": name, "path": format!("/Applications/{name}.app/Contents/MacOS/{name}")})),
            "target": format!("{}:443", self.host),
            "via": self.via(),
            "intercepted": self.intercepted,
            "alpn": alpn,
            "client_hello": {
                "raw": BASE64.encode(b"invented: a canned session has no handshake behind it"),
                "legacy_version": 771,
                "cipher_suites": [2570, 4865, 4866, 4867, 49195, 49199, 49196, 49200, 52393, 52392, 49171, 49172, 156, 157, 47, 53],
                "extensions": extensions,
                "sni": self.host,
                "alpn": ["h2", "http/1.1"],
                "supported_versions": [10794, 772, 771],
                "groups": [19018, 4588, 29, 23, 24],
                "signature_algorithms": [1027, 2052, 1025, 1283, 2053, 1281, 2054, 1537],
                "key_shares": [19018, 4588, 29],
                "ja3": "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17613-65037,4588-29-23-24,0",
                "ja3_hash": JA3_HASH,
                "ja4": JA4,
                "ja4_r": "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001b,0023,002b,002d,0033,44cd,fe0d,ff01_0403,0804,0401,0503,0805,0501,0806,0601",
            },
            "server": {"version": 772, "cipher_suite": 4865, "alpn": alpn, "certificate_der": [BASE64.encode(vec![0x30u8; 612])]},
            "h2": self.h2.then(|| json!({
                "settings": H2_SETTINGS,
                "window_update": H2_WINDOW,
                "priorities": [],
                "headers_priority": {"exclusive": true, "depends_on": 0, "weight": 255},
                "pseudo_order": ["m", "a", "s", "p"],
                "fingerprint": H2_FINGERPRINT,
            })),
            "identity": {"kind": kind, "profile": profile, "why": why},
        })
    }

    /// What its event log begins with: the handshake and, on HTTP/2, the connection's own
    /// frames.
    fn opening(&self) -> Vec<(u64, Value)> {
        let at = self.at;
        let tls = |after: u64, event: &str, fields: Value| {
            let mut line = json!({"t": stamp(at + after), "kind": "tls", "event": event});
            if let (Value::Object(line), Value::Object(fields)) = (&mut line, fields) {
                line.extend(fields);
            }
            (at + after, line)
        };
        let alpn = if self.h2 { "h2" } else { "http/1.1" };
        let mut events = vec![
            tls(0, "client_hello", json!({"dir": "in", "legacy_version": 771, "supported_versions": [10794, 772, 771], "sni": self.host, "alpn": ["h2", "http/1.1"], "ja3": JA3_HASH, "ja4": JA4})),
            tls(1, "server_hello", json!({"dir": "out", "version": 772, "cipher_suite": 4865, "extensions": [43, 51]})),
            tls(2, "certificate", json!({"dir": "out", "count": 1, "leaf_bytes": 612})),
            tls(4, "finished", json!({"version": 772, "cipher_suite": 4865, "alpn": alpn})),
        ];
        // Passed through: the proxy read the hello and nothing after it.
        if !self.intercepted {
            events.truncate(1);
            return events;
        }
        if self.h2 {
            let frame = |after: u64, dir: &str, kind: &str, flags: &[&str], length: usize, more: Value| {
                let mut line = json!({"t": stamp(at + after), "kind": "h2", "dir": dir, "stream": 0, "type": kind, "flags": flags, "length": length});
                if let (Value::Object(line), Value::Object(more)) = (&mut line, more) {
                    line.extend(more);
                }
                (at + after, line)
            };
            events.extend([
                frame(5, "in", "SETTINGS", &[], 24, json!({"settings": H2_SETTINGS, "ack": false})),
                frame(5, "in", "WINDOW_UPDATE", &[], 4, json!({"increment": H2_WINDOW})),
                frame(5, "out", "SETTINGS", &[], 18, json!({"settings": [[3, 100], [4, 1_048_576], [5, 16_384]], "ack": false})),
                frame(5, "out", "SETTINGS", &["ACK"], 0, json!({"settings": [], "ack": true})),
                frame(6, "in", "SETTINGS", &["ACK"], 0, json!({"settings": [], "ack": true})),
            ]);
        }
        events
    }
}

/// The messages of the canned WebSocket: when, from the client or not, what, and the payload.
fn socket_frames() -> Vec<(u64, bool, &'static str, Vec<u8>)> {
    let text = |t: &str| t.as_bytes().to_vec();
    vec![
        (12_070, true, "text", text(r#"{"type":"subscribe","channel":"listings","event":5521904}"#)),
        (12_092, false, "text", text(r#"{"type":"subscribed","channel":"listings","snapshot":{"available":412,"lowest":182.5,"sections":["A","B","C"]}}"#)),
        (13_510, false, "text", text(r#"{"type":"update","listing":{"id":"l1","row":"12","price":182.5,"left":2},"reason":"held","holder":"another buyer"}"#)),
        (14_200, false, "binary", font_file(48)),
        (15_000, true, "ping", Vec::new()),
        (15_004, false, "pong", Vec::new()),
        (16_820, false, "text", text(r#"{"type":"update","listing":{"id":"l1","row":"12","price":182.5,"left":0},"reason":"sold"}"#)),
        (18_400, true, "text", text(r#"{"type":"unsubscribe","channel":"listings"}"#)),
        (20_340, true, "close", vec![0x03, 0xe8]),
        (20_346, false, "close", vec![0x03, 0xe8]),
    ]
}

/// Writes the canned session into `dir`, which must not hold anything yet.
pub fn canned(dir: &Path) -> io::Result<()> {
    canned_as(dir, false, false)
}

/// The canned session as a proxy with WireGuard records it: the phone is a device that
/// joined the tunnel ("iPhone", at 10.77.0.2) and did more, a second device ("Pixel 8")
/// is there, and both sent UDP that was forwarded unread. Into `dir`, which must not hold
/// anything yet.
pub fn canned_with_devices(dir: &Path) -> io::Result<()> {
    canned_as(dir, true, false)
}

/// The canned session with HTTP/3 after it: a browser on this machine sent its QUIC to the
/// proxy's `--h3` listener, and three requests of one QUIC connection went on to the site
/// over HTTP/2 (`--h3-upstream h2`). Into `dir`, which must not hold anything yet.
pub fn canned_with_h3(dir: &Path) -> io::Result<()> {
    canned_as(dir, false, true)
}

/// The QUIC connection of [`canned_with_h3`], its client, and its second exchange (the first
/// is 16, the third 18).
pub const QUIC_CONN: u64 = 7;
const QUIC_CLIENT: &str = "127.0.0.1:61500";
pub const H3_MANIFEST: u64 = 17;
/// The same Chrome's QUIC hello as [`JA4`] is of its TCP one: the `q` JA4 the stage 6 spike
/// saw from Chrome 158.
pub const QUIC_JA4: &str = "q13d0312h3_55b375c5d22e_178839b6cec1";

#[rustfmt::skip]
const H3_EXCHANGES: [Canned; 3] = [
    Canned { conn: Some(QUIC_CONN), client: QUIC_CLIENT, method: "GET", url: "https://video.example.com/", h1: false, status: 200, content_type: "text/html; charset=utf-8", res_bytes: 18_204, ms: 142, at: 24_000 },
    Canned { conn: Some(QUIC_CONN), client: QUIC_CLIENT, method: "GET", url: "https://video.example.com/api/manifest.json", h1: false, status: 200, content_type: "application/json", res_bytes: 2_890, ms: 64, at: 24_310 },
    Canned { conn: Some(QUIC_CONN), client: QUIC_CLIENT, method: "GET", url: "https://video.example.com/media/seg-1.m4s", h1: false, status: 200, content_type: "video/mp4", res_bytes: 96_256, ms: 210, at: 24_420 },
];

/// What the proxy notes on each of them: how it went on (as `listener.rs` words it).
const H3_WENT_ON: &str = "the client spoke HTTP/3 to the proxy; the request went to the site over TCP in HTTP/2.0 (--h3-upstream h2)";

/// The transport parameters of Chrome's QUIC hello (stage 6 finding, Chrome 158), in hex as
/// the record keeps them: a GREASE version in `version_information`, and one GREASE
/// parameter (an id of the form 31 × N + 27).
#[rustfmt::skip]
const QUIC_PARAMETERS: [(u64, &str); 14] = [
    (0x01, "80007530"), (0x03, "45c0"), (0x04, "80f00000"), (0x05, "80600000"), (0x06, "80600000"), (0x07, "80600000"),
    (0x08, "4064"), (0x09, "4067"), (0x0f, ""), (0x20, "80010000"), (0x11, "00000001000000011a2a3a4a"),
    (0x3128, "4f524947"), (31 * 1000 + 27, "c3"), (0x0c, ""),
];

/// One exchange of the QUIC connection: HTTP/3 to the proxy, the header fields in the order
/// `h3` hands them over, on QUIC stream `stream`.
fn h3_exchange(session: &std::sync::Arc<Session>, c: &Canned, stream: u64) -> io::Result<()> {
    let (_, rest) = c.url.split_once("://").unwrap_or(("https", c.url));
    let host = rest.split(['/', '?']).next().unwrap_or_default().to_string();
    let path = &rest[host.len()..];
    let headers = vec![
        Header::new(":method", c.method.as_bytes()),
        Header::new(":scheme", b"https"),
        Header::new(":authority", host.as_bytes()),
        Header::new(":path", if path.is_empty() { b"/" } else { path.as_bytes() }),
        Header::new("sec-ch-ua", b"\"Chromium\";v=\"158\", \"Not.A/Brand\";v=\"24\", \"Google Chrome\";v=\"158\""),
        Header::new("sec-ch-ua-mobile", b"?0"),
        Header::new("sec-ch-ua-platform", b"\"macOS\""),
        Header::new("user-agent", b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"),
        Header::new("accept", b"*/*"),
        Header::new("accept-encoding", b"gzip, deflate, br, zstd"),
        Header::new("priority", b"u=1, i"),
    ];
    let mut x = session.begin(ExchangeMeta {
        client: c.client.into(),
        host,
        method: c.method.into(),
        url: c.url.into(),
        proto: "HTTP/3".into(),
        upstream: "mirror".into(),
        req_headers: headers,
        req_headers_normalised: true,
        req_head_raw: None,
        conn: c.conn,
        stream: Some(stream),
    })?;
    x.identity("nearest:chrome_149");
    let (mut headers, body) = answer(c);
    headers.push(Header::new("alt-svc", b"h3=\":443\"; ma=86400"));
    x.note(H3_WENT_ON);
    x.response_head(c.status, headers);
    x.response_body(&body)?;
    x.finish(Outcome::Complete)
}

/// `raw/conn/NNNNNN.json` of the QUIC connection, as the core writes one: the hello from the
/// client's first Initial, its connection IDs and transport parameters. Taken apart by hand;
/// the bytes behind it are made up.
fn quic_record() -> Value {
    let extensions: Vec<Value> = [(0, Some("server_name"), 22), (10, Some("supported_groups"), 10), (13, Some("signature_algorithms"), 20),
        (16, Some("application_layer_protocol_negotiation"), 5), (27, Some("compress_certificate"), 3), (43, Some("supported_versions"), 3),
        (45, Some("psk_key_exchange_modes"), 2), (51, Some("key_share"), 1258), (57, Some("quic_transport_parameters"), 92),
        (17613, Some("application_settings"), 5), (51764, None, 186), (65037, Some("encrypted_client_hello"), 186)]
    .iter()
    .map(|(id, name, len): &(u64, Option<&str>, usize)| json!({"id": id, "name": name, "data": BASE64.encode(vec![0u8; *len])}))
    .collect();
    json!({
        "conn": QUIC_CONN,
        "start": stamp(23_990),
        "end": Value::Null,
        "client": QUIC_CLIENT,
        "process": Value::Null,
        "target": Value::Null,
        "via": "h3",
        "intercepted": true,
        "alpn": "h3",
        "client_hello": {
            "raw": BASE64.encode(b"invented: a canned session has no handshake behind it"),
            "record_version": Value::Null,
            "legacy_version": 771,
            "cipher_suites": [4865, 4866, 4867],
            "extensions": extensions,
            "sni": "video.example.com",
            "alpn": ["h3"],
            "supported_versions": [772],
            "groups": [4588, 29, 23, 24],
            "signature_algorithms": [1027, 2052, 1025, 1283, 2053, 1281, 2054, 1537, 513],
            "key_shares": [4588, 29],
            "ja3": "771,4865-4866-4867,0-10-13-16-27-43-45-51-57-17613-51764-65037,4588-29-23-24,",
            "ja3_hash": "5d0d1c2b3a4f6e7d8c9b0a1f2e3d4c5b",
            "ja4": QUIC_JA4,
            "ja4_r": "q13d0312h3_1301,1302,1303_000a,000d,001b,002b,002d,0033,0039,44cd,ca34,fe0d_0403,0804,0401,0503,0805,0501,0806,0601,0201",
        },
        "server": {"version": 772, "cipher_suite": Value::Null, "alpn": "h3", "certificate_der": [BASE64.encode(vec![0x30u8; 598]), BASE64.encode(vec![0x30u8; 512])]},
        "h2": Value::Null,
        "identity": {"kind": "nearest", "profile": "chrome_149", "why": "an HTTP/3 client: the hello of its QUIC stack is not the one it sends over TCP, so it is shown as the nearest profile of its family"},
        "transport": "quic",
        "quic": {
            "version": "0x00000001",
            "dcid": "c2f7a91e04d3b865",
            "scid": "",
            "transport_parameters": QUIC_PARAMETERS.iter().map(|(id, hex)| json!([id, hex])).collect::<Vec<_>>(),
            "retry": false,
        },
    })
}

/// The event log of the QUIC connection: the handshake, the packets as they passed (a
/// client's first Initial in two datagrams, the proxy's answer coalesced), and at its end how
/// many more there were than were logged.
fn quic_events() -> Vec<(u64, Value)> {
    let at = 23_990;
    let packet = |after: u64, dir: &str, packet: &str, length: usize| (at + after, json!({"t": stamp(at + after), "kind": "quic", "dir": dir, "packet": packet, "length": length}));
    let mut events = vec![
        packet(0, "in", "initial", 1250),
        packet(0, "in", "initial", 1250),
        (at + 1, json!({"t": stamp(at + 1), "kind": "tls", "event": "client_hello", "dir": "in", "legacy_version": 771, "supported_versions": [772], "sni": "video.example.com", "alpn": ["h3"], "ja3": "5d0d1c2b3a4f6e7d8c9b0a1f2e3d4c5b", "ja4": QUIC_JA4})),
        packet(3, "out", "initial", 133),
        packet(3, "out", "handshake", 1067),
        packet(3, "out", "handshake", 1180),
        packet(4, "in", "initial", 1250),
        packet(5, "in", "handshake", 1250),
        (at + 6, json!({"t": stamp(at + 6), "kind": "tls", "event": "certificate", "dir": "out", "count": 2, "leaf_bytes": 598})),
        (at + 6, json!({"t": stamp(at + 6), "kind": "tls", "event": "finished", "version": 772, "cipher_suite": null, "alpn": "h3"})),
        packet(6, "out", "1rtt", 52),
    ];
    let mut t = 10;
    for (dir, length) in [("in", 133), ("in", 1004), ("out", 41), ("out", 1232), ("out", 1232), ("in", 37), ("out", 1232), ("out", 904), ("in", 37)] {
        events.push(packet(t, dir, "1rtt", length));
        t += 17;
    }
    events.push((at + 1_200, json!({"t": stamp(at + 1_200), "kind": "quic", "dir": "out", "packets": 71, "length": 84_318})));
    events.push((at + 1_200, json!({"t": stamp(at + 1_200), "kind": "quic", "dir": "in", "packets": 23, "length": 1_244})));
    events
}

fn canned_as(dir: &Path, devices: bool, h3: bool) -> io::Result<()> {
    let session = Session::create(dir)?;
    let device = |client: &'static str| if devices && client == PHONE { IPHONE } else { client };
    let connections: Vec<Connection> = CONNECTIONS
        .iter()
        .map(|conn| if devices && conn.client == PHONE { Connection { client: IPHONE, peer: Some("iPhone"), ..*conn } } else { *conn })
        .chain(DEVICE_CONNECTIONS.iter().copied().filter(|_| devices))
        .collect();
    // Lines the core writes from where a scene cannot reach, each with its moment: who the
    // connections belong to (two programs on this machine, and a phone the proxy cannot
    // look into), and the WebSocket's opening and end.
    let mut extra: Vec<(u64, Value)> = connections.iter().map(|conn| (conn.at, conn.line())).collect();
    // The event log of every connection, and the next stream of each.
    let mut events: HashMap<u64, Vec<(u64, Value)>> = connections.iter().map(|conn| (conn.id, conn.opening())).collect();
    let mut streams: HashMap<u64, u32> = HashMap::new();
    let mut stream = |conn: Option<u64>, h1: bool| {
        let next = streams.entry(conn.filter(|_| !h1)?).or_insert(1);
        *next += 2;
        Some(*next - 2)
    };

    // When each entry began, how long it took and how that time was spent, by its number:
    // the core stamps what it writes with the time it is written at, and a picture should
    // not change with the clock.
    let mut times: Vec<(u64, Option<u64>, Option<[f64; 4]>)> = Vec::new();
    for c in &EXCHANGES {
        let c = Canned { client: device(c.client), ..*c };
        exchange(&session, &c, stream(c.conn, c.h1), &mut events)?;
        times.push((c.at, Some(c.ms), Some(spent(&c))));
    }
    // A connection that is passed through unread, a WebSocket, and an exchange in flight.
    session.tunnel(TunnelRecord {
        client: if devices { "10.77.0.2:61003" } else { "192.168.1.23:61003" }.into(),
        host: "pinned.example.net".into(),
        reason: "passthrough".into(),
        via: None,
        conn: devices.then_some(7),
        up_bytes: 2_148,
        down_bytes: 317_440,
        ms: 12_400,
    })?;
    times.push((11_900, Some(12_400), None));
    let mut socket = session.begin(meta(CHROME_SOCKET, Some(6), None, "GET", "https://live.example.com/socket?room=5521904", true))?;
    socket.identity("mirrored");
    socket.response_head(101, vec![Header::new("upgrade", b"websocket"), Header::new("connection", b"Upgrade")]);
    let socket_seq = socket.seq();
    socket.finish(Outcome::Complete)?;
    times.push((12_050, Some(8_300), None));
    let passed = socket_frames();
    let mut log = String::new();
    for (at, from_client, opcode, payload) in &passed {
        let frame = json!({"t": stamp(*at), "dir": if *from_client { "in" } else { "out" }, "opcode": opcode, "fin": true, "rsv1": false,
            "masked": from_client, "length": payload.len(), "payload_b64": BASE64.encode(payload), "truncated": false});
        log.push_str(&frame.to_string());
        log.push('\n');
    }
    std::fs::create_dir_all(dir.join("raw/ws"))?;
    std::fs::write(dir.join(format!("raw/ws/{socket_seq:06}.jsonl")), log)?;
    let count = |from: bool| passed.iter().filter(|frame| frame.1 == from).count();
    let bytes = |from: bool| passed.iter().filter(|frame| frame.1 == from).map(|frame| frame.3.len()).sum::<usize>();
    extra.push((12_060, json!({"kind": "ws", "seq": socket_seq, "event": "open", "extensions": ""})));
    extra.push((20_350, json!({"kind": "ws", "seq": socket_seq, "event": "close", "frames_in": count(true), "frames_out": count(false), "bytes_in": bytes(true), "bytes_out": bytes(false), "code": 1000, "reason": ""})));
    let slow = Canned { conn: Some(1), client: CHROME, method: "GET", url: "https://shop.example.com/api/checkout/status", h1: false, status: 0, content_type: "", res_bytes: 0, ms: 0, at: 21_000 };
    let at = stream(slow.conn, slow.h1);
    let asked = meta(slow.client, slow.conn, at, slow.method, slow.url, slow.h1);
    if let Some(at) = at {
        frames(&slow, at, &asked.req_headers, &[], 0, events.entry(1).or_default());
    }
    // It never ends: not finished, and not dropped either (which would end it).
    std::mem::forget(session.begin(asked)?);
    times.push((21_000, None, None));
    // What the devices did besides, and the UDP they sent that was forwarded unread.
    for c in DEVICE_EXCHANGES.iter().filter(|_| devices) {
        exchange(&session, c, stream(c.conn, c.h1), &mut events)?;
        times.push((c.at, Some(c.ms), Some(spent(c))));
    }
    // The browser's HTTP/3: a QUIC connection at the `--h3` listener, and its requests.
    if h3 {
        extra.push((23_995, json!({"kind": "conn", "conn": QUIC_CONN, "client": QUIC_CLIENT, "process": null, "host": "video.example.com",
            "ja3": "5d0d1c2b3a4f6e7d8c9b0a1f2e3d4c5b", "ja4": QUIC_JA4, "h2": null, "identity": "nearest:chrome_149", "file": format!("tls/{QUIC_CONN:06}.txt"), "via": "h3", "transport": "quic"})));
        for (n, c) in H3_EXCHANGES.iter().enumerate() {
            // A client's own streams of a QUIC connection: 0, 4, 8, …
            h3_exchange(&session, c, n as u64 * 4)?;
            times.push((c.at, Some(c.ms), Some(spent(c))));
        }
    }
    if devices {
        let udp = |began: u64, peer: &str, dst: &str, [packets_out, packets_in, bytes_out, bytes_in]: [u64; 4]| {
            json!({"kind": "udp", "t": stamp(began), "peer": peer, "dst": dst, "packets_out": packets_out, "packets_in": packets_in, "bytes_out": bytes_out, "bytes_in": bytes_in})
        };
        extra.push((44_000, udp(11_420, "iPhone", "203.0.113.50:443", [412, 388, 61_204, 402_118])));
        extra.push((52_000, udp(21_410, "iPhone", "203.0.113.60:3478", [6, 6, 120, 240])));
        extra.push((53_000, udp(22_605, "Pixel 8", "203.0.113.50:443", [37, 41, 5_230, 48_996])));
    }
    drop(session);

    // What the proxy keeps of each connection: its record, the record as text, its events.
    std::fs::create_dir_all(dir.join("raw/conn"))?;
    std::fs::create_dir_all(dir.join("tls"))?;
    for conn in &connections {
        let record = conn.record();
        std::fs::write(dir.join(format!("raw/conn/{:06}.json", conn.id)), serde_json::to_vec_pretty(&record).map_err(io::Error::other)?)?;
        std::fs::write(dir.join(format!("tls/{:06}.txt", conn.id)), render::connection_text(&record))?;
        let mut lines = events.remove(&conn.id).unwrap_or_default();
        lines.sort_by_key(|(at, _)| *at);
        let log: String = lines.into_iter().map(|(_, line)| line.to_string() + "\n").collect();
        std::fs::write(dir.join(format!("raw/conn/{:06}.events.jsonl", conn.id)), log)?;
    }
    if h3 {
        let record = quic_record();
        std::fs::write(dir.join(format!("raw/conn/{QUIC_CONN:06}.json")), serde_json::to_vec_pretty(&record).map_err(io::Error::other)?)?;
        std::fs::write(dir.join(format!("tls/{QUIC_CONN:06}.txt")), render::connection_text(&record))?;
        let log: String = quic_events().into_iter().map(|(_, line)| line.to_string() + "\n").collect();
        std::fs::write(dir.join(format!("raw/conn/{QUIC_CONN:06}.events.jsonl")), log)?;
    }
    restamp(dir, &times, &extra)
}

/// One canned exchange, from its beginning to its end; `at` is its stream, on HTTP/2.
fn exchange(session: &std::sync::Arc<Session>, c: &Canned, at: Option<u32>, events: &mut HashMap<u64, Vec<(u64, Value)>>) -> io::Result<()> {
    let asked = meta(c.client, c.conn, at, c.method, c.url, c.h1);
    let request = asked.req_headers.clone();
    let mut x = session.begin(asked)?;
    if c.method == "POST" {
        x.request_body(POSTED)?;
    }
    let (headers, body) = if c.status == 0 { (Vec::new(), Vec::new()) } else { answer(c) };
    if let (Some(conn), Some(at)) = (c.conn, at) {
        frames(c, at, &request, &headers, body.len(), events.entry(conn).or_default());
    }
    if c.status == 0 {
        x.finish(Outcome::Failed("upstream: connection reset by peer".into()))?;
    } else {
        x.identity(if c.h1 { "plain" } else { "mirrored" });
        x.response_head(c.status, headers);
        x.response_body(&body)?;
        x.finish(Outcome::Complete)?;
    }
    Ok(())
}

/// Writes the index again with scripted times in place of the clock's, and with the lines
/// the core writes from where a scene cannot reach (connections, WebSockets) in their
/// place; and gives every exchange's own record the same times.
fn restamp(dir: &Path, times: &[(u64, Option<u64>, Option<[f64; 4]>)], extra: &[(u64, Value)]) -> io::Result<()> {
    let path = dir.join("index.jsonl");
    // Each line with the moment it is written at: a beginning when the exchange begins, an
    // end when it ends, a tunnel when it closes.
    let mut lines: Vec<(u64, String)> = extra.iter().map(|(at, line)| (*at, line.to_string())).collect();
    for line in std::fs::read_to_string(&path)?.lines() {
        let mut line: Value = serde_json::from_str(line).map_err(io::Error::other)?;
        let seq = line["seq"].as_u64().unwrap_or(0);
        let Some(&(at, took, _)) = times.get(seq.wrapping_sub(1) as usize) else { continue };
        line["t"] = stamp(at).into();
        let written = if line["kind"] == "begin" { at } else { at + took.unwrap_or(0) };
        if line["kind"] != "begin"
            && let Some(took) = took
        {
            line["ms"] = took.into();
        }
        lines.push((written, line.to_string()));
    }
    lines.sort_by_key(|(at, _)| *at);
    let index: String = lines.into_iter().map(|(_, line)| line + "\n").collect();
    std::fs::write(path, index)?;

    for (number, &(at, took, spent)) in times.iter().enumerate() {
        let path = dir.join(format!("raw/{:06}.json", number + 1));
        // A tunnel has no record of its own.
        let Ok(record) = std::fs::read_to_string(&path) else { continue };
        let mut record: Value = serde_json::from_str(&record).map_err(io::Error::other)?;
        let answered = record["status"].as_u64().unwrap_or(0) != 0;
        record["start"] = stamp(at).into();
        record["end"] = took.map(|took| stamp(at + took)).into();
        record["headers_at"] = Value::Null;
        record["timings"] = json!({"blocked": 2.0, "dns": null, "connect": null, "tls": null, "send": 0.5, "wait": null, "receive": null});
        if let Some([blocked, send, wait, receive]) = spent.filter(|_| answered) {
            record["headers_at"] = stamp(at + (blocked + send + wait) as u64).into();
            record["timings"] = json!({"blocked": blocked, "dns": null, "connect": null, "tls": null, "send": send, "wait": wait, "receive": receive});
            // An address of the range kept for examples.
            record["remote_addr"] = format!("203.0.113.{}:443", 10 + number).into();
        } else if answered {
            // The WebSocket: answered at once, and open for as long as it took.
            record["headers_at"] = stamp(at + 12).into();
            record["timings"] = json!({"blocked": 2.0, "dns": null, "connect": null, "tls": null, "send": 0.5, "wait": 9.5, "receive": null});
        }
        std::fs::write(&path, serde_json::to_vec_pretty(&record).map_err(io::Error::other)?)?;
    }
    Ok(())
}
