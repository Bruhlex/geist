//! A canned session, so the window can be looked at without a proxy and without traffic:
//! `cargo run -p geist-window -- --scene proxy-sequence --snap out.png`.
//!
//! The session is written by the core itself into a temporary directory, so its files are
//! what a real one has. Everything in it is invented: the hosts are `example.*` names, the
//! programs and their numbers are made up, and no cookie or credential is anybody's.

use std::io;
use std::path::Path;

use rune::TextEdit;
use serde_json::{Value, json};
use geist_core::http1::Header;
use geist_core::marks;
use geist_core::session::{ExchangeMeta, ExchangeWriter, Outcome, Session, TunnelRecord};

use crate::model::View;
use crate::window::{Origin, Status, Tab, WinState};

pub const SCENES: &[(&str, fn(&mut WinState))] = &[
    // The window's own proxy has just started and nothing has gone through it yet.
    ("proxy-empty", |s| {
        s.status = Status { origin: Origin::Own, address: "127.0.0.1:8888".into(), ..Status::default() };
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
        s.select(Some(3));
    }),
    // The proxy the window was attached to has gone; what it recorded is still there.
    ("proxy-stopped", |s| {
        fill(s);
        s.status.origin = Origin::Attached;
        s.model.set_stopped();
        s.select(Some(15));
    }),
];

/// The canned session in a temporary directory of the scene's own, as a proxy the window
/// is attached to would be showing it.
fn fill(s: &mut WinState) {
    let made = tempfile::tempdir().and_then(|tmp| {
        let dir = tmp.path().join("session");
        canned(&dir)?;
        let shown = WinState::of_session(&dir)?;
        Ok((tmp, shown))
    });
    match made {
        Ok((tmp, shown)) => {
            *s = shown;
            s.status = Status { origin: Origin::Attached, address: "127.0.0.1:8888".into(), api: Some("http://127.0.0.1:7777".into()), ..Status::default() };
            s.scene = Some(tmp);
        }
        Err(e) => s.status.error = format!("the canned session could not be written: {e}"),
    }
}

/// What one canned exchange is: who asked, what for, and how it went.
struct Canned {
    conn: Option<u64>,
    client: &'static str,
    method: &'static str,
    url: &'static str,
    h1: bool,
    /// `0`: it failed before any answer came.
    status: u16,
    content_type: &'static str,
    res_bytes: usize,
    ms: u64,
    /// Milliseconds after the session began.
    at: u64,
}

const CHROME: &str = "127.0.0.1:52011";
const CHROME_CDN: &str = "127.0.0.1:52012";
const CURL: &str = "127.0.0.1:52040";
const PHONE: &str = "192.168.1.23:61002";

#[rustfmt::skip]
const EXCHANGES: [Canned; 12] = [
    Canned { conn: Some(1), client: CHROME, method: "GET", url: "https://shop.example.com/", h1: false, status: 200, content_type: "text/html; charset=utf-8", res_bytes: 49_254, ms: 310, at: 0 },
    Canned { conn: Some(1), client: CHROME, method: "GET", url: "https://shop.example.com/assets/app.3f9a1c.js", h1: false, status: 200, content_type: "text/javascript", res_bytes: 217_088, ms: 88, at: 340 },
    Canned { conn: Some(1), client: CHROME, method: "GET", url: "https://shop.example.com/api/event/5521904/listings?sort=price&quantity=2", h1: false, status: 200, content_type: "application/json", res_bytes: 3_482, ms: 128, at: 610 },
    Canned { conn: Some(1), client: CHROME, method: "POST", url: "https://shop.example.com/api/cart", h1: false, status: 201, content_type: "application/json", res_bytes: 1_240, ms: 182, at: 2_150 },
    Canned { conn: Some(2), client: CHROME_CDN, method: "GET", url: "https://cdn.example.net/img/hero.png", h1: false, status: 200, content_type: "image/png", res_bytes: 98_304, ms: 61, at: 2_180 },
    Canned { conn: Some(2), client: CHROME_CDN, method: "GET", url: "https://cdn.example.net/fonts/inter-var.woff2", h1: false, status: 304, content_type: "font/woff2", res_bytes: 0, ms: 22, at: 2_195 },
    Canned { conn: Some(1), client: CHROME, method: "GET", url: "https://shop.example.com/event/5521904/checkout", h1: false, status: 403, content_type: "application/json", res_bytes: 1_126, ms: 95, at: 4_020 },
    Canned { conn: Some(3), client: "127.0.0.1:52013", method: "POST", url: "https://geo.captcha.example.org/interstitial/", h1: false, status: 200, content_type: "application/json", res_bytes: 412, ms: 140, at: 4_300 },
    Canned { conn: None, client: CURL, method: "GET", url: "http://api.example.org/v1/status", h1: true, status: 200, content_type: "application/json", res_bytes: 87, ms: 35, at: 6_000 },
    Canned { conn: Some(4), client: "127.0.0.1:52041", method: "POST", url: "https://api.example.org/v1/orders", h1: true, status: 500, content_type: "text/plain", res_bytes: 21, ms: 1_412, at: 7_250 },
    Canned { conn: Some(4), client: "127.0.0.1:52041", method: "GET", url: "https://api.example.org/v1/orders/7781", h1: true, status: 0, content_type: "", res_bytes: 0, ms: 30_002, at: 9_100 },
    Canned { conn: Some(5), client: PHONE, method: "GET", url: "https://m.example.com/feed?page=1", h1: false, status: 200, content_type: "application/json", res_bytes: 18_730, ms: 240, at: 11_400 },
];

fn meta(client: &str, conn: Option<u64>, method: &str, url: &str, h1: bool) -> ExchangeMeta {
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
        stream: None,
    }
}

/// A body of `len` bytes that reads as what `content_type` says.
fn body(content_type: &str, len: usize) -> Vec<u8> {
    let unit: &[u8] = match content_type {
        t if t.contains("json") => br#"{"id":"l1","row":"12","price":182.5,"fees":true},"#,
        t if t.contains("html") => b"<li class=\"listing\">Row 12, two seats</li>\n",
        t if t.contains("javascript") => b"export const listing=(row,price)=>({row,price});\n",
        t if t.starts_with("text/") => b"internal server error\n",
        _ => &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d, 0xff, 0xd8, 0x00, 0x7f],
    };
    unit.iter().copied().cycle().take(len).collect()
}

fn finish(mut x: ExchangeWriter, c: &Canned) -> io::Result<()> {
    if c.method == "POST" {
        x.request_body(br#"{"listing_id":"l1","quantity":2,"fees":true}"#)?;
    }
    if c.status == 0 {
        return x.finish(Outcome::Failed("upstream: connection reset by peer".into()));
    }
    x.identity(if c.h1 { "plain" } else { "mirrored" });
    let mut headers = vec![Header::new("content-type", c.content_type.as_bytes())];
    if c.status == 201 {
        headers.push(Header::new("set-cookie", b"cart=demo-1111; Path=/; Secure; HttpOnly"));
    }
    x.response_head(c.status, headers);
    x.response_body(&body(c.content_type, c.res_bytes))?;
    x.finish(Outcome::Complete)
}

/// Writes the canned session into `dir`, which must not hold anything yet.
pub fn canned(dir: &Path) -> io::Result<()> {
    let session = Session::create(dir)?;
    // Who the connections belong to, as the proxy says it once it has looked: two programs
    // on this machine, and a phone it cannot look into.
    let conn = |id: u64, client: &str, process: Option<(u32, &str)>, host: &str, identity: &str| {
        json!({"kind": "conn", "conn": id, "client": client,
            "process": process.map(|(pid, name)| json!({"pid": pid, "name": name, "path": format!("/Applications/{name}.app/Contents/MacOS/{name}")})),
            "host": host, "ja3": "0f3b6ad1e4f1c0d6a2b1c7e9d8f4a3b2", "ja4": "t13d1516h2_8daaf6152771_02713d6af862",
            "h2": Value::Null, "identity": identity, "file": format!("tls/{id:06}.txt")})
    };
    let mut extra: Vec<(u64, Value)> = vec![
        (0, conn(1, CHROME, Some((4211, "Google Chrome")), "shop.example.com", "mirrored")),
        (2_170, conn(2, CHROME_CDN, Some((4211, "Google Chrome")), "cdn.example.net", "mirrored")),
        (4_290, conn(3, "127.0.0.1:52013", Some((4211, "Google Chrome")), "geo.captcha.example.org", "nearest:chrome_149")),
        (7_240, conn(4, "127.0.0.1:52041", Some((5120, "curl")), "api.example.org", "plain")),
        (11_390, conn(5, PHONE, None, "m.example.com", "nearest:safari_ios_18")),
    ];

    // When each entry began and how long it took, by its number: the core stamps what it
    // writes with the time it is written at, and a picture should not change with the clock.
    let mut times: Vec<(u64, Option<u64>)> = Vec::new();
    for c in &EXCHANGES {
        finish(session.begin(meta(c.client, c.conn, c.method, c.url, c.h1))?, c)?;
        times.push((c.at, Some(c.ms)));
    }
    // A connection that is passed through unread, a WebSocket, and an exchange in flight.
    session.tunnel(TunnelRecord {
        client: "192.168.1.23:61003".into(),
        host: "pinned.example.net".into(),
        reason: "passthrough".into(),
        via: None,
        conn: None,
        up_bytes: 2_148,
        down_bytes: 317_440,
        ms: 12_400,
    })?;
    times.push((11_900, Some(12_400)));
    let mut socket = session.begin(meta(CHROME, Some(1), "GET", "https://live.example.com/socket?room=5521904", true))?;
    socket.identity("mirrored");
    socket.response_head(101, vec![Header::new("upgrade", b"websocket"), Header::new("connection", b"Upgrade")]);
    let socket_seq = socket.seq();
    socket.finish(Outcome::Complete)?;
    times.push((12_050, Some(8_300)));
    extra.push((12_060, json!({"kind": "ws", "seq": socket_seq, "event": "open", "extensions": "permessage-deflate"})));
    extra.push((20_350, json!({"kind": "ws", "seq": socket_seq, "event": "close", "frames_in": 14, "frames_out": 31, "bytes_in": 612, "bytes_out": 9_120, "code": 1000, "reason": ""})));
    let slow = session.begin(meta(CHROME, Some(1), "GET", "https://shop.example.com/api/checkout/status", false))?;
    // It never ends: not finished, and not dropped either (which would end it).
    std::mem::forget(slow);
    times.push((21_000, None));
    drop(session);

    restamp(dir, &times, &extra)
}

/// Writes the index again with scripted times in place of the clock's, and with the lines
/// the core writes from where a scene cannot reach (connections, WebSockets) in their place.
fn restamp(dir: &Path, times: &[(u64, Option<u64>)], extra: &[(u64, Value)]) -> io::Result<()> {
    let stamp = |ms: u64| format!("2026-11-30T10:{:02}:{:02}.{:03}+01:00", 14 + ms / 60_000, ms / 1000 % 60, ms % 1000);
    let path = dir.join("index.jsonl");
    // Each line with the moment it is written at: a beginning when the exchange begins, an
    // end when it ends, a tunnel when it closes.
    let mut lines: Vec<(u64, String)> = extra.iter().map(|(at, line)| (*at, line.to_string())).collect();
    for line in std::fs::read_to_string(&path)?.lines() {
        let mut line: Value = serde_json::from_str(line).map_err(io::Error::other)?;
        let seq = line["seq"].as_u64().unwrap_or(0);
        let Some(&(at, took)) = times.get(seq.wrapping_sub(1) as usize) else { continue };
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
    std::fs::write(path, index)
}
