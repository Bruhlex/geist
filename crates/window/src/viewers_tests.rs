//! What the detail pane shows of an exchange, before any of it is drawn: which viewer a
//! body gets, what a viewer makes of bytes that are huge, binary or not what their header
//! says, and what each tab reads out of a session. Every session here is written by the
//! core into a temporary directory; nothing listens and nothing is sent.

use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use geist_core::http1::Header;
use geist_core::session::{ExchangeMeta, Outcome, RawExchange, Session, SessionReader, Timings};

use crate::demo;
use crate::detail::{Loaded, Pane};
use crate::viewers::{self, Content, HEX_CAP, Kind, Page, VIEW_CAP, ViewState, Viewer, WORKER_ABOVE};
use crate::window::Tab;

const PNG: [u8; 16] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d, b'I', b'H', b'D', b'R'];

fn headers(pairs: &[(&str, &str)]) -> Vec<Header> {
    pairs.iter().map(|(name, value)| Header::new(name, value.as_bytes())).collect()
}

/// `raw/NNNNNN.json` of an exchange with these headers, as the core would have read it.
fn raw(url: &str, req: &[(&str, &str)], res: &[(&str, &str)]) -> RawExchange {
    let pairs = |list: &[(&str, &str)]| list.iter().map(|(name, value)| json!([name, value])).collect::<Vec<_>>();
    serde_json::from_value(json!({
        "seq": 1, "start": "2026-11-30T10:14:00.000+01:00", "headers_at": null, "end": null,
        "client": "127.0.0.1:50000", "host": "example.com", "method": "GET", "url": url, "proto": "HTTP/2.0", "upstream": "mirror",
        "req_headers": pairs(req), "req_headers_normalised": false, "status": 200,
        "res_headers": pairs(res), "res_headers_normalised": true,
        "req_bytes": 0, "res_bytes": 0, "outcome": "complete", "error": null, "notes": [],
    }))
    .unwrap()
}

fn meta(method: &str, url: &str, req: &[(&str, &str)]) -> ExchangeMeta {
    ExchangeMeta {
        client: "127.0.0.1:50000".into(),
        host: "example.com".into(),
        method: method.into(),
        url: url.into(),
        proto: "HTTP/2.0".into(),
        upstream: "mirror".into(),
        req_headers: headers(req),
        req_headers_normalised: false,
        req_head_raw: None,
        conn: None,
        stream: None,
    }
}

/// A session of one exchange: what was asked with which body, and what came back.
fn session(method: &str, url: &str, req: &[(&str, &str)], req_body: &[u8], res: &[(&str, &str)], res_body: &[u8]) -> (tempfile::TempDir, SessionReader) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    let session = Session::create(&dir).unwrap();
    let mut x = session.begin(meta(method, url, req)).unwrap();
    x.request_body(req_body).unwrap();
    x.response_head(200, headers(res));
    x.response_body(res_body).unwrap();
    x.finish(Outcome::Complete).unwrap();
    drop(session);
    (tmp, Session::open(&dir).unwrap())
}

fn response_page(reader: &SessionReader, viewer: Viewer) -> Page {
    viewers::page(reader, 1, None, Tab::Response, &ViewState { response: viewer, ..ViewState::default() })
}

fn text_of(page: &Page) -> &str {
    match &page.content {
        Content::Text(text) | Content::Head(text) | Content::Nothing(text) => text,
        other => panic!("not text: {other:?}"),
    }
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(bytes).unwrap();
    enc.finish().unwrap()
}

fn canned() -> (tempfile::TempDir, SessionReader) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    demo::canned(&dir).unwrap();
    (tmp, Session::open(&dir).unwrap())
}

#[test]
fn json_is_recognised_without_a_content_type() {
    assert_eq!(viewers::kind_of(None, br#"{"a":[1,2,{"b":null}]}"#), Kind::Json);
    assert_eq!(viewers::kind_of(None, b"  [1, 2]\n"), Kind::Json);
    // The header says otherwise and the bytes are JSON all the same.
    assert_eq!(viewers::kind_of(Some("text/plain"), br#"{"a":1}"#), Kind::Json);
    assert_eq!(viewers::kind_of(Some("application/octet-stream"), br#"[{"a":1}]"#), Kind::Json);
    // The header says JSON and the bytes are not.
    assert_eq!(viewers::kind_of(Some("application/json"), b"<html>503</html>"), Kind::Text);
    assert_eq!(viewers::kind_of(Some("application/json; charset=utf-8"), br#"{"a":1} and more"#), Kind::Text);
    // A bare number or word is JSON only where the header says so.
    assert_eq!(viewers::kind_of(None, b"12"), Kind::Text);
    assert_eq!(viewers::kind_of(Some("application/json"), b"12"), Kind::Json);
    assert_eq!(viewers::kind_of(Some("application/problem+json"), b"\"no\""), Kind::Json);
    assert_eq!(viewers::kind_of(None, b"hello"), Kind::Text);
    assert_eq!(viewers::kind_of(None, b""), Kind::Text);

    assert_eq!(viewers::kind_of(Some("application/x-www-form-urlencoded; charset=UTF-8"), b"a=1&b=2"), Kind::Form);
    // Nothing but the header says a body is a form: `a=1` alone is text.
    assert_eq!(viewers::kind_of(None, b"a=1&b=2"), Kind::Text);

    // And through a session: no content type at all, and the JSON viewer is offered.
    let (_tmp, reader) = session("GET", "https://example.com/", &[], b"", &[], br#"{"listing":{"row":"12"}}"#);
    let page = response_page(&reader, Viewer::Json);
    assert_eq!(page.choices, [Viewer::Headers, Viewer::Json, Viewer::Text, Viewer::Hex]);
    assert_eq!(page.viewer, Viewer::Json);
    assert_eq!(text_of(&page), "{\n  \"listing\": {\n    \"row\": \"12\"\n  }\n}");
    let (label, copied) = page.copy.as_ref().unwrap();
    assert_eq!((*label, &**copied), ("Copy JSON", text_of(&page)));
    // As text it is what was sent.
    assert_eq!(text_of(&response_page(&reader, Viewer::Text)), r#"{"listing":{"row":"12"}}"#);
}

#[test]
fn viewer_falls_back_to_hex_for_bytes_that_are_not_text() {
    for (content_type, bytes) in [
        (Some("application/json"), &[0xff, 0xfe, 0x00, 0x01][..]),
        (Some("text/plain"), b"nul\0inside"),
        (None, &[0xc3, 0x28, 0x80, 0x80]),
        (Some("application/x-www-form-urlencoded"), &[b'a', b'=', 0xff]),
    ] {
        assert_eq!(viewers::kind_of(content_type, bytes), Kind::Hex, "{content_type:?} {bytes:?}");
    }
    // An image is told by its first bytes, whatever the header says; a header alone makes none.
    assert_eq!(viewers::kind_of(Some("text/plain"), &PNG), Kind::Image);
    assert_eq!(viewers::kind_of(None, &[0xff, 0xd8, 0xff, 0xe0, 0, 0x10, b'J', b'F', b'I', b'F']), Kind::Image);
    assert_eq!(viewers::kind_of(None, b"GIF89a\x01\x00\x01\x00"), Kind::Image);
    assert_eq!(viewers::kind_of(None, b"RIFF\x24\x00\x00\x00WEBPVP8 "), Kind::Image);
    assert_eq!(viewers::kind_of(Some("image/png"), b"not found"), Kind::Text);
    assert_eq!(viewers::kind_of(Some("image/png"), &[0, 1, 2, 3]), Kind::Hex);
    // UTF-8 that is not ASCII is text.
    assert_eq!(viewers::kind_of(None, "Grüße, 世界".as_bytes()), Kind::Text);

    let dump = viewers::hex(&PNG);
    assert_eq!(dump, "00000000  89 50 4e 47 0d 0a 1a 0a  00 00 00 0d 49 48 44 52  |.PNG........IHDR|\n");
    assert_eq!(
        viewers::hex(b"0123456789abcdefXYZ\x7f\xff"),
        "00000000  30 31 32 33 34 35 36 37  38 39 61 62 63 64 65 66  |0123456789abcdef|\n\
         00000010  58 59 5a 7f ff                                    |XYZ..|\n"
    );
    assert_eq!(viewers::hex(b""), "");

    // The header says JSON, the body is not text: whichever viewer was asked for, hex is shown.
    let (_tmp, reader) = session("GET", "https://example.com/", &[], b"", &[("content-type", "application/json")], &[0xff, 0xfe, 0x00, 0x01, 0x02]);
    for asked in [Viewer::Json, Viewer::Text, Viewer::Image, Viewer::Form] {
        let page = response_page(&reader, asked);
        assert_eq!(page.choices, [Viewer::Headers, Viewer::Hex], "{asked:?}");
        assert_eq!(page.viewer, Viewer::Hex, "{asked:?}");
        assert_eq!(text_of(&page), "00000000  ff fe 00 01 02                                    |.....|\n");
    }
    // Headers are always there to go back to.
    assert_eq!(response_page(&reader, Viewer::Headers).viewer, Viewer::Headers);
    // Text that is cut in the middle of a character is still read as text, to its last whole one.
    assert_eq!(viewers::text(&"é".as_bytes()[..1]), (String::new(), false));
    assert_eq!(viewers::text(&[b'o', b'k', 0xff, b'!']), ("ok\u{fffd}!".to_string(), false));
}

#[test]
fn viewer_caps_what_it_renders() {
    // Three bytes a character: the cut may not land inside one.
    let long = "€".repeat(VIEW_CAP);
    let (shown, cut) = viewers::text(long.as_bytes());
    assert!(cut);
    assert!(shown.len() <= VIEW_CAP && shown.len() > VIEW_CAP - 4, "{}", shown.len());
    assert!(shown.chars().all(|c| c == '€'));
    let (shown, cut) = viewers::text(&vec![b'a'; VIEW_CAP]);
    assert_eq!((shown.len(), cut), (VIEW_CAP, false));

    let megabyte = vec![0u8; 1 << 20];
    let dump = viewers::hex(&megabyte);
    assert_eq!(dump.lines().count(), HEX_CAP / 16);
    assert!(dump.len() < VIEW_CAP * 2, "{}", dump.len());

    // A megabyte of text: the page lays out the cap, says so, and copies all of it.
    let body: Vec<u8> = b"line of a long log\n".iter().copied().cycle().take(1 << 20).collect();
    let (_tmp, reader) = session("GET", "https://example.com/log", &[], b"", &[("content-type", "text/plain")], &body);
    let page = response_page(&reader, Viewer::Text);
    assert_eq!(text_of(&page).len(), VIEW_CAP);
    assert!(page.notes.iter().any(|note| note == "showing the first 256.0 KB of 1.0 MB"), "{:?}", page.notes);
    assert_eq!(page.copy.as_ref().unwrap().1.len(), 1 << 20);
    let page = response_page(&reader, Viewer::Hex);
    assert_eq!(text_of(&page).lines().count(), HEX_CAP / 16);
    assert!(page.notes.iter().any(|note| note == "showing the first 64.0 KB of 1.0 MB"), "{:?}", page.notes);

    // JSON that is far too large to lay out is cut after it is indented, and says so too.
    let items: Vec<String> = (0..40_000).map(|i| format!(r#"{{"id":{i},"row":"12"}}"#)).collect();
    let json = format!("[{}]", items.join(","));
    let (_tmp, reader) = session("GET", "https://example.com/all", &[], b"", &[("content-type", "application/json")], json.as_bytes());
    let page = response_page(&reader, Viewer::Json);
    assert!(text_of(&page).starts_with("[\n  {\n    \"id\": 0,"));
    assert!(text_of(&page).len() <= VIEW_CAP);
    assert!(page.notes.iter().any(|note| note.starts_with("showing the first 256.0 KB of ")), "{:?}", page.notes);

    // A query of ten thousand pairs is a table of a thousand lines and a note.
    let url = format!("https://example.com/?{}", (0..10_000).map(|i| format!("k{i}=v")).collect::<Vec<_>>().join("&"));
    let (_tmp, reader) = session("GET", &url, &[], b"", &[], b"");
    let page = viewers::page(&reader, 1, None, Tab::Request, &ViewState { request: Viewer::Query, ..ViewState::default() });
    let Content::Table(groups) = &page.content else { panic!("{:?}", page.content) };
    assert_eq!(groups[0].rows.len(), viewers::TABLE_CAP);
    assert!(page.notes.iter().any(|note| note == "showing the first 1000 of 10000"), "{:?}", page.notes);
}

#[test]
fn gzip_brotli_and_zstd_bodies_are_shown_decoded() {
    let plain = br#"{"listings":[{"id":"l1","row":"12","price":182.5}]}"#;
    let brotli = {
        let mut out = Vec::new();
        brotli::CompressorWriter::new(&mut out, 4096, 5, 22).write_all(plain).unwrap();
        out
    };
    let deflate = {
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(plain).unwrap();
        enc.finish().unwrap()
    };
    for (coding, name, sent) in [
        ("gzip", "gzip", gzip(plain)),
        ("GZIP ", "gzip", gzip(plain)),
        ("br", "br", brotli),
        ("zstd", "zstd", zstd::encode_all(&plain[..], 3).unwrap()),
        ("deflate", "deflate", deflate),
    ] {
        assert_ne!(sent, plain, "{coding}");
        let exchange = raw("https://example.com/", &[], &[("content-type", "application/json"), ("Content-Encoding", coding)]);
        let decoded = viewers::decoded(&exchange, &sent, true);
        assert_eq!(decoded.bytes, plain, "{coding}");
        assert_eq!(decoded.note.as_deref(), Some(format!("decoded from {name} ({} B as sent)", sent.len()).as_str()), "{coding}");
        // The request's body goes by the request's headers.
        let decoded = viewers::decoded(&exchange, &sent, false);
        assert_eq!((decoded.bytes, decoded.note), (sent.clone(), None), "{coding}");
        let exchange = raw("https://example.com/", &[("content-encoding", coding)], &[]);
        assert_eq!(viewers::decoded(&exchange, &sent, false).bytes, plain, "{coding}");
    }

    // Shown: the viewer is chosen by what the body decodes to, and the hex is of that too.
    let (_tmp, reader) = session("GET", "https://example.com/", &[], b"", &[("content-encoding", "gzip")], &gzip(plain));
    let page = response_page(&reader, Viewer::Json);
    assert_eq!(page.choices, [Viewer::Headers, Viewer::Json, Viewer::Text, Viewer::Hex]);
    assert!(text_of(&page).starts_with("{\n  \"listings\": ["));
    assert!(page.notes.iter().any(|note| note.starts_with("decoded from gzip (")), "{:?}", page.notes);
    assert!(text_of(&response_page(&reader, Viewer::Hex)).starts_with("00000000  7b 22 6c 69 73 74 69 6e"));
}

#[test]
fn a_body_that_does_not_decode_is_shown_raw_with_a_note() {
    let exchange = raw("https://example.com/", &[], &[("content-encoding", "gzip")]);
    let decoded = viewers::decoded(&exchange, b"plain after all", true);
    assert_eq!(decoded.bytes, b"plain after all");
    assert_eq!(decoded.note.as_deref(), Some("content-encoding says gzip, but the body did not decode: shown as sent"));
    // Half of a gzip body (the exchange was cut short) does not decode either.
    let whole = gzip(&[b'x'; 5000]);
    let half = &whole[..whole.len() / 2];
    let decoded = viewers::decoded(&exchange, half, true);
    assert_eq!(decoded.bytes, half);
    assert!(decoded.note.unwrap().contains("did not decode"));
    // A coding this cannot undo.
    let exchange = raw("https://example.com/", &[], &[("content-encoding", "compress")]);
    let decoded = viewers::decoded(&exchange, b"\x1f\x9d\x90", true);
    assert_eq!(decoded.bytes, b"\x1f\x9d\x90");
    assert_eq!(decoded.note.as_deref(), Some("content-encoding compress is not undone here: shown as sent"));
    // No coding, no note; and an empty body is not complained about.
    let exchange = raw("https://example.com/", &[], &[("content-type", "text/plain")]);
    assert_eq!(viewers::decoded(&exchange, b"hello", true).note, None);
    let exchange = raw("https://example.com/", &[], &[("content-encoding", "gzip")]);
    assert_eq!(viewers::decoded(&exchange, b"", true).note, None);

    let (_tmp, reader) = session("GET", "https://example.com/", &[], b"", &[("content-encoding", "br"), ("content-type", "text/plain")], b"plain after all");
    let page = response_page(&reader, Viewer::Text);
    assert_eq!(text_of(&page), "plain after all");
    assert_eq!(page.notes, ["content-encoding says br, but the body did not decode: shown as sent"]);
}

#[test]
fn query_and_form_keep_order_and_duplicates() {
    let pairs = |list: &[(&str, &str)]| list.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect::<Vec<_>>();
    assert_eq!(
        viewers::query("https://shop.example.com/api/listings?sort=price&quantity=2&sort=row&empty=&flag&q=two+seats%20%26%20more&caf%C3%A9=%E2%82%AC#top"),
        pairs(&[("sort", "price"), ("quantity", "2"), ("sort", "row"), ("empty", ""), ("flag", ""), ("q", "two seats & more"), ("café", "€")])
    );
    assert_eq!(viewers::query("https://example.com/path"), pairs(&[]));
    assert_eq!(viewers::query("https://example.com/path?"), pairs(&[]));
    assert_eq!(viewers::query("/relative?a=1&&b=2"), pairs(&[("a", "1"), ("b", "2")]));
    // A value with `=` in it, a percent sign that begins no escape, bytes that are not UTF-8.
    assert_eq!(viewers::query("?token=a=b==&rate=100%&half=%4&bad=%ff"), pairs(&[("token", "a=b=="), ("rate", "100%"), ("half", "%4"), ("bad", "\u{fffd}")]));
    // A fragment's question mark is not a query.
    assert_eq!(viewers::query("https://example.com/#/route?x=1"), pairs(&[]));

    assert_eq!(
        viewers::form(b"user=demo&item=1&item=2&note=two+words%0Anext+line&item=3&=nameless"),
        pairs(&[("user", "demo"), ("item", "1"), ("item", "2"), ("note", "two words\nnext line"), ("item", "3"), ("", "nameless")])
    );
    assert_eq!(viewers::form(b""), pairs(&[]));

    // Both are offered where they apply, and only there.
    let (_tmp, reader) = session(
        "POST",
        "https://example.com/login?next=%2Fcart&next=%2F",
        &[("content-type", "application/x-www-form-urlencoded")],
        b"user=demo&item=1&item=2",
        &[],
        b"",
    );
    let request = |viewer| viewers::page(&reader, 1, None, Tab::Request, &ViewState { request: viewer, ..ViewState::default() });
    let page = request(Viewer::Query);
    assert_eq!(page.choices, [Viewer::Headers, Viewer::Query, Viewer::Form, Viewer::Text, Viewer::Hex]);
    let Content::Table(groups) = &page.content else { panic!("{:?}", page.content) };
    assert_eq!(groups[0].rows, [["next".to_string(), "/cart".into(), String::new()], ["next".into(), "/".into(), String::new()]]);
    assert_eq!(&*page.copy.as_ref().unwrap().1, "next\t/cart\nnext\t/\n");
    let page = request(Viewer::Form);
    let Content::Table(groups) = &page.content else { panic!("{:?}", page.content) };
    assert_eq!(groups[0].rows.iter().map(|row| (row[0].as_str(), row[1].as_str())).collect::<Vec<_>>(), [("user", "demo"), ("item", "1"), ("item", "2")]);
    // The response has no query, and its empty body no viewer.
    assert_eq!(response_page(&reader, Viewer::Query).choices, [Viewer::Headers]);
    assert_eq!(response_page(&reader, Viewer::Query).viewer, Viewer::Headers);
}

#[test]
fn cookies_are_split_from_cookie_and_set_cookie() {
    let exchange = raw(
        "https://example.com/",
        // HTTP/2 may send the cookies as several fields.
        &[("cookie", "session=demo-0000; theme=dark"), ("accept", "*/*"), ("Cookie", "flag; eq=a=b; theme=light")],
        &[
            ("set-cookie", "cart=demo-1111; Path=/; Secure; HttpOnly; SameSite=Lax"),
            ("content-type", "text/html"),
            ("Set-Cookie", "seen=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0"),
            ("set-cookie", "bare"),
        ],
    );
    let (sent, set) = viewers::cookies(&exchange);
    let pair = |name: &str, value: &str| (name.to_string(), value.to_string());
    assert_eq!(sent, [pair("session", "demo-0000"), pair("theme", "dark"), pair("flag", ""), pair("eq", "a=b"), pair("theme", "light")]);
    assert_eq!(set.len(), 3);
    assert_eq!((set[0].name.as_str(), set[0].value.as_str()), ("cart", "demo-1111"));
    assert_eq!(set[0].attributes, [pair("Path", "/"), pair("Secure", ""), pair("HttpOnly", ""), pair("SameSite", "Lax")]);
    assert_eq!((set[1].name.as_str(), set[1].value.as_str()), ("seen", ""));
    assert_eq!(set[1].attributes, [pair("Expires", "Thu, 01 Jan 1970 00:00:00 GMT"), pair("Max-Age", "0")]);
    assert_eq!((set[2].name.as_str(), set[2].value.as_str(), set[2].attributes.len()), ("bare", "", 0));

    let none = raw("https://example.com/", &[("accept", "*/*")], &[]);
    assert_eq!(viewers::cookies(&none), (Vec::new(), Vec::new()));

    // As the tab shows them.
    let (_tmp, reader) = canned();
    let page = viewers::page(&reader, 4, Some(1), Tab::Cookies, &ViewState::default());
    let Content::Table(groups) = &page.content else { panic!("{:?}", page.content) };
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].rows, [["session".to_string(), "demo-0000".into(), String::new()], ["theme".into(), "dark".into(), String::new()]]);
    assert_eq!(groups[1].rows[0], ["cart".to_string(), "demo-1111".into(), "Path=/; Secure; HttpOnly".into()]);
}

// ── What the plan does not name, and the tabs need ───────────────────────────────────────────

#[test]
fn headers_are_shown_as_recorded_and_say_when_they_were_normalised() {
    let (_tmp, reader) = canned();
    // HTTP/2: the pseudo-headers first, as the client sent them, every name in its casing.
    let page = viewers::page(&reader, 4, Some(1), Tab::Request, &ViewState::default());
    assert_eq!(page.viewer, Viewer::Headers);
    let head = text_of(&page);
    assert!(head.starts_with("POST https://shop.example.com/api/cart\n:method: POST\n:authority: shop.example.com\n:scheme: https\n:path: /api/cart\nsec-ch-ua-platform: \"macOS\"\n"), "{head}");
    assert!(head.ends_with("content-type: application/json\n"), "{head}");
    assert!(!page.notes.iter().any(|note| note.contains("normalised")), "{:?}", page.notes);
    assert_eq!(page.copy.as_ref().map(|(label, text)| (*label, &**text)), Some(("Copy headers", head)));

    // What the upstream client hands over is in its order, and the pane says so.
    let page = viewers::page(&reader, 4, Some(1), Tab::Response, &ViewState::default());
    assert!(text_of(&page).starts_with("201\ncontent-type: application/json\nset-cookie: cart=demo-1111; Path=/; Secure; HttpOnly\n"), "{}", text_of(&page));
    assert!(page.notes.iter().any(|note| note.contains("normalised")), "{:?}", page.notes);

    // A request whose order the proxy's HTTP/2 server did not keep says so too.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    let session = Session::create(&dir).unwrap();
    let normalised = ExchangeMeta { req_headers_normalised: true, ..meta("GET", "https://example.com/", &[(":method", "GET"), ("X-Mixed-Case", "1")]) };
    session.begin(normalised).unwrap().finish(Outcome::Failed("upstream: refused".into())).unwrap();
    // HTTP/1: the head's own bytes are on record, and they are what is shown.
    let head = b"GET  /odd  HTTP/1.1\r\nhost:example.com\r\nX-Spaced :  a  b \r\n\r\n";
    let h1 = ExchangeMeta { proto: "HTTP/1.1".into(), req_head_raw: Some(head.to_vec()), ..meta("GET", "http://example.com/odd", &[("host", "example.com"), ("X-Spaced", "a  b")]) };
    session.begin(h1).unwrap().finish(Outcome::Complete).unwrap();
    drop(session);
    let reader = Session::open(&dir).unwrap();
    let page = viewers::page(&reader, 1, None, Tab::Request, &ViewState::default());
    assert_eq!(text_of(&page), "GET https://example.com/\n:method: GET\nX-Mixed-Case: 1\n");
    assert!(page.notes.iter().any(|note| note.contains("normalised")), "{:?}", page.notes);
    // It failed before any answer: the response tab says what went wrong.
    let page = viewers::page(&reader, 1, None, Tab::Response, &ViewState::default());
    assert!(matches!(&page.content, Content::Nothing(why) if why.contains("upstream: refused")), "{:?}", page.content);
    let page = viewers::page(&reader, 2, None, Tab::Request, &ViewState::default());
    assert_eq!(text_of(&page), "GET  /odd  HTTP/1.1\nhost:example.com\nX-Spaced :  a  b \n");
    assert!(page.notes.iter().any(|note| note.contains("raw/000002.reqhead")), "{:?}", page.notes);
}

#[test]
fn every_tab_of_the_canned_session_has_something_to_say() {
    let (_tmp, reader) = canned();
    let view = ViewState::default();
    // The cart: an HTTP/2 exchange of a connection with a ClientHello and frames on record.
    let overview = viewers::page(&reader, 4, Some(1), Tab::Overview, &view);
    let Content::Table(groups) = &overview.content else { panic!("{:?}", overview.content) };
    let value = |label: &str| groups.iter().flat_map(|g| &g.rows).find(|row| row[0] == label).map(|row| row[1].clone()).unwrap_or_else(|| panic!("no {label}"));
    assert_eq!(value("URL"), "https://shop.example.com/api/cart");
    assert_eq!(value("Status"), "201");
    assert_eq!(value("Client"), "127.0.0.1:52011");
    assert_eq!(value("Process"), "Google Chrome (pid 4211)");
    assert_eq!(value("Connection"), "1, stream 7");
    assert!(value("Identity").starts_with("mirrored"), "{}", value("Identity"));
    assert_eq!(value("Request body"), "44 B");
    assert!(overview.copy.as_ref().unwrap().1.contains("URL\thttps://shop.example.com/api/cart\n"));

    let tls = viewers::page(&reader, 4, Some(1), Tab::Tls, &view);
    for part in [">>> CLIENT HELLO", "ja4       t13d", "cipher suites (", "=== HTTP/2", "=== UPSTREAM IDENTITY\nmirrored"] {
        assert!(text_of(&tls).contains(part), "{part}\n{}", text_of(&tls));
    }
    assert_eq!(tls.copy.as_ref().unwrap().0, "Copy");

    // The frames of the exchange's stream and of the connection (stream 0), nobody else's.
    let h2 = viewers::page(&reader, 4, Some(1), Tab::Http2, &view);
    let frames = text_of(&h2);
    assert!(frames.contains("stream 0  SETTINGS") && frames.contains("stream 7  HEADERS"), "{frames}");
    assert!(frames.contains("    :path: /api/cart\n"), "{frames}");
    assert!(frames.contains("stream 7  state half_closed_remote"), "{frames}");
    assert!(!frames.contains("stream 1  ") && !frames.contains("stream 5  "), "{frames}");
    // In the order they passed.
    let at = |what: &str| frames.find(what).unwrap_or_else(|| panic!("no {what}"));
    assert!(at("stream 0  SETTINGS") < at("stream 7  HEADERS") && at("stream 7  HEADERS") < at("stream 7  DATA"));

    // An HTTP/1 exchange has no frames, and one without a connection no handshake.
    assert!(matches!(&viewers::page(&reader, 10, Some(4), Tab::Http2, &view).content, Content::Nothing(why) if why.contains("HTTP/1.1")));
    assert!(matches!(&viewers::page(&reader, 9, None, Tab::Tls, &view).content, Content::Nothing(_)));
    // A tunnel was not read: there is its line and nothing to open.
    assert!(matches!(&viewers::page(&reader, 13, None, Tab::Request, &view).content, Content::Nothing(_)));
    let tunnel = viewers::page(&reader, 13, None, Tab::Overview, &view);
    let Content::Table(groups) = &tunnel.content else { panic!("{:?}", tunnel.content) };
    assert!(groups[0].rows.iter().any(|row| row[0] == "Host" && row[1] == "pinned.example.net"), "{:?}", groups[0].rows);
    assert!(groups[0].rows.iter().any(|row| row[0] == "Received" && row[1] == "310.0 KB"), "{:?}", groups[0].rows);

    let ws = viewers::page(&reader, 14, Some(1), Tab::WebSocket, &view);
    let Content::Messages(messages) = &ws.content else { panic!("{:?}", ws.content) };
    assert!(messages.len() >= 6);
    assert!(messages[0].from_client && messages[0].opcode == "text" && messages[0].preview.starts_with("{\"type\":\"subscribe\""), "{:?}", messages[0]);
    assert_eq!(messages[0].time, "10:14:12.070");
    assert!(messages.iter().any(|m| m.opcode == "binary" && m.preview.starts_with("[binary] ")));
    assert_eq!(messages.last().unwrap().opcode, "close");
    assert!(matches!(&viewers::page(&reader, 4, Some(1), Tab::WebSocket, &view).content, Content::Nothing(_)));

    let image = viewers::page(&reader, 5, Some(2), Tab::Response, &ViewState { response: Viewer::Image, ..view.clone() });
    assert_eq!(image.choices, [Viewer::Headers, Viewer::Image, Viewer::Hex]);
    assert!(matches!(&image.content, Content::Image { format: "PNG", shown: true, .. }), "{:?}", image.content);
}

#[test]
fn an_image_this_cannot_draw_says_which_and_offers_hex() {
    // The first bytes of an AVIF file: recognised, and not something the window can decode.
    let avif = b"\x00\x00\x00\x1cftypavif\x00\x00\x00\x00avifmif1miaf";
    assert_eq!(viewers::kind_of(Some("image/avif"), avif), Kind::Image);
    assert_eq!(viewers::image_format(avif), Some(("AVIF", false)));
    assert_eq!(viewers::image_format(&PNG), Some(("PNG", true)));
    assert_eq!(viewers::image_format(b"GIF87a"), Some(("GIF", true)));
    assert_eq!(viewers::image_format(b"plain"), None);
    let (_tmp, reader) = session("GET", "https://example.com/a.avif", &[], b"", &[("content-type", "image/avif")], avif);
    let page = response_page(&reader, Viewer::Image);
    assert_eq!(page.choices, [Viewer::Headers, Viewer::Image, Viewer::Hex]);
    assert!(matches!(&page.content, Content::Image { format: "AVIF", shown: false, .. }), "{:?}", page.content);
}

#[test]
fn timing_lays_the_known_phases_end_to_end_and_names_the_unmeasured() {
    let timings = Timings { blocked: Some(2.0), dns: None, connect: None, tls: None, send: Some(1.5), wait: Some(160.0), receive: Some(18.5) };
    let (phases, total) = viewers::phases(&timings);
    assert_eq!(total, 182.0);
    let seen: Vec<(&str, Option<f64>, f64)> = phases.iter().map(|p| (p.name, p.ms, p.start)).collect();
    assert_eq!(
        seen,
        [("Blocked", Some(2.0), 0.0), ("DNS", None, 2.0), ("Connect", None, 2.0), ("TLS", None, 2.0), ("Send", Some(1.5), 2.0), ("Wait", Some(160.0), 3.5), ("Receive", Some(18.5), 163.5)]
    );
    assert_eq!(viewers::phases(&Timings::default()).1, 0.0);

    let (_tmp, reader) = canned();
    let page = viewers::page(&reader, 4, Some(1), Tab::Timing, &ViewState::default());
    let Content::Timing { phases, total, .. } = &page.content else { panic!("{:?}", page.content) };
    assert_eq!(*total, 182.0);
    assert_eq!(phases.iter().filter(|p| p.ms.is_none()).map(|p| p.name).collect::<Vec<_>>(), ["DNS", "Connect", "TLS"]);
    let copied = &page.copy.as_ref().unwrap().1;
    assert!(copied.contains("Wait\t160.0 ms\n") && copied.contains("DNS\tnot measured\n"), "{copied}");
}

/// Waits for the pane to have the page, for as long as a slow machine may need.
fn ready(pane: &Pane, dir: &Path, tab: Tab) -> Arc<Page> {
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        match pane.page(dir, 1, None, tab) {
            Loaded::Ready(page) => return page,
            Loaded::Loading { .. } if Instant::now() < until => std::thread::sleep(Duration::from_millis(5)),
            Loaded::Loading { .. } => panic!("the page never came"),
        }
    }
}

#[test]
fn a_body_over_four_mebibytes_is_read_on_a_worker_and_the_pane_says_loading() {
    let body: Vec<u8> = b"0123456789abcdef".iter().copied().cycle().take(WORKER_ABOVE as usize + 4096).collect();
    let (_tmp, reader) = session("GET", "https://example.com/big", &[], b"", &[("content-type", "text/plain")], &body);
    let woken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = woken.clone();
    let mut pane = Pane::default();
    pane.set_waker(Arc::new(move || {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }));
    // Headers are read at once, whatever the body weighs.
    assert!(matches!(pane.page(reader.dir(), 1, None, Tab::Response), Loaded::Ready(_)));

    pane.view.response = Viewer::Text;
    let asked = Instant::now();
    let first = pane.page(reader.dir(), 1, None, Tab::Response);
    let took = asked.elapsed();
    assert!(matches!(first, Loaded::Loading { bytes, stale: None } if bytes == body.len() as u64), "it was read on the caller's thread");
    assert!(took < Duration::from_millis(250), "asking took {took:?}");
    let page = ready(&pane, reader.dir(), Tab::Response);
    assert_eq!(text_of(&page).len(), VIEW_CAP);
    assert!(page.notes.iter().any(|note| note == "showing the first 256.0 KB of 4.0 MB"), "{:?}", page.notes);
    assert!(woken.load(std::sync::atomic::Ordering::SeqCst) >= 1, "nobody was told the page had come");
    // Asked again, it is the same page: built once.
    let Loaded::Ready(again) = pane.page(reader.dir(), 1, None, Tab::Response) else { panic!("it was built again") };
    assert!(Arc::ptr_eq(&page, &again));

    // A small body is there with the asking.
    let (_tmp, reader) = session("GET", "https://example.com/small", &[], b"", &[], b"hello");
    assert!(matches!(pane.page(reader.dir(), 1, None, Tab::Response), Loaded::Ready(page) if text_of(&page) == "hello"));
}

#[test]
fn a_page_is_built_once_and_again_when_its_files_change() {
    let (_tmp, reader) = session("GET", "https://example.com/", &[], b"", &[], b"first");
    let mut pane = Pane::default();
    pane.view.response = Viewer::Text;
    let first = ready(&pane, reader.dir(), Tab::Response);
    assert!(Arc::ptr_eq(&first, &ready(&pane, reader.dir(), Tab::Response)));
    // Another viewer is another page; back again is built again, and says the same.
    pane.view.response = Viewer::Hex;
    assert!(text_of(&ready(&pane, reader.dir(), Tab::Response)).starts_with("00000000  66 69 72 73 74"));
    pane.view.response = Viewer::Text;
    assert_eq!(text_of(&ready(&pane, reader.dir(), Tab::Response)), "first");
    // More of the body arrives (an exchange in flight): the page follows the file.
    let mut file = std::fs::OpenOptions::new().append(true).open(reader.response_body_path(1)).unwrap();
    file.write_all(b" and more").unwrap();
    drop(file);
    assert_eq!(text_of(&ready(&pane, reader.dir(), Tab::Response)), "first and more");
    // A session that is not there is said, not panicked about.
    let gone = pane.page(Path::new("/nonexistent/session"), 1, None, Tab::Overview);
    assert!(matches!(gone, Loaded::Ready(page) if matches!(&page.content, Content::Nothing(_))));
}

/// A device's exchange says in Overview that its client came through WireGuard, and which
/// device it is; so does a tunnel of a device, which is a line of the index and the
/// connection's record. A program's exchange says nothing of the kind.
#[test]
fn a_devices_exchange_says_it_came_through_wireguard() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    demo::canned_with_devices(&dir).unwrap();
    let reader = Session::open(&dir).unwrap();
    let view = ViewState::default();
    let rows = |seq: u64, conn: Option<u64>| {
        let page = viewers::page(&reader, seq, conn, Tab::Overview, &view);
        let Content::Table(groups) = page.content else { panic!("{:?}", page.content) };
        groups
    };
    // The phone's feed, on connection 5.
    let groups = rows(12, Some(5));
    let client = groups.iter().find(|group| group.title == "Client").unwrap();
    let via = client.rows.iter().find(|row| row[0] == "Via").unwrap_or_else(|| panic!("no Via in {:?}", client.rows));
    assert_eq!(via[1], "WireGuard (iPhone)", "{via:?}");
    assert_eq!(client.rows[0][1], "10.77.0.2:61002");
    // No program of this machine to look for: it is said so, not "not known".
    let process = client.rows.iter().find(|row| row[0] == "Process").unwrap();
    assert!(process[1].contains("device") && !process[1].contains("not known"), "{process:?}");

    // A program's exchange has no such line.
    let groups = rows(4, Some(1));
    assert!(groups.iter().flat_map(|group| &group.rows).all(|row| row[0] != "Via"), "{groups:?}");

    // The device's tunnel, passed through.
    let groups = rows(13, Some(7));
    let tunnel = &groups[0].rows;
    assert!(tunnel.iter().any(|row| row[0] == "Via" && row[1] == "WireGuard (iPhone)"), "{tunnel:?}");
}

/// How a client came, in words: a word as it is, a device by its name.
#[test]
fn via_is_said_whether_it_is_a_word_or_a_device() {
    assert_eq!(viewers::via_label(&json!({"kind": "wireguard", "peer": "iPhone"})), Some("WireGuard (iPhone)".to_string()));
    assert_eq!(viewers::via_label(&json!({"kind": "tunnelbroker", "peer": "x"})), Some("tunnelbroker (x)".to_string()));
    assert_eq!(viewers::via_label(&json!("socks5")), Some("socks5".to_string()));
    assert_eq!(viewers::via_label(&json!(null)), None);
    assert_eq!(viewers::via_label(&json!({"kind": "wireguard"})), None);
}

/// The canned session with the HTTP/3 of a browser after it ([`demo::canned_with_h3`]).
fn canned_h3() -> (tempfile::TempDir, SessionReader) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("session");
    demo::canned_with_h3(&dir).unwrap();
    (tmp, Session::open(&dir).unwrap())
}

fn group<'a>(page: &'a Page, title: &str) -> &'a viewers::Group {
    let Content::Table(groups) = &page.content else { panic!("not a table: {:?}", page.content) };
    groups.iter().find(|group| group.title.starts_with(title)).unwrap_or_else(|| panic!("no group {title}: {groups:#?}"))
}

fn line_of<'a>(group: &'a viewers::Group, name: &str) -> &'a [String; 3] {
    group.rows.iter().find(|row| row[0] == name).unwrap_or_else(|| panic!("no {name} in {}: {:#?}", group.title, group.rows))
}

/// The TLS tab of a QUIC connection (stage 6) says what QUIC adds to a handshake: the
/// version of its first Initial, the connection IDs, the `q` JA4, and every transport
/// parameter by its name with its value read as what it is — a number with its unit, the
/// versions of `version_information`, Google's connection options as their tags — and the
/// bytes as they came beside it. A TCP connection's tab is the text it always was.
#[test]
fn the_tls_tab_of_a_quic_connection_shows_its_version_parameters_and_q_ja4() {
    let (_tmp, reader) = canned_h3();
    let page = viewers::page(&reader, demo::H3_MANIFEST, Some(demo::QUIC_CONN), Tab::Tls, &ViewState::default());
    let quic = group(&page, "QUIC");
    assert_eq!(line_of(quic, "Version")[1], "1 (0x00000001)");
    assert_eq!(line_of(quic, "Destination connection ID")[1], "c2f7a91e04d3b865");
    assert_eq!(line_of(quic, "Source connection ID")[1], "(empty)");
    assert_eq!(line_of(quic, "Retry")[1], "no");
    let ja4 = line_of(quic, "JA4");
    assert_eq!(ja4[1], demo::QUIC_JA4);
    assert!(ja4[2].contains("q: over QUIC"), "{ja4:?}");
    let client = group(&page, "ClientHello");
    assert_eq!(line_of(client, "SNI")[1], "video.example.com");
    assert_eq!(line_of(client, "ALPN")[1], "h3");

    let params = group(&page, "Transport parameters");
    assert_eq!(params.title, "Transport parameters (14)");
    assert_eq!(params.rows[0], ["max_idle_timeout".to_string(), "30000 ms".to_string(), "0x1 · 80007530".to_string()], "in the client's order");
    for (name, value) in [
        ("max_udp_payload_size", "1472 bytes"),
        ("initial_max_data", "15728640 bytes"),
        ("initial_max_stream_data_bidi_local", "6291456 bytes"),
        ("initial_max_streams_bidi", "100"),
        ("initial_max_streams_uni", "103"),
        ("initial_source_connection_id", "(empty)"),
        ("max_datagram_frame_size", "65536 bytes"),
        ("version_information", "chosen 0x00000001; offered 0x00000001, 0x1a2a3a4a (GREASE)"),
        ("google_connection_options", "ORIG"),
        ("GREASE", "c3"),
        ("disable_active_migration", "(set)"),
    ] {
        assert_eq!(line_of(params, name)[1], value, "{name}");
    }
    assert_eq!(line_of(params, "GREASE")[2], "0x7933 · c3");
    assert_eq!(line_of(client, "Cipher suites")[1], "3");
    assert!(line_of(client, "Cipher suites")[2].contains("TLS_AES_128_GCM_SHA256"), "{:?}", line_of(client, "Cipher suites"));
    assert_eq!(line_of(client, "Extensions")[1], "12");
    assert!(line_of(client, "Groups")[2].contains("X25519MLKEM768"), "{:?}", line_of(client, "Groups"));
    let answered = group(&page, "What the proxy answered");
    assert_eq!(line_of(answered, "ALPN")[1], "h3");
    assert_eq!(line_of(answered, "Certificates")[1], "2");
    assert!(line_of(group(&page, "Upstream identity"), "Identity")[1].starts_with("nearest"), "{page:?}");
    // What is copied is the connection as text, all of it.
    let (label, copied) = page.copy.as_ref().unwrap();
    assert_eq!(*label, "Copy text");
    assert!(copied.contains("=== QUIC") && copied.contains(">>> CLIENT HELLO"), "{copied}");
    assert!(page.notes.iter().any(|note| note.contains("tls/000007.txt") && note.contains("QUIC")), "{:?}", page.notes);

    // TCP: the text, as before.
    let tcp = viewers::page(&reader, 4, Some(1), Tab::Tls, &ViewState::default());
    assert!(text_of(&tcp).contains(">>> CLIENT HELLO") && !text_of(&tcp).contains("=== QUIC"), "{}", text_of(&tcp));
}

/// A hello can carry thousands of transport parameters (its CRYPTO data may be 64 KiB): the
/// table shows the first [`viewers::TABLE_CAP`] and one line that says how many more there
/// are, as the other tables do.
#[test]
fn twenty_thousand_transport_parameters_are_a_table_of_a_thousand_and_a_line() {
    let (tmp, reader) = canned_h3();
    let path = tmp.path().join("session").join("raw").join("conn").join(format!("{:06}.json", demo::QUIC_CONN));
    let mut record: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    record["quic"]["transport_parameters"] = json!((0..20_000u64).map(|i| json!([0x4000 + i, "01"])).collect::<Vec<_>>());
    std::fs::write(&path, record.to_string()).unwrap();
    let page = viewers::page(&reader, demo::H3_MANIFEST, Some(demo::QUIC_CONN), Tab::Tls, &ViewState::default());
    let params = group(&page, "Transport parameters");
    assert_eq!(params.title, "Transport parameters (20000)");
    assert_eq!(params.rows.len(), viewers::TABLE_CAP + 1, "every parameter is a line");
    assert_eq!(params.rows[0][2], "0x4000 · 01");
    let more = params.rows.last().unwrap();
    assert!(more[1].contains("19000 more"), "{more:?}");
    assert!(page.notes.iter().any(|note| note.contains("first 1000 of 20000")), "{:?}", page.notes);
}

/// A transport parameter's bytes, read as what the parameter is; what does not read as
/// that is shown as the bytes it is.
#[test]
fn quic_transport_parameter_values_are_read_by_their_kind() {
    for (id, hex, shown) in [
        (0x01, "25", "37 ms"),
        (0x01, "4000", "0 ms"),
        (0x0b, "8000001e", "30 ms"),
        (0x08, "c000000000000064", "100"),
        (0x0a, "03", "3"),
        // A varint with bytes after it, a cut one, and what is no hex: as they came.
        (0x01, "2501", "2501"),
        (0x01, "80", "80"),
        (0x01, "zz", "zz"),
        (0x00, "8394c8f0", "8394c8f0"),
        (0x02, "", "(empty)"),
        (0x3128, "4f52494745434350", "ORIG ECCP"),
        (0x3128, "4f5249", "4f5249"),
        (0x11, "00000001", "chosen 0x00000001"),
        (0x11, "0000000100000001", "chosen 0x00000001; offered 0x00000001"),
        (0x11, "000001", "000001"),
        (0x4752, "00000001", "00000001"),
        (0xff04de1b, "4710", "1808 µs"),
        (0x2ab2, "", "(set)"),
        (0x1234, "abcd", "abcd"),
    ] {
        assert_eq!(viewers::transport_parameter_value(id, hex), shown, "0x{id:x} {hex}");
    }
}

/// For an HTTP/3 exchange the tab that is "HTTP/2" for HTTP/2 lists the packets of its QUIC
/// connection as they passed (the first 64 each way are on record, then how many more
/// there were), and says that its HTTP/3 frames are not on record.
#[test]
fn the_http3_tab_lists_the_quic_packets_of_the_connection() {
    let (_tmp, reader) = canned_h3();
    let view = ViewState::default();
    let page = viewers::page(&reader, demo::H3_MANIFEST, Some(demo::QUIC_CONN), Tab::Http2, &view);
    let text = text_of(&page);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 19, "{text}");
    assert_eq!(lines[0], "10:14:23.990  >>>  initial      1250 bytes");
    assert!(lines.iter().filter(|line| line.contains(">>>  initial")).count() == 3, "{text}");
    assert!(text.contains("<<<  handshake    1067 bytes\n"), "{text}");
    assert!(text.contains("<<<  1rtt         1232 bytes\n"), "{text}");
    // No handshake event among them: those are the TLS tab's.
    assert!(!text.contains("client_hello") && !text.contains("certificate"), "{text}");
    assert_eq!(lines[17], "10:14:25.190  <<<  … 71 more packets, 82.3 KB");
    assert_eq!(lines[18], "10:14:25.190  >>>  … 23 more packets, 1.2 KB");
    assert!(page.notes.iter().any(|note| note.contains("connection 7") && note.contains("QUIC")), "{:?}", page.notes);
    assert!(page.notes.iter().any(|note| note.contains("stream 4") && note.contains("not on record")), "{:?}", page.notes);
    assert_eq!(page.copy.as_ref().unwrap().1.as_ref(), text);

    // HTTP/2 is as it was; HTTP/1 has no frames.
    assert!(text_of(&viewers::page(&reader, 4, Some(1), Tab::Http2, &view)).contains("stream 0  SETTINGS"));
    assert!(matches!(&viewers::page(&reader, 10, Some(4), Tab::Http2, &view).content, Content::Nothing(why) if why.contains("HTTP/1.1")));
}

/// The Overview of an HTTP/3 exchange says how its request went on to the site — what the
/// proxy noted when the site answered — beside the protocol the client spoke, and does not
/// say it again among the notes.
#[test]
fn the_overview_of_an_h3_exchange_says_how_it_went_on() {
    let (_tmp, reader) = canned_h3();
    let page = viewers::page(&reader, demo::H3_MANIFEST, Some(demo::QUIC_CONN), Tab::Overview, &ViewState::default());
    let exchange = group(&page, "Exchange");
    assert_eq!(line_of(exchange, "Protocol")[1], "HTTP/3");
    assert_eq!(line_of(exchange, "To the site"), &["To the site".to_string(), "over TCP in HTTP/2.0".to_string(), "--h3-upstream h2".to_string()]);
    assert_eq!(line_of(group(&page, "Client"), "Via")[1], "the HTTP/3 listener");
    let connection = group(&page, "Connection");
    assert_eq!(line_of(connection, "Connection")[1], "7, stream 4");
    assert_eq!(line_of(connection, "JA4")[1], demo::QUIC_JA4);
    let Content::Table(groups) = &page.content else { unreachable!() };
    assert!(!groups.iter().flat_map(|group| &group.rows).any(|row| row[0] == "Note" && row[1].contains("--h3-upstream")), "{groups:#?}");

    // An HTTP/2 exchange has no such line.
    let h2 = viewers::page(&reader, 4, Some(1), Tab::Overview, &ViewState::default());
    assert!(!group(&h2, "Exchange").rows.iter().any(|row| row[0] == "To the site"));
}
