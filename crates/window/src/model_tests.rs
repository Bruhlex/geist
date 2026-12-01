//! The model and the feed, on sessions written by the core itself. Nothing here leaves the
//! machine: the one proxy that is started listens on loopback and is sent no request.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use geist_core::http1::Header;
use geist_core::marks;
use geist_core::session::{ExchangeMeta, ExchangeWriter, Outcome, Session, TunnelRecord};
use geist_core::upstream::UpstreamConfig;
use geist_core::{Config, Control, Limits, LocalTargets, Probe, Proxy};

use crate::feed::{self, Feed, FeedEvent, Source};
use crate::model::{Filter, HeldMark, HoldPhase, IN_FLIGHT, Model, Row, View, reads_fast};

fn session() -> (tempfile::TempDir, Arc<Session>) {
    let tmp = tempfile::tempdir().unwrap();
    let session = Session::create(&tmp.path().join("s")).unwrap();
    (tmp, session)
}

fn meta(client: &str, conn: Option<u64>, method: &str, url: &str) -> ExchangeMeta {
    let host = url.split("://").nth(1).unwrap_or(url).split(['/', '?']).next().unwrap_or_default().to_string();
    ExchangeMeta {
        client: client.into(),
        host: host.clone(),
        method: method.into(),
        url: url.into(),
        proto: "HTTP/2.0".into(),
        upstream: "mirror".into(),
        req_headers: vec![Header::new(":authority", host.as_bytes())],
        req_headers_normalised: false,
        req_head_raw: None,
        conn,
        stream: None,
    }
}

fn begin(s: &Arc<Session>, client: &str, conn: Option<u64>, method: &str, url: &str) -> ExchangeWriter {
    s.begin(meta(client, conn, method, url)).unwrap()
}

fn end(mut x: ExchangeWriter, status: u16, body: &[u8]) {
    x.response_head(status, vec![Header::new("content-type", b"text/plain")]);
    x.response_body(body).unwrap();
    x.finish(Outcome::Complete).unwrap();
}

/// One exchange from beginning to end; its number.
fn exchange(s: &Arc<Session>, client: &str, conn: Option<u64>, method: &str, url: &str, status: u16) -> u64 {
    let x = begin(s, client, conn, method, url);
    let seq = x.seq();
    end(x, status, b"ok");
    seq
}

/// A line the core writes from places a test cannot reach (a connection's, a WebSocket's).
fn append(dir: &Path, line: &str) {
    let mut index = std::fs::OpenOptions::new().append(true).open(dir.join("index.jsonl")).unwrap();
    index.write_all(format!("{line}\n").as_bytes()).unwrap();
}

fn conn_line(conn: u64, client: &str, process: Option<(u32, &str)>, identity: &str) -> String {
    let process = match process {
        Some((pid, name)) => serde_json::json!({"pid": pid, "name": name, "path": format!("/Applications/{name}.app")}),
        None => serde_json::Value::Null,
    };
    serde_json::json!({"kind": "conn", "conn": conn, "client": client, "process": process, "host": "example.com",
        "ja3": "0", "ja4": "t13d", "h2": null, "identity": identity, "file": format!("tls/{conn:06}.txt")})
    .to_string()
}

fn lines(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("index.jsonl")).unwrap().lines().map(str::to_string).collect()
}

fn seqs(rows: &[Row]) -> Vec<u64> {
    rows.iter().filter_map(|row| if let Row::Entry { seq, .. } = row { Some(*seq) } else { None }).collect()
}

fn filtered(model: &Model, filter: &str) -> Vec<u64> {
    seqs(&model.rows(View::Sequence, &Filter::parse(filter)))
}

const ALL: &str = "";

#[test]
fn sequence_is_in_start_order() {
    let (_tmp, s) = session();
    // They end in another order than they began, and the index has their ends in that order.
    let first = begin(&s, "127.0.0.1:50001", None, "GET", "https://example.com/one");
    let second = begin(&s, "127.0.0.1:50002", None, "GET", "https://example.com/two");
    let third = begin(&s, "127.0.0.1:50003", None, "GET", "https://example.com/three");
    end(third, 200, b"3");
    end(first, 200, b"1");
    s.tunnel(TunnelRecord {
        client: "127.0.0.1:50004".into(),
        host: "pinned.example.net".into(),
        reason: "passthrough".into(),
        via: None,
        conn: None,
        up_bytes: 10,
        down_bytes: 2000,
        ms: 40,
    })
    .unwrap();
    end(second, 200, b"2");

    let model = Model::open(s.dir()).unwrap();
    let rows = model.rows(View::Sequence, &Filter::parse(ALL));
    assert_eq!(seqs(&rows), [1, 2, 3, 4]);
    assert!(rows.iter().all(|row| matches!(row, Row::Entry { depth: 0, .. })), "{rows:?}");
    assert_eq!(model.entry(1).unwrap().path, "/one");
    assert_eq!(model.entry(2).unwrap().path, "/two");
    assert_eq!(model.len(), 4);

    let tunnel = model.entry(4).unwrap();
    assert_eq!((tunnel.method.as_str(), tunnel.host.as_str(), tunnel.proto.as_str()), ("CONNECT", "pinned.example.net", "tunnel"));
    assert_eq!((tunnel.status, tunnel.took_ms, tunnel.req_bytes, tunnel.res_bytes), (None, Some(40), 10, 2000));
    assert_eq!(tunnel.outcome, "tunnel: passthrough");
    assert!(!tunnel.in_flight);

    // Two connections that begin at once can write their lines the other way round: the
    // order is the numbers', not the lines'.
    let (_tmp, empty) = session();
    let mut scrambled = Model::open(empty.dir()).unwrap();
    for line in lines(s.dir()).iter().rev() {
        scrambled.apply_line(line);
    }
    assert_eq!(filtered(&scrambled, ALL), [1, 2, 3, 4]);
    assert!((1..=4).all(|seq| scrambled.entry(seq) == model.entry(seq)), "the same entries whatever the order of the lines");
}

#[test]
fn structure_groups_by_client_then_host() {
    let (_tmp, s) = session();
    // A browser on this machine with two connections, and a phone with two.
    append(s.dir(), &conn_line(1, "127.0.0.1:50001", Some((4211, "Google Chrome")), "mirrored"));
    exchange(&s, "127.0.0.1:50001", Some(1), "GET", "https://shop.example.com/", 200);
    exchange(&s, "192.168.1.23:61000", Some(2), "GET", "https://api.example.org/feed", 200);
    exchange(&s, "127.0.0.1:50001", Some(1), "POST", "https://shop.example.com/cart", 201);
    // The second connection's line comes after its first exchange has begun and ended.
    exchange(&s, "127.0.0.1:50009", Some(3), "GET", "https://cdn.example.net/app.js", 200);
    append(s.dir(), &conn_line(3, "127.0.0.1:50009", Some((4211, "Google Chrome")), "nearest:chrome_149"));
    exchange(&s, "192.168.1.23:61007", Some(4), "GET", "https://shop.example.com/m", 200);

    let mut model = Model::open(s.dir()).unwrap();
    let all = Filter::parse(ALL);
    let shape = |model: &Model| -> Vec<String> {
        model
            .rows(View::Structure, &all)
            .iter()
            .map(|row| match row {
                Row::Client { label, count, open, .. } => format!("{} {label} ({count})", if *open { "v" } else { ">" }),
                Row::Host { host, count, open, .. } => format!("  {} {host} ({count})", if *open { "v" } else { ">" }),
                Row::Entry { seq, depth } => format!("    {seq} depth {depth}"),
            })
            .collect()
    };
    assert_eq!(
        shape(&model),
        [
            "v Google Chrome (pid 4211) (3)",
            "  v shop.example.com (2)",
            "    1 depth 2",
            "    3 depth 2",
            "  v cdn.example.net (1)",
            "    4 depth 2",
            "v 192.168.1.23 (2)",
            "  v api.example.org (1)",
            "    2 depth 2",
            "  v shop.example.com (1)",
            "    5 depth 2",
        ]
    );
    let late = model.entry(4).unwrap();
    assert_eq!((late.process.as_deref(), late.pid), (Some("Google Chrome"), Some(4211)), "the connection's line came after the exchange");
    assert_eq!(late.identity, "nearest:chrome_149");
    assert_eq!(model.entry(1).unwrap().identity, "mirrored");
    assert_eq!(model.entry(2).unwrap().identity, "mirror", "no connection line: what the proxy was set to");

    // Folding a host hides its exchanges, folding a client everything under it.
    let rows = model.rows(View::Structure, &all);
    let key_of = |wanted: &str| {
        rows.iter()
            .find_map(|row| match row {
                Row::Host { key, host, .. } if host == wanted => Some(key.clone()),
                Row::Client { key, label, .. } if label == wanted => Some(key.clone()),
                _ => None,
            })
            .unwrap()
    };
    let before = model.version();
    model.toggle(&key_of("cdn.example.net"));
    assert!(model.version() > before);
    model.toggle(&key_of("192.168.1.23"));
    assert_eq!(
        shape(&model),
        ["v Google Chrome (pid 4211) (3)", "  v shop.example.com (2)", "    1 depth 2", "    3 depth 2", "  > cdn.example.net (1)", "> 192.168.1.23 (2)"]
    );
    model.toggle(&key_of("192.168.1.23"));
    assert_eq!(shape(&model).len(), 10, "{:?}", shape(&model));

    // The same host under two clients folds under each by itself.
    let chrome_shop = rows.iter().find_map(|row| if let Row::Host { key, host, .. } = row { (host == "shop.example.com").then(|| key.clone()) } else { None });
    model.toggle(&chrome_shop.unwrap());
    assert!(shape(&model).contains(&"    5 depth 2".to_string()), "{:?}", shape(&model));
    assert!(!shape(&model).contains(&"    1 depth 2".to_string()), "{:?}", shape(&model));
}

#[test]
fn a_connections_line_names_its_exchanges_wherever_they_are() {
    let (_tmp, s) = session();
    // A new connection's first exchange, then more from an older connection that is kept
    // open, and only then the new connection's line.
    exchange(&s, "127.0.0.1:50005", Some(5), "GET", "https://example.com/new", 200);
    exchange(&s, "127.0.0.1:50003", Some(3), "GET", "https://example.com/old", 200);
    let in_flight = begin(&s, "127.0.0.1:50005", Some(5), "GET", "https://example.com/new/slow");
    exchange(&s, "127.0.0.1:50003", Some(3), "GET", "https://example.com/old/2", 200);
    let mut model = Model::open(s.dir()).unwrap();
    assert_eq!(model.entry(1).unwrap().process, None);

    model.apply_line(&conn_line(5, "127.0.0.1:50005", Some((77, "curl")), "plain"));
    for seq in [1, 3] {
        let entry = model.entry(seq).unwrap();
        assert_eq!((entry.process.as_deref(), entry.pid, entry.identity.as_str()), (Some("curl"), Some(77), "plain"), "exchange {seq}");
    }
    for seq in [2, 4] {
        assert_eq!(model.entry(seq).unwrap().process, None, "exchange {seq} is another connection's");
    }
    assert_eq!(filtered(&model, "curl"), [1, 3], "the name is found by the filter from then on");
    let rows = model.rows(View::Structure, &Filter::parse(ALL));
    assert!(matches!(&rows[0], Row::Client { label, count: 2, .. } if label == "curl (pid 77)"), "{rows:?}");
    assert!(rows.iter().any(|row| matches!(row, Row::Client { label, count: 2, .. } if label == "127.0.0.1")), "{rows:?}");

    // What the connection does from now on is named from the start, also when it ends
    // what had begun before.
    end(in_flight, 200, b"ok");
    exchange(&s, "127.0.0.1:50005", Some(5), "GET", "https://example.com/new/3", 200);
    for line in &lines(s.dir())[7..] {
        model.apply_line(line);
    }
    assert_eq!(filtered(&model, "curl"), [1, 3, 5]);
    assert!(!model.entry(3).unwrap().in_flight);

    // A connection whose program could not be told keeps its address, and says what the
    // site was shown.
    model.apply_line(&conn_line(3, "127.0.0.1:50003", None, "nearest:firefox_140"));
    let unnamed = model.entry(2).unwrap();
    assert_eq!((unnamed.process.as_deref(), unnamed.identity.as_str()), (None, "nearest:firefox_140"));
    // Said again (the index read anew), nothing changes.
    let version = model.version();
    model.apply_line(&conn_line(5, "127.0.0.1:50005", Some((77, "curl")), "plain"));
    assert_eq!(model.version(), version);
    assert_eq!(filtered(&model, "curl"), [1, 3, 5]);
}

#[test]
fn the_fast_reader_and_the_json_reader_agree() {
    let (_tmp, s) = session();
    exchange(&s, "127.0.0.1:50001", Some(1), "GET", "https://example.com/plain?a=1&b=<2>", 200); // 1
    let mut streamed = meta("127.0.0.1:50001", Some(1), "POST", "https://example.com/upload");
    streamed.stream = Some(3);
    let x = s.begin(streamed).unwrap(); // 2
    x.finish(Outcome::Failed("upstream: connection reset".into())).unwrap();
    let mut cut = begin(&s, "[::1]:50002", None, "GET", "http://example.com/cut"); // 3
    cut.response_head(206, vec![]);
    cut.finish(Outcome::Incomplete).unwrap();
    // What JSON must escape, and what looks like structure: these the fast reader leaves alone.
    exchange(&s, "127.0.0.1:50001", None, "GET", "https://example.com/q?s=\"quoted\"&t=a\\b", 200); // 4
    exchange(&s, "127.0.0.1:50001", None, "GET", "https://example.com/tpl/{id}?x=[1,2]", 200); // 5
    exchange(&s, "127.0.0.1:50001", None, "GET", "https://example.com/caf\u{e9}/\u{1f600}", 200); // 6
    let _in_flight = begin(&s, "127.0.0.1:50001", Some(2), "GET", "https://example.com/slow"); // 7
    for (via, conn) in [(None, None), (Some("http://127.0.0.1:3128".to_string()), Some(4))] {
        s.tunnel(TunnelRecord { client: "127.0.0.1:50009".into(), host: "pinned.example.net".into(), reason: "passthrough".into(), via, conn, up_bytes: 5, down_bytes: 7, ms: 9 }).unwrap();
    }
    let index = lines(s.dir());
    assert_eq!(index.len(), 15, "{index:#?}");

    // Which lines go which way.
    let slow: Vec<&String> = index.iter().filter(|line| !reads_fast(line)).collect();
    assert_eq!(slow.len(), 4, "the two exchanges with a quote, a backslash or a brace in the URL: {slow:#?}");
    assert!(slow.iter().all(|line| line.contains("/q?s=") || line.contains("/tpl/")), "{slow:#?}");
    assert!(!reads_fast(r#"{"kind":"conn","conn":1,"client":"127.0.0.1:1","process":null}"#));
    assert!(!reads_fast(r#"{"kind":"recording","on":false}"#));
    assert!(!reads_fast(&index[0].replace("\"raw\":", "\"new\":1,\"raw\":")), "a field it does not know");
    assert!(!reads_fast(&format!("{} ", index[0])));

    // Read fast where that is possible …
    let fast = Model::open(s.dir()).unwrap();
    // … and with every line written so that only the JSON parser reads it.
    let (_tmp2, empty) = session();
    let mut slow = Model::open(empty.dir()).unwrap();
    for line in &index {
        let spaced = format!("{} }}", &line[..line.len() - 1]);
        assert!(!reads_fast(&spaced));
        slow.apply_line(&spaced);
    }
    assert_eq!(filtered(&fast, ALL), [1, 2, 3, 4, 5, 6, 7, 8, 9]);
    for seq in 1..=9 {
        assert_eq!(fast.entry(seq), slow.entry(seq), "exchange {seq}");
    }
    assert_eq!(fast.entry(1).unwrap().path, "/plain?a=1&b=<2>");
    assert_eq!(fast.entry(2).unwrap().outcome, "failed: upstream: connection reset");
    assert_eq!((fast.entry(3).unwrap().outcome.as_str(), fast.entry(3).unwrap().status), ("incomplete", Some(206)));
    assert_eq!(fast.entry(4).unwrap().url, "https://example.com/q?s=\"quoted\"&t=a\\b");
    assert_eq!(fast.entry(5).unwrap().path, "/tpl/{id}?x=[1,2]");
    assert_eq!(fast.entry(6).unwrap().path, "/caf\u{e9}/\u{1f600}");
    assert!(fast.entry(7).unwrap().in_flight);
    assert_eq!((fast.entry(9).unwrap().conn, fast.entry(9).unwrap().res_bytes), (Some(4), 7));
    assert_eq!(seqs(&fast.rows(View::Structure, &Filter::parse(ALL))), seqs(&slow.rows(View::Structure, &Filter::parse(ALL))));
}

#[test]
fn an_exchange_begun_then_ended_is_one_entry() {
    let (_tmp, s) = session();
    let x = begin(&s, "127.0.0.1:50001", None, "POST", "https://example.com/api/cart?id=7");
    let mut model = Model::open(s.dir()).unwrap();
    assert_eq!(filtered(&model, ALL), [1]);
    let begun = model.entry(1).unwrap().clone();
    assert!(begun.in_flight);
    assert_eq!((begun.status, begun.took_ms, begun.outcome.as_str()), (None, None, IN_FLIGHT));
    assert_eq!((begun.method.as_str(), begun.host.as_str(), begun.path.as_str()), ("POST", "example.com", "/api/cart?id=7"));
    assert_eq!(begun.proto_short(), "h2");
    assert!(!begun.start.is_empty());

    end(x, 201, b"created");
    let index = lines(s.dir());
    assert_eq!(index.len(), 2, "{index:?}");
    let before = model.version();
    model.apply_line(&index[1]);
    assert!(model.version() > before);
    assert_eq!(filtered(&model, ALL), [1], "the end replaces the beginning");
    let ended = model.entry(1).unwrap().clone();
    assert!(!ended.in_flight);
    assert_eq!((ended.status, ended.outcome.as_str(), ended.res_bytes), (Some(201), "complete", 7));
    assert!(ended.took_ms.is_some());
    assert_eq!(ended.start, begun.start);

    // Lines that come again (the file read after the feed said the same) change nothing.
    let version = model.version();
    model.apply_line(&index[0]);
    model.apply_line(&index[1]);
    assert_eq!(model.entry(1).unwrap(), &ended, "a beginning does not take back an end");
    assert_eq!(model.version(), version);

    // And what cannot be read is passed over.
    model.apply_line("{\"kind\":\"http\",\"seq\":");
    model.apply_line("not json");
    model.apply_line("{\"kind\":\"something new\",\"seq\":9}");
    assert_eq!(filtered(&model, ALL), [1]);

    // An exchange that failed says why; one whose WebSocket opened is one.
    let failed = begin(&s, "127.0.0.1:50001", None, "GET", "https://down.example.com/");
    failed.finish(Outcome::Failed("connection refused".into())).unwrap();
    append(s.dir(), r#"{"kind":"ws","seq":2,"event":"open","extensions":""}"#);
    let reopened = Model::open(s.dir()).unwrap();
    let failed = reopened.entry(2).unwrap();
    assert_eq!((failed.status, failed.outcome.as_str(), failed.ws), (None, "failed: connection refused", true));
    assert!(failed.is_error());
    assert!(!reopened.entry(1).unwrap().ws);

    // A WebSocket that is open has begun and not ended: its `ws` line stands between.
    let _open = begin(&s, "127.0.0.1:50001", None, "GET", "https://example.com/socket");
    append(s.dir(), r#"{"kind":"ws","seq":3,"event":"open","extensions":"permessage-deflate"}"#);
    let reopened = Model::open(s.dir()).unwrap();
    let socket = reopened.entry(3).unwrap();
    assert!(socket.ws && socket.in_flight, "{socket:?}");
    // The same when the lines come one by one, whichever comes first.
    let (_tmp, empty) = session();
    let mut live = Model::open(empty.dir()).unwrap();
    for line in lines(s.dir()).iter().rev() {
        live.apply_line(line);
    }
    assert_eq!(live.entry(3), reopened.entry(3));
    assert_eq!(live.entry(2), reopened.entry(2));
}

#[test]
fn filter_terms_combine_and_negate() {
    let (_tmp, s) = session();
    append(s.dir(), &conn_line(1, "127.0.0.1:50001", Some((4211, "Google Chrome")), "mirrored"));
    exchange(&s, "127.0.0.1:50001", Some(1), "GET", "https://shop.example.com/products/1042", 200); // 1
    exchange(&s, "127.0.0.1:50001", Some(1), "POST", "https://shop.example.com/api/Cart", 200); // 2
    exchange(&s, "127.0.0.1:50002", None, "GET", "https://cdn.example.net/app.js", 200); // 3
    exchange(&s, "127.0.0.1:50002", None, "POST", "https://api.example.org/cart/items", 403); // 4
    let mut h1 = meta("127.0.0.1:50003", None, "GET", "http://plain.example.org/status/200");
    h1.proto = "HTTP/1.1".into();
    end(s.begin(h1).unwrap(), 204, b""); // 5
    let model = Model::open(s.dir()).unwrap();

    assert_eq!(filtered(&model, ALL), [1, 2, 3, 4, 5]);
    assert_eq!(filtered(&model, "   "), [1, 2, 3, 4, 5]);
    assert!(Filter::parse("  ").is_empty() && !Filter::parse("x").is_empty());
    // A bare term: URL, method, status and process, whatever the case.
    assert_eq!(filtered(&model, "cart"), [2, 4]);
    assert_eq!(filtered(&model, "CART"), [2, 4]);
    assert_eq!(filtered(&model, "post"), [2, 4]);
    assert_eq!(filtered(&model, "403"), [4]);
    assert_eq!(filtered(&model, "200"), [1, 2, 3, 5], "the status of four and the path of the fifth");
    assert_eq!(filtered(&model, "chrome"), [1, 2]);
    // Every term must hold.
    assert_eq!(filtered(&model, "cart shop"), [2]);
    assert_eq!(filtered(&model, "cart shop app.js"), [] as [u64; 0]);
    // A term can be turned round.
    assert_eq!(filtered(&model, "-cart"), [1, 3, 5]);
    assert_eq!(filtered(&model, "post -shop"), [4]);
    assert_eq!(filtered(&model, "-chrome -403"), [3, 5]);
    // The ones that look at one thing.
    assert_eq!(filtered(&model, "host:example.org"), [4, 5]);
    assert_eq!(filtered(&model, "host:SHOP"), [1, 2]);
    assert_eq!(filtered(&model, "-host:shop"), [3, 4, 5]);
    assert_eq!(filtered(&model, "method:post"), [2, 4]);
    assert_eq!(filtered(&model, "method:GET host:shop"), [1]);
    assert_eq!(filtered(&model, "method:pos"), [] as [u64; 0], "a method is a whole word");
    assert_eq!(filtered(&model, "proto:h1"), [5]);
    assert_eq!(filtered(&model, "proto:h2"), [1, 2, 3, 4]);
    assert_eq!(filtered(&model, "-proto:h2 status:204"), [5]);
    // A URL has a colon too, and is still looked for as it is.
    assert_eq!(filtered(&model, "https://cdn"), [3]);
    assert_eq!(filtered(&model, "-"), [] as [u64; 0], "a lone dash is a term like any other");

    // The structure view is filtered by the same terms, and counts what is left.
    let rows = model.rows(View::Structure, &Filter::parse("cart"));
    assert_eq!(seqs(&rows), [2, 4]);
    assert!(rows.iter().any(|row| matches!(row, Row::Client { label, count: 1, .. } if label == "Google Chrome (pid 4211)")), "{rows:?}");
    assert!(!rows.iter().any(|row| matches!(row, Row::Host { host, .. } if host == "cdn.example.net")), "{rows:?}");
}

#[test]
fn status_class_and_marks_filters() {
    let (_tmp, s) = session();
    exchange(&s, "127.0.0.1:50001", None, "GET", "https://example.com/ok", 200); // 1
    exchange(&s, "127.0.0.1:50001", None, "GET", "https://example.com/moved", 302); // 2
    exchange(&s, "127.0.0.1:50001", None, "GET", "https://example.com/blocked", 403); // 3
    exchange(&s, "127.0.0.1:50001", None, "GET", "https://example.com/missing", 404); // 4
    exchange(&s, "127.0.0.1:50001", None, "GET", "https://example.com/broken", 502); // 5
    begin(&s, "127.0.0.1:50001", None, "GET", "https://down.example.com/").finish(Outcome::Failed("connection refused".into())).unwrap(); // 6
    exchange(&s, "127.0.0.1:50001", None, "GET", "https://example.com/socket", 101); // 7
    append(s.dir(), r#"{"kind":"ws","seq":7,"event":"open","extensions":"permessage-deflate"}"#);
    append(s.dir(), r#"{"kind":"ws","seq":7,"event":"close","frames_in":2,"frames_out":2,"bytes_in":10,"bytes_out":10,"code":1000,"reason":""}"#);
    let _in_flight = begin(&s, "127.0.0.1:50001", None, "GET", "https://example.com/slow"); // 8
    let mut model = Model::open(s.dir()).unwrap();

    assert_eq!(filtered(&model, "status:403"), [3]);
    assert_eq!(filtered(&model, "status:4xx"), [3, 4]);
    assert_eq!(filtered(&model, "status:5xx"), [5]);
    assert_eq!(filtered(&model, "status:2xx"), [1]);
    assert_eq!(filtered(&model, "-status:4xx -status:5xx"), [1, 2, 6, 7, 8], "what has no status is of no class");
    assert_eq!(filtered(&model, "status:4XX"), [3, 4]);
    assert_eq!(filtered(&model, "is:error"), [3, 4, 5, 6]);
    assert_eq!(filtered(&model, "-is:error"), [1, 2, 7, 8]);
    assert_eq!(filtered(&model, "is:ws"), [7]);

    // Marks are whatever marks.json says, when the model is told to look again.
    assert_eq!(filtered(&model, "is:bookmarked"), [] as [u64; 0]);
    marks::update(s.dir(), |m| {
        m.entries.entry(2).or_default().bookmark = true;
        m.entries.entry(4).or_default().bookmark = true;
        m.entries.entry(4).or_default().strike = true;
        m.entries.entry(5).or_default().strike = true;
        m.entries.entry(1).or_default().highlight = Some("red".into());
    })
    .unwrap();
    assert_eq!(filtered(&model, "is:bookmarked"), [] as [u64; 0], "not before it looked");
    let before = model.version();
    model.reload_marks();
    assert!(model.version() > before);
    assert_eq!(filtered(&model, "is:bookmarked"), [2, 4]);
    assert_eq!(filtered(&model, "is:struck"), [4, 5]);
    assert_eq!(filtered(&model, "is:bookmarked -is:struck"), [2]);
    assert_eq!(filtered(&model, "is:struck status:4xx"), [4]);
    assert_eq!(model.marks().entries[&1].highlight.as_deref(), Some("red"));
    let version = model.version();
    model.reload_marks();
    assert_eq!(model.version(), version, "nothing changed: nothing to build again");

    // A session opened later has its marks from the start.
    assert_eq!(filtered(&Model::open(s.dir()).unwrap(), "is:bookmarked"), [2, 4]);
}

#[test]
fn clear_hides_what_was_there_and_keeps_what_comes() {
    let (_tmp, s) = session();
    exchange(&s, "127.0.0.1:50001", None, "GET", "https://example.com/one", 200);
    let slow = begin(&s, "127.0.0.1:50001", None, "GET", "https://example.com/slow");
    let mut model = Model::open(s.dir()).unwrap();
    assert_eq!(filtered(&model, ALL), [1, 2]);

    let before = model.version();
    model.clear();
    assert!(model.version() > before);
    assert_eq!(filtered(&model, ALL), [] as [u64; 0]);
    assert_eq!(model.rows(View::Structure, &Filter::parse(ALL)), []);
    assert_eq!(model.len(), 0);

    // What ends after the clear had begun before it and stays hidden; what begins after is shown.
    let had = lines(s.dir()).len();
    end(slow, 200, b"late");
    exchange(&s, "127.0.0.1:50001", None, "GET", "https://example.com/three", 200);
    for line in &lines(s.dir())[had..] {
        model.apply_line(line);
    }
    assert_eq!(filtered(&model, ALL), [3]);
    assert_eq!(model.len(), 1);
    assert_eq!(seqs(&model.rows(View::Structure, &Filter::parse(ALL))), [3]);

    // Nothing was deleted: the files are there, the entries can be asked for, and the
    // session opened again shows everything.
    assert!(model.entry(1).is_some() && model.entry(2).is_some());
    assert!(s.dir().join("http/000001.txt").is_file());
    assert_eq!(filtered(&Model::open(s.dir()).unwrap(), ALL), [1, 2, 3]);
    // Reading the index again does not bring back what was cleared.
    model.heal().unwrap();
    assert_eq!(filtered(&model, ALL), [3]);
}

#[test]
fn a_lagged_feed_is_healed_from_disk() {
    let (_tmp, s) = session();
    exchange(&s, "127.0.0.1:50001", None, "GET", "https://shop.example.com/one", 200);
    let slow = begin(&s, "127.0.0.1:50001", None, "GET", "https://shop.example.com/slow");
    let mut model = Model::open(s.dir()).unwrap();
    let all = Filter::parse(ALL);
    let host = model.rows(View::Structure, &all).iter().find_map(|row| if let Row::Host { key, .. } = row { Some(key.clone()) } else { None }).unwrap();
    model.toggle(&host);

    // The proxy writes on, and the window is told nothing of it but that it missed lines.
    end(slow, 200, b"done");
    exchange(&s, "127.0.0.1:50001", None, "GET", "https://shop.example.com/three", 404);
    exchange(&s, "127.0.0.1:50001", None, "GET", "https://other.example.com/four", 200);
    assert_eq!(filtered(&model, ALL), [1, 2]);
    assert!(model.entry(2).unwrap().in_flight);

    // This is what the control socket says to a reader that fell behind.
    let lagged = FeedEvent::of_line(r#"{"kind":"lagged","missed":5}"#);
    assert_eq!(lagged, FeedEvent::Lagged);
    assert_eq!(FeedEvent::of_line(r#"{"seq":1,"kind":"http","url":"https://example.com/?kind=lagged"}"#), FeedEvent::Line(r#"{"seq":1,"kind":"http","url":"https://example.com/?kind=lagged"}"#.into()));
    let before = model.version();
    feed::apply(&mut model, lagged);
    assert!(model.version() > before);
    assert_eq!(filtered(&model, ALL), [1, 2, 3, 4]);
    assert!(!model.entry(2).unwrap().in_flight);
    assert_eq!(model.entry(3).unwrap().status, Some(404));
    // The window is where it was: what was folded is still folded.
    let rows = model.rows(View::Structure, &all);
    assert!(rows.iter().any(|row| matches!(row, Row::Host { key, open: false, count: 3, .. } if *key == host)), "{rows:?}");
    assert_eq!(seqs(&rows), [4]);

    // A line cut short is the proxy in the middle of writing it: left for the next time.
    let mut index = std::fs::OpenOptions::new().append(true).open(s.dir().join("index.jsonl")).unwrap();
    index.write_all(br#"{"seq":5,"t":"2026-11-30T10:00:00.000+00:00","kind":"begin","client":"127.0.0.1:1","host":"half.example.com","meth"#).unwrap();
    feed::apply(&mut model, FeedEvent::Lagged);
    assert_eq!(filtered(&model, ALL), [1, 2, 3, 4]);

    // An ordinary line is applied as it is.
    feed::apply(&mut model, FeedEvent::Line(r#"{"seq":9,"t":"2026-11-30T10:00:01.000+00:00","kind":"begin","client":"127.0.0.1:1","host":"x.example.com","method":"GET","url":"https://x.example.com/","proto":"HTTP/2.0","upstream":"mirror","raw":"raw/000009.json"}"#.into()));
    assert_eq!(filtered(&model, ALL), [1, 2, 3, 4, 9]);
}

/// A proxy for a test: loopback, a free port, everything in `dir`.
fn config(dir: &Path, control: Control) -> Config {
    Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        socks: None,
        ca_dir: dir.join("ca"),
        session_dir: dir.join("session"),
        upstream: UpstreamConfig::default(),
        passthrough: Vec::new(),
        focus: Vec::new(),
        probe: Probe::Off,
        control,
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
    }
}

/// A feed and the signal its waker gives.
fn started(source: Source) -> (Feed, mpsc::Receiver<()>) {
    let (woken, wakes) = mpsc::channel();
    let feed = Feed::start(source, move || {
        let _ = woken.send(());
    });
    (feed, wakes)
}

/// The feed's events until `enough` says so. The waker must announce each of them.
fn events_until(feed: &mut Feed, wakes: &mpsc::Receiver<()>, enough: impl Fn(&[FeedEvent]) -> bool) -> Vec<FeedEvent> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut events = Vec::new();
    while !enough(&events) {
        match feed.poll() {
            Some(event) => events.push(event),
            None => {
                let left = deadline.checked_duration_since(Instant::now()).unwrap_or_else(|| panic!("the feed went silent after {events:?}"));
                wakes.recv_timeout(left).unwrap_or_else(|_| panic!("the feed's waker was not called; so far {events:?}"));
            }
        }
    }
    events
}

fn kinds(events: &[FeedEvent]) -> Vec<String> {
    events
        .iter()
        .map(|event| match event {
            FeedEvent::Line(line) => serde_json::from_str::<serde_json::Value>(line).unwrap()["kind"].as_str().unwrap().to_string(),
            FeedEvent::Lagged => "LAGGED".into(),
            FeedEvent::Stopped => "STOPPED".into(),
        })
        .collect()
}

#[test]
fn the_feed_ending_leaves_the_model_readable_and_marked_stopped() {
    let tmp = tempfile::tempdir().unwrap();
    let control: PathBuf = tmp.path().join("c.sock");
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let running = runtime.block_on(Proxy::start(config(tmp.path(), Control::At(control.clone())))).unwrap();
    let dir = running.session().dir().to_path_buf();
    exchange(running.session(), "127.0.0.1:50001", None, "GET", "https://example.com/before", 200);

    // As the window does it: attach first, then read what is there.
    let (mut feed, wakes) = started(Source::Attached { control: control.clone() });
    assert_eq!(feed.control(), Some(control.as_path()));
    let mut model = Model::open(&dir).unwrap();
    assert_eq!(filtered(&model, ALL), [1]);
    assert!(!model.stopped());

    let slow = begin(running.session(), "127.0.0.1:50001", None, "GET", "https://example.com/slow");
    exchange(running.session(), "127.0.0.1:50001", None, "GET", "https://example.com/after", 200);
    let events = events_until(&mut feed, &wakes, |events| events.len() == 3);
    assert_eq!(kinds(&events), ["begin", "begin", "http"]);
    for event in events {
        feed::apply(&mut model, event);
    }
    assert_eq!(filtered(&model, ALL), [1, 2, 3]);
    assert!(model.entry(2).unwrap().in_flight);

    // The proxy dies with an exchange in flight.
    std::mem::forget(slow);
    runtime.block_on(running.stop());
    let events = events_until(&mut feed, &wakes, |events| events.last() == Some(&FeedEvent::Stopped));
    assert_eq!(events, [FeedEvent::Stopped]);
    assert!(feed.poll().is_none(), "nothing comes after the end");
    let before = model.version();
    for event in events {
        feed::apply(&mut model, event);
    }
    assert!(model.stopped());
    assert!(model.version() > before, "the window has something new to say");

    // Everything is still there to read, from the model and from the disk.
    assert_eq!(filtered(&model, ALL), [1, 2, 3]);
    assert_eq!(model.entry(3).unwrap().status, Some(200));
    assert!(model.entry(2).unwrap().in_flight, "it never ended");
    assert_eq!(seqs(&model.rows(View::Structure, &Filter::parse("after"))), [3]);
    model.heal().unwrap();
    assert!(model.stopped());
    assert_eq!(filtered(&Model::open(&dir).unwrap(), ALL), [1, 2, 3]);
    drop(feed);
}

#[test]
fn attaching_where_no_proxy_answers_is_a_feed_that_has_stopped() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut feed, wakes) = started(Source::Attached { control: tmp.path().join("nobody.sock") });
    assert_eq!(events_until(&mut feed, &wakes, |events| !events.is_empty()), [FeedEvent::Stopped]);

    // A session that is only read has no feed at all, and says nothing.
    let (mut closed, wakes) = started(Source::Closed);
    assert!(closed.poll().is_none());
    assert!(wakes.recv_timeout(Duration::from_millis(50)).is_err());
    assert_eq!(closed.control(), None);
}

#[test]
fn dropping_an_attached_feed_lets_go_of_the_proxy() {
    let tmp = tempfile::tempdir().unwrap();
    let control: PathBuf = tmp.path().join("c.sock");
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let running = runtime.block_on(Proxy::start(config(tmp.path(), Control::At(control.clone())))).unwrap();
    let (feed, _wakes) = started(Source::Attached { control });
    // Blocked in a read with nothing to read: the drop must not wait for a line.
    let begun = Instant::now();
    drop(feed);
    assert!(begun.elapsed() < Duration::from_secs(2), "dropping the feed took {:?}", begun.elapsed());
    runtime.block_on(running.stop());
}

#[test]
fn an_own_proxy_feeds_the_window_and_stops_with_the_feed() {
    let tmp = tempfile::tempdir().unwrap();
    let control: PathBuf = tmp.path().join("c.sock");
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let running = runtime.block_on(Proxy::start(config(tmp.path(), Control::At(control.clone())))).unwrap();
    let session = running.session().clone();
    let http = running.http_addr();

    let (mut feed, wakes) = started(Source::Own(running));
    assert_eq!(feed.control(), Some(control.as_path()));
    exchange(&session, "127.0.0.1:50001", None, "GET", "https://example.com/one", 200);
    session.set_recording(false);
    let events = events_until(&mut feed, &wakes, |events| events.len() == 3);
    assert_eq!(kinds(&events), ["begin", "http", "recording"]);
    let mut model = Model::open(session.dir()).unwrap();
    assert!(!model.recording(), "the index said recording was switched off");
    model.apply_line(r#"{"kind":"recording","on":true}"#);
    assert!(model.recording());

    // The window's own proxy ends with the window: its port is free again.
    assert!(std::net::TcpStream::connect(http).is_ok());
    drop(feed);
    assert!(!control.exists(), "the control socket is removed when the proxy stops");
    assert!(std::net::TcpStream::connect(http).is_err(), "the proxy still listens on {http}");
}

#[test]
fn a_hundred_thousand_entries_load_and_filter_quickly() {
    const N: u64 = 100_000;
    // As a session of that size has them: each exchange's beginning and its end, a
    // connection's line now and then.
    let mut index = String::new();
    for seq in 1..=N {
        let (conn, host) = (seq / 50 + 1, seq % 40);
        let client = format!("127.0.0.1:{}", 40000 + conn % 20000);
        let url = format!("https://host{host}.example.com/api/items/{seq}?page={}&q=shoes", seq % 7);
        let method = if seq % 5 == 0 { "POST" } else { "GET" };
        let t = format!("2026-11-30T10:{:02}:{:02}.{:03}+01:00", seq / 6000 % 60, seq / 100 % 60, seq % 1000);
        if seq % 50 == 1 {
            index.push_str(&conn_line(conn, &client, (conn % 3 != 0).then_some((4000 + (conn % 4) as u32, "Google Chrome")), "mirrored"));
            index.push('\n');
        }
        index.push_str(&format!(
            "{{\"seq\":{seq},\"t\":\"{t}\",\"kind\":\"begin\",\"client\":\"{client}\",\"host\":\"host{host}.example.com\",\"method\":\"{method}\",\"url\":\"{url}\",\"proto\":\"HTTP/2.0\",\"upstream\":\"mirror\",\"conn\":{conn},\"stream\":{},\"raw\":\"raw/{seq:06}.json\"}}\n",
            seq % 50 * 2 + 1
        ));
        let status = if seq % 10 == 0 { 403 } else { 200 };
        index.push_str(&format!(
            "{{\"seq\":{seq},\"t\":\"{t}\",\"kind\":\"http\",\"client\":\"{client}\",\"host\":\"host{host}.example.com\",\"role\":\"proxy\",\"method\":\"{method}\",\"url\":\"{url}\",\"status\":{status},\"ms\":{},\"req_bytes\":0,\"res_bytes\":{},\"proto\":\"HTTP/2.0\",\"upstream\":\"mirror\",\"conn\":{conn},\"stream\":{},\"file\":\"http/{seq:06}.txt\",\"raw\":\"raw/{seq:06}.json\"}}\n",
            seq % 900,
            seq * 13 % 100_000,
            seq % 50 * 2 + 1
        ));
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("index.jsonl"), &index).unwrap();
    // What makes the opening quick is that such lines are read without the JSON parser.
    // The time alone does not show it on a fast machine: every exchange's line is asked.
    let slow = index.lines().filter(|line| !line.contains("\"kind\":\"conn\"") && !reads_fast(line)).count();
    assert_eq!(slow, 0, "{slow} of the exchanges' lines are read by the JSON parser, not by the fast reader");

    let begun = Instant::now();
    let model = Model::open(tmp.path()).unwrap();
    let opening = begun.elapsed();
    assert_eq!(model.len(), N as usize);

    // A filter change builds the rows from what is in memory. That it does not go to the
    // disk is shown by taking the disk away.
    drop(tmp);
    let timed = |view: View, filter: &str| {
        let filter = Filter::parse(filter);
        let begun = Instant::now();
        let rows = model.rows(view, &filter);
        (rows, begun.elapsed())
    };
    let (all, t_all) = timed(View::Sequence, ALL);
    let (blocked, t_blocked) = timed(View::Sequence, "status:403 host:example.com");
    let (text, t_text) = timed(View::Sequence, "ITEMS/99 -post chrome");
    let (tree, t_tree) = timed(View::Structure, "shoes");
    assert_eq!(all.len(), N as usize);
    assert_eq!(blocked.len(), N as usize / 10);
    assert!(!text.is_empty() && text.len() < 2000, "{}", text.len());
    assert_eq!(seqs(&tree).len(), N as usize);
    assert!(tree.len() > N as usize + 40, "clients and hosts above the entries: {}", tree.len());
    assert_eq!(model.entry(N).unwrap().status, Some(403));
    assert_eq!(model.entry(77_777).unwrap().path, "/api/items/77777?page=0&q=shoes");

    // The aim is under a second to open and under 100 ms for the rows; the assertion
    // leaves room for a loaded machine.
    eprintln!("100,000 entries: open {opening:?}, rows {t_all:?} / {t_blocked:?} / {t_text:?}, structure {t_tree:?}");
    assert!(opening < Duration::from_secs(3), "opening took {opening:?}");
    for (what, took) in [("all", t_all), ("status and host", t_blocked), ("text", t_text), ("structure", t_tree)] {
        assert!(took < Duration::from_millis(500), "rows ({what}) took {took:?}");
    }
}

/// What the rules put in the index: an exchange a rule touched has `rules` on its line,
/// read by either reader into the entry.
#[test]
fn the_rules_of_an_exchange_are_read_from_its_line() {
    let (_tmp, s) = session();
    let mut blocked = begin(&s, "127.0.0.1:50001", None, "GET", "https://example.com/ads/1");
    blocked.rules(&["block#0".to_string(), "no_caching".to_string()]);
    end(blocked, 403, b"blocked");
    let mut cut = begin(&s, "127.0.0.1:50001", None, "GET", "https://example.com/cut");
    cut.rules(&["rewrite#2".to_string()]);
    cut.response_head(200, Vec::new());
    cut.finish(Outcome::Incomplete).unwrap();
    exchange(&s, "127.0.0.1:50001", None, "GET", "https://example.com/plain", 200);
    let index = lines(s.dir());
    let ruled: Vec<&String> = index.iter().filter(|line| line.contains("\"kind\":\"http\"")).collect();
    assert!(ruled[0].ends_with(",\"rules\":[\"block#0\",\"no_caching\"]}"), "{}", ruled[0]);
    assert!(ruled[1].ends_with(",\"incomplete\":true,\"rules\":[\"rewrite#2\"]}"), "{}", ruled[1]);
    // With No Caching on, every line of a session has rules: they are read fast too.
    assert!(reads_fast(ruled[0]) && reads_fast(ruled[1]));
    assert!(!reads_fast(&ruled[0].replace("\"]}", "\"],\"new\":1}")), "a field it does not know");
    let model = Model::open(s.dir()).unwrap();
    let entry = model.entry(1).unwrap().clone();
    assert_eq!((entry.status, entry.outcome.as_str(), entry.path.as_str(), entry.res_bytes), (Some(403), "complete", "/ads/1", 7));
    assert_eq!(entry.rules, ["block#0", "no_caching"]);
    assert_eq!((model.entry(2).unwrap().rules.clone(), model.entry(2).unwrap().outcome.as_str()), (vec!["rewrite#2".to_string()], "incomplete"));
    assert!(model.entry(3).unwrap().rules.is_empty());
    // The JSON reader gives the same.
    let (_tmp2, other) = session();
    let mut slow = Model::open(other.dir()).unwrap();
    for line in &ruled {
        let spaced = format!("{} }}", &line[..line.len() - 1]);
        assert!(!reads_fast(&spaced));
        slow.apply_line(&spaced);
    }
    assert_eq!((slow.entry(1), slow.entry(2)), (Some(&entry), model.entry(2)));

    // The filter: anything a rule touched, a list's rules, one rule.
    assert_eq!(filtered(&model, "is:ruled"), [1, 2]);
    assert_eq!(filtered(&model, "-is:ruled"), [3]);
    assert_eq!(filtered(&model, "rule:block"), [1]);
    assert_eq!(filtered(&model, "rule:block#0"), [1]);
    assert_eq!(filtered(&model, "rule:block#1"), [0u64; 0]);
    assert_eq!(filtered(&model, "rule:rewrite"), [2]);
    assert_eq!(filtered(&model, "rule:REWRITE#2"), [2]);
    assert_eq!(filtered(&model, "rule:rewrite#20"), [0u64; 0]);
    assert_eq!(filtered(&model, "rule:no_caching"), [1]);
    assert_eq!(filtered(&model, "-rule:block is:ruled"), [2]);
    // `rule:` with nothing after it is a word like any other.
    assert_eq!(filtered(&model, "rule:"), [0u64; 0]);
}

/// A hold at a breakpoint has lines of its own in the index. The model marks the exchange
/// as held from `hit` until whatever ends the hold, and says what ended it.
#[test]
fn the_models_held_marks_follow_the_breakpoint_lines() {
    let (_tmp, s) = session();
    let line = |seq: u64, id: u64, phase: &str, event: &str| format!(r#"{{"kind":"breakpoint","seq":{seq},"id":{id},"phase":"{phase}","event":"{event}"}}"#);
    let one = begin(&s, "127.0.0.1:50002", None, "GET", "https://example.com/held");
    let two = begin(&s, "127.0.0.1:50002", None, "POST", "https://example.com/pay");
    exchange(&s, "127.0.0.1:50002", None, "GET", "https://example.com/free", 200);
    let mut model = Model::open(s.dir()).unwrap();
    assert_eq!((model.held_count(), model.held(1)), (0, None));

    // Every way a hold ends, at either phase: held from the hit, not held after.
    let mut id = 0;
    for phase in [HoldPhase::Request, HoldPhase::Response] {
        for event in ["resumed", "edited", "aborted", "timeout"] {
            id += 1;
            let version = model.version();
            model.apply_line(&line(1, id, phase.as_str(), "hit"));
            assert_eq!(model.held(1), Some(&HeldMark { id, phase }), "{phase:?} {event}");
            assert_eq!((model.held_count(), model.held(2), model.held(3)), (1, None, None));
            assert!(model.version() > version, "the rows are built again: the mark is in them");
            assert_eq!(filtered(&model, "is:held"), [1]);
            let version = model.version();
            model.apply_line(&line(1, id, phase.as_str(), event));
            assert_eq!((model.held(1), model.held_count()), (None, 0), "{phase:?} {event}");
            assert!(model.version() > version);
            assert_eq!(model.released(1), Some((id, event)));
            assert_eq!(filtered(&model, "is:held"), [0u64; 0]);
            // Said twice, or its beginning said again after its end (the feed and the file
            // both have the lines): nothing changes.
            let version = model.version();
            model.apply_line(&line(1, id, phase.as_str(), "hit"));
            model.apply_line(&line(1, id, phase.as_str(), event));
            assert_eq!((model.held(1), model.version()), (None, version));
        }
    }
    // The exchange itself is in flight all along: its own line says how it ended.
    assert_eq!(model.entry(1).unwrap().outcome, IN_FLIGHT);

    // Two held at once; one of them at the request and then at the response.
    model.apply_line(&line(1, 20, "request", "hit"));
    model.apply_line(&line(2, 21, "request", "hit"));
    assert_eq!((model.held_count(), filtered(&model, "is:held")), (2, vec![1, 2]));
    model.apply_line(&line(2, 21, "request", "edited"));
    model.apply_line(&line(2, 22, "response", "hit"));
    assert_eq!(model.held(2), Some(&HeldMark { id: 22, phase: HoldPhase::Response }));
    // An end for another hold of the same exchange is not this one's.
    model.apply_line(&line(2, 21, "request", "edited"));
    assert_eq!(model.held_count(), 2);
    // A line for an exchange the model has not seen marks nothing that is shown, and
    // makes no entry.
    model.apply_line(&line(99, 30, "request", "hit"));
    assert_eq!((model.entry(99), model.len()), (None, 3));
    // An event this version does not know changes nothing.
    model.apply_line(&line(1, 20, "request", "pondered"));
    assert_eq!(model.held(1), Some(&HeldMark { id: 20, phase: HoldPhase::Request }));

    // An exchange that has ended is not held, whatever was (not) said about its hold.
    end(two, 200, b"ok");
    let ended = lines(s.dir()).into_iter().rfind(|line| line.contains("\"kind\":\"http\"")).unwrap();
    model.apply_line(&ended);
    assert_eq!((model.held(2), model.held_count()), (None, 1 + 1), "the one of exchange 99 is still counted");
    // A proxy that has stopped holds nothing.
    model.set_stopped();
    assert_eq!((model.held_count(), model.held(1)), (0, None));

    // And from the file, between the other lines: read in order, the same comes out.
    append(s.dir(), &line(1, 1, "request", "hit"));
    append(s.dir(), &line(1, 1, "request", "resumed"));
    append(s.dir(), &line(1, 2, "response", "hit"));
    let reopened = Model::open(s.dir()).unwrap();
    assert_eq!(reopened.held(1), Some(&HeldMark { id: 2, phase: HoldPhase::Response }));
    assert_eq!(filtered(&reopened, ALL), [1, 2, 3]);
    append(s.dir(), &line(1, 2, "response", "aborted"));
    end(one, 200, b"ok");
    let reopened = Model::open(s.dir()).unwrap();
    assert_eq!((reopened.held_count(), reopened.entry(1).unwrap().status), (0, Some(200)));
}

// ── Devices (WireGuard peers) ────────────────────────────────────────────────────────────

/// A connection's line as the core writes it for a WireGuard peer: no process, and `via`
/// naming the peer.
fn peer_conn_line(conn: u64, client: &str, peer: &str) -> String {
    let mut line: serde_json::Value = serde_json::from_str(&conn_line(conn, client, None, "nearest:safari_ios_18")).unwrap();
    line["via"] = serde_json::json!({"kind": "wireguard", "peer": peer});
    line.to_string()
}

/// The client nodes of the structure view: label, count, and whether it is a device.
fn clients(model: &Model, filter: &str) -> Vec<(String, usize, bool)> {
    model
        .rows(View::Structure, &Filter::parse(filter))
        .iter()
        .filter_map(|row| match row {
            Row::Client { label, count, device, .. } => Some((label.clone(), *count, *device)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_peer_is_a_client_node_named_after_it() {
    let (_tmp, s) = session();
    // A program on this machine; then a phone in the tunnel: its plain HTTP first (no
    // connection line is ever written for that), then a TLS connection whose line names
    // the peer, then a second device whose line comes after its exchange.
    append(s.dir(), &conn_line(1, "127.0.0.1:50001", Some((4211, "Google Chrome")), "mirrored"));
    exchange(&s, "127.0.0.1:50001", Some(1), "GET", "https://shop.example.com/", 200);
    let plain = exchange(&s, "10.77.0.2:50100", Some(2), "GET", "http://news.example.org/", 200);
    append(s.dir(), &peer_conn_line(3, "10.77.0.2:50101", "iPhone"));
    let tls = exchange(&s, "10.77.0.2:50101", Some(3), "GET", "https://m.example.com/feed", 200);
    let again = exchange(&s, "10.77.0.2:50101", Some(3), "POST", "https://m.example.com/like", 201);
    let pixel = exchange(&s, "10.77.0.3:41000", Some(4), "GET", "https://m.example.com/feed", 200);
    append(s.dir(), &peer_conn_line(4, "10.77.0.3:41000", "Pixel 8"));
    // After the device was named: plain HTTP from its address is the device's at once.
    let later = exchange(&s, "10.77.0.2:50102", Some(5), "GET", "http://news.example.org/2", 200);

    let mut model = Model::open(s.dir()).unwrap();
    assert_eq!(
        clients(&model, ALL),
        [("Google Chrome (pid 4211)".to_string(), 1, false), ("iPhone".to_string(), 4, true), ("Pixel 8".to_string(), 1, true)],
        "{:?}",
        model.rows(View::Structure, &Filter::parse(ALL))
    );
    // Under the device, its hosts and their exchanges, as under any client.
    let rows = model.rows(View::Structure, &Filter::parse(ALL));
    let at = rows.iter().position(|row| matches!(row, Row::Client { label, .. } if label == "iPhone")).unwrap();
    assert!(matches!(&rows[at + 1], Row::Host { host, count: 2, .. } if host == "news.example.org"), "{rows:?}");
    assert_eq!(rows[at + 2], Row::Entry { seq: plain, depth: 2 });
    assert_eq!(rows[at + 3], Row::Entry { seq: later, depth: 2 });
    assert!(matches!(&rows[at + 4], Row::Host { host, count: 2, .. } if host == "m.example.com"), "{rows:?}");
    for seq in [plain, tls, again, later] {
        assert_eq!(model.entry(seq).unwrap().peer.as_deref(), Some("iPhone"), "exchange {seq}");
    }
    assert_eq!(model.entry(pixel).unwrap().peer.as_deref(), Some("Pixel 8"));
    assert_eq!(model.entry(1).unwrap().peer, None);

    // Read line by line as a live run hands them over, the same comes out.
    let (_tmp2, empty) = session();
    let mut live = Model::open(empty.dir()).unwrap();
    for line in lines(s.dir()) {
        live.apply_line(&line);
        live.apply_line(&line);
    }
    assert_eq!(clients(&live, ALL), clients(&model, ALL));

    // A device's node folds like any other, and its key is not a program's or an address's.
    let key = rows.iter().find_map(|row| if let Row::Client { key, label, .. } = row { (label == "iPhone").then(|| key.clone()) } else { None }).unwrap();
    model.toggle(&key);
    assert!(model.rows(View::Structure, &Filter::parse(ALL)).iter().any(|row| matches!(row, Row::Client { label, open: false, .. } if label == "iPhone")));
}

#[test]
fn a_device_is_found_by_peer_and_is_device() {
    let (_tmp, s) = session();
    append(s.dir(), &conn_line(1, "127.0.0.1:50001", Some((77, "curl")), "plain"));
    let local = exchange(&s, "127.0.0.1:50001", Some(1), "GET", "https://example.com/", 200);
    append(s.dir(), &peer_conn_line(2, "10.77.0.2:50101", "iPhone"));
    let phone = exchange(&s, "10.77.0.2:50101", Some(2), "GET", "https://example.com/phone", 200);
    append(s.dir(), &peer_conn_line(3, "10.77.0.3:50101", "Anna iPad"));
    let tablet = exchange(&s, "10.77.0.3:50101", Some(3), "GET", "https://example.com/tablet", 200);
    let model = Model::open(s.dir()).unwrap();

    assert_eq!(filtered(&model, "peer:iPhone"), [phone]);
    assert_eq!(filtered(&model, "peer:iphone"), [phone], "names are matched whatever their case");
    assert_eq!(filtered(&model, "peer:anna"), [tablet], "a part of a name, as host: has it");
    assert_eq!(filtered(&model, "is:device"), [phone, tablet]);
    assert_eq!(filtered(&model, "-is:device"), [local]);
    assert_eq!(filtered(&model, "-peer:iphone"), [local, tablet]);
    // A bare word finds the device as it finds a program.
    assert_eq!(filtered(&model, "ipad"), [tablet]);
    // The structure view is filtered by the same terms.
    assert_eq!(clients(&model, "is:device"), [("iPhone".to_string(), 1, true), ("Anna iPad".to_string(), 1, true)]);
}

#[test]
fn udp_lines_are_no_exchanges_and_are_counted_per_device() {
    let (_tmp, s) = session();
    append(s.dir(), &peer_conn_line(1, "10.77.0.2:50101", "iPhone"));
    let seq = exchange(&s, "10.77.0.2:50101", Some(1), "GET", "https://example.com/", 200);
    let udp = |dst: &str, packets: u64, bytes: u64| {
        serde_json::json!({"kind": "udp", "t": "2026-11-30T10:00:00.000+01:00", "peer": "iPhone", "dst": dst,
            "packets_out": packets, "packets_in": packets + 1, "bytes_out": bytes, "bytes_in": bytes * 2})
        .to_string()
    };
    append(s.dir(), &udp("203.0.113.7:443", 10, 1_000));
    append(s.dir(), &udp("203.0.113.8:3478", 2, 100));

    let mut model = Model::open(s.dir()).unwrap();
    // Not one more line of the list, in either view, and nothing to select.
    assert_eq!(model.len(), 1);
    assert_eq!(filtered(&model, ALL), [seq]);
    assert_eq!(clients(&model, ALL), [("iPhone".to_string(), 1, true)]);
    let other = model.udp("iPhone").unwrap();
    assert_eq!((other.flows, other.packets_out, other.packets_in, other.bytes_out, other.bytes_in), (2, 12, 14, 1_100, 2_200));
    assert_eq!(model.udp("Pixel"), None);

    // Read again (the feed and the file both have the lines), it counts once.
    let before = model.udp("iPhone");
    model.heal().unwrap();
    for line in lines(s.dir()) {
        model.apply_line(&line);
    }
    assert_eq!(model.udp("iPhone"), before);
    assert_eq!(model.len(), 1);
}

/// Plain HTTP of a device has no connection line: it is filed by the tunnel address a
/// connection line named a device at. When the proxy's devices say that address is another
/// device's now (one was removed, another given its address), what comes from it is not
/// filed under the old name; the new device's own line names it, and then it is the new
/// device's. What was the old device's stays the old device's.
#[test]
fn an_address_another_device_has_now_is_not_filed_under_the_old_name() {
    let (_tmp, s) = session();
    append(s.dir(), &peer_conn_line(1, "10.77.0.2:50101", "iPhone"));
    let old = exchange(&s, "10.77.0.2:50102", Some(2), "GET", "http://news.example.org/old", 200);
    let mut model = Model::open(s.dir()).unwrap();
    assert_eq!(model.entry(old).unwrap().peer.as_deref(), Some("iPhone"));
    let seen = lines(s.dir()).len();

    // iPhone is removed and iPad has its address.
    model.devices_known(&[("iPad".to_string(), "10.77.0.2".to_string())]);
    let new = exchange(&s, "10.77.0.2:50200", Some(3), "GET", "http://news.example.org/new", 200);
    append(s.dir(), &peer_conn_line(4, "10.77.0.2:50201", "iPad"));
    let tls = exchange(&s, "10.77.0.2:50201", Some(4), "GET", "https://m.example.com/", 200);
    let all = lines(s.dir());
    let mut applied = 0;
    for line in &all[seen..] {
        model.apply_line(line);
        applied += 1;
        if applied == 1 {
            assert_ne!(model.entry(new).unwrap().peer.as_deref(), Some("iPhone"), "the new device's plain HTTP was filed under the old name");
        }
    }
    assert_eq!((model.entry(new).unwrap().peer.as_deref(), model.entry(tls).unwrap().peer.as_deref()), (Some("iPad"), Some("iPad")));
    assert_eq!(model.entry(old).unwrap().peer.as_deref(), Some("iPhone"), "what was iPhone's stays iPhone's");
    // The device that is still where it was keeps its address.
    model.devices_known(&[("iPad".to_string(), "10.77.0.2".to_string())]);
    let later = exchange(&s, "10.77.0.2:50300", Some(5), "GET", "http://news.example.org/later", 200);
    model.apply_line(lines(s.dir()).last().unwrap());
    assert_eq!(model.entry(later).unwrap().peer.as_deref(), Some("iPad"));
}

/// An HTTP/3 exchange (stage 6) is `h3` wherever the list says how an exchange travelled,
/// and `proto:h3` finds it and nothing else. Its line is read without the JSON parser, a
/// QUIC stream id of 62 bits and all, and says the same either way; its connection's line
/// (`"transport":"quic"`) names what the site was shown.
#[test]
fn an_h3_exchange_is_h3_in_the_list_and_by_the_filter() {
    let (_tmp, s) = session();
    let h2 = exchange(&s, "127.0.0.1:50001", Some(1), "GET", "https://example.com/two", 200);
    let mut asked = meta("127.0.0.1:61500", Some(2), "GET", "https://video.example.com/api/manifest.json");
    (asked.proto, asked.stream, asked.req_headers_normalised) = ("HTTP/3".into(), Some((1 << 62) - 4), true);
    let mut x = s.begin(asked).unwrap();
    let h3 = x.seq();
    x.identity("plain-quic");
    end(x, 200, b"{}");
    let mut plain = meta("127.0.0.1:50003", None, "GET", "http://example.com/one");
    plain.proto = "HTTP/1.1".into();
    let x = s.begin(plain).unwrap();
    let h1 = x.seq();
    end(x, 200, b"ok");
    append(s.dir(), &serde_json::json!({"kind": "conn", "conn": 2, "client": "127.0.0.1:61500", "process": null, "host": "video.example.com",
        "ja3": "0", "ja4": "q13d0312h3_55b375c5d22e_178839b6cec1", "h2": null, "identity": "plain-quic", "file": "tls/000002.txt", "transport": "quic"}).to_string());

    let index = lines(s.dir());
    let line = index.iter().find(|line| line.contains("\"kind\":\"http\"") && line.contains("HTTP/3")).unwrap();
    assert!(reads_fast(line), "{line}");
    let fast = Model::open(s.dir()).unwrap();
    let (_tmp2, empty) = session();
    let mut slow = Model::open(empty.dir()).unwrap();
    for line in &index {
        slow.apply_line(&format!("{} }}", &line[..line.len() - 1]));
    }
    assert_eq!(fast.entry(h3), slow.entry(h3));

    let e = fast.entry(h3).unwrap();
    assert_eq!((e.proto.as_str(), e.proto_short(), e.identity.as_str()), ("HTTP/3", "h3", "plain-quic"));
    assert_eq!(fast.entry(h2).unwrap().proto_short(), "h2");
    assert_eq!(fast.entry(h1).unwrap().proto_short(), "h1");
    assert_eq!(filtered(&fast, "proto:h3"), [h3]);
    assert_eq!(filtered(&fast, "proto:H3"), [h3]);
    assert_eq!(filtered(&fast, "-proto:h3"), [h2, h1]);
    assert_eq!(filtered(&fast, "proto:h2"), [h2]);
    assert_eq!(filtered(&fast, "proto:http/3"), [h3]);
    // The line under the URL says it too.
    assert!(crate::window::summary(e, false).contains(" · h3 · plain-quic"), "{}", crate::window::summary(e, false));
}

/// The browser the proxy launched is one client node, "Launched browser", whichever of its
/// processes a connection is: its TLS that came without CONNECT (`via: "browser"`; the
/// proxy found the helper that holds the socket) and its QUIC at the `--h3` listener
/// (`via: "h3"`, no program looked for). `is:browser` finds what is its.
#[test]
fn the_launched_browser_is_one_client_node() {
    let (_tmp, s) = session();
    // The exchanges before their connections' lines: the program is looked up beside them.
    let tls = exchange(&s, "127.0.0.1:50001", Some(1), "GET", "https://video.example.com/", 200);
    let quic = exchange(&s, "127.0.0.1:61500", Some(2), "GET", "https://video.example.com/a.json", 200);
    let curl = exchange(&s, "127.0.0.1:50077", Some(3), "GET", "https://api.example.org/", 200);
    append(s.dir(), &serde_json::json!({"kind": "conn", "conn": 1, "client": "127.0.0.1:50001", "process": {"pid": 812, "name": "Google Chrome Helper", "path": "/x"},
        "host": "video.example.com", "ja3": "0", "ja4": "t13d", "h2": null, "identity": "mirrored", "file": "tls/000001.txt", "via": "browser"}).to_string());
    append(s.dir(), &serde_json::json!({"kind": "conn", "conn": 2, "client": "127.0.0.1:61500", "process": null, "host": "video.example.com",
        "ja3": "0", "ja4": "q13d", "h2": null, "identity": "nearest:chrome_149", "file": "tls/000002.txt", "via": "h3", "transport": "quic"}).to_string());
    append(s.dir(), &conn_line(3, "127.0.0.1:50077", Some((77, "curl")), "plain"));

    let model = Model::open(s.dir()).unwrap();
    let clients: Vec<(String, usize, bool)> = model
        .rows(View::Structure, &Filter::parse(ALL))
        .iter()
        .filter_map(|row| match row {
            Row::Client { label, count, browser, .. } => Some((label.clone(), *count, *browser)),
            _ => None,
        })
        .collect();
    assert_eq!(clients, [("Launched browser".to_string(), 2, true), ("curl (pid 77)".to_string(), 1, false)]);
    // The program the proxy found is still said of the exchange.
    assert_eq!(model.entry(tls).unwrap().process.as_deref(), Some("Google Chrome Helper"));
    assert_eq!(filtered(&model, "is:browser"), [tls, quic]);
    assert_eq!(filtered(&model, "-is:browser"), [curl]);
}
