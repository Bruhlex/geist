//! Drafts, cURL and the files of the Compose tab: everything of it that needs no proxy.
//! Whatever is written is written into a temporary directory.

use std::path::{Path, PathBuf};

use serde_json::json;
use geist_core::http1::Header;
use geist_core::replay;
use geist_core::session::RawExchange;

use super::curl;
use super::draft::{Body, Draft, Field, Identity, form_decode, form_encode, query_fields};
use super::store::{Folder, HISTORY_BODY_MAX, HISTORY_MAX, History, Open, Saved};

/// A recorded exchange with this request.
fn recorded(method: &str, url: &str, proto: &str, headers: &[(&str, &str)]) -> RawExchange {
    let headers: Vec<_> = headers.iter().map(|(name, value)| json!([name, value])).collect();
    serde_json::from_value(json!({
        "seq": 12, "start": "2026-11-30T10:14:02.150+01:00", "headers_at": null, "end": null,
        "client": "127.0.0.1:52011", "host": "shop.example.com", "method": method, "url": url, "proto": proto,
        "upstream": "mirror", "req_headers": headers, "req_headers_normalised": false,
        "status": 200, "res_headers": [], "res_headers_normalised": true,
        "req_bytes": 0, "res_bytes": 0, "outcome": "complete", "error": null, "notes": [], "conn": 3,
    }))
    .unwrap()
}

fn on(pairs: &[(&str, &str)]) -> Vec<Field> {
    pairs.iter().map(|(name, value)| Field::new(*name, *value)).collect()
}

fn sent(headers: &[Header]) -> Vec<(String, String)> {
    headers.iter().map(|h| (h.name.clone(), String::from_utf8_lossy(&h.value).into_owned())).collect()
}

fn pairs(fields: &[(&str, &str)]) -> Vec<(String, String)> {
    fields.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect()
}

#[test]
fn a_draft_from_an_entry_sends_back_the_same_head() {
    // HTTP/1.1: every line, in its order and spelling, and the body's bytes.
    let body = br#"{"listing_id":"l1","quantity":2}"#;
    let lines = [
        ("Host", "api.example.org"),
        ("User-Agent", "curl/8.7.1"),
        ("accept", "*/*"),
        ("X-Trace", "a"),
        ("Content-Type", "application/json"),
        ("X-Trace", "b"),
        ("Content-Length", "32"),
        ("COOKIE", "session=demo-0000; theme=dark"),
    ];
    let raw = recorded("POST", "https://api.example.org/v1/orders?sort=price&sort=&q=a%20b&flag#top", "HTTP/1.1", &lines);
    let draft = Draft::from_entry(&raw, body);
    assert_eq!((draft.method.as_str(), draft.url.as_str()), ("POST", "https://api.example.org/v1/orders?sort=price&sort=&q=a%20b&flag#top"));
    assert_eq!(draft.headers, on(&lines));
    assert_eq!(draft.params, on(&[("sort", "price"), ("sort", ""), ("q", "a%20b"), ("flag", "")]));
    assert_eq!(draft.body, Body::Text(String::from_utf8_lossy(body).into_owned()));
    assert_eq!((draft.identity.clone(), draft.from_seq, draft.proto.as_deref()), (Identity::AsRecorded, Some(12), Some("http/1.1")));
    assert_eq!(draft.name, "api.example.org/v1/orders", "the method stands beside the name wherever it is shown");

    let request = draft.to_request().unwrap();
    assert_eq!(request, replay::from_record(&raw, body.to_vec()), "what the proxy's own repeat would send");

    // HTTP/2: the pseudo-headers are the method and the URL, not lines of the draft; the
    // proxy never sends them as lines either.
    let h2 = [
        (":method", "GET"),
        (":authority", "shop.example.com"),
        (":scheme", "https"),
        (":path", "/api/event/5521904/listings?sort=price&quantity=2"),
        ("sec-ch-ua-platform", "\"macOS\""),
        ("user-agent", "Mozilla/5.0"),
        ("accept", "application/json, text/plain, */*"),
    ];
    let raw = recorded("GET", "https://shop.example.com/api/event/5521904/listings?sort=price&quantity=2", "HTTP/2.0", &h2);
    let draft = Draft::from_entry(&raw, b"");
    assert_eq!(draft.headers, on(&h2[4..]));
    assert_eq!(draft.body, Body::None);
    let request = draft.to_request().unwrap();
    let theirs = replay::from_record(&raw, Vec::new());
    assert_eq!((request.method.as_str(), request.url.as_str(), request.proto.as_deref(), &request.body), (theirs.method.as_str(), theirs.url.as_str(), Some("h2"), &theirs.body));
    assert_eq!(request.headers, theirs.headers[4..], "the lines that are sent as lines");
}

#[test]
fn switched_off_fields_are_left_out_and_order_is_kept() {
    let mut draft = Draft::new(1);
    draft.method = "PUT".into();
    draft.url = "https://shop.example.com/api/cart?a=1&c=3".into();
    draft.params = vec![Field::new("a", "1"), Field { on: false, name: "b".into(), value: "2".into() }, Field::new("c", "3")];
    draft.headers = vec![
        Field::new("X-Zulu", "1"),
        Field { on: false, name: "Cookie".into(), value: "session=demo-0000".into() },
        Field::new("accept", "*/*"),
        // A row nobody filled in is no line.
        Field::new("", ""),
        Field::new("X-Alpha", ""),
        Field::new("X-Zulu", "2"),
    ];
    draft.body = Body::Form(vec![Field::new("name", "Ada Lovelace"), Field { on: false, name: "debug".into(), value: "1".into() }, Field::new("note", "a&b=c")]);

    let request = draft.to_request().unwrap();
    assert_eq!(request.method, "PUT");
    assert_eq!(request.url, "https://shop.example.com/api/cart?a=1&c=3");
    assert_eq!(sent(&request.headers), pairs(&[("X-Zulu", "1"), ("accept", "*/*"), ("X-Alpha", ""), ("X-Zulu", "2")]), "as typed, in order: nothing sorted, nothing added");
    assert_eq!(String::from_utf8(request.body).unwrap(), "name=Ada+Lovelace&note=a%26b%3Dc");

    // A draft whose parameters say more than its URL (made by hand, or read from a file):
    // the parameters that are on are what is sent.
    draft.url = "https://shop.example.com/api/cart#frag".into();
    assert_eq!(draft.to_request().unwrap().url, "https://shop.example.com/api/cart?a=1&c=3#frag");

    // A value without a name cannot be a line; a draft without a URL or method is not sent.
    draft.headers.push(Field::new(" ", "orphan"));
    assert!(draft.to_request().unwrap_err().contains("no name"));
    draft.headers.pop();
    draft.url = "  ".into();
    assert!(draft.to_request().unwrap_err().contains("URL"));
    draft.url = "https://shop.example.com/".into();
    draft.method = String::new();
    assert!(draft.to_request().unwrap_err().contains("method"));
}

#[test]
fn params_and_url_stay_in_step() {
    let mut draft = Draft::new(1);
    // Typing the URL fills the parameters: duplicates and empty values survive, and
    // nothing is decoded, so nothing can come back different.
    draft.set_url("https://shop.example.com/search?q=a%20b&tag=x&tag=y&empty=&bare#results");
    assert_eq!(draft.params, on(&[("q", "a%20b"), ("tag", "x"), ("tag", "y"), ("empty", ""), ("bare", "")]));
    assert_eq!(draft.url, "https://shop.example.com/search?q=a%20b&tag=x&tag=y&empty=&bare#results", "the URL is kept as typed");

    // Changing a parameter writes the query again, in the list's order; the rest of the
    // URL, its fragment too, stays.
    let mut params = draft.params.clone();
    params[1].value = "z".into();
    params.swap(0, 2);
    params.push(Field::new("page size", "10&more"));
    draft.set_params(params);
    // (What was not changed keeps its spelling: `bare` stays without an `=`. This test
    // once asserted that it was rewritten as `bare=`; that was the fault.)
    assert_eq!(draft.url, "https://shop.example.com/search?tag=y&tag=z&q=a%20b&empty=&bare&page%20size=10%26more#results");

    // Switched off, a parameter leaves the URL and keeps its place in the list …
    let mut params = draft.params.clone();
    params[1].on = false;
    draft.set_params(params);
    assert_eq!(draft.url, "https://shop.example.com/search?tag=y&q=a%20b&empty=&bare&page%20size=10%26more#results");
    // … also when the URL is typed into afterwards.
    draft.set_url("https://shop.example.com/search?tag=y&q=new#results");
    assert_eq!(draft.params, vec![Field::new("tag", "y"), Field { on: false, name: "tag".into(), value: "z".into() }, Field::new("q", "new")]);

    // Removing the last parameter removes the question mark.
    draft.set_params(Vec::new());
    assert_eq!(draft.url, "https://shop.example.com/search#results");

    // Text that is no URL is kept as it is; whatever follows a question mark is its query.
    for text in ["not a url", "", "::::", "http://", "?a=1"] {
        draft.set_url(text);
        assert_eq!(draft.url, text);
        assert_eq!(draft.params, query_fields(text));
    }
    assert_eq!(draft.params, on(&[("a", "1")]));

    // No scheme: the one a browser's address bar would assume, and said in the field.
    draft.set_url("shop.example.com/cart?x=1");
    assert!(draft.assume_scheme());
    assert_eq!(draft.url, "https://shop.example.com/cart?x=1");
    assert!(!draft.assume_scheme());
    draft.set_url("localhost:3000/health");
    assert!(draft.assume_scheme());
    assert_eq!(draft.url, "http://localhost:3000/health");
}

#[test]
fn content_length_follows_the_body_unless_typed() {
    let raw = recorded("POST", "https://api.example.org/v1/orders", "HTTP/1.1", &[("Host", "api.example.org"), ("Content-Length", "5"), ("Accept", "*/*")]);
    let mut draft = Draft::from_entry(&raw, b"hello");
    assert!(!draft.content_length_typed);
    // The body is edited: the line that is there follows, where it stands and as spelled.
    draft.body = Body::Text("hello, world".into());
    let request = draft.to_request().unwrap();
    assert_eq!(sent(&request.headers), pairs(&[("Host", "api.example.org"), ("Content-Length", "12"), ("Accept", "*/*")]));
    assert_eq!(request.body, b"hello, world");
    // No body any more: it says so.
    draft.body = Body::None;
    assert_eq!(sent(&draft.to_request().unwrap().headers)[1], ("Content-Length".to_string(), "0".to_string()));

    // Typed by the person, it is theirs: sent as typed, and the proxy says what it thinks.
    draft.body = Body::Text("hello".into());
    draft.headers[1].value = "999".into();
    draft.content_length_typed = true;
    assert_eq!(sent(&draft.to_request().unwrap().headers)[1].1, "999");

    // None there: none is added here (the proxy adds what the transport needs, and notes it).
    draft.headers.remove(1);
    draft.content_length_typed = false;
    assert_eq!(sent(&draft.to_request().unwrap().headers), pairs(&[("Host", "api.example.org"), ("Accept", "*/*")]));
    // Switched off counts as not there.
    draft.headers.push(Field { on: false, name: "content-length".into(), value: "3".into() });
    assert_eq!(draft.to_request().unwrap().headers.len(), 2);
}

#[test]
fn a_binary_body_survives_untouched() {
    let bytes: Vec<u8> = vec![0x00, 0x9f, 0x92, 0x96, 0xff, b'\n', 0x1b, b'a'];
    let raw = recorded("POST", "https://api.example.org/upload", "HTTP/1.1", &[("Content-Type", "application/octet-stream"), ("Content-Length", "8")]);
    let draft = Draft::from_entry(&raw, &bytes);
    assert_eq!(draft.body, Body::Bytes(bytes.clone()), "not text: kept as bytes, not shown as text and written back");
    assert_eq!(draft.to_request().unwrap().body, bytes);

    // Through the saved-requests file and back.
    let tmp = tempfile::tempdir().unwrap();
    let saved = Saved { folders: vec![Folder { name: "Uploads".into(), drafts: vec![draft.clone()] }] };
    saved.save(tmp.path()).unwrap();
    let (back, said) = Saved::load(tmp.path());
    assert_eq!((back.folders[0].drafts[0].to_request().unwrap().body.clone(), said), (bytes.clone(), None));

    // Text with a line break and a tab is text; a control character makes it bytes.
    assert_eq!(Draft::from_entry(&raw, b"a\tb\r\nc").body, Body::Text("a\tb\r\nc".into()));
    assert_eq!(Draft::from_entry(&raw, b"a\x07b").body, Body::Bytes(b"a\x07b".to_vec()));

    // A body from a file is read when it is sent, whatever is in it.
    let file = tmp.path().join("body.bin");
    std::fs::write(&file, &bytes).unwrap();
    let mut from_file = draft.clone();
    from_file.body = Body::File(file.clone());
    assert_eq!(from_file.to_request().unwrap().body, bytes);
    std::fs::remove_file(&file).unwrap();
    assert!(from_file.to_request().unwrap_err().contains("cannot be read"));

    // A form goes to its fields and back.
    let fields = form_decode("name=Ada+Lovelace&note=a%26b%3Dc&empty=&bare");
    assert_eq!(fields, on(&[("name", "Ada Lovelace"), ("note", "a&b=c"), ("empty", ""), ("bare", "")]));
    assert_eq!(form_encode(&fields), "name=Ada+Lovelace&note=a%26b%3Dc&empty=&bare=");
}

#[test]
fn curl_parse_handles_quoting_and_the_common_flags() {
    struct Case {
        command: &'static str,
        method: &'static str,
        url: &'static str,
        headers: &'static [(&'static str, &'static str)],
        body: Body,
        proto: Option<&'static str>,
    }
    let text = |t: &str| Body::Text(t.to_string());
    #[rustfmt::skip]
    let cases = [
        Case { command: "curl https://shop.example.com/", method: "GET", url: "https://shop.example.com/", headers: &[], body: Body::None, proto: None },
        // No scheme: curl's own default.
        Case { command: "curl shop.example.com/a", method: "GET", url: "http://shop.example.com/a", headers: &[], body: Body::None, proto: None },
        // Quotes of both kinds, a backslash before a line end, a quote inside quotes.
        Case { command: "curl 'https://shop.example.com/api/cart?a=1&b=2' \\\n  -H 'Accept: application/json' \\\n  -H \"X-Note: it's \\\"here\\\" \\$HOME\" -H X-Plain:\\ spaced",
            method: "GET", url: "https://shop.example.com/api/cart?a=1&b=2",
            headers: &[("Accept", "application/json"), ("X-Note", "it's \"here\" $HOME"), ("X-Plain", "spaced")], body: Body::None, proto: None },
        // As Chrome copies it: a body means POST, with the content type curl would send.
        Case { command: "curl 'https://shop.example.com/api/cart' -H 'content-type: application/json' --data-raw '{\"listing_id\":\"l1\",\"quantity\":2}' --compressed -k",
            method: "POST", url: "https://shop.example.com/api/cart",
            headers: &[("content-type", "application/json"), ("Accept-Encoding", "deflate, gzip, br, zstd")], body: text("{\"listing_id\":\"l1\",\"quantity\":2}"), proto: None },
        Case { command: "curl -d a=1 -d 'b=two words' https://shop.example.com/form",
            method: "POST", url: "https://shop.example.com/form",
            headers: &[("Content-Type", "application/x-www-form-urlencoded")], body: text("a=1&b=two words"), proto: None },
        Case { command: "curl -X PUT --data-urlencode 'note=a&b c' --data-urlencode '=x y' https://shop.example.com/form",
            method: "PUT", url: "https://shop.example.com/form",
            headers: &[("Content-Type", "application/x-www-form-urlencoded")], body: text("note=a%26b%20c&x%20y"), proto: None },
        // ANSI-C quoting, as a shell reads it.
        Case { command: "curl -XPATCH https://shop.example.com/x --data-binary $'line one\\nit\\'s \\x41\\t\\u00e9'",
            method: "PATCH", url: "https://shop.example.com/x",
            headers: &[("Content-Type", "application/x-www-form-urlencoded")], body: text("line one\nit's A\t\u{e9}"), proto: None },
        Case { command: "curl --data-binary @/tmp/body.bin -H 'Content-Type: application/octet-stream' https://shop.example.com/upload",
            method: "POST", url: "https://shop.example.com/upload",
            headers: &[("Content-Type", "application/octet-stream")], body: Body::File(PathBuf::from("/tmp/body.bin")), proto: None },
        // The flags that are headers.
        Case { command: "curl -u ada:secret -b 'session=demo-0000; theme=dark' -A 'Demo/1.0' -e https://shop.example.com/ --http1.1 https://api.example.org/v1/status",
            method: "GET", url: "https://api.example.org/v1/status",
            headers: &[("Authorization", "Basic YWRhOnNlY3JldA=="), ("Cookie", "session=demo-0000; theme=dark"), ("User-Agent", "Demo/1.0"), ("Referer", "https://shop.example.com/")],
            body: Body::None, proto: Some("http/1.1") },
        Case { command: "curl --http2 -I --url https://api.example.org/v1/status --header 'X-A: 1'",
            method: "HEAD", url: "https://api.example.org/v1/status", headers: &[("X-A", "1")], body: Body::None, proto: Some("h2") },
        Case { command: "curl --json '{\"a\":1}' https://api.example.org/v1/orders",
            method: "POST", url: "https://api.example.org/v1/orders",
            headers: &[("Content-Type", "application/json"), ("Accept", "application/json")], body: text("{\"a\":1}"), proto: None },
        // -G moves the data into the query; what is only about curl's output is passed over.
        Case { command: "  curl -sS -L -G -d q=1 -d page=2 -o /dev/null --max-time 5 'https://api.example.org/v1/search?x=0'  ",
            method: "GET", url: "https://api.example.org/v1/search?x=0&q=1&page=2", headers: &[], body: Body::None, proto: None },
        // A header that curl is told to leave out, and one with an empty value.
        Case { command: "curl -d x -H 'Content-Type:' -H 'X-Empty;' https://api.example.org/raw",
            method: "POST", url: "https://api.example.org/raw", headers: &[("X-Empty", "")], body: text("x"), proto: None },
    ];
    for case in cases {
        let draft = curl::parse(case.command).unwrap_or_else(|e| panic!("{}: {e}", case.command));
        assert_eq!((draft.method.as_str(), draft.url.as_str()), (case.method, case.url), "{}", case.command);
        assert_eq!(draft.headers, on(case.headers), "{}", case.command);
        assert_eq!((&draft.body, draft.proto.as_deref()), (&case.body, case.proto), "{}", case.command);
        assert_eq!(draft.params, query_fields(case.url), "{}", case.command);
        assert_eq!(draft.identity, Identity::AsRecorded);
    }
    for (wrong, says) in [
        ("", "curl"),
        ("wget https://shop.example.com/", "curl"),
        ("curl", "URL"),
        ("curl -H 'Accept: */*'", "URL"),
        ("curl 'https://shop.example.com/", "quote"),
        ("curl https://shop.example.com/ -H", "-H"),
        ("curl -F file=@a.png https://shop.example.com/", "-F"),
        ("curl --frobnicate https://shop.example.com/", "--frobnicate"),
        ("curl https://a.example.com/ https://b.example.com/", "one URL"),
    ] {
        let said = curl::parse(wrong).expect_err(wrong);
        assert!(said.contains(says), "{wrong:?}: {said}");
    }
}

#[test]
fn curl_render_then_parse_round_trips() {
    let mut drafts = Vec::new();
    let mut get = Draft::new(0);
    get.set_url("https://shop.example.com/api/event/5521904/listings?sort=price&quantity=2");
    get.headers = on(&[("accept", "application/json"), ("cookie", "session=demo-0000; theme=dark"), ("x-quote", "it's \"quoted\" $HOME `x` \\ !")]);
    drafts.push(get.clone());

    let mut post = get.clone();
    post.method = "POST".into();
    post.set_url("https://shop.example.com/api/cart");
    post.headers.push(Field::new("content-type", "application/json"));
    post.body = Body::Text("{\n  \"listing_id\": \"l1\",\n  \"note\": \"it's\"\n}".into());
    post.proto = Some("h2".into());
    drafts.push(post.clone());

    // A body and no content type: curl would add its own, so the command says not to.
    let mut bare = post.clone();
    bare.headers.pop();
    bare.method = "DELETE".into();
    bare.proto = Some("http/1.1".into());
    drafts.push(bare);

    let mut form = post.clone();
    form.headers = on(&[("Content-Type", "application/x-www-form-urlencoded")]);
    form.body = Body::Text("name=Ada+Lovelace&note=a%26b".into());
    form.proto = None;
    drafts.push(form);

    let mut file = post.clone();
    file.body = Body::File(PathBuf::from("/tmp/a file.bin"));
    drafts.push(file);

    let mut head = get.clone();
    head.method = "HEAD".into();
    drafts.push(head);

    // GET with a body, and a method of one's own.
    let mut odd = post.clone();
    odd.method = "PURGE".into();
    drafts.push(odd);
    let mut get_body = post.clone();
    get_body.method = "GET".into();
    drafts.push(get_body);

    for draft in drafts {
        let command = curl::render(&draft);
        assert!(command.starts_with("curl "), "{command}");
        let back = curl::parse(&command).unwrap_or_else(|e| panic!("{command}: {e}"));
        assert_eq!((&back.method, &back.url, &back.params, &back.headers, &back.body, &back.proto), (&draft.method, &draft.url, &draft.params, &draft.headers, &draft.body, &draft.proto), "{command}");
        // And what would be sent is the same request.
        if !matches!(draft.body, Body::File(_)) {
            assert_eq!(back.to_request().unwrap(), draft.to_request().unwrap(), "{command}");
        }
    }

    // What is switched off is not in the command; a form body is written as it is sent; a
    // body that is no text is not written into the command at all (see
    // `a_binary_body_is_read_from_a_file_by_the_curl_command`).
    let mut partly = get.clone();
    partly.headers[1].on = false;
    let mut params = partly.params.clone();
    params[0].on = false;
    partly.set_params(params);
    let command = curl::render(&partly);
    assert!(!command.contains("cookie") && !command.contains("sort=price") && command.contains("quantity=2"), "{command}");
    let mut fields = post.clone();
    fields.body = Body::Form(on(&[("name", "Ada Lovelace"), ("note", "a&b")]));
    assert_eq!(curl::parse(&curl::render(&fields)).unwrap().body, Body::Text("name=Ada+Lovelace&note=a%26b".into()));
    let mut binary = post.clone();
    binary.body = Body::Bytes(vec![0x00, 0xff, b'\'', b'a', 0x0a]);
    let command = curl::render(&binary);
    assert!(command.ends_with("--data-binary @BODY_FILE"), "{command}");
    assert_eq!(curl::parse(&command).unwrap().body, Body::File(PathBuf::from("BODY_FILE")));
}

fn draft_named(id: u64, name: &str) -> Draft {
    let mut draft = Draft::new(id);
    draft.name = name.into();
    draft.set_url(&format!("https://shop.example.com/{id}?n={id}"));
    draft.headers = on(&[("Accept", "*/*")]);
    draft
}

fn files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    names
}

#[test]
fn saved_requests_round_trip_and_a_corrupt_file_is_set_aside() {
    let tmp = tempfile::tempdir().unwrap();
    // The directory need not be there yet; nothing there is nothing saved, and no complaint.
    let dir = tmp.path().join("config");
    assert_eq!(Saved::load(&dir), (Saved::default(), None));
    assert!(!dir.exists(), "reading makes nothing");

    let mut cart = draft_named(1, "Add to cart");
    cart.method = "POST".into();
    cart.body = Body::Form(vec![Field::new("a", "1"), Field { on: false, name: "b".into(), value: "2".into() }]);
    cart.identity = Identity::Profile("chrome_149".into());
    cart.proto = Some("h2".into());
    cart.from_seq = Some(4);
    cart.from_session = Some(PathBuf::from("/tmp/sessions/one"));
    cart.content_length_typed = true;
    let mut mirrored = draft_named(2, "Listings");
    mirrored.identity = Identity::MirrorOf(3);
    mirrored.body = Body::File(PathBuf::from("/tmp/body.json"));
    let saved = Saved {
        folders: vec![
            Folder { name: "Shop".into(), drafts: vec![cart.clone(), mirrored.clone()] },
            Folder { name: "Empty".into(), drafts: Vec::new() },
            Folder { name: "Shop".into(), drafts: vec![draft_named(3, "")] },
        ],
    };
    saved.save(&dir).unwrap();
    assert_eq!(files(&dir), ["compose.json"], "no temporary file is left");
    assert_eq!(Saved::load(&dir), (saved.clone(), None));
    // Saved again over itself.
    saved.save(&dir).unwrap();
    assert_eq!(Saved::load(&dir).0, saved);

    // Finding, replacing, moving, removing.
    let mut edited = saved.clone();
    assert_eq!((edited.find(2), edited.find(3), edited.find(9), edited.max_id()), (Some((0, 1)), Some((2, 0)), None, 3));
    let mut renamed = mirrored.clone();
    renamed.name = "Listings, cheapest first".into();
    edited.put(renamed.clone(), 1);
    assert_eq!(edited.folders[0].drafts[1], renamed, "a saved draft is replaced where it is");
    edited.put(draft_named(4, "New"), 1);
    assert_eq!(edited.folders[1].drafts.len(), 1);
    edited.move_to(1, 2);
    assert_eq!((edited.find(1), edited.folders[0].drafts.len()), (Some((2, 1)), 1));
    assert_eq!(edited.remove(4).map(|d| d.name), Some("New".into()));
    let mut empty = Saved::default();
    empty.put(draft_named(1, "First"), 0);
    assert_eq!((empty.folders.len(), empty.folders[0].name.as_str(), empty.find(1)), (1, "Requests", Some((0, 0))));

    // A file that is not what it should be is set aside, not written over and not lost.
    std::fs::write(dir.join("compose.json"), "{\"folders\": [{\"name\": \"cut off").unwrap();
    let (loaded, said) = Saved::load(&dir);
    assert_eq!(loaded, Saved::default());
    let said = said.expect("it says what happened");
    assert!(said.contains("compose.json.broken"), "{said}");
    assert_eq!(files(&dir), ["compose.json.broken"]);
    assert_eq!(std::fs::read_to_string(dir.join("compose.json.broken")).unwrap(), "{\"folders\": [{\"name\": \"cut off");
    // The next save does not touch what was set aside.
    saved.save(&dir).unwrap();
    assert_eq!(files(&dir), ["compose.json", "compose.json.broken"]);
    assert_eq!(Saved::load(&dir), (saved, None));

    // The open drafts are kept the same way.
    let open = Open { drafts: vec![cart, mirrored], active: 1 };
    open.save(&dir).unwrap();
    assert_eq!(Open::load(&dir), (open, None));
    std::fs::write(dir.join("compose-open.json"), "[]").unwrap();
    assert_eq!(Open::load(&dir).0, Open::default());
    assert!(dir.join("compose-open.json.broken").is_file());
}

#[test]
fn history_keeps_the_last_200() {
    let tmp = tempfile::tempdir().unwrap();
    let session = PathBuf::from("/tmp/sessions/2026-11-30_101402");
    let mut history = History::default();
    for n in 1..=(HISTORY_MAX as u64 + 50) {
        history.push(&draft_named(n, &format!("request {n}")), n + 100, &session, 1_800_000_000 + n);
    }
    assert_eq!(history.sent.len(), HISTORY_MAX);
    // The newest first, the oldest fifty gone.
    assert_eq!((history.sent[0].draft.name.as_str(), history.sent[0].seq, history.sent[0].at), ("request 250", 350, 1_800_000_250));
    assert_eq!(history.sent.last().unwrap().draft.name, "request 51");
    assert!(history.sent.iter().all(|sent| sent.session == session && sent.status.is_none() && sent.body_dropped.is_none()));

    // A body over a megabyte is not kept, and the entry says how large it was; one of just
    // a megabyte is.
    let mut large = draft_named(900, "large");
    large.body = Body::Text("x".repeat(HISTORY_BODY_MAX + 1));
    history.push(&large, 901, &session, 1_800_001_000);
    let mut bytes = draft_named(901, "bytes");
    bytes.body = Body::Bytes(vec![7; HISTORY_BODY_MAX + 5]);
    history.push(&bytes, 902, &session, 1_800_001_001);
    let mut fits = draft_named(902, "fits");
    fits.body = Body::Text("x".repeat(HISTORY_BODY_MAX));
    history.push(&fits, 903, &session, 1_800_001_002);
    assert_eq!(history.sent.len(), HISTORY_MAX);
    assert_eq!((&history.sent[0].draft.body, history.sent[0].body_dropped), (&fits.body, None));
    assert_eq!((&history.sent[1].draft.body, history.sent[1].body_dropped), (&Body::None, Some(HISTORY_BODY_MAX as u64 + 5)));
    assert_eq!((&history.sent[2].draft.body, history.sent[2].body_dropped), (&Body::None, Some(HISTORY_BODY_MAX as u64 + 1)));
    assert_eq!(history.sent[2].draft.headers, large.headers, "everything but the body is kept");
    // A file is a path, however large the file.
    let mut file = draft_named(903, "file");
    file.body = Body::File(PathBuf::from("/tmp/large.bin"));
    history.push(&file, 904, &session, 1_800_001_003);
    assert_eq!((&history.sent[0].draft.body, history.sent[0].body_dropped), (&file.body, None));

    history.save(tmp.path()).unwrap();
    let (back, said) = History::load(tmp.path());
    assert_eq!((back.sent.len(), said), (HISTORY_MAX, None));
    assert_eq!(back, history);
    assert!(std::fs::metadata(tmp.path().join("compose-history.json")).unwrap().len() < 3 * HISTORY_BODY_MAX as u64, "the large bodies are not in the file");
}

// ── The tab's own state: fields, keys, the paste offer ──────────────────────────────────────

use rune::{Key, KeyEvent, Mods};

use super::{BodyKind, Compose, List, OpenDraft};
use crate::window::{Screen, WinState};

fn cmd(key: Key) -> KeyEvent {
    KeyEvent { key, mods: Mods { cmd: true, ..Mods::default() } }
}

#[test]
fn typing_into_a_field_reaches_the_draft_and_the_other_fields() {
    let mut open = OpenDraft::new(Draft::new(1), None);
    // The URL is typed: the parameters' rows appear.
    open.edits.url.replace_text("https://shop.example.com/search?q=shoes&page=2");
    open.absorb();
    assert_eq!(open.draft.params, on(&[("q", "shoes"), ("page", "2")]));
    assert_eq!((open.edits.params.len(), open.edits.params[1].name.text.as_str(), open.edits.params[1].value.text.as_str()), (2, "page", "2"));
    // A parameter's value is typed: the URL follows.
    open.edits.params[0].value.replace_text("boots");
    open.absorb();
    assert_eq!(open.edits.url.text, "https://shop.example.com/search?q=boots&page=2");
    assert_eq!(open.draft.url, open.edits.url.text);
    // Rows are switched off, moved, removed and added.
    open.toggle_row(List::Params, 0);
    assert_eq!(open.edits.url.text, "https://shop.example.com/search?page=2");
    open.toggle_row(List::Params, 0);
    open.move_row(List::Params, 1, -1);
    assert_eq!(open.edits.url.text, "https://shop.example.com/search?page=2&q=boots");
    open.move_row(List::Params, 0, -1);
    open.remove_row(List::Params, 7);
    assert_eq!(open.draft.params.len(), 2, "what cannot be done changes nothing");
    open.remove_row(List::Params, 0);
    open.add_row(List::Headers);
    open.edits.headers[0].name.replace_text("Content-Length");
    open.edits.headers[0].value.replace_text("3");
    open.absorb();
    assert_eq!((open.draft.url.as_str(), open.draft.headers.clone(), open.draft.content_length_typed), ("https://shop.example.com/search?q=boots", on(&[("Content-Length", "3")]), true));

    // The body's kinds: text to a form and back, with the content type following where it
    // is not the person's own.
    open.remove_row(List::Headers, 0);
    open.set_body_kind(BodyKind::Json);
    open.edits.body.replace_text("{\"b\":1,\"a\":[true,null]}");
    open.absorb();
    assert_eq!((open.body_kind(), open.draft.body.clone(), open.draft.headers.clone()), (BodyKind::Json, Body::Text("{\"b\":1,\"a\":[true,null]}".into()), on(&[("Content-Type", "application/json")])));
    open.format_json().unwrap();
    assert_eq!(open.edits.body.text, "{\n  \"b\": 1,\n  \"a\": [\n    true,\n    null\n  ]\n}", "indented, the keys in their order");
    open.edits.body.replace_text("{not json");
    open.absorb();
    assert!(open.format_json().unwrap_err().contains("not JSON"));
    assert_eq!(open.edits.body.text, "{not json", "and left as it was");
    open.edits.body.replace_text("user=demo&next=%2Faccount");
    open.absorb();
    open.set_body_kind(BodyKind::Form);
    assert_eq!((open.draft.body.clone(), open.draft.headers[0].value.as_str()), (Body::Form(on(&[("user", "demo"), ("next", "/account")])), "application/x-www-form-urlencoded"));
    open.draft.headers[0].value = "application/vnd.example+form".into();
    open.set_body_kind(BodyKind::Text);
    assert_eq!((open.draft.body.clone(), open.draft.headers[0].value.as_str()), (Body::Text("user=demo&next=%2Faccount".into()), "application/vnd.example+form"));
    open.set_body_kind(BodyKind::None);
    open.set_body_kind(BodyKind::Text);
    assert_eq!(open.draft.body, Body::Text("user=demo&next=%2Faccount".into()), "what was typed is still there after None");
}

#[test]
fn the_keys_do_what_they_say() {
    let mut s = WinState::default();
    // No proxy, no session: the keys still do their part, and nothing is written anywhere.
    assert!(!s.shortcut(&cmd(Key::Command('r'))), "nothing is selected");
    assert!(!s.shortcut(&cmd(Key::Command('w'))), "no draft: the key is the window's own");
    assert!(s.shortcut(&cmd(Key::Command('t'))));
    assert_eq!((s.screen, s.compose.open.len(), s.focus), (Screen::Compose, 1, Some(super::view::URL_KEY)));
    assert!(s.shortcut(&cmd(Key::Command('t'))));
    assert_eq!((s.compose.open.len(), s.compose.active), (2, 1));
    assert!(s.compose.open[0].draft.id != s.compose.open[1].draft.id);

    // Save: into a folder made for it, under the name the draft goes by; then it is saved.
    s.compose.open[1].draft.set_url("https://shop.example.com/api/cart");
    assert!(s.compose.open[1].unsaved());
    assert!(s.shortcut(&cmd(Key::Command('s'))));
    assert_eq!((s.compose.saved.folders.len(), s.compose.saved.folders[0].drafts[0].name.as_str()), (1, "shop.example.com/api/cart"));
    assert!(!s.compose.open[1].unsaved());
    s.compose.open[1].draft.method = "POST".into();
    assert!(s.compose.open[1].unsaved());
    s.shortcut(&cmd(Key::Command('s')));
    assert_eq!((s.compose.saved.folders[0].drafts.len(), s.compose.saved.folders[0].drafts[0].method.as_str()), (1, "POST"), "saved over itself, not beside");

    // Send: with nobody to send it, the answer pane says so.
    assert!(s.shortcut(&cmd(Key::Enter)));
    assert!(s.answer_line(&s.compose.open[1]).unwrap().0.contains("No proxy is running"));
    // Close: the draft in front; the saved copy stays, and opens again.
    assert!(s.shortcut(&cmd(Key::Command('w'))));
    assert_eq!((s.compose.open.len(), s.compose.active), (1, 0));
    let id = s.compose.saved.folders[0].drafts[0].id;
    s.compose.open_saved(id);
    s.compose.open_saved(id);
    assert_eq!((s.compose.open.len(), s.compose.active), (2, 1), "in one tab, however often it is opened");

    // The keys of the list are not Compose's, and the other way round; a held shift or
    // option makes another key of it.
    assert!(!s.shortcut(&cmd(Key::Command('e'))));
    s.screen = Screen::Traffic;
    assert!(!s.shortcut(&cmd(Key::Enter)) && !s.shortcut(&cmd(Key::Command('s'))));
    s.screen = Screen::Compose;
    assert!(!s.shortcut(&KeyEvent { key: Key::Command('s'), mods: Mods { cmd: true, shift: true, ..Mods::default() } }));
    assert!(!s.shortcut(&KeyEvent { key: Key::Enter, mods: Mods::default() }));
}

#[test]
fn a_pasted_curl_command_is_offered_not_taken() {
    let command = "curl 'https://shop.example.com/api/cart' -H 'content-type: application/json' --data-raw '{\"a\":1}'";
    let mut c = Compose::default();
    assert!(!c.offer_curl(command), "no draft, no field to paste into");
    c.new_draft();
    // Anything else is pasted as the field pastes it.
    assert!(!c.offer_curl("https://shop.example.com/"));
    assert!(c.offer_curl(&format!("  {command}")));
    assert_eq!((c.paste_offer.as_deref().map(str::trim), c.current().unwrap().draft.url.as_str()), (Some(command), ""), "offered, and nothing changed yet");
    // Taken: the empty draft becomes the request, in its own tab.
    let id = c.current().unwrap().draft.id;
    c.paste_curl(command).unwrap();
    let made = &c.current().unwrap().draft;
    assert_eq!((c.open.len(), made.id, made.method.as_str(), made.url.as_str(), &made.body), (1, id, "POST", "https://shop.example.com/api/cart", &Body::Text("{\"a\":1}".into())));
    assert_eq!(c.paste_offer, None);
    // Into a field that holds something, a command is text like any other.
    assert!(!c.offer_curl(command));
    // "Paste cURL" with a draft in front that is not empty: a new tab; with nonsense: an error.
    c.paste_curl("curl https://shop.example.com/other").unwrap();
    assert_eq!((c.open.len(), c.active), (2, 1));
    assert!(c.paste_curl("not a command").unwrap_err().contains("curl"));
    assert_eq!(c.open.len(), 2);
}

#[test]
fn open_drafts_survive_a_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("config");
    {
        let mut c = Compose::load(&dir, None);
        assert!(c.open.is_empty() && c.notice.is_empty());
        c.new_draft().draft.set_url("https://shop.example.com/a?x=1");
        c.open[0].refresh();
        c.save_current(0);
        let second = c.new_draft();
        second.draft.method = "POST".into();
        second.draft.body = Body::Text("typed, never saved".into());
        c.touch();
        // Written a moment after the last change, not with every key.
        c.flush(Some(10.0));
        assert!(dir.join("compose-open.json").is_file());
        c.current_mut().unwrap().draft.name = "last words".into();
        c.touch();
        c.flush(Some(10.5));
        assert!(!std::fs::read_to_string(dir.join("compose-open.json")).unwrap().contains("last words"));
        // … and when the window goes.
    }
    let c = Compose::load(&dir, None);
    assert_eq!((c.open.len(), c.active), (2, 1));
    assert_eq!((c.open[1].draft.name.as_str(), &c.open[1].draft.body, c.open[1].edits.body.text.as_str()), ("last words", &Body::Text("typed, never saved".into()), "typed, never saved"));
    assert!(!c.open[0].unsaved() && c.open[1].unsaved(), "the one that was saved still is");
    assert_eq!(c.saved.folders[0].drafts.len(), 1);
    // New drafts do not take a number that is in use.
    let mut c = c;
    let id = c.new_draft().draft.id;
    assert!(c.open[..2].iter().all(|open| open.draft.id != id));
}

/// What "Format JSON" makes of a body is sent: it moves white space and nothing else.
#[test]
fn format_json_changes_no_value() {
    use super::OpenDraft;
    for body in [
        r#"{"id":18446744073709551616,"amount":10.0,"tiny":0.1000000000000000055511151231257827}"#,
        r#"{"id":12345678901234567890123,"price":1.10}"#,
        r#"{"a":1,"a":2}"#,
        r#"{"e":"é\/","list":[1,[],{}]}"#,
    ] {
        let mut draft = Draft::new(1);
        draft.body = Body::Text(body.into());
        let mut open = OpenDraft::new(draft, None);
        assert_eq!(open.format_json(), Ok(()), "{body}");
        let Body::Text(after) = &open.draft.body else { panic!() };
        assert!(after.contains('\n'), "it was not indented: {after}");
        // Without the white space outside its strings it is what it was, byte for byte.
        let packed: String = after.split('\n').map(str::trim_start).collect::<Vec<_>>().join("").replace("\": ", "\":");
        assert_eq!(packed, body);
        assert_eq!(open.edits.body.text, *after, "the field shows it");
    }
    // What is no JSON is said, and stays as it is.
    let mut draft = Draft::new(1);
    draft.body = Body::Text("{\"a\":".into());
    let mut open = OpenDraft::new(draft, None);
    let why = open.format_json().unwrap_err();
    assert!(why.starts_with("the body is not JSON"), "{why}");
    assert_eq!(open.draft.body, Body::Text("{\"a\":".into()));
}

/// The arguments a shell hands to `curl` for `command`, one per line in angle brackets.
fn shell_words(shell: &str, command: &str) -> String {
    let script = format!("curl() {{ for a in \"$@\"; do printf '<%s>\\n' \"$a\"; done; }}\n{command}\n");
    let out = std::process::Command::new(shell).arg("-c").arg(&script).output().unwrap();
    assert!(out.status.success(), "{shell}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A body that is not text cannot be an argument of a command (no argument holds a NUL
/// byte): the command reads it from a file, and says which file is meant.
#[test]
fn a_binary_body_is_read_from_a_file_by_the_curl_command() {
    let mut draft = Draft::new(1);
    draft.method = "POST".into();
    draft.set_url("https://shop.example.com/upload");
    draft.headers = on(&[("Content-Type", "application/octet-stream")]);
    draft.body = Body::Bytes(vec![0x1f, 0x8b, 0x08, 0x00, 0xff, b'\'', b'a', 0x0a, 0x00, b'z']);

    // Nothing names a file that holds it: a placeholder, and a note that says so.
    let made = curl::render_noted(&draft, None);
    assert!(made.command.contains("--data-binary @BODY_FILE"), "{}", made.command);
    assert!(!made.command.contains("$'") && !made.command.contains("\\x") && !made.command.contains('\0'), "{}", made.command);
    let note = made.note.expect("a placeholder is explained");
    assert!(note.contains("BODY_FILE") && note.contains("10 bytes") && note.contains("not text"), "{note}");
    assert_eq!(curl::render(&draft), made.command);

    // A recorded body is in a file already: that file is named, quoted for the shell.
    let file = Path::new("/tmp/a session's dir/raw/000012.req");
    let made = curl::render_noted(&draft, Some(file));
    assert!(made.note.as_deref().is_some_and(|note| note.contains("/tmp/a session's dir/raw/000012.req")), "{:?}", made.note);
    for shell in ["/bin/sh", "/bin/bash", "/bin/zsh"] {
        let words = shell_words(shell, &made.command);
        assert!(words.contains("<--data-binary>\n<@/tmp/a session's dir/raw/000012.req>\n"), "{shell}: {words}");
        assert!(words.contains("<https://shop.example.com/upload>"), "{shell}: {words}");
    }

    // Text with a NUL in it is no argument either.
    draft.body = Body::Text("a\0b".into());
    let made = curl::render_noted(&draft, None);
    assert!(made.command.contains("--data-binary @BODY_FILE") && !made.command.contains('\0') && made.note.is_some(), "{}", made.command);

    // Text is written into the command as before, and nothing is noted.
    draft.body = Body::Text("it's text".into());
    let made = curl::render_noted(&draft, Some(file));
    assert!(made.command.contains("--data-raw 'it'\\''s text'") && made.note.is_none(), "{}", made.command);
}

/// curl reads `[1-3]` and `{a,b}` in a URL as ranges and lists of its own: a URL that has
/// such characters is sent as it is only with `--globoff`.
#[test]
fn a_url_with_brackets_or_braces_is_sent_as_it_is() {
    for (url, globoff) in [
        ("https://shop.example.com/items?ids[]=1&ids[]=2", true),
        ("https://shop.example.com/v1/{id}/x", true),
        ("https://[::1]:8443/x", true),
        ("https://shop.example.com/plain?a=1", false),
    ] {
        let mut draft = Draft::new(1);
        draft.set_url(url);
        let command = curl::render(&draft);
        assert_eq!(command.contains("--globoff"), globoff, "{command}");
        assert!(command.starts_with("curl "), "{command}");
        let back = curl::parse(&command).unwrap_or_else(|e| panic!("{command}: {e}"));
        assert_eq!((back.url.as_str(), back.method.as_str()), (url, "GET"), "{command}");
        for shell in ["/bin/sh", "/bin/zsh"] {
            assert!(shell_words(shell, &command).contains(&format!("<{url}>\n")), "{shell}: {command}");
        }
    }
}

/// What nobody touched goes out byte for byte: a parameter without `=`, an empty one,
/// characters a browser would have encoded. Only the row that is edited is written anew.
#[test]
fn parameters_that_are_not_touched_keep_their_bytes() {
    use super::{List, OpenDraft};
    let urls = [
        "https://h.example/p?debug&x=1",
        "https://h.example/p?",
        "https://h.example/p?a=1&&b=2",
        "https://h.example/p?a=1&",
        "https://h.example/p?=",
        "https://h.example/p?a=1&=&b=2",
        "https://h.example/p?=v",
        "https://h.example/p?q=a+b&r=%2F%20&s=a=b",
        "https://h.example/p?q=caf\u{e9}",
        "https://h.example/p?q=a;b",
        "https://h.example/p?x=1#frag?y=2",
    ];
    for url in urls {
        let raw = recorded("GET", url, "HTTP/1.1", &[("Host", "h.example")]);
        let draft = Draft::from_entry(&raw, b"");
        assert_eq!(draft.to_request().unwrap().url, url, "nothing was edited");
        // Through the fields and back, as after any keystroke elsewhere.
        let mut open = OpenDraft::new(draft.clone(), None);
        open.absorb();
        assert_eq!((open.draft.url.as_str(), open.draft.to_request().unwrap().url.as_str()), (url, url), "absorbed");
        // "Add parameter", and nothing typed into the new row.
        open.add_row(List::Params);
        assert_eq!((open.draft.url.as_str(), open.draft.to_request().unwrap().url.as_str()), (url, url), "a row was added");
        assert_eq!(open.edits.url.text, url);
    }

    // Another row is edited: the rest stays as it stands.
    let edited = |url: &str, row: usize, value: &str| {
        let raw = recorded("GET", url, "HTTP/1.1", &[("Host", "h.example")]);
        let mut open = OpenDraft::new(Draft::from_entry(&raw, b""), None);
        open.edits.params[row].value.replace_text(value);
        open.absorb();
        assert_eq!(open.edits.url.text, open.draft.url);
        open.draft.to_request().unwrap().url
    };
    assert_eq!(edited("https://h.example/p?debug&x=1", 1, "2"), "https://h.example/p?debug&x=2");
    assert_eq!(edited("https://h.example/p?a=1&=&b=2", 2, "3"), "https://h.example/p?a=1&=&b=3");
    assert_eq!(edited("https://h.example/p?q=caf\u{e9}&n=1#top", 1, "2"), "https://h.example/p?q=caf\u{e9}&n=2#top");
    assert_eq!(edited("https://h.example/p?q=a+b&r=%2F%20&s=a=b", 0, "c d"), "https://h.example/p?q=c%20d&r=%2F%20&s=a=b");
    // The row that is edited is written as a parameter is: with its `=`, and encoded.
    assert_eq!(edited("https://h.example/p?debug&x=1", 0, "on"), "https://h.example/p?debug=on&x=1");
    assert_eq!(edited("https://h.example/p?q=caf\u{e9}", 0, "caf\u{e9}s"), "https://h.example/p?q=caf%C3%A9s");

    // Two parameters that say the same keep their own spelling each, in their order.
    let mut draft = Draft::new(1);
    draft.set_url("https://h.example/p?t&t=&t");
    assert_eq!(draft.params, on(&[("t", ""), ("t", ""), ("t", "")]));
    let mut params = draft.params.clone();
    params.push(Field::new("z", "1"));
    draft.set_params(params);
    assert_eq!(draft.url, "https://h.example/p?t&t=&t&z=1");
    // Rows that say the same cannot be told apart: of three, the one that is left takes
    // the first spelling. Removed or switched off, a row leaves the URL.
    let mut params = draft.params.clone();
    params.remove(0);
    params[1].on = false;
    draft.set_params(params);
    assert_eq!(draft.url, "https://h.example/p?t&z=1");
    assert_eq!(draft.params.len(), 3);
}

fn saved_urls(dir: &Path) -> Vec<String> {
    let mut urls: Vec<String> = Saved::load(dir).0.folders.iter().flat_map(|f| f.drafts.iter().map(|d| d.url.clone())).collect();
    urls.sort();
    urls
}

fn open_urls(dir: &Path) -> Vec<String> {
    let mut urls: Vec<String> = Open::load(dir).0.drafts.iter().map(|d| d.url.clone()).collect();
    urls.sort();
    urls
}

/// Two windows keep their requests in the same three files. What one of them writes is
/// what is on the disk now with its own changes, not what it had in memory when it started.
#[test]
fn two_windows_do_not_write_over_each_other() {
    use super::{Compose, Target};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("config");
    let (mut a, mut b) = (Compose::load(&dir, None), Compose::load(&dir, None));
    let make = |c: &mut Compose, url: &str| {
        let open = c.new_draft();
        open.draft.set_url(url);
        open.refresh();
        c.save_current(0);
        assert!(!c.notice.contains("could not"), "{}", c.notice);
        c.current().unwrap().draft.id
    };
    let first = make(&mut a, "https://h.example/from-a");
    make(&mut a, "https://h.example/from-a-2");
    make(&mut b, "https://h.example/from-b");
    assert_eq!(saved_urls(&dir), ["https://h.example/from-a", "https://h.example/from-a-2", "https://h.example/from-b"], "one window's save lost the other's requests");
    // Whoever saved last shows what the other one saved, too.
    assert_eq!(b.saved.folders.iter().map(|f| f.drafts.len()).sum::<usize>(), 3);

    // What one window deletes is not brought back by the other's next save.
    a.delete(Target::Saved(first));
    assert_eq!(saved_urls(&dir), ["https://h.example/from-a-2", "https://h.example/from-b"]);
    make(&mut b, "https://h.example/from-b-2");
    assert_eq!(saved_urls(&dir), ["https://h.example/from-a-2", "https://h.example/from-b", "https://h.example/from-b-2"]);
    // A change made in one window to a request the other one has, too, stays.
    let shared = b.saved.folders[0].drafts.iter().find(|d| d.url.ends_with("/from-a-2")).unwrap().id;
    b.open_saved(shared);
    b.current_mut().unwrap().draft.method = "PUT".into();
    b.save_current(0);
    make(&mut a, "https://h.example/from-a-3");
    assert_eq!(Saved::load(&dir).0.get(shared).map(|d| d.method.clone()), Some("PUT".into()), "an older copy was written over a newer one");

    // The open drafts of both are kept, each window's own.
    a.flush(None);
    b.flush(None);
    let all = open_urls(&dir);
    for url in ["https://h.example/from-a", "https://h.example/from-a-2", "https://h.example/from-a-3", "https://h.example/from-b", "https://h.example/from-b-2"] {
        assert!(all.iter().any(|have| have == url), "{url} is not among the open drafts on disk: {all:?}");
    }
    // A draft one window closes leaves the file; the other window's stay.
    let before = open_urls(&dir).len();
    let at = a.open.iter().position(|open| open.draft.url.ends_with("/from-a-3")).unwrap();
    a.close(at);
    a.flush(None);
    let after = open_urls(&dir);
    assert_eq!(after.len(), before - 1);
    assert!(!after.iter().any(|url| url.ends_with("/from-a-3")) && after.iter().any(|url| url.ends_with("/from-b-2")), "{after:?}");
    // And neither window has taken the other's tabs.
    assert!(a.open.iter().all(|open| open.draft.url.contains("/from-a")) && b.open.iter().all(|open| !open.draft.url.contains("/from-a-3")));

    // The history is added to, not replaced.
    a.history.push(&draft_named(1, "sent by a"), 1, Path::new("/tmp/sessions/one"), 100);
    a.write_history();
    b.history.push(&draft_named(2, "sent by b"), 1, Path::new("/tmp/sessions/two"), 200);
    b.write_history();
    a.history.sent[0].status = Some(204);
    a.write_history();
    let (history, _) = History::load(&dir);
    assert_eq!(history.sent.iter().map(|sent| (sent.draft.name.as_str(), sent.status)).collect::<Vec<_>>(), [("sent by b", None), ("sent by a", Some(204))]);
    assert_eq!(files(&dir), ["compose-history.json", "compose-open.json", "compose.json"], "nothing else is left in the directory");
}

/// A file that cannot be read is not a file that is empty: nothing is written over it.
#[test]
fn a_file_that_cannot_be_read_is_not_written_over() {
    use super::Compose;
    use std::os::unix::fs::PermissionsExt;
    let precious = || Saved { folders: vec![Folder { name: "Precious".into(), drafts: (1..=20).map(|n| draft_named(n, &format!("kept {n}"))).collect() }] };
    let add = |c: &mut Compose| {
        c.new_draft().draft.set_url("https://h.example/new");
        c.save_current(0);
    };

    // One byte of it has gone bad: it is no text any more. Set aside, like any file that
    // is not what this program wrote, and the window starts with nothing saved.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("config");
    precious().save(&dir).unwrap();
    let path = dir.join("compose.json");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[40] = 0xff;
    std::fs::write(&path, &bytes).unwrap();
    let mut c = Compose::load(&dir, None);
    assert!(c.notice.contains("compose.json.broken"), "{}", c.notice);
    assert_eq!(std::fs::read(dir.join("compose.json.broken")).unwrap(), bytes, "what was there is kept, byte for byte");
    add(&mut c);
    assert_eq!(saved_urls(&dir), ["https://h.example/new"]);
    assert_eq!(std::fs::read(dir.join("compose.json.broken")).unwrap(), bytes);

    // It cannot be read at all (no permission): it is left alone for as long as the
    // window is open, and the window says so, when it opens and whenever it would write.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("config");
    precious().save(&dir).unwrap();
    let path = dir.join("compose.json");
    let before = std::fs::read(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let mut c = Compose::load(&dir, None);
    assert!(c.notice.contains("compose.json") && c.notice.contains("could not be read") && c.notice.contains("nothing is written to it"), "{}", c.notice);
    c.notice.clear();
    add(&mut c);
    assert!(c.notice.contains("not written") && c.notice.contains("compose.json"), "{}", c.notice);
    // The other two files are written as ever.
    c.flush(None);
    assert_eq!(open_urls(&dir), ["https://h.example/new"]);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), before, "the file that could not be read was written over");
    assert_eq!(Saved::load(&dir).0, precious());
    assert_eq!(files(&dir), ["compose-open.json", "compose.json"]);
}

// ── Chrome as an identity ───────────────────────────────────────────────────────────────────

#[test]
fn chrome_is_an_identity_a_saved_request_keeps() {
    let mut draft = Draft::new(1);
    draft.identity = Identity::Chrome;
    let text = serde_json::to_string(&draft).unwrap();
    assert_eq!(serde_json::from_str::<Draft>(&text).unwrap().identity, Identity::Chrome);
    // Neither a profile nor a recorded client: the proxy's own `compose` is told nothing.
    assert_eq!(draft.wire_identity(Path::new("/s")), (None, None, None));
}

#[test]
fn what_chrome_will_not_send_as_written_is_listed_before_sending() {
    let mut draft = Draft::new(1);
    draft.set_url("https://shop.example.com/api/cart");
    draft.headers = on(&[("Accept", "application/json"), ("Cookie", "session=1"), ("Origin", "https://shop.example.com"), ("Sec-Fetch-Site", "same-origin"), ("User-Agent", "curl/8")]);
    draft.headers.push(Field { on: false, name: "Host".into(), value: "other.example".into() });
    draft.proto = Some("http/1.1".into());
    let lines = draft.chrome_limits().join("\n");
    assert!(lines.contains("Cookie is not sent as written: Chrome sends the cookies it holds for the URL."), "{lines}");
    assert!(lines.contains("Sec-Fetch-Site is not sent as written"), "{lines}");
    assert!(lines.contains("Origin, User-Agent cannot be set by fetch; the extension sets them with a rule"), "{lines}");
    assert!(lines.contains("The HTTP version (http/1.1) is not yours to choose"), "{lines}");
    assert!(lines.contains("order and spelling"), "{lines}");
    assert!(!lines.contains("Host"), "a line that is switched off is not sent anyway: {lines}");
    assert!(!lines.contains("Accept is"), "{lines}");
    // How many of them are the draft's own doing, for the one line above the editor.
    assert_eq!(draft.chrome_losses(), 4);
    assert_eq!(Draft::new(2).chrome_losses(), 0);
}

#[test]
fn chromes_cookies_fill_or_replace_the_cookie_row() {
    let mut draft = Draft::new(1);
    draft.headers = on(&[("Accept", "*/*"), ("cookie", "old=1"), ("X-A", "1"), ("Cookie", "older=2")]);
    draft.set_cookie_header("sid=abc; theme=dark");
    // In the place and spelling of the row that was there; a second one is gone.
    assert_eq!(draft.headers, on(&[("Accept", "*/*"), ("cookie", "sid=abc; theme=dark"), ("X-A", "1")]));
    // A row that was switched off is switched on: it was asked for.
    draft.headers[1].on = false;
    draft.set_cookie_header("sid=def");
    assert_eq!(draft.headers[1], Field::new("cookie", "sid=def"));
    // Without a row, one is added at the end.
    let mut fresh = Draft::new(2);
    fresh.headers = on(&[("Accept", "*/*")]);
    fresh.set_cookie_header("a=b");
    assert_eq!(fresh.headers, on(&[("Accept", "*/*"), ("Cookie", "a=b")]));
    // No cookies: the row that was there is taken out, not sent empty.
    fresh.set_cookie_header("");
    assert_eq!(fresh.headers, on(&[("Accept", "*/*")]));
}
