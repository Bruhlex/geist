//! cURL commands in and out: "Paste cURL" makes a draft of one, "Copy as cURL" writes one.
//!
//! [`parse`] reads a command line as a POSIX shell would split it (quotes, backslashes,
//! `$'…'`, a backslash before a line end) and the options a copied command usually has.
//! Nothing is run and no file is read: `--data-binary @file` becomes a draft whose body is
//! that file. What curl would add by itself and a draft has to say is added as curl would:
//! `POST` and a form's content type for a body, `Accept-Encoding` for `--compressed`.
//! Options that are about curl's own output (`-s`, `-o`, `-L`, …) and `-k` are passed
//! over; one that is not known is an error, so that its value is not taken for the URL.
//!
//! [`render`] writes a command that sends what the draft would send: the fields that are
//! switched on, in order. A `content-length` line is left to curl. A body that is not
//! text is not written into the command (a zero byte cannot be passed on a command line by
//! any shell): curl reads it from a file, and [`render_noted`] says which file is meant.
//! A URL with `[`, `]`, `{` or `}` in it gets `--globoff`, or curl would read ranges and
//! lists of its own into it.

use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

use super::draft::{Body, Draft, Field, form_encode, is_text};

/// Splits a command line into its words, as a POSIX shell does. A word can hold bytes that
/// are no text (`$'\xff'`).
fn words(command: &str) -> Result<Vec<Vec<u8>>, String> {
    let bytes = command.as_bytes();
    let mut words = Vec::new();
    let mut word: Option<Vec<u8>> = None;
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        at += 1;
        match byte {
            b' ' | b'\t' | b'\n' | b'\r' => words.extend(word.take()),
            b'\\' => match bytes.get(at) {
                // A backslash before a line end joins the lines.
                Some(b'\n') => at += 1,
                Some(b'\r') if bytes.get(at + 1) == Some(&b'\n') => at += 2,
                Some(&next) => {
                    word.get_or_insert_default().push(next);
                    at += 1;
                }
                None => return Err("the command ends in a backslash".into()),
            },
            b'\'' => {
                let end = bytes[at..].iter().position(|&b| b == b'\'').ok_or("a single quote is never closed")?;
                word.get_or_insert_default().extend_from_slice(&bytes[at..at + end]);
                at += end + 1;
            }
            b'"' => {
                let word = word.get_or_insert_default();
                loop {
                    match bytes.get(at) {
                        None => return Err("a double quote is never closed".into()),
                        Some(b'"') => break,
                        Some(b'\\') => match bytes.get(at + 1) {
                            Some(&next @ (b'$' | b'`' | b'"' | b'\\')) => {
                                word.push(next);
                                at += 1;
                            }
                            Some(b'\n') => at += 1,
                            _ => word.push(b'\\'),
                        },
                        Some(&other) => word.push(other),
                    }
                    at += 1;
                }
                at += 1;
            }
            b'$' if bytes.get(at) == Some(&b'\'') => {
                at = ansi_c(bytes, at + 1, word.get_or_insert_default())?;
            }
            other => word.get_or_insert_default().push(other),
        }
    }
    words.extend(word);
    Ok(words)
}

/// Reads the inside of `$'…'` from `at` on into `word`; returns where the text goes on.
fn ansi_c(bytes: &[u8], mut at: usize, word: &mut Vec<u8>) -> Result<usize, String> {
    // Up to `most` digits of `radix` from `at` on.
    let digits = |at: usize, most: usize, radix: u32| {
        let run = bytes[at..].iter().take(most).take_while(|b| (**b as char).is_digit(radix)).count();
        let value = std::str::from_utf8(&bytes[at..at + run]).ok().and_then(|text| u32::from_str_radix(text, radix).ok());
        (run, value.unwrap_or(0))
    };
    loop {
        let byte = *bytes.get(at).ok_or("a $'…' quote is never closed")?;
        at += 1;
        match byte {
            b'\'' => return Ok(at),
            b'\\' => {
                let escaped = *bytes.get(at).ok_or("a $'…' quote is never closed")?;
                at += 1;
                match escaped {
                    b'n' => word.push(b'\n'),
                    b't' => word.push(b'\t'),
                    b'r' => word.push(b'\r'),
                    b'a' => word.push(0x07),
                    b'b' => word.push(0x08),
                    b'e' | b'E' => word.push(0x1b),
                    b'f' => word.push(0x0c),
                    b'v' => word.push(0x0b),
                    b'x' => {
                        let (run, value) = digits(at, 2, 16);
                        word.push(value as u8);
                        at += run;
                    }
                    b'u' | b'U' => {
                        let (run, value) = digits(at, if escaped == b'u' { 4 } else { 8 }, 16);
                        let mut utf8 = [0u8; 4];
                        word.extend_from_slice(char::from_u32(value).unwrap_or('\u{fffd}').encode_utf8(&mut utf8).as_bytes());
                        at += run;
                    }
                    b'0'..=b'7' => {
                        let (run, value) = digits(at - 1, 3, 8);
                        word.push(value as u8);
                        at += run - 1;
                    }
                    // A backslash, either quote, and anything else as it stands.
                    other => word.push(other),
                }
            }
            other => word.push(other),
        }
    }
}

/// What an option of curl is to this reader.
#[derive(Clone, Copy, PartialEq)]
enum Opt {
    Method,
    Header,
    /// `-d`, `--data`, `--data-ascii`: `@file` names a file.
    Data,
    DataRaw,
    DataBinary,
    DataUrlencode,
    Json,
    User,
    Cookie,
    UserAgent,
    Referer,
    Url,
    Compressed,
    Http1,
    Http2,
    Head,
    Get,
    /// Not about the request: passed over, without or with its value.
    Skip,
    SkipValue,
    Unsupported,
}

fn long_option(name: &str) -> Option<Opt> {
    Some(match name {
        "request" => Opt::Method,
        "header" => Opt::Header,
        "data" | "data-ascii" => Opt::Data,
        "data-raw" => Opt::DataRaw,
        "data-binary" => Opt::DataBinary,
        "data-urlencode" => Opt::DataUrlencode,
        "json" => Opt::Json,
        "user" => Opt::User,
        "cookie" => Opt::Cookie,
        "user-agent" => Opt::UserAgent,
        "referer" => Opt::Referer,
        "url" => Opt::Url,
        "compressed" => Opt::Compressed,
        "http1.1" | "http1.0" => Opt::Http1,
        "http2" | "http2-prior-knowledge" => Opt::Http2,
        "head" => Opt::Head,
        "get" => Opt::Get,
        "insecure" | "silent" | "show-error" | "location" | "location-trusted" | "verbose" | "include" | "fail" | "fail-with-body" | "no-buffer" | "globoff"
        | "progress-bar" | "no-progress-meter" | "no-keepalive" | "path-as-is" | "remote-name" | "remote-header-name" | "ipv4" | "ipv6" | "tlsv1.2" | "tlsv1.3"
        | "tcp-nodelay" | "disable" | "no-alpn" | "compressed-ssh" => Opt::Skip,
        "output" | "max-time" | "connect-timeout" | "proxy" | "proxy-user" | "retry" | "retry-delay" | "retry-max-time" | "write-out" | "cacert" | "capath" | "cert"
        | "key" | "cookie-jar" | "resolve" | "connect-to" | "dump-header" | "max-redirs" | "limit-rate" | "interface" | "noproxy" | "tls-max" | "ciphers"
        | "keepalive-time" | "trace" | "trace-ascii" | "stderr" => Opt::SkipValue,
        "form" | "form-string" | "upload-file" | "config" => Opt::Unsupported,
        _ => return None,
    })
}

fn short_option(flag: char) -> Option<Opt> {
    Some(match flag {
        'X' => Opt::Method,
        'H' => Opt::Header,
        'd' => Opt::Data,
        'u' => Opt::User,
        'b' => Opt::Cookie,
        'A' => Opt::UserAgent,
        'e' => Opt::Referer,
        'I' => Opt::Head,
        'G' => Opt::Get,
        'k' | 's' | 'S' | 'L' | 'v' | 'i' | 'f' | 'N' | 'g' | '#' | 'O' | 'J' | '4' | '6' | 'q' => Opt::Skip,
        'o' | 'm' | 'x' | 'U' | 'w' | 'E' | 'c' | 'D' => Opt::SkipValue,
        'F' | 'T' | 'K' => Opt::Unsupported,
        _ => return None,
    })
}

impl Opt {
    fn takes_value(self) -> bool {
        !matches!(self, Opt::Compressed | Opt::Http1 | Opt::Http2 | Opt::Head | Opt::Get | Opt::Skip)
    }
}

/// What `--data-urlencode` encodes: everything but letters, digits and `-._~`.
fn urlencode(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for &byte in text {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(byte),
            _ => out.extend_from_slice(format!("%{byte:02X}").as_bytes()),
        }
    }
    out
}

/// What the command line has said so far.
#[derive(Default)]
struct Said {
    method: Option<String>,
    urls: Vec<String>,
    headers: Vec<Field>,
    /// Headers curl is told to leave out (`-H 'Name:'`), lower case.
    without: Vec<String>,
    data: Vec<Vec<u8>>,
    file: Option<PathBuf>,
    json: bool,
    compressed: bool,
    head: bool,
    get: bool,
    proto: Option<&'static str>,
}

impl Said {
    fn has(&self, name: &str) -> bool {
        self.headers.iter().any(|h| h.name.eq_ignore_ascii_case(name)) || self.without.iter().any(|n| n == &name.to_ascii_lowercase())
    }

    fn data(&mut self, option: &str, value: &[u8], at_is_file: bool) -> Result<(), String> {
        match value.strip_prefix(b"@").filter(|_| at_is_file) {
            Some(path) if self.file.is_some() || !self.data.is_empty() => {
                Err(format!("{option} @{}: a body from a file together with other data is more than a draft can hold", String::from_utf8_lossy(path)))
            }
            Some(path) => {
                self.file = Some(PathBuf::from(String::from_utf8_lossy(path).into_owned()));
                Ok(())
            }
            None if self.file.is_some() => Err(format!("{option}: a body from a file together with other data is more than a draft can hold")),
            None => {
                self.data.push(value.to_vec());
                Ok(())
            }
        }
    }

    fn apply(&mut self, opt: Opt, option: &str, value: &[u8]) -> Result<(), String> {
        let text = || String::from_utf8_lossy(value).into_owned();
        match opt {
            Opt::Method => self.method = Some(text()),
            Opt::Header => {
                let line = text();
                match (line.split_once(':'), line.strip_suffix(';')) {
                    (Some((name, value)), _) if value.trim().is_empty() => self.without.push(name.trim().to_ascii_lowercase()),
                    (Some((name, value)), _) => self.headers.push(Field::new(name.trim(), value.trim())),
                    (None, Some(name)) => self.headers.push(Field::new(name.trim(), "")),
                    (None, None) => return Err(format!("{option} {line:?} is no header: a name, a colon and a value are needed")),
                }
            }
            Opt::Data => self.data(option, value, true)?,
            Opt::DataBinary => self.data(option, value, true)?,
            Opt::DataRaw => self.data(option, value, false)?,
            Opt::Json => {
                self.json = true;
                self.data(option, value, true)?;
            }
            Opt::DataUrlencode => {
                let piece = match value.iter().position(|&b| b == b'=' || b == b'@') {
                    Some(at) if value[at] == b'@' => return Err(format!("{option} {}: reading the value from a file is not something a draft can hold", text())),
                    Some(at) => [&value[..at], if at == 0 { b"".as_slice() } else { b"=" }, &urlencode(&value[at + 1..])].concat(),
                    None => urlencode(value),
                };
                self.data(option, &piece, false)?;
            }
            Opt::User => self.headers.push(Field::new("Authorization", format!("Basic {}", BASE64.encode(value)))),
            Opt::Cookie => {
                if !value.contains(&b'=') {
                    return Err(format!("{option} {}: that is a cookie file, which is not read here; give the cookies themselves (name=value; …)", text()));
                }
                self.headers.push(Field::new("Cookie", text()));
            }
            Opt::UserAgent => self.headers.push(Field::new("User-Agent", text())),
            Opt::Referer => self.headers.push(Field::new("Referer", text())),
            Opt::Url => self.urls.push(text()),
            Opt::Compressed => self.compressed = true,
            Opt::Http1 => self.proto = Some("http/1.1"),
            Opt::Http2 => self.proto = Some("h2"),
            Opt::Head => self.head = true,
            Opt::Get => self.get = true,
            Opt::Skip | Opt::SkipValue => {}
            Opt::Unsupported => {
                return Err(format!("{option} is not something a draft can hold (multipart forms, uploads and config files are not supported): build the body in the editor instead"));
            }
        }
        Ok(())
    }
}

/// The draft a cURL command describes.
pub fn parse(command: &str) -> Result<Draft, String> {
    let words = words(command.trim())?;
    let mut words = words.into_iter();
    match words.next() {
        Some(first) if first == b"curl" || first.ends_with(b"/curl") || first == b"curl.exe" => {}
        _ => return Err("this is not a curl command: it has to begin with `curl`".into()),
    }
    let mut said = Said::default();
    while let Some(word) = words.next() {
        let shown = String::from_utf8_lossy(&word).into_owned();
        if let Some(name) = shown.strip_prefix("--").filter(|name| !name.is_empty()) {
            let opt = long_option(name).ok_or(format!("option {shown} is not understood: remove it, or build the request in the editor"))?;
            let value = if opt.takes_value() { words.next().ok_or(format!("{shown} needs a value after it"))? } else { Vec::new() };
            said.apply(opt, &shown, &value)?;
        } else if word.len() > 1 && word[0] == b'-' && word != b"--" {
            // A cluster of short options; the first that takes a value takes the rest of
            // the word, or the next word.
            let mut at = 1;
            while at < word.len() {
                let option = format!("-{}", word[at] as char);
                let opt = short_option(word[at] as char).ok_or(format!("option {option} (in {shown}) is not understood: remove it, or build the request in the editor"))?;
                at += 1;
                if opt.takes_value() {
                    let value = if at < word.len() { word[at..].to_vec() } else { words.next().ok_or(format!("{option} needs a value after it"))? };
                    said.apply(opt, &option, &value)?;
                    break;
                }
                said.apply(opt, &option, b"")?;
            }
        } else if word != b"--" {
            said.urls.push(shown);
        }
    }

    let mut url = match said.urls.as_slice() {
        [] => return Err("the command names no URL".into()),
        [url] => url.trim().to_string(),
        several => return Err(format!("the command names {} URLs; a draft is one request to one URL", several.len())),
    };
    if !url.contains("://") {
        // What curl assumes.
        url = format!("http://{url}");
    }
    let has_body = said.file.is_some() || !said.data.is_empty();
    let mut draft = Draft::new(0);
    if has_body && said.get {
        if said.file.is_some() {
            return Err("-G with data from a file: the file is not read here, so its content cannot be put into the URL".into());
        }
        let query = String::from_utf8_lossy(&said.data.join(&b'&')).into_owned();
        let (rest, fragment) = url.split_at(url.find('#').unwrap_or(url.len()));
        url = format!("{rest}{}{query}{fragment}", if rest.contains('?') { "&" } else { "?" });
    } else if let Some(path) = said.file.take() {
        draft.body = Body::File(path);
    } else if has_body {
        let body = said.data.join(&b'&');
        draft.body = if is_text(&body) { Body::Text(String::from_utf8_lossy(&body).into_owned()) } else { Body::Bytes(body) };
    }
    let sends_body = has_body && !said.get;
    draft.method = match &said.method {
        Some(method) => method.trim().to_string(),
        None if said.head => "HEAD".into(),
        None if sends_body => "POST".into(),
        None => "GET".into(),
    };
    // What curl sends without being told, and a draft has to say.
    if sends_body && !said.has("content-type") {
        said.headers.push(Field::new("Content-Type", if said.json { "application/json" } else { "application/x-www-form-urlencoded" }));
    }
    if said.json && !said.has("accept") {
        said.headers.push(Field::new("Accept", "application/json"));
    }
    if said.compressed && !said.has("accept-encoding") {
        said.headers.push(Field::new("Accept-Encoding", "deflate, gzip, br, zstd"));
    }
    draft.headers = said.headers;
    draft.proto = said.proto.map(str::to_string);
    draft.set_url(&url);
    Ok(draft)
}

/// One word for a shell, in single quotes.
fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// What stands in a command for the file of a body that cannot be written into it.
pub const BODY_FILE: &str = "BODY_FILE";

/// A cURL command, and what is to be known about it when it does not hold everything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    pub command: String,
    /// Said beside the command, not in it: a shell a command is pasted into may not take
    /// a comment.
    pub note: Option<String>,
}

/// A cURL command that sends what `d` sends: the fields that are switched on, in order.
/// A body that is not text is not written into it; see [`render_noted`], which the window
/// uses: this is the command alone, for the tests.
#[cfg(test)]
pub fn render(d: &Draft) -> String {
    render_noted(d, None).command
}

/// [`render`], with what is to be said about the command.
///
/// A body that is not text (or has a NUL byte in it, which no argument of a command can
/// hold) is read by curl from a file: `body_file` when the caller knows a file that holds
/// exactly these bytes (the recorded body of an exchange), else the placeholder
/// [`BODY_FILE`]. Either way the note says which file is meant.
pub fn render_noted(d: &Draft, body_file: Option<&std::path::Path>) -> Rendered {
    let url = match d.to_request() {
        Ok(request) => request.url,
        // A draft that cannot be sent yet is still written down as far as it goes.
        Err(_) => d.url.trim().to_string(),
    };
    let mut note = None;
    let mut from_file = |bytes: usize| {
        Some(match body_file {
            Some(file) => {
                note = Some(format!("The body ({bytes} bytes) is not text and cannot be written into a command: the command reads it from {}.", file.display()));
                format!("--data-binary {}", quoted(&format!("@{}", file.display())))
            }
            None => {
                note = Some(format!("The body ({bytes} bytes) is not text and cannot be written into a command: save it to a file and put that file's path in place of {BODY_FILE}."));
                format!("--data-binary @{BODY_FILE}")
            }
        })
    };
    let body = match &d.body {
        Body::None => None,
        Body::Text(text) if text.contains('\0') => from_file(text.len()),
        Body::Text(text) => Some(format!("--data-raw {}", quoted(text))),
        Body::Form(fields) => Some(format!("--data-raw {}", quoted(&form_encode(fields)))),
        Body::File(path) => Some(format!("--data-binary {}", quoted(&format!("@{}", path.display())))),
        Body::Bytes(bytes) => from_file(bytes.len()),
    };
    let method = d.method.trim();
    let mut parts = vec![match method {
        "GET" if body.is_none() => format!("curl {}", quoted(&url)),
        "HEAD" => format!("curl -I {}", quoted(&url)),
        method => format!("curl -X {} {}", quoted(method), quoted(&url)),
    }];
    // curl takes `[1-3]` and `{a,b}` in a URL for ranges and lists of its own.
    if url.contains(['[', ']', '{', '}']) {
        parts.push("--globoff".into());
    }
    match d.proto.as_deref() {
        Some("h2") => parts.push("--http2".into()),
        Some("http/1.1") => parts.push("--http1.1".into()),
        _ => {}
    }
    let sent = || d.headers.iter().filter(|h| h.on && !h.name.trim().is_empty());
    // curl counts the body itself.
    for header in sent().filter(|h| !h.name.eq_ignore_ascii_case("content-length")) {
        parts.push(format!("-H {}", quoted(&if header.value.is_empty() { format!("{};", header.name) } else { format!("{}: {}", header.name, header.value) })));
    }
    if body.is_some() && !sent().any(|h| h.name.eq_ignore_ascii_case("content-type")) {
        // Or curl would say it is a form.
        parts.push("-H 'Content-Type:'".into());
    }
    parts.extend(body);
    Rendered { command: parts.join(" \\\n  "), note }
}
