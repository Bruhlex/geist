//! Map Local and Map Remote: a request answered from this machine's disk, and a request
//! sent to another site than the one it names.
//!
//! **Map Local** ([`local`]). The rule's `path` is a file or a directory. A file is the
//! answer to every request the rule matches. Under a directory the request's path is
//! looked up: what follows the fixed part of the rule's path pattern
//! ([`fixed_prefix`]), so that `"path":"/static/*"` with the directory `/work/site` answers
//! `/static/css/app.css` with `/work/site/css/app.css`. The answer has the rule's `status`,
//! `content-type` (the rule's, else by the file's extension, else
//! `application/octet-stream`), `content-length`, and `cache-control: no-cache` — a file
//! that is mapped is a file that is being changed. The file is opened here and read as it
//! is delivered ([`CannedFile`]), never whole into memory. No site is contacted.
//!
//! **Nothing outside the rule's directory is ever served, or opened.** The request's path
//! comes from a client, and through it from whatever page the client has loaded:
//!
//! - each segment is percent-decoded once; one that is `..` then, or holds a `/`, a NUL or
//!   a `\`, refuses the request (`.` and empty segments are skipped);
//! - the path that results is resolved by the file system (`canonicalize`: every symbolic
//!   link followed), and so is the rule's directory; the request is refused unless the one
//!   lies inside the other — a link inside the directory that points out of it is refused,
//!   one that points to another place inside it is served;
//! - only then is the file opened, by its resolved path, and only a regular file: what
//!   the path names is looked at first (a pipe or a device is refused unopened), and the
//!   handle must be that same file (same device and inode), or the request is refused.
//!
//! Between the resolving and the opening somebody who can write to the directory could
//! swap one of its sub-directories for a link. That takes an account on this machine and
//! write access to the user's own files; it is not what this guards against, and not
//! closed (it would take opening every component by itself, without following links).
//!
//! Refused is `403`, with nothing of the local path in the answer; the reason is in a note
//! on the exchange. What is not there is `404`, a directory too (no directory is listed);
//! the path that was looked for is named in the note, not in the answer.
//!
//! **Map Remote** ([`remote`]). The request goes to the rule's `to` — its scheme, host and
//! port — instead of where it was addressed. When `to` has a path, that path takes the
//! place of the fixed part of the rule's path pattern (`"path":"/api/*"`,
//! `"to":"http://127.0.0.1:3000/v2"`: `/api/items?x=1` goes to
//! `http://127.0.0.1:3000/v2/items?x=1`); when it has none, the request's path stays as it
//! is. The query is kept. `Host` (HTTP/2: `:authority`) follows the new target unless the
//! rule says `keep_host` ([`retarget`]). Nothing else of the request changes: not `Origin`,
//! not `Referer`, not a cookie.

use std::io;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use tokio::io::AsyncReadExt;

use super::matcher::Url;
use super::{Canned, MapLocal, MapRemote, Outgoing};
use crate::http1::Header;

/// How much of a mapped file is read, and handed on, at a time.
const CHUNK: usize = 64 * 1024;

/// A file that is the body of an answer: open, and read as it is delivered.
#[derive(Debug)]
pub struct CannedFile {
    file: tokio::fs::File,
    /// How much of the length the head promised is still to be read.
    left: u64,
}

impl CannedFile {
    /// The next piece; `None` when the length the head promised has been read. A file
    /// that ends before that (it was cut while it was served) is an error: the answer
    /// cannot be completed.
    pub async fn chunk(&mut self) -> io::Result<Option<Bytes>> {
        if self.left == 0 {
            return Ok(None);
        }
        let want = usize::try_from(self.left).unwrap_or(CHUNK).min(CHUNK);
        let mut piece = vec![0u8; want];
        let n = self.file.read(&mut piece).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("the mapped file ended {} bytes before the length its head was given", self.left)));
        }
        piece.truncate(n);
        self.left -= n as u64;
        Ok(Some(Bytes::from(piece)))
    }
}

/// The fixed part of a path pattern: what stands before its first wildcard, back to the
/// last `/` of that — whole segments, so that a pattern `/assets/app-*.js` leaves the
/// file's whole name to be looked up. `/` for a rule without a path pattern.
pub fn fixed_prefix(pattern: Option<&str>) -> &str {
    let Some(pattern) = pattern.filter(|p| p.starts_with('/')) else { return "/" };
    let fixed = &pattern[..pattern.find(['*', '?']).unwrap_or(pattern.len())];
    &fixed[..fixed.rfind('/').map_or(0, |at| at + 1)]
}

/// Percent-decodes once. `None` for a `%` that is not followed by two hex digits.
fn percent_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok()).filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some(out)
}

/// The content type of a file by its name's extension.
fn type_by_extension(path: &Path) -> &'static str {
    let extension = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_ascii_lowercase();
    match extension.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" | "cjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "txt" | "log" | "md" => "text/plain; charset=utf-8",
        "xml" => "application/xml",
        "csv" => "text/csv; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        _ => "application/octet-stream",
    }
}

/// An answer that is not the file: a few words for the client, the reason for the record.
fn refusal(status: u16, said: &str, note: String) -> Canned {
    Canned { note: Some(note), ..Canned::text(status, said) }
}

/// The path under `dir` that the request asks for, or why there is none to look at.
/// Nothing is touched on disk here.
fn candidate(dir: &Path, url: &Url, matched_prefix: &str) -> Result<PathBuf, String> {
    let rest = url.path.strip_prefix(matched_prefix).unwrap_or(&url.path);
    let mut path = dir.to_path_buf();
    for segment in rest.split('/') {
        let decoded = percent_decode(segment).ok_or_else(|| format!("the path segment {segment:?} is not percent-encoding"))?;
        match decoded.as_slice() {
            b"" | b"." => continue,
            b".." => return Err("the request's path has a `..` segment (written out or percent-encoded)".to_string()),
            name if name.contains(&0) => return Err("the request's path holds a NUL".to_string()),
            name if name.contains(&b'/') || name.contains(&b'\\') => return Err(format!("the path segment {segment:?} holds an encoded path separator")),
            _ => path.push(std::ffi::OsString::from_vec(decoded)),
        }
    }
    Ok(path)
}

/// The answer of a Map Local rule to a request for `url`. `matched_prefix` is the fixed
/// part of the rule's path pattern ([`fixed_prefix`]): under a directory, what follows it
/// in the request's path is what is looked up. See the module for what is refused.
pub fn local(rule: &MapLocal, url: &Url, matched_prefix: &str) -> Canned {
    let forbidden = |why: String| refusal(403, "Map Local: this request's path is not served", format!("Map Local refused the request: {why}; nothing was opened"));
    let missing = |what: String| refusal(404, "Map Local: there is no file for this request", format!("Map Local found no file: {what}"));
    // The rule's own path, as the file system resolves it. It is the user's: a link there
    // is followed wherever it leads.
    let Ok(root) = std::fs::canonicalize(&rule.path) else {
        return missing(format!("the rule's path {} is not there", rule.path));
    };
    let resolved = if root.is_dir() {
        let wanted = match candidate(&root, url, matched_prefix) {
            Ok(wanted) => wanted,
            Err(why) => return forbidden(why),
        };
        // Every link followed: where the request's path really leads.
        let Ok(resolved) = std::fs::canonicalize(&wanted) else {
            return missing(format!("{} is not there", wanted.display()));
        };
        if !resolved.starts_with(&root) {
            return forbidden(format!("{} leads out of the rule's directory {} (a symbolic link)", wanted.display(), root.display()));
        }
        resolved
    } else {
        root.clone()
    };
    // Looked at before it is opened: only a regular file is (opening a pipe would wait for
    // whoever writes to it), and nothing a link stands for.
    let named = match std::fs::symlink_metadata(&resolved) {
        Ok(named) if named.is_dir() => return missing(format!("{} is a directory, and directories are not listed", resolved.display())),
        Ok(named) if named.is_file() => named,
        Ok(_) => return forbidden(format!("{} is not a regular file", resolved.display())),
        Err(_) => return missing(format!("{} is not there", resolved.display())),
    };
    // Opened by the resolved path, and served only if the handle is the file that was
    // looked at: same device, same inode.
    let opened = std::fs::File::open(&resolved).and_then(|file| Ok((file.metadata()?, file)));
    let (meta, file) = match opened {
        Ok(opened) => opened,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return missing(format!("{} is not there", resolved.display())),
        Err(e) => return forbidden(format!("{} cannot be opened ({e})", resolved.display())),
    };
    if !meta.is_file() || named.dev() != meta.dev() || named.ino() != meta.ino() {
        return forbidden(format!("{} was replaced while it was looked at", resolved.display()));
    }
    let content_type = rule.content_type.as_deref().unwrap_or_else(|| type_by_extension(&resolved));
    Canned {
        status: rule.status,
        headers: vec![
            Header::new("content-type", content_type.as_bytes()),
            Header::new("content-length", meta.len().to_string().as_bytes()),
            Header::new("cache-control", b"no-cache"),
        ],
        body: Vec::new(),
        file: Some(CannedFile { file: tokio::fs::File::from_std(file), left: meta.len() }),
        note: Some(format!("Map Local served {} ({} bytes)", resolved.display(), meta.len())),
    }
}

/// Where a Map Remote rule sends a request for `url`: the scheme, host and port of the
/// rule's `to`; its path, when it has one, in place of the fixed part of the rule's path
/// pattern; the request's query.
pub fn remote(rule: &MapRemote, url: &Url) -> String {
    // Checked when the rules were set.
    let Some(to) = Url::parse(&rule.to) else { return rule.to.clone() };
    let has_path = rule.to.split_once("://").is_some_and(|(_, rest)| rest.contains('/'));
    let path = if has_path {
        let prefix = fixed_prefix(rule.r#match.path.as_deref());
        let rest = url.path.strip_prefix(prefix).unwrap_or(&url.path);
        format!("{}/{}", to.path.trim_end_matches('/'), rest.trim_start_matches('/'))
    } else {
        url.path.clone()
    };
    let query = url.query.as_deref().map(|query| format!("?{query}")).unwrap_or_default();
    format!("{}://{}{path}{query}", to.scheme, to.authority())
}

/// Points a request at `target` (an absolute URL): its URL, and the lines of its head
/// that name where it goes — `Host`, and for HTTP/2 `:authority`, `:scheme` and `:path` —
/// each changed where it stands. With `keep_host`, `Host` and `:authority` stay the
/// client's.
///
/// Over HTTP/2 the upstream client makes `:authority` from the URL, whatever the head
/// says. A host that is to be kept is therefore also given as a `host` line (after the
/// others, unless the client sent one): that is the only way left to say it. The note that
/// comes back says so, for the record.
pub fn retarget(req: &mut Outgoing, target: &str, keep_host: bool) -> Option<String> {
    let to = Url::parse(target)?;
    req.url = target.to_string();
    let mut kept_authority = None;
    for h in &mut req.headers {
        match h.name.as_str() {
            ":scheme" => h.value = to.scheme.clone().into_bytes(),
            ":path" => h.value = to.path_and_query().into_bytes(),
            ":authority" if keep_host => kept_authority = Some(h.value.clone()),
            ":authority" => h.value = to.authority().into_bytes(),
            name if name.eq_ignore_ascii_case("host") && !keep_host => h.value = to.authority().into_bytes(),
            _ => {}
        }
    }
    let kept = kept_authority?;
    if !req.headers.iter().any(|h| h.name.eq_ignore_ascii_case("host")) {
        req.headers.push(Header::new("host", &kept));
    }
    Some(format!(
        "keep_host: over HTTP/2 the upstream client makes :authority from the URL ({}); the host the client named ({}) was sent as a `host` line beside it",
        to.authority(),
        String::from_utf8_lossy(&kept)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Match;

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    #[test]
    fn the_fixed_part_of_a_pattern_is_whole_segments_before_its_first_wildcard() {
        for (pattern, fixed) in [
            (Some("/static/*"), "/static/"),
            (Some("/static/css/*.css"), "/static/css/"),
            (Some("/assets/app-*.js"), "/assets/"),
            (Some("/api/config.json"), "/api/"),
            (Some("/api"), "/"),
            (Some("/*"), "/"),
            (Some("*.js"), "/"),
            (Some("/v?/items"), "/"),
            (Some("/a/b/c/"), "/a/b/c/"),
            (None, "/"),
        ] {
            assert_eq!(fixed_prefix(pattern), fixed, "{pattern:?}");
        }
    }

    #[test]
    fn a_remote_target_takes_the_place_of_the_fixed_part_and_keeps_the_query() {
        let rule = |path: Option<&str>, to: &str| MapRemote { on: true, r#match: Match { path: path.map(str::to_string), ..Match::default() }, to: to.to_string(), keep_host: false };
        for (path, to, asked, sent) in [
            // No path in the target: the request's path stays.
            (Some("/api/*"), "http://127.0.0.1:3000", "https://example.com/api/items?x=1", "http://127.0.0.1:3000/api/items?x=1"),
            (None, "https://staging.example.com", "https://example.com/a/b?c", "https://staging.example.com/a/b?c"),
            (None, "https://staging.example.com:8443", "http://example.com", "https://staging.example.com:8443/"),
            // A path in the target: in place of the pattern's fixed part.
            (Some("/api/*"), "http://127.0.0.1:3000/v2", "https://example.com/api/items?x=1", "http://127.0.0.1:3000/v2/items?x=1"),
            (Some("/api/*"), "http://127.0.0.1:3000/v2/", "https://example.com/api/items", "http://127.0.0.1:3000/v2/items"),
            (Some("/api/*"), "http://127.0.0.1:3000/", "https://example.com/api/a/b", "http://127.0.0.1:3000/a/b"),
            (Some("/api/*"), "http://127.0.0.1:3000/v2", "https://example.com/api/", "http://127.0.0.1:3000/v2/"),
            (None, "http://[::1]:3000/base", "https://example.com/x/y?z#frag", "http://[::1]:3000/base/x/y?z"),
            (Some("/old/page.html"), "https://example.com/new", "https://example.com/old/page.html", "https://example.com/new/page.html"),
            (Some("*.js"), "http://127.0.0.1:1/js", "https://example.com/a/app.js", "http://127.0.0.1:1/js/a/app.js"),
        ] {
            assert_eq!(remote(&rule(path, to), &url(asked)), sent, "{path:?} to {to}: {asked}");
        }
    }

    #[test]
    fn retargeting_changes_the_lines_that_name_the_target_where_they_stand() {
        let headers = |pairs: &[(&str, &str)]| pairs.iter().map(|(n, v)| Header::new(n, v.as_bytes())).collect::<Vec<_>>();
        let h1 = [("Accept", "*/*"), ("Host", "example.com"), ("Origin", "https://example.com"), ("Referer", "https://example.com/page")];
        let mut req = Outgoing::new("GET", "https://example.com/api/x?y=1", headers(&h1));
        assert_eq!(retarget(&mut req, "http://127.0.0.1:3000/v2/x?y=1", false), None);
        assert_eq!((req.url.as_str(), req.asked_url.as_str()), ("http://127.0.0.1:3000/v2/x?y=1", "https://example.com/api/x?y=1"));
        assert_eq!(req.headers, headers(&[("Accept", "*/*"), ("Host", "127.0.0.1:3000"), ("Origin", "https://example.com"), ("Referer", "https://example.com/page")]));
        let mut kept = Outgoing::new("GET", "https://example.com/api/x?y=1", headers(&h1));
        assert_eq!(retarget(&mut kept, "http://127.0.0.1:3000/v2/x?y=1", true), None);
        assert_eq!((kept.url.as_str(), kept.headers), ("http://127.0.0.1:3000/v2/x?y=1", headers(&h1)));
        // HTTP/2: the pseudo-headers say what the URL says.
        let h2 = [(":method", "GET"), (":authority", "example.com"), (":scheme", "https"), (":path", "/api/x?y=1"), ("accept", "*/*")];
        let mut req = Outgoing::new("GET", "https://example.com/api/x?y=1", headers(&h2));
        assert_eq!(retarget(&mut req, "https://staging.example.com:8443/api/x?y=1", false), None);
        assert_eq!(req.headers, headers(&[(":method", "GET"), (":authority", "staging.example.com:8443"), (":scheme", "https"), (":path", "/api/x?y=1"), ("accept", "*/*")]));
        let mut kept = Outgoing::new("GET", "https://example.com/api/x?y=1", headers(&h2));
        let note = retarget(&mut kept, "http://127.0.0.1:3000/v2/x", true).expect("a kept host over HTTP/2 is explained");
        assert!(note.contains("keep_host") && note.contains(":authority") && note.contains("example.com") && note.contains("127.0.0.1:3000"), "{note}");
        assert_eq!(kept.headers, headers(&[(":method", "GET"), (":authority", "example.com"), (":scheme", "http"), (":path", "/v2/x"), ("accept", "*/*"), ("host", "example.com")]));
    }

    #[test]
    fn a_request_path_becomes_a_path_under_the_directory_or_is_refused() {
        let dir = Path::new("/work/site");
        let ask = |path: &str, prefix: &str| candidate(dir, &url(&format!("http://a.test{path}")), prefix);
        for (path, prefix, found) in [
            ("/static/css/app.css", "/static/", "/work/site/css/app.css"),
            ("/static/css/app.css?v=3", "/static/", "/work/site/css/app.css"),
            ("/static/a%20b.txt", "/static/", "/work/site/a b.txt"),
            ("/static/./css//app.css", "/static/", "/work/site/css/app.css"),
            ("/static/", "/static/", "/work/site"),
            ("/x/y", "/", "/work/site/x/y"),
            // An absolute path in the URL is a path under the directory like any other.
            ("/static//etc/passwd", "/static/", "/work/site/etc/passwd"),
            // Decoded once: what is left is a name.
            ("/static/%252e%252e/x", "/static/", "/work/site/%2e%2e/x"),
            ("/static/...", "/static/", "/work/site/..."),
            ("/static/..css", "/static/", "/work/site/..css"),
        ] {
            assert_eq!(ask(path, prefix).as_deref(), Ok(Path::new(found)), "{path}");
        }
        for path in ["/static/../secret", "/static/css/../../secret", "/static/%2e%2e/secret", "/static/%2E%2e/secret", "/static/.%2e/secret", "/static/%2e%2e%2fsecret", "/static/..%2fsecret", "/static/a%2fb", "/static/a%5cb", "/static/a%00b", "/static/%00", "/static/a%zzb", "/static/a%2", "/static/.."] {
            assert!(ask(path, "/static/").is_err(), "{path} was taken: {:?}", ask(path, "/static/"));
        }
    }

    #[test]
    fn a_file_has_the_type_of_its_extension() {
        for (name, kind) in [("a.html", "text/html; charset=utf-8"), ("A.CSS", "text/css; charset=utf-8"), ("app.min.js", "text/javascript; charset=utf-8"), ("data.json", "application/json"), ("pic.JPG", "image/jpeg"), ("font.woff2", "font/woff2"), ("noext", "application/octet-stream"), ("archive.xyz", "application/octet-stream"), (".hidden", "application/octet-stream")] {
            assert_eq!(type_by_extension(Path::new(name)), kind, "{name}");
        }
    }
}

#[cfg(test)]
mod disk_tests {
    use super::*;
    use crate::rules::Match;

    fn rule(path: &Path) -> MapLocal {
        MapLocal { on: true, r#match: Match::default(), path: path.to_str().unwrap().to_string(), status: 200, content_type: None }
    }

    async fn body(mut canned: Canned) -> Vec<u8> {
        let mut all = Vec::new();
        while let Some(piece) = canned.chunk().await.unwrap() {
            all.extend_from_slice(&piece);
        }
        all
    }

    /// What is not a regular file is refused without being opened: opening a pipe nobody
    /// writes to would never return.
    #[tokio::test]
    async fn a_pipe_in_the_directory_is_refused_unopened() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file.txt"), b"fine").unwrap();
        let made = std::process::Command::new("mkfifo").arg(dir.path().join("pipe")).status();
        assert!(made.is_ok_and(|status| status.success()), "mkfifo is needed for this test");
        let url = |path: &str| Url::parse(&format!("http://a.test{path}")).unwrap();
        let answer = tokio::time::timeout(std::time::Duration::from_secs(5), async { local(&rule(dir.path()), &url("/pipe"), "/") }).await.expect("the pipe was opened, and nobody writes to it");
        assert_eq!(answer.status, 403);
        assert!(answer.file.is_none() && answer.note.as_deref().is_some_and(|note| note.contains("not a regular file")), "{:?}", answer.note);
        // The same as the rule's own path.
        assert_eq!(local(&rule(&dir.path().join("pipe")), &url("/x"), "/").status, 403);
        let served = local(&rule(dir.path()), &url("/file.txt"), "/");
        assert_eq!((served.status, served.len()), (200, 4));
        assert_eq!(body(served).await, b"fine");
    }

    /// The body is as long as the head said, whatever becomes of the file meanwhile: more
    /// is not sent, and less is an error instead of a short answer that looks whole.
    #[tokio::test]
    async fn a_file_that_changes_while_it_is_served_does_not_change_the_length_promised() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grows.txt");
        std::fs::write(&path, b"12345").unwrap();
        let url = Url::parse("http://a.test/x").unwrap();
        let served = local(&rule(&path), &url, "/");
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().set_len(9).unwrap();
        assert_eq!(body(served).await, b"12345");
        let mut cut = local(&rule(&path), &url, "/");
        assert_eq!(cut.len(), 9);
        std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(2).unwrap();
        let mut got = Vec::new();
        let error = loop {
            match cut.chunk().await {
                Ok(Some(piece)) => got.extend_from_slice(&piece),
                Ok(None) => panic!("a file that was cut short was served as whole"),
                Err(e) => break e,
            }
        };
        assert_eq!((got.as_slice(), error.kind()), (&b"12"[..], io::ErrorKind::UnexpectedEof));
    }
}
