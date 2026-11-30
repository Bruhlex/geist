//! Which requests a rule is for: the `match` of the rule file, compiled once when the rules
//! are set and asked for every request.
//!
//! A `match` names up to six things about a request — scheme, host, port, path, query,
//! method — and a request matches when every one that is named does. What is absent,
//! `null` or empty matches anything. In host, path, query and method `*` stands for any
//! run of characters (none too) and `?` for exactly one, as in Charles; everything else is
//! itself. The host is compared without regard to case, the method likewise; path and
//! query are compared as the URL carries them (not percent-decoded), case and all.
//!
//! A URL without a path has the path `/`; one without a port has its scheme's (80, 443),
//! so `"port":443` matches `https://example.com/` and `"port":null` any port.

use serde::{Deserialize, Serialize};

/// The `match` of a rule, as the rule file has it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Match {
    /// `http` or `https`.
    #[serde(default)]
    pub scheme: Option<String>,
    /// A name or an address, with wildcards: `*.example.com` is every name below
    /// `example.com` and not `example.com` itself.
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    /// From the first `/`, without the query: `/api/*`.
    #[serde(default)]
    pub path: Option<String>,
    /// What follows the `?`, without it: `*id=*`.
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
}

impl Match {
    /// A `match` out of one line, as the command line takes it:
    /// `[scheme://]host[:port][/path][?query]`, each part with wildcards, e.g.
    /// `*.ads.example`, `example.com:8443`, `https://example.com/api/*?debug=*`. A part
    /// that is left out (or is `*` alone, for the port) matches anything.
    ///
    /// The first `?` begins the query: a pattern that needs the one-character wildcard in
    /// its host or path has to be written into the rule file.
    pub fn from_pattern(pattern: &str) -> Result<Match, String> {
        let pattern = pattern.trim();
        if pattern.is_empty() {
            return Err("the pattern is empty: say a host (`*.example.com`) or a URL with wildcards (`https://example.com/api/*`)".to_string());
        }
        let (scheme, rest) = match pattern.split_once("://") {
            Some((scheme, rest)) => (Some(scheme), rest),
            None => (None, pattern),
        };
        let scheme = scheme.filter(|scheme| *scheme != "*").map(str::to_ascii_lowercase);
        let (rest, query) = match rest.split_once('?') {
            Some((rest, query)) => (rest, Some(query.to_string())),
            None => (rest, None),
        };
        let (authority, path) = match rest.find('/') {
            Some(at) => (&rest[..at], Some(rest[at..].to_string())),
            None => (rest, None),
        };
        // `[v6]:port`, `host:port`, or a host alone (an IPv6 address without brackets has
        // more than one colon and no port).
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if host.starts_with('[') || !host.contains(':') => (host, Some(port)),
            _ => (authority, None),
        };
        let port = match port {
            None | Some("*") | Some("") => None,
            Some(port) => Some(port.parse::<u16>().map_err(|_| format!("port {port:?} in {pattern:?} is not a number between 1 and 65535 (or `*` for any)"))?),
        };
        let found = Match { scheme, host: Some(host.to_string()).filter(|h| !h.is_empty() && h != "*"), port, path, query, method: None };
        Matcher::compile(&found)?;
        Ok(found)
    }

    /// The pattern as one line, the way [`Match::from_pattern`] reads it (the method, which
    /// that has no place for, in front).
    pub fn describe(&self) -> String {
        let mut out = String::new();
        if let Some(method) = self.method.as_deref().filter(|m| !m.is_empty()) {
            out.push_str(method);
            out.push(' ');
        }
        if let Some(scheme) = self.scheme.as_deref().filter(|s| !s.is_empty()) {
            out.push_str(scheme);
            out.push_str("://");
        }
        out.push_str(self.host.as_deref().filter(|h| !h.is_empty()).unwrap_or("*"));
        if let Some(port) = self.port {
            out.push_str(&format!(":{port}"));
        }
        if let Some(path) = self.path.as_deref().filter(|p| !p.is_empty()) {
            out.push_str(path);
        }
        if let Some(query) = self.query.as_deref().filter(|q| !q.is_empty()) {
            out.push('?');
            out.push_str(query);
        }
        out
    }
}

/// An absolute URL taken apart the way a [`Matcher`] looks at it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    /// Lower case: `http` or `https` for every URL the proxy serves.
    pub scheme: String,
    /// Lower case, without brackets and without user information.
    pub host: String,
    /// The one written, else the scheme's.
    pub port: u16,
    /// Whether the URL names its port.
    pub port_written: bool,
    /// From the first `/` to the query; `/` when the URL has none.
    pub path: String,
    /// What follows the `?`, up to a fragment. `None` without a `?`.
    pub query: Option<String>,
}

impl Url {
    /// `None` for what is no absolute URL with a host.
    pub fn parse(url: &str) -> Option<Url> {
        let (scheme, rest) = url.split_once("://")?;
        let scheme = scheme.to_ascii_lowercase();
        let rest = rest.split('#').next().unwrap_or_default();
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
        let default = if scheme == "https" { 443 } else { 80 };
        let (host, port) = match authority.strip_prefix('[') {
            Some(v6) => {
                let (host, after) = v6.split_once(']')?;
                if !after.is_empty() && !after.starts_with(':') {
                    return None;
                }
                (host, after.strip_prefix(':'))
            }
            None => match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            },
        };
        let port = match port {
            None | Some("") => None,
            Some(port) => Some(port.parse::<u16>().ok()?),
        };
        let host = host.to_ascii_lowercase();
        if host.is_empty() || host.contains(['/', ' ']) {
            return None;
        }
        let (path, query) = match tail.split_once('?') {
            Some((path, query)) => (path, Some(query.to_string())),
            None => (tail, None),
        };
        Some(Url { scheme, host, port: port.unwrap_or(default), port_written: port.is_some(), path: if path.is_empty() { "/".to_string() } else { path.to_string() }, query })
    }

    /// `host[:port]` as a URL or a `Host` header carries it: brackets around IPv6, the
    /// port only when the URL names one.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port_written { format!("{host}:{}", self.port) } else { host }
    }

    /// The path and query as a request line carries them.
    pub fn path_and_query(&self) -> String {
        match &self.query {
            Some(query) => format!("{}?{query}", self.path),
            None => self.path.clone(),
        }
    }
}

/// Whether `text` is what `pattern` describes: `*` any run of characters, `?` exactly one.
///
/// One pass with one place to come back to: the time is bounded by the two lengths
/// multiplied, whatever the pattern, and nothing is allocated.
pub(crate) fn glob(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0, 0);
    // Where the last `*` stood, and how much of the text it has been given so far.
    let mut star: Option<(usize, usize)> = None;
    // One character of the text: `?` stands for a character, not for a byte of one.
    let step = |ti: usize| ti + text[ti..].chars().next().map_or(1, char::len_utf8);
    while ti < t.len() {
        match p.get(pi) {
            Some(b'*') => {
                star = Some((pi, ti));
                pi += 1;
            }
            Some(b'?') => {
                pi += 1;
                ti = step(ti);
            }
            Some(c) if *c == t[ti] => {
                pi += 1;
                ti += 1;
            }
            // No match here: the last `*` takes one character more, and on from there.
            _ => match star {
                Some((at, taken)) => {
                    let taken = step(taken);
                    star = Some((at, taken));
                    (pi, ti) = (at + 1, taken);
                }
                None => return false,
            },
        }
    }
    p[pi..].iter().all(|b| *b == b'*')
}

/// A [`Match`] made ready: compiled once per rule, asked per request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Matcher {
    scheme: Option<String>,
    /// Lower case.
    host: Option<String>,
    port: Option<u16>,
    path: Option<String>,
    query: Option<String>,
    /// Upper case.
    method: Option<String>,
}

impl Matcher {
    /// Checks a `match` and makes it ready. The error says which field is wrong and how.
    pub fn compile(m: &Match) -> Result<Matcher, String> {
        let part = |text: &Option<String>| text.clone().filter(|text| !text.is_empty());
        // Nothing a URL cannot carry: such a pattern would match nothing and look like a rule.
        let plain = |field: &str, text: &str| match text.chars().find(|c| c.is_control() || c.is_whitespace()) {
            Some(c) => Err(format!("{field} {text:?} holds {c:?}: a pattern is written without spaces and control characters (a URL carries them percent-encoded)")),
            None => Ok(()),
        };
        let scheme = match part(&m.scheme).map(|scheme| scheme.to_ascii_lowercase()) {
            Some(scheme) if scheme == "http" || scheme == "https" => Some(scheme),
            Some(scheme) => return Err(format!("scheme {scheme:?} is not one the proxy reads: say \"http\", \"https\", or null for both")),
            None => None,
        };
        let host = match part(&m.host) {
            Some(host) => {
                plain("host", &host)?;
                let bracketed = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
                if host.contains(['/', '@', '#']) || host.contains("://") {
                    return Err(format!("host {host:?} is more than a host: the scheme goes into \"scheme\", what follows the host into \"path\" and \"query\""));
                }
                // One colon and no brackets is `host:port`; an IPv6 address has more.
                if bracketed.is_none() && host.matches(':').count() == 1 {
                    return Err(format!("host {host:?} has a port in it: the port goes into \"port\""));
                }
                Some(bracketed.unwrap_or(&host).to_ascii_lowercase())
            }
            None => None,
        };
        if m.port == Some(0) {
            return Err("port 0 is no port: say 1 to 65535, or null for any".to_string());
        }
        let path = part(&m.path);
        if let Some(path) = &path {
            plain("path", path)?;
            if !path.starts_with(['/', '*']) {
                return Err(format!("path {path:?} does not begin with /: a path is matched whole, from its first / (begin it with * to match its end)"));
            }
            if path.contains('#') {
                return Err(format!("path {path:?} holds a #: a fragment is never sent, there is nothing to match it against"));
            }
        }
        let query = part(&m.query);
        if let Some(query) = &query {
            plain("query", query)?;
        }
        let method = part(&m.method).map(|method| method.to_ascii_uppercase());
        if let Some(method) = &method
            && !method.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~?".contains(&b))
        {
            return Err(format!("method {method:?} is not a method: one word such as GET or POST (with wildcards, if need be)"));
        }
        Ok(Matcher { scheme, host, port: m.port, path, query, method })
    }

    pub fn matches(&self, method: &str, url: &Url) -> bool {
        self.scheme.as_deref().is_none_or(|scheme| scheme == url.scheme)
            && self.port.is_none_or(|port| port == url.port)
            && self.host.as_deref().is_none_or(|host| glob(host, &url.host))
            && self.path.as_deref().is_none_or(|path| glob(path, &url.path))
            && self.query.as_deref().is_none_or(|query| glob(query, url.query.as_deref().unwrap_or_default()))
            && self.method.as_deref().is_none_or(|wanted| glob(wanted, &method.to_ascii_uppercase()))
    }

    /// Whether the rule names a host (and not every host).
    pub fn has_host(&self) -> bool {
        self.host.as_deref().is_some_and(|host| !host.bytes().all(|b| b == b'*'))
    }

    /// Whether the rule can be judged by host and port alone: it names no path, no query
    /// and no method (or only ones that match everything). Only such a rule can be applied
    /// to a tunnel that is not read.
    pub fn host_only(&self) -> bool {
        let any = |pattern: &Option<String>| pattern.as_deref().is_none_or(|p| p.bytes().all(|b| b == b'*'));
        any(&self.query) && any(&self.method) && self.path.as_deref().is_none_or(|p| p.bytes().all(|b| b == b'*') || p == "/*")
    }

    /// Whether the rule names this host and port, whatever else it asks for. `scheme` is
    /// what the connection is known to carry, when that is known.
    pub fn names_host(&self, host: &str, port: u16, scheme: Option<&str>) -> bool {
        self.port.is_none_or(|wanted| wanted == port)
            && self.host.as_deref().is_none_or(|pattern| glob(pattern, &host.to_ascii_lowercase()))
            && match (&self.scheme, scheme) {
                (Some(wanted), Some(scheme)) => wanted == scheme,
                // A rule for one scheme is not applied where the scheme is not known.
                (Some(_), None) => false,
                (None, _) => true,
            }
    }

    /// The part of the path pattern before its first wildcard: what a map rule replaces.
    /// `/` for a rule without a path pattern.
    pub fn path_prefix(&self) -> &str {
        match self.path.as_deref() {
            Some(path) => &path[..path.find(['*', '?']).unwrap_or(path.len())],
            None => "/",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(scheme: Option<&str>, host: Option<&str>, port: Option<u16>, path: Option<&str>, query: Option<&str>, method: Option<&str>) -> Matcher {
        let text = |t: Option<&str>| t.map(str::to_string);
        Matcher::compile(&Match { scheme: text(scheme), host: text(host), port, path: text(path), query: text(query), method: text(method) }).unwrap()
    }

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap_or_else(|| panic!("{text} did not parse"))
    }

    #[test]
    fn wildcards_match_as_in_charles() {
        // (host, port, path, query), URL, whether it matches.
        #[rustfmt::skip]
        let table: &[((Option<&str>, Option<u16>, Option<&str>, Option<&str>), &str, bool)] = &[
            // A host is itself, whatever its case, and nothing longer.
            ((Some("example.com"), None, None, None), "https://example.com/", true),
            ((Some("Example.COM"), None, None, None), "https://EXAMPLE.com/x", true),
            ((Some("example.com"), None, None, None), "https://www.example.com/", false),
            ((Some("example.com"), None, None, None), "https://example.com.evil.test/", false),
            // `*.host`: the names below it, at any depth, and not the host itself.
            ((Some("*.example.com"), None, None, None), "https://www.example.com/", true),
            ((Some("*.example.com"), None, None, None), "https://a.b.example.com/", true),
            ((Some("*.example.com"), None, None, None), "https://example.com/", false),
            ((Some("*.example.com"), None, None, None), "https://badexample.com/", false),
            ((Some("*.example.com"), None, None, None), "https://www.example.com.evil.test/", false),
            // `*` anywhere, also for nothing; `?` for exactly one character.
            ((Some("*example.com"), None, None, None), "https://example.com/", true),
            ((Some("api*.example.com"), None, None, None), "https://api.example.com/", true),
            ((Some("api*.example.com"), None, None, None), "https://api-eu-1.example.com/", true),
            ((Some("api?.example.com"), None, None, None), "https://api1.example.com/", true),
            ((Some("api?.example.com"), None, None, None), "https://api.example.com/", false),
            ((Some("api?.example.com"), None, None, None), "https://api12.example.com/", false),
            ((Some("*"), None, None, None), "http://anything.test/", true),
            ((Some("192.168.*.*"), None, None, None), "http://192.168.1.20/", true),
            ((Some("::1"), None, None, None), "http://[::1]:8080/", true),
            ((Some("[::1]"), None, None, None), "http://[::1]:8080/", true),
            // A port that is not written is the scheme's.
            ((None, Some(443), None, None), "https://example.com/", true),
            ((None, Some(443), None, None), "https://example.com:443/", true),
            ((None, Some(80), None, None), "http://example.com/", true),
            ((None, Some(80), None, None), "https://example.com/", false),
            ((None, Some(8443), None, None), "https://example.com:8443/", true),
            ((None, Some(8443), None, None), "https://example.com/", false),
            // A URL without a path has the path `/`.
            ((None, None, Some("/"), None), "http://example.com", true),
            ((None, None, Some("/"), None), "http://example.com?x=1", true),
            ((None, None, Some("/"), None), "http://example.com/", true),
            ((None, None, Some("/"), None), "http://example.com/a", false),
            // A path is matched whole, without the query, case and all.
            ((None, None, Some("/api/*"), None), "http://example.com/api/v1/items?id=3", true),
            ((None, None, Some("/api/*"), None), "http://example.com/api/", true),
            ((None, None, Some("/api/*"), None), "http://example.com/api", false),
            ((None, None, Some("/api/*"), None), "http://example.com/API/v1", false),
            ((None, None, Some("/api"), None), "http://example.com/api?x=/api/y", true),
            ((None, None, Some("*.js"), None), "http://example.com/static/app.js?v=3", true),
            ((None, None, Some("*.js"), None), "http://example.com/static/app.json", false),
            ((None, None, Some("/v?/items"), None), "http://example.com/v2/items", true),
            ((None, None, Some("/v?/items"), None), "http://example.com/v10/items", false),
            ((None, None, Some("/a*b*c"), None), "http://example.com/a-b-b-c", true),
            ((None, None, Some("/a*b*c"), None), "http://example.com/a-b-b", false),
            ((None, None, Some("/caf%C3%A9"), None), "http://example.com/caf%C3%A9", true),
            ((None, None, Some("/caf?"), None), "http://example.com/café", true),
            // The query is what follows the `?`; none is the empty one.
            ((None, None, None, Some("*id=*")), "http://example.com/x?a=1&id=7", true),
            ((None, None, None, Some("*id=*")), "http://example.com/x?a=1", false),
            ((None, None, None, Some("*id=*")), "http://example.com/x", false),
            ((None, None, None, Some("*")), "http://example.com/x", true),
            ((None, None, None, Some("a=1")), "http://example.com/x?a=1#frag", true),
            ((None, None, None, Some("a=1")), "http://example.com/x?a=12", false),
            // All that is named must match.
            ((Some("*.example.com"), Some(443), Some("/api/*"), Some("*id=*")), "https://a.example.com/api/x?id=1", true),
            ((Some("*.example.com"), Some(443), Some("/api/*"), Some("*id=*")), "https://a.example.com:8443/api/x?id=1", false),
            ((Some("*.example.com"), Some(443), Some("/api/*"), Some("*id=*")), "https://a.example.com/web/x?id=1", false),
        ];
        for ((host, port, path, query), text, expected) in table {
            let matcher = m(None, *host, *port, *path, *query, None);
            assert_eq!(matcher.matches("GET", &url(text)), *expected, "host {host:?} port {port:?} path {path:?} query {query:?} against {text}");
        }
        // Scheme and method.
        assert!(m(Some("https"), None, None, None, None, None).matches("GET", &url("HTTPS://example.com/")));
        assert!(m(Some("HTTPS"), None, None, None, None, None).matches("GET", &url("https://example.com/")));
        assert!(!m(Some("https"), None, None, None, None, None).matches("GET", &url("http://example.com/")));
        assert!(m(None, None, None, None, None, Some("POST")).matches("POST", &url("http://example.com/")));
        assert!(m(None, None, None, None, None, Some("post")).matches("POST", &url("http://example.com/")));
        assert!(!m(None, None, None, None, None, Some("POST")).matches("GET", &url("http://example.com/")));
        assert!(m(None, None, None, None, None, Some("P*")).matches("PUT", &url("http://example.com/")));
    }

    #[test]
    fn absent_fields_match_anything() {
        let any = Matcher::compile(&Match::default()).unwrap();
        for (method, text) in [("GET", "http://a.test"), ("POST", "https://b.test:8443/x/y?z=1"), ("DELETE", "http://[::1]:9/"), ("PROPFIND", "https://user:pw@c.test/?")] {
            assert!(any.matches(method, &url(text)), "{method} {text}");
        }
        // Null and the empty string are both "not named"; so is what a file leaves out.
        let from_file: Match = serde_json::from_str(r#"{"host":null,"path":"","query":null}"#).unwrap();
        assert_eq!(from_file, Match { path: Some(String::new()), ..Match::default() });
        assert!(Matcher::compile(&from_file).unwrap().matches("GET", &url("https://b.test:8443/x/y?z=1")));
        assert!(any.host_only());
        // One field named, the others free.
        let only_host = m(None, Some("b.test"), None, None, None, None);
        assert!(only_host.matches("PUT", &url("http://b.test:81/anything?at=all")));
        assert!(!only_host.matches("PUT", &url("http://c.test:81/anything?at=all")));
    }

    #[test]
    fn a_match_that_cannot_work_is_refused_with_the_field() {
        let bad = |m: Match| Matcher::compile(&m).unwrap_err();
        let text = |t: &str| Some(t.to_string());
        assert!(bad(Match { scheme: text("ftp"), ..Match::default() }).contains("scheme"));
        let with_port = bad(Match { host: text("example.com:8443"), ..Match::default() });
        assert!(with_port.contains("host") && with_port.contains("port"), "{with_port}");
        assert!(bad(Match { host: text("https://example.com"), ..Match::default() }).contains("host"));
        assert!(bad(Match { host: text("example.com/api"), ..Match::default() }).contains("host"));
        assert!(bad(Match { port: Some(0), ..Match::default() }).contains("port"));
        let path = bad(Match { path: text("api/*"), ..Match::default() });
        assert!(path.contains("path") && path.contains("/"), "{path}");
        assert!(bad(Match { path: text("/a b"), ..Match::default() }).contains("path"));
        assert!(bad(Match { query: text("a=1\r\nx"), ..Match::default() }).contains("query"));
        assert!(bad(Match { method: text("GET POST"), ..Match::default() }).contains("method"));
    }

    #[test]
    fn a_url_is_taken_apart() {
        let u = url("HTTPS://User:pw@Example.COM:8443/a/b?x=1&y=2#frag");
        assert_eq!((u.scheme.as_str(), u.host.as_str(), u.port, u.path.as_str(), u.query.as_deref()), ("https", "example.com", 8443, "/a/b", Some("x=1&y=2")));
        assert_eq!((u.authority().as_str(), u.path_and_query().as_str()), ("example.com:8443", "/a/b?x=1&y=2"));
        let bare = url("http://example.com");
        assert_eq!((bare.port, bare.path.as_str(), bare.query.as_deref(), bare.authority().as_str()), (80, "/", None, "example.com"));
        let v6 = url("http://[::1]/x");
        assert_eq!((v6.host.as_str(), v6.port, v6.authority().as_str()), ("::1", 80, "[::1]"));
        assert_eq!(url("http://a.test?q").path_and_query(), "/?q");
        for bad in ["", "/path", "example.com/x", "http://", "http:///x", "http://:80/"] {
            assert_eq!(Url::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_pattern_on_one_line_becomes_a_match() {
        let text = |t: &str| Some(t.to_string());
        assert_eq!(Match::from_pattern("*.ads.example").unwrap(), Match { host: text("*.ads.example"), ..Match::default() });
        assert_eq!(Match::from_pattern("example.com:8443").unwrap(), Match { host: text("example.com"), port: Some(8443), ..Match::default() });
        assert_eq!(
            Match::from_pattern("https://example.com/api/*?debug=*").unwrap(),
            Match { scheme: text("https"), host: text("example.com"), path: text("/api/*"), query: text("debug=*"), ..Match::default() }
        );
        assert_eq!(Match::from_pattern("http://*:*/track/*").unwrap(), Match { scheme: text("http"), path: text("/track/*"), ..Match::default() });
        assert_eq!(Match::from_pattern("[::1]:9000/x").unwrap(), Match { host: text("[::1]"), port: Some(9000), path: text("/x"), ..Match::default() });
        for bad in ["", "ftp://example.com", "example.com:port", "exa mple.com"] {
            assert!(Match::from_pattern(bad).is_err(), "{bad:?} was taken");
        }
        // And back, for a list a person reads.
        for line in ["*.ads.example", "example.com:8443", "https://example.com/api/*?debug=*", "http://*/track/*"] {
            assert_eq!(Match::from_pattern(line).unwrap().describe(), line);
        }
        assert_eq!(Match { method: text("POST"), ..Match::default() }.describe(), "POST *");
    }

    #[test]
    fn a_rule_for_a_tunnel_is_judged_by_host_and_port() {
        let host = m(None, Some("*.bank.test"), None, None, None, None);
        assert!(host.host_only() && host.names_host("WWW.bank.test", 443, Some("https")) && host.names_host("www.bank.test", 443, None));
        assert!(!host.names_host("bank.test", 443, Some("https")));
        let with_path = m(Some("https"), Some("*.bank.test"), Some(443), Some("/login"), None, None);
        assert!(!with_path.host_only() && with_path.names_host("www.bank.test", 443, Some("https")));
        assert!(!with_path.names_host("www.bank.test", 8443, Some("https")) && !with_path.names_host("www.bank.test", 443, None));
        assert!(m(None, Some("a.test"), None, Some("/*"), Some("*"), Some("*")).host_only());
        assert_eq!((with_path.path_prefix(), host.path_prefix(), m(None, None, None, Some("/static/*.js"), None, None).path_prefix()), ("/login", "/", "/static/"));
    }
}
