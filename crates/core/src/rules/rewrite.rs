//! Rewrite: the steps of a rewrite rule, applied to a head or to a body.
//!
//! A step says where it works (`request` or `response`), on what (`header`, `url`, `query`,
//! `body`, `status`) and how (`set`, `add`, `remove`, `replace`). Steps run in the order of
//! the rule, each on what the one before left. What a step does not name is not touched:
//! the other lines of a head keep their order and their spelling.
//!
//! - **header** — `set` gives the head one line of that name: the first that is there is
//!   changed where it stands (its spelling kept) and further ones go; without one, the line
//!   is added at the end. `add` appends a line. `remove` drops every line of the name (with
//!   `find`: those whose value holds it). `replace` puts `value` in place of `find` in the
//!   values of the lines of that name (of every line, when no name is given). An HTTP/2
//!   request's pseudo-headers are not lines a header step can reach: they say what the URL
//!   and the method say, and follow those.
//! - **url** (request) — `set` makes `value` the URL; `replace` puts `value` in place of
//!   `find` in it. The result must be an absolute `http://` or `https://` URL, or the step
//!   is not applied and the record says so. An HTTP/2 request's `:scheme`, `:authority`
//!   and `:path` follow, and so does the `Host` line when the URL names another host.
//! - **query** (request) — the URL's query as `name=value` pairs joined by `&`, as written:
//!   `set` gives it one pair of that name (the first where it stands, further ones go;
//!   without one, at the end), `add` appends one, `remove` drops every pair of the name
//!   (with `find`: those whose value holds it), `replace` works on the values of the pairs
//!   of that name (of every pair, when no name is given). A name or value that is set or
//!   added is escaped where a query could not carry it (a space, `&`, `#`, what is not
//!   ASCII); `%` is left alone, so what is given escaped stays as given.
//! - **status** (response) — `set` makes `value` the status; `replace` works on its three
//!   digits. A result that is no status of a final response (200 to 599) is not applied.
//! - **body** — `set` makes `value` the body, `add` appends it, `replace` puts `value` in
//!   place of `find`, `remove` takes `find` out (all of the body, without one). See
//!   [`super::body`] for when a body is there to be changed.
//!
//! With `"regex": true`, `find` is a regular expression (compiled when the rules are set,
//! never here) and `value` may name its groups: `$1`, `${name}`. It is matched against
//! bytes: a body that is not text is not a reason to fail, and `(?-u)` reaches single
//! bytes. Without it, `find` and `value` are taken literally.

use super::{CompiledStep, Incoming, Op, Outgoing, Url, What, Where, set_header};
use crate::http1::Header;

/// Applies the head steps of `steps` that work `where_`: on a request, `out` (its URL, its
/// query, its header lines); on a response, `inc` (its status, its header lines). What a
/// step could not do is said in the notes of what it works on.
pub fn apply_head(steps: &[CompiledStep], where_: Where, out: &mut Outgoing, inc: Option<&mut Incoming>) {
    match (where_, inc) {
        (Where::Request, _) => request_head(steps, out),
        (Where::Response, Some(inc)) => response_head(steps, inc),
        (Where::Response, None) => {}
    }
}

/// `find` in `input`: whether it is there.
fn found(step: &CompiledStep, input: &[u8]) -> bool {
    match (&step.regex, step.step.find.as_deref()) {
        (Some(regex), _) => regex.is_match(input),
        (None, Some(find)) => position(input, find.as_bytes()).is_some(),
        (None, None) => true,
    }
}

fn position(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// `input` with `with` in place of every `find`; `None` when there is none in it. A
/// regular expression's `with` may name its groups; a literal `find` takes `with` as it is.
fn substitute(step: &CompiledStep, input: &[u8], with: &[u8]) -> Option<Vec<u8>> {
    if let Some(regex) = &step.regex {
        return match regex.replace_all(input, with) {
            std::borrow::Cow::Borrowed(_) => None,
            std::borrow::Cow::Owned(changed) => Some(changed),
        };
    }
    let find = step.step.find.as_deref()?.as_bytes();
    let mut at = position(input, find)?;
    let (mut out, mut rest) = (Vec::with_capacity(input.len()), input);
    loop {
        out.extend_from_slice(&rest[..at]);
        out.extend_from_slice(with);
        rest = &rest[at + find.len()..];
        match position(rest, find) {
            Some(next) => at = next,
            None => break,
        }
    }
    out.extend_from_slice(rest);
    Some(out)
}

/// What `replace` puts in, and what `remove` does: nothing.
fn replacement(step: &CompiledStep) -> &[u8] {
    match step.step.op {
        Op::Remove => b"",
        _ => step.step.value.as_deref().unwrap_or_default().as_bytes(),
    }
}

/// The lines that frame a message: what a header step cannot touch. The proxy writes them
/// for the body a message has; a step that set them would declare a length the body does
/// not have (the client then reads the site's bytes past it as its next response).
pub(crate) fn frames(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("transfer-encoding")
}

/// A header step on the lines of a head. Pseudo-headers, and the lines that frame the
/// message ([`frames`]), are not among the lines it sees.
fn header_step(step: &CompiledStep, headers: &mut Vec<Header>) {
    let name = step.step.name.as_deref();
    let value = step.step.value.as_deref().unwrap_or_default().as_bytes();
    let named = |h: &Header| !h.name.starts_with(':') && !frames(&h.name) && name.is_none_or(|name| h.name.eq_ignore_ascii_case(name));
    match (step.step.op, name) {
        (Op::Set, Some(name)) => set_header(headers, name, value),
        (Op::Add, Some(name)) => headers.push(Header::new(name, value)),
        (Op::Remove, Some(_)) => headers.retain(|h| !(named(h) && found(step, &h.value))),
        (Op::Replace, _) => {
            for h in headers.iter_mut().filter(|h| named(h)) {
                // A value that would break out of its line is not put in.
                if let Some(changed) = substitute(step, &h.value, value).filter(|v| !v.iter().any(|b| matches!(b, b'\r' | b'\n' | 0))) {
                    h.value = changed;
                }
            }
        }
        _ => {}
    }
}

/// A name or value on its way into a query: what a query cannot carry is escaped, `%` is
/// left alone.
fn escape_query(text: &str, out: &mut String) {
    for b in text.bytes() {
        match b {
            b' ' | b'&' | b'#' | b'"' | b'<' | b'>' => out.push_str(&format!("%{b:02X}")),
            b if b <= 0x20 || b >= 0x7f => out.push_str(&format!("%{b:02X}")),
            b => out.push(b as char),
        }
    }
}

/// Percent-escapes undone, for comparing names: `%69d` is `id`.
fn unescape(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(bytes.len()), 0);
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        match (bytes[i], bytes.get(i + 1).copied().and_then(hex), bytes.get(i + 2).copied().and_then(hex)) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                i += 3;
            }
            (b, _, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

/// A query step on a URL: the query as its pairs, as written.
fn query_step(step: &CompiledStep, url: &str) -> Option<String> {
    let (rest, fragment) = match url.split_once('#') {
        Some((rest, fragment)) => (rest, Some(fragment)),
        None => (url, None),
    };
    let (base, query) = match rest.split_once('?') {
        Some((base, query)) => (base, Some(query)),
        None => (rest, None),
    };
    let mut pairs: Vec<String> = query.filter(|q| !q.is_empty()).map(|q| q.split('&').map(str::to_string).collect()).unwrap_or_default();
    let name = step.step.name.as_deref();
    let wanted = name.map(|name| name.as_bytes().to_vec());
    let named = |pair: &str| wanted.as_ref().is_none_or(|name| unescape(pair.split('=').next().unwrap_or_default()) == *name);
    let value_of = |pair: &str| pair.split_once('=').map_or(String::new(), |(_, value)| value.to_string());
    let made = |name: &str, value: &str| {
        let mut pair = String::new();
        escape_query(&name.replace('=', "%3D"), &mut pair);
        pair.push('=');
        escape_query(value, &mut pair);
        pair
    };
    let value = step.step.value.as_deref().unwrap_or_default();
    match (step.step.op, name) {
        (Op::Set, Some(name)) => {
            let mut done = false;
            pairs.retain_mut(|pair| {
                if !named(pair) {
                    return true;
                }
                if done {
                    return false;
                }
                done = true;
                // The name stays as it was written; only the value is new.
                let mut kept = format!("{}=", pair.split('=').next().unwrap_or_default());
                escape_query(value, &mut kept);
                *pair = kept;
                true
            });
            if !done {
                pairs.push(made(name, value));
            }
        }
        (Op::Add, Some(name)) => pairs.push(made(name, value)),
        (Op::Remove, Some(_)) => pairs.retain(|pair| !(named(pair) && found(step, value_of(pair).as_bytes()))),
        (Op::Replace, _) => {
            for pair in pairs.iter_mut().filter(|pair| named(pair)) {
                let Some(changed) = substitute(step, value_of(pair).as_bytes(), value.as_bytes()).and_then(|v| String::from_utf8(v).ok()) else { continue };
                *pair = format!("{}={changed}", pair.split('=').next().unwrap_or_default());
            }
        }
        _ => return None,
    }
    let mut out = base.to_string();
    if !pairs.is_empty() {
        out.push('?');
        out.push_str(&pairs.join("&"));
    }
    if let Some(fragment) = fragment {
        out.push('#');
        out.push_str(fragment);
    }
    Some(out)
}

/// Whether `url` is one a request can go to.
pub(crate) fn is_request_url(url: &str) -> bool {
    let scheme = url.split_once("://").map_or("", |(scheme, _)| scheme);
    (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) && !url.bytes().any(|b| b <= b' ' || b == 0x7f) && Url::parse(url).is_some()
}

/// Makes `url` the request's URL, and has the lines that say what the URL says follow it:
/// an HTTP/2 request's `:scheme` and `:path` where they now differ, `:authority` and the
/// `Host` line when the URL names another host or port than before.
pub(crate) fn retarget(out: &mut Outgoing, url: String) {
    let (Some(before), Some(after)) = (Url::parse(&out.url), Url::parse(&url)) else { return };
    out.url = url;
    let moved = before.host != after.host || before.port != after.port;
    for h in &mut out.headers {
        match h.name.as_str() {
            ":scheme" if before.scheme != after.scheme => h.value = after.scheme.clone().into_bytes(),
            ":path" if before.path_and_query() != after.path_and_query() => h.value = after.path_and_query().into_bytes(),
            ":authority" if moved => h.value = after.authority().into_bytes(),
            name if moved && name.eq_ignore_ascii_case("host") => h.value = after.authority().into_bytes(),
            _ => {}
        }
    }
}

fn describe(step: &CompiledStep) -> String {
    serde_json::to_value(&step.step).map(|v| format!("{} {}", v["what"].as_str().unwrap_or_default(), v["op"].as_str().unwrap_or_default())).unwrap_or_default()
}

/// The request steps of `steps` on a request's head.
pub fn request_head(steps: &[CompiledStep], out: &mut Outgoing) {
    for step in steps.iter().filter(|s| s.step.r#where == Where::Request) {
        let url = match (step.step.what, step.step.op) {
            (What::Header, _) => {
                header_step(step, &mut out.headers);
                continue;
            }
            (What::Url, Op::Set) => step.step.value.clone(),
            (What::Url, Op::Replace) => substitute(step, out.url.as_bytes(), replacement(step)).map(|url| String::from_utf8_lossy(&url).into_owned()),
            (What::Query, _) => query_step(step, &out.url),
            _ => continue,
        };
        match url {
            Some(url) if url == out.url => {}
            Some(url) if is_request_url(&url) => retarget(out, url),
            Some(url) => out.notes.push(format!("a step ({}) was not applied: it would have made the URL {url:?}, which is not an absolute http:// or https:// URL", describe(step))),
            None => {}
        }
    }
}

/// The response steps of `steps` on a response's head.
pub fn response_head(steps: &[CompiledStep], inc: &mut Incoming) {
    for step in steps.iter().filter(|s| s.step.r#where == Where::Response) {
        let status = match (step.step.what, step.step.op) {
            (What::Header, _) => {
                header_step(step, &mut inc.headers);
                continue;
            }
            (What::Status, Op::Set) => step.step.value.clone().map(String::into_bytes),
            (What::Status, Op::Replace) => substitute(step, inc.status.to_string().as_bytes(), replacement(step)),
            _ => continue,
        };
        let Some(status) = status else { continue };
        match std::str::from_utf8(&status).ok().and_then(parse_status) {
            Some(status) => inc.status = status,
            None => inc.notes.push(format!(
                "a step ({}) was not applied: it would have made the status {:?}, which is not one a final response can have (200 to 599)",
                describe(step),
                String::from_utf8_lossy(&status)
            )),
        }
    }
}

/// A status a response that is delivered can have: three digits, 200 to 599.
pub(crate) fn parse_status(text: &str) -> Option<u16> {
    let text = text.trim();
    (text.len() == 3 && text.bytes().all(|b| b.is_ascii_digit())).then(|| text.parse::<u16>().ok()).flatten().filter(|status| (200..=599).contains(status))
}

/// Whether `steps` has a step for the body `where_`.
pub fn has_body_step(steps: &[CompiledStep], where_: Where) -> bool {
    steps.iter().any(|s| s.step.r#where == where_ && s.step.what == What::Body)
}

/// Applies the body steps of `steps` that work `where_` to `body` (as it is without any
/// content coding). `None`: they left it as it was.
pub fn apply_body(steps: &[CompiledStep], where_: Where, body: &[u8]) -> Option<Vec<u8>> {
    let mut changed: Option<Vec<u8>> = None;
    for step in steps.iter().filter(|s| s.step.r#where == where_ && s.step.what == What::Body) {
        let now = changed.as_deref().unwrap_or(body);
        let value = step.step.value.as_deref().unwrap_or_default().as_bytes();
        let next = match step.step.op {
            Op::Set => Some(value.to_vec()),
            Op::Add => Some([now, value].concat()),
            Op::Remove if step.step.find.is_none() => Some(Vec::new()),
            Op::Remove | Op::Replace => substitute(step, now, replacement(step)),
        };
        if let Some(next) = next {
            changed = Some(next);
        }
    }
    changed.filter(|changed| changed != body)
}

/// Whether a step says something that can be done, checked when the rules are set.
pub(crate) fn check_step(step: &super::Step) -> Result<(), String> {
    let (what, op, side) = (step.what, step.op, step.r#where);
    let named = |what: &str| format!("\"{what}\" with \"{}\"", serde_json::to_value(op).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default());
    match (what, side) {
        (What::Url | What::Query, Where::Response) => return Err("a response has no URL: \"url\" and \"query\" steps are for \"where\": \"request\"".to_string()),
        (What::Status, Where::Request) => return Err("a request has no status: a \"status\" step is for \"where\": \"response\"".to_string()),
        _ => {}
    }
    let need = |field: &str, there: bool, what: &str| if there { Ok(()) } else { Err(format!("{} needs a \"{field}\"", named(what))) };
    if let (What::Header, Some(name)) = (what, step.name.as_deref())
        && frames(name)
    {
        return Err(format!(
            "the header {} frames the message, and the proxy sets it for the body the message has: a header step cannot set, add, \
             remove or change it (a body step changes the body, and the framing follows)",
            name.to_ascii_lowercase()
        ));
    }
    match (what, op) {
        (What::Header, Op::Set | Op::Add) => {
            need("name", step.name.is_some(), "header")?;
            need("value", step.value.is_some(), "header")?;
        }
        (What::Header, Op::Remove) => need("name", step.name.is_some(), "header")?,
        (What::Query, Op::Set | Op::Add) => {
            need("name", step.name.as_deref().is_some_and(|name| !name.is_empty()), "query")?;
            need("value", step.value.is_some(), "query")?;
        }
        (What::Query, Op::Remove) => need("name", step.name.is_some(), "query")?,
        (What::Url, Op::Set) => {
            need("value", step.value.is_some(), "url")?;
            let url = step.value.as_deref().unwrap_or_default();
            if !is_request_url(url) {
                return Err(format!("\"value\" {url:?} is not a URL a request can go to: say http://host[:port]/path or https://host[:port]/path"));
            }
        }
        (What::Url | What::Status, Op::Add | Op::Remove) => {
            return Err(format!("{} says nothing: a URL and a status can be \"set\" or have a part of them \"replace\"d", named(if what == What::Url { "url" } else { "status" })));
        }
        (What::Status, Op::Set) => {
            let value = step.value.as_deref().unwrap_or_default();
            if parse_status(value).is_none() {
                return Err(format!("\"value\" {value:?} is not a status a final response can have: three digits, 200 to 599"));
            }
        }
        (What::Body, Op::Set | Op::Add) => need("value", step.value.is_some(), "body")?,
        _ => {}
    }
    if step.find.as_deref() == Some("") {
        return Err("\"find\" is empty: there is nothing to look for".to_string());
    }
    Ok(())
}

/// Whether a step takes one of its three texts (`name`, `find`, `value`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Takes {
    /// It is not looked at.
    No,
    /// It may be given; left out, the step still says something.
    May,
    /// Setting the rules refuses the step without it.
    Must,
}

/// What a step of one kind is made of: for whoever builds steps (an editor) and must not
/// offer what setting the rules would refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepShape {
    pub name: Takes,
    pub find: Takes,
    pub value: Takes,
}

impl StepShape {
    /// Whether `find` can be a regular expression: wherever there is a `find`.
    pub fn regex(&self) -> bool {
        self.find != Takes::No
    }
}

/// The shape of a step that works `where_` on `what` by `op`; `None` when no such step can
/// be set (a status of a request, a URL that is "added").
///
/// Which texts a step looks at is said here, beside the code that looks at them; whether
/// one of them must be there, and whether the step can be set at all, is asked of the same
/// check that setting the rules runs ([`super::check_step`]), not said a second time.
pub fn step_shape(where_: Where, what: What, op: Op) -> Option<StepShape> {
    // (name, find, value): looked at or not.
    let (name, find, value) = match (what, op) {
        (What::Header | What::Query, Op::Set | Op::Add) => (true, false, true),
        (What::Header | What::Query, Op::Remove) => (true, true, false),
        (What::Header | What::Query, Op::Replace) => (true, true, true),
        (What::Url | What::Status | What::Body, Op::Set) | (What::Body, Op::Add) => (false, false, true),
        (What::Url | What::Status, Op::Add | Op::Remove) => (false, false, false),
        (What::Body, Op::Remove) => (false, true, false),
        (What::Url | What::Status | What::Body, Op::Replace) => (false, true, true),
    };
    // A text of each kind that is fine wherever one is looked at.
    let sample = |used: bool, text: &str| used.then(|| text.to_string());
    let whole = super::Step {
        r#where: where_,
        what,
        op,
        name: sample(name, "x"),
        find: sample(find, "x"),
        regex: false,
        value: sample(value, match what {
            What::Url if op == Op::Set => "http://a.test/",
            What::Status if op == Op::Set => "200",
            _ => "x",
        }),
    };
    super::check_step(&whole).ok()?;
    let takes = |used: bool, without: super::Step| match (used, super::check_step(&without)) {
        (false, _) => Takes::No,
        (true, Ok(())) => Takes::May,
        (true, Err(_)) => Takes::Must,
    };
    Some(StepShape {
        name: takes(name, super::Step { name: None, ..whole.clone() }),
        find: takes(find, super::Step { find: None, ..whole.clone() }),
        value: takes(value, super::Step { value: None, ..whole.clone() }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Active, Rules};
    use serde_json::{Value, json};

    /// The steps of a rule file's one rewrite rule, compiled as setting them compiles them.
    fn steps(steps: Value) -> Vec<CompiledStep> {
        let rules = Rules::from_json(&json!({"version": 1, "rewrite": [{"match": {}, "steps": steps}]})).unwrap();
        Active::compile(rules).unwrap_or_else(|e| panic!("{e}")).rewrite_rules()[0].steps.clone()
    }

    fn headers(pairs: &[(&str, &str)]) -> Vec<Header> {
        pairs.iter().map(|(n, v)| Header::new(n, v.as_bytes())).collect()
    }

    const URL: &str = "https://shop.test/api/items?id=7&sort=asc&id=9";

    fn request() -> Outgoing {
        Outgoing::new("GET", URL, headers(&[("Host", "shop.test"), ("Accept", "*/*"), ("X-Trace", "abc"), ("Cookie", "a=1; b=2"), ("x-trace", "def")]))
    }

    fn response() -> Incoming {
        Incoming::new(200, headers(&[("content-type", "text/html"), ("set-cookie", "a=1"), ("server", "nginx/1.25"), ("set-cookie", "b=2")]))
    }

    #[test]
    fn a_step_shape_says_what_setting_the_step_would_check() {
        use crate::rules::Step;
        let (wheres, whats, ops) = ([Where::Request, Where::Response], [What::Header, What::Url, What::Query, What::Body, What::Status], [Op::Set, Op::Add, Op::Remove, Op::Replace]);
        let mut possible = 0;
        for where_ in wheres {
            for what in whats {
                for op in ops {
                    let filled = |name: bool, find: bool, value: bool| Step {
                        r#where: where_,
                        what,
                        op,
                        name: name.then(|| "X-A".to_string()),
                        find: find.then(|| "a".to_string()),
                        regex: false,
                        value: value.then(|| if what == What::Status { "404" } else if what == What::Url { "https://b.test/x" } else { "v" }.to_string()),
                    };
                    let Some(shape) = step_shape(where_, what, op) else {
                        // Nothing an editor could fill in makes such a step pass.
                        for bits in 0..8 {
                            assert!(crate::rules::check_step(&filled(bits & 1 != 0, bits & 2 != 0, bits & 4 != 0)).is_err(), "{where_:?} {what:?} {op:?} has no shape and can be set");
                        }
                        continue;
                    };
                    possible += 1;
                    // What must be there and what may be: the step passes with them...
                    let with = |takes: Takes, optional: bool| takes == Takes::Must || (takes == Takes::May && optional);
                    for optional in [false, true] {
                        let step = filled(with(shape.name, optional), with(shape.find, optional), with(shape.value, optional));
                        assert_eq!(crate::rules::check_step(&step), Ok(()), "{step:?}");
                    }
                    // ...and is refused without any one that must be.
                    for (takes, without) in [(shape.name, filled(false, true, true)), (shape.find, filled(true, false, true)), (shape.value, filled(true, true, false))] {
                        if takes == Takes::Must {
                            assert!(crate::rules::check_step(&without).is_err(), "{without:?}");
                        }
                    }
                }
            }
        }
        // header 4 + body 4 on either side, url 2 + query 4 on a request, status 2 on a response.
        assert_eq!(possible, 2 * 8 + 6 + 2);
        assert_eq!(step_shape(Where::Request, What::Status, Op::Set), None);
        assert_eq!(step_shape(Where::Response, What::Url, Op::Set), None);
        assert_eq!(step_shape(Where::Request, What::Url, Op::Add), None);
        assert_eq!(step_shape(Where::Request, What::Header, Op::Set), Some(StepShape { name: Takes::Must, find: Takes::No, value: Takes::Must }));
        assert_eq!(step_shape(Where::Request, What::Header, Op::Remove), Some(StepShape { name: Takes::Must, find: Takes::May, value: Takes::No }));
        assert_eq!(step_shape(Where::Response, What::Body, Op::Replace), Some(StepShape { name: Takes::No, find: Takes::Must, value: Takes::May }));
        assert_eq!(step_shape(Where::Request, What::Header, Op::Replace), Some(StepShape { name: Takes::May, find: Takes::Must, value: Takes::May }));
        assert!(step_shape(Where::Response, What::Body, Op::Replace).unwrap().regex() && !step_shape(Where::Request, What::Url, Op::Set).unwrap().regex());
    }

    #[test]
    fn rewrite_steps_do_what_their_names_say() {
        let base = [("Host", "shop.test"), ("Accept", "*/*"), ("X-Trace", "abc"), ("Cookie", "a=1; b=2"), ("x-trace", "def")];
        // Request heads: the step, the URL afterwards, the header lines afterwards.
        let on_request: Vec<(Value, &str, Vec<(&str, &str)>)> = vec![
            // header
            (json!({"where": "request", "what": "header", "op": "set", "name": "x-trace", "value": "z"}), URL, vec![("Host", "shop.test"), ("Accept", "*/*"), ("X-Trace", "z"), ("Cookie", "a=1; b=2")]),
            (json!({"where": "request", "what": "header", "op": "set", "name": "X-New", "value": "1"}), URL, [&base[..], &[("X-New", "1")]].concat()),
            (json!({"where": "request", "what": "header", "op": "add", "name": "Accept", "value": "text/html"}), URL, [&base[..], &[("Accept", "text/html")]].concat()),
            (json!({"where": "request", "what": "header", "op": "remove", "name": "X-TRACE"}), URL, vec![("Host", "shop.test"), ("Accept", "*/*"), ("Cookie", "a=1; b=2")]),
            (json!({"where": "request", "what": "header", "op": "remove", "name": "x-trace", "find": "de"}), URL, base[..4].to_vec()),
            (json!({"where": "request", "what": "header", "op": "replace", "name": "cookie", "find": "a=1", "value": "a=one"}), URL, vec![("Host", "shop.test"), ("Accept", "*/*"), ("X-Trace", "abc"), ("Cookie", "a=one; b=2"), ("x-trace", "def")]),
            (json!({"where": "request", "what": "header", "op": "replace", "find": "abc", "value": "ABC"}), URL, vec![("Host", "shop.test"), ("Accept", "*/*"), ("X-Trace", "ABC"), ("Cookie", "a=1; b=2"), ("x-trace", "def")]),
            // A step for the response leaves a request alone.
            (json!({"where": "response", "what": "header", "op": "set", "name": "Accept", "value": "no"}), URL, base.to_vec()),
            // url: the Host line follows a URL that names another host, and only then.
            (json!({"where": "request", "what": "url", "op": "set", "value": "http://other.test:8080/x?y=1"}), "http://other.test:8080/x?y=1", vec![("Host", "other.test:8080"), ("Accept", "*/*"), ("X-Trace", "abc"), ("Cookie", "a=1; b=2"), ("x-trace", "def")]),
            (json!({"where": "request", "what": "url", "op": "replace", "find": "/api/", "value": "/v2/"}), "https://shop.test/v2/items?id=7&sort=asc&id=9", base.to_vec()),
            // What would be no URL is not applied.
            (json!({"where": "request", "what": "url", "op": "replace", "find": "https://", "value": "gopher:"}), URL, base.to_vec()),
            // query
            (json!({"where": "request", "what": "query", "op": "set", "name": "id", "value": "1"}), "https://shop.test/api/items?id=1&sort=asc", base.to_vec()),
            (json!({"where": "request", "what": "query", "op": "set", "name": "page", "value": "2"}), "https://shop.test/api/items?id=7&sort=asc&id=9&page=2", base.to_vec()),
            (json!({"where": "request", "what": "query", "op": "add", "name": "id", "value": "a b&c"}), "https://shop.test/api/items?id=7&sort=asc&id=9&id=a%20b%26c", base.to_vec()),
            (json!({"where": "request", "what": "query", "op": "remove", "name": "id"}), "https://shop.test/api/items?sort=asc", base.to_vec()),
            (json!({"where": "request", "what": "query", "op": "remove", "name": "id", "find": "9"}), "https://shop.test/api/items?id=7&sort=asc", base.to_vec()),
            (json!({"where": "request", "what": "query", "op": "replace", "name": "sort", "find": "asc", "value": "desc"}), "https://shop.test/api/items?id=7&sort=desc&id=9", base.to_vec()),
            (json!({"where": "request", "what": "query", "op": "replace", "find": "7", "value": "70"}), "https://shop.test/api/items?id=70&sort=asc&id=9", base.to_vec()),
        ];
        for (step, url, lines) in on_request {
            let mut req = request();
            apply_head(&steps(json!([step])), Where::Request, &mut req, None);
            assert_eq!((req.url.as_str(), &req.headers), (url, &headers(&lines)), "{step}");
            assert_eq!((req.method.as_str(), req.asked_url.as_str()), ("GET", URL), "{step}");
        }
        // A query that loses its last pair loses its `?`; one that had none gets one.
        let mut req = Outgoing::new("GET", "http://a.test/p?x=1", Vec::new());
        apply_head(&steps(json!([{"where": "request", "what": "query", "op": "remove", "name": "x"}])), Where::Request, &mut req, None);
        assert_eq!(req.url, "http://a.test/p");
        apply_head(&steps(json!([{"where": "request", "what": "query", "op": "add", "name": "k", "value": "v"}])), Where::Request, &mut req, None);
        assert_eq!(req.url, "http://a.test/p?k=v");

        // Response heads: the step, the status afterwards, the header lines afterwards.
        let base = [("content-type", "text/html"), ("set-cookie", "a=1"), ("server", "nginx/1.25"), ("set-cookie", "b=2")];
        let on_response: Vec<(Value, u16, Vec<(&str, &str)>)> = vec![
            (json!({"where": "response", "what": "status", "op": "set", "value": "404"}), 404, base.to_vec()),
            (json!({"where": "response", "what": "status", "op": "replace", "find": "200", "value": "503"}), 503, base.to_vec()),
            (json!({"where": "response", "what": "status", "op": "replace", "find": "404", "value": "200"}), 200, base.to_vec()),
            // No status: not applied.
            (json!({"where": "response", "what": "status", "op": "replace", "find": "2", "value": "9"}), 200, base.to_vec()),
            (json!({"where": "response", "what": "header", "op": "set", "name": "Set-Cookie", "value": "c=3"}), 200, vec![("content-type", "text/html"), ("set-cookie", "c=3"), ("server", "nginx/1.25")]),
            (json!({"where": "response", "what": "header", "op": "add", "name": "access-control-allow-origin", "value": "*"}), 200, [&base[..], &[("access-control-allow-origin", "*")]].concat()),
            (json!({"where": "response", "what": "header", "op": "remove", "name": "server"}), 200, vec![("content-type", "text/html"), ("set-cookie", "a=1"), ("set-cookie", "b=2")]),
            (json!({"where": "response", "what": "header", "op": "replace", "name": "content-type", "find": "html", "value": "plain"}), 200, vec![("content-type", "text/plain"), ("set-cookie", "a=1"), ("server", "nginx/1.25"), ("set-cookie", "b=2")]),
            (json!({"where": "request", "what": "header", "op": "remove", "name": "server"}), 200, base.to_vec()),
        ];
        for (step, status, lines) in on_response {
            let (mut req, mut res) = (request(), response());
            apply_head(&steps(json!([step])), Where::Response, &mut req, Some(&mut res));
            assert_eq!((res.status, &res.headers), (status, &headers(&lines)), "{step}");
            assert_eq!(req, request(), "a response step changed the request: {step}");
        }

        // Bodies: the step, the body afterwards (`None`: left as it was).
        let on_body: Vec<(Value, Option<&[u8]>)> = vec![
            (json!({"where": "response", "what": "body", "op": "set", "value": "new"}), Some(b"new")),
            (json!({"where": "response", "what": "body", "op": "add", "value": "\n<!-- seen -->"}), Some(b"a cat, a cat\n<!-- seen -->")),
            (json!({"where": "response", "what": "body", "op": "replace", "find": "cat", "value": "dog"}), Some(b"a dog, a dog")),
            (json!({"where": "response", "what": "body", "op": "remove", "find": "a "}), Some(b"cat, cat")),
            (json!({"where": "response", "what": "body", "op": "remove"}), Some(b"")),
            (json!({"where": "response", "what": "body", "op": "replace", "find": "bird", "value": "dog"}), None),
            (json!({"where": "request", "what": "body", "op": "set", "value": "new"}), None),
            (json!({"where": "response", "what": "header", "op": "set", "name": "x", "value": "new"}), None),
        ];
        for (step, body) in on_body {
            assert_eq!(apply_body(&steps(json!([step])), Where::Response, b"a cat, a cat").as_deref(), body, "{step}");
        }
        assert_eq!(apply_body(&steps(json!([{"where": "request", "what": "body", "op": "replace", "find": "cat", "value": "dog"}])), Where::Request, b"cat").as_deref(), Some(&b"dog"[..]));
    }

    #[test]
    fn an_http2_requests_pseudo_headers_follow_its_url() {
        let h2 = [(":method", "GET"), (":authority", "Shop.test"), (":scheme", "https"), (":path", "/api/items?id=7"), ("accept", "*/*")];
        let mut req = Outgoing::new("GET", "https://Shop.test/api/items?id=7", headers(&h2));
        apply_head(&steps(json!([{"where": "request", "what": "query", "op": "set", "name": "id", "value": "8"}])), Where::Request, &mut req, None);
        // The authority is not the step's to touch: it stays as the client spelled it.
        assert_eq!(req.headers, headers(&[(":method", "GET"), (":authority", "Shop.test"), (":scheme", "https"), (":path", "/api/items?id=8"), ("accept", "*/*")]));
        apply_head(&steps(json!([{"where": "request", "what": "url", "op": "set", "value": "http://other.test:81/x"}])), Where::Request, &mut req, None);
        assert_eq!(req.headers, headers(&[(":method", "GET"), (":authority", "other.test:81"), (":scheme", "http"), (":path", "/x"), ("accept", "*/*")]));
        // A header step does not reach them, by any name.
        apply_head(&steps(json!([{"where": "request", "what": "header", "op": "replace", "find": "other", "value": "evil"}, {"where": "request", "what": "header", "op": "replace", "find": "*/*", "value": "text/html"}])), Where::Request, &mut req, None);
        assert_eq!(req.headers, headers(&[(":method", "GET"), (":authority", "other.test:81"), (":scheme", "http"), (":path", "/x"), ("accept", "text/html")]));
    }

    #[test]
    fn steps_run_in_order() {
        // Each step works on what the one before left.
        let mut req = request();
        let in_order = steps(json!([
            {"where": "request", "what": "header", "op": "set", "name": "X-Trace", "value": "one"},
            {"where": "request", "what": "header", "op": "replace", "name": "X-Trace", "find": "one", "value": "two"},
            {"where": "request", "what": "header", "op": "add", "name": "X-Trace", "value": "three"},
            {"where": "request", "what": "query", "op": "remove", "name": "id"},
            {"where": "request", "what": "query", "op": "add", "name": "id", "value": "1"},
            {"where": "request", "what": "url", "op": "replace", "find": "id=1", "value": "id=2"},
        ]));
        apply_head(&in_order, Where::Request, &mut req, None);
        assert_eq!(req.headers, headers(&[("Host", "shop.test"), ("Accept", "*/*"), ("X-Trace", "two"), ("Cookie", "a=1; b=2"), ("X-Trace", "three")]));
        assert_eq!(req.url, "https://shop.test/api/items?sort=asc&id=2");
        // The other way round the result is another.
        let mut req = request();
        let reversed: Vec<CompiledStep> = in_order.iter().rev().cloned().collect();
        apply_head(&reversed, Where::Request, &mut req, None);
        assert_eq!(req.headers, headers(&[("Host", "shop.test"), ("Accept", "*/*"), ("X-Trace", "one"), ("Cookie", "a=1; b=2")]));
        assert_eq!(req.url, "https://shop.test/api/items?sort=asc");

        let body = steps(json!([
            {"where": "response", "what": "body", "op": "replace", "find": "cat", "value": "dog"},
            {"where": "response", "what": "body", "op": "replace", "find": "dog", "value": "bird"},
            {"where": "response", "what": "body", "op": "add", "value": " dog"},
        ]));
        assert_eq!(apply_body(&body, Where::Response, b"cat").as_deref(), Some(&b"bird dog"[..]));
    }

    #[test]
    fn regex_replace_supports_groups() {
        let mut req = request();
        apply_head(
            &steps(json!([
                {"where": "request", "what": "url", "op": "replace", "find": "/api/(\\w+)\\?id=(\\d+)", "regex": true, "value": "/v2/$1/$2?"},
                {"where": "request", "what": "header", "op": "replace", "name": "Cookie", "find": "(?P<k>\\w)=(\\d)", "regex": true, "value": "${k}=<$2>"},
                {"where": "request", "what": "header", "op": "remove", "name": "x-trace", "find": "^d.f$", "regex": true},
            ])),
            Where::Request,
            &mut req,
            None,
        );
        assert_eq!(req.url, "https://shop.test/v2/items/7?&sort=asc&id=9");
        assert_eq!(req.headers, headers(&[("Host", "shop.test"), ("Accept", "*/*"), ("X-Trace", "abc"), ("Cookie", "a=<1>; b=<2>")]));

        let swap = steps(json!([{"where": "response", "what": "body", "op": "replace", "find": "\"(\\w+)\": (\\d+)", "regex": true, "value": "\"$1\": \"n$2\""}]));
        assert_eq!(apply_body(&swap, Where::Response, br#"{"a": 1, "b": 22}"#).as_deref(), Some(&br#"{"a": "n1", "b": "n22"}"#[..]));
        // Without "regex" the same texts are taken as they stand, `$1` too.
        let literal = steps(json!([{"where": "response", "what": "body", "op": "replace", "find": "a.c", "value": "$1"}]));
        assert_eq!(apply_body(&literal, Where::Response, b"abc a.c").as_deref(), Some(&b"abc $1"[..]));
        // A body that is not text is matched as bytes, and nothing panics.
        let bytes = steps(json!([{"where": "response", "what": "body", "op": "replace", "find": "(?-u)\\xff(.)", "regex": true, "value": "<$1>"}]));
        assert_eq!(apply_body(&bytes, Where::Response, b"\xff\x00\xfe\xffA").as_deref(), Some(&b"<\x00>\xfe<A>"[..]));
        let text = steps(json!([{"where": "response", "what": "body", "op": "replace", "find": "é+", "regex": true, "value": "e"}]));
        assert_eq!(apply_body(&text, Where::Response, b"\xff caf\xc3\xa9\xc3\xa9 \x80").as_deref(), Some(&b"\xff cafe \x80"[..]));
        // A status by its digits.
        let mut res = response();
        apply_head(&steps(json!([{"where": "response", "what": "status", "op": "replace", "find": "^2(\\d\\d)$", "regex": true, "value": "5$1"}])), Where::Response, &mut request(), Some(&mut res));
        assert_eq!(res.status, 500);
    }

    #[test]
    fn a_step_that_says_nothing_sensible_is_refused_when_the_rules_are_set() {
        let refused = |step: Value| {
            let rules = Rules::from_json(&json!({"version": 1, "rewrite": [{"on": false, "match": {}, "steps": [{"where": "request", "what": "header", "op": "add", "name": "ok", "value": "1"}, step.clone()]}]})).unwrap();
            let error = Active::compile(rules).expect_err(&format!("{step} was taken"));
            assert!(error.starts_with("rewrite#0: step 1: "), "{step}: {error}");
            error
        };
        refused(json!({"where": "request", "what": "url", "op": "add", "value": "x"}));
        refused(json!({"where": "request", "what": "url", "op": "remove", "find": "x"}));
        refused(json!({"where": "response", "what": "url", "op": "set", "value": "http://a.test/"}));
        refused(json!({"where": "response", "what": "query", "op": "remove", "name": "x"}));
        refused(json!({"where": "request", "what": "status", "op": "set", "value": "200"}));
        refused(json!({"where": "response", "what": "status", "op": "add", "value": "200"}));
        refused(json!({"where": "response", "what": "status", "op": "set", "value": "okay"}));
        refused(json!({"where": "response", "what": "status", "op": "set", "value": "99"}));
        refused(json!({"where": "request", "what": "header", "op": "set", "value": "no name"}));
        refused(json!({"where": "request", "what": "header", "op": "set", "name": "no-value"}));
        refused(json!({"where": "request", "what": "header", "op": "remove", "find": "no name"}));
        refused(json!({"where": "request", "what": "query", "op": "add", "name": "no-value"}));
        refused(json!({"where": "request", "what": "body", "op": "set"}));
        refused(json!({"where": "request", "what": "body", "op": "replace", "find": "", "value": "x"}));
        refused(json!({"where": "request", "what": "url", "op": "set", "value": "not a url"}));
    }
}
