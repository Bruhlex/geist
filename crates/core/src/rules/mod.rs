//! The rules: what the proxy changes about the traffic it reads.
//!
//! The rule set is a JSON file ([`file`]), loaded when the proxy starts and replaced whole
//! over the control socket while it runs. Compiled ([`Active`]), it answers two questions
//! per exchange: what to do with this request before it leaves ([`Active::on_request`]),
//! and what to do with this response before it is delivered ([`Active::on_response`]).
//! The HTTP/1 path, the HTTP/2 path and the proxy's own requests (repeat, compose) ask
//! them through the same two functions ([`apply`]), and nowhere else is anything changed.
//!
//! **Which rules there are:** the block list (answer 403, or drop the connection), Map
//! Local and Map Remote ([`map`]), Rewrite ([`rewrite`], and [`body`] for the bodies it
//! changes), No Caching and Block Cookies. A rewrite rule's regular expressions are
//! compiled when the rules are set, under a size limit, never per request. Breakpoints
//! ([`hold`]) hold an exchange at its request, at its response or at both, last of all:
//! what is held is the request as it would leave, the response as it would be delivered.
//! The throttle ([`file::Throttle`], [`crate::throttle`]) changes no request and no response:
//! it slows the bytes of what it matches, and is asked by itself ([`Active::throttle`]).
//! Nor do the `dns` rules ([`file::Dns`]): they change where a name leads, for every path
//! that resolves one ([`crate::spoof`], [`Active::dns`]).
//!
//! **What a rule is matched against** is the request as the client asked for it: its
//! method and its URL ([`Outgoing::asked_url`]), on the request side and on the response
//! side alike, whatever an earlier rule has made of the URL since.
//!
//! **Order.** The first block rule that matches ends the exchange. Otherwise the first Map
//! Local rule that matches answers it, and no other rule touches an exchange a rule
//! answered. Otherwise the first Map Remote rule that matches says where it goes; then
//! every rewrite rule that matches, in the order of the file; then No Caching, then Block
//! Cookies. Within the other lists the first rule that matches is the one applied. A
//! response passes the rewrite rules, No Caching and Block Cookies in the same order.
//!
//! **Never silent.** Every rule that changed something is named in the exchange's record
//! (`"rules": ["block#0"]`), by its id `<list>#<index>`; the two switches are `no_caching`
//! and `block_cookies`.
//!
//! **Only what is read.** A tunnel that is passed through unread has no requests to match.
//! It can be blocked by host ([`Active::on_tunnel`]) and nothing else.

pub(crate) mod apply;
pub mod body;
pub mod file;
pub mod hold;
pub mod map;
pub mod matcher;
pub mod rewrite;

pub use file::{Block, BlockAction, Breakpoint, Dns, MAX_KBPS, MAX_LATENCY_MS, MapLocal, MapRemote, Op, REGEX_SIZE_LIMIT, Rewrite, Rules, Step, Throttle, ThrottlePreset, Toggle, What, Where};
pub use hold::{BREAKPOINT_TIMEOUT, Decision, Edit, Held, HeldHead, Holding, Holds, MAX_HELD, Phase};
pub use matcher::{Match, Matcher, Url};

use crate::http1::Header;

/// A request on its way out: what the rules may change of it, and which of them did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub method: String,
    /// Absolute. Where the request goes.
    pub url: String,
    /// The lines of the head in their order and spelling (an HTTP/2 request's
    /// pseudo-headers among them, first).
    pub headers: Vec<Header>,
    /// The ids of the rules that changed the request, in the order they did.
    pub applied: Vec<String>,
    /// The URL as the client asked for it: what rules are matched against, on both sides
    /// of the exchange. `url` is this until a rule changes it.
    pub asked_url: String,
    /// What the exchange's record must say about what the rules did, beside their ids.
    pub notes: Vec<String>,
    /// The method as the client asked: what rules are matched against, like `asked_url`.
    /// `method` is this until an edit at a breakpoint changes it.
    pub asked_method: String,
}

impl Outgoing {
    pub fn new(method: &str, url: &str, headers: Vec<Header>) -> Outgoing {
        Outgoing { method: method.to_string(), url: url.to_string(), headers, applied: Vec::new(), asked_url: url.to_string(), notes: Vec::new(), asked_method: method.to_string() }
    }
}

/// A response on its way to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incoming {
    pub status: u16,
    pub headers: Vec<Header>,
    /// The ids of the rules that changed the response.
    pub applied: Vec<String>,
    /// What the exchange's record must say about what the rules did, beside their ids.
    pub notes: Vec<String>,
}

impl Incoming {
    pub fn new(status: u16, headers: Vec<Header>) -> Incoming {
        Incoming { status, headers, applied: Vec::new(), notes: Vec::new() }
    }
}

/// An answer the proxy gives itself, in place of a site's.
#[derive(Debug)]
pub struct Canned {
    pub status: u16,
    /// With `content-length`; without anything that belongs to one connection.
    pub headers: Vec<Header>,
    /// The body, when it is not `file`.
    pub body: Vec<u8>,
    /// The body as a file that is open and read as it is delivered (Map Local): as long
    /// as the `content-length` among `headers` says.
    pub file: Option<map::CannedFile>,
    /// What the record says about the answer and the client is not told: the local path
    /// that was served, or why none was.
    pub note: Option<String>,
}

impl Canned {
    /// A short answer in the proxy's own words, as its other answers are.
    pub fn text(status: u16, text: &str) -> Canned {
        let body = format!("geist: {text}\n").into_bytes();
        let headers = vec![Header::new("content-type", b"text/plain; charset=utf-8"), Header::new("content-length", body.len().to_string().as_bytes())];
        Canned { status, headers, body, file: None, note: None }
    }

    /// How long the body is: `body`'s length, or the file's as the head has it.
    pub fn len(&self) -> u64 {
        match &self.file {
            Some(_) => crate::http1::header(&self.headers, "content-length").and_then(|v| std::str::from_utf8(v).ok()).and_then(|v| v.parse().ok()).unwrap_or(0),
            None => self.body.len() as u64,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The next piece of the body, however it is kept; `None` at its end. An error is a
    /// file that could not be read to the length its head was given.
    pub async fn chunk(&mut self) -> std::io::Result<Option<bytes::Bytes>> {
        match &mut self.file {
            Some(file) => file.chunk().await,
            None if self.body.is_empty() => Ok(None),
            None => Ok(Some(bytes::Bytes::from(std::mem::take(&mut self.body)))),
        }
    }
}

/// What becomes of a request.
#[derive(Debug)]
pub enum RequestVerdict {
    /// It goes to the site, as [`Outgoing`] now has it.
    Forward,
    /// The proxy answers it; nothing is sent to the site.
    Answer(Canned),
    /// The client's connection is closed without an answer (HTTP/2: its stream is reset).
    Drop,
    /// It goes to the site, once the breakpoint that holds it lets it
    /// ([`Active::breakpoint`], [`hold`]).
    Hold,
}

/// What becomes of a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseVerdict {
    /// It goes to the client, as [`Incoming`] now has it.
    Deliver,
    /// It goes to the client, once the breakpoint that holds it lets it.
    Hold,
}

/// What becomes of a tunnel that is not read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunnelVerdict {
    /// The block rule that refuses it: the tunnel is not opened.
    pub blocked: Option<String>,
    /// Rules that name this host and cannot be applied to what is not read.
    pub unapplied: Vec<String>,
}

/// One step of a rewrite rule, ready: its regular expression compiled.
#[derive(Debug, Clone)]
pub struct CompiledStep {
    pub step: Step,
    /// `find` compiled, when the step says it is a regular expression.
    pub regex: Option<regex::bytes::Regex>,
}

/// A rewrite rule that is switched on.
#[derive(Debug, Clone)]
pub struct CompiledRewrite {
    /// `rewrite#N`.
    pub id: String,
    pub matcher: Matcher,
    pub steps: Vec<CompiledStep>,
}

/// A block rule that is switched on.
#[derive(Debug, Clone)]
struct CompiledBlock {
    /// `block#N`.
    id: String,
    matcher: Matcher,
    action: BlockAction,
    /// Its pattern on one line, for the answer a person reads.
    pattern: String,
}

/// A breakpoint that is switched on.
#[derive(Debug, Clone)]
pub struct CompiledBreakpoint {
    /// `breakpoints#N`.
    pub id: String,
    pub matcher: Matcher,
    pub request: bool,
    pub response: bool,
}

/// The rule set, checked and compiled: what is asked per exchange. It is never changed;
/// setting rules makes a new one, and an exchange keeps the one it began with.
#[derive(Debug)]
pub struct Active {
    rules: Rules,
    /// Of every list: the rules that are switched on, each with its id.
    block: Vec<CompiledBlock>,
    map_local: Vec<(String, Matcher, MapLocal)>,
    map_remote: Vec<(String, Matcher, MapRemote)>,
    rewrite: Vec<CompiledRewrite>,
    breakpoints: Vec<CompiledBreakpoint>,
    /// `None`: off. An empty list: every request.
    no_caching: Option<Vec<Matcher>>,
    block_cookies: Option<Vec<Matcher>>,
    /// Every rule that is on and names a host, for [`Active::on_tunnel`].
    hosts: Vec<(String, Matcher)>,
    /// The throttle, when it is on.
    throttle: Option<CompiledThrottle>,
    /// The `dns` rules that are on ([`crate::spoof`]).
    dns: Vec<crate::spoof::Spoof>,
}

impl Default for Active {
    fn default() -> Active {
        Active {
            rules: Rules::default(),
            block: Vec::new(),
            map_local: Vec::new(),
            map_remote: Vec::new(),
            rewrite: Vec::new(),
            breakpoints: Vec::new(),
            no_caching: None,
            block_cookies: None,
            hosts: Vec::new(),
            throttle: None,
            dns: Vec::new(),
        }
    }
}

/// The throttle, made ready: how fast each direction may go, the latency of a request, and
/// what it is for ([`crate::throttle`] does the slowing).
#[derive(Debug, Clone)]
pub struct CompiledThrottle {
    /// From the site to the client, in bytes per second; `0.0`: not limited.
    pub down: f64,
    /// From the client to the site, in bytes per second; `0.0`: not limited.
    pub up: f64,
    /// Added once per request, before the first byte of its response.
    pub latency: std::time::Duration,
    /// One bandwidth for every connection to a host together.
    pub per_host: bool,
    /// Empty: every request and tunnel.
    matchers: Vec<Matcher>,
    /// What it is, for the record: `Slow 4G (1440 kbit/s down, 675 kbit/s up, 562.5 ms)`.
    pub said: String,
}

impl CompiledThrottle {
    /// Whether it slows a request for `url` (the client's), by `method`.
    pub fn for_request(&self, method: &str, url: &str) -> bool {
        self.matchers.is_empty() || Url::parse(url).is_some_and(|url| self.matchers.iter().any(|matcher| matcher.matches(method, &url)))
    }

    /// Whether it slows a tunnel to `port` of a host known by `names` that carries `scheme`
    /// (when that is known): as [`Active::on_tunnel`] judges a rule by host and port.
    pub fn for_tunnel(&self, names: &[&str], port: u16, scheme: Option<&str>) -> bool {
        self.matchers.is_empty() || self.matchers.iter().any(|matcher| names.iter().any(|name| matcher.names_host(name, port, scheme)))
    }
}

/// A header name or value a message can carry: no line break, no NUL.
fn one_line(text: &str) -> bool {
    !text.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

/// A header name (RFC 9110's `token`).
fn is_token(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Adds a rule's id to the list of those applied, once.
fn name(applied: &mut Vec<String>, id: &str) {
    if !applied.iter().any(|seen| seen == id) {
        applied.push(id.to_string());
    }
}

fn is_any(name: &str, of: &[&str]) -> bool {
    of.iter().any(|one| name.eq_ignore_ascii_case(one))
}

/// Whether a switch is on for this request: for every one when it names none.
fn switched(switch: &Option<Vec<Matcher>>, method: &str, url: &Url) -> bool {
    switch.as_ref().is_some_and(|matchers| matchers.is_empty() || matchers.iter().any(|matcher| matcher.matches(method, url)))
}

/// Gives the head one line of this name with this value: the first that is there is
/// changed where it stands (its spelling kept) and further ones go; without one, the line
/// is added at the end, spelled `name`.
fn set_header(headers: &mut Vec<Header>, name: &str, value: &[u8]) {
    let mut found = false;
    headers.retain_mut(|h| {
        if !h.name.eq_ignore_ascii_case(name) {
            return true;
        }
        if found {
            return false;
        }
        found = true;
        h.value = value.to_vec();
        true
    });
    if !found {
        headers.push(Header::new(name, value));
    }
}

/// Whether a rewrite step can be set, as setting the rules checks it; the error says what
/// is wrong with it (without the rule's id and the step's number).
pub fn check_step(step: &Step) -> Result<(), String> {
    compile_step(step).map(|_| ())
}

fn compile_step(step: &Step) -> Result<CompiledStep, String> {
    if let Some(name) = step.name.as_deref().filter(|_| step.what == What::Header)
        && !is_token(name)
    {
        return Err(format!("header name {name:?} cannot be sent: a name is letters, digits and - _ . ~ ! # $ % & ' * + ^ ` |"));
    }
    for (field, text) in [("name", &step.name), ("value", &step.value)] {
        if text.as_deref().is_some_and(|text| !one_line(text)) && step.what != What::Body {
            return Err(format!("\"{field}\" holds a line break or a NUL, which no head can carry"));
        }
    }
    rewrite::check_step(step)?;
    if step.op == Op::Replace && step.find.is_none() {
        return Err("\"replace\" needs a \"find\": the text (or, with \"regex\": true, the regular expression) to put \"value\" in place of".to_string());
    }
    let regex = match (&step.find, step.regex) {
        (Some(find), true) => Some(regex::bytes::RegexBuilder::new(find).size_limit(REGEX_SIZE_LIMIT).build().map_err(|e| match e {
            regex::Error::CompiledTooBig(_) => {
                format!("the regular expression {find:?} is too large: compiled it would take more than {REGEX_SIZE_LIMIT} bytes")
            }
            other => format!("{find:?} is not a regular expression: {}", other.to_string().replace('\n', " ").split_whitespace().collect::<Vec<_>>().join(" ")),
        })?),
        (None, true) => return Err("\"regex\" is true and there is no \"find\" for it to be".to_string()),
        _ => None,
    };
    Ok(CompiledStep { step: step.clone(), regex })
}

/// Checks the throttle, switched on or not, and makes it ready when it is on.
fn compile_throttle(throttle: &file::Throttle) -> Result<Option<CompiledThrottle>, String> {
    for (field, kbps) in [("down_kbps", throttle.down_kbps), ("up_kbps", throttle.up_kbps)] {
        if kbps > file::MAX_KBPS {
            return Err(format!("throttle: {field} {kbps} is more than {} (10 Gbit/s), the most a throttle is set to; 0 is not limited", file::MAX_KBPS));
        }
    }
    if throttle.latency_ms > file::MAX_LATENCY_MS {
        return Err(format!("throttle: latency_ms {} is more than {} (a minute), the most a throttle adds to a request", throttle.latency_ms, file::MAX_LATENCY_MS));
    }
    let matchers = throttle.r#match.iter().enumerate().map(|(n, m)| Matcher::compile(m).map_err(|e| format!("throttle: match {n}: {e}"))).collect::<Result<Vec<_>, _>>()?;
    if !throttle.on {
        return Ok(None);
    }
    let speeds = crate::throttle::speeds(throttle);
    Ok(Some(CompiledThrottle {
        down: speeds.down,
        up: speeds.up,
        latency: std::time::Duration::from_secs_f64(speeds.latency_ms / 1000.0),
        per_host: throttle.per_host,
        matchers,
        said: speeds.said(),
    }))
}

/// Checks the `to` of a Map Remote rule: `http[s]://host[:port][/prefix]`.
fn check_target(to: &str) -> Result<(), String> {
    let shape = || format!("\"to\" {to:?} is not a target: say http://host[:port][/prefix] or https://host[:port][/prefix]");
    let (scheme, rest) = to.split_once("://").ok_or_else(shape)?;
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) || to.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(shape());
    }
    if rest.contains(['?', '#']) {
        return Err(format!("\"to\" {to:?} has a query or a fragment: the request keeps its own query, the target is where it goes"));
    }
    if rest.split('/').next().unwrap_or_default().contains('@') {
        return Err(format!("\"to\" {to:?} carries a user name: put credentials into a header with a rewrite rule, not into the target"));
    }
    Url::parse(to).map(|_| ()).ok_or_else(shape)
}

impl Active {
    /// Checks every rule of `rules`, switched on or not, and makes ready those that are
    /// on. The error begins with the id of the rule that is wrong.
    pub fn compile(rules: Rules) -> Result<Active, String> {
        if rules.version != file::VERSION {
            return Err(format!("version {} is not known: this build reads version {}", rules.version, file::VERSION));
        }
        let mut active = Active::default();
        let named = |id: &str, m: &Match| Matcher::compile(m).map_err(|e| format!("{id}: {e}"));
        for (i, rule) in rules.block.iter().enumerate() {
            let id = format!("block#{i}");
            let matcher = named(&id, &rule.r#match)?;
            if rule.on {
                active.hosts.push((id.clone(), matcher.clone()));
                active.block.push(CompiledBlock { id, matcher, action: rule.action, pattern: rule.r#match.describe() });
            }
        }
        for (i, rule) in rules.map_local.iter().enumerate() {
            let id = format!("map_local#{i}");
            let matcher = named(&id, &rule.r#match)?;
            if !rule.path.starts_with('/') {
                return Err(format!("{id}: path {:?} is not absolute: a rule outlives the directory the proxy was started in", rule.path));
            }
            if rule.path.contains('\0') {
                return Err(format!("{id}: path {:?} holds a NUL", rule.path));
            }
            if !(200..=599).contains(&rule.status) {
                return Err(format!("{id}: status {} is not one a final answer can have (200 to 599)", rule.status));
            }
            if let Some(content_type) = &rule.content_type
                && (content_type.is_empty() || !one_line(content_type) || !content_type.is_ascii())
            {
                return Err(format!("{id}: content_type {content_type:?} cannot be a header value"));
            }
            if rule.on {
                active.hosts.push((id.clone(), matcher.clone()));
                active.map_local.push((id, matcher, rule.clone()));
            }
        }
        for (i, rule) in rules.map_remote.iter().enumerate() {
            let id = format!("map_remote#{i}");
            let matcher = named(&id, &rule.r#match)?;
            check_target(&rule.to).map_err(|e| format!("{id}: {e}"))?;
            if rule.on {
                active.hosts.push((id.clone(), matcher.clone()));
                active.map_remote.push((id, matcher, rule.clone()));
            }
        }
        for (i, rule) in rules.rewrite.iter().enumerate() {
            let id = format!("rewrite#{i}");
            let matcher = named(&id, &rule.r#match)?;
            let steps = rule.steps.iter().enumerate().map(|(n, step)| compile_step(step).map_err(|e| format!("{id}: step {n}: {e}"))).collect::<Result<Vec<_>, _>>()?;
            if rule.on {
                active.hosts.push((id.clone(), matcher.clone()));
                active.rewrite.push(CompiledRewrite { id, matcher, steps });
            }
        }
        for (i, rule) in rules.breakpoints.iter().enumerate() {
            let id = format!("breakpoints#{i}");
            let matcher = named(&id, &rule.r#match)?;
            if !rule.request && !rule.response {
                return Err(format!("{id}: neither \"request\" nor \"response\" is true: it would hold nothing"));
            }
            if rule.on {
                active.hosts.push((id.clone(), matcher.clone()));
                active.breakpoints.push(CompiledBreakpoint { id, matcher, request: rule.request, response: rule.response });
            }
        }
        let mut switch = |name: &str, toggle: &Toggle| -> Result<Option<Vec<Matcher>>, String> {
            let matchers = toggle.r#match.iter().enumerate().map(|(n, m)| Matcher::compile(m).map_err(|e| format!("{name}: match {n}: {e}"))).collect::<Result<Vec<_>, _>>()?;
            if toggle.on {
                active.hosts.extend(matchers.iter().map(|m| (name.to_string(), m.clone())));
            }
            Ok(toggle.on.then_some(matchers))
        };
        let no_caching = switch("no_caching", &rules.no_caching)?;
        let block_cookies = switch("block_cookies", &rules.block_cookies)?;
        active.no_caching = no_caching;
        active.block_cookies = block_cookies;
        active.throttle = compile_throttle(&rules.throttle)?;
        for (i, rule) in rules.dns.iter().enumerate() {
            let id = format!("dns#{i}");
            let host = crate::spoof::check_host(&rule.host).map_err(|e| format!("{id}: {e}"))?;
            let to = crate::spoof::check_to(&rule.to).map_err(|e| format!("{id}: {e}"))?;
            if rule.on {
                active.dns.push(crate::spoof::Spoof { id, host, to });
            }
        }
        // Only a rule that names a host says anything about a tunnel to one.
        active.hosts.retain(|(_, matcher)| matcher.has_host());
        active.rules = rules;
        Ok(active)
    }

    /// The rule set as it was set.
    pub fn rules(&self) -> &Rules {
        &self.rules
    }

    /// Whether no rule that changes, answers or holds requests is switched on: nothing is
    /// then asked of the rules about an exchange at all. (The throttle is not such a rule: it
    /// is asked by itself, [`Active::throttle`].)
    pub fn is_empty(&self) -> bool {
        self.rules.changing_requests() == 0
    }

    /// The throttle, when it is on.
    pub fn throttle(&self) -> Option<&CompiledThrottle> {
        self.throttle.as_ref()
    }

    /// The `dns` rules that are on, in the order of the file.
    pub fn dns(&self) -> &[crate::spoof::Spoof] {
        &self.dns
    }

    /// The rewrite rules that are on.
    pub fn rewrite_rules(&self) -> &[CompiledRewrite] {
        &self.rewrite
    }

    /// The breakpoints that are on.
    pub fn breakpoint_rules(&self) -> &[CompiledBreakpoint] {
        &self.breakpoints
    }

    /// The first block rule that is for this request: its id and what it does.
    pub fn blocked(&self, method: &str, url: &str) -> Option<(&str, BlockAction)> {
        let url = Url::parse(url)?;
        self.block.iter().find(|rule| rule.matcher.matches(method, &url)).map(|rule| (rule.id.as_str(), rule.action))
    }

    /// What to do with a request before it leaves. `req` is changed in place; the ids of
    /// the rules that changed it (or answered it) are added to `req.applied`.
    pub fn on_request(&self, req: &mut Outgoing) -> RequestVerdict {
        let Some(asked) = Url::parse(&req.asked_url) else { return RequestVerdict::Forward };
        let method = req.asked_method.clone();
        if let Some(rule) = self.block.iter().find(|rule| rule.matcher.matches(&method, &asked)) {
            name(&mut req.applied, &rule.id);
            return match rule.action {
                BlockAction::Forbidden => RequestVerdict::Answer(Canned::text(403, &format!("blocked by rule {} ({}); the request was not sent to the site", rule.id, rule.pattern))),
                BlockAction::Drop => RequestVerdict::Drop,
            };
        }
        // Map Local: answered from this machine's disk; no site is asked.
        if let Some((id, _, rule)) = self.map_local.iter().find(|(_, matcher, _)| matcher.matches(&method, &asked)) {
            name(&mut req.applied, id);
            return RequestVerdict::Answer(map::local(rule, &asked, map::fixed_prefix(rule.r#match.path.as_deref())));
        }
        // Map Remote: the same request, to another site.
        if let Some((id, _, rule)) = self.map_remote.iter().find(|(_, matcher, _)| matcher.matches(&method, &asked)) {
            let target = map::remote(rule, &asked);
            req.notes.push(format!("{id}: the request was sent to {target}, not to the URL the client asked for"));
            if let Some(note) = map::retarget(req, &target, rule.keep_host) {
                req.notes.push(format!("{id}: {note}"));
            }
            name(&mut req.applied, id);
        }
        // Rewrite: every rule that matches, in the order of the file, each on what the one
        // before left. The body, when a step is for it, is changed once it is there.
        for rule in self.rewrite.iter().filter(|rule| rule.matcher.matches(&method, &asked)) {
            let before = (req.url.clone(), req.headers.clone(), req.notes.len());
            rewrite::request_head(&rule.steps, req);
            for note in &mut req.notes[before.2..] {
                *note = format!("{}: {note}", rule.id);
            }
            if req.url != before.0 || req.headers != before.1 {
                name(&mut req.applied, &rule.id);
            }
        }
        if switched(&self.no_caching, &method, &asked) {
            // What makes a request conditional goes; what asks for a fresh answer is set.
            req.headers.retain(|h| !is_any(&h.name, &["if-modified-since", "if-none-match"]));
            let capitals = req.headers.iter().any(|h| !h.name.starts_with(':') && h.name.bytes().any(|b| b.is_ascii_uppercase()));
            for canonical in ["Cache-Control", "Pragma"] {
                let spelled = if capitals { canonical.to_string() } else { canonical.to_ascii_lowercase() };
                set_header(&mut req.headers, &spelled, b"no-cache");
            }
            name(&mut req.applied, "no_caching");
        }
        if switched(&self.block_cookies, &method, &asked) {
            let before = req.headers.len();
            req.headers.retain(|h| !h.name.eq_ignore_ascii_case("cookie"));
            if req.headers.len() != before {
                name(&mut req.applied, "block_cookies");
            }
        }
        // Last: a breakpoint holds the request as it would leave.
        if self.breakpoints.iter().any(|rule| rule.request && rule.matcher.matches(&method, &asked)) {
            return RequestVerdict::Hold;
        }
        RequestVerdict::Forward
    }

    /// The first breakpoint that holds this request's exchange at `phase`: its id.
    pub fn breakpoint(&self, req: &Outgoing, phase: Phase) -> Option<&str> {
        let asked = Url::parse(&req.asked_url)?;
        self.breakpoints
            .iter()
            .find(|rule| (if phase == Phase::Request { rule.request } else { rule.response }) && rule.matcher.matches(&req.asked_method, &asked))
            .map(|rule| rule.id.as_str())
    }

    /// What to do with a response before it is delivered. `req` is the request as it left.
    pub fn on_response(&self, req: &Outgoing, res: &mut Incoming) -> ResponseVerdict {
        let Some(asked) = Url::parse(&req.asked_url) else { return ResponseVerdict::Deliver };
        for rule in self.rewrite.iter().filter(|rule| rule.matcher.matches(&req.asked_method, &asked)) {
            let before = (res.status, res.headers.clone(), res.notes.len());
            rewrite::response_head(&rule.steps, res);
            for note in &mut res.notes[before.2..] {
                *note = format!("{}: {note}", rule.id);
            }
            if res.status != before.0 || res.headers != before.1 {
                name(&mut res.applied, &rule.id);
            }
        }
        if switched(&self.no_caching, &req.asked_method, &asked) {
            // What a cache could keep the answer by, or ask about it again with, goes.
            res.headers.retain(|h| !is_any(&h.name, &["etag", "last-modified", "expires"]));
            set_header(&mut res.headers, "cache-control", b"no-cache");
            res.headers.push(Header::new("expires", b"0"));
            name(&mut res.applied, "no_caching");
        }
        if switched(&self.block_cookies, &req.asked_method, &asked) {
            let before = res.headers.len();
            res.headers.retain(|h| !is_any(&h.name, &["set-cookie", "set-cookie2"]));
            if res.headers.len() != before {
                name(&mut res.applied, "block_cookies");
            }
        }
        // Last: a breakpoint holds the response as it would be delivered.
        if self.breakpoint(req, Phase::Response).is_some() {
            return ResponseVerdict::Hold;
        }
        ResponseVerdict::Deliver
    }

    /// The rewrite rules that match this request and have a step for the body `where_`.
    pub fn body_rules(&self, where_: Where, req: &Outgoing) -> Vec<&CompiledRewrite> {
        let Some(asked) = Url::parse(&req.asked_url) else { return Vec::new() };
        self.rewrite.iter().filter(|rule| rewrite::has_body_step(&rule.steps, where_) && rule.matcher.matches(&req.asked_method, &asked)).collect()
    }

    /// Whether a rule wants the request body in memory to change it: a rewrite rule that
    /// matches has a step for it. Only then is a body buffered ([`body`]).
    pub fn wants_request_body(&self, req: &Outgoing) -> bool {
        !self.rewrite.is_empty() && !self.body_rules(Where::Request, req).is_empty()
    }

    /// Whether a rule wants the response body in memory to change it.
    pub fn wants_response_body(&self, req: &Outgoing, _res: &Incoming) -> bool {
        !self.rewrite.is_empty() && !self.body_rules(Where::Response, req).is_empty()
    }

    /// A body as the rewrite rules that match change it: every rule's body steps for
    /// `where_`, in order. `body` is the body without any content coding.
    pub fn edit_body(&self, where_: Where, req: &Outgoing, body: Vec<u8>) -> Vec<u8> {
        let mut body = body;
        for rule in self.body_rules(where_, req) {
            if let Some(changed) = rewrite::apply_body(&rule.steps, where_, &body) {
                body = changed;
            }
        }
        body
    }

    /// What to do with a tunnel to `port` of a host known by `names` (the name the tunnel
    /// was asked for and, where it differs, the one in the ClientHello) that is not read.
    /// `scheme` is what it carries, when that is known (`https` for TLS).
    ///
    /// A block rule that asks for nothing but host, port and scheme refuses it. Every
    /// other rule that names the host is reported: it cannot be applied to what is not read.
    pub fn on_tunnel(&self, names: &[&str], port: u16, scheme: Option<&str>) -> TunnelVerdict {
        let named = |matcher: &Matcher| names.iter().any(|name| matcher.names_host(name, port, scheme));
        if let Some(rule) = self.block.iter().find(|rule| rule.matcher.host_only() && named(&rule.matcher)) {
            return TunnelVerdict { blocked: Some(rule.id.clone()), unapplied: Vec::new() };
        }
        let mut unapplied: Vec<String> = Vec::new();
        for (id, _) in self.hosts.iter().filter(|(_, matcher)| named(matcher)) {
            name(&mut unapplied, id);
        }
        TunnelVerdict { blocked: None, unapplied }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn active(rules: serde_json::Value) -> Active {
        Active::compile(Rules::from_json(&rules).unwrap()).unwrap()
    }

    fn headers(pairs: &[(&str, &str)]) -> Vec<Header> {
        pairs.iter().map(|(n, v)| Header::new(n, v.as_bytes())).collect()
    }

    #[test]
    fn no_rule_switched_on_is_empty_and_changes_nothing() {
        assert!(Active::default().is_empty());
        let off = active(json!({"version": 1, "block": [{"on": false, "match": {}}], "no_caching": {"on": false}, "block_cookies": {"on": false, "match": [{"host": "a.test"}]}}));
        assert!(off.is_empty());
        let mut req = Outgoing::new("GET", "http://a.test/", headers(&[("Cookie", "a=b"), ("If-None-Match", "\"x\"")]));
        let before = req.clone();
        assert!(matches!(off.on_request(&mut req), RequestVerdict::Forward));
        assert_eq!(req, before);
        assert!(!active(json!({"version": 1, "block_cookies": {"on": true}})).is_empty());
    }

    #[test]
    fn the_first_block_rule_that_matches_answers() {
        let rules = active(json!({"version": 1, "block": [
            {"on": false, "match": {"host": "ads.test"}, "action": "drop"},
            {"match": {"host": "ads.test", "path": "/pixel*"}, "action": "drop"},
            {"match": {"host": "*.test", "method": "POST"}},
            {"match": {"host": "ads.test"}}],
            "no_caching": {"on": true}}));
        let ask = |method: &str, url: &str| {
            let mut req = Outgoing::new(method, url, headers(&[("Accept", "*/*")]));
            (rules.on_request(&mut req), req)
        };
        let (verdict, req) = ask("GET", "http://ads.test/pixel.gif");
        assert!(matches!(verdict, RequestVerdict::Drop) && req.applied == ["block#1"], "{verdict:?} {:?}", req.applied);
        // A request that is blocked is changed by nothing else.
        assert_eq!(req.headers, headers(&[("Accept", "*/*")]));
        let (verdict, req) = ask("POST", "https://shop.test/buy");
        let RequestVerdict::Answer(canned) = verdict else { panic!("{verdict:?}") };
        assert_eq!((canned.status, req.applied.as_slice()), (403, &["block#2".to_string()][..]));
        let body = String::from_utf8(canned.body.clone()).unwrap();
        assert!(body.starts_with("geist: ") && body.contains("block#2") && body.ends_with('\n'), "{body}");
        assert_eq!(canned.headers, headers(&[("content-type", "text/plain; charset=utf-8"), ("content-length", &canned.body.len().to_string())]));
        assert!(matches!(ask("GET", "http://ads.test/banner"), (RequestVerdict::Answer(_), req) if req.applied == ["block#3"]));
        assert_eq!(rules.blocked("GET", "http://ads.test/banner"), Some(("block#3", BlockAction::Forbidden)));
        // Not blocked: on its way, with what No Caching does to it.
        let (verdict, req) = ask("GET", "https://shop.test/buy");
        assert!(matches!(verdict, RequestVerdict::Forward) && req.applied == ["no_caching"], "{verdict:?} {:?}", req.applied);
        assert_eq!(rules.blocked("GET", "https://shop.test/buy"), None);
    }

    #[test]
    fn no_caching_takes_the_validators_and_says_no_cache_on_both_sides() {
        let rules = active(json!({"version": 1, "no_caching": {"on": true, "match": [{"host": "a.test"}, {"path": "/fresh/*"}]}}));
        // A head spelled in capitals keeps its style; what was there is changed where it stood.
        let mut req = Outgoing::new("GET", "http://a.test/x", headers(&[("Host", "a.test"), ("If-None-Match", "\"v1\""), ("Cache-Control", "max-age=0"), ("if-modified-since", "Sat, 1 Jan 2000 00:00:00 GMT"), ("Accept", "*/*"), ("cache-control", "x")]));
        assert!(matches!(rules.on_request(&mut req), RequestVerdict::Forward));
        assert_eq!(req.headers, headers(&[("Host", "a.test"), ("Cache-Control", "no-cache"), ("Accept", "*/*"), ("Pragma", "no-cache")]));
        assert_eq!(req.applied, ["no_caching"]);
        // A head in lower case (HTTP/2) gets lower-case lines, after the others.
        let mut h2 = Outgoing::new("GET", "https://b.test/fresh/y", headers(&[(":method", "GET"), (":path", "/fresh/y"), ("accept", "*/*")]));
        rules.on_request(&mut h2);
        assert_eq!(h2.headers, headers(&[(":method", "GET"), (":path", "/fresh/y"), ("accept", "*/*"), ("cache-control", "no-cache"), ("pragma", "no-cache")]));

        let mut res = Incoming::new(200, headers(&[("content-type", "text/css"), ("etag", "\"v1\""), ("cache-control", "public, max-age=31536000"), ("last-modified", "x"), ("expires", "y"), ("content-length", "3")]));
        assert_eq!(rules.on_response(&req, &mut res), ResponseVerdict::Deliver);
        assert_eq!(res.headers, headers(&[("content-type", "text/css"), ("cache-control", "no-cache"), ("content-length", "3"), ("expires", "0")]));
        assert_eq!(res.applied, ["no_caching"]);

        // A request it is not for is left alone, on both sides.
        let mut other = Outgoing::new("GET", "http://c.test/x", headers(&[("If-None-Match", "\"v1\"")]));
        let before = other.clone();
        rules.on_request(&mut other);
        assert_eq!(other, before);
        let mut res = Incoming::new(304, headers(&[("etag", "\"v1\"")]));
        rules.on_response(&other, &mut res);
        assert_eq!((res.headers, res.applied.len()), (headers(&[("etag", "\"v1\"")]), 0));
        // It is the URL the client asked for that decides, whatever became of it since.
        let mut moved = Outgoing::new("GET", "http://a.test/x", Vec::new());
        moved.url = "http://elsewhere.test/x".to_string();
        let mut res = Incoming::new(200, headers(&[("etag", "\"v1\"")]));
        rules.on_response(&moved, &mut res);
        assert_eq!(res.applied, ["no_caching"]);
    }

    #[test]
    fn block_cookies_takes_them_in_both_directions_and_is_named_only_when_it_took_one() {
        let rules = active(json!({"version": 1, "block_cookies": {"on": true}}));
        let mut req = Outgoing::new("GET", "http://a.test/x", headers(&[("Host", "a.test"), ("Cookie", "a=1"), ("Accept", "*/*"), ("cookie", "b=2")]));
        rules.on_request(&mut req);
        assert_eq!((req.headers.clone(), req.applied.clone()), (headers(&[("Host", "a.test"), ("Accept", "*/*")]), vec!["block_cookies".to_string()]));
        let mut res = Incoming::new(200, headers(&[("set-cookie", "a=1"), ("content-type", "text/html"), ("set-cookie", "b=2; HttpOnly")]));
        rules.on_response(&req, &mut res);
        assert_eq!((res.headers, res.applied), (headers(&[("content-type", "text/html")]), vec!["block_cookies".to_string()]));
        // Nothing to take: nothing changed, nothing named.
        let mut bare = Outgoing::new("GET", "http://a.test/x", headers(&[("Host", "a.test")]));
        rules.on_request(&mut bare);
        let mut res = Incoming::new(200, headers(&[("content-type", "text/html")]));
        rules.on_response(&bare, &mut res);
        assert!(bare.applied.is_empty() && res.applied.is_empty());
    }

    #[test]
    fn a_tunnel_is_blocked_by_host_alone_and_told_what_could_not_be_applied() {
        let rules = active(json!({"version": 1,
            "block": [{"match": {"host": "*.bank.test", "path": "/login"}}, {"match": {"host": "pinned.test", "port": 443}, "action": "drop"}, {"on": false, "match": {"host": "off.test"}}],
            "map_remote": [{"match": {"host": "www.bank.test"}, "to": "http://127.0.0.1:1"}],
            "rewrite": [{"match": {"path": "/x"}, "steps": []}],
            "no_caching": {"on": true},
            "block_cookies": {"on": true, "match": [{"host": "WWW.bank.test"}]}}));
        assert_eq!(rules.on_tunnel(&["pinned.test"], 443, Some("https")), TunnelVerdict { blocked: Some("block#1".into()), unapplied: Vec::new() });
        assert_eq!(rules.on_tunnel(&["192.0.2.1", "PINNED.test"], 443, None).blocked.as_deref(), Some("block#1"));
        assert_eq!(rules.on_tunnel(&["pinned.test"], 8443, Some("https")), TunnelVerdict::default());
        assert_eq!(rules.on_tunnel(&["off.test"], 443, Some("https")), TunnelVerdict::default());
        // A rule that asks for more than a host cannot be judged, and the others cannot be
        // applied: the record is told which. A rule that names no host says nothing.
        assert_eq!(
            rules.on_tunnel(&["www.bank.test"], 443, Some("https")),
            TunnelVerdict { blocked: None, unapplied: vec!["block#0".into(), "map_remote#0".into(), "block_cookies".into()] }
        );
        assert_eq!(rules.on_tunnel(&["other.test"], 443, Some("https")), TunnelVerdict::default());
    }

    #[test]
    fn a_map_remote_target_is_a_url_with_a_host() {
        for to in ["http://a.test", "https://a.test:8443", "HTTPS://a.test/prefix/", "http://[::1]:3000/x"] {
            check_target(to).unwrap_or_else(|e| panic!("{to}: {e}"));
        }
    }
}
