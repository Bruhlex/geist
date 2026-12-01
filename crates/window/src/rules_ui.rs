//! The rules, as the window shows and changes them: the bar under the list, the panel of
//! one list of rules, and the editor of one rule.
//!
//! The rules are the proxy's. The window keeps what the proxy last said they are
//! ([`RulesUi::known`]) and nothing else: it never changes that copy itself. Every change
//! is asked of the proxy on a worker, as one `rules set` of the whole rule set — read with
//! `rules get` in the same moment, changed in the one place ([`apply`]), set, and read
//! again — and what the window then shows is what the proxy answered. A change the proxy
//! refuses (`rewrite#1: …`) is said in the proxy's words and changes nothing here.
//!
//! The rule set travels as the JSON the proxy speaks, so that a rule the window does not
//! touch goes back exactly as it came.

use std::path::Path;

use rune::TextEdit;
use serde_json::{Value, json};
use geist_core::rules::rewrite::{StepShape, Takes, step_shape};
use geist_core::rules::{Block, BlockAction, Breakpoint, Dns, MapLocal, MapRemote, Match, Op, Rewrite, Step, Throttle, ThrottlePreset, Url, What, Where};

use crate::actions::{Done, ask};
use crate::window::WinState;

/// What the panels say where there is no proxy to ask.
pub const NO_PROXY: &str = "No proxy is running here. The rules are the proxy's: without one there is nobody to ask for them, and nobody to set them.";

/// The lists of the rule file.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Kind {
    Block,
    MapLocal,
    MapRemote,
    Rewrite,
    Breakpoints,
    /// DNS spoofing: not a list of the bar (it changes where names lead, not what is in an
    /// exchange), opened from the Menu.
    Dns,
}

impl Kind {
    /// The lists of the bar.
    pub const ALL: [Kind; 5] = [Kind::Block, Kind::MapLocal, Kind::MapRemote, Kind::Rewrite, Kind::Breakpoints];
    /// Every list of the rule file.
    pub const LISTS: [Kind; 6] = [Kind::Block, Kind::MapLocal, Kind::MapRemote, Kind::Rewrite, Kind::Breakpoints, Kind::Dns];

    /// The list's name in the rule file, which is also what a rule's id begins with.
    pub fn list(self) -> &'static str {
        match self {
            Kind::Block => "block",
            Kind::MapLocal => "map_local",
            Kind::MapRemote => "map_remote",
            Kind::Rewrite => "rewrite",
            Kind::Breakpoints => "breakpoints",
            Kind::Dns => "dns",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Kind::Block => "Block",
            Kind::MapLocal => "Map Local",
            Kind::MapRemote => "Map Remote",
            Kind::Rewrite => "Rewrite",
            Kind::Breakpoints => "Breakpoints",
            Kind::Dns => "DNS",
        }
    }

    /// What a rule of the list does, in a sentence for the panel.
    pub fn says(self) -> &'static str {
        match self {
            Kind::Block => "A request that matches is not sent on: the proxy answers 403 itself, or closes the connection. The first rule that matches decides.",
            Kind::MapLocal => "A request that matches is answered from a file on this machine, or from a folder by the rest of its path. The site is not asked.",
            Kind::MapRemote => "A request that matches goes to another site: scheme, host and port of the target, its path in place of the pattern's fixed beginning.",
            Kind::Rewrite => "The steps of every rule that matches change the request before it leaves and the response before it is delivered, in the order of the list.",
            Kind::Breakpoints => "An exchange that matches is held, before its request leaves or before its response is delivered, until you let it go on, changed or not.",
            Kind::Dns => "A name that matches resolves to the address given, or to another name's addresses, wherever the proxy looks it up; a WireGuard device that asks for it is answered so. The first rule that matches decides.",
        }
    }

    /// The list and the place a rule's id names: `rewrite#2`.
    pub fn of_id(id: &str) -> Option<(Kind, usize)> {
        let (list, at) = id.split_once('#')?;
        Some((Kind::LISTS.into_iter().find(|kind| kind.list() == list)?, at.parse().ok()?))
    }
}

/// The two switches of the rule file.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Switch {
    NoCaching,
    BlockCookies,
}

impl Switch {
    pub const ALL: [Switch; 2] = [Switch::NoCaching, Switch::BlockCookies];

    pub fn name(self) -> &'static str {
        match self {
            Switch::NoCaching => "no_caching",
            Switch::BlockCookies => "block_cookies",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Switch::NoCaching => "No Caching",
            Switch::BlockCookies => "Block Cookies",
        }
    }

    pub fn says(self) -> &'static str {
        match self {
            Switch::NoCaching => "Takes the validators out of requests and tells both sides not to cache: every request is answered afresh",
            Switch::BlockCookies => "Takes Cookie out of requests and Set-Cookie out of responses",
        }
    }
}

/// One change to the rule set. `shown` is the rule as the panel showed it when the change
/// was asked for: when the rule at that place is another one by the time the proxy is
/// asked (somebody else changed the rules), nothing is set.
#[derive(Clone, Debug, PartialEq)]
pub enum Change {
    Toggle { kind: Kind, at: usize, shown: Value },
    Remove { kind: Kind, at: usize, shown: Value },
    /// One place up (`-1`) or down (`1`).
    Move { kind: Kind, at: usize, by: isize, shown: Value },
    Duplicate { kind: Kind, at: usize, shown: Value },
    Add { kind: Kind, rule: Value },
    Replace { kind: Kind, at: usize, shown: Value, rule: Value },
    Switch { switch: Switch, on: bool },
    /// The throttle in place of the one that was shown.
    Throttle { shown: Value, to: Value },
}

/// Makes `change` to `rules` (the rule set as the proxy's `rules get` gives it). Nothing
/// but what the change names is touched: every other rule stays the value it was.
pub fn apply(rules: &mut Value, change: &Change) -> Result<(), String> {
    let moved = |kind: Kind| format!("the {} rules were changed from somewhere else meanwhile: nothing was set, and the list now shows them as they are", kind.title());
    // The list a change is for, with the rule it is about still where it was shown.
    fn list<'a>(rules: &'a mut Value, kind: Kind, at: Option<(usize, &Value)>, moved: &dyn Fn(Kind) -> String) -> Result<&'a mut Vec<Value>, String> {
        if !rules.is_object() {
            return Err("the proxy's answer holds no rule set".to_string());
        }
        let slot = &mut rules[kind.list()];
        if slot.is_null() {
            *slot = json!([]);
        }
        let list = slot.as_array_mut().ok_or_else(|| format!("the proxy's rule set has no list \"{}\"", kind.list()))?;
        match at {
            Some((at, shown)) if list.get(at) != Some(shown) => Err(moved(kind)),
            _ => Ok(list),
        }
    }
    match change {
        Change::Toggle { kind, at, shown } => {
            let rule = &mut list(rules, *kind, Some((*at, shown)), &moved)?[*at];
            // Left out, `on` is true.
            let on = rule["on"].as_bool().unwrap_or(true);
            rule["on"] = (!on).into();
        }
        Change::Remove { kind, at, shown } => {
            list(rules, *kind, Some((*at, shown)), &moved)?.remove(*at);
        }
        Change::Move { kind, at, by, shown } => {
            let list = list(rules, *kind, Some((*at, shown)), &moved)?;
            let to = at.checked_add_signed(*by).filter(|to| *to < list.len()).ok_or("the rule is at the end of the list already")?;
            list.swap(*at, to);
        }
        Change::Duplicate { kind, at, shown } => {
            list(rules, *kind, Some((*at, shown)), &moved)?.insert(at + 1, shown.clone());
        }
        Change::Add { kind, rule } => list(rules, *kind, None, &moved)?.push(rule.clone()),
        Change::Replace { kind, at, shown, rule } => list(rules, *kind, Some((*at, shown)), &moved)?[*at] = rule.clone(),
        Change::Switch { switch, on } => {
            if !rules.is_object() {
                return Err("the proxy's answer holds no rule set".to_string());
            }
            let slot = &mut rules[switch.name()];
            if !slot.is_object() {
                *slot = json!({"on": false, "match": []});
            }
            slot["on"] = (*on).into();
        }
        Change::Throttle { shown, to } => {
            if !rules.is_object() {
                return Err("the proxy's answer holds no rule set".to_string());
            }
            if rules["throttle"] != *shown {
                return Err("the throttle was changed from somewhere else meanwhile: nothing was set, and the bar now shows it as it is".to_string());
            }
            rules["throttle"] = to.clone();
        }
    }
    Ok(())
}

// ── The throttle ────────────────────────────────────────────────────────────────────────────

/// What the throttle's menu sets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThrottleChoice {
    Off,
    Preset(ThrottlePreset),
}

/// kbit/s of bytes per second, as Chrome DevTools shows them.
fn kbps(bytes_per_second: f64) -> f64 {
    bytes_per_second * 8.0 / 1000.0
}

/// A throttle's numbers in a few signs: `1440↓ 675↑ kbit/s · 562.5 ms`, `∞` for a direction
/// that is not limited.
fn throttle_numbers(speeds: &geist_core::throttle::Speeds, latency: bool) -> String {
    let rate = |bytes: f64| if bytes > 0.0 { kbps(bytes).to_string() } else { "∞".to_string() };
    let mut said = String::new();
    if speeds.down > 0.0 || speeds.up > 0.0 {
        said = format!("{}↓ {}↑ kbit/s", rate(speeds.down), rate(speeds.up));
    }
    if (latency || said.is_empty()) && speeds.latency_ms > 0.0 {
        if !said.is_empty() {
            said.push_str(" · ");
        }
        said.push_str(&format!("{} ms", speeds.latency_ms));
    }
    said
}

/// The throttle's numbers as the sheet of "Custom…" has them, being typed.
pub struct ThrottleForm {
    /// kbit/s; `0` for not limited.
    pub down: TextEdit,
    pub up: TextEdit,
    /// Milliseconds.
    pub latency: TextEdit,
    /// Patterns, separated by spaces or commas; empty for every host.
    pub only: TextEdit,
    /// One bandwidth for every connection to a host together.
    pub per_host: bool,
    /// The throttle as the proxy had it when the sheet was opened: what is set over is that.
    pub shown: Value,
    pub error: String,
    /// It is with the proxy, not answered yet.
    pub saving: bool,
}

impl ThrottleForm {
    /// The sheet on `shown`: its numbers, or what its preset sets when it has one (what the
    /// numbers would have to be to be that).
    pub fn of(shown: &Value) -> ThrottleForm {
        let throttle: Throttle = serde_json::from_value(shown.clone()).unwrap_or_default();
        let speeds = geist_core::throttle::speeds(&throttle);
        let number = |value: f64| format!("{}", value.round() as u64);
        ThrottleForm {
            down: TextEdit::new(number(kbps(speeds.down))),
            up: TextEdit::new(number(kbps(speeds.up))),
            latency: TextEdit::new(number(speeds.latency_ms)),
            only: TextEdit::new(throttle.r#match.iter().map(Match::describe).collect::<Vec<_>>().join(" ")),
            per_host: throttle.per_host,
            shown: shown.clone(),
            error: String::new(),
            saving: false,
        }
    }

    /// The throttle the sheet says, switched on with numbers of its own; or what is not a
    /// number, or not a pattern.
    pub fn to_json(&self) -> Result<Value, String> {
        let number = |edit: &TextEdit, what: &str, unit: &str| {
            let text = edit.text.trim();
            if text.is_empty() {
                return Ok(0);
            }
            text.parse::<u64>().map_err(|_| format!("{what}: {text:?} is not a whole number of {unit}"))
        };
        let down_kbps = number(&self.down, "Down", "kbit/s (0 for not limited)")?;
        let up_kbps = number(&self.up, "Up", "kbit/s (0 for not limited)")?;
        let latency_ms = number(&self.latency, "Latency", "milliseconds")?;
        let r#match = self.only.text.split([' ', ',', '\n', '\t']).filter(|pattern| !pattern.trim().is_empty()).map(Match::from_pattern).collect::<Result<Vec<_>, _>>()?;
        let throttle = Throttle { on: true, preset: None, down_kbps, up_kbps, latency_ms, r#match, per_host: self.per_host };
        serde_json::to_value(throttle).map_err(|e| e.to_string())
    }

    fn edit(&mut self, slot: Slot) -> Option<&mut TextEdit> {
        match slot {
            Slot::ThrottleDown => Some(&mut self.down),
            Slot::ThrottleUp => Some(&mut self.up),
            Slot::ThrottleLatency => Some(&mut self.latency),
            Slot::ThrottleOnly => Some(&mut self.only),
            _ => None,
        }
    }
}

/// The `match` of a rule on one line, as the command line takes it.
fn pattern_of(rule: &Value) -> String {
    match serde_json::from_value::<Match>(rule["match"].clone()) {
        Ok(m) if m == Match::default() => "every request".to_string(),
        Ok(m) => m.describe(),
        Err(_) => rule["match"].to_string(),
    }
}

/// What a rewrite step does, in a few words: `request header set X-Debug`.
pub fn describe_step(step: &Value) -> String {
    let text = |key: &str| step[key].as_str().unwrap_or_default();
    let mut said = format!("{} {} {}", text("where"), text("what"), text("op"));
    if !text("name").is_empty() {
        said.push_str(&format!(" {}", text("name")));
    }
    if !text("find").is_empty() {
        said.push_str(&format!(" {}{:?}", if step["regex"] == true { "/regex/ " } else { "" }, text("find")));
    }
    said
}

/// A rule on one line: its pattern, an arrow, what it does (a DNS rule: its name, an
/// arrow, where it leads).
pub fn describe(kind: Kind, rule: &Value) -> String {
    let text = |key: &str| rule[key].as_str().unwrap_or_default();
    if kind == Kind::Dns {
        return format!("{} → {}", text("host"), text("to"));
    }
    let does = match kind {
        Kind::Block => match text("action") {
            "drop" => "close the connection".to_string(),
            _ => "403".to_string(),
        },
        Kind::MapLocal => {
            let mut said = text("path").to_string();
            let extra: Vec<String> = [rule["status"].as_u64().filter(|status| *status != 200).map(|status| status.to_string()), rule["content_type"].as_str().map(str::to_string)].into_iter().flatten().collect();
            if !extra.is_empty() {
                said.push_str(&format!(" ({})", extra.join(", ")));
            }
            said
        }
        Kind::MapRemote => format!("{}{}", text("to"), if rule["keep_host"] == true { " (keeps Host)" } else { "" }),
        Kind::Rewrite => {
            let steps: Vec<String> = rule["steps"].as_array().into_iter().flatten().map(describe_step).collect();
            match steps.len() {
                0 => "no step".to_string(),
                1 => steps[0].clone(),
                n => format!("{n} steps: {}", steps.join("; ")),
            }
        }
        Kind::Breakpoints => match (rule["request"].as_bool().unwrap_or(true), rule["response"] == true) {
            (true, true) => "hold request and response".to_string(),
            (false, true) => "hold the response".to_string(),
            _ => "hold the request".to_string(),
        },
        Kind::Dns => String::new(),
    };
    format!("{} → {does}", pattern_of(rule))
}

// ── The editor of one rule ──────────────────────────────────────────────────────────────────

fn text_of(value: &Option<String>) -> TextEdit {
    TextEdit::new(value.as_deref().unwrap_or_default())
}

fn set(edit: &mut TextEdit, text: &str) {
    if edit.text != text {
        edit.replace_text(text);
    }
}

fn filled(edit: &TextEdit) -> Option<String> {
    Some(edit.text.trim().to_string()).filter(|text| !text.is_empty())
}

/// The `match` of a rule as fields, with the same pattern on one line above them. The two
/// are kept in step by the core's own reading and writing of a pattern
/// ([`Match::from_pattern`], [`Match::describe`]): typing into the line fills the fields,
/// typing into a field writes the line. The fields are what the rule is made from.
pub struct MatchForm {
    pub pattern: TextEdit,
    /// `http`, `https`, or either.
    pub scheme: Option<&'static str>,
    pub host: TextEdit,
    pub port: TextEdit,
    pub path: TextEdit,
    pub query: TextEdit,
    pub method: TextEdit,
    /// Why the line cannot be read as a pattern, in the core's words. While it says
    /// something, the fields are not what the line says, and the rule is not saved.
    pub error: String,
}

impl MatchForm {
    pub fn of(m: &Match) -> MatchForm {
        let mut form = MatchForm {
            pattern: TextEdit::new(""),
            scheme: None,
            host: TextEdit::new(""),
            port: TextEdit::new(""),
            path: TextEdit::new(""),
            query: TextEdit::new(""),
            method: TextEdit::new(""),
            error: String::new(),
        };
        form.fill(m);
        form.write_line();
        form
    }

    fn fill(&mut self, m: &Match) {
        self.scheme = match m.scheme.as_deref().map(str::to_ascii_lowercase).as_deref() {
            Some("http") => Some("http"),
            Some("https") => Some("https"),
            _ => None,
        };
        set(&mut self.host, m.host.as_deref().unwrap_or_default());
        set(&mut self.port, &m.port.map(|port| port.to_string()).unwrap_or_default());
        set(&mut self.path, m.path.as_deref().unwrap_or_default());
        set(&mut self.query, m.query.as_deref().unwrap_or_default());
        set(&mut self.method, m.method.as_deref().unwrap_or_default());
    }

    /// The fields as a `match`, whatever they say: whether it can match anything is the
    /// proxy's to judge. Only a port that is no number cannot be said at all.
    pub fn to_match(&self) -> Result<Match, String> {
        let port = match filled(&self.port) {
            None => None,
            Some(port) => Some(port.parse::<u16>().map_err(|_| format!("Port {port:?} is not a number from 1 to 65535. Leave it empty for any port."))?),
        };
        Ok(Match { scheme: self.scheme.map(str::to_string), host: filled(&self.host), port, path: filled(&self.path), query: filled(&self.query), method: filled(&self.method) })
    }

    fn write_line(&mut self) {
        let line = match self.to_match() {
            Ok(m) if m == Match::default() => String::new(),
            Ok(m) => m.describe(),
            // The line stays as it is while the port is being typed.
            Err(_) => return,
        };
        set(&mut self.pattern, &line);
    }

    /// The line was typed into: the fields say what it says, when it can be read. A method
    /// stands in front of the pattern, as the core writes it (`POST example.com/api/*`).
    pub fn pattern_typed(&mut self) {
        let line = self.pattern.text.trim().to_string();
        if line.is_empty() {
            self.fill(&Match::default());
            self.error.clear();
            return;
        }
        let (method, pattern) = match line.split_once(char::is_whitespace) {
            Some((method, pattern)) => (Some(method.to_string()), pattern.trim()),
            None => (None, line.as_str()),
        };
        match Match::from_pattern(pattern) {
            Ok(m) => {
                self.fill(&Match { method, ..m });
                self.error.clear();
            }
            Err(why) => self.error = why,
        }
    }

    /// A field was typed into: the line says what the fields say.
    pub fn fields_typed(&mut self) {
        self.error.clear();
        self.write_line();
    }

    pub fn set_scheme(&mut self, scheme: Option<&'static str>) {
        self.scheme = scheme;
        self.fields_typed();
    }
}

/// One step of a rewrite rule, being edited. Only steps the core would take can be made
/// here: what `what` and `op` can be chosen, and which of the three texts a step has, is
/// asked of the core ([`step_shape`]).
pub struct StepForm {
    pub where_: Where,
    pub what: What,
    pub op: Op,
    pub name: TextEdit,
    pub find: TextEdit,
    pub regex: bool,
    pub value: TextEdit,
}

pub const WHERES: [Where; 2] = [Where::Request, Where::Response];
pub const WHATS: [What; 5] = [What::Header, What::Url, What::Query, What::Body, What::Status];
pub const OPS: [Op; 4] = [Op::Set, Op::Add, Op::Remove, Op::Replace];

/// The word the rule file has for one of a step's three choices.
pub fn word<T: serde::Serialize>(choice: T) -> String {
    serde_json::to_value(choice).ok().and_then(|value| value.as_str().map(str::to_string)).unwrap_or_default()
}

impl StepForm {
    pub fn new() -> StepForm {
        StepForm { where_: Where::Request, what: What::Header, op: Op::Set, name: TextEdit::new(""), find: TextEdit::new(""), regex: false, value: TextEdit::new("") }
    }

    pub fn of(step: &Step) -> StepForm {
        let mut form = StepForm { where_: step.r#where, what: step.what, op: step.op, name: text_of(&step.name), find: text_of(&step.find), regex: step.regex, value: text_of(&step.value) };
        form.settle();
        form
    }

    /// What a step can work on `where_`.
    pub fn whats(where_: Where) -> Vec<What> {
        WHATS.into_iter().filter(|what| !StepForm::ops(where_, *what).is_empty()).collect()
    }

    /// How a step can work on `what` `where_`.
    pub fn ops(where_: Where, what: What) -> Vec<Op> {
        OPS.into_iter().filter(|op| step_shape(where_, what, *op).is_some()).collect()
    }

    /// Which of its texts the step has.
    pub fn shape(&self) -> StepShape {
        step_shape(self.where_, self.what, self.op).unwrap_or(StepShape { name: Takes::No, find: Takes::No, value: Takes::No })
    }

    /// After a choice: when the three together are no step, the nearest one that is. The
    /// choice just made stays; what depends on it gives way.
    fn settle(&mut self) {
        if !StepForm::whats(self.where_).contains(&self.what) {
            self.what = What::Header;
        }
        if step_shape(self.where_, self.what, self.op).is_none() {
            self.op = StepForm::ops(self.where_, self.what).first().copied().unwrap_or(Op::Set);
        }
    }

    pub fn set_where(&mut self, where_: Where) {
        self.where_ = where_;
        self.settle();
    }

    pub fn set_what(&mut self, what: What) {
        if StepForm::whats(self.where_).contains(&what) {
            self.what = what;
            self.settle();
        }
    }

    pub fn set_op(&mut self, op: Op) {
        if step_shape(self.where_, self.what, op).is_some() {
            self.op = op;
        }
    }

    /// The step as the rule file has it: a text the step does not have is left out, one
    /// it may have is left out when nothing was typed.
    pub fn to_step(&self) -> Step {
        let shape = self.shape();
        let text = |takes: Takes, edit: &TextEdit| match takes {
            Takes::No => None,
            Takes::May => Some(edit.text.clone()).filter(|text| !text.is_empty()),
            Takes::Must => Some(edit.text.clone()),
        };
        let find = text(shape.find, &self.find);
        Step { r#where: self.where_, what: self.what, op: self.op, name: text(shape.name, &self.name), regex: self.regex && find.is_some(), find, value: text(shape.value, &self.value) }
    }
}

/// A text field of the rule editor, for the handlers that have to find it again.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Slot {
    Pattern,
    Host,
    Port,
    Path,
    Query,
    Method,
    LocalPath,
    Status,
    ContentType,
    To,
    StepName(usize),
    StepFind(usize),
    StepValue(usize),
    /// The name a DNS rule spoofs.
    DnsHost,
    ThrottleDown,
    ThrottleUp,
    ThrottleLatency,
    ThrottleOnly,
}

/// One rule, being made or changed. It is a rule of the list only once the proxy has taken
/// it ([`WinState::save_rule`]).
pub struct RuleForm {
    pub kind: Kind,
    /// The place and the rule that is being changed; `None` for a new one.
    pub editing: Option<(usize, Value)>,
    pub on: bool,
    pub m: MatchForm,
    /// Block: close the connection instead of answering 403.
    pub drop: bool,
    /// Map Local.
    pub path: TextEdit,
    pub status: TextEdit,
    pub content_type: TextEdit,
    /// Map Remote.
    pub to: TextEdit,
    pub keep_host: bool,
    /// Rewrite.
    pub steps: Vec<StepForm>,
    /// Breakpoint.
    pub request: bool,
    pub response: bool,
    /// DNS: the name it spoofs (where it leads is `to`).
    pub name: TextEdit,
    /// Why it was not saved: the proxy's words where it was the proxy that refused.
    pub error: String,
    /// The proxy has been asked to take it and has not answered yet.
    pub saving: bool,
}

impl RuleForm {
    /// A new rule of `kind` for the requests `m` matches.
    pub fn new(kind: Kind, m: &Match) -> RuleForm {
        RuleForm {
            kind,
            editing: None,
            on: true,
            m: MatchForm::of(m),
            drop: false,
            path: TextEdit::new(""),
            status: TextEdit::new("200"),
            content_type: TextEdit::new(""),
            to: TextEdit::new(""),
            keep_host: false,
            steps: if kind == Kind::Rewrite { vec![StepForm::new()] } else { Vec::new() },
            request: true,
            response: false,
            name: TextEdit::new(m.host.as_deref().unwrap_or_default()),
            error: String::new(),
            saving: false,
        }
    }

    /// The rule at `at` of its list, as the proxy reported it, to be changed.
    pub fn of(kind: Kind, at: usize, rule: &Value) -> Result<RuleForm, String> {
        let unread = |e: serde_json::Error| format!("{}#{at} cannot be read as a rule of this version: {e}", kind.list());
        let mut form = RuleForm::new(kind, &Match::default());
        form.editing = Some((at, rule.clone()));
        let m = match kind {
            Kind::Block => {
                let rule: Block = serde_json::from_value(rule.clone()).map_err(unread)?;
                (form.on, form.drop) = (rule.on, rule.action == BlockAction::Drop);
                rule.r#match
            }
            Kind::MapLocal => {
                let rule: MapLocal = serde_json::from_value(rule.clone()).map_err(unread)?;
                form.on = rule.on;
                (form.path, form.status, form.content_type) = (TextEdit::new(rule.path), TextEdit::new(rule.status.to_string()), text_of(&rule.content_type));
                rule.r#match
            }
            Kind::MapRemote => {
                let rule: MapRemote = serde_json::from_value(rule.clone()).map_err(unread)?;
                (form.on, form.to, form.keep_host) = (rule.on, TextEdit::new(rule.to), rule.keep_host);
                rule.r#match
            }
            Kind::Rewrite => {
                let rule: Rewrite = serde_json::from_value(rule.clone()).map_err(unread)?;
                (form.on, form.steps) = (rule.on, rule.steps.iter().map(StepForm::of).collect());
                rule.r#match
            }
            Kind::Breakpoints => {
                let rule: Breakpoint = serde_json::from_value(rule.clone()).map_err(unread)?;
                (form.on, form.request, form.response) = (rule.on, rule.request, rule.response);
                rule.r#match
            }
            Kind::Dns => {
                let rule: Dns = serde_json::from_value(rule.clone()).map_err(unread)?;
                (form.on, form.name, form.to) = (rule.on, TextEdit::new(rule.host), TextEdit::new(rule.to));
                Match::default()
            }
        };
        form.m = MatchForm::of(&m);
        Ok(form)
    }

    /// The rule as the rule file has it. `Err` is what cannot be said in that form at all
    /// (a status that is no number, a pattern line that cannot be read); whether the rule
    /// makes sense is the proxy's to say when it is set.
    pub fn to_json(&self) -> Result<Value, String> {
        if !self.m.error.is_empty() {
            return Err(format!("The pattern cannot be read: {}", self.m.error));
        }
        let (on, r#match) = (self.on, self.m.to_match()?);
        let made = match self.kind {
            Kind::Block => serde_json::to_value(Block { on, r#match, action: if self.drop { BlockAction::Drop } else { BlockAction::Forbidden } }),
            Kind::MapLocal => {
                let status = self.status.text.trim();
                let status = status.parse::<u16>().map_err(|_| format!("Status {status:?} is not a number such as 200."))?;
                serde_json::to_value(MapLocal { on, r#match, path: self.path.text.trim().to_string(), status, content_type: filled(&self.content_type) })
            }
            Kind::MapRemote => serde_json::to_value(MapRemote { on, r#match, to: self.to.text.trim().to_string(), keep_host: self.keep_host }),
            Kind::Rewrite => serde_json::to_value(Rewrite { on, r#match, steps: self.steps.iter().map(StepForm::to_step).collect() }),
            Kind::Breakpoints => serde_json::to_value(Breakpoint { on, r#match, request: self.request, response: self.response }),
            // A name and where it leads; its pattern of requests is none.
            Kind::Dns => serde_json::to_value(Dns { on, host: self.name.text.trim().to_string(), to: self.to.text.trim().to_string() }),
        };
        made.map_err(|e| e.to_string())
    }

    pub fn add_step(&mut self) {
        self.steps.push(StepForm::new());
    }

    pub fn remove_step(&mut self, at: usize) {
        if at < self.steps.len() {
            self.steps.remove(at);
        }
    }

    /// One place up (`-1`) or down (`1`): steps run in the order of the list.
    pub fn move_step(&mut self, at: usize, by: isize) {
        if let Some(to) = at.checked_add_signed(by).filter(|to| *to < self.steps.len() && at < self.steps.len()) {
            self.steps.swap(at, to);
        }
    }

    fn edit(&mut self, slot: Slot) -> Option<&mut TextEdit> {
        Some(match slot {
            Slot::Pattern => &mut self.m.pattern,
            Slot::Host => &mut self.m.host,
            Slot::Port => &mut self.m.port,
            Slot::Path => &mut self.m.path,
            Slot::Query => &mut self.m.query,
            Slot::Method => &mut self.m.method,
            Slot::LocalPath => &mut self.path,
            Slot::Status => &mut self.status,
            Slot::ContentType => &mut self.content_type,
            Slot::To => &mut self.to,
            Slot::StepName(at) => &mut self.steps.get_mut(at)?.name,
            Slot::StepFind(at) => &mut self.steps.get_mut(at)?.find,
            Slot::StepValue(at) => &mut self.steps.get_mut(at)?.value,
            Slot::DnsHost => &mut self.name,
            Slot::ThrottleDown | Slot::ThrottleUp | Slot::ThrottleLatency | Slot::ThrottleOnly => return None,
        })
    }

    /// After a keystroke in `slot`: the pattern's line and its fields follow each other.
    pub fn typed(&mut self, slot: Slot) {
        self.error.clear();
        match slot {
            Slot::Pattern => self.m.pattern_typed(),
            Slot::Host | Slot::Port | Slot::Path | Slot::Query | Slot::Method => self.m.fields_typed(),
            _ => {}
        }
    }
}

/// What a row's menu makes a rule from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Preset {
    BlockHost,
    BlockUrl,
    MapLocal,
    MapRemote,
    Rewrite,
    Breakpoint,
}

impl Preset {
    pub const ALL: [Preset; 6] = [Preset::BlockHost, Preset::BlockUrl, Preset::MapLocal, Preset::MapRemote, Preset::Rewrite, Preset::Breakpoint];

    pub fn title(self) -> &'static str {
        match self {
            Preset::BlockHost => "Block this host",
            Preset::BlockUrl => "Block this URL",
            Preset::MapLocal => "Map Local…",
            Preset::MapRemote => "Map Remote…",
            Preset::Rewrite => "Rewrite…",
            Preset::Breakpoint => "Breakpoint on this URL",
        }
    }

    pub fn kind(self) -> Kind {
        match self {
            Preset::BlockHost | Preset::BlockUrl => Kind::Block,
            Preset::MapLocal => Kind::MapLocal,
            Preset::MapRemote => Kind::MapRemote,
            Preset::Rewrite => Kind::Rewrite,
            Preset::Breakpoint => Kind::Breakpoints,
        }
    }

    /// The pattern for an exchange of `url` (a tunnel's is its host, `host[:port]`): the
    /// host alone, or the URL without its query. `None` for what names no host.
    pub fn pattern(self, url: &str) -> Option<Match> {
        let parsed = match url.contains("://") {
            true => Url::parse(url)?,
            // A tunnel: nothing but where it went is known.
            false => {
                let host = Url::parse(&format!("https://{url}"))?;
                return Some(Match { host: Some(host.host), port: host.port_written.then_some(host.port), ..Match::default() });
            }
        };
        let host = Some(if parsed.host.contains(':') { format!("[{}]", parsed.host) } else { parsed.host.clone() });
        let port = parsed.port_written.then_some(parsed.port);
        Some(match self {
            Preset::BlockHost | Preset::MapRemote => Match { host, port, ..Match::default() },
            Preset::BlockUrl | Preset::MapLocal | Preset::Rewrite | Preset::Breakpoint => Match { scheme: Some(parsed.scheme.clone()), host, port, path: Some(parsed.path.clone()), ..Match::default() },
        })
    }
}

/// The panel of one list of rules, and the rule that is open in it.
pub struct Panel {
    pub kind: Kind,
    pub form: Option<RuleForm>,
}

/// What the window holds of the rules.
pub struct RulesUi {
    /// The rule set as the proxy last reported it (`rules get`). `None`: not asked yet, or
    /// there is no proxy.
    pub known: Option<Value>,
    pub panel: Option<Panel>,
    /// What the proxy last refused, or why it could not be asked.
    pub error: String,
    /// A change is with the proxy and not answered yet.
    pub busy: bool,
    /// A reading is under way.
    reading: bool,
    /// When the proxy was last asked.
    pub(crate) read_at: f64,
    scratch: TextEdit,
    /// The throttle's menu is open, over the bar.
    pub throttle_menu: bool,
    /// The sheet of the throttle's own numbers ("Custom…"), when it is open.
    pub throttle_form: Option<ThrottleForm>,
}

impl Default for RulesUi {
    fn default() -> Self {
        RulesUi {
            known: None,
            panel: None,
            error: String::new(),
            busy: false,
            reading: false,
            read_at: f64::MIN,
            scratch: TextEdit::new(""),
            throttle_menu: false,
            throttle_form: None,
        }
    }
}

impl RulesUi {
    /// The rules of one list, as the proxy reported them.
    pub fn list(&self, kind: Kind) -> &[Value] {
        self.known.as_ref().and_then(|rules| rules[kind.list()].as_array()).map_or(&[], Vec::as_slice)
    }

    /// How many rules of a list are switched on, and how many there are. `None` while the
    /// proxy has not said.
    pub fn count(&self, kind: Kind) -> Option<(usize, usize)> {
        self.known.as_ref()?;
        let list = self.list(kind);
        Some((list.iter().filter(|rule| rule["on"].as_bool().unwrap_or(true)).count(), list.len()))
    }

    /// `Block (2)`, `Block (2/3)` when some are switched off, `Block` while nothing is known.
    pub fn label(&self, kind: Kind) -> String {
        match self.count(kind) {
            None => kind.title().to_string(),
            Some((on, total)) if on == total => format!("{} ({total})", kind.title()),
            Some((on, total)) => format!("{} ({on}/{total})", kind.title()),
        }
    }

    pub fn switched(&self, switch: Switch) -> Option<bool> {
        Some(self.known.as_ref()?[switch.name()]["on"] == true)
    }

    /// Whether any breakpoint is switched on: an exchange may then be held at any moment.
    pub fn breakpoints_on(&self) -> bool {
        self.count(Kind::Breakpoints).is_some_and(|(on, _)| on > 0)
    }

    /// The throttle as the proxy reported it. `None` while it has not said.
    pub fn throttle(&self) -> Option<Throttle> {
        let known = self.known.as_ref()?;
        Some(serde_json::from_value(known["throttle"].clone()).unwrap_or_default())
    }

    /// What the bar says of the throttle: `Throttle off`, `Throttle: Slow 4G`,
    /// `Throttle: 1600↓ 750↑ kbit/s`; `Throttle` while nothing is known.
    pub fn throttle_label(&self) -> String {
        match self.throttle() {
            None => "Throttle".to_string(),
            Some(throttle) if !throttle.on => "Throttle off".to_string(),
            Some(Throttle { preset: Some(preset), .. }) => format!("Throttle: {}", preset.title()),
            Some(throttle) => format!("Throttle: {}", throttle_numbers(&geist_core::throttle::speeds(&throttle), false)),
        }
    }

    /// The lines of the throttle's menu: what each is called, what it sets, and whether it
    /// is what is on.
    pub fn throttle_items(&self) -> Vec<(String, String, bool)> {
        let throttle = self.throttle().unwrap_or_default();
        let mut items = vec![("Off".to_string(), String::new(), !throttle.on)];
        for preset in ThrottlePreset::ALL {
            items.push((preset.title().to_string(), throttle_numbers(&geist_core::throttle::preset(preset), true), throttle.on && throttle.preset == Some(preset)));
        }
        let own = Throttle { preset: None, ..throttle.clone() };
        items.push(("Custom…".to_string(), throttle_numbers(&geist_core::throttle::speeds(&own), true), throttle.on && throttle.preset.is_none()));
        items
    }

    /// What the rule of this id is, on one line, as the rules are now: the rule that
    /// touched a recorded exchange may have been another one then.
    pub fn describe_id(&self, id: &str) -> Option<String> {
        if let Some(switch) = Switch::ALL.into_iter().find(|switch| switch.name() == id) {
            return Some(switch.title().to_string());
        }
        if id == "throttle" {
            return Some(self.throttle_label());
        }
        let (kind, at) = Kind::of_id(id)?;
        self.list(kind).get(at).map(|rule| describe(kind, rule))
    }

    /// The ids of every rule there is now, each with what it is.
    pub fn descriptions(&self) -> Vec<(String, String)> {
        let mut all: Vec<(String, String)> = Kind::LISTS.into_iter().flat_map(|kind| self.list(kind).iter().enumerate().map(move |(at, rule)| (format!("{}#{at}", kind.list()), describe(kind, rule)))).collect();
        all.extend(Switch::ALL.into_iter().map(|switch| (switch.name().to_string(), switch.title().to_string())));
        all.push(("throttle".to_string(), self.throttle_label()));
        all
    }

    pub fn form(&self) -> Option<&RuleForm> {
        self.panel.as_ref()?.form.as_ref()
    }

    pub fn form_mut(&mut self) -> Option<&mut RuleForm> {
        self.panel.as_mut()?.form.as_mut()
    }

    /// The field a handler asked for; a scratch field when its rule is not open any more.
    pub fn edit(&mut self, slot: Slot) -> &mut TextEdit {
        if matches!(slot, Slot::ThrottleDown | Slot::ThrottleUp | Slot::ThrottleLatency | Slot::ThrottleOnly) {
            return match self.throttle_form.as_mut().and_then(|form| form.edit(slot)) {
                Some(edit) => edit,
                None => &mut self.scratch,
            };
        }
        match self.panel.as_mut().and_then(|panel| panel.form.as_mut()).and_then(|form| form.edit(slot)) {
            Some(edit) => edit,
            None => &mut self.scratch,
        }
    }
}

/// Reads the rule set in force.
fn get(control: &Path) -> Result<Value, String> {
    let reply = ask(control, &json!({"cmd": "rules", "op": "get"}), Some(geist_core::control::REQUEST_TIMEOUT))?;
    Some(reply["rules"].clone()).filter(Value::is_object).ok_or_else(|| format!("the proxy's answer holds no rule set: {reply}"))
}

/// One change, as a worker makes it: the rules are read, changed, set whole, and read again.
fn change(control: &Path, change: &Change) -> (Result<Value, String>, Option<String>) {
    let before = match get(control) {
        Ok(rules) => rules,
        Err(why) => return (Err(why.clone()), Some(why)),
    };
    let mut after = before.clone();
    let refused = match apply(&mut after, change) {
        Err(why) => Some(why),
        Ok(()) => ask(control, &json!({"cmd": "rules", "op": "set", "rules": after}), Some(geist_core::control::REQUEST_TIMEOUT)).err(),
    };
    // What is in force now, in the proxy's own words; what it was before, when it does
    // not say (a refused set changed nothing).
    (Ok(get(control).unwrap_or(before)), refused)
}

impl WinState {
    /// Asks the proxy for its rules, on a worker. Nothing is asked while an answer is
    /// still on its way, or when there is no proxy: then nothing is known.
    pub fn read_rules(&mut self) {
        let Some((control, _)) = self.proxy() else {
            self.rules.known = None;
            self.detail.view.rules = Default::default();
            return;
        };
        if self.rules.reading {
            return;
        }
        self.rules.reading = true;
        let again = control.clone();
        self.jobs.run(move || Done::Rules { rules: get(&control), refused: None, set: false, control }, move |why| Done::Rules { control: again, rules: Err(why), refused: None, set: false });
    }

    /// Asks the proxy to make one change to its rules, on a worker.
    pub fn change_rules(&mut self, wanted: Change) {
        let Some((control, _)) = self.proxy() else {
            self.rules_refused("no proxy is running here: there is nobody to set rules".to_string());
            return;
        };
        // One at a time: the next is made from what this one leaves.
        if self.rules.busy {
            return;
        }
        self.rules.busy = true;
        self.rules.error.clear();
        let again = control.clone();
        self.jobs.run(
            move || {
                let (rules, refused) = change(&control, &wanted);
                Done::Rules { rules, refused, set: true, control }
            },
            move |why| Done::Rules { control: again, rules: Err(why.clone()), refused: Some(why), set: true },
        );
    }

    /// Says why a change was not made: in the rule editor when one is open (whatever was
    /// pressed), in the panel, or (for the switches of the bar) in the status line.
    ///
    /// An editor whose rule was changed from somewhere else while it was open (the rule at
    /// its place is not the one it was opened on) then stands on the rule as it now is:
    /// what was typed stays, and Save again puts it in that rule's place.
    fn rules_refused(&mut self, why: String) {
        // The throttle's sheet, when it is what was being saved.
        if let Some(form) = self.rules.throttle_form.as_mut().filter(|form| form.saving) {
            (form.error, form.saving) = (why, false);
            if let Some(known) = &self.rules.known {
                // Saved again, it goes over the throttle as it now is.
                form.shown = known["throttle"].clone();
            }
            return;
        }
        let known = self.rules.known.clone();
        match &mut self.rules.panel {
            Some(Panel { kind, form: Some(form) }) => {
                (form.error, form.saving) = (why, false);
                let now = |at: usize| known.as_ref().and_then(|rules| rules[kind.list()].get(at)).cloned();
                if let Some((at, shown)) = &mut form.editing {
                    match now(*at) {
                        Some(now) if now != *shown => {
                            *shown = now;
                            form.error.push_str(". What is typed here is kept: Save again puts it in place of the rule as it now is, Cancel leaves theirs");
                        }
                        None => {
                            form.editing = None;
                            form.error.push_str(". The rule that was opened is not there any more: Save again adds what is typed here as a new rule");
                        }
                        Some(_) => {}
                    }
                }
            }
            Some(_) => self.rules.error = why,
            None => self.status.error = format!("the rules were not changed: {why}"),
        }
    }

    /// Takes what a worker brought back from the proxy on `control`.
    pub(crate) fn rules_arrived(&mut self, control: &Path, rules: Result<Value, String>, refused: Option<String>, set: bool) {
        if set {
            self.rules.busy = false;
        } else {
            self.rules.reading = false;
        }
        // The answer of a proxy the window has let go of says nothing about this one.
        if self.feed.control() != Some(control) {
            return;
        }
        match rules {
            Ok(rules) => {
                if self.rules.known.as_ref() != Some(&rules) {
                    self.rules.known = Some(rules);
                    self.detail.view.rules = std::sync::Arc::new(self.rules.descriptions());
                }
                if !set {
                    return;
                }
            }
            Err(why) if !set => {
                // A panel that is open says it; a window that is only looked at does not
                // have its status line taken over every few seconds.
                if self.rules.panel.is_some() {
                    self.rules.error = format!("the proxy could not be asked for its rules: {why}");
                }
                return;
            }
            Err(_) => {}
        }
        match refused {
            Some(why) => self.rules_refused(why),
            None => {
                self.rules.error.clear();
                self.status.error.clear();
                // The throttle that was being saved is in force now.
                if self.rules.throttle_form.as_ref().is_some_and(|form| form.saving) {
                    self.rules.throttle_form = None;
                }
                // The rule that was being saved is a rule of the list now.
                if let Some(panel) = &mut self.rules.panel
                    && panel.form.as_ref().is_some_and(|form| form.saving)
                {
                    panel.form = None;
                }
            }
        }
    }

    /// Menu, "DNS…": the panel of the DNS rules.
    pub fn open_dns(&mut self) {
        self.open_rules(Kind::Dns);
    }

    /// A press on a list of the bar: its panel, with the rules read afresh.
    pub fn open_rules(&mut self, kind: Kind) {
        self.menu = false;
        self.context = None;
        self.rules.error.clear();
        self.rules.panel = Some(Panel { kind, form: None });
        self.read_rules();
    }

    pub fn close_rules(&mut self) {
        self.rules.panel = None;
        self.rules.error.clear();
    }

    /// The rule at `at` of `kind` as the panel shows it.
    fn shown_rule(&self, kind: Kind, at: usize) -> Option<Value> {
        self.rules.list(kind).get(at).cloned()
    }

    pub fn toggle_rule(&mut self, kind: Kind, at: usize) {
        if let Some(shown) = self.shown_rule(kind, at) {
            self.change_rules(Change::Toggle { kind, at, shown });
        }
    }

    pub fn remove_rule(&mut self, kind: Kind, at: usize) {
        if let Some(shown) = self.shown_rule(kind, at) {
            self.change_rules(Change::Remove { kind, at, shown });
        }
    }

    pub fn move_rule(&mut self, kind: Kind, at: usize, by: isize) {
        if let Some(shown) = self.shown_rule(kind, at) {
            self.change_rules(Change::Move { kind, at, by, shown });
        }
    }

    pub fn duplicate_rule(&mut self, kind: Kind, at: usize) {
        if let Some(shown) = self.shown_rule(kind, at) {
            self.change_rules(Change::Duplicate { kind, at, shown });
        }
    }

    /// One of the bar's two switches: on when it is off, off when it is on.
    pub fn switch_rules(&mut self, switch: Switch) {
        match self.rules.switched(switch) {
            Some(on) => self.change_rules(Change::Switch { switch, on: !on }),
            None if self.proxy().is_none() => self.status.error = "no proxy is running here: there is nobody to set rules".into(),
            None => self.read_rules(),
        }
    }

    /// "Add": a new rule of the panel's list, open to be filled in.
    pub fn add_rule(&mut self) {
        if let Some(panel) = &mut self.rules.panel
            && self.rules.known.is_some()
        {
            panel.form = Some(RuleForm::new(panel.kind, &Match::default()));
            self.rules.error.clear();
        }
    }

    /// "Edit": the rule at `at` of the panel's list, open to be changed.
    pub fn edit_rule(&mut self, at: usize) {
        let Some(kind) = self.rules.panel.as_ref().map(|panel| panel.kind) else { return };
        let Some(shown) = self.shown_rule(kind, at) else { return };
        match (RuleForm::of(kind, at, &shown), &mut self.rules.panel) {
            (Ok(form), Some(panel)) => {
                panel.form = Some(form);
                self.rules.error.clear();
            }
            (Err(why), _) => self.rules.error = why,
            (Ok(_), None) => {}
        }
    }

    /// Back to the list: what was typed is dropped, and nothing was set.
    pub fn cancel_rule(&mut self) {
        if let Some(panel) = &mut self.rules.panel {
            panel.form = None;
        }
    }

    /// The editor's "Save": the rule goes to the proxy, as a new one at the end of its
    /// list or in place of the one that was opened. The editor closes when the proxy has
    /// taken it, and says the proxy's reason when it has not.
    pub fn save_rule(&mut self) {
        let busy = self.rules.busy;
        let asks = self.proxy().is_some() && !busy;
        let Some(form) = self.rules.form_mut() else { return };
        if form.saving {
            return;
        }
        if busy {
            form.error = "Another change is still with the proxy: Save again once it has answered.".to_string();
            return;
        }
        let rule = match form.to_json() {
            Ok(rule) => rule,
            Err(why) => {
                form.error = why;
                return;
            }
        };
        let kind = form.kind;
        let wanted = match form.editing.clone() {
            Some((at, shown)) => Change::Replace { kind, at, shown, rule },
            None => Change::Add { kind, rule },
        };
        if asks {
            form.saving = true;
            form.error.clear();
        }
        self.change_rules(wanted);
    }

    /// The bar's "Throttle": its menu, open or closed; the rules read afresh for it.
    pub fn open_throttle_menu(&mut self) {
        self.menu = false;
        self.context = None;
        self.rules.throttle_menu = !self.rules.throttle_menu;
        if self.rules.throttle_menu {
            self.read_rules();
        }
    }

    /// A line of the throttle's menu: off, or a preset (the throttle's own numbers and what
    /// it is for are kept). One `rules set`, of the throttle alone.
    pub fn choose_throttle(&mut self, choice: ThrottleChoice) {
        self.rules.throttle_menu = false;
        let Some(known) = &self.rules.known else {
            match self.proxy() {
                None => self.status.error = "no proxy is running here: there is nobody to set rules".into(),
                Some(_) => self.read_rules(),
            }
            return;
        };
        let shown = known["throttle"].clone();
        let mut to = if shown.is_object() { shown.clone() } else { serde_json::to_value(Throttle::default()).unwrap_or_default() };
        match choice {
            ThrottleChoice::Off => to["on"] = json!(false),
            ThrottleChoice::Preset(preset) => {
                to["on"] = json!(true);
                to["preset"] = json!(preset.name());
            }
        }
        self.change_rules(Change::Throttle { shown, to });
    }

    /// "Custom…": the sheet of the throttle's own numbers.
    pub fn edit_throttle(&mut self) {
        self.rules.throttle_menu = false;
        match &self.rules.known {
            Some(known) => self.rules.throttle_form = Some(ThrottleForm::of(&known["throttle"])),
            None if self.proxy().is_none() => self.status.error = "no proxy is running here: there is nobody to set rules".into(),
            None => self.read_rules(),
        }
    }

    /// The sheet's "Save": the throttle, switched on with its numbers, to the proxy. The
    /// sheet closes when the proxy has taken it, and says the proxy's reason when not.
    pub fn save_throttle(&mut self) {
        let busy = self.rules.busy;
        let asks = self.proxy().is_some() && !busy;
        let Some(form) = self.rules.throttle_form.as_mut() else { return };
        if form.saving {
            return;
        }
        if busy {
            form.error = "Another change is still with the proxy: Save again once it has answered.".to_string();
            return;
        }
        let to = match form.to_json() {
            Ok(to) => to,
            Err(why) => {
                form.error = why;
                return;
            }
        };
        if asks {
            form.saving = true;
            form.error.clear();
        }
        let shown = form.shown.clone();
        self.change_rules(Change::Throttle { shown, to });
    }

    pub fn cancel_throttle(&mut self) {
        self.rules.throttle_form = None;
    }

    /// From a row's menu: the editor of a new rule, filled in from exchange `seq`. Nothing
    /// is set until it is saved.
    pub fn rule_from_entry(&mut self, seq: u64, preset: Preset) {
        self.context = None;
        let Some(entry) = self.model.entry(seq) else { return };
        let Some(m) = preset.pattern(&entry.url) else {
            self.status.error = format!("exchange {seq} names no host a rule could be for");
            return;
        };
        let kind = preset.kind();
        // Without a proxy the panel says so and offers nothing to fill in.
        let form = self.proxy().is_some().then(|| RuleForm::new(kind, &m));
        self.rules.error.clear();
        self.rules.panel = Some(Panel { kind, form });
        self.read_rules();
    }
}
