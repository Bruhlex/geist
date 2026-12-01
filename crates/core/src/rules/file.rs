//! The rule file: `<config dir>/rules.json`, or the file `run --rules` names.
//!
//! ```json
//! {"version":1,
//!  "block":        [{"on":true,"match":M,"action":"403"|"drop"}],
//!  "map_local":    [{"on":true,"match":M,"path":"/abs/file-or-directory","status":200,"content_type":null}],
//!  "map_remote":   [{"on":true,"match":M,"to":"https://host[:port][/prefix]","keep_host":false}],
//!  "rewrite":      [{"on":true,"match":M,"steps":[S]}],
//!  "breakpoints":  [{"on":true,"match":M,"request":true,"response":false}],
//!  "no_caching":   {"on":false,"match":[M]},
//!  "block_cookies":{"on":false,"match":[M]},
//!  "throttle":     {"on":false,"preset":null|"fast-4g"|"slow-4g"|"3g","down_kbps":0,"up_kbps":0,"latency_ms":0,"match":[M],"per_host":false},
//!  "dns":          [{"on":true,"host":"*.shop.example","to":"127.0.0.1"|"other.host.example"}]}
//! ```
//!
//! `M` is a [`Match`]; `S` a [`Step`]. A list that is left out is empty, `on` left out is
//! `true`, a block rule's `action` left out is `"403"`. Nothing else may be left to
//! guessing: a field this build does not know, in the file or in any rule, is refused, and
//! so is another `version` — a rule that was misspelled must not pass for a rule that is
//! not there. What is refused is named by its rule id, `<list>#<index>` (`block#0`,
//! `rewrite#2`), counted from 0 in the order of the file.
//!
//! [`Rules::load`] reads the file and checks its form; [`Rules::validate`] checks every
//! rule, switched on or not, for what can only be wrong in substance (a pattern that
//! cannot match, a regular expression that does not compile or compiles to more than
//! [`REGEX_SIZE_LIMIT`], a Map Local path that is not absolute, a Map Remote target that is
//! no URL). [`Rules::save`] writes it whole or not at all.

use std::io;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use super::matcher::Match;

/// The rule file's name in the configuration directory.
pub const FILE_NAME: &str = "rules.json";

/// The `version` this build reads and writes.
pub const VERSION: u32 = 1;

/// The most a rule's regular expression may take once compiled. One that needs more is
/// refused when the rules are set.
pub const REGEX_SIZE_LIMIT: usize = 1 << 20;

fn yes() -> bool {
    true
}

fn ok_status() -> u16 {
    200
}

/// What a block rule does with a request it matches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockAction {
    /// The proxy answers `403 Forbidden` itself.
    #[default]
    #[serde(rename = "403")]
    Forbidden,
    /// The connection is closed without an answer (HTTP/2: the stream is reset).
    #[serde(rename = "drop")]
    Drop,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    #[serde(default = "yes")]
    pub on: bool,
    pub r#match: Match,
    #[serde(default)]
    pub action: BlockAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapLocal {
    #[serde(default = "yes")]
    pub on: bool,
    pub r#match: Match,
    /// An absolute path: a file, served for every request the rule matches, or a
    /// directory, under which the rest of the request's path is looked up.
    pub path: String,
    #[serde(default = "ok_status")]
    pub status: u16,
    /// `null`: by the file's extension.
    #[serde(default)]
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapRemote {
    #[serde(default = "yes")]
    pub on: bool,
    pub r#match: Match,
    /// `http[s]://host[:port][/prefix]`.
    pub to: String,
    /// Leave the `Host` header (HTTP/2: `:authority`) as the client sent it.
    #[serde(default)]
    pub keep_host: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Where {
    Request,
    Response,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum What {
    Header,
    Url,
    Query,
    Body,
    Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    Set,
    Add,
    Remove,
    Replace,
}

/// One step of a rewrite rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub r#where: Where,
    pub what: What,
    pub op: Op,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub find: Option<String>,
    /// `find` is a regular expression (and `value` may name its groups).
    #[serde(default)]
    pub regex: bool,
    #[serde(default)]
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rewrite {
    #[serde(default = "yes")]
    pub on: bool,
    pub r#match: Match,
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Breakpoint {
    #[serde(default = "yes")]
    pub on: bool,
    pub r#match: Match,
    #[serde(default = "yes")]
    pub request: bool,
    #[serde(default)]
    pub response: bool,
}

/// `no_caching` and `block_cookies`: on or off, for the requests one of `match` matches —
/// for every request when the list is empty.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Toggle {
    #[serde(default)]
    pub on: bool,
    #[serde(default)]
    pub r#match: Vec<Match>,
}

/// The fastest a throttle may be set to, in kbit/s: 10 Gbit/s.
pub const MAX_KBPS: u64 = 10_000_000;

/// The longest latency a throttle may add, in milliseconds.
pub const MAX_LATENCY_MS: u64 = 60_000;

/// A network throttling preset as Chrome DevTools defines it ([`crate::throttle::preset`]
/// has the values and where they come from). The two names Chrome used before it renamed
/// them in May 2024 are read as the presets they became.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ThrottlePreset {
    /// "Fast 4G".
    #[serde(rename = "fast-4g")]
    Fast4g,
    /// "Slow 4G", called "Fast 3G" until 2024.
    #[serde(rename = "slow-4g", alias = "fast-3g")]
    Slow4g,
    /// "3G", called "Slow 3G" until 2024.
    #[serde(rename = "3g", alias = "slow-3g")]
    ThreeG,
}

impl ThrottlePreset {
    /// In the order of Chrome DevTools' menu.
    pub const ALL: [ThrottlePreset; 3] = [ThrottlePreset::Fast4g, ThrottlePreset::Slow4g, ThrottlePreset::ThreeG];

    /// The name in the rule file: `fast-4g`, `slow-4g`, `3g`.
    pub fn name(self) -> &'static str {
        match self {
            ThrottlePreset::Fast4g => "fast-4g",
            ThrottlePreset::Slow4g => "slow-4g",
            ThrottlePreset::ThreeG => "3g",
        }
    }

    /// As Chrome DevTools' menu says it.
    pub fn title(self) -> &'static str {
        match self {
            ThrottlePreset::Fast4g => "Fast 4G",
            ThrottlePreset::Slow4g => "Slow 4G",
            ThrottlePreset::ThreeG => "3G",
        }
    }
}

/// `throttle`: the bandwidth of each direction and a latency per request, for the requests
/// (and tunnels) one of `match` matches — every one when the list is empty. With a
/// `preset` its values are in force and the three numbers are kept for when it is taken
/// off; without one the numbers are, `0` meaning "not limited" (or no latency).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Throttle {
    #[serde(default)]
    pub on: bool,
    #[serde(default)]
    pub preset: Option<ThrottlePreset>,
    /// From the site to the client, in kbit/s (1000 bits).
    #[serde(default)]
    pub down_kbps: u64,
    /// From the client to the site, in kbit/s.
    #[serde(default)]
    pub up_kbps: u64,
    /// Added once per request, before the first byte of its response: the response head is
    /// not delivered earlier than this long after the request was sent.
    #[serde(default)]
    pub latency_ms: u64,
    #[serde(default)]
    pub r#match: Vec<Match>,
    /// One bandwidth for every connection to a host together; otherwise each connection
    /// has its own.
    #[serde(default)]
    pub per_host: bool,
}

/// One rule of `dns`: the names `host` matches (`*` any run of characters, `?` exactly one,
/// as in a match's host) resolve to `to` — an address, or another name, resolved in its
/// place — wherever the proxy looks a name up ([`crate::spoof`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    #[serde(default = "yes")]
    pub on: bool,
    pub host: String,
    pub to: String,
}

/// The rule set, as the file has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rules {
    pub version: u32,
    pub block: Vec<Block>,
    pub map_local: Vec<MapLocal>,
    pub map_remote: Vec<MapRemote>,
    pub rewrite: Vec<Rewrite>,
    pub breakpoints: Vec<Breakpoint>,
    pub no_caching: Toggle,
    pub block_cookies: Toggle,
    pub throttle: Throttle,
    pub dns: Vec<Dns>,
}

impl Default for Rules {
    /// No rule, nothing switched on.
    fn default() -> Rules {
        Rules {
            version: VERSION,
            block: Vec::new(),
            map_local: Vec::new(),
            map_remote: Vec::new(),
            rewrite: Vec::new(),
            breakpoints: Vec::new(),
            no_caching: Toggle::default(),
            block_cookies: Toggle::default(),
            throttle: Throttle::default(),
            dns: Vec::new(),
        }
    }
}

impl<'de> Deserialize<'de> for Rules {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Rules, D::Error> {
        Rules::from_json(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// The fields of the file, in its order.
const FIELDS: [&str; 10] = ["version", "block", "map_local", "map_remote", "rewrite", "breakpoints", "no_caching", "block_cookies", "throttle", "dns"];

fn invalid(why: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

impl Rules {
    /// The rule set out of its JSON. The error names the rule (`block#1: …`) or the field
    /// of the file that cannot be read.
    pub fn from_json(value: &Value) -> Result<Rules, String> {
        let Some(object) = value.as_object() else {
            return Err("the rules must be a JSON object: {\"version\":1, \"block\":[…], …}".to_string());
        };
        match object.get("version") {
            Some(version) if version.as_u64() == Some(u64::from(VERSION)) => {}
            Some(version) => return Err(format!("version {version} is not known: this build reads version {VERSION}")),
            None => return Err(format!("\"version\" is missing: a rule file begins {{\"version\":{VERSION}, …}}")),
        }
        if let Some(unknown) = object.keys().find(|key| !FIELDS.contains(&key.as_str())) {
            return Err(format!("unknown field {unknown:?}: a rule file has {}", FIELDS.join(", ")));
        }
        let toggle = |name: &str| match object.get(name) {
            None | Some(Value::Null) => Ok(Toggle::default()),
            Some(value) => Toggle::deserialize(value).map_err(|e| format!("{name}: {e}")),
        };
        Ok(Rules {
            version: VERSION,
            block: list(object, "block")?,
            map_local: list(object, "map_local")?,
            map_remote: list(object, "map_remote")?,
            rewrite: list(object, "rewrite")?,
            breakpoints: list(object, "breakpoints")?,
            no_caching: toggle("no_caching")?,
            block_cookies: toggle("block_cookies")?,
            throttle: match object.get("throttle") {
                None | Some(Value::Null) => Throttle::default(),
                Some(value) => Throttle::deserialize(value).map_err(|e| format!("throttle: {e}"))?,
            },
            dns: list(object, "dns")?,
        })
    }

    /// The rule set as JSON, every field written out.
    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// Reads a rule file and checks its form. A file that is not there is `NotFound`;
    /// one that cannot be read as rules is `InvalidData`, the message beginning with the
    /// path and naming the rule.
    pub fn load(path: &Path) -> io::Result<Rules> {
        let text = std::fs::read_to_string(path).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
        let value: Value = serde_json::from_str(&text).map_err(|e| invalid(format!("{}: not JSON: {e}", path.display())))?;
        Rules::from_json(&value).map_err(|e| invalid(format!("{}: {e}", path.display())))
    }

    /// Checks every rule, switched on or not. The error begins with the rule's id.
    pub fn validate(&self) -> Result<(), String> {
        super::Active::compile(self.clone()).map(|_| ())
    }

    /// Writes the file whole or not at all: to a temporary name beside it, then renamed.
    /// It is private to the user (0600): a rewrite rule may carry a token.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let mut json = serde_json::to_vec_pretty(self).map_err(crate::session::json_error)?;
        json.push(b'\n');
        if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        // Beside the file, so that the rename stays on one file system; named by the
        // process, so that two writers do not share one.
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(format!(".tmp-{}", std::process::id()));
        let tmp = path.with_file_name(name);
        let written = crate::session::private_file(&tmp).and_then(|mut f| io::Write::write_all(&mut f, &json).and_then(|()| f.sync_all())).and_then(|()| std::fs::rename(&tmp, path));
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written.map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
    }

    /// How many rules are switched on, the switches (and the throttle) counted as one each.
    pub fn switched_on(&self) -> usize {
        self.changing_requests() + usize::from(self.throttle.on) + self.dns.iter().filter(|r| r.on).count()
    }

    /// How many of the rules that are switched on change, answer or hold requests and
    /// responses: all but the throttle, which changes how fast bytes pass, and the `dns`
    /// rules, which change where names lead.
    pub(crate) fn changing_requests(&self) -> usize {
        self.block.iter().filter(|r| r.on).count()
            + self.map_local.iter().filter(|r| r.on).count()
            + self.map_remote.iter().filter(|r| r.on).count()
            + self.rewrite.iter().filter(|r| r.on).count()
            + self.breakpoints.iter().filter(|r| r.on).count()
            + usize::from(self.no_caching.on)
            + usize::from(self.block_cookies.on)
    }
}

/// One list of the file, each rule read by itself so that what is wrong is named by its id.
fn list<T: DeserializeOwned>(object: &serde_json::Map<String, Value>, name: &str) -> Result<Vec<T>, String> {
    match object.get(name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(rules)) => rules.iter().enumerate().map(|(i, rule)| T::deserialize(rule).map_err(|e| format!("{name}#{i}: {e}"))).collect(),
        Some(_) => Err(format!("{name}: must be a list of rules")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    fn text(t: &str) -> Option<String> {
        Some(t.to_string())
    }

    /// One rule of every kind.
    fn one_of_each() -> Rules {
        let host = |name: &str| Match { host: text(name), ..Match::default() };
        Rules {
            version: VERSION,
            block: vec![
                Block { on: true, r#match: host("*.ads.example"), action: BlockAction::Forbidden },
                Block { on: false, r#match: Match { scheme: text("https"), host: text("t.example"), port: Some(8443), path: text("/p/*"), query: text("*id=*"), method: text("POST") }, action: BlockAction::Drop },
            ],
            map_local: vec![MapLocal { on: true, r#match: host("cdn.example"), path: "/tmp/site".into(), status: 200, content_type: text("text/css") }],
            map_remote: vec![MapRemote { on: true, r#match: host("api.example"), to: "http://127.0.0.1:3000/v2".into(), keep_host: true }],
            rewrite: vec![Rewrite {
                on: true,
                r#match: host("shop.example"),
                steps: vec![
                    Step { r#where: Where::Request, what: What::Header, op: Op::Set, name: text("X-Debug"), find: None, regex: false, value: text("1") },
                    Step { r#where: Where::Response, what: What::Body, op: Op::Replace, name: None, find: text("price\":(\\d+)"), regex: true, value: text("price\":1") },
                ],
            }],
            breakpoints: vec![Breakpoint { on: true, r#match: host("pay.example"), request: true, response: true }],
            no_caching: Toggle { on: true, r#match: vec![host("*.example")] },
            block_cookies: Toggle { on: false, r#match: Vec::new() },
            throttle: Throttle { on: true, preset: Some(ThrottlePreset::Slow4g), down_kbps: 1600, up_kbps: 750, latency_ms: 150, r#match: vec![host("*.cdn.example")], per_host: true },
            dns: vec![Dns { on: true, host: "*.shop.example".into(), to: "127.0.0.1".into() }, Dns { on: false, host: "api.example".into(), to: "other.example".into() }],
        }
    }

    #[test]
    fn a_rule_file_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deeper").join("rules.json");
        let rules = one_of_each();
        rules.validate().unwrap();
        rules.save(&path).unwrap();
        assert_eq!(Rules::load(&path).unwrap(), rules);
        // Written whole, private, as JSON a person can read; nothing temporary left beside it.
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(written.starts_with("{\n  \"version\": 1,\n  \"block\": [") && written.ends_with("}\n"), "{written}");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let beside: Vec<_> = std::fs::read_dir(path.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(beside, ["rules.json"]);
        // A second save replaces the first.
        Rules::default().save(&path).unwrap();
        assert_eq!(Rules::load(&path).unwrap(), Rules::default());
        assert_eq!(Rules::from_json(&rules.to_json()).unwrap(), rules);

        // The format as the plan fixes it, every field written out.
        let fixed = json!({
            "version": 1,
            "block": [{"on": true, "match": {"scheme": null, "host": "*.example.com", "port": null, "path": "/api/*", "query": null, "method": null}, "action": "403"}],
            "map_local": [{"on": true, "match": {"host": "a.test"}, "path": "/abs/file-or-directory", "status": 200, "content_type": null}],
            "map_remote": [{"on": true, "match": {"host": "a.test"}, "to": "https://host:8443/prefix", "keep_host": false}],
            "rewrite": [{"on": true, "match": {}, "steps": [{"where": "request", "what": "header", "op": "set", "name": "X-A", "find": null, "regex": false, "value": "1"}]}],
            "breakpoints": [{"on": true, "match": {"method": "POST"}, "request": true, "response": false}],
            "no_caching": {"on": false, "match": []},
            "block_cookies": {"on": false, "match": [{"host": "a.test"}]},
        });
        let read = Rules::from_json(&fixed).unwrap();
        read.validate().unwrap();
        assert_eq!(read.block[0].r#match, Match { host: text("*.example.com"), path: text("/api/*"), ..Match::default() });
        assert_eq!((read.switched_on(), read.block_cookies.r#match.len()), (5, 1));
        assert_eq!(read.to_json()["block"][0], fixed["block"][0]);

        // What a person writes by hand: what is left out has its default.
        let short = Rules::from_json(&json!({"version": 1, "block": [{"match": {"host": "a.test"}}], "no_caching": {"on": true}})).unwrap();
        assert_eq!(short.block, [Block { on: true, r#match: Match { host: text("a.test"), ..Match::default() }, action: BlockAction::Forbidden }]);
        assert_eq!((short.no_caching.on, short.no_caching.r#match.len(), short.map_local.len()), (true, 0, 0));
        assert_eq!(Rules::from_json(&json!({"version": 1})).unwrap(), Rules::default());

        // A file that is not there is told apart from one that cannot be read.
        assert_eq!(Rules::load(&dir.path().join("none.json")).unwrap_err().kind(), io::ErrorKind::NotFound);
        std::fs::write(dir.path().join("bad.json"), "{\"version\":1,").unwrap();
        let bad = Rules::load(&dir.path().join("bad.json")).unwrap_err();
        assert!(bad.kind() == io::ErrorKind::InvalidData && bad.to_string().contains("bad.json") && bad.to_string().contains("not JSON"), "{bad}");
    }

    #[test]
    fn a_throttle_reads_and_writes_as_the_plan_fixes_it() {
        // The format as the plan fixes it, every field written out, `per_host` after it.
        let fixed = json!({"version": 1, "throttle": {"on": true, "preset": null, "down_kbps": 1600, "up_kbps": 750, "latency_ms": 150, "match": [{"host": "*.shop.example"}], "per_host": false}});
        let read = Rules::from_json(&fixed).unwrap();
        read.validate().unwrap();
        assert_eq!(
            read.throttle,
            Throttle { on: true, preset: None, down_kbps: 1600, up_kbps: 750, latency_ms: 150, r#match: vec![Match { host: text("*.shop.example"), ..Match::default() }], per_host: false }
        );
        let written = read.to_json();
        assert_eq!(written["throttle"]["down_kbps"], 1600);
        assert_eq!(written["throttle"].as_object().unwrap().keys().collect::<Vec<_>>(), ["on", "preset", "down_kbps", "up_kbps", "latency_ms", "match", "per_host"]);
        assert_eq!(read.switched_on(), 1);
        // Chrome DevTools' presets by the names this build gives them; the two they had
        // before Chrome renamed them in 2024 are read as the presets they became.
        for (name, preset) in [("fast-4g", ThrottlePreset::Fast4g), ("slow-4g", ThrottlePreset::Slow4g), ("3g", ThrottlePreset::ThreeG), ("fast-3g", ThrottlePreset::Slow4g), ("slow-3g", ThrottlePreset::ThreeG)] {
            let rules = Rules::from_json(&json!({"version": 1, "throttle": {"on": true, "preset": name}})).unwrap();
            assert_eq!(rules.throttle.preset, Some(preset), "{name}");
        }
        assert_eq!(serde_json::to_value(ThrottlePreset::ThreeG).unwrap(), "3g");
        // Left out: off, no preset, nothing limited, every host, a bucket per connection.
        assert_eq!(Rules::from_json(&json!({"version": 1})).unwrap().throttle, Throttle::default());
        assert_eq!(Throttle::default(), Throttle { on: false, preset: None, down_kbps: 0, up_kbps: 0, latency_ms: 0, r#match: Vec::new(), per_host: false });
        let short = Rules::from_json(&json!({"version": 1, "throttle": {"on": true, "latency_ms": 300}})).unwrap();
        assert_eq!((short.throttle.on, short.throttle.latency_ms, short.throttle.down_kbps), (true, 300, 0));
    }

    #[test]
    fn a_throttle_that_cannot_work_is_refused_by_name() {
        let refused = |value: Value| Rules::from_json(&value).expect_err(&format!("{value} was taken"));
        let dsl = refused(json!({"version": 1, "throttle": {"on": true, "preset": "dsl"}}));
        assert!(dsl.starts_with("throttle: ") && dsl.contains("dsl"), "{dsl}");
        let typo = refused(json!({"version": 1, "throttle": {"on": true, "down": 10}}));
        assert!(typo.starts_with("throttle: ") && typo.contains("down"), "{typo}");
        assert!(refused(json!({"version": 1, "throttle": {"down_kbps": -1}})).starts_with("throttle: "));
        assert!(refused(json!({"version": 1, "throttle": true})).starts_with("throttle: "));
        // Well-formed and impossible: refused when the rules are set, switched on or not.
        let invalid = |value: Value| Rules::from_json(&value).unwrap().validate().expect_err(&format!("{value} is valid"));
        let fast = invalid(json!({"version": 1, "throttle": {"on": false, "down_kbps": MAX_KBPS + 1}}));
        assert!(fast.starts_with("throttle: ") && fast.contains("down_kbps"), "{fast}");
        assert!(invalid(json!({"version": 1, "throttle": {"up_kbps": MAX_KBPS + 1}})).contains("up_kbps"));
        let slow = invalid(json!({"version": 1, "throttle": {"latency_ms": MAX_LATENCY_MS + 1}}));
        assert!(slow.starts_with("throttle: ") && slow.contains("latency_ms"), "{slow}");
        let pattern = invalid(json!({"version": 1, "throttle": {"on": true, "match": [{"host": "a.test"}, {"host": "a.test/x"}]}}));
        assert!(pattern.starts_with("throttle: match 1: "), "{pattern}");
    }

    #[test]
    fn a_dns_rule_reads_writes_and_is_checked_by_its_id() {
        // The format as the plan fixes it.
        let fixed = json!({"version": 1, "dns": [
            {"on": true, "host": "*.shop.example", "to": "127.0.0.1"},
            {"on": false, "host": "api.example", "to": "10.0.0.5"},
            {"host": "cdn.example", "to": "other.host.example"},
            {"host": "v6.example", "to": "::1"}]});
        let read = Rules::from_json(&fixed).unwrap();
        read.validate().unwrap();
        assert_eq!(read.dns[0], Dns { on: true, host: "*.shop.example".into(), to: "127.0.0.1".into() });
        // `on` left out is true, as for every list.
        assert!(read.dns[2].on);
        assert_eq!(read.to_json()["dns"][1], json!({"on": false, "host": "api.example", "to": "10.0.0.5"}));
        assert_eq!(Rules::from_json(&read.to_json()).unwrap(), read);
        assert_eq!(read.switched_on(), 3);
        assert!(Rules::from_json(&json!({"version": 1})).unwrap().dns.is_empty());

        // What is not a rule of the list is refused by its id.
        let refused = |value: Value| Rules::from_json(&value).expect_err(&format!("{value} was taken"));
        let typo = refused(json!({"version": 1, "dns": [{"host": "a.example", "to": "1.2.3.4"}, {"host": "b.example", "ip": "1.2.3.4"}]}));
        assert!(typo.starts_with("dns#1: ") && typo.contains("ip"), "{typo}");
        assert!(refused(json!({"version": 1, "dns": [{"host": "a.example"}]})).starts_with("dns#0: "));
        // What cannot work is refused when the rules are set, switched on or not.
        let invalid = |value: Value| Rules::from_json(&value).unwrap().validate().expect_err(&format!("{value} is valid"));
        for (host, to, why) in [
            ("", "1.2.3.4", "empty"),
            ("a.example:443", "1.2.3.4", "port"),
            ("https://a.example", "1.2.3.4", "name"),
            ("a.example/x", "1.2.3.4", "name"),
            ("1.2.3.4", "5.6.7.8", "address"),
            ("[::1]", "5.6.7.8", "address"),
            ("a.example", "", "empty"),
            ("a.example", "*.example", "wildcard"),
            ("a.example", "b.example:8080", "port"),
            ("a.example", "http://b.example", "name"),
            ("a.example", "b example", "name"),
        ] {
            let said = invalid(json!({"version": 1, "dns": [{"host": "fine.example", "to": "1.2.3.4"}, {"on": false, "host": host, "to": to}]}));
            assert!(said.starts_with("dns#1: ") && said.contains(why), "{host} → {to}: {said}");
        }
        // An address in brackets is an address.
        Rules::from_json(&json!({"version": 1, "dns": [{"host": "a.example", "to": "[::1]"}]})).unwrap().validate().unwrap();
    }

    #[test]
    fn an_unknown_field_or_version_is_refused_with_the_rule_id() {
        let refused = |value: Value| Rules::from_json(&value).expect_err(&format!("{value} was taken"));
        // The file itself.
        assert!(refused(json!({"version": 2})).contains("version 2"));
        assert!(refused(json!({"version": "1"})).contains("version"));
        assert!(refused(json!({})).contains("version"));
        assert!(refused(json!([])).contains("object"));
        let blocks = refused(json!({"version": 1, "blocks": []}));
        assert!(blocks.contains("\"blocks\"") && blocks.contains("block"), "{blocks}");
        assert!(refused(json!({"version": 1, "block": {"match": {}}})).starts_with("block: "));
        // A rule: named by list and index, counted from 0.
        let second = refused(json!({"version": 1, "block": [{"match": {}}, {"match": {}, "acton": "drop"}]}));
        assert!(second.starts_with("block#1: ") && second.contains("acton"), "{second}");
        let in_match = refused(json!({"version": 1, "block": [{"match": {"hots": "a.test"}}]}));
        assert!(in_match.starts_with("block#0: ") && in_match.contains("hots"), "{in_match}");
        let action = refused(json!({"version": 1, "block": [{"match": {}, "action": "404"}]}));
        assert!(action.starts_with("block#0: ") && action.contains("404"), "{action}");
        let step = refused(json!({"version": 1, "rewrite": [{"match": {}, "steps": [{"where": "request", "what": "heder", "op": "set"}]}]}));
        assert!(step.starts_with("rewrite#0: ") && step.contains("heder"), "{step}");
        let no_target = refused(json!({"version": 1, "map_remote": [{"match": {}}, {"match": {}, "to": "http://a.test"}, {"match": {}}]}));
        assert!(no_target.starts_with("map_remote#0: ") && no_target.contains("to"), "{no_target}");
        assert!(refused(json!({"version": 1, "map_local": [{"match": {}, "path": "/x", "status": "200"}]})).starts_with("map_local#0: "));
        assert!(refused(json!({"version": 1, "breakpoints": [{"match": {}, "requests": true}]})).starts_with("breakpoints#0: "));
        let switch = refused(json!({"version": 1, "no_caching": {"on": true, "matches": []}}));
        assert!(switch.starts_with("no_caching: ") && switch.contains("matches"), "{switch}");
        assert!(refused(json!({"version": 1, "block_cookies": true})).starts_with("block_cookies: "));
        // Through serde too: what the control socket and a file are read with.
        let error = serde_json::from_str::<Rules>(r#"{"version":1,"block":[{"match":{},"acton":"drop"}]}"#).unwrap_err().to_string();
        assert!(error.starts_with("block#0: "), "{error}");

        // What is well-formed and cannot work is refused by `validate`, by the same name:
        // also a rule that is switched off.
        let invalid = |value: Value| Rules::from_json(&value).unwrap().validate().expect_err(&format!("{value} is valid"));
        let scheme = invalid(json!({"version": 1, "block": [{"match": {}}, {"on": false, "match": {"scheme": "ftp"}}]}));
        assert!(scheme.starts_with("block#1: ") && scheme.contains("ftp"), "{scheme}");
        let relative = invalid(json!({"version": 1, "map_local": [{"match": {}, "path": "site/files"}]}));
        assert!(relative.starts_with("map_local#0: ") && relative.contains("absolute"), "{relative}");
        assert!(invalid(json!({"version": 1, "map_local": [{"match": {}, "path": "/x", "status": 99}]})).starts_with("map_local#0: "));
        assert!(invalid(json!({"version": 1, "map_local": [{"match": {}, "path": "/x", "content_type": "text/html\r\nSet-Cookie: a=b"}]})).starts_with("map_local#0: "));
        for to in ["example.com", "ftp://example.com", "https://", "https://example.com/x?y=1", "https://user:pw@example.com", "https://exa mple.com"] {
            let target = invalid(json!({"version": 1, "map_remote": [{"match": {}, "to": to}]}));
            assert!(target.starts_with("map_remote#0: "), "{to}: {target}");
        }
        let header = invalid(json!({"version": 1, "rewrite": [{"match": {}, "steps": [{"where": "request", "what": "header", "op": "set", "name": "X A", "value": "1"}]}]}));
        assert!(header.starts_with("rewrite#0: step 0: "), "{header}");
        let line_break = invalid(json!({"version": 1, "rewrite": [{"match": {}, "steps": [
            {"where": "request", "what": "header", "op": "set", "name": "X-A", "value": "1"},
            {"where": "response", "what": "header", "op": "set", "name": "X-B", "value": "1\r\nX-C: 2"}]}]}));
        assert!(line_break.starts_with("rewrite#0: step 1: "), "{line_break}");
        assert!(invalid(json!({"version": 1, "breakpoints": [{"match": {}, "request": false, "response": false}]})).starts_with("breakpoints#0: "));
        let third = invalid(json!({"version": 1, "block_cookies": {"on": false, "match": [{}, {"host": "a.test"}, {"host": "a.test/x"}]}}));
        assert!(third.starts_with("block_cookies: match 2: "), "{third}");
    }

    #[test]
    fn an_invalid_or_oversized_regex_is_refused_at_set_time() {
        let with_find = |find: &str, regex: bool| {
            Rules::from_json(&json!({"version": 1, "rewrite": [
                {"match": {"host": "a.test"}, "steps": [{"where": "response", "what": "body", "op": "replace", "find": "fine", "value": ""}]},
                {"on": false, "match": {"host": "b.test"}, "steps": [
                    {"where": "response", "what": "body", "op": "replace", "find": "also (fine)", "regex": true, "value": "$1"},
                    {"where": "response", "what": "body", "op": "replace", "find": find, "regex": regex, "value": "x"}]}]}))
            .unwrap()
        };
        // Not a regular expression: refused, by rule and step, with the parser's reason.
        let unclosed = with_find("price: (\\d+", true).validate().unwrap_err();
        assert!(unclosed.starts_with("rewrite#1: step 1: ") && unclosed.contains("regular expression") && unclosed.contains("unclosed group"), "{unclosed}");
        // One that would compile to more than the limit: refused, and quickly.
        let began = std::time::Instant::now();
        let huge = with_find("(?:\\w{200}){2000}", true).validate().unwrap_err();
        assert!(huge.starts_with("rewrite#1: step 1: ") && huge.contains("too large") && huge.contains(&REGEX_SIZE_LIMIT.to_string()), "{huge}");
        assert!(began.elapsed() < std::time::Duration::from_secs(5), "refusing it took {:?}", began.elapsed());
        // `regex` without a `find` is nothing to compile.
        let none = Rules::from_json(&json!({"version": 1, "rewrite": [{"match": {}, "steps": [{"where": "request", "what": "url", "op": "replace", "regex": true, "value": "x"}]}]})).unwrap();
        assert!(none.validate().unwrap_err().starts_with("rewrite#0: step 0: "));
        // The same text taken literally is no regular expression, and fine.
        with_find("price: (\\d+", false).validate().unwrap();
        // What is valid is compiled once, when the rules are set — also for a rule that is
        // off — and kept: nothing is compiled per request.
        let active = crate::rules::Active::compile(with_find("(\\d+) items", true)).unwrap();
        let kept = active.rewrite_rules();
        assert_eq!(kept.len(), 1, "only what is switched on is asked per request");
        assert!(kept[0].steps[0].regex.is_none(), "a literal `find` has no regular expression");
        let all = crate::rules::Active::compile(Rules { rewrite: with_find("(\\d+) items", true).rewrite.into_iter().map(|r| Rewrite { on: true, ..r }).collect(), ..Rules::default() }).unwrap();
        let compiled = all.rewrite_rules()[1].steps[1].regex.as_ref().expect("a regular expression is kept compiled");
        assert_eq!(compiled.replace(b"12 items", &b"$1"[..]).as_ref(), b"12");
    }
}
