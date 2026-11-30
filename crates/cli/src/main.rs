//! `geist`: the command line of Geist.

use std::io::{self, IsTerminal, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use geist_core::api;
use geist_core::http1::Header;
use geist_core::marks::{self, Mark, Marks};
use geist_core::replay::{self, ComposeRequest};
use geist_core::trust::{self, SystemRunner};
use geist_core::upstream::{DEFAULT_PROFILE, Identity, UpstreamConfig};
use geist_core::session::{IndexEntry, Session, SessionReader};
use geist_core::{Ca, Config, Control, Limits, LocalTargets, Probe, Proxy, control, default_config_dir, session};

#[derive(Parser)]
#[command(name = "geist", version, about = "Intercepts other programs' HTTP and HTTPS and records it")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Start the proxy and record every exchange into a session directory
    Run(RunArgs),
    /// Ask a running proxy where it listens, where it records and how much it has
    Status(ControlArgs),
    /// Stop a running proxy
    Stop(ControlArgs),
    /// Print a running proxy's index lines as they are written, until interrupted
    Attach(ControlArgs),
    /// Switch a running proxy's recording off or on: while it is off the proxy forwards as
    /// ever and what begins is not recorded
    Record {
        state: OnOff,
        #[command(flatten)]
        control: ControlArgs,
    },
    /// Have a running proxy send a recorded request again, as the client that sent it;
    /// prints the new exchanges' numbers
    Repeat {
        /// The exchange to repeat, by its number in the running proxy's session
        seq: u64,
        /// How many times [at most 1000]
        #[arg(long, value_name = "N", default_value_t = 1)]
        count: u32,
        /// How many of them may be in flight at once [at most 32]
        #[arg(long, value_name = "N", default_value_t = 1)]
        concurrency: u32,
        /// Milliseconds between one start and the next
        #[arg(long, value_name = "MS", default_value_t = 0)]
        delay: u64,
        /// Return when they have ended, and print each as `show` lists it
        #[arg(long)]
        wait: bool,
        #[command(flatten)]
        control: ControlArgs,
    },
    /// Have a running proxy send a request of your making: a recorded one with changes, one
    /// written down in a file, or one made of flags alone; prints the new exchange's number
    Compose(ComposeArgs),
    /// Bookmark, highlight or strike through exchanges of a session (kept in its marks.json)
    Mark {
        /// A session directory, or `latest` for the one started last
        session: String,
        /// The exchanges, by their number in the list
        #[arg(required = true, value_name = "SEQ")]
        seqs: Vec<u64>,
        #[arg(long, conflicts_with = "no_bookmark")]
        bookmark: bool,
        #[arg(long)]
        no_bookmark: bool,
        /// red, orange, yellow, green, blue, purple, pink or gray
        #[arg(long, value_name = "COLOUR", value_parser = clap::builder::PossibleValuesParser::new(marks::COLOURS), conflicts_with = "no_highlight")]
        highlight: Option<String>,
        #[arg(long)]
        no_highlight: bool,
        #[arg(long, conflicts_with = "no_strike")]
        strike: bool,
        #[arg(long)]
        no_strike: bool,
    },
    /// List a session's exchanges or its client connections, or print one of them
    Show {
        /// A session directory, or `latest` for the one started last
        session: String,
        /// Print this exchange (http/NNNNNN.txt) instead of the list
        seq: Option<u64>,
        /// With a number: print the lossless record (raw/NNNNNN.json) instead
        #[arg(long, requires = "seq")]
        raw: bool,
        /// With a number: print the exchange's WebSocket messages alone, all of them
        #[arg(long, requires = "seq", conflicts_with = "raw")]
        ws: bool,
        /// List the client connections instead: number, client, site, JA4, HTTP/2 fingerprint, upstream identity
        #[arg(long, conflicts_with_all = ["seq", "raw", "ws", "conn"])]
        conns: bool,
        /// Print what is known about this client connection (tls/NNNNNN.txt): its ClientHello, JA3 and JA4, the HTTP/2 settings
        #[arg(long, value_name = "N", conflicts_with_all = ["seq", "raw", "ws"])]
        conn: Option<u64>,
    },
    /// List the exchanges of a session in which a regular expression matches
    Grep {
        /// A session directory, or `latest` for the one started last
        session: String,
        /// Searched for in each index line and each exchange's text (http/NNNNNN.txt)
        regex: String,
        /// Also search the bodies as they were sent (raw/NNNNNN.req, .res), as bytes
        #[arg(long)]
        body: bool,
    },
    /// Serve stored sessions over the Data API (read-only JSON over HTTP, on 127.0.0.1 only), until interrupted
    Api {
        /// The port on 127.0.0.1
        #[arg(long, value_name = "N", default_value_t = api::DEFAULT_PORT)]
        port: u16,
        /// Session directories, or `latest`; the last one is the API's `active` session
        #[arg(required = true, value_name = "SESSION_DIR")]
        sessions: Vec<String>,
    },
    /// The certificate authority that signs the certificates clients are shown
    Ca {
        #[command(subcommand)]
        command: CaCommand,
    },
    /// Open the window: on a session directory, on the proxy that is running, or with a proxy of its own
    Window {
        /// Handed to the window as they are: [SESSION_DIR] [--control PATH] [--listen ADDR]
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, value_name = "ARGS")]
        args: Vec<String>,
    },
}

#[derive(Args)]
struct ComposeArgs {
    /// Start from the request of this exchange of the running proxy's session
    #[arg(long, value_name = "SEQ", conflicts_with = "request")]
    from: Option<u64>,
    /// Start from a request in a file: {"method","url","headers":[["n","v"]],"body_b64","proto"}
    /// as the control socket takes it, or the record of an exchange of any session
    /// (raw/NNNNNN.json, what `show --raw` prints; its body is taken from raw/NNNNNN.req beside it)
    #[arg(long, value_name = "FILE")]
    request: Option<PathBuf>,
    /// The method [default: the one started from, else GET]
    #[arg(long, value_name = "M")]
    method: Option<String>,
    /// The absolute URL [default: the one started from]
    #[arg(long, value_name = "URL")]
    url: Option<String>,
    /// Set a header line: one of that name is replaced where it stands (further ones of
    /// the name go), else the line is added at the end; repeatable
    #[arg(short = 'H', long = "header", value_name = "NAME: VALUE")]
    headers: Vec<String>,
    /// Leave out every header line of this name; repeatable
    #[arg(long, value_name = "NAME")]
    remove_header: Vec<String>,
    /// The body, as text (a content-length line that is there follows it)
    #[arg(long, value_name = "STR", conflicts_with = "data_file")]
    data: Option<String>,
    /// The body, the bytes of a file
    #[arg(long, value_name = "FILE")]
    data_file: Option<PathBuf>,
    /// Who the site is shown: mirror:CONN (a connection of the session, see `show --conns`),
    /// profile:NAME or plain [default: with --from, the client of that exchange]
    #[arg(long, value_name = "IDENTITY")]
    identity: Option<String>,
    /// Return when the exchange has ended, and print it as `show` lists it
    #[arg(long)]
    wait: bool,
    #[command(flatten)]
    control: ControlArgs,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OnOff {
    On,
    Off,
}

#[derive(Clone, Copy, ValueEnum)]
enum ProbeArg {
    /// One TLS handshake of the proxy's own per host, to learn which HTTP versions it speaks
    Rustls,
    /// No probe: a site that does not speak the client's HTTP version is a recorded error
    Off,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum IdentityArg {
    /// Each client's own: built from its ClientHello and HTTP/2 opening; the nearest
    /// built-in profile of its browser family when that cannot be done
    Mirror,
    /// No emulation: the upstream library as it is
    Plain,
    /// One built-in profile for every client: --profile NAME
    Profile,
}

/// Which identity the flags ask for. `--profile` alone asks for that profile. Beside an
/// explicit `--identity mirror` or `plain` it would name nothing and be dropped unread,
/// unknown names with it: that is refused, with what to say instead.
fn identity_of(identity: Option<IdentityArg>, profile: Option<&str>) -> Result<Identity, String> {
    let conflict = |kind: &str, profile: &str| {
        Err(format!(
            "--profile {profile} cannot be used with --identity {kind}: a profile is what --identity profile shows to sites \
             (leave --identity out, or say --identity profile)"
        ))
    };
    match (identity, profile) {
        (Some(IdentityArg::Mirror), Some(profile)) => conflict("mirror", profile),
        (Some(IdentityArg::Plain), Some(profile)) => conflict("plain", profile),
        (Some(IdentityArg::Mirror), None) | (None, None) => Ok(Identity::Mirror),
        (Some(IdentityArg::Plain), None) => Ok(Identity::Plain),
        (Some(IdentityArg::Profile) | None, profile) => Ok(Identity::Profile(profile.unwrap_or(DEFAULT_PROFILE).to_string())),
    }
}

#[derive(Args)]
struct RunArgs {
    /// Address of the HTTP proxy port [default: 127.0.0.1:8888; with --lan 0.0.0.0:8888]
    #[arg(long, value_name = "ADDR")]
    listen: Option<SocketAddr>,
    /// Address of the SOCKS5 port [default: 127.0.0.1:8889; with --lan 0.0.0.0:8889]
    #[arg(long, value_name = "ADDR", conflicts_with = "no_socks")]
    socks: Option<SocketAddr>,
    /// No SOCKS5 port
    #[arg(long)]
    no_socks: bool,
    /// Open the proxy to the network, e.g. for a phone: the ports listen on every interface
    /// (0.0.0.0) unless given an address, and an address that is not this machine's own is
    /// accepted. Clients from the network can reach whatever this machine can reach.
    #[arg(long)]
    lan: bool,
    /// Also take clients from the network to services on this machine itself (127.0.0.1,
    /// link-local addresses); without it only clients on this machine are
    #[arg(long)]
    allow_local_targets: bool,
    /// How the proxy looks to sites [default: mirror; profile when --profile is given]
    #[arg(long, value_enum, value_name = "KIND")]
    identity: Option<IdentityArg>,
    /// The browser the proxy looks like to sites with --identity profile, which it implies
    /// and beside which alone it can be given (a wreq-util profile name) [default: chrome_149]
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,
    /// Send everything to sites through this proxy: http://[user:pass@]host:port or socks5://…
    #[arg(long, value_name = "URL")]
    upstream_proxy: Option<String>,
    /// PEM file of extra root certificates to accept from sites (local test servers)
    #[arg(long, value_name = "FILE")]
    upstream_ca: Option<PathBuf>,
    /// Never read TLS to this host (exact name or *.suffix); repeatable
    #[arg(long, value_name = "HOST")]
    passthrough: Vec<String>,
    /// Read TLS only to this host (exact name or *.suffix); repeatable
    #[arg(long, value_name = "HOST")]
    focus: Vec<String>,
    /// How to learn which HTTP versions a site speaks before answering the client
    #[arg(long, value_enum, default_value = "rustls")]
    probe: ProbeArg,
    /// Session directory [default: <cache dir>/geist/sessions/<time>-<pid>]
    #[arg(long, value_name = "DIR")]
    session: Option<PathBuf>,
    #[command(flatten)]
    ca: CaDir,
    /// Control socket [default: /tmp/geist-<http port>.sock]
    #[arg(long, value_name = "PATH")]
    control: Option<PathBuf>,
    /// Client connections served at once, both ports together; further ones wait
    #[arg(long, value_name = "N", default_value_t = geist_core::MAX_CONNECTIONS, value_parser = at_least_one)]
    max_connections: usize,
    /// Serve this run's session over the Data API (read-only JSON over HTTP) on 127.0.0.1,
    /// port 7777 unless one is given. It hands cookies and passwords in clear text to
    /// every program on this machine that asks
    #[arg(long, value_name = "PORT", num_args = 0..=1, default_missing_value = "7777")]
    api: Option<u16>,
}

fn at_least_one(text: &str) -> Result<usize, String> {
    match text.parse::<usize>() {
        Ok(n) if n >= 1 => Ok(n),
        Ok(_) => Err("must be at least 1".to_string()),
        Err(e) => Err(e.to_string()),
    }
}

#[derive(Args)]
struct ControlArgs {
    /// The running proxy's control socket
    #[arg(long, value_name = "PATH", conflicts_with = "port")]
    control: Option<PathBuf>,
    /// The running proxy's HTTP port, when its control socket is the default one
    #[arg(long, value_name = "N", default_value_t = 8888)]
    port: u16,
}

impl ControlArgs {
    fn path(&self) -> PathBuf {
        self.control.clone().unwrap_or_else(|| control::default_control_path(self.port))
    }
}

#[derive(Args)]
struct CaDir {
    /// Directory holding ca.pem and ca.key [default: the user's config directory]
    #[arg(long, value_name = "DIR")]
    ca_dir: Option<PathBuf>,
}

impl CaDir {
    fn path(&self) -> PathBuf {
        self.ca_dir.clone().unwrap_or_else(default_config_dir)
    }

    /// The CA that is there. The commands that act on a CA do not make one in passing.
    fn existing(&self) -> io::Result<Ca> {
        let dir = self.path();
        if !Ca::exists(&dir) {
            return Err(io::Error::other(format!(
                "no certificate authority in {}: run `geist ca init` first",
                dir.display()
            )));
        }
        Ca::load_or_create(&dir)
    }
}

#[derive(Subcommand)]
enum CaCommand {
    /// Create the CA if there is none, and say where it is
    Init {
        #[command(flatten)]
        dir: CaDir,
    },
    /// Trust the CA in the macOS login keychain (the system asks you to confirm)
    Install {
        #[command(flatten)]
        dir: CaDir,
    },
    /// Remove the CA from the macOS login keychain
    Uninstall {
        #[command(flatten)]
        dir: CaDir,
    },
    /// Write the CA's public certificate (PEM) to a file or to stdout
    Export {
        #[command(flatten)]
        dir: CaDir,
        /// Write here instead of stdout
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    // While the process still has one thread: later the time zone cannot be asked for.
    session::remember_local_offset();
    let cli = Cli::parse();
    let done = |result: io::Result<()>| result.map(|()| ExitCode::SUCCESS);
    let result = match cli.command {
        None => {
            println!("geist {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Run(args)) => {
            // Flags that contradict each other are a usage error, said before anything is begun.
            if let Err(why) = identity_of(args.identity, args.profile.as_deref()) {
                Cli::command().error(clap::error::ErrorKind::ArgumentConflict, why).exit();
            }
            done(run(args))
        }
        Some(Command::Status(args)) => done(control::request(&args.path(), "status").map(|reply| println!("{reply}"))),
        Some(Command::Stop(args)) => done(stop(&args)),
        Some(Command::Attach(args)) => done(attach(&args)),
        Some(Command::Record { state, control }) => done(record(&control, state == OnOff::On)),
        Some(Command::Repeat { seq, count, concurrency, delay, wait, control }) => done(repeat(&control, seq, count, concurrency, delay, wait)),
        Some(Command::Compose(args)) => {
            if args.from.is_none() && args.request.is_none() && args.url.is_none() {
                Cli::command()
                    .error(
                        clap::error::ErrorKind::MissingRequiredArgument,
                        "nothing to send: say --from SEQ (a recorded exchange), --request FILE (a request written down), or at least --url URL",
                    )
                    .exit();
            }
            done(compose(&args))
        }
        Some(Command::Mark { session, seqs, bookmark, no_bookmark, highlight, no_highlight, strike, no_strike }) => {
            // `Some(true)` sets, `Some(false)` clears, `None` leaves as it is.
            let flag = |set: bool, clear: bool| if set { Some(true) } else if clear { Some(false) } else { None };
            let change = MarkChange {
                bookmark: flag(bookmark, no_bookmark),
                highlight: if no_highlight { Some(None) } else { highlight.map(Some) },
                strike: flag(strike, no_strike),
            };
            if change == MarkChange::default() {
                Cli::command()
                    .error(
                        clap::error::ErrorKind::MissingRequiredArgument,
                        "nothing to change: say --bookmark or --no-bookmark, --highlight COLOUR or --no-highlight, --strike or --no-strike",
                    )
                    .exit();
            }
            done(mark(&session, &seqs, &change))
        }
        Some(Command::Show { session, conns: true, .. }) => done(show_connections(&session)),
        Some(Command::Show { session, conn: Some(conn), .. }) => done(show_connection(&session, conn)),
        Some(Command::Show { session, seq, raw, ws, .. }) => done(show(&session, seq, raw, ws)),
        // Like grep: 0 when something matched, 1 when nothing did, 2 when it could not look.
        Some(Command::Grep { session, regex, body }) => match grep(&session, &regex, body) {
            Ok(true) => Ok(ExitCode::SUCCESS),
            Ok(false) => Ok(ExitCode::FAILURE),
            Err(e) => {
                eprintln!("geist: {e}");
                return ExitCode::from(2);
            }
        },
        Some(Command::Api { port, sessions }) => done(serve_api(port, &sessions)),
        Some(Command::Ca { command }) => done(ca(command)),
        Some(Command::Window { args }) => window(&args),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("geist: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The session a command was pointed at: a directory, or `latest`.
fn open_session(name: &str) -> io::Result<SessionReader> {
    if name == "latest" {
        let dir = session::latest_session_dir().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("no session in {}", session::default_sessions_dir().display()))
        })?;
        return Session::open(&dir);
    }
    Session::open(Path::new(name))
}

/// One index entry as `show` lists it: `seq  time  status  method  host  path  ms  bytes
/// proto`, a tunnel as `seq  time  tunnel  host  reason`.
fn list_line(entry: &IndexEntry) -> String {
    let text = |key: &str| entry.json.get(key).and_then(|v| v.as_str()).unwrap_or("-");
    let number = |key: &str| entry.json.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
    // `2026-11-29T15:04:05.000+01:00`: the time of day.
    let time = text("t").get(11..23).unwrap_or("-");
    if entry.kind == "tunnel" {
        return format!("{:>6}  {time}  tunnel  {}  {}", entry.seq, text("host"), text("reason"));
    }
    let status = match number("status") {
        0 => "---".to_string(),
        status => status.to_string(),
    };
    let url = text("url");
    let path = url.split_once("://").and_then(|(_, rest)| rest.find(['/', '?']).map(|at| &rest[at..])).unwrap_or(if url.contains("://") { "/" } else { url });
    // An exchange that never finished has no duration on record.
    let unfinished = entry.json.get("unfinished").is_some();
    let ms = if unfinished { "-".to_string() } else { number("ms").to_string() };
    let mut line = format!(
        "{:>6}  {time}  {status}  {}  {}  {path}  {ms} ms  {} B  {}",
        entry.seq,
        text("method"),
        text("host"),
        number("res_bytes"),
        text("proto")
    );
    if unfinished {
        line.push_str("  unfinished");
    } else if entry.json.get("incomplete").is_some() {
        line.push_str("  incomplete");
    }
    if let Some(error) = entry.json.get("err").and_then(|v| v.as_str()) {
        line.push_str("  error: ");
        line.push_str(error);
    }
    line
}

/// What `show` puts after the line of an exchange that is marked: `★` for a bookmark, the
/// colour's name for a highlight, `~struck~` for a strikethrough.
fn marks_suffix(mark: Option<&Mark>) -> String {
    let Some(mark) = mark else { return String::new() };
    let mut suffix = String::new();
    if mark.bookmark {
        suffix.push_str("  ★");
    }
    if let Some(colour) = &mark.highlight {
        suffix.push_str("  ");
        suffix.push_str(colour);
    }
    if mark.strike {
        suffix.push_str("  ~struck~");
    }
    suffix
}

/// The list as `show` prints it: one line per entry, with its marks.
fn listing<'a>(entries: impl Iterator<Item = &'a IndexEntry>, marks: &Marks) -> String {
    entries.map(|entry| list_line(entry) + &marks_suffix(marks.entries.get(&entry.seq)) + "\n").collect()
}

/// What `mark` changes of each exchange it is given. `None` leaves a mark as it is.
#[derive(Debug, Default, PartialEq)]
struct MarkChange {
    bookmark: Option<bool>,
    /// `Some(None)` takes the highlight off.
    highlight: Option<Option<String>>,
    strike: Option<bool>,
}

/// `mark`: changes the marks of the given exchanges and prints their lines as `show` has
/// them now. All of them or none: a number the session does not have is an error.
fn mark(session: &str, seqs: &[u64], change: &MarkChange) -> io::Result<()> {
    let reader = open_session(session)?;
    let entries = reader.entries()?;
    if let Some(missing) = seqs.iter().find(|seq| !entries.iter().any(|entry| entry.seq == **seq)) {
        let last = entries.last().map_or(0, |entry| entry.seq);
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("no exchange {missing} in {} (it has {} lines, the last is {last})", reader.dir().display(), entries.len())));
    }
    let marks = marks::update(reader.dir(), |marks| {
        for seq in seqs {
            let mark = marks.entries.entry(*seq).or_default();
            if let Some(bookmark) = change.bookmark {
                mark.bookmark = bookmark;
            }
            if let Some(highlight) = &change.highlight {
                mark.highlight = highlight.clone();
            }
            if let Some(strike) = change.strike {
                mark.strike = strike;
            }
        }
    })?;
    print(&listing(entries.iter().filter(|entry| seqs.contains(&entry.seq)), &marks))
}

/// `record on|off`: tells a running proxy, and says what it answered.
fn record(args: &ControlArgs, on: bool) -> io::Result<()> {
    let reply = control::request_json(&args.path(), &serde_json::json!({"cmd": "record", "on": on}))?;
    match reply.get("recording").and_then(|recording| recording.as_bool()) {
        Some(recording) if reply["ok"] == true => {
            println!("recording {}", if recording { "on" } else { "off" });
            Ok(())
        }
        _ => Err(io::Error::other(format!("the proxy did not switch recording; it answered {reply}"))),
    }
}

/// What a running proxy answered a command that makes it do something: the reply when it
/// is `ok`, else its `error` as the error.
fn asked(path: &Path, command: &serde_json::Value) -> io::Result<serde_json::Value> {
    let reply = control::request_json(path, command)?;
    if reply["ok"] == true {
        return Ok(reply);
    }
    Err(io::Error::other(match reply["error"].as_str() {
        Some(error) => error.to_string(),
        None => format!("the proxy answered {reply}"),
    }))
}

/// The session a running proxy records into.
fn session_of(path: &Path) -> io::Result<SessionReader> {
    let status = control::request(path, "status")?;
    let dir = status["session"].as_str().ok_or_else(|| io::Error::other(format!("the proxy did not say where its session is; it answered {status}")))?;
    Session::open(Path::new(dir))
}

/// Prints the exchanges the proxy began: their numbers, or, with `wait`, each as `show`
/// lists it once it has ended (in the order they began).
fn print_begun(path: &Path, seqs: &[u64], wait: bool) -> io::Result<()> {
    if !wait {
        return print(&seqs.iter().map(|seq| format!("{seq}\n")).collect::<String>());
    }
    let reader = session_of(path)?;
    let mut left = seqs;
    for round in 0u32.. {
        let entries = reader.entries()?;
        while let Some(entry) = left.first().and_then(|seq| entries.iter().find(|entry| entry.seq == *seq && entry.json.get("unfinished").is_none())) {
            print(&(list_line(entry) + "\n"))?;
            left = &left[1..];
        }
        if left.is_empty() {
            break;
        }
        // An exchange nobody will end is not waited for: once a second, is the proxy there?
        if round % 20 == 19 && control::request(path, "status").is_err() {
            return Err(io::Error::other(format!("the proxy stopped before exchange {} had ended", left[0])));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

/// `repeat`: has the running proxy send a recorded request again.
fn repeat(args: &ControlArgs, seq: u64, count: u32, concurrency: u32, delay_ms: u64, wait: bool) -> io::Result<()> {
    let path = args.path();
    let reply = asked(&path, &serde_json::json!({"cmd": "repeat", "seq": seq, "count": count, "concurrency": concurrency, "delay_ms": delay_ms}))?;
    let seqs: Vec<u64> = reply["seqs"].as_array().map(|seqs| seqs.iter().filter_map(|seq| seq.as_u64()).collect()).unwrap_or_default();
    print_begun(&path, &seqs, wait)
}

/// `NAME: VALUE` of `-H` taken apart: the name as written, the value without the blanks
/// around it.
fn header_arg(line: &str) -> io::Result<Header> {
    match line.split_once(':') {
        Some((name, value)) if !name.trim().is_empty() => Ok(Header::new(name.trim(), value.trim().as_bytes())),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("-H {line:?} is not a header line: write it as 'NAME: VALUE'"))),
    }
}

/// The request `compose` starts from: a recorded exchange of the running proxy's session,
/// a file, or nothing but a method.
fn compose_base(args: &ComposeArgs, path: &Path) -> io::Result<ComposeRequest> {
    if let Some(seq) = args.from {
        let reader = session_of(path)?;
        let raw = reader.raw(seq).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => io::Error::new(io::ErrorKind::NotFound, format!("no exchange {seq} in {}", reader.dir().display())),
            _ => e,
        })?;
        let body = match std::fs::read(reader.request_body_path(seq)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            body => body?,
        };
        return Ok(replay::from_record(&raw, body));
    }
    let Some(file) = &args.request else {
        return Ok(ComposeRequest { method: "GET".to_string(), url: String::new(), headers: Vec::new(), body: Vec::new(), proto: None });
    };
    let named = |e: &dyn std::fmt::Display| io::Error::new(io::ErrorKind::InvalidData, format!("--request {}: {e}", file.display()));
    let json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(file).map_err(|e| io::Error::new(e.kind(), format!("--request {}: {e}", file.display())))?).map_err(|e| named(&e))?;
    // The record of an exchange: its request, and the body that lies beside it.
    if json.get("req_headers").is_some() {
        let raw: session::RawExchange = serde_json::from_value(json).map_err(|e| named(&e))?;
        let body = match std::fs::read(file.with_extension("req")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            body => body?,
        };
        return Ok(replay::from_record(&raw, body));
    }
    ComposeRequest::from_json(&json).map_err(|e| named(&e))
}

/// `compose`: has the running proxy send a request made here.
fn compose(args: &ComposeArgs) -> io::Result<()> {
    let path = args.control.path();
    let mut request = compose_base(args, &path)?;
    if args.method.is_some() || args.url.is_some() {
        // Pseudo-headers of a recorded HTTP/2 request say what its method and URL were.
        request.headers.retain(|h| !h.name.starts_with(':'));
    }
    if let Some(method) = &args.method {
        request.method = method.clone();
    }
    if let Some(url) = &args.url {
        request.url = url.clone();
    }
    for name in &args.remove_header {
        request.headers.retain(|h| !h.name.eq_ignore_ascii_case(name));
    }
    for line in &args.headers {
        let line = header_arg(line)?;
        match request.headers.iter().position(|h| h.name.eq_ignore_ascii_case(&line.name)) {
            Some(at) => {
                let mut nth = 0;
                request.headers.retain(|h| !h.name.eq_ignore_ascii_case(&line.name) || std::mem::replace(&mut nth, 1) == 0);
                request.headers[at] = line;
            }
            None => request.headers.push(line),
        }
    }
    let body = match (&args.data, &args.data_file) {
        (Some(text), _) => Some(text.clone().into_bytes()),
        (None, Some(file)) => Some(std::fs::read(file).map_err(|e| io::Error::new(e.kind(), format!("--data-file {}: {e}", file.display())))?),
        (None, None) => None,
    };
    if let Some(body) = body {
        // A length that is stated follows the body; one that is not is the proxy's to add.
        for h in request.headers.iter_mut().filter(|h| h.name.eq_ignore_ascii_case("content-length")) {
            h.value = body.len().to_string().into_bytes();
        }
        request.body = body;
    }
    let mut command = serde_json::json!({"cmd": "compose", "request": request.to_json(), "identity": args.identity});
    if let (Some(seq), None) = (args.from, &args.identity) {
        command["from"] = seq.into();
    }
    let reply = asked(&path, &command)?;
    let seq = reply["seq"].as_u64().ok_or_else(|| io::Error::other(format!("the proxy did not say which exchange it began; it answered {reply}")))?;
    print_begun(&path, &[seq], args.wait)
}

/// `text` with every control character but line feed and tab made visible (`\x1b`): what a
/// site or a client sent must not be able to drive the terminal it is shown on (move the
/// cursor, set the title, rewrite what was printed above).
fn for_terminal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' | '\t' => out.push(c),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Writes to stdout; a reader that has gone away (`| head`) is not an error. On a terminal
/// the text goes through [`for_terminal`]; into a pipe or a file it is written as it is.
fn print(text: &str) -> io::Result<()> {
    let stdout = io::stdout();
    if stdout.is_terminal() {
        return print_exact(&for_terminal(text));
    }
    print_exact(text)
}

/// Writes to stdout exactly.
fn print_exact(text: &str) -> io::Result<()> {
    match io::stdout().write_all(text.as_bytes()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e),
        _ => Ok(()),
    }
}

fn show(session: &str, seq: Option<u64>, raw: bool, ws: bool) -> io::Result<()> {
    let reader = open_session(session)?;
    let entries = reader.entries()?;
    let Some(seq) = seq else {
        // Marks that cannot be read are set aside, and the list is shown without any.
        return print(&listing(entries.iter(), &marks::load(reader.dir())));
    };
    let entry = entries.iter().find(|entry| entry.seq == seq).ok_or_else(|| {
        let last = entries.last().map_or(0, |entry| entry.seq);
        io::Error::new(io::ErrorKind::NotFound, format!("no exchange {seq} in {} (it has {} lines, the last is {last})", reader.dir().display(), entries.len()))
    })?;
    if entry.kind != "http" {
        // A tunnel was not read: its index line is all there is.
        return print(&format!("{}\n", entry.line));
    }
    // --raw is the lossless record and is never touched (it is JSON: control characters in
    // it are already written as \u00XX).
    if raw {
        return print_exact(&reader.raw_json(seq)?);
    }
    if ws {
        return print(&reader.ws_text(seq)?);
    }
    print(&reader.detail(seq)?)
}

/// One client connection as `show --conns` lists it: `conn  client  site  ja4  http/2
/// fingerprint  identity`, a `-` for what there is none of, and at the end `not read` for a
/// tunnel that was passed through and `not TLS` for a connection without a ClientHello.
fn connection_line(record: &serde_json::Value) -> String {
    let text = |value: &serde_json::Value| value.as_str().unwrap_or("-").to_string();
    let hello = &record["client_hello"];
    // The site is the name the client asked for, where it gave one.
    let host = match hello["sni"].as_str() {
        Some(name) => name.to_string(),
        None => text(&record["target"]),
    };
    let identity = match (record["identity"]["kind"].as_str(), record["identity"]["profile"].as_str()) {
        (Some(kind @ ("nearest" | "profile")), Some(profile)) => format!("{kind}:{profile}"),
        (Some(kind), _) => kind.to_string(),
        (None, _) => "-".to_string(),
    };
    let mut line = format!(
        "{:>6}  {}  {host}  {}  {}  {identity}",
        record["conn"].as_u64().unwrap_or(0),
        text(&record["client"]),
        text(&hello["ja4"]),
        text(&record["h2"]["fingerprint"]),
    );
    if hello.is_null() {
        line.push_str("  not TLS");
    } else if record["intercepted"] != true {
        line.push_str("  not read");
    }
    line
}

fn show_connections(session: &str) -> io::Result<()> {
    let reader = open_session(session)?;
    let mut listing = String::new();
    for id in reader.connections()? {
        // A record that is being written anew this moment is whole all the same; one that
        // cannot be read is left out, not a reason to show none.
        if let Some(record) = reader.connection_json(id).ok().and_then(|json| serde_json::from_str::<serde_json::Value>(&json).ok()) {
            listing.push_str(&connection_line(&record));
            listing.push('\n');
        }
    }
    print(&listing)
}

fn show_connection(session: &str, id: u64) -> io::Result<()> {
    let reader = open_session(session)?;
    match reader.connection_text(id) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let ids = reader.connections()?;
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no connection {id} in {} (it has {}, the last is {})", reader.dir().display(), ids.len(), ids.last().copied().unwrap_or(0)),
            ))
        }
        text => print(&text?),
    }
}

fn grep(session: &str, pattern: &str, body: bool) -> io::Result<bool> {
    let invalid = |e: regex::Error| io::Error::new(io::ErrorKind::InvalidInput, e.to_string());
    let text = regex::Regex::new(pattern).map_err(invalid)?;
    // For bodies `\xNN` means that byte; a pattern that needs Unicode is taken as text.
    let bytes = regex::bytes::RegexBuilder::new(pattern)
        .unicode(false)
        .build()
        .or_else(|_| regex::bytes::Regex::new(pattern))
        .map_err(invalid)?;
    let reader = open_session(session)?;
    let mut found = false;
    for entry in reader.entries()? {
        let in_body = |path: std::path::PathBuf| std::fs::read(path).is_ok_and(|content| bytes.is_match(&content));
        let hit = text.is_match(&entry.line)
            || (entry.kind == "http"
                && (reader.detail(entry.seq).is_ok_and(|detail| text.is_match(&detail))
                    || (body && (in_body(reader.request_body_path(entry.seq)) || in_body(reader.response_body_path(entry.seq))))));
        if hit {
            found = true;
            print(&(list_line(&entry) + "\n"))?;
        }
    }
    Ok(found)
}

fn ca(command: CaCommand) -> io::Result<()> {
    match command {
        CaCommand::Init { dir } => {
            let path = dir.path();
            let existed = Ca::exists(&path);
            let ca = Ca::load_or_create(&path)?;
            warn_about(&ca);
            let cert = path.join("ca.pem");
            if existed {
                println!("certificate authority already exists: {}", cert.display());
            } else {
                println!("created certificate authority: {}", cert.display());
            }
            println!("common name: {}", ca.common_name());
            Ok(())
        }
        CaCommand::Install { dir } => {
            let ca = dir.existing()?;
            let cert = dir.path().join("ca.pem");
            println!("running: {}", trust::install_command(&cert)?);
            trust::install(&ca, &cert, &mut SystemRunner)?;
            println!("trusted: {}", ca.common_name());
            Ok(())
        }
        CaCommand::Uninstall { dir } => {
            let ca = dir.existing()?;
            println!("running: {}", trust::uninstall_command(&ca)?);
            trust::uninstall(&ca, &mut SystemRunner)?;
            println!("no longer trusted: {}", ca.common_name());
            Ok(())
        }
        CaCommand::Export { dir, out } => {
            let ca = dir.existing()?;
            match out {
                Some(file) => {
                    std::fs::write(&file, ca.cert_pem())?;
                    println!("wrote {}", file.display());
                }
                None => io::stdout().write_all(ca.cert_pem().as_bytes())?,
            }
            Ok(())
        }
    }
}

/// Asks the proxy to stop and returns when it says it has.
fn stop(args: &ControlArgs) -> io::Result<()> {
    let reply = control::request(&args.path(), "stop")?;
    if reply.get("ok").and_then(|ok| ok.as_bool()) != Some(true) {
        return Err(io::Error::other(format!("the proxy did not stop; it answered {reply}")));
    }
    println!("stopped");
    Ok(())
}

/// Says on stderr what is wrong with how the CA is kept.
fn warn_about(ca: &Ca) {
    for warning in ca.warnings() {
        eprintln!("warning: {warning}");
    }
}

fn attach(args: &ControlArgs) -> io::Result<()> {
    let path = args.path();
    eprintln!("attached to {}", path.display());
    control::attach(&path, |line| writeln!(io::stdout(), "{line}").is_ok())
}

const DEFAULT_HTTP_PORT: u16 = 8888;
const DEFAULT_SOCKS_PORT: u16 = 8889;

/// The two listen addresses as they will be bound. `listen` is `--listen` when given;
/// `socks` is `None` for no SOCKS5 port, `Some(None)` for one at its default, `Some(Some(_))`
/// for `--socks`. An address that was given is bound as given, also with `--lan`: only the
/// defaults move to every interface. Anything but this machine alone needs `--lan`.
/// The window is a program of its own, `geist-window`, so that this one builds and
/// runs without the window's toolkit. It lies next to this one.
const WINDOW_PROGRAM: &str = "geist-window";

/// Becomes the window: the program next to this one, with `args` as they were given.
fn window(args: &[String]) -> io::Result<ExitCode> {
    use std::os::unix::process::CommandExt;
    let program = std::env::current_exe()?.with_file_name(WINDOW_PROGRAM);
    if !program.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "the window is a program of its own, {WINDOW_PROGRAM}, and it is not where it belongs ({}): \
                 build it with `cargo build -p geist-window`",
                program.display()
            ),
        ));
    }
    // Only comes back when the program could not be started.
    let failed = std::process::Command::new(&program).args(args).exec();
    Err(io::Error::new(failed.kind(), format!("{}: {failed}", program.display())))
}

fn listen_addrs(listen: Option<SocketAddr>, socks: Option<Option<SocketAddr>>, lan: bool) -> io::Result<(SocketAddr, Option<SocketAddr>)> {
    let default = |port: u16| SocketAddr::new(IpAddr::V4(if lan { Ipv4Addr::UNSPECIFIED } else { Ipv4Addr::LOCALHOST }), port);
    let listen = listen.unwrap_or_else(|| default(DEFAULT_HTTP_PORT));
    let socks = socks.map(|given| given.unwrap_or_else(|| default(DEFAULT_SOCKS_PORT)));
    if lan {
        return Ok((listen, socks));
    }
    for (flag, addr) in [("--listen", Some(listen)), ("--socks", socks)] {
        if let Some(addr) = addr
            && !addr.ip().is_loopback()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{flag} {addr} is reachable from other machines; a proxy that reads TLS must be opened to the network \
                     on purpose: pass --lan as well, or use a 127.0.0.1 address"
                ),
            ));
        }
    }
    Ok((listen, socks))
}

/// What `run` says on stderr when a port is open to the network; nothing when both are on
/// this machine only.
fn network_warning(open: &[String], allow_local_targets: bool) -> Option<String> {
    if open.is_empty() {
        return None;
    }
    let mut text = format!(
        "warning: listening on {} without authentication. Anyone who can reach that address can send traffic through \
         this proxy: they reach every host this machine can reach, on the internet and on its networks (other machines on \
         the LAN, and this machine by its LAN address), as if they were this machine; and what they send is recorded \
         here in clear text.\n",
        open.join(" and ")
    );
    text.push_str(if allow_local_targets {
        "warning: --allow-local-targets: they also reach what listens on this machine's loopback interface (127.0.0.1, \
         ::1) and on link-local addresses."
    } else {
        "         Targets on loopback and link-local addresses are refused for them (--allow-local-targets lifts that); \
         clients on this machine itself are not restricted."
    });
    Some(text)
}

/// One index line as `run` prints it: `seq  status  method  url  ms`; for a switch of the
/// recording, that it was thrown.
fn exchange_line(index_line: &str) -> Option<String> {
    let entry: serde_json::Value = serde_json::from_str(index_line).ok()?;
    let text = |key: &str| entry.get(key).and_then(|v| v.as_str()).unwrap_or("-").to_string();
    let number = |key: &str| entry.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
    match text("kind").as_str() {
        "tunnel" => return Some(format!("{:>6}  tunnel  {}  {}  {} ms", number("seq"), text("host"), text("reason"), number("ms"))),
        "recording" => return Some(format!("        recording {}", if entry.get("on").and_then(|on| on.as_bool()) == Some(true) { "on" } else { "off: what begins from here on is not recorded" })),
        // An exchange is printed once, when it has ended; a connection is not an exchange.
        "begin" | "conn" | "ws" => return None,
        _ => {}
    }
    let status = match number("status") {
        0 => "ERR".to_string(),
        status => status.to_string(),
    };
    let mut line = format!("{:>6}  {status}  {}  {}  {} ms", number("seq"), text("method"), text("url"), number("ms"));
    if entry.get("incomplete").is_some() {
        line.push_str("  incomplete");
    }
    if let Some(error) = entry.get("err").and_then(|v| v.as_str()) {
        line.push_str("  error: ");
        line.push_str(error);
    }
    Some(line)
}

fn run(args: RunArgs) -> io::Result<()> {
    let (listen, socks) = listen_addrs(args.listen, (!args.no_socks).then_some(args.socks), args.lan)?;
    let network = [Some(listen), socks].into_iter().flatten().filter(|addr| !addr.ip().is_loopback()).map(|a| a.to_string()).collect::<Vec<_>>();
    let extra_roots_pem = match &args.upstream_ca {
        Some(file) => Some(
            std::fs::read_to_string(file).map_err(|e| io::Error::new(e.kind(), format!("--upstream-ca {}: {e}", file.display())))?,
        ),
        None => None,
    };
    let cfg = Config {
        listen,
        socks,
        ca_dir: args.ca.path(),
        session_dir: args.session.clone().unwrap_or_else(session::new_session_dir),
        upstream: UpstreamConfig {
            identity: identity_of(args.identity, args.profile.as_deref()).map_err(io::Error::other)?,
            proxy: args.upstream_proxy.clone(),
            extra_roots_pem,
            connect_timeout: Duration::from_secs(30),
        },
        passthrough: args.passthrough.clone(),
        focus: args.focus.clone(),
        probe: match args.probe {
            ProbeArg::Rustls => Probe::Rustls,
            ProbeArg::Off => Probe::Off,
        },
        control: args.control.clone().map_or(Control::PerPort, Control::At),
        limits: Limits { max_connections: args.max_connections, ..Limits::default() },
        local_targets: if args.allow_local_targets { LocalTargets::Always } else { LocalTargets::FromLoopbackOnly },
        api: args.api.map(api_addr),
    };
    if let Some(warning) = network_warning(&network, args.allow_local_targets) {
        eprintln!("{warning}");
    }

    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    runtime.block_on(async {
        let running = Proxy::start(cfg).await?;
        warn_about(running.ca());
        let mut lines = running.session().subscribe();
        println!("geist {}", env!("CARGO_PKG_VERSION"));
        println!("http proxy   {}", running.http_addr());
        if let Some(socks) = running.socks_addr() {
            println!("socks5       {socks}");
        }
        println!("session      {}", running.session().dir().display());
        if let Some(control) = running.control_path() {
            println!("control      {}", control.display());
        }
        if let Some(api) = running.api_addr() {
            println!("data api     http://{api}");
        }
        // `mirror`, `profile:NAME` or `plain`, and the upstream proxy after it.
        let upstream = running.upstream_label();
        match upstream.strip_prefix("mirror") {
            Some(via) => println!("upstream     mirror (nearest profile when a client cannot be mirrored){via}"),
            None => println!("upstream     {upstream}"),
        }
        // Whether clients trust it is theirs to arrange: `geist ca install`.
        println!("ca           {} ({})", args.ca.path().join("ca.pem").display(), running.ca().common_name());

        let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        loop {
            tokio::select! {
                line = lines.recv() => match line {
                    // URLs and error texts come from clients and sites.
                    Ok(line) => {
                        if let Some(text) = exchange_line(&line) {
                            let _ = print(&format!("{text}\n"));
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => println!("        ({missed} lines not shown: see the session)"),
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                },
                _ = running.stopped() => return Ok(()),
                _ = tokio::signal::ctrl_c() => break,
                _ = terminate.recv() => break,
            }
        }
        running.stop().await;
        io::Result::Ok(())
    })?;
    // Connections of the upstream client may still be winding down; do not wait for them.
    runtime.shutdown_background();
    Ok(())
}

/// Where the Data API listens: this machine only, whatever the port.
fn api_addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

/// `api`: serves stored sessions until interrupted. Nothing is written to them.
fn serve_api(port: u16, sessions: &[String]) -> io::Result<()> {
    let dirs = sessions.iter().map(|name| open_session(name).map(|reader| reader.dir().to_path_buf())).collect::<io::Result<Vec<_>>>()?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        let server = api::serve(api_addr(port), dirs.clone(), api::Options::default())?;
        println!("geist {}", env!("CARGO_PKG_VERSION"));
        for (i, dir) in dirs.iter().enumerate() {
            println!("session      {}{}", dir.display(), if i + 1 == dirs.len() { "  (active)" } else { "" });
        }
        println!("data api     http://{}", server.addr());
        let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
        server.stop().await;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_identity_is_the_mirror_unless_a_profile_or_none_is_asked_for() {
        let run = |args: &[&str]| match Cli::try_parse_from([&["geist", "run"], args].concat()).map(|cli| cli.command) {
            Ok(Some(Command::Run(args))) => identity_of(args.identity, args.profile.as_deref()),
            _ => panic!("{args:?} is not a `run`"),
        };
        assert_eq!(run(&[]), Ok(Identity::Mirror));
        assert_eq!(run(&["--identity", "mirror"]), Ok(Identity::Mirror));
        assert_eq!(run(&["--identity", "plain"]), Ok(Identity::Plain));
        // `--profile` keeps its meaning: that profile, for every client.
        assert_eq!(run(&["--profile", "firefox_151"]), Ok(Identity::Profile("firefox_151".into())));
        assert_eq!(run(&["--identity", "profile", "--profile", "firefox_151"]), Ok(Identity::Profile("firefox_151".into())));
        assert_eq!(run(&["--identity", "profile"]), Ok(Identity::Profile(DEFAULT_PROFILE.into())));
        // Beside an identity that has no profile it would name nothing: refused, not dropped.
        for kind in ["mirror", "plain"] {
            let refused = run(&["--identity", kind, "--profile", "firefox_151"]).unwrap_err();
            assert!(refused.contains("--profile firefox_151") && refused.contains(&format!("--identity {kind}")), "{refused}");
        }
        assert!(Cli::try_parse_from(["geist", "run", "--identity", "chrome"]).is_err());
    }

    #[test]
    fn the_data_api_is_off_unless_asked_for_and_on_port_7777_unless_told() {
        let run = |args: &[&str]| match Cli::try_parse_from([&["geist", "run"], args].concat()).map(|cli| cli.command) {
            Ok(Some(Command::Run(args))) => args.api,
            _ => panic!("{args:?} is not a `run`"),
        };
        assert_eq!(run(&[]), None);
        assert_eq!(run(&["--api"]), Some(7777));
        assert_eq!(run(&["--api", "--no-socks"]), Some(7777));
        assert_eq!(run(&["--api", "9000"]), Some(9000));
        assert_eq!(run(&["--api=9001", "--lan"]), Some(9001));
        // On this machine only, also when the proxy itself is open to the network.
        assert_eq!(api_addr(9001).to_string(), "127.0.0.1:9001");
        // An address is not a port: there is no way to name another interface.
        assert!(Cli::try_parse_from(["geist", "run", "--api", "0.0.0.0:7777"]).is_err());
        match Cli::try_parse_from(["geist", "api", "a", "b"]).map(|cli| cli.command) {
            Ok(Some(Command::Api { port, sessions })) => assert_eq!((port, sessions), (7777, vec!["a".to_string(), "b".to_string()])),
            _ => panic!("`api a b` is not an `api`"),
        }
        assert!(Cli::try_parse_from(["geist", "api"]).is_err());
    }

    #[test]
    fn a_marked_line_ends_with_its_marks() {
        assert_eq!(marks_suffix(None), "");
        assert_eq!(marks_suffix(Some(&Mark::default())), "");
        assert_eq!(marks_suffix(Some(&Mark { bookmark: true, ..Mark::default() })), "  ★");
        assert_eq!(marks_suffix(Some(&Mark { highlight: Some("pink".into()), strike: true, ..Mark::default() })), "  pink  ~struck~");
        assert_eq!(marks_suffix(Some(&Mark { bookmark: true, highlight: Some("red".into()), strike: true })), "  ★  red  ~struck~");
    }

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn only_lan_opens_the_listeners_to_the_network() {
        let (http, socks) = (addr("127.0.0.1:8888"), addr("127.0.0.1:8889"));
        // Nothing given: this machine only.
        assert_eq!(listen_addrs(None, Some(None), false).unwrap(), (http, Some(socks)));
        assert_eq!(listen_addrs(None, None, false).unwrap(), (http, None));
        assert_eq!(listen_addrs(Some(addr("[::1]:9000")), None, false).unwrap(), (addr("[::1]:9000"), None));
        // --lan moves the defaults to every interface, on their ports.
        assert_eq!(listen_addrs(None, Some(None), true).unwrap(), (addr("0.0.0.0:8888"), Some(addr("0.0.0.0:8889"))));
        // An address that was given is the address that is bound, with --lan too: asking for
        // one interface must never open all of them.
        let one = addr("192.168.1.5:8888");
        assert_eq!(listen_addrs(Some(one), Some(Some(addr("192.168.1.5:9999"))), true).unwrap(), (one, Some(addr("192.168.1.5:9999"))));
        assert_eq!(listen_addrs(Some(http), Some(Some(socks)), true).unwrap(), (http, Some(socks)));
        assert_eq!(listen_addrs(Some(one), Some(None), true).unwrap(), (one, Some(addr("0.0.0.0:8889"))));
        // Without --lan nothing but this machine.
        for (listen, socks) in [("0.0.0.0:8888", None), ("192.168.1.5:8888", None), ("127.0.0.1:8888", Some("0.0.0.0:8889"))] {
            let error = listen_addrs(Some(addr(listen)), socks.map(|s| Some(addr(s))), false).unwrap_err().to_string();
            assert!(error.contains("--lan"), "{error}");
        }
    }

    #[test]
    fn the_network_warning_says_what_others_can_reach() {
        assert_eq!(network_warning(&[], false), None);
        assert_eq!(network_warning(&[], true), None);
        let warning = network_warning(&["0.0.0.0:8888".to_string(), "0.0.0.0:8889".to_string()], false).unwrap();
        assert!(warning.contains("0.0.0.0:8888 and 0.0.0.0:8889"), "{warning}");
        assert!(warning.contains("without authentication") && warning.contains("other machines on the LAN"), "{warning}");
        assert!(warning.contains("loopback and link-local addresses are refused") && warning.contains("--allow-local-targets"), "{warning}");
        let lifted = network_warning(&["192.168.1.5:8888".to_string()], true).unwrap();
        assert!(lifted.contains("they also reach what listens on this machine's loopback"), "{lifted}");
    }

    #[test]
    fn control_characters_are_made_visible_for_a_terminal() {
        assert_eq!(for_terminal("plain\n\ttext é 日本\n"), "plain\n\ttext é 日本\n");
        assert_eq!(for_terminal("\x1b[2J\x1b]0;title\x07"), "\\x1b[2J\\x1b]0;title\\x07");
        assert_eq!(for_terminal("a\rb\x08\x7f\u{9b}31m"), "a\\x0db\\x08\\x7f\\x9b31m");
    }

    #[test]
    fn run_prints_one_line_per_index_line() {
        let http = r#"{"seq":7,"kind":"http","method":"GET","url":"https://a.test/x","status":200,"ms":12}"#;
        assert_eq!(exchange_line(http).unwrap(), "     7  200  GET  https://a.test/x  12 ms");
        let failed = r#"{"seq":8,"kind":"http","method":"GET","url":"https://a.test/x","status":0,"ms":3,"err":"refused"}"#;
        assert_eq!(exchange_line(failed).unwrap(), "     8  ERR  GET  https://a.test/x  3 ms  error: refused");
        assert!(exchange_line(r#"{"seq":8,"kind":"begin","method":"GET","url":"https://a.test/x"}"#).is_none());
        let tunnel = r#"{"seq":9,"kind":"tunnel","host":"a.test:443","reason":"passthrough","ms":40}"#;
        assert_eq!(exchange_line(tunnel).unwrap(), "     9  tunnel  a.test:443  passthrough  40 ms");
        // A connection's line is for whoever reads the index: `run` prints exchanges.
        assert!(exchange_line(r#"{"kind":"conn","conn":1,"client":"127.0.0.1:1","host":"a.test","ja4":"t13d"}"#).is_none());
        assert!(exchange_line(r#"{"kind":"ws","seq":7,"event":"open","extensions":""}"#).is_none());
        assert!(exchange_line(r#"{"kind":"ws","seq":7,"event":"close","frames_in":1,"frames_out":1,"bytes_in":5,"bytes_out":5,"code":1000,"reason":""}"#).is_none());
        assert!(exchange_line("not json").is_none());
        // The switch is said, so that a gap in what scrolls by is no riddle.
        assert_eq!(exchange_line(r#"{"kind":"recording","on":false}"#).unwrap(), "        recording off: what begins from here on is not recorded");
        assert_eq!(exchange_line(r#"{"kind":"recording","on":true}"#).unwrap(), "        recording on");
    }
}
