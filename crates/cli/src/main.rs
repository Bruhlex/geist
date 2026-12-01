//! `geist`: the command line of Geist.

use std::io::{self, IsTerminal, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use geist_core::api;
use geist_core::bridge;
use geist_core::http1::Header;
use geist_core::marks::{self, Mark, Marks};
use geist_core::replay::{self, ComposeRequest};
use geist_core::rules::{Block, BlockAction, Breakpoint, Dns, MapLocal, MapRemote, Match, Op, Rewrite, Rules, Step, Throttle, ThrottlePreset, Toggle, What, Where};
use geist_core::trust::{self, SystemRunner};
use geist_core::upstream::{DEFAULT_PROFILE, Identity, UpstreamConfig};
use geist_core::session::{IndexEntry, Session, SessionReader};
use geist_core::{Ca, Config, Control, Limits, LocalTargets, Probe, Proxy, autosave, caserve, control, default_config_dir, qr, replica, session, sysproxy, wg};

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
    /// The rules by which the proxy changes traffic: the block list, Map Local, Map
    /// Remote, Rewrite, No Caching, Block Cookies, Throttle, DNS (breakpoints: `breakpoint`). They are a running proxy's (set at once, and written to its rule file),
    /// or, with --file, a rule file's
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
    /// Breakpoints: hold what matches a pattern before it is sent, or before it is
    /// delivered; look at what is held, change it, let it go on or end it
    Breakpoint {
        #[command(subcommand)]
        command: BreakpointCommand,
    },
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
    /// Write exchanges of a session out: as HAR 1.2 (a file browsers and other tools read),
    /// or one request as a cURL command
    Export {
        #[command(subcommand)]
        command: ExportCommand,
    },
    /// Read a HAR file into a new session directory, which `show`, `grep`, the Data API and
    /// the window then read as any other (it was recorded by nobody: read-only)
    Import {
        #[command(subcommand)]
        command: ImportCommand,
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
    /// Point this machine's network settings at a running proxy, or put back what they were
    SystemProxy {
        #[command(subcommand)]
        command: SystemProxyCommand,
    },
    /// The bridge to the Chrome extension: its token, whether an extension is connected, and
    /// what the extension can be asked from here
    Bridge {
        #[command(subcommand)]
        command: BridgeCommand,
    },
    /// Devices that join the proxy as WireGuard peers (a phone, with no proxy setting of
    /// its own): see `run --wireguard`
    Wireguard {
        #[command(subcommand)]
        command: WireguardCommand,
    },
    /// A browser on this machine through the running proxy, HTTP/3 included: Google Chrome
    /// (or Chromium) started by the proxy with a profile of its own, every host it looks up
    /// sent to the proxy's port, the proxy's CA pinned. Never your own Chrome profile
    Browser {
        #[command(subcommand)]
        command: BrowserCommand,
    },
    /// Open the window: on a session directory, on the proxy that is running, or with a proxy of its own
    Window {
        /// Handed to the window as they are: [SESSION_DIR] [--control PATH] [--listen ADDR]
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, value_name = "ARGS")]
        args: Vec<String>,
    },
}

#[derive(Subcommand)]
enum ExportCommand {
    /// HAR 1.2, as browsers write it, with what only the proxy knows under `_geist`: every
    /// exchange of the session, or those named (tunnels are no exchanges). To standard
    /// output, or into a file. It holds cookies and passwords in clear text, as the session does
    Har {
        /// A session directory, or `latest` for the one started last
        session: String,
        /// Only these exchanges, by their number in the list
        #[arg(value_name = "SEQ")]
        seqs: Vec<u64>,
        /// Write it here (only you can read it) instead of to standard output
        #[arg(short = 'o', long = "output", value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// The request of one exchange as a cURL command: what the window's "Copy as cURL" copies
    Curl {
        /// A session directory, or `latest` for the one started last
        session: String,
        #[arg(value_name = "SEQ")]
        seq: u64,
    },
}

#[derive(Subcommand)]
enum ImportCommand {
    /// A HAR file (from a browser, or from `export har`) as a new session: one exchange per
    /// entry, its client `imported`. A file over 512 MiB is not read, a body over 64 MiB is
    /// left out
    Har {
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// The new session's directory: not there yet, or empty [default: beside the
        /// recorded sessions, <time>-<pid>-imported]
        #[arg(short = 'o', long = "output", value_name = "SESSION_DIR")]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum BrowserCommand {
    /// Start a browser through the running proxy (one at a time). Its TCP and its QUIC go to
    /// the proxy's HTTP port on 127.0.0.1 (the `--h3` listener is switched on there when the
    /// proxy has none); changing the hosts that may speak HTTP/3 takes a new launch
    Launch {
        /// The browser's program, or its app bundle [default: Google Chrome, else Chromium,
        /// in Applications]
        #[arg(long, value_name = "PATH")]
        chrome: Option<PathBuf>,
        /// Real behaviour (the default mode): these hosts may switch to HTTP/3 when their site
        /// offers it (Alt-Svc), as Chrome does; every other host stays on TCP [default: the
        /// hosts whose responses offered HTTP/3 in this run, and those of the last launch]
        #[arg(long, value_name = "HOST,…", value_delimiter = ',', conflicts_with = "h3_all")]
        h3_hosts: Option<Vec<String>>,
        /// HTTP/3 everywhere: every https site over QUIC from its first request, with no
        /// fallback to TCP when that fails
        #[arg(long)]
        h3_all: bool,
        /// When the profile's browser is another running proxy's (two proxies on one
        /// configuration directory): end it and take the profile over, instead of refusing
        #[arg(long)]
        take_over: bool,
        /// The page to open [default: about:blank]
        url: Option<String>,
        #[command(flatten)]
        control: ControlArgs,
    },
    /// Quit the browser the running proxy launched: SIGTERM, then whatever is left of it
    /// (processes that name its profile as theirs)
    Quit(ControlArgs),
    /// Whether the running proxy has a browser running, and what a launch would take
    Status(ControlArgs),
}

#[derive(Subcommand)]
enum WireguardCommand {
    /// The devices: each has a name, a key pair the proxy made for it and an address in
    /// the tunnel. A proxy that is running with these devices is told of every change at
    /// once; without one the state file (`wireguard.json` in the CA's directory) is changed
    Peer {
        #[command(subcommand)]
        command: PeerCommand,
    },
}

/// Whose devices a `wireguard peer` command works on.
#[derive(Args)]
struct PeersAt {
    #[command(flatten)]
    ca: CaDir,
    #[command(flatten)]
    control: ControlArgs,
}

/// What a profile names as the proxy's address.
#[derive(Args)]
struct EndpointArg {
    /// Where the device reaches the proxy, as its profile will name it [default: what the
    /// running proxy was started with, else this machine's address on the network with the
    /// default route; port: the running proxy's, else 51820]
    #[arg(long, value_name = "HOST[:PORT]")]
    wireguard_host: Option<String>,
}

#[derive(Subcommand)]
enum PeerCommand {
    /// Make a device and print its profile as a QR code for the WireGuard app to scan.
    /// The code holds the device's private key
    Add {
        /// What to call it: 1 to 32 letters, digits, spaces and . _ -
        name: String,
        /// The QR code for a terminal that writes dark on light
        #[arg(long)]
        invert: bool,
        #[command(flatten)]
        endpoint: EndpointArg,
        #[command(flatten)]
        at: PeersAt,
    },
    /// List the devices
    List {
        #[command(flatten)]
        at: PeersAt,
    },
    /// Remove a device: it is cut off at once
    Remove {
        name: String,
        #[command(flatten)]
        at: PeersAt,
    },
    /// Print a device's profile: as text, as a QR code (--qr) or into a PNG file (--png).
    /// Each of them holds the device's private key
    Show {
        name: String,
        /// A QR code on the terminal, for the WireGuard app to scan
        #[arg(long, conflicts_with = "png")]
        qr: bool,
        /// A QR code as a PNG file, which only you can read (mode 0600)
        #[arg(long, value_name = "FILE")]
        png: Option<PathBuf>,
        /// With --qr: for a terminal that writes dark on light
        #[arg(long, requires = "qr")]
        invert: bool,
        #[command(flatten)]
        endpoint: EndpointArg,
        #[command(flatten)]
        at: PeersAt,
    },
}

/// Whose rules a `rules` command works on.
#[derive(Args)]
struct RulesAt {
    /// Work on this rule file instead of a running proxy's rules (a proxy that is running
    /// reads its file only when it starts)
    #[arg(long, value_name = "PATH", conflicts_with_all = ["control", "port"])]
    file: Option<PathBuf>,
    #[command(flatten)]
    control: ControlArgs,
}

#[derive(Subcommand)]
enum RulesCommand {
    /// Print the rule set: JSON, as the rule file has it
    Show {
        #[command(flatten)]
        at: RulesAt,
    },
    /// Replace the rule set with the one in a file. Every rule is checked first: when one
    /// is wrong it is named, and nothing changes
    Set {
        /// A rule file, or `-` for standard input
        #[arg(value_name = "FILE")]
        from: PathBuf,
        #[command(flatten)]
        at: RulesAt,
    },
    /// Open the rule set in $VISUAL or $EDITOR and set what is saved there
    Edit {
        #[command(flatten)]
        at: RulesAt,
    },
    /// The block list: requests that are answered 403, or dropped, instead of being sent
    Block {
        #[command(subcommand)]
        command: BlockCommand,
    },
    /// Map Local: requests that are answered with a file of this machine instead of
    /// being sent
    MapLocal {
        #[command(subcommand)]
        command: MapLocalCommand,
    },
    /// Map Remote: requests that are sent to another site than the one they name
    MapRemote {
        #[command(subcommand)]
        command: MapRemoteCommand,
    },
    /// Rewrite: requests and responses that are changed on their way: a header, the URL,
    /// the query, the body, the status
    Rewrite {
        #[command(subcommand)]
        command: RewriteCommand,
    },
    /// No Caching: requests go out without their validators and ask for a fresh answer,
    /// responses come back without what a cache keeps them by
    NoCaching {
        state: OnOff,
        #[command(flatten)]
        at: RulesAt,
    },
    /// Block Cookies: `Cookie` is taken out of requests, `Set-Cookie` out of responses
    BlockCookies {
        state: OnOff,
        #[command(flatten)]
        at: RulesAt,
    },
    /// Throttle: a slower network for every host (or what --only matches): one of Chrome
    /// DevTools' presets, or numbers of your own (`custom`). Bandwidth per direction, and a
    /// latency added once per request before its response
    Throttle {
        /// fast-4g, slow-4g, 3g (Chrome DevTools' presets), custom (--down, --up, --latency),
        /// off, or on (back on as it was)
        #[arg(value_name = "SETTING")]
        setting: ThrottleArg,
        /// From the site to the client, in kbit/s (0: not limited) [default: as it was]
        #[arg(long, value_name = "KBPS")]
        down: Option<u64>,
        /// From the client to the site, in kbit/s (0: not limited) [default: as it was]
        #[arg(long, value_name = "KBPS")]
        up: Option<u64>,
        /// Added once per request, before its response, in milliseconds [default: as it was]
        #[arg(long, value_name = "MS")]
        latency: Option<u64>,
        /// Only what matches this pattern (`[scheme://]host[:port][/path][?query]`);
        /// repeatable, and in place of the patterns it had
        #[arg(long = "only", value_name = "PATTERN", conflicts_with = "every_host")]
        only: Vec<String>,
        /// For every host again
        #[arg(long)]
        every_host: bool,
        /// One bandwidth for all the connections to a host together
        #[arg(long, conflicts_with = "per_connection")]
        per_host: bool,
        /// Each connection a bandwidth of its own (the default)
        #[arg(long)]
        per_connection: bool,
        #[command(flatten)]
        at: RulesAt,
    },
    /// DNS spoofing: a name (with wildcards) that resolves to another address, or to another
    /// name's addresses, wherever the proxy looks it up — and for WireGuard devices, in what
    /// its DNS answers them
    Dns {
        #[command(subcommand)]
        command: DnsCommand,
    },
}

#[derive(Subcommand)]
enum DnsCommand {
    /// Resolve HOST (`*.shop.example`: every name below it) to TO: an address
    /// (`127.0.0.1`, `::1`) or a name, resolved in its place
    Add {
        #[arg(value_name = "HOST")]
        host: String,
        #[arg(value_name = "TO")]
        to: String,
        #[command(flatten)]
        at: RulesAt,
    },
    /// List the DNS rules, each with its id (`dns#N`)
    List {
        #[command(flatten)]
        at: RulesAt,
    },
    /// Remove the rule `dns#N`. The rules after it move up by one
    Remove {
        #[arg(value_name = "N")]
        n: usize,
        #[command(flatten)]
        at: RulesAt,
    },
}

/// What `rules throttle` sets.
#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ThrottleArg {
    Off,
    On,
    #[value(name = "fast-4g")]
    Fast4g,
    #[value(name = "slow-4g")]
    Slow4g,
    #[value(name = "3g")]
    ThreeG,
    Custom,
}

#[derive(Subcommand)]
enum BlockCommand {
    /// Block what matches a pattern: `[scheme://]host[:port][/path][?query]`, where `*`
    /// is any run of characters (`*.ads.example`, `example.com/track/*`)
    Add {
        #[arg(value_name = "HOST_OR_URL_PATTERN")]
        pattern: String,
        /// Close the connection without an answer instead of answering 403
        #[arg(long)]
        drop: bool,
        #[command(flatten)]
        at: RulesAt,
    },
    /// List the block rules, each with its id (`block#N`)
    List {
        #[command(flatten)]
        at: RulesAt,
    },
    /// Remove the block rule `block#N`. The rules after it move up by one
    Remove {
        #[arg(value_name = "N")]
        n: usize,
        #[command(flatten)]
        at: RulesAt,
    },
}

#[derive(Subcommand)]
enum MapLocalCommand {
    /// Answer what matches a pattern (`[scheme://]host[:port][/path][?query]`, `*` any run
    /// of characters) from PATH: a file, or a directory under which what follows the
    /// pattern's fixed part is looked up (`example.com/static/*` and `./build`:
    /// `/static/css/app.css` is `./build/css/app.css`)
    Add {
        #[arg(value_name = "PATTERN")]
        pattern: String,
        /// A file or a directory; kept as an absolute path
        #[arg(value_name = "PATH")]
        path: PathBuf,
        /// The status of the answer
        #[arg(long, value_name = "N", default_value_t = 200)]
        status: u16,
        /// The content type of the answer [default: by the file's extension]
        #[arg(long, value_name = "T")]
        content_type: Option<String>,
        #[command(flatten)]
        at: RulesAt,
    },
    /// List the Map Local rules, each with its id (`map_local#N`)
    List {
        #[command(flatten)]
        at: RulesAt,
    },
    /// Remove the rule `map_local#N`. The rules after it move up by one
    Remove {
        #[arg(value_name = "N")]
        n: usize,
        #[command(flatten)]
        at: RulesAt,
    },
}

#[derive(Subcommand)]
enum MapRemoteCommand {
    /// Send what matches a pattern to TO instead (`http[s]://host[:port][/prefix]`): its
    /// scheme, host and port; a path in it takes the place of the pattern's fixed part,
    /// without one the request's path stays
    Add {
        #[arg(value_name = "PATTERN")]
        pattern: String,
        #[arg(value_name = "TO")]
        to: String,
        /// Leave the Host header (HTTP/2: :authority) as the client sent it
        #[arg(long)]
        keep_host: bool,
        #[command(flatten)]
        at: RulesAt,
    },
    /// List the Map Remote rules, each with its id (`map_remote#N`)
    List {
        #[command(flatten)]
        at: RulesAt,
    },
    /// Remove the rule `map_remote#N`. The rules after it move up by one
    Remove {
        #[arg(value_name = "N")]
        n: usize,
        #[command(flatten)]
        at: RulesAt,
    },
}

#[derive(Subcommand)]
enum BreakpointCommand {
    /// Hold what matches a pattern (`[scheme://]host[:port][/path][?query]`, `*` any run
    /// of characters): at the request unless said otherwise
    Add {
        #[arg(value_name = "PATTERN")]
        pattern: String,
        /// Hold the request before anything of it is sent to the site
        #[arg(long)]
        request: bool,
        /// Hold the response before anything of it is delivered to the client
        #[arg(long)]
        response: bool,
        #[command(flatten)]
        at: RulesAt,
    },
    /// List the breakpoints, each with its id (`breakpoints#N`)
    List {
        #[command(flatten)]
        at: RulesAt,
    },
    /// Remove the breakpoint `breakpoints#N`. The ones after it move up by one
    Remove {
        #[arg(value_name = "N")]
        n: usize,
        #[command(flatten)]
        at: RulesAt,
    },
    /// List the exchanges a running proxy holds now: `ID  phase  #SEQ  …`
    Held {
        /// As JSON, as the control socket lists them, each with its `head` (what an edit
        /// can change) and its body as `body_b64` (asked for by itself: the control
        /// socket's list gives only its length)
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        control: ControlArgs,
    },
    /// Let a held exchange go on: as it is, or changed
    Resume {
        /// As `breakpoint held` lists it
        #[arg(value_name = "ID")]
        id: u64,
        /// A file with the changes (`-`: standard input), as JSON: any of "method",
        /// "url" (at the request), "status" (at the response), "headers" ([["name",
        /// "value"], …], all of them) and "body_b64" — the `head` of `held --json`, edited
        #[arg(long, value_name = "FILE")]
        edit: Option<PathBuf>,
        #[command(flatten)]
        control: ControlArgs,
    },
    /// End a held exchange where it is: nothing more of it is sent anywhere
    Abort {
        #[arg(value_name = "ID")]
        id: u64,
        #[command(flatten)]
        control: ControlArgs,
    },
}

#[derive(Subcommand)]
enum RewriteCommand {
    /// Change what matches a pattern (`[scheme://]host[:port][/path][?query]`, `*` any run
    /// of characters) by one step: say where (--request or --response), what (--header,
    /// --url, --query, --body, --status) and how (--set, --add, --remove, --replace).
    /// A rule of several steps is written with `rules edit`; every rule that matches a
    /// request is applied, in the order of the list
    Add {
        #[arg(value_name = "PATTERN")]
        pattern: String,
        /// The step works on the request, before it leaves
        #[arg(long)]
        request: bool,
        /// The step works on the response, before it is delivered
        #[arg(long)]
        response: bool,
        /// On the header lines (of --name; --replace without a name: of every line)
        #[arg(long)]
        header: bool,
        /// On the URL of the request
        #[arg(long)]
        url: bool,
        /// On the query of the request's URL, pair by pair
        #[arg(long)]
        query: bool,
        /// On the body: read whole (up to 4 MiB) and, when it is compressed, decoded
        #[arg(long)]
        body: bool,
        /// On the status of the response
        #[arg(long)]
        status: bool,
        /// Give it --value: one line (or pair) of --name, the first where it stands
        #[arg(long)]
        set: bool,
        /// Append --value: a line or pair of --name at the end, or to the body
        #[arg(long)]
        add: bool,
        /// Drop the lines or pairs of --name (with --find: those whose value holds it);
        /// of a body, what --find finds
        #[arg(long)]
        remove: bool,
        /// Put --value in place of what --find finds
        #[arg(long)]
        replace: bool,
        /// The header's or the query parameter's name
        #[arg(long, value_name = "N")]
        name: Option<String>,
        /// The text to look for
        #[arg(long, value_name = "F")]
        find: Option<String>,
        /// --find is a regular expression; --value may name its groups ($1, ${name})
        #[arg(long)]
        regex: bool,
        /// The new text
        #[arg(long, value_name = "V", allow_hyphen_values = true)]
        value: Option<String>,
        #[command(flatten)]
        at: RulesAt,
    },
    /// List the rewrite rules, each with its id (`rewrite#N`) and its steps
    List {
        #[command(flatten)]
        at: RulesAt,
    },
    /// Remove the rule `rewrite#N`. The rules after it move up by one
    Remove {
        #[arg(value_name = "N")]
        n: usize,
        #[command(flatten)]
        at: RulesAt,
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

#[derive(Subcommand)]
enum BridgeCommand {
    /// Where a running proxy's bridge listens, whether an extension is connected, and what
    /// the extension last said of itself
    Status(ControlArgs),
    /// Print the token to paste into the extension's options (made when there is none)
    Token {
        /// Replace the token: every extension paired with the old one is disconnected and
        /// has to be given the new one
        #[arg(long)]
        new: bool,
        #[command(flatten)]
        ca: CaDir,
        #[command(flatten)]
        control: ControlArgs,
    },
    /// Print the cookies Chrome would send for a URL, and those of the same host it would not
    Cookies {
        url: String,
        /// Print them as the value of a `Cookie` header and nothing else
        #[arg(long)]
        header: bool,
        #[command(flatten)]
        control: ControlArgs,
    },
    /// Send the Chrome profile the extension is in through the running proxy, or put back
    /// what its proxy setting was
    Proxy {
        state: OnOff,
        /// Only this host (`shop.example.com`, `*.example.com`); may be given more than once.
        /// Without one: every site
        #[arg(long = "host", value_name = "HOST")]
        hosts: Vec<String>,
        #[command(flatten)]
        control: ControlArgs,
    },
}

#[derive(Subcommand)]
enum SystemProxyCommand {
    /// Point every network service that is switched on at the proxy (web, secure web and,
    /// when it has one, SOCKS), after saving what they had. macOS: runs `networksetup`
    On {
        /// The proxy's HTTP port as the system should connect to it [default: asked of the
        /// running proxy over its control socket, which must then listen on this machine only]
        #[arg(long, value_name = "ADDR")]
        http: Option<SocketAddr>,
        /// The proxy's SOCKS5 port, beside --http [default: with --http, none]
        #[arg(long, value_name = "ADDR", requires = "http")]
        socks: Option<SocketAddr>,
        #[command(flatten)]
        control: ControlArgs,
        #[command(flatten)]
        dir: CaDir,
    },
    /// Put back what `on` (or a `run --system-proxy` that was killed) saved; changes nothing
    /// when nothing was saved
    Off {
        #[command(flatten)]
        dir: CaDir,
    },
    /// Say whether the settings were changed and what was saved. Reads the saved state
    /// only: neither the system nor a proxy is asked
    Status {
        #[command(flatten)]
        dir: CaDir,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OnOff {
    On,
    Off,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum H3UpstreamArg {
    /// Over TCP as the client's identity (the nearest profile of its browser), in HTTP/2
    /// where the site speaks it: what a site sees is a browser's
    H2,
    /// Over QUIC by a plain client (quinn, rustls): no browser's fingerprint; every such
    /// exchange is labelled `plain-quic`
    Quic,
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
    /// Address of the HTTP proxy port [default: 127.0.0.1:9999; with --lan 0.0.0.0:9999]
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
    /// The rule file: read at the start (a rule that cannot be applied stops the start),
    /// written when rules are set [default: rules.json in the CA's directory]
    #[arg(long, value_name = "PATH")]
    rules: Option<PathBuf>,
    /// How long a breakpoint holds an exchange nobody answers before it goes on as it is
    #[arg(long, value_name = "SECONDS", default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=86_400))]
    breakpoint_timeout: u64,
    #[command(flatten)]
    ca: CaDir,
    /// Control socket [default: geist-<http port>.sock in $TMPDIR, the user's own
    /// temporary directory, else in the CA's default directory]
    #[arg(long, value_name = "PATH")]
    control: Option<PathBuf>,
    /// Client connections served at once, both ports together; further ones wait
    #[arg(long, value_name = "N", default_value_t = geist_core::MAX_CONNECTIONS, value_parser = at_least_one)]
    max_connections: usize,
    /// Point this machine's network settings at the proxy while it runs, and put back what
    /// they were when it stops (also on Ctrl-C and SIGTERM). What a killed run left changed
    /// is put back first. macOS: runs `networksetup`; see `system-proxy`
    #[arg(long)]
    system_proxy: bool,
    /// Serve this run's session over the Data API (read-only JSON over HTTP) on 127.0.0.1,
    /// port 7777 unless one is given. It hands cookies and passwords in clear text to
    /// every program on this machine that asks
    #[arg(long, value_name = "PORT", num_args = 0..=1, default_missing_value = "7777")]
    api: Option<u16>,
    /// Listen for the Chrome extension (`extension/`) on 127.0.0.1, port 7778 unless one is
    /// given: Compose can then use Chrome's cookies and send through Chrome. The extension
    /// pairs with the token `geist bridge token` prints
    #[arg(long, value_name = "PORT", num_args = 0..=1, default_missing_value = "7778")]
    bridge: Option<u16>,
    /// Be a WireGuard endpoint (UDP) that devices join with a profile from `wireguard peer
    /// add`: all their traffic then comes through this proxy, with no proxy setting on the
    /// device. Open to the network by its nature [default: 0.0.0.0:51820]. Needs no
    /// privileges: no network interface, route or firewall rule of this machine is touched
    #[arg(long, value_name = "ADDR:PORT", num_args = 0..=1, default_missing_value = "0.0.0.0:51820")]
    wireguard: Option<SocketAddr>,
    /// Where devices reach the WireGuard endpoint, as their profiles name it [default: the
    /// address given to --wireguard, else this machine's address on the network with the
    /// default route]
    #[arg(long, value_name = "HOST", requires = "wireguard")]
    wireguard_host: Option<String>,
    /// Read HTTP/3 on this UDP address, for a browser launched to use it (a resolver rule
    /// sends it every host). Loopback only [default: 127.0.0.1 and the HTTP port's number].
    /// HTTP/3 of WireGuard devices (their UDP 443) is read without it
    #[arg(long, value_name = "ADDR:PORT", num_args = 0..=1, default_missing_value = "")]
    h3: Option<String>,
    /// How HTTP/3 requests go to sites
    #[arg(long, value_enum, value_name = "HOW", default_value = "h2")]
    h3_upstream: H3UpstreamArg,
    /// Keep at most N sessions in the sessions directory, this run's among them: older ones
    /// the proxy made there itself are removed, the oldest first, when it starts and every
    /// minute. Never a directory given with --session, never one in use
    #[arg(long, value_name = "N", value_parser = at_least_one)]
    auto_save_keep: Option<usize>,
    /// Keep at most G gigabytes (10^9 bytes) of sessions in the sessions directory, this
    /// run's among them, as --auto-save-keep removes them
    #[arg(long, value_name = "G", value_parser = positive_gigabytes)]
    auto_save_max_gb: Option<f64>,
    /// Also write every file of the session into DIR/<session name> as it is written (a
    /// shared folder, a second disk). A mirror that fails is said once in the session and
    /// tried again; recording never waits for it
    #[arg(long, value_name = "DIR")]
    mirror: Option<PathBuf>,
    /// A reverse proxy: every request that comes to LISTEN (plain HTTP or TLS; a port alone
    /// is 127.0.0.1) goes to TARGET (http:// or https://, a host, a port), on the proxy's
    /// paths and recorded. `,keep-host` sends the client's Host, `,name=NAME` names the
    /// certificate shown [default: the target's host]. Repeatable
    #[arg(long, value_name = "LISTEN=TARGET", value_parser = geist_core::reverse::Reverse::parse)]
    reverse: Vec<geist_core::reverse::Reverse>,
    /// Port forwarding: every TCP connection to LISTEN (a port alone is 127.0.0.1) is passed
    /// through to HOST:PORT unread, recorded as a tunnel with its byte counts. Repeatable
    #[arg(long, value_name = "LISTEN=HOST:PORT", value_parser = geist_core::reverse::Forward::parse)]
    forward: Vec<geist_core::reverse::Forward>,
    /// A client certificate for the sites whose host matches (an exact name or *.suffix),
    /// sent when a site asks for one. The key must be PKCS#8 and readable by its owner alone
    /// (0600), or the start is refused. Repeatable; the first that matches a host is its
    #[arg(long, value_name = "HOST_PATTERN=CERT.pem,KEY.pem", value_parser = geist_core::upstream::ClientCert::parse)]
    client_cert: Vec<geist_core::upstream::ClientCert>,
    /// Serve clients from the network only when their address is in this range (192.168.1.0/24,
    /// or one address); others are closed before a byte is answered, and counted. This machine
    /// and WireGuard devices are always served. Repeatable
    #[arg(long, value_name = "CIDR", value_parser = geist_core::access::Cidr::parse)]
    allow: Vec<geist_core::access::Cidr>,
}

/// `--auto-save-max-gb`: a number of gigabytes greater than nothing.
fn positive_gigabytes(text: &str) -> Result<f64, String> {
    match text.parse::<f64>() {
        Ok(gb) if gb.is_finite() && gb > 0.0 && gb * 1e9 <= u64::MAX as f64 => Ok(gb),
        Ok(_) => Err("must be a number of gigabytes greater than 0".to_string()),
        Err(e) => Err(e.to_string()),
    }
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
    #[arg(long, value_name = "N", default_value_t = 9999)]
    port: u16,
}

impl ControlArgs {
    fn path(&self) -> PathBuf {
        self.control.clone().unwrap_or_else(|| control::default_control_path(self.port))
    }
}

#[derive(Args)]
struct CaDir {
    /// Directory holding ca.pem and ca.key, and what was saved of the system's proxy
    /// settings [default: the user's config directory]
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
    /// Serve a page with the steps for iOS, Android and macOS and the CA's public certificate
    /// (PEM, DER and an iOS profile) over HTTP, until interrupted. A running proxy serves the
    /// same to its clients at http://geist.proxy/
    Serve {
        #[command(flatten)]
        dir: CaDir,
        /// Where to listen [default: 127.0.0.1:8890; with --lan 0.0.0.0:8890]
        #[arg(long, value_name = "ADDR")]
        listen: Option<SocketAddr>,
        /// Open it to the network, e.g. for a phone: every interface unless given an address,
        /// and an address that is not this machine's own is accepted. Whoever can reach it
        /// can download the certificate (never its key)
        #[arg(long)]
        lan: bool,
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
        Some(Command::Rules { command }) => done(rules(command)),
        Some(Command::Breakpoint { command }) => done(breakpoint(command)),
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
        Some(Command::Export { command }) => done(export(command)),
        Some(Command::Import { command: ImportCommand::Har { file, output } }) => done(import_har(&file, output)),
        Some(Command::Api { port, sessions }) => done(serve_api(port, &sessions)),
        Some(Command::Ca { command }) => done(ca(command)),
        Some(Command::SystemProxy { command }) => done(system_proxy(command)),
        Some(Command::Bridge { command }) => done(bridge_command(command)),
        Some(Command::Wireguard { command: WireguardCommand::Peer { command } }) => done(wireguard_peer(command)),
        Some(Command::Browser { command }) => done(browser(command)),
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

/// `export har|curl`.
fn export(command: ExportCommand) -> io::Result<()> {
    match command {
        ExportCommand::Har { session, seqs, output } => {
            let reader = open_session(&session)?;
            let seqs = (!seqs.is_empty()).then_some(seqs);
            match output {
                None => {
                    let stdout = io::stdout();
                    let mut out = io::BufWriter::new(stdout.lock());
                    geist_core::har::export(&reader, seqs.as_deref(), &mut out)?;
                    out.flush()
                }
                Some(path) => {
                    // Cookies and passwords in clear text: the user's own, as the session is;
                    // written beside the file and moved into its place when whole.
                    let n = geist_core::har::export_file(&reader, seqs.as_deref(), &path)?;
                    eprintln!("{n} exchange{} written to {}", if n == 1 { "" } else { "s" }, path.display());
                    Ok(())
                }
            }
        }
        ExportCommand::Curl { session, seq } => {
            let made = geist_core::curl::export(&open_session(&session)?, seq).map_err(io::Error::other)?;
            if let Some(note) = &made.note {
                eprintln!("{note}");
            }
            print(&format!("{}\n", made.command))
        }
    }
}

/// `import har`: a HAR file into a new session.
fn import_har(file: &Path, output: Option<PathBuf>) -> io::Result<()> {
    let dir = output.unwrap_or_else(|| PathBuf::from(format!("{}-imported", session::new_session_dir().display())));
    let imported = geist_core::har::import(file, &dir, &geist_core::har::ImportLimits::default())?;
    for skipped in &imported.skipped {
        eprintln!("geist: skipped {skipped}");
    }
    print(&format!("imported {} exchange{} from {} into {}\n", imported.entries, if imported.entries == 1 { "" } else { "s" }, file.display(), imported.dir.display()))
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
    line.push_str(&rules_suffix(&entry.json));
    if let Some(error) = entry.json.get("err").and_then(|v| v.as_str()) {
        line.push_str("  error: ");
        line.push_str(error);
    }
    line
}

/// What a list puts after an exchange that rules touched: `  rules: block#0, no_caching`.
fn rules_suffix(index_line: &serde_json::Value) -> String {
    let ids: Vec<&str> = index_line.get("rules").and_then(|rules| rules.as_array()).into_iter().flatten().filter_map(|id| id.as_str()).collect();
    if ids.is_empty() { String::new() } else { format!("  rules: {}", ids.join(", ")) }
}

/// The rules a `rules` command works on: a running proxy's, or a rule file's.
fn rules_get(at: &RulesAt) -> io::Result<Rules> {
    if let Some(file) = &at.file {
        return match Rules::load(file) {
            // A file that is not there yet is no rules; the first change makes it.
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Rules::default()),
            loaded => loaded,
        };
    }
    let reply = asked_soon(&at.control.path(), &serde_json::json!({"cmd": "rules", "op": "get"}))
        .map_err(|e| io::Error::new(e.kind(), format!("{e}. To work on a rule file without a running proxy, say --file PATH")))?;
    Rules::from_json(&reply["rules"]).map_err(|e| io::Error::other(format!("the proxy's rules cannot be read ({e}): is it a newer build than this command?")))
}

/// Sets the rules a `rules` command works on. A running proxy checks them, puts them in
/// force and writes its file; a file is checked here and written whole.
fn rules_put(at: &RulesAt, rules: &Rules) -> io::Result<()> {
    match &at.file {
        Some(file) => {
            rules.validate().map_err(io::Error::other)?;
            rules.save(file)
        }
        None => asked_soon(&at.control.path(), &serde_json::json!({"cmd": "rules", "op": "set", "rules": rules.to_json()})).map(|_| ()),
    }
}

/// A rule set out of what a person wrote: the error names the rule, and where it stood.
fn rules_parse(text: &str, origin: &str) -> io::Result<Rules> {
    let value: serde_json::Value = serde_json::from_str(text).map_err(|e| io::Error::other(format!("{origin}: not JSON: {e}")))?;
    Rules::from_json(&value).map_err(|e| io::Error::other(format!("{origin}: {e}")))
}

/// One block rule as `rules block` lists it: `403` or `drop`, then its pattern.
fn block_line(rule: &Block) -> String {
    let action = match rule.action {
        BlockAction::Forbidden => "403",
        BlockAction::Drop => "drop",
    };
    format!("{action:<4}  {}", rule.r#match.describe())
}

/// One Map Local rule as `rules map-local` lists it: status, pattern, where the answer
/// comes from, and the content type when the rule names one.
fn map_local_line(rule: &MapLocal) -> String {
    let kind = rule.content_type.as_deref().map(|kind| format!("  ({kind})")).unwrap_or_default();
    format!("{}  {} -> {}{kind}", rule.status, rule.r#match.describe(), rule.path)
}

fn map_remote_line(rule: &MapRemote) -> String {
    format!("{} -> {}{}", rule.r#match.describe(), rule.to, if rule.keep_host { "  (keep host)" } else { "" })
}

/// The one of `flags` that is set, or what must be said instead.
fn one_of<T: Copy>(flags: &[(bool, &str, T)], what: &str) -> io::Result<T> {
    let names = flags.iter().map(|(_, name, _)| *name).collect::<Vec<_>>().join(", ");
    match flags.iter().filter(|(set, _, _)| *set).collect::<Vec<_>>().as_slice() {
        [(_, _, one)] => Ok(*one),
        [] => Err(io::Error::other(format!("say {what}: one of {names}"))),
        _ => Err(io::Error::other(format!("say {what} once: one of {names}, not several"))),
    }
}

/// One step of a rewrite rule as `rules rewrite` lists it:
/// `request header set X-Env = "staging"`, `response body replace /o(k)/ -> "$1"`.
fn step_line(step: &Step) -> String {
    let word = |value: serde_json::Result<serde_json::Value>| value.ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
    let mut line = format!("{} {} {}", word(serde_json::to_value(step.r#where)), word(serde_json::to_value(step.what)), word(serde_json::to_value(step.op)));
    if let Some(name) = &step.name {
        line.push_str(&format!(" {name}"));
    }
    match (&step.find, step.regex) {
        (Some(find), true) => line.push_str(&format!(" /{find}/")),
        (Some(find), false) => line.push_str(&format!(" {find:?}")),
        (None, _) => {}
    }
    if let Some(value) = &step.value {
        line.push_str(&format!(" {} {value:?}", if step.find.is_some() { "->" } else { "=" }));
    }
    line
}

/// One rewrite rule as `rules rewrite` lists it: its pattern, then its steps.
fn rewrite_line(rule: &Rewrite) -> String {
    format!("{}: {}", rule.r#match.describe(), rule.steps.iter().map(step_line).collect::<Vec<_>>().join("; "))
}

/// A list of rules as the `list` commands print it: `<list>#N  on|off  <rule>`.
fn rule_lines(list: &str, lines: impl Iterator<Item = (bool, String)>, none: &str) -> String {
    let lines: String = lines.enumerate().map(|(n, (on, line))| format!("{list}#{n}  {:<3}  {line}\n", if on { "on" } else { "off" })).collect();
    if lines.is_empty() { format!("{none}\n") } else { lines }
}

/// Takes rule `n` out of `list`, or says that there is none.
fn remove_rule<T>(rules: &mut Vec<T>, n: usize, list: &str, command: &str) -> io::Result<T> {
    if n >= rules.len() {
        return Err(io::Error::other(format!("there is no {list}#{n}: `rules {command} list` shows the {} there are", rules.len())));
    }
    Ok(rules.remove(n))
}

/// One breakpoint as `breakpoint list` shows it: its pattern, and where it holds.
fn breakpoint_line(rule: &Breakpoint) -> String {
    let at = match (rule.request, rule.response) {
        (true, true) => "at the request and the response",
        (false, true) => "at the response",
        _ => "at the request",
    };
    format!("{}  {at}", rule.r#match.describe())
}

/// One held exchange as `breakpoint held` lists it:
/// `7  request   #12  POST https://…  (breakpoints#0, 5 bytes, since …)`.
fn held_line(held: &serde_json::Value) -> String {
    let text = |key: &str| held[key].as_str().unwrap_or("-");
    let number = |key: &str| held[key].as_u64().unwrap_or(0);
    let status = match held["head"]["status"].as_u64() {
        Some(status) => format!("{status}  "),
        None => String::new(),
    };
    let body = match (held["body_length"].as_u64(), held["body_too_large"].as_bool()) {
        (_, Some(true)) => "a body too large to hold, which goes on as it came".to_string(),
        (Some(bytes), _) => match held["body_decoded_from"].as_str() {
            Some(coding) => format!("{bytes} bytes, decoded from {coding}"),
            None => format!("{bytes} bytes"),
        },
        (None, _) => "no body".to_string(),
    };
    format!("{}  {:<8}  #{}  {status}{} {}  ({}, {body}, since {})", number("id"), text("phase"), number("seq"), text("method"), text("url"), text("rule"), text("since"))
}

fn breakpoint(command: BreakpointCommand) -> io::Result<()> {
    match command {
        BreakpointCommand::Add { pattern, request, response, at } => {
            let matching = Match::from_pattern(&pattern).map_err(io::Error::other)?;
            let mut rules = rules_get(&at)?;
            // Neither said: at the request, as a rule in the file that says neither.
            rules.breakpoints.push(Breakpoint { on: true, r#match: matching, request: request || !response, response });
            rules_put(&at, &rules)?;
            let n = rules.breakpoints.len() - 1;
            print(&format!("breakpoints#{n}  on   {}\n", breakpoint_line(&rules.breakpoints[n])))
        }
        BreakpointCommand::List { at } => print(&rule_lines("breakpoints", rules_get(&at)?.breakpoints.iter().map(|rule| (rule.on, breakpoint_line(rule))), "no breakpoints")),
        BreakpointCommand::Remove { n, at } => {
            let mut rules = rules_get(&at)?;
            if n >= rules.breakpoints.len() {
                return Err(io::Error::other(format!("there is no breakpoints#{n}: `breakpoint list` shows the {} there are", rules.breakpoints.len())));
            }
            let removed = rules.breakpoints.remove(n);
            rules_put(&at, &rules)?;
            print(&format!("removed breakpoints#{n}  {}\n", breakpoint_line(&removed)))
        }
        BreakpointCommand::Held { json, control } => {
            let reply = asked_soon(&control.path(), &serde_json::json!({"cmd": "breakpoints", "op": "list"}))?;
            let mut held = reply["held"].as_array().cloned().unwrap_or_default();
            if json {
                // The list says how long each body is; the bodies are asked for one by one,
                // so that each comes out with its `head` as an edit is made from them. One
                // that is let go of meanwhile has none.
                for one in &mut held {
                    let id = one["id"].as_u64().unwrap_or(0);
                    let body = asked_soon(&control.path(), &serde_json::json!({"cmd": "breakpoints", "op": "body", "id": id})).map(|body| body["body_b64"].clone());
                    one["body_b64"] = body.unwrap_or(serde_json::Value::Null);
                }
                let mut text = serde_json::to_string_pretty(&held).map_err(io::Error::other)?;
                text.push('\n');
                return print(&text);
            }
            match held.is_empty() {
                true => print("nothing is held\n"),
                false => print(&held.iter().map(|one| held_line(one) + "\n").collect::<String>()),
            }
        }
        BreakpointCommand::Resume { id, edit, control } => {
            let edit = match &edit {
                None => serde_json::Value::Null,
                Some(file) => {
                    let (text, origin) = if file.as_os_str() == "-" {
                        let mut text = String::new();
                        io::Read::read_to_string(&mut io::stdin(), &mut text)?;
                        (text, "standard input".to_string())
                    } else {
                        (std::fs::read_to_string(file).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", file.display())))?, file.display().to_string())
                    };
                    serde_json::from_str(&text).map_err(|e| io::Error::other(format!("{origin}: not JSON: {e}")))?
                }
            };
            let edited = !edit.is_null();
            asked_soon(&control.path(), &serde_json::json!({"cmd": "breakpoints", "op": "resume", "id": id, "edit": edit}))?;
            print(&format!("resumed {id}{}\n", if edited { " with the edit" } else { "" }))
        }
        BreakpointCommand::Abort { id, control } => {
            asked_soon(&control.path(), &serde_json::json!({"cmd": "breakpoints", "op": "abort", "id": id}))?;
            print(&format!("aborted {id}\n"))
        }
    }
}

/// One DNS rule as `rules dns` lists it: `*.shop.example → 127.0.0.1`.
fn dns_line(rule: &Dns) -> String {
    format!("{} → {}", rule.host, rule.to)
}

/// The throttle as `rules throttle` says it: `throttle off`, or what it sets and for what.
fn throttle_line(throttle: &Throttle) -> String {
    if !throttle.on {
        return "throttle off\n".to_string();
    }
    let what = match throttle.r#match.as_slice() {
        [] => "every host".to_string(),
        patterns => format!("what matches {}", patterns.iter().map(Match::describe).collect::<Vec<_>>().join(" or ")),
    };
    let whose = if throttle.per_host { "shared by the connections to a host" } else { "each connection its own" };
    format!("throttle on: {}, for {what}, {whose}\n", geist_core::throttle::speeds(throttle).said())
}

fn switch_line(name: &str, toggle: &Toggle) -> String {
    match (toggle.on, toggle.r#match.len()) {
        (false, _) => format!("{name} off\n"),
        (true, 0) => format!("{name} on (every request)\n"),
        (true, n) => format!("{name} on (requests that match one of {n} patterns; see `rules show`)\n"),
    }
}

/// `rules edit`: the rule set in the user's editor; what is saved there is set.
fn rules_edit(at: &RulesAt) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    // Named by the user, never guessed at: a command that waits in an editor nobody sees
    // (a script, an agent) would wait for good.
    let editor = ["VISUAL", "EDITOR"].iter().find_map(|name| std::env::var(name).ok().filter(|value| !value.trim().is_empty())).ok_or_else(|| {
        io::Error::other("no editor is named: set EDITOR (or VISUAL), e.g. `EDITOR=nano geist rules edit`; or write the rules to a file (`rules show`), change it and `rules set` it")
    })?;
    let before = rules_get(at)?;
    let mut text = serde_json::to_string_pretty(&before.to_json()).map_err(io::Error::other)?;
    text.push('\n');
    // A copy of the user's own, in the temporary directory: rules may carry tokens.
    let copy = std::env::temp_dir().join(format!("geist-rules-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&copy);
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&copy).and_then(|mut f| f.write_all(text.as_bytes()))?;
    let kept = |why: String| io::Error::other(format!("{why}; your edit is kept in {}: fix it there and set it with `geist rules set {}`", copy.display(), copy.display()));
    // `code -w`, `emacs -nw`: the first word is the program.
    let mut words = editor.split_whitespace();
    let status = std::process::Command::new(words.next().unwrap_or_default()).args(words).arg(&copy).status();
    match status {
        Ok(status) if status.success() => {}
        Ok(status) => {
            let _ = std::fs::remove_file(&copy);
            return Err(io::Error::other(format!("the editor ({editor}) ended with {status}: nothing was set")));
        }
        Err(e) => {
            let _ = std::fs::remove_file(&copy);
            return Err(io::Error::other(format!("the editor ({editor}) could not be started ({e}): nothing was set")));
        }
    }
    let edited = std::fs::read_to_string(&copy)?;
    let after = rules_parse(&edited, "the edited rules").map_err(|e| kept(e.to_string()))?;
    if after == before {
        let _ = std::fs::remove_file(&copy);
        return print("no change\n");
    }
    rules_put(at, &after).map_err(|e| kept(e.to_string()))?;
    let _ = std::fs::remove_file(&copy);
    print(&format!("rules set: {} switched on\n", after.switched_on()))
}

fn rules(command: RulesCommand) -> io::Result<()> {
    match command {
        RulesCommand::Show { at } => {
            let mut text = serde_json::to_string_pretty(&rules_get(&at)?.to_json()).map_err(io::Error::other)?;
            text.push('\n');
            print(&text)
        }
        RulesCommand::Set { from, at } => {
            let (text, origin) = if from.as_os_str() == "-" {
                let mut text = String::new();
                io::Read::read_to_string(&mut io::stdin(), &mut text)?;
                (text, "standard input".to_string())
            } else {
                (std::fs::read_to_string(&from).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", from.display())))?, from.display().to_string())
            };
            let rules = rules_parse(&text, &origin)?;
            rules_put(&at, &rules).map_err(|e| io::Error::new(e.kind(), format!("{origin}: {e}")))?;
            print(&format!("rules set: {} switched on\n", rules.switched_on()))
        }
        RulesCommand::Edit { at } => rules_edit(&at),
        RulesCommand::Block { command: BlockCommand::Add { pattern, drop, at } } => {
            let matching = Match::from_pattern(&pattern).map_err(io::Error::other)?;
            let mut rules = rules_get(&at)?;
            rules.block.push(Block { on: true, r#match: matching, action: if drop { BlockAction::Drop } else { BlockAction::Forbidden } });
            rules_put(&at, &rules)?;
            let (n, rule) = (rules.block.len() - 1, &rules.block[rules.block.len() - 1]);
            print(&format!("block#{n}  on   {}\n", block_line(rule)))
        }
        RulesCommand::Block { command: BlockCommand::List { at } } => {
            print(&rule_lines("block", rules_get(&at)?.block.iter().map(|rule| (rule.on, block_line(rule))), "no block rules"))
        }
        RulesCommand::Block { command: BlockCommand::Remove { n, at } } => {
            let mut rules = rules_get(&at)?;
            let removed = remove_rule(&mut rules.block, n, "block", "block")?;
            rules_put(&at, &rules)?;
            print(&format!("removed block#{n}  {}\n", block_line(&removed)))
        }
        RulesCommand::MapLocal { command: MapLocalCommand::Add { pattern, path, status, content_type, at } } => {
            let matching = Match::from_pattern(&pattern).map_err(io::Error::other)?;
            // A rule outlives the directory this command was run in.
            let path = std::path::absolute(&path)?;
            let path = path.to_str().ok_or_else(|| io::Error::other(format!("the path {} is not text, and a rule file is", path.display())))?.to_string();
            let mut rules = rules_get(&at)?;
            rules.map_local.push(MapLocal { on: true, r#match: matching, path, status, content_type });
            rules_put(&at, &rules)?;
            let n = rules.map_local.len() - 1;
            print(&format!("map_local#{n}  on   {}\n", map_local_line(&rules.map_local[n])))
        }
        RulesCommand::MapLocal { command: MapLocalCommand::List { at } } => {
            print(&rule_lines("map_local", rules_get(&at)?.map_local.iter().map(|rule| (rule.on, map_local_line(rule))), "no map local rules"))
        }
        RulesCommand::MapLocal { command: MapLocalCommand::Remove { n, at } } => {
            let mut rules = rules_get(&at)?;
            let removed = remove_rule(&mut rules.map_local, n, "map_local", "map-local")?;
            rules_put(&at, &rules)?;
            print(&format!("removed map_local#{n}  {}\n", map_local_line(&removed)))
        }
        RulesCommand::MapRemote { command: MapRemoteCommand::Add { pattern, to, keep_host, at } } => {
            let matching = Match::from_pattern(&pattern).map_err(io::Error::other)?;
            let mut rules = rules_get(&at)?;
            rules.map_remote.push(MapRemote { on: true, r#match: matching, to, keep_host });
            rules_put(&at, &rules)?;
            let n = rules.map_remote.len() - 1;
            print(&format!("map_remote#{n}  on   {}\n", map_remote_line(&rules.map_remote[n])))
        }
        RulesCommand::MapRemote { command: MapRemoteCommand::List { at } } => {
            print(&rule_lines("map_remote", rules_get(&at)?.map_remote.iter().map(|rule| (rule.on, map_remote_line(rule))), "no map remote rules"))
        }
        RulesCommand::MapRemote { command: MapRemoteCommand::Remove { n, at } } => {
            let mut rules = rules_get(&at)?;
            let removed = remove_rule(&mut rules.map_remote, n, "map_remote", "map-remote")?;
            rules_put(&at, &rules)?;
            print(&format!("removed map_remote#{n}  {}\n", map_remote_line(&removed)))
        }
        RulesCommand::Rewrite { command: RewriteCommand::Add { pattern, request, response, header, url, query, body, status, set, add, remove, replace, name, find, regex, value, at } } => {
            let matching = Match::from_pattern(&pattern).map_err(io::Error::other)?;
            let step = Step {
                r#where: one_of(&[(request, "--request", Where::Request), (response, "--response", Where::Response)], "where the step works")?,
                what: one_of(&[(header, "--header", What::Header), (url, "--url", What::Url), (query, "--query", What::Query), (body, "--body", What::Body), (status, "--status", What::Status)], "what the step works on")?,
                op: one_of(&[(set, "--set", Op::Set), (add, "--add", Op::Add), (remove, "--remove", Op::Remove), (replace, "--replace", Op::Replace)], "what the step does")?,
                name,
                find,
                regex,
                value,
            };
            let mut rules = rules_get(&at)?;
            rules.rewrite.push(Rewrite { on: true, r#match: matching, steps: vec![step] });
            // The proxy (or, for a file, the check here) says what is wrong with a step.
            rules_put(&at, &rules)?;
            let n = rules.rewrite.len() - 1;
            print(&format!("rewrite#{n}  on   {}\n", rewrite_line(&rules.rewrite[n])))
        }
        RulesCommand::Rewrite { command: RewriteCommand::List { at } } => {
            print(&rule_lines("rewrite", rules_get(&at)?.rewrite.iter().map(|rule| (rule.on, rewrite_line(rule))), "no rewrite rules"))
        }
        RulesCommand::Rewrite { command: RewriteCommand::Remove { n, at } } => {
            let mut rules = rules_get(&at)?;
            let removed = remove_rule(&mut rules.rewrite, n, "rewrite", "rewrite")?;
            rules_put(&at, &rules)?;
            print(&format!("removed rewrite#{n}  {}\n", rewrite_line(&removed)))
        }
        RulesCommand::NoCaching { state, at } => {
            let mut rules = rules_get(&at)?;
            rules.no_caching.on = state == OnOff::On;
            rules_put(&at, &rules)?;
            print(&switch_line("no caching", &rules.no_caching))
        }
        RulesCommand::BlockCookies { state, at } => {
            let mut rules = rules_get(&at)?;
            rules.block_cookies.on = state == OnOff::On;
            rules_put(&at, &rules)?;
            print(&switch_line("block cookies", &rules.block_cookies))
        }
        RulesCommand::Throttle { setting, down, up, latency, only, every_host, per_host, per_connection, at } => {
            let patterns = only.iter().map(|pattern| Match::from_pattern(pattern)).collect::<Result<Vec<_>, _>>().map_err(io::Error::other)?;
            let mut rules = rules_get(&at)?;
            let throttle = &mut rules.throttle;
            (throttle.on, throttle.preset) = match setting {
                ThrottleArg::Off => (false, throttle.preset),
                ThrottleArg::On => (true, throttle.preset),
                ThrottleArg::Fast4g => (true, Some(ThrottlePreset::Fast4g)),
                ThrottleArg::Slow4g => (true, Some(ThrottlePreset::Slow4g)),
                ThrottleArg::ThreeG => (true, Some(ThrottlePreset::ThreeG)),
                ThrottleArg::Custom => (true, None),
            };
            throttle.down_kbps = down.unwrap_or(throttle.down_kbps);
            throttle.up_kbps = up.unwrap_or(throttle.up_kbps);
            throttle.latency_ms = latency.unwrap_or(throttle.latency_ms);
            if !patterns.is_empty() || every_host {
                throttle.r#match = patterns;
            }
            if per_host || per_connection {
                throttle.per_host = per_host;
            }
            rules_put(&at, &rules)?;
            print(&throttle_line(&rules.throttle))
        }
        RulesCommand::Dns { command: DnsCommand::Add { host, to, at } } => {
            let mut rules = rules_get(&at)?;
            rules.dns.push(Dns { on: true, host, to });
            rules_put(&at, &rules)?;
            let n = rules.dns.len() - 1;
            print(&format!("dns#{n}  on   {}\n", dns_line(&rules.dns[n])))
        }
        RulesCommand::Dns { command: DnsCommand::List { at } } => print(&rule_lines("dns", rules_get(&at)?.dns.iter().map(|rule| (rule.on, dns_line(rule))), "no dns rules")),
        RulesCommand::Dns { command: DnsCommand::Remove { n, at } } => {
            let mut rules = rules_get(&at)?;
            let removed = remove_rule(&mut rules.dns, n, "dns", "dns")?;
            rules_put(&at, &rules)?;
            print(&format!("removed dns#{n}  {}\n", dns_line(&removed)))
        }
    }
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

/// How long a browser is given to quit and what is left of it to go: the proxy's own waits,
/// and a little more.
const BROWSER_QUIT_WITHIN: Duration = Duration::from_secs(10);

/// `browser launch|quit|status`, asked of the running proxy: the browser is the proxy's
/// child, and quits when the proxy stops.
fn browser(command: BrowserCommand) -> io::Result<()> {
    match command {
        BrowserCommand::Launch { chrome, h3_hosts, h3_all, take_over, url, control } => {
            let hosts = h3_hosts.map(|hosts| hosts.into_iter().map(|host| host.trim().to_string()).filter(|host| !host.is_empty()).collect::<Vec<_>>());
            let command = serde_json::json!({"cmd": "browser", "op": "launch", "executable": chrome, "h3_hosts": hosts, "h3_all": h3_all, "url": url, "take_over": take_over});
            // A launch may first end what runs on the profile: the proxy's own waits, and more.
            let reply = asked_within(&control.path(), &command, Some(BROWSER_QUIT_WITHIN))?;
            let text = |key: &str| reply[key].as_str().unwrap_or_default().to_string();
            let mut out = format!("launched     {} (pid {})
", text("executable"), reply["pid"]);
            out += &format!("through      {} (TCP and UDP: every host the browser looks up)
", text("h3"));
            out += &format!("http/3       {}
", text("said"));
            out += &format!("profile      {} (its own; cleartext: cookies and passwords are not protected by the keychain)
", text("profile"));
            out += &format!("page         {}
", text("url"));
            for note in reply["notes"].as_array().into_iter().flatten().filter_map(|note| note.as_str()) {
                out += &format!("note         {note}
");
            }
            out += "quit         geist browser quit (stopping the proxy quits it too)
";
            print(&out)
        }
        BrowserCommand::Quit(control) => {
            let reply = asked_within(&control.path(), &serde_json::json!({"cmd": "browser", "op": "quit"}), Some(BROWSER_QUIT_WITHIN))?;
            let mut out = match reply["quit"].as_object() {
                Some(quit) => format!("pid {}: {}
", quit["pid"], quit["how"].as_str().unwrap_or_default()),
                None => "no browser of this proxy's was running
".to_string(),
            };
            let leftovers = reply["quit"]["leftovers"].as_array().or(reply["leftovers"].as_array()).cloned().unwrap_or_default();
            for left in leftovers {
                out += &format!("left over: pid {} ended ({}): {}
", left["pid"], left["ended"].as_str().unwrap_or_default(), left["command"].as_str().unwrap_or_default());
            }
            print(&out)
        }
        BrowserCommand::Status(control) => print(&format!("{}\n", asked_soon(&control.path(), &serde_json::json!({"cmd": "browser", "op": "status"}))?)),
    }
}

/// What a running proxy answered a command that makes it do something: the reply when it
/// is `ok`, else its `error` as the error.
fn asked(path: &Path, command: &serde_json::Value) -> io::Result<serde_json::Value> {
    // `repeat` answers when the last repetition has begun, which is as long as was asked for.
    asked_within(path, command, None)
}

/// [`asked`], for a command the proxy answers at once (`rules`, `breakpoints`, the bridge's
/// `status`): a proxy that is bound and says nothing is an error after the control
/// socket's timeout, not a wait without end.
fn asked_soon(path: &Path, command: &serde_json::Value) -> io::Result<serde_json::Value> {
    asked_within(path, command, Some(control::REQUEST_TIMEOUT))
}

/// [`asked`], for a command the proxy relays to the Chrome extension: the bridge gives up
/// on an extension that says nothing and answers that; a proxy that has not answered a
/// while after that is stuck.
fn asked_of_chrome(path: &Path, command: &serde_json::Value) -> io::Result<serde_json::Value> {
    asked_within(path, command, Some(bridge::REPLY_TIMEOUT + control::REQUEST_TIMEOUT))
}

fn asked_within(path: &Path, command: &serde_json::Value, within: Option<Duration>) -> io::Result<serde_json::Value> {
    let reply = control::request_json_within(path, command, within)?;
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
        CaCommand::Serve { dir, listen, lan } => serve_ca(&dir, listen, lan),
    }
}

/// Where `ca serve` listens unless told: not 8889, which is the proxy's SOCKS5 port.
const DEFAULT_CA_SERVE_PORT: u16 = 8890;

/// `ca serve`: the page and the certificate over HTTP until interrupted. Only an address
/// of this machine's own without `--lan`; the CA must be there already.
fn serve_ca(dir: &CaDir, listen: Option<SocketAddr>, lan: bool) -> io::Result<()> {
    let addr = listen.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(if lan { Ipv4Addr::UNSPECIFIED } else { Ipv4Addr::LOCALHOST }), DEFAULT_CA_SERVE_PORT));
    // Refused before the CA is read or anything is bound.
    if !lan && !addr.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "--listen {addr} is reachable from other machines; serving the certificate to the network must be asked for                  on purpose: pass --lan as well, or use a 127.0.0.1 address"
            ),
        ));
    }
    let ca = std::sync::Arc::new(dir.existing()?);
    warn_about(&ca);
    if !addr.ip().is_loopback() {
        eprintln!("{}", caserve::network_warning(addr));
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        let server = if lan { caserve::serve_on_network(addr, ca.clone()).await? } else { caserve::serve(addr, ca.clone()).await? };
        let at = server.addr();
        println!("ca           {}", ca.common_name());
        if at.ip().is_unspecified() {
            println!("serving      http://<this machine's address>:{}/  (every interface)", at.port());
        } else {
            println!("serving      http://{at}/");
        }
        println!("             the page with the steps, and the certificate as .pem, .cer and .mobileconfig; never the key");
        let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
        server.stop().await;
        Ok(())
    })
}

/// The address `system-proxy on` points the system at: the one given, or the running
/// proxy's own as its `status` has it. One that was not given must be this machine's own
/// (a loopback address): pointing the system at an address on the network, or at every
/// interface, is not guessed.
fn system_proxy_target(
    http: Option<SocketAddr>,
    socks: Option<SocketAddr>,
    status: impl FnOnce() -> io::Result<serde_json::Value>,
) -> io::Result<(SocketAddr, Option<SocketAddr>)> {
    if let Some(http) = http {
        return Ok((http, socks));
    }
    let status = status().map_err(|e| {
        io::Error::new(e.kind(), format!("{e}. Start a proxy first (`geist run`), or name the address to point the system at: --http ADDR [--socks ADDR]"))
    })?;
    let addr = |key: &str| -> io::Result<Option<SocketAddr>> {
        let Some(text) = status[key].as_str() else { return Ok(None) };
        let addr: SocketAddr = text.parse().map_err(|_| io::Error::other(format!("the proxy's status names {text:?} as its {key} address")))?;
        if !addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "the proxy listens on {addr}, which is not an address of this machine alone: say which address the                      system should connect to, e.g. --http 127.0.0.1:{} (and --socks ADDR for its SOCKS5 port)",
                    status["http"].as_str().and_then(|http| http.parse::<SocketAddr>().ok()).map_or(DEFAULT_HTTP_PORT, |http| http.port())
                ),
            ));
        }
        Ok(Some(addr))
    };
    let http = addr("http")?.ok_or_else(|| io::Error::other(format!("the proxy did not say where it listens; it answered {status}")))?;
    Ok((http, addr("socks")?))
}

/// What `system-proxy on` and `status` say about a saved state.
fn system_proxy_summary(saved: &sysproxy::Saved, file: &Path) -> String {
    let names: Vec<&str> = saved.services.iter().map(|service| service.name.as_str()).collect();
    let mut text = format!("system proxy on: web and secure web proxy {}", saved.http);
    if let Some(socks) = saved.socks {
        text.push_str(&format!(", SOCKS proxy {socks}"));
    }
    text.push_str(&format!("
services     {}
", names.join(", ")));
    text.push_str(&format!("saved        {} (what they had before; `geist system-proxy off` puts it back)
", file.display()));
    for service in saved.authenticated() {
        text.push_str(&format!(
            "warning: {service} had a user name and password, which the system does not hand out: `off` puts the address              back, the password has to be entered again in System Settings
"
        ));
    }
    text
}

fn system_proxy(command: SystemProxyCommand) -> io::Result<()> {
    match command {
        SystemProxyCommand::On { http, socks, control, dir } => {
            let dir = dir.path();
            let (http, socks) = system_proxy_target(http, socks, || control::request(&control.path(), "status"))?;
            sysproxy::on(&dir, http, socks, &mut SystemRunner)?;
            match sysproxy::status(&dir) {
                Some(saved) => print(&system_proxy_summary(&saved, &dir.join(sysproxy::STATE_FILE))),
                None => Ok(()),
            }
        }
        SystemProxyCommand::Off { dir } => {
            let dir = dir.path();
            if sysproxy::off(&dir, &mut SystemRunner)? {
                println!("system proxy off: the network services have what they had before");
            } else {
                println!("nothing to put back: no saved state in {}; nothing was changed", dir.join(sysproxy::STATE_FILE).display());
            }
            Ok(())
        }
        SystemProxyCommand::Status { dir } => {
            let file = dir.path().join(sysproxy::STATE_FILE);
            match sysproxy::status(&dir.path()) {
                Some(saved) => print(&system_proxy_summary(&saved, &file)),
                None if file.exists() => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} is there and cannot be read as a saved state: look at it before anything else changes the settings", file.display()),
                )),
                None => print(&format!("system proxy off: no saved state in {} (the system itself was not asked)
", file.display())),
            }
        }
    }
}

/// The address the system is told for a proxy of this process that listens on `addr`: the
/// address itself, or this machine's own when the proxy listens on every interface.
fn system_proxy_addr(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port()),
        IpAddr::V6(ip) if ip.is_unspecified() => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), addr.port()),
        _ => addr,
    }
}

/// One cookie as `bridge cookies` lists it: `name=value`, then where it belongs and how.
fn cookie_line(cookie: &serde_json::Value) -> String {
    let text = |key: &str| cookie[key].as_str().unwrap_or_default();
    let mut line = format!("{}={}  {}{}", text("name"), text("value"), text("domain"), text("path"));
    for (key, label) in [("secure", "Secure"), ("httpOnly", "HttpOnly"), ("hostOnly", "host-only"), ("session", "session")] {
        if cookie[key] == true {
            line.push_str(&format!("  {label}"));
        }
    }
    if let Some(same_site) = cookie["sameSite"].as_str().filter(|s| *s != "unspecified") {
        line.push_str(&format!("  SameSite={same_site}"));
    }
    if let Some(site) = cookie["partitionKey"]["topLevelSite"].as_str() {
        line.push_str(&format!("  partitioned for {site}"));
    }
    line
}

/// `bridge …`: the token is read from (and made in) the configuration directory; everything
/// else is asked of the running proxy, which asks the extension.
fn bridge_command(command: BridgeCommand) -> io::Result<()> {
    match command {
        BridgeCommand::Status(args) => print(&format!("{}\n", asked_soon(&args.path(), &serde_json::json!({"cmd": "bridge", "op": "status"}))?)),
        BridgeCommand::Token { new, ca, control } => {
            let dir = ca.path();
            let token = match new {
                false => bridge::load_or_create_token(&dir)?,
                // A proxy that is running replaces it itself, and lets go of the extension
                // that had the old one. One that is not there has nothing to let go of.
                true => match control::request_json(&control.path(), &serde_json::json!({"cmd": "bridge", "op": "new-token"})) {
                    Ok(reply) if reply["ok"] == true => bridge::load_or_create_token(&dir)?,
                    _ => bridge::new_token(&dir)?,
                },
            };
            if new {
                eprintln!("a new token: paste it into the extension's options again (the old one no longer pairs)");
            }
            print_exact(&format!("{token}\n"))
        }
        BridgeCommand::Cookies { url, header, control } => {
            let reply = asked_of_chrome(&control.path(), &serde_json::json!({"cmd": "bridge", "op": "cookies", "url": url}))?;
            if header {
                return print(&format!("{}\n", reply["header"].as_str().unwrap_or_default()));
            }
            let mut out = String::new();
            for cookie in reply["cookies"].as_array().into_iter().flatten() {
                out.push_str(&cookie_line(cookie));
                out.push('\n');
            }
            for left in reply["left_out"].as_array().into_iter().flatten() {
                let text = |key: &str| left[key].as_str().unwrap_or_default();
                out.push_str(&format!("not sent: {}  {}{}  ({})\n", text("name"), text("domain"), text("path"), text("why")));
            }
            if let Some(note) = reply["note"].as_str() {
                out.push_str(&format!("note: {note}\n"));
            }
            if out.is_empty() {
                out.push_str("Chrome holds no cookies for this URL\n");
            }
            print(&out)
        }
        BridgeCommand::Proxy { state, hosts, control } => {
            if let Some(bad) = hosts.iter().find(|host| !bridge::is_host_pattern(host)) {
                return Err(io::Error::other(format!("--host {bad:?} is not a host name: write shop.example.com or *.example.com")));
            }
            let reply = asked_of_chrome(&control.path(), &serde_json::json!({"cmd": "bridge", "op": "proxy", "on": state == OnOff::On, "hosts": hosts}))?;
            let proxy = &reply["proxy"];
            let said = match (proxy["on"] == true, proxy["server"].as_str(), proxy["restored"].as_bool()) {
                (true, server, _) => {
                    let only: Vec<&str> = proxy["hosts"].as_array().into_iter().flatten().filter_map(|host| host.as_str()).collect();
                    let scope = if only.is_empty() { "every site".to_string() } else { format!("only {}", only.join(", ")) };
                    format!("Chrome is sent through the proxy at {} ({scope})", server.unwrap_or("its HTTP port"))
                }
                (false, _, Some(false)) => "Chrome is not going through the proxy, but its proxy setting is not what it was before: something else changed it meanwhile".to_string(),
                (false, ..) => "Chrome is not going through the proxy: its proxy setting is what it was before".to_string(),
            };
            print(&format!("{said}\n"))
        }
    }
}

/// Where the devices of a `wireguard peer` command are: with a running proxy that has
/// them, which is then asked — it would not see its state file changed behind its back —
/// or in the state file alone.
enum Devices {
    /// The proxy on this control socket runs WireGuard with this very state file.
    Running {
        control: PathBuf,
        /// The port its endpoint is bound to.
        port: u16,
        /// What its profiles name, and how that was chosen; `None` when it has no address
        /// to offer.
        endpoint: Option<(String, String)>,
        listed: Vec<serde_json::Value>,
    },
    /// Nobody runs with it. `None` when there is no state file yet.
    File(Option<wg::Peers>),
}

/// Finds the devices: asks the proxy on the control socket, and takes its word when it
/// runs WireGuard with the state file of this configuration directory. No proxy there, a
/// proxy without WireGuard, or one with other devices: the file. `create`: make the state
/// (the server's key) when there is none.
fn devices(at: &PeersAt, create: bool) -> io::Result<Devices> {
    let state = at.ca.path().join(wg::STATE_FILE);
    let control_path = at.control.path();
    match control::request_json(&control_path, &serde_json::json!({"cmd": "wireguard", "op": "peers"})) {
        Ok(reply) => {
            let same = reply["state"].as_str().is_some_and(|theirs| match (std::fs::canonicalize(theirs), std::fs::canonicalize(&state)) {
                (Ok(theirs), Ok(ours)) => theirs == ours,
                _ => false,
            });
            if reply["ok"] == true && same {
                let port = reply["addr"].as_str().and_then(|addr| addr.parse::<SocketAddr>().ok()).map_or(wg::DEFAULT_PORT, |addr| addr.port());
                let endpoint = reply["endpoint"].as_str().map(|endpoint| (endpoint.to_string(), reply["endpoint_chosen"].as_str().unwrap_or("the running proxy's").to_string()));
                let listed = reply["peers"].as_array().cloned().unwrap_or_default();
                return Ok(Devices::Running { control: control_path, port, endpoint, listed });
            }
        }
        // Nobody listens there: a socket that is not there, or one a proxy left behind.
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => {}
        Err(e) => return Err(e),
    }
    if !create && !state.exists() {
        return Ok(Devices::File(None));
    }
    wg::Peers::load(&state).map(|peers| Devices::File(Some(peers)))
}

fn no_device(name: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("no device named {name:?} (`geist wireguard peer list` shows them)"))
}

impl Devices {
    /// `HOST:PORT` for a profile, and how it was chosen: what was given (with the port
    /// that is in use when none was), else the running proxy's own, else this machine's
    /// address and the default port.
    fn endpoint(&self, given: Option<&str>) -> io::Result<(String, String)> {
        let invalid = |why: String| io::Error::new(io::ErrorKind::InvalidInput, why);
        let port = match self {
            Devices::Running { port, .. } => *port,
            Devices::File(_) => wg::DEFAULT_PORT,
        };
        if let Some(given) = given {
            wg::check_endpoint_host(given).map_err(|why| invalid(format!("--wireguard-host: {why}")))?;
            // `host:port` and `[v6]:port` have their port; a bare IPv6 address has colons and none.
            let has_port = given.rsplit_once(':').is_some_and(|(host, port)| port.parse::<u16>().is_ok() && (host.ends_with(']') || !host.contains(':')));
            let endpoint = if has_port { given.to_string() } else { wg::endpoint_text(given, port) };
            return Ok((endpoint, "as given".to_string()));
        }
        match self {
            Devices::Running { endpoint: Some(endpoint), .. } => Ok(endpoint.clone()),
            Devices::Running { endpoint: None, .. } => Err(invalid(
                "the running proxy has no address to put in a profile (this machine has none on a network with a default route): say where the device reaches it with --wireguard-host HOST".to_string(),
            )),
            Devices::File(_) => {
                let (host, how) = wg::endpoint_host(None, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)).map_err(invalid)?;
                Ok((wg::endpoint_text(&host, port), how.to_string()))
            }
        }
    }

    /// The profile of the device called `name`, for a proxy reached at `endpoint`: the
    /// text that holds its private key.
    fn profile(&self, name: &str, endpoint: &str) -> io::Result<String> {
        match self {
            Devices::Running { control, .. } => {
                let reply = asked_soon(control, &serde_json::json!({"cmd": "wireguard", "op": "profile", "name": name, "endpoint": endpoint}))?;
                reply["profile"].as_str().map(str::to_string).ok_or_else(|| io::Error::other(format!("the proxy did not hand out the profile of {name:?}")))
            }
            Devices::File(peers) => peers.as_ref().and_then(|peers| peers.profile(name, endpoint)).ok_or_else(|| no_device(name)),
        }
    }
}

/// What a running proxy said that is `wireguard: no device named …`, as the same error a
/// state file gives.
fn of_the_proxy(e: io::Error, name: &str) -> io::Error {
    let said = e.to_string();
    if said.contains("no device named") {
        return no_device(name);
    }
    io::Error::new(e.kind(), said.strip_prefix("wireguard: ").unwrap_or(&said).to_string())
}

/// Writes `bytes` to `file` so that only its owner can read it, also when a file others
/// can read is there already: it is closed to them before a byte is written.
fn write_private(file: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", file.display()));
    let mut out = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(file).map_err(named)?;
    out.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(named)?;
    out.write_all(bytes).map_err(named)
}

/// What `add` and `remove` say when they changed the state file and told no proxy: one
/// that runs with these devices and was not found does not know of the change.
fn unanswered_note(at: &PeersAt) -> String {
    format!(
        "No proxy with these devices answers on {}: the state file was changed. Start one with `geist run --wireguard`;\n\
         one that is running already and is reached another way (--port, --control) has to be told there, or started again.\n",
        at.control.path().display()
    )
}

/// `wireguard peer add|list|remove|show`.
fn wireguard_peer(command: PeerCommand) -> io::Result<()> {
    match command {
        PeerCommand::Add { name, invert, endpoint, at } => {
            // Refused here as the proxy and the state file would refuse it: before either is asked.
            wg::check_peer_name(&name).map_err(|why| io::Error::new(io::ErrorKind::InvalidInput, why))?;
            let devices = devices(&at, true)?;
            let address = match &devices {
                Devices::Running { control, .. } => {
                    let reply = asked_soon(control, &serde_json::json!({"cmd": "wireguard", "op": "add", "name": name})).map_err(|e| of_the_proxy(e, &name))?;
                    reply["peer"]["address"].as_str().unwrap_or("?").to_string()
                }
                Devices::File(peers) => peers.as_ref().map(|peers| peers.add(&name)).transpose()?.map(|peer| peer.address.to_string()).unwrap_or_default(),
            };
            let running = matches!(devices, Devices::Running { .. });
            let mut said = format!("added        {name} ({address} in the tunnel){}\n", if running { ", and the running proxy answers it from now on" } else { "" });
            // The device is made; what follows is how it is shown. An endpoint that cannot
            // be found is said with what was done and how to go on.
            let (endpoint, how) = devices.endpoint(endpoint.wireguard_host.as_deref()).map_err(|e| {
                let _ = print(&said);
                io::Error::new(e.kind(), format!("{e}\nthe device was added; show its code with `geist wireguard peer show {name:?} --qr --wireguard-host HOST`"))
            })?;
            said.push_str(&format!("endpoint     {endpoint} ({how}): where the device must be able to reach this machine, UDP\n\n"));
            said.push_str(&qr::terminal_with(&devices.profile(&name, &endpoint)?, invert)?);
            said.push_str(&format!(
                "\nScan it with the WireGuard app on the device (add a tunnel, \"Create from QR code\"). The code is the device's key:\n\
                 whoever photographs it can join as this device. To show it again: geist wireguard peer show {} --qr\n\
                 (--invert when the terminal writes dark on light; --png FILE for a picture; neither for the profile as text).\n",
                if name.contains(' ') { format!("{name:?}") } else { name.clone() }
            ));
            if !running {
                said.push_str(&unanswered_note(&at));
            }
            print(&said)
        }
        PeerCommand::List { at } => {
            let row = |name: &str, address: &str, created: &str, handshake: Option<Option<&str>>| {
                let seen = match handshake {
                    Some(Some(at)) => format!("  last handshake {at}"),
                    Some(None) => "  last handshake never".to_string(),
                    None => String::new(),
                };
                format!("{name:<32}  {address:<11}  added {created}{seen}\n")
            };
            let rows: Vec<String> = match devices(&at, false)? {
                Devices::Running { listed, .. } => {
                    let text = |peer: &serde_json::Value, key: &str| peer[key].as_str().unwrap_or("-").to_string();
                    listed.iter().map(|peer| row(&text(peer, "name"), &text(peer, "address"), &text(peer, "created"), Some(peer["last_handshake"].as_str()))).collect()
                }
                Devices::File(peers) => peers.map(|peers| peers.list()).unwrap_or_default().iter().map(|peer| row(&peer.name, &peer.address.to_string(), &peer.created, None)).collect(),
            };
            if rows.is_empty() {
                return print("no devices (`geist wireguard peer add NAME` makes one)\n");
            }
            print(&rows.concat())
        }
        PeerCommand::Remove { name, at } => {
            match devices(&at, false)? {
                Devices::Running { control, .. } => {
                    asked_soon(&control, &serde_json::json!({"cmd": "wireguard", "op": "remove", "name": name})).map_err(|e| of_the_proxy(e, &name))?;
                    print(&format!("removed      {name}: the running proxy has cut it off\n"))
                }
                Devices::File(Some(peers)) if peers.remove(&name)? => print(&format!("removed      {name}\n{}", unanswered_note(&at))),
                Devices::File(_) => Err(no_device(&name)),
            }
        }
        PeerCommand::Show { name, qr: as_code, png, invert, endpoint, at } => {
            let devices = devices(&at, false)?;
            // Asked for before the endpoint is: somebody who names nobody is told that.
            let known = match &devices {
                Devices::Running { listed, .. } => listed.iter().any(|peer| peer["name"] == name.as_str()),
                Devices::File(peers) => peers.as_ref().is_some_and(|peers| peers.list().iter().any(|peer| peer.name == name)),
            };
            if !known {
                return Err(no_device(&name));
            }
            let (endpoint, how) = devices.endpoint(endpoint.wireguard_host.as_deref())?;
            let profile = devices.profile(&name, &endpoint).map_err(|e| of_the_proxy(e, &name))?;
            // On stderr: stdout is the profile or the code and nothing else.
            eprintln!("endpoint     {endpoint} ({how})");
            match png {
                Some(file) => {
                    write_private(&file, &qr::png(&profile, 8)?)?;
                    print(&format!("wrote        {} (it is the device's key: only you can read the file)\n", file.display()))
                }
                None if as_code => print(&qr::terminal_with(&profile, invert)?),
                None => print(&profile),
            }
        }
    }
}

/// Asks the proxy to stop and returns when it says it has.
fn stop(args: &ControlArgs) -> io::Result<()> {
    // Answered when the proxy has stopped: connections ended, what was in flight written.
    let reply = control::request_json_within(&args.path(), &serde_json::json!({"cmd": "stop"}), None)?;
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

const DEFAULT_HTTP_PORT: u16 = 9999;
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
fn network_warning(open: &[String], allow_local_targets: bool, allow: &[geist_core::access::Cidr]) -> Option<String> {
    if open.is_empty() {
        return None;
    }
    // With --allow it is the clients of those ranges; the others are told nothing.
    let who = match allow {
        [] => "Anyone who can reach that address".to_string(),
        ranges => format!("Clients from {} that can reach that address", ranges.iter().map(|range| range.to_string()).collect::<Vec<_>>().join(" and ")),
    };
    let mut text = format!(
        "warning: listening on {} without authentication. {who} can send traffic through \
         this proxy: they reach every host this machine can reach, on the internet and on its networks (other machines on \
         the LAN), as if they were this machine; and what they send is recorded here in clear text.\n",
        open.join(" and ")
    );
    if !allow.is_empty() {
        text.push_str("         (--allow: other clients from the network are closed unanswered.)\n");
    }
    text.push_str(if allow_local_targets {
        "warning: --allow-local-targets: they also reach what listens on this machine's loopback interface (127.0.0.1, \
         ::1), on link-local addresses and on this machine's own addresses (its LAN address)."
    } else {
        "         Targets on loopback, link-local and this machine's own addresses (its LAN address included) are refused for \
         them (--allow-local-targets lifts that); clients on this machine itself are not restricted."
    });
    Some(text)
}

/// What `run` says on stderr of each reverse proxy and port forward that listens on an
/// address others can reach: they were given that address explicitly, and are told what it
/// opens.
fn exposed_warnings(reverse: &[geist_core::reverse::Reverse], forward: &[geist_core::reverse::Forward]) -> Vec<String> {
    let said = |what: &str, listen: SocketAddr, to: &str| {
        format!(
            "warning: the {what} on {listen} is open to the network without authentication: anyone who can reach that address can reach {to} \
             through this machine, as this machine, and what they send is recorded here in clear text."
        )
    };
    let reverse = reverse.iter().filter(|spec| !spec.listen.ip().is_loopback()).map(|spec| said("reverse proxy", spec.listen, &spec.target.url()));
    let forward = forward.iter().filter(|spec| !spec.listen.ip().is_loopback()).map(|spec| said("port forward", spec.listen, &spec.target()));
    reverse.chain(forward).collect()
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
        // A hold is said when it begins, so that somebody answers it, and when it ends.
        "breakpoint" => {
            let (id, seq, phase) = (number("id"), number("seq"), text("phase"));
            return Some(match text("event").as_str() {
                "hit" => format!("        breakpoint {id}: exchange {seq} is held at its {phase} (`geist breakpoint held`, then `resume {id}` or `abort {id}`)"),
                "resumed" => format!("        breakpoint {id}: exchange {seq} went on as it was"),
                "edited" => format!("        breakpoint {id}: exchange {seq} went on, edited"),
                "aborted" => format!("        breakpoint {id}: exchange {seq} was aborted at its {phase}"),
                "timeout" => format!("        breakpoint {id}: exchange {seq} went on as it was: nobody answered in time"),
                other => format!("        breakpoint {id}: exchange {seq}: {other}"),
            });
        }
        // An old session the limits removed, or why they could not be applied.
        "auto-save" => {
            // What the pass at the start removed is said with the other start lines.
            if entry.get("at_start").and_then(|v| v.as_bool()) == Some(true) {
                return None;
            }
            return Some(match entry.get("removed").and_then(|v| v.as_str()) {
                Some(name) => format!("        auto-save: removed {name} ({}, started {})", autosave::size_said(number("bytes")), text("started")),
                None => format!("        auto-save: the limits could not be applied: {}", text("error")),
            });
        }
        // The mirror failed, or works again.
        "mirror" => {
            return Some(match entry.get("ok").and_then(|v| v.as_bool()) {
                Some(true) => format!("        mirror: copying to {} again", text("to")),
                _ => format!("        mirror: copying to {} failed: {}; recording goes on, and the mirror is tried again", text("to"), text("error")),
            });
        }
        // A QUIC client the proxy did not answer, or refused: no exchange, said as what it
        // is (a line that counts several says how many in its reason).
        "quic" => return Some(format!("        quic  {}  {}", text("client"), text("reason"))),
        // An exchange is printed once, when it has ended; a connection is not an exchange.
        "begin" | "conn" | "ws" | "udp" => return None,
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
    line.push_str(&rules_suffix(&entry));
    if let Some(error) = entry.get("err").and_then(|v| v.as_str()) {
        line.push_str("  error: ");
        line.push_str(error);
    }
    Some(line)
}

fn run(args: RunArgs) -> io::Result<()> {
    run_with(args, &mut SystemRunner)
}

/// `println!` for a run that has something to put back: a standard output that is gone (a
/// closed terminal, a reader that left) is not a reason to panic and leave the system
/// pointing at a proxy that has died.
macro_rules! say {
    ($($arg:tt)*) => {{
        let _ = print(&format!("{}\n", format_args!($($arg)*)));
    }};
}

/// [`run`], with what changes the system's proxy settings handed in: the real
/// `networksetup` for the command, one that runs nothing for a test.
fn run_with(args: RunArgs, runner: &mut dyn trust::Runner) -> io::Result<()> {
    let (listen, socks) = listen_addrs(args.listen, (!args.no_socks).then_some(args.socks), args.lan)?;
    let network = [Some(listen), socks].into_iter().flatten().filter(|addr| !addr.ip().is_loopback()).map(|a| a.to_string()).collect::<Vec<_>>();
    let extra_roots_pem = match &args.upstream_ca {
        Some(file) => Some(
            std::fs::read_to_string(file).map_err(|e| io::Error::new(e.kind(), format!("--upstream-ca {}: {e}", file.display())))?,
        ),
        None => None,
    };
    let h3 = h3_listen(args.h3.as_deref(), listen)?;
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
            client_certs: args.client_cert.clone(),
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
        bridge: args.bridge.map(|port| bridge::Options::at(api_addr(port))),
        rules: args.rules.clone(),
        breakpoint_timeout: Some(Duration::from_secs(args.breakpoint_timeout)),
        // Its keys are kept where the CA's are: in the configuration directory.
        wireguard: args.wireguard.map(|listen| wg::WgConfig { listen, state: args.ca.path().join(wg::STATE_FILE), host: args.wireguard_host.clone() }),
        quic: geist_core::QuicConfig {
            listen: h3,
            upstream: match args.h3_upstream {
                H3UpstreamArg::H2 => geist_core::H3Upstream::H2,
                H3UpstreamArg::Quic => geist_core::H3Upstream::Quic,
            },
            ..geist_core::QuicConfig::default()
        },
        // A session the proxy places itself is one of its own, and is marked so: only such
        // sessions are ever removed by the limits.
        auto_save: autosave::AutoSave {
            dir: session::default_sessions_dir(),
            own: args.session.is_none(),
            keep: args.auto_save_keep,
            max_bytes: args.auto_save_max_gb.map(|gb| (gb * 1e9) as u64),
            every: autosave::EVERY,
        },
        mirror: args.mirror.clone().map(replica::Mirror::to),
        reverse: args.reverse.clone(),
        forward: args.forward.clone(),
        allow: args.allow.clone(),
    };
    if let Some(warning) = network_warning(&network, args.allow_local_targets, &args.allow) {
        eprintln!("{warning}");
    }
    if let Some(warning) = args.wireguard.and_then(|listen| wg::network_warning(listen, args.allow_local_targets)) {
        eprintln!("{warning}");
    }
    for warning in exposed_warnings(&args.reverse, &args.forward) {
        eprintln!("{warning}");
    }
    // What a run that was killed left changed is put back before anything else is done:
    // the system may be pointing at a port nobody listens on.
    let config_dir = args.ca.path();
    if args.system_proxy && config_dir.join(sysproxy::STATE_FILE).exists() && sysproxy::off(&config_dir, &mut *runner)? {
        eprintln!("system proxy: put back the settings an earlier run left changed");
    }

    let cfg_auto_save = cfg.auto_save.clone();
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    runtime.block_on(async {
        let running = Proxy::start(cfg).await?;
        warn_about(running.ca());
        // A limit on open files the proxy could not raise far enough: it serves less at once.
        if let Some(note) = running.budget().note(args.max_connections) {
            eprintln!("warning: {note}");
        }
        let mut lines = running.session().subscribe();
        say!("geist {}", env!("CARGO_PKG_VERSION"));
        say!("http proxy   {}", running.http_addr());
        if let Some(socks) = running.socks_addr() {
            say!("socks5       {socks}");
        }
        say!("session      {}", running.session().dir().display());
        if cfg_auto_save.limited() {
            // The first pass runs beside the listeners, which serve meanwhile: said when it
            // is done.
            let removed_at_start = running.removed_at_start().await;
            let removed = match removed_at_start.len() {
                0 => String::new(),
                n => format!("; removed {n} at start"),
            };
            say!("auto-save    {} in {}{removed}", cfg_auto_save.said(), cfg_auto_save.dir.display());
            for gone in &removed_at_start {
                say!("             removed {} ({}, started {})", gone.dir.display(), autosave::size_said(gone.bytes), gone.started);
            }
        }
        if let Some(to) = running.mirror_to() {
            say!("mirror       {}", to.display());
        }
        for (addr, spec) in running.reverse_addrs().into_iter().zip(&args.reverse) {
            let host = if spec.keep_host { "; the client's Host goes along" } else { "" };
            say!("reverse      {addr} → {} (plain HTTP, or TLS as {}{host})", spec.target.url(), spec.leaf_name());
        }
        for (addr, spec) in running.forward_addrs().into_iter().zip(&args.forward) {
            say!("forward      {addr} → {} (TCP, passed through unread)", spec.target());
        }
        for (pattern, said) in running.client_certs() {
            say!("client cert  {pattern} → {said}, sent when a site asks for one");
        }
        if !args.allow.is_empty() {
            let ranges = args.allow.iter().map(|range| range.to_string()).collect::<Vec<_>>().join(", ");
            say!("allow        {ranges} (other clients from the network are closed unanswered; this machine and WireGuard devices are always served)");
        }
        if let Some(control) = running.control_path() {
            say!("control      {}", control.display());
        }
        if let Some(api) = running.api_addr() {
            say!("data api     http://{api}");
        }
        if let Some(bridge) = running.bridge_addr() {
            say!("bridge       ws://{bridge} for the Chrome extension (its token: `geist bridge token`)");
        }
        if let Some(h3) = running.h3_addr() {
            say!("http/3       {h3} (UDP), for a browser sent here; to sites {}", match args.h3_upstream {
                H3UpstreamArg::H2 => "over TCP, as the client's identity (--h3-upstream h2)",
                H3UpstreamArg::Quic => "over QUIC, plain-quic (--h3-upstream quic)",
            });
        }
        if let Some(wireguard) = running.wireguard() {
            let devices = match wireguard.monitor().peers().list().len() {
                1 => "1 device".to_string(),
                n => format!("{n} devices"),
            };
            // What a profile names is said with where it came from: it is what a device
            // must be able to reach.
            match wireguard.endpoint() {
                Ok((endpoint, how)) => say!("wireguard    {} (UDP), {devices}; profiles name {endpoint} ({how})", wireguard.monitor().addr()),
                Err(why) => say!("wireguard    {} (UDP), {devices}; no address for a profile: {why}", wireguard.monitor().addr()),
            }
            say!("             a device joins with `geist wireguard peer add NAME` and the WireGuard app");
        }
        // `mirror`, `profile:NAME` or `plain`, and the upstream proxy after it.
        let upstream = running.upstream_label();
        match upstream.strip_prefix("mirror") {
            Some(via) => say!("upstream     mirror (nearest profile when a client cannot be mirrored){via}"),
            None => say!("upstream     {upstream}"),
        }
        // Whether clients trust it is theirs to arrange: `geist ca install`.
        say!("ca           {} ({})", args.ca.path().join("ca.pem").display(), running.ca().common_name());
        // Said when there is something to say: a proxy that changes traffic says so.
        let on = running.rules().switched_on();
        if on > 0 || args.rules.is_some() {
            say!("rules        {} ({on} switched on)", running.rules_file().display());
        }

        let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        // A terminal that is closed or an SSH session that drops hangs up, and ctrl-\ quits:
        // each ends the run as a termination does, with everything put back.
        let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
        let mut quit = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::quit())?;
        if args.system_proxy {
            let (http, socks) = (system_proxy_addr(running.http_addr()), running.socks_addr().map(system_proxy_addr));
            if let Err(e) = sysproxy::on(&config_dir, http, socks, &mut *runner) {
                running.stop().await;
                return Err(e);
            }
            let saved = sysproxy::status(&config_dir);
            let services = saved.iter().flat_map(|saved| &saved.services).map(|s| s.name.as_str()).collect::<Vec<_>>().join(", ");
            say!("system proxy {http} for {services} (put back when the proxy stops)");
            for service in saved.iter().flat_map(|saved| saved.authenticated()) {
                eprintln!("warning: {service} had a user name and password, which the system does not hand out: the address is put back, the password has to be entered again in System Settings");
            }
        }
        let stopped = loop {
            tokio::select! {
                line = lines.recv() => match line {
                    // URLs and error texts come from clients and sites.
                    Ok(line) => {
                        if let Some(text) = exchange_line(&line) {
                            let _ = print(&format!("{text}\n"));
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => say!("        ({missed} lines not shown: see the session)"),
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break false,
                },
                _ = running.stopped() => break true,
                _ = tokio::signal::ctrl_c() => break false,
                _ = terminate.recv() => break false,
                _ = hangup.recv() => break false,
                _ = quit.recv() => break false,
            }
        };
        // First, while the proxy still answers: the system is not left pointing at a port
        // that is closed (unless the proxy was stopped from outside, and is closed already).
        let put_back = if args.system_proxy { sysproxy::off(&config_dir, &mut *runner).map(|_| ()) } else { Ok(()) };
        if !stopped {
            running.stop().await;
        }
        if args.system_proxy && put_back.is_ok() {
            say!("system proxy off: the network services have what they had before");
        }
        put_back
    })?;
    // Connections of the upstream client may still be winding down; do not wait for them.
    runtime.shutdown_background();
    Ok(())
}

/// Where the Data API listens: this machine only, whatever the port.
/// Where `--h3` listens: what was given, or — `--h3` alone — loopback on the HTTP port's
/// number (UDP and TCP ports are apart; 443 is not to be had without privileges on macOS).
fn h3_listen(given: Option<&str>, http: SocketAddr) -> io::Result<Option<SocketAddr>> {
    match given {
        None => Ok(None),
        Some("") => Ok(Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), http.port()))),
        Some(given) => given
            .parse::<SocketAddr>()
            .map(Some)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("--h3 {given:?}: an address and a port are needed, like 127.0.0.1:9999"))),
    }
}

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
    fn h3_is_off_unless_asked_for_and_then_beside_the_http_port() {
        let run = |args: &[&str]| match Cli::try_parse_from([&["geist", "run"], args].concat()).map(|cli| cli.command) {
            Ok(Some(Command::Run(args))) => (args.h3.clone(), args.h3_upstream == H3UpstreamArg::Quic),
            _ => panic!("{args:?} is not a `run`"),
        };
        let http: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        assert_eq!(run(&[]), (None, false));
        assert_eq!(h3_listen(run(&[]).0.as_deref(), http).unwrap(), None);
        assert_eq!(h3_listen(run(&["--h3"]).0.as_deref(), http).unwrap(), Some("127.0.0.1:9999".parse().unwrap()));
        assert_eq!(h3_listen(run(&["--h3", "--lan"]).0.as_deref(), http).unwrap(), Some("127.0.0.1:9999".parse().unwrap()));
        assert_eq!(h3_listen(run(&["--h3", "127.0.0.1:8443"]).0.as_deref(), http).unwrap(), Some("127.0.0.1:8443".parse().unwrap()));
        assert!(h3_listen(Some("nowhere"), http).is_err());
        assert_eq!(run(&["--h3-upstream", "quic"]), (None, true));
    }

    #[test]
    fn wireguard_is_off_unless_asked_for_and_then_on_every_interface_unless_told() {
        let run = |args: &[&str]| match Cli::try_parse_from([&["geist", "run"], args].concat()).map(|cli| cli.command) {
            Ok(Some(Command::Run(args))) => Ok((args.wireguard, args.wireguard_host)),
            Ok(_) => panic!("{args:?} is not a `run`"),
            Err(e) => Err(e.kind()),
        };
        assert_eq!(run(&[]), Ok((None, None)));
        assert_eq!(run(&["--wireguard"]), Ok((Some("0.0.0.0:51820".parse().unwrap()), None)));
        assert_eq!(run(&["--wireguard", "127.0.0.1:4500", "--wireguard-host", "vpn.example.test"]), Ok((Some("127.0.0.1:4500".parse().unwrap()), Some("vpn.example.test".to_string()))));
        // A flag after it is not taken for its address; a host for nothing is refused.
        assert_eq!(run(&["--wireguard", "--lan"]).map(|(listen, _)| listen), Ok(Some("0.0.0.0:51820".parse().unwrap())));
        assert_eq!(run(&["--wireguard-host", "vpn.example.test"]), Err(clap::error::ErrorKind::MissingRequiredArgument));
        assert_eq!(run(&["--wireguard", "nowhere"]), Err(clap::error::ErrorKind::ValueValidation));
    }

    #[test]
    fn a_profiles_endpoint_is_what_was_given_with_the_port_that_is_in_use() {
        let running = Devices::Running { control: PathBuf::new(), port: 4500, endpoint: Some(("192.0.2.5:4500".to_string(), "as given".to_string())), listed: Vec::new() };
        let file = Devices::File(None);
        let endpoint = |devices: &Devices, given: Option<&str>| devices.endpoint(given).map(|(endpoint, _)| endpoint).map_err(|e| e.kind());
        // Nothing given: the running proxy's own.
        assert_eq!(endpoint(&running, None), Ok("192.0.2.5:4500".to_string()));
        // A host alone gets the port in use: the running proxy's, else the default one.
        assert_eq!(endpoint(&running, Some("vpn.example.test")), Ok("vpn.example.test:4500".to_string()));
        assert_eq!(endpoint(&file, Some("vpn.example.test")), Ok("vpn.example.test:51820".to_string()));
        assert_eq!(endpoint(&file, Some("2001:db8::1")), Ok("[2001:db8::1]:51820".to_string()));
        // A host with a port is taken as it is.
        assert_eq!(endpoint(&running, Some("vpn.example.test:7")), Ok("vpn.example.test:7".to_string()));
        assert_eq!(endpoint(&file, Some("[2001:db8::1]:7")), Ok("[2001:db8::1]:7".to_string()));
        // What is no host is refused; so is having nothing to offer.
        assert_eq!(endpoint(&file, Some("a b")), Err(io::ErrorKind::InvalidInput));
        assert_eq!(endpoint(&file, Some("x\nAllowedIPs = 0.0.0.0/1")), Err(io::ErrorKind::InvalidInput));
        let lost = Devices::Running { control: PathBuf::new(), port: 4500, endpoint: None, listed: Vec::new() };
        assert_eq!(endpoint(&lost, None), Err(io::ErrorKind::InvalidInput));
        // Without a proxy and without a host it is this machine's own address, if it has one.
        if let Ok(own) = endpoint(&file, None) {
            assert!(own.ends_with(":51820") && !own.starts_with("0.0.0.0") && !own.starts_with("127."), "{own}");
        }
    }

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

    /// `browser launch` takes a program, the hosts that may speak HTTP/3 (comma separated)
    /// or `--h3-all`, never both, and a page.
    #[test]
    fn browser_launch_takes_hosts_or_all_and_a_page() {
        let launch = |args: &[&str]| match Cli::try_parse_from([&["geist", "browser", "launch"], args].concat()).map(|cli| cli.command) {
            Ok(Some(Command::Browser { command: BrowserCommand::Launch { chrome, h3_hosts, h3_all, url, .. } })) => Ok((chrome, h3_hosts, h3_all, url)),
            Ok(_) => panic!("{args:?} is not a launch"),
            Err(e) => Err(e.to_string()),
        };
        assert_eq!(launch(&[]), Ok((None, None, false, None)));
        assert_eq!(
            launch(&["--chrome", "/Applications/Chromium.app", "--h3-hosts", "a.example,b.example", "https://a.example/"]),
            Ok((Some(PathBuf::from("/Applications/Chromium.app")), Some(vec!["a.example".to_string(), "b.example".to_string()]), false, Some("https://a.example/".to_string())))
        );
        assert_eq!(launch(&["--h3-all"]), Ok((None, None, true, None)));
        assert!(launch(&["--h3-all", "--h3-hosts", "a.example"]).unwrap_err().contains("cannot be used with"));
        assert!(matches!(Cli::try_parse_from(["geist", "browser", "quit", "--port", "9000"]).map(|cli| cli.command), Ok(Some(Command::Browser { command: BrowserCommand::Quit(_) }))));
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
    fn the_bridge_is_off_unless_asked_for_and_on_port_7778_unless_told() {
        let run = |args: &[&str]| match Cli::try_parse_from([&["geist", "run"], args].concat()).map(|cli| cli.command) {
            Ok(Some(Command::Run(args))) => args.bridge,
            _ => panic!("{args:?} is not a `run`"),
        };
        assert_eq!(run(&[]), None);
        assert_eq!(run(&["--bridge"]), Some(7778));
        assert_eq!(run(&["--bridge", "7790", "--api"]), Some(7790));
        // A port, never an address: there is no way to name another interface.
        assert!(Cli::try_parse_from(["geist", "run", "--bridge", "0.0.0.0:7778"]).is_err());
        let bridge = |args: &[&str]| match Cli::try_parse_from([&["geist", "bridge"], args].concat()).map(|cli| cli.command) {
            Ok(Some(Command::Bridge { command })) => command,
            _ => panic!("{args:?} is not a `bridge`"),
        };
        assert!(matches!(bridge(&["status"]), BridgeCommand::Status(_)));
        assert!(matches!(bridge(&["token"]), BridgeCommand::Token { new: false, .. }));
        assert!(matches!(bridge(&["token", "--new"]), BridgeCommand::Token { new: true, .. }));
        assert!(matches!(bridge(&["cookies", "https://shop.test/"]), BridgeCommand::Cookies { header: false, .. }));
        match bridge(&["proxy", "on", "--host", "shop.test", "--host", "*.cdn.test"]) {
            BridgeCommand::Proxy { state, hosts, .. } => assert!(state == OnOff::On && hosts == ["shop.test", "*.cdn.test"]),
            _ => panic!("not a `bridge proxy`"),
        }
        assert!(matches!(bridge(&["proxy", "off"]), BridgeCommand::Proxy { state: OnOff::Off, .. }));
        // No way to have Chrome fetch from the command line's side of the network: `fetch`
        // is the window's, over the control socket.
        assert!(Cli::try_parse_from(["geist", "bridge", "fetch", "https://shop.test/"]).is_err());
        assert_eq!(
            cookie_line(&serde_json::json!({"name": "sid", "value": "1", "domain": "shop.test", "path": "/", "secure": true, "httpOnly": true, "sameSite": "lax", "partitionKey": {"topLevelSite": "https://shop.test"}})),
            "sid=1  shop.test/  Secure  HttpOnly  SameSite=lax  partitioned for https://shop.test"
        );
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

    /// Only the choice of address is run here. `system-proxy on` and `off` themselves, and
    /// `run --system-proxy`, are never run by a test: they would change this machine.
    #[test]
    fn the_system_is_pointed_at_a_given_address_or_at_a_proxy_on_this_machine_alone() {
        let status = |http: &str, socks: Option<&str>| {
            let reply = serde_json::json!({"ok": true, "http": http, "socks": socks});
            move || Ok(reply)
        };
        let unasked = || -> io::Result<serde_json::Value> { panic!("a given address needs no proxy to be asked") };
        // Given: as given, whatever it is; the proxy is not asked.
        assert_eq!(system_proxy_target(Some(addr("192.168.1.5:9999")), None, unasked).unwrap(), (addr("192.168.1.5:9999"), None));
        assert_eq!(system_proxy_target(Some(addr("127.0.0.1:9")), Some(addr("127.0.0.1:10")), unasked).unwrap(), (addr("127.0.0.1:9"), Some(addr("127.0.0.1:10"))));
        // Not given: the running proxy's, when that is on this machine alone.
        assert_eq!(system_proxy_target(None, None, status("127.0.0.1:9999", Some("127.0.0.1:8889"))).unwrap(), (addr("127.0.0.1:9999"), Some(addr("127.0.0.1:8889"))));
        assert_eq!(system_proxy_target(None, None, status("[::1]:9999", None)).unwrap(), (addr("[::1]:9999"), None));
        for (http, socks) in [("0.0.0.0:9999", None), ("192.168.1.5:9999", None), ("127.0.0.1:9999", Some("0.0.0.0:8889"))] {
            let error = system_proxy_target(None, None, status(http, socks)).unwrap_err().to_string();
            assert!(error.contains("--http 127.0.0.1:9999") && error.contains("not an address of this machine alone"), "{error}");
        }
        // No proxy answers: nothing to point at.
        let nobody = || Err(io::Error::new(io::ErrorKind::NotFound, "no proxy answers on the control socket /tmp/x.sock"));
        let error = system_proxy_target(None, None, nobody).unwrap_err().to_string();
        assert!(error.contains("no proxy answers") && error.contains("--http ADDR"), "{error}");
        assert!(system_proxy_target(None, None, || Ok(serde_json::json!({"ok": false}))).is_err());

        // `run --system-proxy` names its own ports: every interface is this machine.
        assert_eq!(system_proxy_addr(addr("0.0.0.0:9999")), addr("127.0.0.1:9999"));
        assert_eq!(system_proxy_addr(addr("[::]:9999")), addr("[::1]:9999"));
        assert_eq!(system_proxy_addr(addr("192.168.1.5:9999")), addr("192.168.1.5:9999"));
        assert_eq!(system_proxy_addr(addr("127.0.0.1:1")), addr("127.0.0.1:1"));
    }

    #[test]
    fn system_proxy_and_ca_serve_parse_as_documented() {
        let parse = |args: &[&str]| Cli::try_parse_from([&["geist"], args].concat()).map(|cli| cli.command);
        assert!(matches!(parse(&["system-proxy", "on"]), Ok(Some(Command::SystemProxy { command: SystemProxyCommand::On { http: None, socks: None, .. } }))));
        assert!(matches!(parse(&["system-proxy", "on", "--http", "127.0.0.1:9999", "--socks", "127.0.0.1:8889"]), Ok(Some(Command::SystemProxy { command: SystemProxyCommand::On { http: Some(_), socks: Some(_), .. } }))));
        // A SOCKS port alone would leave the rest to a proxy that may not be the same one.
        assert!(parse(&["system-proxy", "on", "--socks", "127.0.0.1:8889"]).is_err());
        assert!(matches!(parse(&["system-proxy", "off", "--ca-dir", "/x"]), Ok(Some(Command::SystemProxy { command: SystemProxyCommand::Off { .. } }))));
        assert!(matches!(parse(&["system-proxy", "status"]), Ok(Some(Command::SystemProxy { command: SystemProxyCommand::Status { .. } }))));
        assert!(parse(&["system-proxy"]).is_err() && parse(&["system-proxy", "toggle"]).is_err());
        match parse(&["run"]) {
            Ok(Some(Command::Run(args))) => assert!(!args.system_proxy),
            _ => panic!("`run` is not a `run`"),
        }
        match parse(&["run", "--system-proxy"]) {
            Ok(Some(Command::Run(args))) => assert!(args.system_proxy),
            _ => panic!("`run --system-proxy` is not a `run`"),
        }
        assert!(matches!(parse(&["ca", "serve"]), Ok(Some(Command::Ca { command: CaCommand::Serve { listen: None, lan: false, .. } }))));
        assert!(matches!(parse(&["ca", "serve", "--lan", "--listen", "192.168.1.5:9000"]), Ok(Some(Command::Ca { command: CaCommand::Serve { listen: Some(_), lan: true, .. } }))));
        // Not the SOCKS5 port's number.
        assert_ne!(DEFAULT_CA_SERVE_PORT, DEFAULT_SOCKS_PORT);
    }

    #[test]
    fn the_summary_names_the_proxy_the_services_and_what_cannot_be_put_back() {
        let setting = |server: &str, authenticated: bool| sysproxy::ProxySetting { enabled: !server.is_empty(), server: server.to_string(), port: 3128, authenticated };
        let saved = sysproxy::Saved {
            version: 1,
            http: addr("127.0.0.1:9999"),
            socks: Some(addr("127.0.0.1:8889")),
            socks_changed: true,
            services: vec![
                sysproxy::ServiceState { name: "Wi-Fi".into(), web: setting("proxy.corp.test", true), secure: setting("", false), socks: setting("", false), bypass: vec![] },
                sysproxy::ServiceState { name: "USB 10/100 LAN".into(), web: setting("", false), secure: setting("", false), socks: setting("", false), bypass: vec![] },
            ],
        };
        let text = system_proxy_summary(&saved, Path::new("/cfg/system-proxy.json"));
        assert!(text.starts_with("system proxy on: web and secure web proxy 127.0.0.1:9999, SOCKS proxy 127.0.0.1:8889
"), "{text}");
        assert!(text.contains("Wi-Fi, USB 10/100 LAN") && text.contains("/cfg/system-proxy.json") && text.contains("system-proxy off"), "{text}");
        assert!(text.contains("warning: Wi-Fi (web proxy proxy.corp.test:3128) had a user name and password"), "{text}");
    }

    #[test]
    fn only_lan_opens_the_listeners_to_the_network() {
        let (http, socks) = (addr("127.0.0.1:9999"), addr("127.0.0.1:8889"));
        // Nothing given: this machine only.
        assert_eq!(listen_addrs(None, Some(None), false).unwrap(), (http, Some(socks)));
        assert_eq!(listen_addrs(None, None, false).unwrap(), (http, None));
        assert_eq!(listen_addrs(Some(addr("[::1]:9000")), None, false).unwrap(), (addr("[::1]:9000"), None));
        // --lan moves the defaults to every interface, on their ports.
        assert_eq!(listen_addrs(None, Some(None), true).unwrap(), (addr("0.0.0.0:9999"), Some(addr("0.0.0.0:8889"))));
        // An address that was given is the address that is bound, with --lan too: asking for
        // one interface must never open all of them.
        let one = addr("192.168.1.5:9999");
        assert_eq!(listen_addrs(Some(one), Some(Some(addr("192.168.1.5:9999"))), true).unwrap(), (one, Some(addr("192.168.1.5:9999"))));
        assert_eq!(listen_addrs(Some(http), Some(Some(socks)), true).unwrap(), (http, Some(socks)));
        assert_eq!(listen_addrs(Some(one), Some(None), true).unwrap(), (one, Some(addr("0.0.0.0:8889"))));
        // Without --lan nothing but this machine.
        for (listen, socks) in [("0.0.0.0:9999", None), ("192.168.1.5:9999", None), ("127.0.0.1:9999", Some("0.0.0.0:8889"))] {
            let error = listen_addrs(Some(addr(listen)), socks.map(|s| Some(addr(s))), false).unwrap_err().to_string();
            assert!(error.contains("--lan"), "{error}");
        }
    }

    #[test]
    fn the_network_warning_says_what_others_can_reach() {
        assert_eq!(network_warning(&[], false, &[]), None);
        assert_eq!(network_warning(&[], true, &[]), None);
        let warning = network_warning(&["0.0.0.0:9999".to_string(), "0.0.0.0:8889".to_string()], false, &[]).unwrap();
        assert!(warning.contains("0.0.0.0:9999 and 0.0.0.0:8889"), "{warning}");
        assert!(warning.contains("without authentication") && warning.contains("other machines on the LAN"), "{warning}");
        assert!(warning.contains("loopback, link-local and this machine's own addresses (its LAN address included) are refused") && warning.contains("--allow-local-targets"), "{warning}");
        let lifted = network_warning(&["192.168.1.5:9999".to_string()], true, &[]).unwrap();
        assert!(lifted.contains("they also reach what listens on this machine's loopback"), "{lifted}");
        // With --allow, it is the clients of those ranges, and the others are told nothing.
        let allow = [geist_core::access::Cidr::parse("192.168.1.0/24").unwrap(), geist_core::access::Cidr::parse("10.0.0.5").unwrap()];
        let allowed = network_warning(&["0.0.0.0:9999".to_string()], false, &allow).unwrap();
        assert!(allowed.contains("Clients from 192.168.1.0/24 and 10.0.0.5/32 that can reach that address") && allowed.contains("other clients from the network are closed unanswered"), "{allowed}");
        assert!(!allowed.contains("Anyone who can reach"), "{allowed}");
    }

    #[test]
    fn a_reverse_proxy_or_forward_open_to_the_network_is_warned_about() {
        let reverse = |spec: &str| geist_core::reverse::Reverse::parse(spec).unwrap();
        let forward = |spec: &str| geist_core::reverse::Forward::parse(spec).unwrap();
        // On loopback: nothing to say.
        assert_eq!(exposed_warnings(&[reverse("8443=https://api.shop.example")], &[forward("5433=db.internal:5432")]), Vec::<String>::new());
        let said = exposed_warnings(&[reverse("0.0.0.0:8443=https://api.shop.example"), reverse("127.0.0.1:8080=http://localhost:3000")], &[forward("192.168.1.5:5433=db.internal:5432")]);
        assert_eq!(said.len(), 2, "{said:#?}");
        assert!(said[0].contains("the reverse proxy on 0.0.0.0:8443") && said[0].contains("https://api.shop.example") && said[0].contains("without authentication"), "{}", said[0]);
        assert!(said[1].contains("the port forward on 192.168.1.5:5433") && said[1].contains("db.internal:5432") && said[1].contains("recorded here"), "{}", said[1]);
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
        // A QUIC client that was not answered or was refused is no exchange: it is said as
        // what it is, with how many when the line counts several.
        let quic = r#"{"kind":"quic","t":"…","client":"127.0.0.1:5000","reason":"not answered: QUIC version 0x1a2a3a4a is not one the proxy speaks","conn":null}"#;
        assert_eq!(exchange_line(quic).unwrap(), "        quic  127.0.0.1:5000  not answered: QUIC version 0x1a2a3a4a is not one the proxy speaks");
        let counted = r#"{"kind":"quic","t":"…","client":"127.0.0.1","reason":"not answered: 292 more clients of this address in 5 s","count":292,"conn":null}"#;
        assert_eq!(exchange_line(counted).unwrap(), "        quic  127.0.0.1  not answered: 292 more clients of this address in 5 s");
        // What the auto-save limits removed, and how the mirror stands.
        let removed = r#"{"kind":"auto-save","t":"…","removed":"2026-11-30T09-12-44-4242","bytes":3400000,"started":"2026-11-30T09:12:44.120+01:00"}"#;
        assert_eq!(exchange_line(removed).unwrap(), "        auto-save: removed 2026-11-30T09-12-44-4242 (3.4 MB, started 2026-11-30T09:12:44.120+01:00)");
        let failed = r#"{"kind":"auto-save","t":"…","error":"/s: permission denied"}"#;
        assert_eq!(exchange_line(failed).unwrap(), "        auto-save: the limits could not be applied: /s: permission denied");
        let mirror = r#"{"kind":"mirror","t":"…","ok":false,"to":"/share/s","error":"/share/s: No space left on device"}"#;
        assert_eq!(exchange_line(mirror).unwrap(), "        mirror: copying to /share/s failed: /share/s: No space left on device; recording goes on, and the mirror is tried again");
        assert_eq!(exchange_line(r#"{"kind":"mirror","t":"…","ok":true,"to":"/share/s"}"#).unwrap(), "        mirror: copying to /share/s again");
        // What the pass at the start removed is said with the start lines, not again.
        assert_eq!(exchange_line(r#"{"kind":"auto-save","t":"…","removed":"old","bytes":10,"started":"…","at_start":true}"#), None);
    }

    // ── `run --system-proxy`, ended from outside ───────────────────────────────────────────
    //
    // The real command cannot be run by a test: it would change this machine's network
    // settings. What is run instead is this test program itself, once more, as a child
    // process that calls `run_with` with a runner that only writes down what it is asked
    // (`child_process_of_the_system_proxy_tests`, which does nothing unless the variable
    // below names its directory). The child is a process of its own, so it can be sent a
    // signal and can have its standard output closed without disturbing any other test.

    const CHILD: &str = "GEIST_TEST_SYSTEM_PROXY_RUN";

    /// A `networksetup` that exists only here: one service without a proxy. It appends
    /// what it is asked to `runner.log` and runs nothing. While `gate` is in the directory
    /// it waits, before the first change, for `proceed` to be there.
    struct LoggingRunner(PathBuf);

    impl LoggingRunner {
        fn note(&self, args: &[String]) {
            let mut log = std::fs::OpenOptions::new().append(true).create(true).open(self.0.join("runner.log")).unwrap();
            writeln!(log, "{}", args.join(" ")).unwrap();
        }
    }

    impl trust::Runner for LoggingRunner {
        fn run(&mut self, program: &str, args: &[String]) -> io::Result<i32> {
            assert_eq!(program, "networksetup");
            let waiting = std::time::Instant::now();
            while self.0.join("gate").exists() && !self.0.join("proceed").exists() && waiting.elapsed() < Duration::from_secs(20) {
                std::thread::sleep(Duration::from_millis(10));
            }
            self.note(args);
            Ok(0)
        }

        fn output(&mut self, program: &str, args: &[String]) -> io::Result<(i32, String)> {
            assert_eq!(program, "networksetup");
            let said = match args[0].as_str() {
                "-listallnetworkservices" => "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Thunderbolt Bridge\n",
                "-getwebproxy" | "-getsecurewebproxy" | "-getsocksfirewallproxy" => "Enabled: No\nServer: \nPort: 0\nAuthenticated Proxy Enabled: 0\n",
                "-getproxybypassdomains" => "There aren't any bypass domains set on Wi-Fi.\n",
                other => panic!("networksetup was asked for {other}"),
            };
            Ok((0, said.to_string()))
        }
    }

    /// Not a test of its own: the child process of the tests below. Without the variable
    /// it does nothing.
    #[test]
    fn child_process_of_the_system_proxy_tests() {
        let Some(dir) = std::env::var_os(CHILD).map(PathBuf::from) else { return };
        // The parent has read the test program's own first lines by now.
        while !dir.join("go").exists() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let text = |name: &str| dir.join(name).to_string_lossy().into_owned();
        let args = ["geist", "run", "--listen", "127.0.0.1:0", "--no-socks", "--probe", "off", "--system-proxy"].map(String::from).into_iter()
            .chain(["--ca-dir".to_string(), text("ca"), "--session".to_string(), text("session"), "--control".to_string(), text("c.sock")]);
        let Ok(Some(Command::Run(args))) = Cli::try_parse_from(args).map(|cli| cli.command) else { panic!("not a `run`") };
        let ended = run_with(args, &mut LoggingRunner(dir.clone()));
        std::fs::write(dir.join("result"), match ended {
            Ok(()) => "ok".to_string(),
            Err(e) => format!("error: {e}"),
        })
        .unwrap();
        // Without a word from the test program: its standard output may be closed.
        std::process::exit(0);
    }

    fn wait_for(what: &str, child: &mut std::process::Child, done: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while !done() {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("the run ended ({status}) before {what}");
            }
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                panic!("waited in vain for {what}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Runs `run --system-proxy` in a child with the logging runner, ends it with `signal`
    /// once the system proxy is on, and returns how the child ended and what its runner
    /// was asked after the settings had been changed. With `close_stdout`, nobody reads
    /// what the run prints from the moment it begins to change the settings.
    fn end_a_system_proxy_run(signal: &str, close_stdout: bool) -> (tempfile::TempDir, std::process::ExitStatus, String) {
        use std::io::BufRead as _;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        if close_stdout {
            std::fs::write(dir.join("gate"), "").unwrap();
        }
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::child_process_of_the_system_proxy_tests", "--nocapture", "--test-threads=1"])
            .env(CHILD, &dir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // What the test program says before the test begins is read, so that it begins.
        let mut out = io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        while !line.starts_with("running 1 test") {
            line.clear();
            assert!(out.read_line(&mut line).unwrap() > 0, "the child said nothing");
        }
        std::fs::write(dir.join("go"), "").unwrap();
        let log = || std::fs::read_to_string(dir.join("runner.log")).unwrap_or_default();
        let reader = if close_stdout {
            // The runner waits at its first change. From here on standard output is a pipe
            // nobody reads: what the run prints next meets a closed pipe.
            // (What the system had is saved before anything is changed.)
            wait_for("what the system had to be saved", &mut child, || dir.join("ca/system-proxy.json").is_file());
            assert_eq!(log(), "", "the runner did not wait");
            drop(out);
            std::fs::write(dir.join("proceed"), "").unwrap();
            None
        } else {
            // Read to the end on a thread, so that the run never waits for a reader.
            Some(std::thread::spawn(move || io::copy(&mut out, &mut io::sink())))
        };
        wait_for("the system proxy to be on", &mut child, || log().contains("-setproxybypassdomains") && dir.join("ca/system-proxy.json").is_file());
        // A moment for the run to get from there to where it waits for its end.
        std::thread::sleep(Duration::from_millis(300));
        let on = log();
        assert!(std::process::Command::new("kill").args([signal, &child.id().to_string()]).status().unwrap().success());
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                panic!("the run did not end on {signal}");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        if let Some(reader) = reader {
            let _ = reader.join();
        }
        let after = log()[on.len()..].to_string();
        (tmp, status, after)
    }

    fn assert_put_back(signal: &str, (tmp, status, after): (tempfile::TempDir, std::process::ExitStatus, String)) {
        let dir = tmp.path();
        assert!(after.contains("-setwebproxystate Wi-Fi off") && after.contains("-setsecurewebproxystate Wi-Fi off"), "{signal}: the run ended ({status}) and the system proxy was not put back; its runner was asked {after:?} after the proxy was on");
        assert!(!dir.join("ca/system-proxy.json").exists(), "{signal}: the saved state is still there");
        assert_eq!(std::fs::read_to_string(dir.join("result")).unwrap_or_default(), "ok", "{signal}: {status}");
        assert!(status.success(), "{signal}: {status}");
        assert!(!dir.join("c.sock").exists(), "{signal}: the proxy did not stop in order, its control socket is still there");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_system_proxy_run_puts_the_settings_back_when_it_is_terminated_hung_up_on_or_quit() {
        for signal in ["-TERM", "-INT", "-HUP", "-QUIT"] {
            assert_put_back(signal, end_a_system_proxy_run(signal, false));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_system_proxy_run_puts_the_settings_back_when_nobody_reads_what_it_prints() {
        assert_put_back("-HUP with standard output closed", end_a_system_proxy_run("-HUP", true));
    }
}
