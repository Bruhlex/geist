//! `geist-window`: the window of Geist.
//!
//! ```text
//! geist-window [SESSION_DIR] [--control PATH] [--listen ADDR]
//! ```
//!
//! With a session directory it shows that session, read-only. Without one it follows the
//! proxy that is running (the one whose control socket answers: `--control`, or the default
//! socket of the port in `--listen`, or of port 9999), and when none is, it starts one of
//! its own with the defaults of `geist run`, which stops when the window closes.
//!
//! The flags of the toolkit come on top: `--scene NAME --snap out.png` renders a canned
//! session without a window (`--list-scenes` names them).

mod actions;
#[cfg(test)]
mod autosave_tests;
mod breakpoint_ui;
#[cfg(test)]
mod breakpoint_tests;
mod breakpoint_view;
mod browser_ui;
#[cfg(test)]
mod browser_tests;
mod compose;
mod demo;
mod detail;
#[cfg(test)]
mod dns_tests;
mod devices_ui;
#[cfg(test)]
mod devices_tests;
mod devices_view;
#[cfg(test)]
mod export_tests;
mod feed;
mod find;
mod har_ui;
#[cfg(test)]
mod find_tests;
mod layout;
mod layout_ui;
mod listeners_ui;
#[cfg(test)]
mod listeners_tests;
#[cfg(test)]
mod layout_tests;
mod list;
mod menu;
mod model;
mod parts;
#[cfg(test)]
mod model_tests;
mod rules_ui;
#[cfg(test)]
mod rules_tests;
mod rules_view;
mod theme;
#[cfg(test)]
mod throttle_tests;
mod viewers;
#[cfg(test)]
mod viewers_tests;
mod window;
#[cfg(test)]
mod window_tests;

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use rune::{App, AppSpec, Waker};
use geist_core::upstream::UpstreamConfig;
use geist_core::{Config, Control, Limits, LocalTargets, Probe, Proxy, bridge, control, default_config_dir, session};

use window::WinState;

/// Where `geist run` listens unless told otherwise.
const DEFAULT_HTTP: &str = "127.0.0.1:9999";
const DEFAULT_SOCKS_PORT: u16 = 8889;

const USAGE: &str = "usage: geist-window [SESSION_DIR] [--control PATH] [--listen ADDR]";

/// What the command line asks for, beside the toolkit's own flags.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Args {
    /// A session directory to show, read-only.
    session: Option<PathBuf>,
    /// The control socket of the proxy to follow.
    control: Option<PathBuf>,
    /// Where the proxy listens: the one to follow, or the window's own.
    listen: Option<SocketAddr>,
}

impl Args {
    fn parse(args: &[String]) -> Result<Args, String> {
        let mut parsed = Args::default();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let (flag, inline) = match arg.split_once('=') {
                Some((flag, value)) if flag.starts_with("--") => (flag, Some(value.to_string())),
                _ => (arg.as_str(), None),
            };
            let mut value = || inline.clone().or_else(|| args.next().cloned()).ok_or_else(|| format!("{flag} needs a value\n{USAGE}"));
            match flag {
                "--control" => parsed.control = Some(PathBuf::from(value()?)),
                "--listen" => {
                    let value = value()?;
                    parsed.listen = Some(value.parse().map_err(|_| format!("--listen {value}: not an address like 127.0.0.1:9999\n{USAGE}"))?);
                }
                flag if flag.starts_with('-') => return Err(format!("{flag}: no such option\n{USAGE}")),
                dir if parsed.session.is_none() => parsed.session = Some(PathBuf::from(dir)),
                extra => return Err(format!("{extra}: one session directory at a time\n{USAGE}")),
            }
        }
        if parsed.session.is_some() && (parsed.control.is_some() || parsed.listen.is_some()) {
            return Err(format!("a session directory is only read: --control and --listen say which proxy to follow, and go without one\n{USAGE}"));
        }
        if let Some(listen) = parsed.listen
            && !listen.ip().is_loopback()
        {
            // As `run` has it: a proxy that reads TLS is opened to the network on purpose,
            // and the window has no `--lan`.
            return Err(format!("--listen {listen} is reachable from other machines: start that proxy with `geist run --lan` and attach the window to it"));
        }
        Ok(parsed)
    }
}

static ARGS: OnceLock<Args> = OnceLock::new();

/// A proxy of the window's own, with the defaults of `geist run`, and the runtime it
/// runs on.
fn start_proxy(args: &Args) -> io::Result<(geist_core::RunningProxy, tokio::runtime::Runtime)> {
    let listen = args.listen.unwrap_or_else(|| DEFAULT_HTTP.parse().expect("the default address"));
    // The bridge to the Chrome extension is on in the window's proxy, on its usual port.
    // When that port is taken (another proxy has it), the proxy starts without: the
    // "Chrome extension…" panel then says that there is no bridge.
    let bridge_addr = SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), bridge::DEFAULT_PORT);
    let cfg = |with_bridge: bool| Config {
        listen,
        // `run` listens for SOCKS5 beside HTTP. Beside another port than the default one,
        // the system picks the port.
        socks: Some(SocketAddr::new(listen.ip(), if args.listen.is_some() { 0 } else { DEFAULT_SOCKS_PORT })),
        ca_dir: default_config_dir(),
        session_dir: session::new_session_dir(),
        upstream: UpstreamConfig { connect_timeout: Duration::from_secs(30), ..UpstreamConfig::default() },
        passthrough: Vec::new(),
        focus: Vec::new(),
        probe: Probe::Rustls,
        control: args.control.clone().map_or(Control::PerPort, Control::At),
        limits: Limits::default(),
        local_targets: LocalTargets::FromLoopbackOnly,
        api: None,
        bridge: with_bridge.then(|| bridge::Options::at(bridge_addr)),
        // The rules of `rules.json` in the configuration directory, as `geist run` has them.
        rules: None,
        breakpoint_timeout: None,
        wireguard: None,
        quic: geist_core::QuicConfig::default(),
        // Its session is made in the sessions directory, as `geist run` makes it: marked as
        // one of the proxy's own. The window sets no limits.
        auto_save: geist_core::autosave::AutoSave { dir: session::default_sessions_dir(), own: true, ..Default::default() },
        mirror: None,
        reverse: Vec::new(),
        forward: Vec::new(),
        allow: Vec::new(),
    };
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let running = match runtime.block_on(Proxy::start(cfg(true))) {
        Err(e) if e.kind() == io::ErrorKind::AddrInUse && e.to_string().contains("bridge") => runtime.block_on(Proxy::start(cfg(false)))?,
        started => started?,
    };
    Ok((running, runtime))
}

fn own_proxy(args: &Args, waker: Waker) -> io::Result<WinState> {
    let (running, runtime) = start_proxy(args)?;
    WinState::own(running, runtime, move || waker())
}

/// Where the proxy's control socket is, by the arguments.
fn control_path(args: &Args) -> PathBuf {
    let port = args.listen.map_or(9999, |listen| listen.port());
    args.control.clone().unwrap_or_else(|| control::default_control_path(port))
}

/// A proxy for a window that has none and is asked to send something: the one that is
/// running, else one of the window's own. Called on a worker thread.
fn launch(args: &Args) -> io::Result<actions::Launched> {
    // A session directory was asked for, not a proxy: the usual port and socket.
    let args = Args { session: None, ..args.clone() };
    let control = control_path(&args);
    if control::request(&control, "status").is_ok() {
        return Ok(actions::Launched::Attached(control));
    }
    start_proxy(&args).map(|(running, runtime)| actions::Launched::Own(running, runtime))
}

/// What the window opens with.
fn open(args: &Args, waker: Waker) -> WinState {
    if let Some(dir) = &args.session {
        return WinState::of_session(dir).unwrap_or_else(|e| WinState::failed(e.to_string()));
    }
    let control = control_path(args);
    // A proxy that answers there is followed; only when none does is one started.
    match control::request(&control, "status") {
        Ok(_) => {
            let wake = waker.clone();
            return WinState::attached(&control, move || wake()).unwrap_or_else(|e| WinState::failed(e.to_string()));
        }
        // One is there and says nothing (suspended, stuck): neither followed nor replaced.
        Err(e) if e.kind() == io::ErrorKind::TimedOut => return WinState::failed(e.to_string()),
        Err(_) => {}
    }
    own_proxy(args, waker).unwrap_or_else(|e| WinState::failed(format!("the proxy could not be started: {e}")))
}

fn setup(s: &mut WinState, waker: Waker) {
    // A headless render shows a scene's canned session: no proxy, nothing of the user's.
    if rune::is_headless() {
        return;
    }
    let args = ARGS.get().cloned().unwrap_or_default();
    *s = open(&args, waker.clone());
    // What is saved, what was sent, and the drafts that were open when the window closed.
    s.compose = compose::Compose::load(&default_config_dir(), Some(waker.clone()));
    // Whatever works on another thread wakes the window when it is through.
    s.set_waker(waker);
    s.launcher = Some(std::sync::Arc::new(move || launch(&args)));
    // Where the proxy's certificate authority is, and what was saved of the system's proxy
    // settings. The real `networksetup` is handed out here and nowhere else: to the window
    // a person sits at, which runs it when "System proxy" is pressed in the menu.
    s.config_dir = Some(default_config_dir());
    // Where the dividers stood and which columns were shown when the window last closed.
    s.layout = layout::Layout::load(&default_config_dir());
    s.layout_dir = Some(default_config_dir());
    s.runners = Some(std::sync::Arc::new(actions::system_runner));
    // What the Devices panel offers as the host devices reach this machine at: its address
    // on the network with the default route (nothing is sent to find it).
    s.devices.suggest_host = Some(|| geist_core::wg::default_host().map(|ip| ip.to_string()));
    s.refresh_status();
    // The proxy's rules, and what its breakpoints hold: asked on workers.
    s.read_rules();
    s.read_held();
}

/// How long quitting may take at most before it gives up on what does not answer.
const QUIT_WITHIN: Duration = Duration::from_secs(4);

/// The app quits (the window closed, ⌘Q, a logout): the system proxy is put back, the
/// drafts are written and the window's own proxy is stopped in order ([`WinState::quit`]).
fn on_quit(s: &mut WinState, _: &mut rune::Tx) {
    for line in s.quit(QUIT_WITHIN) {
        eprintln!("geist-window: {line}");
    }
}

fn main() {
    // While the process still has one thread: later the time zone cannot be asked for, and
    // a proxy of the window's own names its session by the local time.
    session::remember_local_offset();
    match Args::parse(rune::extra_args()) {
        Ok(args) => {
            let _ = ARGS.set(args);
        }
        Err(why) => {
            eprintln!("geist-window: {why}");
            std::process::exit(2);
        }
    }
    let spec = AppSpec::<WinState> {
        min_size: Some((1100.0, 480.0)),
        fonts: theme::FONTS,
        families: theme::FAMILIES,
        setup: Some(setup),
        poll: Some(window::poll),
        on_key: Some(window::on_key),
        scenes: demo::SCENES,
        ..AppSpec::new("Geist", (1360.0, 820.0), WinState::default, window::view)
    };
    // The toolkit ends the process when the quit hooks have run and drops nothing: what
    // must happen when the window closes happens in the hook.
    App::new(spec).on_quit(on_quit).run();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Args, String> {
        Args::parse(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn arguments_say_what_to_open() {
        assert_eq!(parse(&[]), Ok(Args::default()));
        assert_eq!(parse(&["/tmp/a session"]), Ok(Args { session: Some("/tmp/a session".into()), ..Args::default() }));
        assert_eq!(
            parse(&["--control", "/tmp/x.sock", "--listen", "127.0.0.1:9000"]),
            Ok(Args { session: None, control: Some("/tmp/x.sock".into()), listen: Some("127.0.0.1:9000".parse().unwrap()) })
        );
        assert_eq!(parse(&["--listen=[::1]:9000"]).unwrap().listen, Some("[::1]:9000".parse().unwrap()));
        for (wrong, says) in [
            (&["--control"][..], "--control needs a value"),
            (&["--listen", "9999"], "not an address"),
            (&["--lan"], "--lan: no such option"),
            (&["a", "b"], "one session directory at a time"),
            (&["a", "--control", "/tmp/x.sock"], "a session directory is only read"),
            (&["--listen", "0.0.0.0:9999"], "reachable from other machines"),
            (&["--listen", "192.168.1.5:9999"], "reachable from other machines"),
        ] {
            let said = parse(wrong).expect_err(&format!("{wrong:?} was taken"));
            assert!(said.contains(says), "{wrong:?}: {said}");
        }
    }
}
