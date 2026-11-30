//! Where the window's lines come from while a proxy is recording: the index lines of the
//! run, as they are written.
//!
//! The window has no private way to a proxy's data. A proxy somebody else started is
//! followed through its control socket's `attach`, as `geist attach` follows it; the
//! window's own proxy is the same core, subscribed to the same lines. Either way a thread
//! of the feed's own waits for the lines and hands them over; the window takes them with
//! [`Feed::poll`] when its waker has been called.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread::JoinHandle;

use tokio::sync::broadcast::error::RecvError;
use tokio::sync::oneshot;
use geist_core::RunningProxy;

use crate::model::Model;

/// Events waiting for the window. A window that cannot keep up makes the feed's thread
/// wait here; the proxy then finds its reader slow and says `lagged`, and the model reads
/// the index from the disk: nothing queues without end.
const WAITING: usize = 4096;

pub enum Source {
    /// A proxy that is running already, by its control socket.
    Attached { control: PathBuf },
    /// The window's own proxy, started in this process. It stops when the feed is dropped.
    Own(RunningProxy),
    /// A session nobody is recording into.
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedEvent {
    /// One index line, as written.
    Line(String),
    /// Lines were missed: the index on the disk has them.
    Lagged,
    /// The proxy has stopped, or went away. Nothing follows.
    Stopped,
}

impl FeedEvent {
    /// What a line from the control socket's `attach` is: an index line, or the note that
    /// the reader fell behind (`{"kind":"lagged","missed":N}`), which is no line of the index.
    pub fn of_line(line: &str) -> FeedEvent {
        if line.starts_with("{\"kind\":\"lagged\"") { FeedEvent::Lagged } else { FeedEvent::Line(line.to_string()) }
    }
}

/// Does to the model what an event of the feed says.
pub fn apply(model: &mut Model, event: FeedEvent) {
    match event {
        FeedEvent::Line(line) => model.apply_line(&line),
        // An index that cannot be read now leaves the model as it is; it stays readable.
        FeedEvent::Lagged => {
            let _ = model.heal();
        }
        FeedEvent::Stopped => model.set_stopped(),
    }
}

/// How the feed's thread is told to end.
enum Hangup {
    None,
    /// Shutting the socket down ends the read the thread waits in.
    Socket(UnixStream),
    Signal(oneshot::Sender<()>),
}

pub struct Feed {
    events: Option<Receiver<FeedEvent>>,
    thread: Option<JoinHandle<()>>,
    hangup: Hangup,
    control: Option<PathBuf>,
}

/// The thread's end of the feed.
struct Out<W> {
    events: SyncSender<FeedEvent>,
    waker: W,
}

impl<W: Fn()> Out<W> {
    /// False when the window has stopped listening.
    fn send(&self, event: FeedEvent) -> bool {
        let sent = self.events.send(event).is_ok();
        if sent {
            (self.waker)();
        }
        sent
    }
}

impl Feed {
    /// Starts following `source`. `waker` is called, from another thread, whenever
    /// [`Feed::poll`] has something new.
    pub fn start(source: Source, waker: impl Fn() + Send + 'static) -> Feed {
        let (events, taken) = sync_channel(WAITING);
        let out = Out { events, waker };
        match source {
            Source::Closed => Feed { events: None, thread: None, hangup: Hangup::None, control: None },
            Source::Attached { control } => {
                // Connected here, not on the thread: whoever reads the session's directory
                // after this returns has missed no line.
                let attached = attach(&control);
                let hangup = attached.as_ref().and_then(|stream| stream.try_clone().ok()).map_or(Hangup::None, Hangup::Socket);
                let thread = spawn(move || {
                    if let Some(stream) = attached {
                        for line in BufReader::new(stream).lines() {
                            let Ok(line) = line else { break };
                            if !out.send(FeedEvent::of_line(&line)) {
                                return;
                            }
                        }
                    }
                    out.send(FeedEvent::Stopped);
                });
                Feed { events: Some(taken), thread, hangup, control: Some(control) }
            }
            Source::Own(proxy) => {
                let control = proxy.control_path().map(Path::to_path_buf);
                // Subscribed here for the same reason.
                let mut lines = proxy.session().subscribe();
                let (hangup, mut hung_up) = oneshot::channel();
                let thread = spawn(move || {
                    // The proxy runs on the runtime it was started on; this one only waits.
                    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().build() else {
                        out.send(FeedEvent::Stopped);
                        return;
                    };
                    runtime.block_on(async {
                        // False when the window hung up: it is told nothing more.
                        let announce = async {
                            let stopped = proxy.stopped();
                            tokio::pin!(stopped);
                            loop {
                                let event = tokio::select! {
                                    line = lines.recv() => match line {
                                        Ok(line) => FeedEvent::Line(line),
                                        Err(RecvError::Lagged(_)) => FeedEvent::Lagged,
                                        Err(RecvError::Closed) => return true,
                                    },
                                    _ = &mut stopped => return true,
                                    // The window is closing, or is done with this proxy.
                                    _ = &mut hung_up => return false,
                                };
                                if !out.send(event) {
                                    return false;
                                }
                            }
                        }
                        .await;
                        if announce {
                            out.send(FeedEvent::Stopped);
                        }
                        // Stopped by somebody else or let go of by the window: either way
                        // the proxy does not outlive its feed, and ends in order (what is
                        // in flight is written as incomplete).
                        proxy.stop().await;
                    });
                });
                Feed { events: Some(taken), thread, hangup: Hangup::Signal(hangup), control }
            }
        }
    }

    /// The next event, if one is waiting.
    pub fn poll(&mut self) -> Option<FeedEvent> {
        self.events.as_ref()?.try_recv().ok()
    }

    /// The control socket of the proxy that is followed, when it has one: where `status`
    /// and `record` are sent, by the window as by the command line.
    pub fn control(&self) -> Option<&Path> {
        self.control.as_deref()
    }
}

fn spawn(run: impl FnOnce() + Send + 'static) -> Option<JoinHandle<()>> {
    std::thread::Builder::new().name("geist-feed".into()).spawn(run).ok()
}

/// Connects to a proxy's control socket and asks for its index lines. `None` when no proxy
/// answers there or it refuses.
fn attach(control: &Path) -> Option<UnixStream> {
    let mut stream = UnixStream::connect(control).ok()?;
    stream.write_all(b"{\"cmd\":\"attach\"}\n").ok()?;
    // The answer, read byte by byte so that nothing of the first line after it is taken.
    let mut answer = Vec::new();
    let mut byte = [0u8];
    while std::io::Read::read(&mut stream, &mut byte).ok()? == 1 && byte[0] != b'\n' {
        answer.push(byte[0]);
    }
    String::from_utf8_lossy(&answer).contains("\"ok\":true").then_some(stream)
}

impl Drop for Feed {
    /// Ends the thread and waits for it: an attached proxy is let go of, the window's own
    /// is stopped (its exchanges in flight are written as incomplete).
    fn drop(&mut self) {
        // First, so that a thread waiting to hand an event over stops waiting.
        self.events = None;
        match std::mem::replace(&mut self.hangup, Hangup::None) {
            Hangup::None => {}
            Hangup::Socket(stream) => {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
            Hangup::Signal(hangup) => {
                let _ = hangup.send(());
            }
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
