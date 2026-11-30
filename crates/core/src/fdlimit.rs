//! Open files: every client connection, every connection to a site, every UDP flow of a
//! WireGuard device and every record being written is a file descriptor, and macOS starts a
//! process with a soft limit of 256 of them. A proxy that ran into it would fail to record
//! ("Too many open files") while it still forwarded.
//!
//! So at start ([`raise`]) the soft limit is raised to `min(hard limit, 10240)`, and on
//! macOS also to no more than `kern.maxfilesperproc` (`setrlimit` refuses
//! `RLIM_INFINITY` and anything above `OPEN_MAX`, 10240, for `RLIMIT_NOFILE`); it is never
//! lowered. Then the caps on what is served at once are taken from the limit in force
//! ([`budget`]): what does not fit waits (a client in the listen queue, a device's
//! connection unanswered, counted as `tcp_waiting`) or is dropped (a UDP flow, counted as
//! `udp_dropped`), and recording never runs out of descriptors.

/// What the soft limit is raised to at most.
pub const WANTED: u64 = 10240;
/// Descriptors kept for everything but the connections and flows: the listeners, the
/// session's index, the event loop, standard input and output, lookups, a record or two
/// being written.
pub const RESERVED: u64 = 64;
/// What one client connection may hold at once: its own socket, the site's (or the
/// upstream client's), its event log and a record being written.
pub const PER_CONNECTION: u64 = 4;

/// Raises the soft limit on open files as far as [`WANTED`] allows (see the module), and
/// returns the soft limit in force afterwards: `None` where it is not asked (systems other
/// than macOS).
pub fn raise() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
            return None;
        }
        // `RLIM_INFINITY` is the largest number there is: it falls away here.
        let mut wanted = WANTED.min(limit.rlim_max);
        if let Some(per_process) = max_files_per_process() {
            wanted = wanted.min(per_process);
        }
        if wanted > limit.rlim_cur {
            let raised = libc::rlimit { rlim_cur: wanted, rlim_max: limit.rlim_max };
            // Refused: the limit stays what it was, and the caps are taken from that.
            let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) };
        }
        soft()
    }
    #[cfg(not(target_os = "macos"))]
    None
}

/// The soft limit on open files in force now.
pub fn soft() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        (unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0).then_some(limit.rlim_cur)
    }
    #[cfg(not(target_os = "macos"))]
    None
}

/// `kern.maxfilesperproc`: the most open files the system gives any one process.
#[cfg(target_os = "macos")]
fn max_files_per_process() -> Option<u64> {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    let mut name = [libc::CTL_KERN, libc::KERN_MAXFILESPERPROC];
    let read = unsafe { libc::sysctl(name.as_mut_ptr(), 2, (&raw mut value).cast(), &mut len, std::ptr::null_mut(), 0) };
    (read == 0 && value > 0).then_some(value as u64)
}

/// What a proxy serves at once under a limit on open files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// The soft limit the caps were taken from; `None` where it is not known (then the
    /// caps are what was asked for).
    pub limit: Option<u64>,
    /// Client connections, both ports and every WireGuard device together.
    pub connections: usize,
    /// UDP flows of WireGuard devices, all together (one descriptor each).
    pub flows: usize,
    /// UDP flows of one device.
    pub flows_per_peer: usize,
}

impl Budget {
    /// What to tell a person when the limit made the caps lower than asked: `None` when it
    /// did not.
    pub fn note(&self, asked_connections: usize) -> Option<String> {
        let limit = self.limit?;
        (self.connections < asked_connections || self.flows < crate::wg::udp::MAX_FLOWS).then(|| {
            format!(
                "this process may have {limit} open files: at most {} client connections and {} UDP flows of devices are served at once \
                 (asked: {asked_connections} and {}); more wait or are dropped, and are counted. Raise the limit (`ulimit -n`) for more",
                self.connections,
                self.flows,
                crate::wg::udp::MAX_FLOWS,
            )
        })
    }
}

/// The caps for a soft limit of `limit` open files and `asked` client connections: at most
/// a quarter of what is not [`RESERVED`] goes to UDP flows (no more than
/// [`crate::wg::udp::MAX_FLOWS`]), the rest to connections at [`PER_CONNECTION`] each (no
/// more than asked). A device may have half the flows.
pub fn budget(limit: Option<u64>, asked: usize) -> Budget {
    use crate::wg::udp::{MAX_FLOWS, MAX_FLOWS_PER_PEER};
    let Some(open) = limit else {
        return Budget { limit, connections: asked.max(1), flows: MAX_FLOWS, flows_per_peer: MAX_FLOWS_PER_PEER };
    };
    let free = open.saturating_sub(RESERVED);
    let flows = usize::try_from(free / 4).unwrap_or(usize::MAX).clamp(2, MAX_FLOWS);
    let connections = usize::try_from(free.saturating_sub(flows as u64) / PER_CONNECTION).unwrap_or(usize::MAX).clamp(1, asked.max(1));
    Budget { limit, connections, flows, flows_per_peer: (flows / 2).clamp(1, MAX_FLOWS_PER_PEER) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_caps_follow_the_limit_and_never_exceed_what_was_asked() {
        // With the limit raised as it is at start: what was asked, as before.
        assert_eq!(budget(Some(10240), 512), Budget { limit: Some(10240), connections: 512, flows: 256, flows_per_peer: 128 });
        // With macOS's default and a hard limit that keeps it there: what fits.
        let low = budget(Some(256), 512);
        assert_eq!((low.flows, low.flows_per_peer, low.connections), (48, 24, 36));
        assert!(RESERVED + low.flows as u64 + low.connections as u64 * PER_CONNECTION <= 256);
        assert!(low.note(512).unwrap().contains("256 open files"), "{:?}", low.note(512));
        assert_eq!(budget(Some(10240), 512).note(512), None);
        // Fewer asked for than fit: what was asked. Nothing to go on: what was asked.
        assert_eq!(budget(Some(10240), 6).connections, 6);
        assert_eq!(budget(None, 512).connections, 512);
        // A limit below the reserve still serves one of each.
        let tiny = budget(Some(20), 512);
        assert_eq!((tiny.connections, tiny.flows_per_peer), (1, 1));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_limit_is_raised_and_never_lowered() {
        let before = soft().unwrap();
        let after = raise().unwrap();
        assert!(after >= before.min(WANTED), "{before} → {after}");
        assert!(after >= before, "the limit was lowered: {before} → {after}");
        assert!(max_files_per_process().is_some_and(|n| n > 0));
    }
}
