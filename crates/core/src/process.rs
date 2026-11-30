//! Which program a client is: the process that owns the other end of a connection the proxy
//! accepted from this machine.
//!
//! macOS only, through libproc: every process is asked for its open files, every socket
//! among them for its two addresses, and the one whose local address is the connection's
//! peer and whose remote address is the proxy's is the client. Elsewhere, and for a client
//! that is not on this machine, there is no answer.
//!
//! The answer is `None` as well for a process of another user (the system does not let one
//! user look at another's sockets; a proxy run as root is let), and for a client that has
//! gone by the time it is looked for: a `curl` that got its answer and exited.
//!
//! One lookup goes through every process there is, which takes milliseconds: it is run
//! beside a connection ([`tokio::task::spawn_blocking`]), never in its way.

use std::net::SocketAddr;

/// A process, as the system names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    /// The system's name for it (`Google Chrome`); the file name of `path` when it has none.
    pub name: String,
    /// The program's file. Empty when the system would not say.
    pub path: String,
}

/// Whether [`of_local_peer`] can have an answer for this peer at all: on macOS, and for a
/// peer on a loopback address.
pub fn can_know(peer: SocketAddr) -> bool {
    cfg!(target_os = "macos") && peer.ip().to_canonical().is_loopback()
}

/// The process that owns the TCP socket whose local address is `peer` and whose remote
/// address is `listener`: the client of a connection accepted on `listener` from `peer`.
/// `None` when [`can_know`] says so, when no process this user may look at has such a
/// socket, and when the system refuses any of the questions. Blocking: milliseconds.
pub fn of_local_peer(peer: SocketAddr, listener: SocketAddr) -> Option<Process> {
    if !can_know(peer) {
        return None;
    }
    imp::owner(peer, listener)
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::*;

    pub fn owner(_peer: SocketAddr, _listener: SocketAddr) -> Option<Process> {
        None
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::ffi::{c_int, c_void};
    use std::mem::{offset_of, size_of};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// `PROC_PIDFDSOCKETINFO` of `<sys/proc_info.h>`: the flavor of `proc_pidfdinfo` that
    /// fills a `struct socket_fdinfo`. (`libc` has the function and not this flavor.)
    const PROC_PIDFDSOCKETINFO: c_int = 3;
    /// `SOCKINFO_TCP`: `soi_kind` of a socket whose protocol part is a `struct tcp_sockinfo`.
    const SOCKINFO_TCP: c_int = 2;
    /// `INI_IPV4`, a bit of `insi_vflag`: the addresses are IPv4, in the last four bytes.
    const INI_IPV4: u8 = 1;
    /// How many processes' descriptors are looked through at most: a machine has a few
    /// hundred processes, and a lookup must end.
    const MAX_PIDS: usize = 16 * 1024;
    /// How many descriptors of one process.
    const MAX_FDS: usize = 64 * 1024;

    /// `struct socket_fdinfo` of `<sys/proc_info.h>`, as far as it is read here: for a TCP
    /// socket, where its `soi_proto` union is a `struct tcp_sockinfo`, which begins with a
    /// `struct in_sockinfo`. What lies between the fields that are read is kept as bytes;
    /// the offsets and the size below are what a C program prints for the header of the
    /// macOS SDK (`sizeof`, `offsetof`), and the build fails when this structure has others.
    /// A kernel that knew another size would answer with another count than was asked for,
    /// which is read as "not a socket to tell about".
    #[repr(C)]
    struct SocketFdInfo {
        /// `struct proc_fileinfo pfi`.
        pfi: [u8; 24],
        /// `psi.soi_stat` to `psi.soi_snd`.
        soi_head: [u8; 232],
        soi_kind: c_int,
        soi_rfu: u32,
        /// The foreign and the local port, each in network byte order in the low 16 bits.
        insi_fport: c_int,
        insi_lport: c_int,
        insi_gencnt: u64,
        insi_flags: u32,
        insi_flow: u32,
        insi_vflag: u8,
        insi_ip_ttl: u8,
        insi_rfu: u32,
        /// `union { struct in4in6_addr; struct in6_addr }`: an IPv4 address is its last
        /// four bytes.
        insi_faddr: [u8; 16],
        insi_laddr: [u8; 16],
        /// The rest of `tcp_sockinfo`, and of the union where another member is larger.
        rest: [u8; 464],
    }

    const _: () = {
        assert!(size_of::<SocketFdInfo>() == 792);
        assert!(offset_of!(SocketFdInfo, soi_kind) == 256);
        assert!(offset_of!(SocketFdInfo, insi_fport) == 264);
        assert!(offset_of!(SocketFdInfo, insi_lport) == 268);
        assert!(offset_of!(SocketFdInfo, insi_vflag) == 288);
        assert!(offset_of!(SocketFdInfo, insi_faddr) == 296);
        assert!(offset_of!(SocketFdInfo, insi_laddr) == 312);
        assert!(size_of::<libc::proc_fdinfo>() == 8);
    };

    /// One end of a socket as the kernel tells it.
    fn end(vflag: u8, addr: &[u8; 16], port: c_int) -> SocketAddr {
        let ip = if vflag & INI_IPV4 != 0 {
            IpAddr::V4(Ipv4Addr::new(addr[12], addr[13], addr[14], addr[15]))
        } else {
            IpAddr::V6(Ipv6Addr::from(*addr))
        };
        // The port is the low 16 bits, big-endian in memory: truncation is the point.
        SocketAddr::new(ip.to_canonical(), u16::from_be(port as u16))
    }

    /// Every process there is, as far as the system tells this user.
    fn pids() -> Vec<c_int> {
        // SAFETY: a null buffer of size 0 is how libproc is asked how many there are;
        // nothing is written.
        let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        let Ok(count) = usize::try_from(count) else { return Vec::new() };
        // Some more: processes are started between the two calls.
        let mut pids = vec![0 as c_int; (count + 64).min(MAX_PIDS)];
        let bytes = c_int::try_from(pids.len() * size_of::<c_int>()).unwrap_or(c_int::MAX);
        // SAFETY: the buffer is `pids`, writable for `bytes` bytes, which is its length;
        // libproc writes whole `pid_t`s, no more than fit, and returns how many.
        let filled = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), bytes) };
        pids.truncate(usize::try_from(filled).unwrap_or(0).min(pids.len()));
        pids
    }

    /// The open descriptors of a process. Empty for a process that is gone, and for one
    /// this user may not look at (the call then answers with an error: it does not wait).
    fn descriptors(pid: c_int) -> Vec<libc::proc_fdinfo> {
        let one = size_of::<libc::proc_fdinfo>();
        // SAFETY: a null buffer of size 0 asks for the size that is needed; nothing is
        // written.
        let needed = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        let Ok(needed) = usize::try_from(needed) else { return Vec::new() };
        if needed == 0 {
            return Vec::new();
        }
        let mut fds = vec![libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 }; (needed / one + 16).min(MAX_FDS)];
        let bytes = c_int::try_from(fds.len() * one).unwrap_or(c_int::MAX);
        // SAFETY: the buffer is `fds`, writable for `bytes` bytes, which is its length;
        // the kernel writes whole `proc_fdinfo`s (plain integers: every bit pattern is
        // one), no more than fit, and returns the bytes written.
        let filled = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, fds.as_mut_ptr().cast::<c_void>(), bytes) };
        fds.truncate(usize::try_from(filled).unwrap_or(0) / one);
        fds
    }

    /// Both ends of a descriptor that is a TCP socket: local, then remote.
    fn tcp_ends(pid: c_int, fd: i32) -> Option<(SocketAddr, SocketAddr)> {
        let mut info = std::mem::MaybeUninit::<SocketFdInfo>::zeroed();
        let size = size_of::<SocketFdInfo>() as c_int;
        // SAFETY: the buffer is `info`, writable for `size` bytes, which is its size, and
        // is the layout the kernel writes for this flavor (checked above against the
        // header). The kernel writes all of it or reports less.
        let filled = unsafe { libc::proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, info.as_mut_ptr().cast::<c_void>(), size) };
        if filled != size {
            return None;
        }
        // SAFETY: zeroed, then written whole by the kernel; every field is an integer or
        // an array of bytes, for which every bit pattern is a value.
        let info = unsafe { info.assume_init() };
        if info.soi_kind != SOCKINFO_TCP {
            return None;
        }
        Some((end(info.insi_vflag, &info.insi_laddr, info.insi_lport), end(info.insi_vflag, &info.insi_faddr, info.insi_fport)))
    }

    /// A string libproc writes into a buffer and returns the length of.
    fn text(pid: c_int, size: usize, ask: unsafe extern "C" fn(c_int, *mut c_void, u32) -> c_int) -> String {
        let mut buf = vec![0u8; size];
        // SAFETY: `ask` is `proc_name` or `proc_pidpath`; the buffer is `buf`, writable
        // for `size` bytes, which is its length. Both write at most that and return how
        // many bytes they wrote (0 or less when they will not say).
        let len = unsafe { ask(pid, buf.as_mut_ptr().cast::<c_void>(), size as u32) };
        buf.truncate(usize::try_from(len).unwrap_or(0).min(size));
        // Without the terminator, were it counted.
        if let Some(nul) = buf.iter().position(|b| *b == 0) {
            buf.truncate(nul);
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    pub fn owner(peer: SocketAddr, listener: SocketAddr) -> Option<Process> {
        let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
        let listener = SocketAddr::new(listener.ip().to_canonical(), listener.port());
        let pid = pids().into_iter().filter(|pid| *pid > 0).find(|pid| {
            descriptors(*pid)
                .iter()
                .filter(|fd| fd.proc_fdtype == libc::PROX_FDTYPE_SOCKET as u32)
                .any(|fd| tcp_ends(*pid, fd.proc_fd) == Some((peer, listener)))
        })?;
        let path = text(pid, libc::PROC_PIDPATHINFO_MAXSIZE as usize, libc::proc_pidpath);
        let mut name = text(pid, 256, libc::proc_name);
        if name.is_empty() {
            name = std::path::Path::new(&path).file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        }
        Some(Process { pid: pid as u32, name, path })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[cfg(target_os = "macos")]
    #[test]
    fn finds_this_test_process_for_its_own_loopback_connection() {
        let mut tried = 0;
        for address in ["127.0.0.1:0", "[::1]:0"] {
            // A machine without IPv6 on loopback has nothing to find there.
            let Ok(listener) = TcpListener::bind(address) else { continue };
            tried += 1;
            let at = listener.local_addr().unwrap();
            let _client = TcpStream::connect(at).unwrap();
            let (_served, peer) = listener.accept().unwrap();
            let found = of_local_peer(peer, at).unwrap_or_else(|| panic!("nobody found for {peer} -> {at}"));
            assert_eq!(found.pid, std::process::id(), "{found:?}");
            assert!(!found.name.is_empty(), "{found:?}");
            let exe = std::env::current_exe().unwrap();
            assert_eq!(std::path::Path::new(&found.path).file_name(), exe.file_name(), "{found:?}");
            // The proxy's own end of the connection is not the client.
            assert_eq!(of_local_peer(at, peer), Some(found), "seen from the other end, this process is the owner as well");
        }
        assert!(tried > 0, "no loopback address could be bound");
    }

    #[test]
    fn a_peer_nobody_owns_is_none() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        // An address that was a client's and is nobody's any more.
        let gone = {
            let client = TcpStream::connect(at).unwrap();
            let (_served, peer) = listener.accept().unwrap();
            drop(client);
            peer
        };
        assert_eq!(of_local_peer(gone, at), None);
        // A socket with the right port on one side only is not it.
        let _client = TcpStream::connect(at).unwrap();
        let (_served, peer) = listener.accept().unwrap();
        let elsewhere = SocketAddr::new(at.ip(), if at.port() == 1 { 2 } else { 1 });
        assert_eq!(of_local_peer(peer, elsewhere), None);
    }

    #[test]
    fn a_non_loopback_peer_is_none() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let _client = TcpStream::connect(at).unwrap();
        let (_served, peer) = listener.accept().unwrap();
        // The port is a real client's; the address is not this machine's loopback.
        for ip in ["192.0.2.7", "10.1.2.3", "2001:db8::7"] {
            let far = SocketAddr::new(ip.parse().unwrap(), peer.port());
            assert!(!can_know(far), "{far}");
            assert_eq!(of_local_peer(far, at), None, "{far}");
        }
        assert_eq!(can_know(peer), cfg!(target_os = "macos"));
    }
}
