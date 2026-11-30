//! WireGuard capture: the proxy as a WireGuard endpoint in user space.
//!
//! One UDP socket and nothing else of the system: no TUN device, no route, no packet
//! filter rule, no privilege. A device joins as a peer with a profile the proxy made for it
//! ([`Peers`]); what it sends arrives here as IP packets ([`Endpoint`]).
//!
//! - [`keys`]: the state file (`wireguard.json`: the server's key, each peer's key pair and
//!   tunnel address) and the profile a device is given.
//! - [`endpoint`]: the UDP socket, one WireGuard tunnel per peer, and their timers.
//! - [`stack`]: what the packets become — TCP connections handed to the proxy as if a
//!   SOCKS client had asked for them ([`tcp`]), UDP forwarded and counted (`udp`).
//!
//! The cryptography is `boringtun`'s; nothing of it is written here.

pub mod endpoint;
pub mod keys;
pub mod stack;
pub mod tcp;
mod udp;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

pub use endpoint::{Dropped, Endpoint, Monitor, PeerId, PeerStats};
pub use keys::{Peer, Peers};
pub use stack::Stack;
pub use tcp::{StackStats, TUNNEL_MTU, WgStream};

/// The port WireGuard is given when none is asked for.
pub const DEFAULT_PORT: u16 = 51820;
/// The tunnel's network, as the state file names it. Peers are given `.2` to `.254`.
pub const SUBNET: &str = "10.77.0.0/24";
/// The proxy's own address in the tunnel.
pub const SERVER_ADDR: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
/// The state file's name in the configuration directory.
pub const STATE_FILE: &str = "wireguard.json";

/// Whether `addr` is in the tunnel's network.
pub fn in_subnet(addr: Ipv4Addr) -> bool {
    addr.octets()[..3] == SERVER_ADDR.octets()[..3]
}

/// Where the WireGuard endpoint listens and where its keys are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgConfig {
    /// The UDP address. Unlike every other port of the proxy this one is meant for the
    /// network: a phone cannot reach a loopback address.
    pub listen: SocketAddr,
    /// The state file ([`STATE_FILE`] in the configuration directory, by default).
    pub state: PathBuf,
}

/// What `run --wireguard` says on stderr when the endpoint is open to the network, or
/// `None` when it listens on a loopback address.
pub fn network_warning(addr: SocketAddr, allow_local_targets: bool) -> Option<String> {
    if addr.ip().is_loopback() {
        return None;
    }
    let local = if allow_local_targets {
        "With --allow-local-targets a device that joined is also taken to this machine's own services (loopback and link-local addresses)."
    } else {
        "A device that joined is not taken to this machine's own services (loopback and link-local addresses) unless --allow-local-targets is given."
    };
    Some(format!(
        "warning: WireGuard listens on {addr} (UDP), open to the network. Only devices whose keys this proxy made (`wireguard peer add`) \
         are answered; anything else is dropped without a reply. A device that joined sends all its traffic through this proxy, \
         which reads and records it like a local client's. {local}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_network_warning_is_for_addresses_others_can_reach() {
        assert_eq!(network_warning("127.0.0.1:51820".parse().unwrap(), false), None);
        let open = network_warning("0.0.0.0:51820".parse().unwrap(), false).unwrap();
        assert!(open.contains("0.0.0.0:51820") && open.contains("unless --allow-local-targets"), "{open}");
        let lifted = network_warning("192.168.1.5:51820".parse().unwrap(), true).unwrap();
        assert!(lifted.contains("is also taken to this machine's own services"), "{lifted}");
    }

    #[test]
    fn the_subnet_is_the_servers() {
        assert!(in_subnet(SERVER_ADDR) && in_subnet(Ipv4Addr::new(10, 77, 0, 254)));
        assert!(!in_subnet(Ipv4Addr::new(10, 77, 1, 2)) && !in_subnet(Ipv4Addr::new(1, 2, 3, 4)));
    }
}
