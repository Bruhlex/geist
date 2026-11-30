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
//! - [`dns`]: the resolver a device is given — the proxy itself, at the server's address —
//!   and the names it asked for, by which its connections to addresses are labelled.
//!
//! The cryptography is `boringtun`'s; nothing of it is written here.

pub mod dns;
pub mod endpoint;
pub mod keys;
pub mod stack;
pub mod tcp;
pub(crate) mod udp;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

pub use endpoint::{Dropped, Endpoint, Monitor, PeerId, PeerStats};
pub use dns::Names;
pub use keys::{MAX_NAME, Peer, Peers, check_peer_name};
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

/// The address of the tunnel's network whose last octet is `host`.
pub(crate) fn host_address(host: u8) -> Ipv4Addr {
    let [a, b, c, _] = SERVER_ADDR.octets();
    Ipv4Addr::new(a, b, c, host)
}

/// The port of the server's DNS, and of its page with the certificate steps.
pub const DNS_PORT: u16 = 53;
pub const PAGE_PORT: u16 = 80;

/// Whether `dst` is something the server itself serves over TCP in the tunnel: DNS and
/// its page, at its own address. Everything else in the tunnel's network is refused.
pub fn serves(dst: std::net::SocketAddrV4) -> bool {
    *dst.ip() == SERVER_ADDR && matches!(dst.port(), DNS_PORT | PAGE_PORT)
}

/// Where the WireGuard endpoint listens and where its keys are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgConfig {
    /// The UDP address. Unlike every other port of the proxy this one is meant for the
    /// network: a phone cannot reach a loopback address.
    pub listen: SocketAddr,
    /// The state file ([`STATE_FILE`] in the configuration directory, by default).
    pub state: PathBuf,
    /// The host a device is told to reach this endpoint at — what a profile names as its
    /// `Endpoint`, with the port the endpoint is bound to. `None`: this machine's address
    /// on the network it reaches the internet through ([`default_host`]).
    pub host: Option<String>,
}

/// This machine's address on the network it reaches the internet through: the address a
/// device on the same network is most likely to reach it at, and what a profile names
/// when nobody says otherwise. `None` when the machine has no such network.
///
/// Found by asking the system which of its addresses it would send from to an address on
/// the internet (a UDP socket is "connected", which sends nothing: the address asked
/// about is one set aside for documentation, and no packet is made for it).
pub fn default_host() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

/// `HOST:PORT` as a profile's `Endpoint` writes it: an IPv6 address in brackets.
pub fn endpoint_text(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

/// Whether `host` can stand in a profile as the endpoint's host: a name or an address,
/// nothing that would be another line or another key of the profile.
pub fn check_endpoint_host(host: &str) -> Result<(), String> {
    let plain = !host.is_empty() && host.len() <= 253 && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']'));
    if plain { Ok(()) } else { Err(format!("{host:?} is not a host name or an address")) }
}

/// Where the devices of an endpoint that listens on `listen` are told to reach it:
/// `host` when one was given, else the address it listens on when that is one address,
/// else [`default_host`]. The second value says how it was chosen, for whoever is told.
pub fn endpoint_host(host: Option<&str>, listen: SocketAddr) -> Result<(String, &'static str), String> {
    if let Some(host) = host {
        check_endpoint_host(host)?;
        return Ok((host.to_string(), "as given"));
    }
    if !listen.ip().is_unspecified() {
        return Ok((listen.ip().to_string(), "the address WireGuard listens on"));
    }
    match default_host() {
        Some(ip) => Ok((ip.to_string(), "this machine's address on the network with the default route")),
        None => Err("this machine has no address on a network with a default route: say where devices reach it with --wireguard-host HOST".to_string()),
    }
}

/// What `run --wireguard` says on stderr when the endpoint is open to the network, or
/// `None` when it listens on a loopback address.
pub fn network_warning(addr: SocketAddr, allow_local_targets: bool) -> Option<String> {
    if addr.ip().is_loopback() {
        return None;
    }
    let local = if allow_local_targets {
        "With --allow-local-targets it also reaches this machine's own services: what listens on loopback, on link-local addresses \
         and on any address of this machine, its LAN address included (ssh, screen sharing, file sharing, dev servers on all interfaces)."
    } else {
        "It does not reach this machine's own services: loopback, link-local addresses and every address of this machine itself, \
         its LAN address included, are refused to it (--allow-local-targets lifts that)."
    };
    Some(format!(
        "warning: WireGuard listens on {addr} (UDP), open to the network. Only devices whose keys this proxy made (`wireguard peer add`) \
         are answered; anything else is dropped without a reply. A device that joined sends all its traffic through this proxy, \
         which reads and records it like a local client's. It reaches everything this machine can reach, as if it were this machine: \
         the internet, the other machines on this machine's networks (the LAN, also when the device itself is on mobile data) and \
         whatever is routed beyond this machine (a VPN this machine is connected to). That is what a VPN to this machine gives. {local}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_network_warning_is_for_addresses_others_can_reach() {
        assert_eq!(network_warning("127.0.0.1:51820".parse().unwrap(), false), None);
        let open = network_warning("0.0.0.0:51820".parse().unwrap(), false).unwrap();
        assert!(open.contains("0.0.0.0:51820") && open.contains("--allow-local-targets lifts that"), "{open}");
        // What it can reach, plainly: the LAN and what is routed beyond this machine; and
        // what not: this machine itself, by any of its addresses.
        assert!(open.contains("the LAN") && open.contains("routed beyond this machine"), "{open}");
        assert!(open.contains("every address of this machine itself, its LAN address included, are refused"), "{open}");
        let lifted = network_warning("192.168.1.5:51820".parse().unwrap(), true).unwrap();
        assert!(lifted.contains("it also reaches this machine's own services") && lifted.contains("its LAN address included"), "{lifted}");
    }

    #[test]
    fn the_endpoint_a_profile_names_is_the_given_host_or_the_one_address_listened_on() {
        let any: SocketAddr = "0.0.0.0:51820".parse().unwrap();
        assert_eq!(endpoint_host(Some("vpn.example.test"), any), Ok(("vpn.example.test".to_string(), "as given")));
        assert_eq!(endpoint_host(None, "192.0.2.5:4500".parse().unwrap()).map(|(host, _)| host), Ok("192.0.2.5".to_string()));
        // What would be another line of the profile, or another key of it, is no host.
        for bad in ["", "a b", "host\nAllowedIPs = 10.0.0.0/8", "host,other", "h\u{f6}st", "a=b", "a/b"] {
            assert!(endpoint_host(Some(bad), any).is_err(), "{bad:?}");
        }
        // Every interface, and nobody said: the machine's own address, when it has one —
        // never the address of every interface, and never loopback.
        if let Ok((host, how)) = endpoint_host(None, any) {
            let ip: IpAddr = host.parse().unwrap();
            assert!(!ip.is_unspecified() && !ip.is_loopback() && how.contains("default route"), "{host}");
        }
        assert_eq!((endpoint_text("192.0.2.5", 51820), endpoint_text("2001:db8::1", 4500), endpoint_text("[2001:db8::1]", 1)), ("192.0.2.5:51820".to_string(), "[2001:db8::1]:4500".to_string(), "[2001:db8::1]:1".to_string()));
    }

    #[test]
    fn the_subnet_is_the_servers() {
        assert!(in_subnet(SERVER_ADDR) && in_subnet(Ipv4Addr::new(10, 77, 0, 254)));
        assert!(!in_subnet(Ipv4Addr::new(10, 77, 1, 2)) && !in_subnet(Ipv4Addr::new(1, 2, 3, 4)));
    }
}
