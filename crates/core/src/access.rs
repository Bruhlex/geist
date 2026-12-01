//! Access control for clients that come over the network (`run --allow CIDR`, repeatable).
//!
//! Without `--allow` every client that can reach a listener is served, as before. With it, a
//! client whose address is in none of the ranges is refused — unless it is on this machine:
//! loopback (`127.0.0.0/8`, `::1`, and IPv4 loopback written as IPv6) is always served. It
//! applies to every listener a client connects to over TCP: the HTTP and SOCKS5 ports, the
//! reverse proxies and port forwards. Not to WireGuard devices: they come through the
//! endpoint, which takes only peers whose keys it made. (`--h3`, the Data API and the bridge
//! listen on loopback only, so every client of theirs is on this machine.)
//!
//! **A refused client learns nothing.** Its connection is closed as soon as it is accepted,
//! before a byte is read or written: no TLS, no HTTP answer, no SOCKS reply. It is not
//! recorded as an exchange, a connection or a tunnel; it is counted, per address, in
//! `status` (`"refused":{"198.51.100.7":3}`, at most [`MAX_COUNTED`] addresses, the rest in
//! `"refused_others"`). What the operating system says before the proxy is asked — that
//! the port is open at all — cannot be taken back here.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// How many refused addresses are counted one by one; beyond, they are counted together.
pub const MAX_COUNTED: usize = 1024;

/// A range of addresses: `192.168.1.0/24`, `10.0.0.5` (one address), `fd00::/8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    bits: u8,
}

impl Cidr {
    /// Reads `ADDR/BITS` or an address alone.
    pub fn parse(text: &str) -> Result<Cidr, String> {
        let wrong = || format!("{text:?} is not an address range: ADDR/BITS (192.168.1.0/24, fd00::/8) or one address");
        let (addr, bits) = match text.split_once('/') {
            Some((addr, bits)) => (addr, Some(bits.parse::<u8>().map_err(|_| wrong())?)),
            None => (text, None),
        };
        let net: IpAddr = addr.parse().map_err(|_| wrong())?;
        let most = if net.is_ipv4() { 32 } else { 128 };
        let bits = bits.unwrap_or(most);
        if bits > most {
            return Err(wrong());
        }
        // The range the address is in: host bits cleared.
        Ok(Cidr { net: masked(net, bits), bits })
    }

    /// Whether `ip` is in the range. An IPv4 address written as IPv6 (`::ffff:a.b.c.d`) is
    /// that IPv4 address.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = unmapped(ip);
        ip.is_ipv4() == self.net.is_ipv4() && masked(ip, self.bits) == self.net
    }
}

/// An IPv4 address written as IPv6 as the IPv4 address it is.
fn unmapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// `ip` with all but its first `bits` bits cleared.
fn masked(ip: IpAddr, bits: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            IpAddr::V4((u32::from(v4) & mask).into())
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            IpAddr::V6((u128::from(v6) & mask).into())
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.net, self.bits)
    }
}

/// Whether a client at `peer` is served under `allow`: always on this machine, always
/// without a list, else when one of its ranges holds it. The whole decision.
pub fn admits(peer: IpAddr, allow: &[Cidr]) -> bool {
    allow.is_empty() || unmapped(peer).is_loopback() || allow.iter().any(|range| range.contains(peer))
}

/// The clients refused, counted by address.
#[derive(Default)]
pub(crate) struct Refusals {
    by_address: Mutex<BTreeMap<IpAddr, u64>>,
    /// Those beyond [`MAX_COUNTED`] addresses.
    others: AtomicU64,
}

impl Refusals {
    pub fn count(&self, peer: IpAddr) {
        let mut counted = self.by_address.lock().unwrap_or_else(|e| e.into_inner());
        let room = counted.len() < MAX_COUNTED;
        match counted.get_mut(&peer) {
            Some(n) => *n += 1,
            None if room => {
                counted.insert(peer, 1);
            }
            None => {
                self.others.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// `{"198.51.100.7": 3}`, and how many beyond.
    pub fn status(&self) -> (serde_json::Value, u64) {
        let counted = self.by_address.lock().unwrap_or_else(|e| e.into_inner());
        let map: serde_json::Map<String, serde_json::Value> = counted.iter().map(|(ip, n)| (ip.to_string(), (*n).into())).collect();
        (serde_json::Value::Object(map), self.others.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn ranges_are_read_and_held_as_written() {
        let lan = Cidr::parse("192.168.1.0/24").unwrap();
        assert_eq!(lan.to_string(), "192.168.1.0/24");
        assert!(lan.contains(ip("192.168.1.0")) && lan.contains(ip("192.168.1.255")) && !lan.contains(ip("192.168.2.1")));
        // An IPv4 address written as IPv6 is that address.
        assert!(lan.contains(ip("::ffff:192.168.1.9")));
        assert!(!lan.contains(ip("fe80::1")));
        // One address alone; a range with host bits set is the range they are in.
        assert_eq!(Cidr::parse("10.0.0.5").unwrap().to_string(), "10.0.0.5/32");
        assert!(Cidr::parse("10.0.0.5").unwrap().contains(ip("10.0.0.5")) && !Cidr::parse("10.0.0.5").unwrap().contains(ip("10.0.0.6")));
        assert_eq!(Cidr::parse("10.1.2.3/8").unwrap().to_string(), "10.0.0.0/8");
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains(ip("203.0.113.9")));
        let v6 = Cidr::parse("fd00::/8").unwrap();
        assert!(v6.contains(ip("fd12:3456::1")) && !v6.contains(ip("fe80::1")) && !v6.contains(ip("10.0.0.1")));
        for bad in ["", "192.168.1.0/33", "fd00::/129", "192.168.1/24", "lan", "10.0.0.0/x", "10.0.0.0/"] {
            assert!(Cidr::parse(bad).is_err(), "{bad:?} was taken");
        }
    }

    #[test]
    fn loopback_is_never_refused_and_no_list_refuses_nobody() {
        let allow = [Cidr::parse("192.0.2.0/24").unwrap()];
        for on_this_machine in ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"] {
            assert!(admits(ip(on_this_machine), &allow), "{on_this_machine}");
        }
        assert!(admits(ip("192.0.2.77"), &allow));
        assert!(admits(ip("::ffff:192.0.2.77"), &allow));
        for elsewhere in ["198.51.100.7", "10.77.0.2", "192.168.1.5", "fe80::1", "::ffff:198.51.100.7", "0.0.0.0"] {
            assert!(!admits(ip(elsewhere), &allow), "{elsewhere}");
        }
        // Without a list, everybody: the proxy as it was.
        for anyone in ["198.51.100.7", "fe80::1", "127.0.0.1"] {
            assert!(admits(ip(anyone), &[]), "{anyone}");
        }
    }

    #[test]
    fn refusals_are_counted_per_address_within_a_bound() {
        let refusals = Refusals::default();
        refusals.count(ip("198.51.100.7"));
        refusals.count(ip("198.51.100.7"));
        refusals.count(ip("203.0.113.1"));
        let (by_address, others) = refusals.status();
        assert_eq!(by_address, serde_json::json!({"198.51.100.7": 2, "203.0.113.1": 1}));
        assert_eq!(others, 0);
        for n in 0..MAX_COUNTED as u32 {
            refusals.count(IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + n)));
        }
        let (by_address, others) = refusals.status();
        assert_eq!((by_address.as_object().unwrap().len(), others), (MAX_COUNTED, 2));
    }
}
