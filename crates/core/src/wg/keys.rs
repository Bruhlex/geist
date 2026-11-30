//! The WireGuard state: the server's key pair, and for each peer a key pair and a tunnel
//! address. All of it is made here; a device gets its half as a profile ([`Peers::profile`])
//! and is a peer from then on.
//!
//! The state file (`wireguard.json`):
//!
//! ```json
//! {"version":1,"server":{"private_key":"…","public_key":"…"},"subnet":"10.77.0.0/24",
//!  "last_address":"10.77.0.2"|null,
//!  "peers":[{"name":"iPhone","private_key":"…","public_key":"…","address":"10.77.0.2","created":"…"}]}
//! ```
//!
//! `last_address` is the address given last: the next device gets the next free one after
//! it, and an address is given again only when every one of the network has been given
//! once (then the lowest free one). So what a session recorded from an address stays the
//! device's that had it when a device is removed and another added. A file without it (an
//! earlier one) goes on after the highest address in use.
//!
//! Keys are base64 as WireGuard writes them. The file holds every private key of the
//! tunnel: it has mode 0600, its directory 0700 when this makes it, and it is written
//! beside its place and moved there. Nothing of its contents is ever logged, part of an
//! error, or shown by `Debug`; a peer's profile is the one thing that carries a private key
//! out of here, and only to whoever asks for that peer's profile.

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use boringtun::x25519::{PublicKey, StaticSecret};
use serde_json::{Value, json};

use super::endpoint::PeerId;
use super::{SERVER_ADDR, SUBNET};

/// How long a peer's name may be, in characters (which are bytes: see [`check_peer_name`]).
pub const MAX_NAME: usize = 32;
/// How long a name may be that a state file already holds: files written before names
/// were as narrow as they are now are still read.
const MAX_STORED_NAME: usize = 63;
/// The last octets peers are given: `.2` to `.254` of the tunnel's network.
const HOSTS: std::ops::RangeInclusive<u8> = 2..=254;

/// A device that may join: its name, its public key and its address in the tunnel.
#[derive(Clone)]
pub struct Peer {
    pub name: String,
    pub public_key: [u8; 32],
    /// Only for the profile; never shown.
    private_key: [u8; 32],
    pub address: Ipv4Addr,
    /// When the peer was added, RFC 3339.
    pub created: String,
}

impl Peer {
    /// What the endpoint knows this peer by: its public key.
    pub fn id(&self) -> PeerId {
        PeerId::from_public_key(self.public_key)
    }

    /// The public key as WireGuard writes it.
    pub fn public_key_text(&self) -> String {
        BASE64.encode(self.public_key)
    }
}

impl fmt::Debug for Peer {
    /// Without the private key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peer").field("name", &self.name).field("public_key", &self.public_key_text()).field("address", &self.address).field("created", &self.created).finish_non_exhaustive()
    }
}

struct State {
    server_private: [u8; 32],
    server_public: [u8; 32],
    /// The last octet of the address given last.
    last: Option<u8>,
    peers: Vec<Peer>,
}

struct Inner {
    path: PathBuf,
    state: Mutex<State>,
    /// Counts the changes: whoever keeps something per peer (the endpoint) compares it
    /// with what it last saw.
    generation: AtomicU64,
}

/// The state, shared: every clone is the same peers. Changes are in the file before the
/// call that made them returns.
#[derive(Clone)]
pub struct Peers {
    inner: Arc<Inner>,
}

impl fmt::Debug for Peers {
    /// Where the state is and how many peers it has; no key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peers").field("path", &self.inner.path).field("peers", &self.lock().peers.len()).finish_non_exhaustive()
    }
}

fn invalid(path: &Path, why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{}: {why}", path.display()))
}

/// 32 bytes from the system's random source: an X25519 private key. (The curve's clamping
/// is done where the key is used.)
fn random_key() -> io::Result<[u8; 32]> {
    let mut key = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut key)?;
    Ok(key)
}

fn public_of(private: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*private)).to_bytes()
}

/// A key pair out of the file: both halves must be keys, and halves of each other. What
/// is wrong is said without the value.
fn key_pair(of: &Value, whose: &str) -> Result<([u8; 32], [u8; 32]), String> {
    let key = |name: &str| -> Result<[u8; 32], String> {
        let text = of[name].as_str().ok_or_else(|| format!("{whose} has no {name}"))?;
        BASE64.decode(text).ok().and_then(|bytes| <[u8; 32]>::try_from(bytes).ok()).ok_or_else(|| format!("the {name} of {whose} is not a WireGuard key"))
    };
    let (private, public) = (key("private_key")?, key("public_key")?);
    if public_of(&private) != public {
        return Err(format!("the public key of {whose} does not belong to its private key"));
    }
    Ok((private, public))
}

/// What a name in a state file must be to be read: one line, not too long.
fn check_stored_name(name: &str) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("a peer needs a name".to_string());
    }
    if name != name.trim() || name.chars().any(char::is_control) {
        return Err("a peer's name is one line of text, without spaces around it".to_string());
    }
    if name.len() > MAX_STORED_NAME {
        return Err(format!("a peer's name is at most {MAX_STORED_NAME} bytes long"));
    }
    Ok(())
}

/// What a new peer may be called: 1 to [`MAX_NAME`] characters, each a letter or digit of
/// ASCII, a space, `.`, `_` or `-`, and no space at either end. The name is shown on
/// terminals, in the window, on the page a device is served and in records: it is kept
/// to what is a name in all of them and nothing else in any.
pub fn check_peer_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("a device needs a name".to_string());
    }
    if name.len() > MAX_NAME {
        return Err(format!("a device's name is at most {MAX_NAME} characters long"));
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-')) {
        return Err("a device's name is made of letters, digits, spaces and . _ - (ASCII only)".to_string());
    }
    if name != name.trim() {
        return Err("a device's name has no space at its beginning or end".to_string());
    }
    Ok(())
}

impl State {
    fn parse(json: &Value) -> Result<State, String> {
        if json["version"] != 1 {
            return Err("it is not version 1 of the WireGuard state".to_string());
        }
        if json["subnet"] != SUBNET {
            return Err(format!("its subnet is not {SUBNET}, the only one this version uses"));
        }
        let (server_private, server_public) = key_pair(&json["server"], "the server")?;
        let mut peers: Vec<Peer> = Vec::new();
        for (at, entry) in json["peers"].as_array().ok_or("it has no list of peers")?.iter().enumerate() {
            let whose = format!("peer {}", at + 1);
            let name = entry["name"].as_str().ok_or_else(|| format!("{whose} has no name"))?;
            check_stored_name(name).map_err(|why| format!("{whose}: {why}"))?;
            let (private_key, public_key) = key_pair(entry, &whose)?;
            let address: Ipv4Addr = entry["address"].as_str().and_then(|a| a.parse().ok()).ok_or_else(|| format!("{whose} has no address"))?;
            if !super::in_subnet(address) || !HOSTS.contains(&address.octets()[3]) {
                return Err(format!("the address of {whose} is not a peer's address in {SUBNET}"));
            }
            if peers.iter().any(|p| p.name == name || p.address == address || p.public_key == public_key) || public_key == server_public {
                return Err(format!("{whose} has the name, the address or the key of another"));
            }
            let created = entry["created"].as_str().unwrap_or_default().to_string();
            peers.push(Peer { name: name.to_string(), public_key, private_key, address, created });
        }
        let last = match &json["last_address"] {
            Value::Null => peers.iter().map(|p| p.address.octets()[3]).max(),
            given => {
                let address: Ipv4Addr = given.as_str().and_then(|a| a.parse().ok()).ok_or("its last_address is not an address")?;
                if !super::in_subnet(address) || !HOSTS.contains(&address.octets()[3]) {
                    return Err(format!("its last_address is not a peer's address in {SUBNET}"));
                }
                Some(address.octets()[3])
            }
        };
        Ok(State { server_private, server_public, last, peers })
    }

    fn to_json(&self) -> Value {
        let peers: Vec<Value> = self
            .peers
            .iter()
            .map(|p| json!({"name": p.name, "private_key": BASE64.encode(p.private_key), "public_key": BASE64.encode(p.public_key), "address": p.address.to_string(), "created": p.created}))
            .collect();
        json!({
            "version": 1,
            "server": {"private_key": BASE64.encode(self.server_private), "public_key": BASE64.encode(self.server_public)},
            "subnet": SUBNET,
            "last_address": self.last.map(|host| super::host_address(host).to_string()),
            "peers": peers,
        })
    }

    /// Writes the state beside its place, private from its first byte, and moves it there:
    /// nobody reads half of it or finds it open.
    fn save(&self, path: &Path) -> io::Result<()> {
        let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
        if !dir.is_dir() {
            fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
            // The mode given to mkdir is cut by the umask only downwards; say it outright.
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let file = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        let beside = dir.join(format!(".{file}.{}", std::process::id()));
        let _ = fs::remove_file(&beside);
        let mut text = serde_json::to_string_pretty(&self.to_json()).map_err(io::Error::other)?;
        text.push('\n');
        let written = (|| {
            let mut out = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&beside)?;
            out.write_all(text.as_bytes())?;
            out.sync_all()?;
            fs::rename(&beside, path)
        })();
        if written.is_err() {
            let _ = fs::remove_file(&beside);
        }
        written.map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
    }
}

impl Peers {
    /// Reads the state file, or makes the state — a server key pair and no peer — when
    /// there is no file yet (its directory too, with mode 0700). A file others could read
    /// is closed to them again. A file that is not the state is an error and stays as it
    /// is; the error names the file and what is wrong, never anything the file holds.
    pub fn load(path: &Path) -> io::Result<Peers> {
        // (Only a regular file is read: a FIFO of that name would be waited on for ever.)
        let state = match crate::files::read_regular(path) {
            Ok(bytes) => {
                if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
                    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
                }
                // (serde_json's own errors quote nothing of the text, but say where; the
                // place is all that is passed on.)
                let json: Value = serde_json::from_slice(&bytes).map_err(|e| invalid(path, &format!("it is not JSON (line {}, column {})", e.line(), e.column())))?;
                State::parse(&json).map_err(|why| invalid(path, &why))?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let server_private = random_key()?;
                let state = State { server_private, server_public: public_of(&server_private), last: None, peers: Vec::new() };
                state.save(path)?;
                state
            }
            Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
        };
        Ok(Peers { inner: Arc::new(Inner { path: path.to_path_buf(), state: Mutex::new(state), generation: AtomicU64::new(1) }) })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.inner.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Where the state is kept.
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Makes a peer: a key pair of its own and the next address after the one given last
    /// that is free (the lowest free one once the last of the network was given). The name
    /// is what people call the device; it must be one [`check_peer_name`] accepts and not
    /// another peer's. Refused names are `InvalidInput`.
    pub fn add(&self, name: &str) -> io::Result<Peer> {
        let refused = |why: String| io::Error::new(io::ErrorKind::InvalidInput, why);
        check_peer_name(name).map_err(refused)?;
        let mut state = self.lock();
        if state.peers.iter().any(|p| p.name == name) {
            return Err(refused(format!("there is a device named {name:?} already")));
        }
        let after = state.last.map_or(*HOSTS.start(), |last| last.saturating_add(1));
        let free = |host: &u8| !state.peers.iter().any(|p| p.address.octets()[3] == *host);
        let host = HOSTS.clone().filter(|host| *host >= after).chain(HOSTS.clone().filter(|host| *host < after)).find(free);
        let host = host.ok_or_else(|| refused(format!("no address is free in {SUBNET}: remove a peer first")))?;
        let private_key = random_key()?;
        let created = time::OffsetDateTime::now_utc().replace_nanosecond(0).ok().and_then(|now| now.format(&time::format_description::well_known::Rfc3339).ok()).unwrap_or_default();
        let peer = Peer { name: name.to_string(), public_key: public_of(&private_key), private_key, address: super::host_address(host), created };
        state.peers.push(peer.clone());
        let before = state.last.replace(host);
        if let Err(e) = state.save(&self.inner.path) {
            state.peers.pop();
            state.last = before;
            return Err(e);
        }
        self.inner.generation.fetch_add(1, Ordering::SeqCst);
        Ok(peer)
    }

    /// Removes the peer of that name; false when there is none. From the moment this
    /// returns the endpoint takes nothing from that device and sends it nothing.
    pub fn remove(&self, name: &str) -> io::Result<bool> {
        let mut state = self.lock();
        let Some(at) = state.peers.iter().position(|p| p.name == name) else { return Ok(false) };
        let removed = state.peers.remove(at);
        if let Err(e) = state.save(&self.inner.path) {
            state.peers.insert(at, removed);
            return Err(e);
        }
        self.inner.generation.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }

    /// The peers, in the order they were added.
    pub fn list(&self) -> Vec<Peer> {
        self.lock().peers.clone()
    }

    /// The peer with that tunnel address.
    pub fn by_address(&self, address: Ipv4Addr) -> Option<Peer> {
        self.lock().peers.iter().find(|p| p.address == address).cloned()
    }

    /// The profile a device joins with — what its QR code holds — for a server reached at
    /// `endpoint` (`HOST:PORT`). `None` when no peer has that name.
    ///
    /// **This is the peer's private key**: it is made only when somebody asks for this
    /// peer's profile, and is for that device alone.
    pub fn profile(&self, name: &str, endpoint: &str) -> Option<String> {
        let state = self.lock();
        let peer = state.peers.iter().find(|p| p.name == name)?;
        // All IPv4 and nothing else: IPv6 is not routed in this version, and a device
        // that is given no route for it keeps its IPv6 traffic out of the tunnel.
        Some(format!(
            "[Interface]\nPrivateKey = {}\nAddress = {}/32\nDNS = {SERVER_ADDR}\n\n[Peer]\nPublicKey = {}\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n",
            BASE64.encode(peer.private_key),
            peer.address,
            BASE64.encode(state.server_public),
        ))
    }

    /// The server's public key: what a peer's profile names as its `[Peer]`.
    pub fn server_public_key(&self) -> [u8; 32] {
        self.lock().server_public
    }

    /// The server's private key, for the tunnels.
    pub(crate) fn server_secret(&self) -> StaticSecret {
        StaticSecret::from(self.lock().server_private)
    }

    /// A number that is another one after every change to the peers.
    pub(crate) fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_pair_must_be_one() {
        let private = [3u8; 32];
        let good = json!({"private_key": BASE64.encode(private), "public_key": BASE64.encode(public_of(&private))});
        assert_eq!(key_pair(&good, "the server").unwrap(), (private, public_of(&private)));
        let mismatched = json!({"private_key": BASE64.encode(private), "public_key": BASE64.encode([4u8; 32])});
        let why = key_pair(&mismatched, "peer 1").unwrap_err();
        assert!(why.contains("peer 1") && !why.contains(&BASE64.encode(private)), "{why}");
        let short = json!({"private_key": "c2hvcnQ=", "public_key": BASE64.encode([4u8; 32])});
        let why = key_pair(&short, "peer 2").unwrap_err();
        assert!(why.contains("not a WireGuard key") && !why.contains("c2hvcnQ"), "{why}");
    }

    #[test]
    fn a_state_with_two_peers_of_one_address_or_another_subnet_is_refused() {
        let pair = |seed: u8| {
            let private = [seed; 32];
            (BASE64.encode(private), BASE64.encode(public_of(&private)))
        };
        let peer = |seed: u8, name: &str, address: &str| {
            let (private, public) = pair(seed);
            json!({"name": name, "private_key": private, "public_key": public, "address": address, "created": ""})
        };
        let state = |subnet: &str, peers: Vec<Value>| {
            let (private, public) = pair(1);
            json!({"version": 1, "server": {"private_key": private, "public_key": public}, "subnet": subnet, "peers": peers})
        };
        assert_eq!(State::parse(&state(SUBNET, vec![peer(2, "a", "10.77.0.2"), peer(3, "b", "10.77.0.3")])).map(|s| s.peers.len()), Ok(2));
        for (bad, why) in [
            (state(SUBNET, vec![peer(2, "a", "10.77.0.2"), peer(3, "b", "10.77.0.2")]), "of another"),
            (state(SUBNET, vec![peer(2, "a", "10.77.0.2"), peer(2, "b", "10.77.0.3")]), "of another"),
            (state(SUBNET, vec![peer(2, "a", "10.77.0.1")]), "not a peer's address"),
            (state(SUBNET, vec![peer(2, "a", "192.168.0.2")]), "not a peer's address"),
            (state("10.0.0.0/8", vec![]), "subnet"),
        ] {
            let said = State::parse(&bad).map(|_| ()).unwrap_err();
            assert!(said.contains(why), "{said}");
        }
    }

    #[test]
    fn a_new_name_is_narrow_and_a_stored_one_is_still_read() {
        for good in ["a", "iPhone", "Anna_s iPad 2.0-x", &"x".repeat(MAX_NAME)] {
            assert_eq!(check_peer_name(good), Ok(()), "{good:?}");
        }
        for bad in ["", " ", " a", "a ", "a\tb", "a\nb", "Anna's iPad", "a/b", "a\\b", "<b>", "a&b", "caf\u{e9}", "\u{202e}abc", "a\u{1b}[0m", &"x".repeat(MAX_NAME + 1)] {
            assert!(check_peer_name(bad).is_err(), "{bad:?} was taken for a name");
        }
        // What an older state file may hold is read, and can be removed.
        let private = [5u8; 32];
        let state = json!({
            "version": 1,
            "server": {"private_key": BASE64.encode([1u8; 32]), "public_key": BASE64.encode(public_of(&[1u8; 32]))},
            "subnet": SUBNET,
            "peers": [{"name": "Anna's iPad", "private_key": BASE64.encode(private), "public_key": BASE64.encode(public_of(&private)), "address": "10.77.0.2", "created": ""}],
        });
        assert_eq!(State::parse(&state).map(|s| s.peers[0].name.clone()), Ok("Anna's iPad".to_string()));
    }

    #[test]
    fn the_last_address_is_the_last_peer() {
        let tmp = tempfile::tempdir().unwrap();
        let peers = Peers::load(&tmp.path().join("wireguard.json")).unwrap();
        for n in 0..253 {
            peers.add(&format!("device {n}")).unwrap();
        }
        assert_eq!(peers.list().last().unwrap().address, Ipv4Addr::new(10, 77, 0, 254));
        let full = peers.add("one more").unwrap_err();
        assert!(full.kind() == io::ErrorKind::InvalidInput && full.to_string().contains("no address is free"), "{full}");
        assert_eq!(peers.by_address(Ipv4Addr::new(10, 77, 0, 2)).unwrap().name, "device 0");
        assert!(peers.by_address(SERVER_ADDR).is_none());
    }
}
