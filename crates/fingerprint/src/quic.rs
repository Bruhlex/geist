//! The QUIC Initial, read the way the proxy needs it before a QUIC stack sees the connection:
//! a client's Initial packets are protected with keys anyone can derive from the Destination
//! Connection ID the client chose (RFC 9001 5.2; RFC 9369 for version 2), so their CRYPTO
//! frames can be opened and the ClientHello put back together — byte for byte the handshake
//! message a TLS client sends over TCP, which [`ClientHello::from_recorded`] parses.
//!
//! Only the client's side, and only what a reader needs: no Retry integrity tag, no server
//! keys, no minimum datagram size (that is the QUIC stack's to enforce). Packet numbers are
//! taken as sent: with nothing acknowledged yet, a client's Initials carry them in full.
//!
//! Pure: no I/O, no async. The datagrams come from anyone: every length is checked against
//! what is there, and whatever does not parse is a [`QuicError`], never a panic.

use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;

use crate::ClientHello;
use crate::record::Reader;

/// QUIC version 1 (RFC 9000).
pub const VERSION_1: u32 = 0x0000_0001;
/// QUIC version 2 (RFC 9369).
pub const VERSION_2: u32 = 0x6b33_43cf;
/// How much of the CRYPTO stream a [`CryptoAssembler`] keeps: a ClientHello longer than
/// this, its four header bytes included, is never put together.
pub const CRYPTO_CAP: usize = 64 * 1024;
/// How far beyond the bytes that have all arrived from offset 0 a [`CryptoAssembler`] keeps
/// what a frame carries: what one datagram can make it hold is bounded by what has arrived.
/// (A browser's hello is a few KiB in two datagrams whose frames come in any order.)
pub const CRYPTO_GAP: usize = 16 * 1024;

/// The longest connection ID versions 1 and 2 allow (RFC 9000 17.2).
const MAX_CID: usize = 20;
/// The bytes of the payload header protection samples (RFC 9001 5.4.2).
const SAMPLE_LEN: usize = 16;
const TAG_LEN: usize = 16;
/// The largest offset plus length a CRYPTO frame may reach (RFC 9000 19.6).
const MAX_STREAM: u64 = (1 << 62) - 1;

/// What differs between the versions: the salt, the labels, and the type bits of an Initial.
struct Version {
    salt: [u8; 20],
    key: &'static [u8],
    iv: &'static [u8],
    hp: &'static [u8],
    initial: u8,
}

/// RFC 9001 5.2.
static V1: Version = Version {
    salt: [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc,
        0xbb, 0x7f, 0x0a,
    ],
    key: b"quic key",
    iv: b"quic iv",
    hp: b"quic hp",
    initial: 0b00,
};

/// RFC 9369 3.2 and 3.3.
static V2: Version = Version {
    salt: [
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9,
        0xbd, 0x2e, 0xd9,
    ],
    key: b"quicv2 key",
    iv: b"quicv2 iv",
    hp: b"quicv2 hp",
    initial: 0b01,
};

fn known(version: u32) -> Option<&'static Version> {
    match version {
        VERSION_1 => Some(&V1),
        VERSION_2 => Some(&V2),
        _ => None,
    }
}

/// The keys that protect a client's Initial packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialKeys {
    pub version: u32,
    /// AES-128-GCM key of the payload.
    pub key: [u8; 16],
    pub iv: [u8; 12],
    /// AES-128 key of header protection.
    pub hp: [u8; 16],
}

/// One Initial packet of a datagram, opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialPacket {
    pub version: u32,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub token: Vec<u8>,
    pub packet_number: u64,
    /// The decrypted payload: the packet's frames as sent.
    pub payload: Vec<u8>,
    pub frames: Vec<Frame>,
    /// Bytes of the datagram the packet took: header, payload and tag.
    pub len: usize,
}

impl InitialPacket {
    /// The CRYPTO frames' offsets and data, in the packet's order.
    pub fn crypto(&self) -> impl Iterator<Item = (u64, &[u8])> {
        self.frames.iter().filter_map(|f| match f {
            Frame::Crypto { offset, data } => Some((*offset, data.as_slice())),
            _ => None,
        })
    }
}

/// A frame an Initial packet may carry (RFC 9000 12.4, table 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// A run of PADDING frames: how many.
    Padding(usize),
    Ping,
    /// ACK, with or without ECN counts; its ranges are checked, not kept.
    Ack { largest: u64 },
    Crypto { offset: u64, data: Vec<u8> },
    /// CONNECTION_CLOSE of the transport (0x1c); the application's (0x1d) may not be in an
    /// Initial.
    ConnectionClose { error_code: u64, frame_type: u64, reason: Vec<u8> },
}

/// Why a datagram does not open as Initial packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicError {
    /// The datagram does not start with a long-header Initial packet.
    NotInitial,
    /// The packet is of another version than the keys, or the keys of a version not known
    /// here.
    Version(u32),
    /// A field runs past the end of the packet, or holds a value QUIC does not allow.
    Malformed(&'static str),
    /// The payload does not decrypt with the keys: another connection ID, or bytes changed.
    Decrypt,
    /// A frame of a type an Initial packet may not carry.
    Frame(u64),
}

impl std::fmt::Display for QuicError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QuicError::NotInitial => write!(f, "not a QUIC Initial packet"),
            QuicError::Version(v) => write!(f, "QUIC version 0x{v:08x} is not the keys' version"),
            QuicError::Malformed(why) => write!(f, "malformed QUIC Initial: {why}"),
            QuicError::Decrypt => write!(f, "the QUIC Initial does not decrypt"),
            QuicError::Frame(t) => write!(f, "frame type 0x{t:x} in a QUIC Initial"),
        }
    }
}

impl std::error::Error for QuicError {}

/// A variable-length integer (RFC 9000 16).
fn varint(r: &mut Reader<'_>) -> Option<u64> {
    let first = r.u8()?;
    let rest = r.take((1 << (first >> 6)) - 1)?;
    Some(rest.iter().fold(u64::from(first & 0x3f), |v, b| v << 8 | u64::from(*b)))
}

/// A variable-length integer that is a length: it must fit in memory to be one.
fn varint_len(r: &mut Reader<'_>) -> Option<usize> {
    varint(r).and_then(|v| usize::try_from(v).ok())
}

/// The version and Destination Connection ID of the long-header packet a datagram starts
/// with: what [`initial_keys`] is called with. Read by the header every version shares
/// (RFC 8999), so a connection ID of up to 255 bytes for a version not known here.
pub fn version_and_dcid(datagram: &[u8]) -> Option<(u32, &[u8])> {
    let mut r = Reader(datagram);
    if r.u8()? & 0x80 == 0 {
        return None;
    }
    let version = r.take(4)?;
    let version = u32::from_be_bytes([version[0], version[1], version[2], version[3]]);
    Some((version, r.vec8()?))
}

/// Output of HKDF-Expand of any length.
struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label of TLS 1.3 (RFC 8446 7.1) with an empty context, filling `out`.
fn expand_label(secret: &hkdf::Prk, label: &[u8], out: &mut [u8]) -> Option<()> {
    const PREFIX: &[u8] = b"tls13 ";
    let length = u16::try_from(out.len()).ok()?.to_be_bytes();
    let label_len = [u8::try_from(PREFIX.len() + label.len()).ok()?];
    let info: [&[u8]; 5] = [&length, &label_len, PREFIX, label, &[0]];
    secret.expand(&info, Len(out.len())).and_then(|okm| okm.fill(out)).ok()
}

/// `client_initial_secret` of RFC 9001 5.2.
fn client_initial_secret(version: u32, dcid: &[u8]) -> Option<[u8; 32]> {
    let v = known(version)?;
    if dcid.len() > MAX_CID {
        return None;
    }
    let initial_secret = hkdf::Salt::new(hkdf::HKDF_SHA256, &v.salt).extract(dcid);
    let mut secret = [0; 32];
    expand_label(&initial_secret, b"client in", &mut secret)?;
    Some(secret)
}

/// The keys of the client's Initial packets of `version` (1 or 2) for the Destination
/// Connection ID the client chose. `None` for another version or a connection ID longer
/// than 20 bytes.
pub fn initial_keys(version: u32, dcid: &[u8]) -> Option<InitialKeys> {
    let v = known(version)?;
    let secret = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_initial_secret(version, dcid)?);
    let mut keys = InitialKeys { version, key: [0; 16], iv: [0; 12], hp: [0; 16] };
    expand_label(&secret, v.key, &mut keys.key)?;
    expand_label(&secret, v.iv, &mut keys.iv)?;
    expand_label(&secret, v.hp, &mut keys.hp)?;
    Some(keys)
}

/// The Initial packets at the start of `datagram`, opened with `keys`: header protection
/// removed, payload decrypted, frames read.
///
/// The datagram must start with an Initial of the keys' version. Packets coalesced behind
/// it (RFC 9000 12.2) are read while they are Initials of the same version and Destination
/// Connection ID; the split stops at anything else — zeros padding the datagram, a 0-RTT or
/// Handshake packet, a short header, another connection's packet — and none of that is
/// read. An Initial of this connection that does not open is an error for the datagram,
/// wherever in it the packet is.
pub fn open_initial(datagram: &[u8], keys: &InitialKeys) -> Result<Vec<InitialPacket>, QuicError> {
    let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &keys.key).map_err(|_| QuicError::Decrypt)?);
    let hp = HeaderProtectionKey::new(&AES_128, &keys.hp).map_err(|_| QuicError::Decrypt)?;
    let mut packets: Vec<InitialPacket> = Vec::new();
    let mut rest = datagram;
    loop {
        if let Some(first) = packets.first()
            && !same_connection_initial(rest, keys.version, &first.dcid)
        {
            return Ok(packets);
        }
        let packet = open_one(rest, keys, &aead, &hp)?;
        rest = rest.get(packet.len..).unwrap_or_default();
        packets.push(packet);
    }
}

/// Whether `rest` starts with an Initial of `version` to `dcid`, by its unprotected bits.
fn same_connection_initial(rest: &[u8], version: u32, dcid: &[u8]) -> bool {
    let mut r = Reader(rest);
    let (Some(first), Some(v)) = (r.u8(), known(version)) else { return false };
    first & 0x80 != 0
        && (first >> 4) & 0x03 == v.initial
        && r.take(4) == Some(&version.to_be_bytes()[..])
        && r.vec8() == Some(dcid)
}

fn connection_id<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], QuicError> {
    let id = r.vec8().ok_or(QuicError::Malformed("connection ID runs past the datagram"))?;
    if id.len() > MAX_CID {
        return Err(QuicError::Malformed("connection ID longer than 20 bytes"));
    }
    Ok(id)
}

/// The Initial packet `packet` starts with (RFC 9000 17.2.2; RFC 9001 5.3, 5.4).
fn open_one(
    packet: &[u8],
    keys: &InitialKeys,
    aead: &LessSafeKey,
    hp: &HeaderProtectionKey,
) -> Result<InitialPacket, QuicError> {
    use QuicError::Malformed;
    let mut r = Reader(packet);
    let first = r.u8().ok_or(QuicError::NotInitial)?;
    if first & 0x80 == 0 {
        return Err(QuicError::NotInitial);
    }
    let version = r.take(4).ok_or(Malformed("cut off in its version"))?;
    let version = u32::from_be_bytes([version[0], version[1], version[2], version[3]]);
    if version != keys.version {
        return Err(QuicError::Version(version));
    }
    let v = known(version).ok_or(QuicError::Version(version))?;
    // The type bits are not under header protection; the fixed bit is not checked, a client
    // may grease it (RFC 9287).
    if (first >> 4) & 0x03 != v.initial {
        return Err(QuicError::NotInitial);
    }
    let dcid = connection_id(&mut r)?;
    let scid = connection_id(&mut r)?;
    let token_len = varint_len(&mut r).ok_or(Malformed("cut off in its token length"))?;
    let token = r.take(token_len).ok_or(Malformed("token runs past the datagram"))?;
    let length = varint_len(&mut r).ok_or(Malformed("cut off in its Length"))?;
    let pn_offset = packet.len() - r.0.len();
    let end = pn_offset
        .checked_add(length)
        .filter(|end| *end <= packet.len())
        .ok_or(Malformed("Length runs past the datagram"))?;
    if length < 4 + SAMPLE_LEN {
        return Err(Malformed("too short to sample for header protection"));
    }
    let mut bytes = packet.get(..end).ok_or(Malformed("Length runs past the datagram"))?.to_vec();

    // Header protection: the low four bits of the first byte, then the packet number.
    let sample = bytes.get(pn_offset + 4..pn_offset + 4 + SAMPLE_LEN).ok_or(Malformed("no sample"))?;
    let mask = hp.new_mask(sample).map_err(|_| QuicError::Decrypt)?;
    let first = bytes.first_mut().ok_or(QuicError::NotInitial)?;
    *first ^= mask[0] & 0x0f;
    let first = *first;
    let pn_len = usize::from(first & 0x03) + 1;
    let header_len = pn_offset + pn_len;
    let pn_bytes = bytes.get_mut(pn_offset..header_len).ok_or(Malformed("no packet number"))?;
    let mut packet_number = 0u64;
    for (byte, m) in pn_bytes.iter_mut().zip(&mask[1..]) {
        *byte ^= m;
        packet_number = packet_number << 8 | u64::from(*byte);
    }

    let (header, sealed) = bytes.split_at_mut_checked(header_len).ok_or(Malformed("no payload"))?;
    if sealed.len() < TAG_LEN {
        return Err(Malformed("payload shorter than its tag"));
    }
    let mut nonce = keys.iv;
    for (n, p) in nonce.iter_mut().rev().zip(packet_number.to_be_bytes().iter().rev()) {
        *n ^= p;
    }
    let payload = aead
        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(&*header), sealed)
        .map_err(|_| QuicError::Decrypt)?
        .to_vec();
    // Checked only now: before the payload authenticates, the bits are not known to be the
    // sender's (RFC 9000 17.2).
    if first & 0x0c != 0 {
        return Err(Malformed("reserved bits set"));
    }
    let frames = frames(&payload)?;
    Ok(InitialPacket {
        version,
        dcid: dcid.to_vec(),
        scid: scid.to_vec(),
        token: token.to_vec(),
        packet_number,
        payload,
        frames,
        len: end,
    })
}

/// The frames of an Initial packet's payload.
fn frames(payload: &[u8]) -> Result<Vec<Frame>, QuicError> {
    use QuicError::Malformed;
    if payload.is_empty() {
        return Err(Malformed("a packet without frames"));
    }
    let mut r = Reader(payload);
    let mut frames = Vec::new();
    while !r.is_empty() {
        let kind = varint(&mut r).ok_or(Malformed("frame type cut off"))?;
        let frame = match kind {
            0x00 => {
                let zeros = r.0.iter().take_while(|b| **b == 0).count();
                r.take(zeros);
                Frame::Padding(1 + zeros)
            }
            0x01 => Frame::Ping,
            0x02 | 0x03 => ack(&mut r, kind == 0x03)?,
            0x06 => {
                let cut = Malformed("CRYPTO frame cut off");
                let offset = varint(&mut r).ok_or(cut.clone())?;
                let len = varint(&mut r).ok_or(cut.clone())?;
                if offset.checked_add(len).is_none_or(|end| end > MAX_STREAM) {
                    return Err(Malformed("CRYPTO frame past the largest stream offset"));
                }
                let data = usize::try_from(len).ok().and_then(|len| r.take(len)).ok_or(cut)?;
                Frame::Crypto { offset, data: data.to_vec() }
            }
            0x1c => {
                let cut = Malformed("CONNECTION_CLOSE frame cut off");
                let error_code = varint(&mut r).ok_or(cut.clone())?;
                let frame_type = varint(&mut r).ok_or(cut.clone())?;
                let reason = varint_len(&mut r).and_then(|len| r.take(len)).ok_or(cut)?;
                Frame::ConnectionClose { error_code, frame_type, reason: reason.to_vec() }
            }
            other => return Err(QuicError::Frame(other)),
        };
        frames.push(frame);
    }
    Ok(frames)
}

/// An ACK frame after its type (RFC 9000 19.3): read through, ranges checked to stay at or
/// above packet number 0. Each range takes two bytes at least, so a huge count ends with
/// the payload.
fn ack(r: &mut Reader<'_>, ecn: bool) -> Result<Frame, QuicError> {
    let cut = QuicError::Malformed("ACK frame cut off");
    let below_zero = QuicError::Malformed("ACK range below packet number 0");
    let largest = varint(r).ok_or(cut.clone())?;
    let _delay = varint(r).ok_or(cut.clone())?;
    let ranges = varint(r).ok_or(cut.clone())?;
    let first_range = varint(r).ok_or(cut.clone())?;
    let mut smallest = largest.checked_sub(first_range).ok_or(below_zero.clone())?;
    for _ in 0..ranges {
        let gap = varint(r).ok_or(cut.clone())?;
        let len = varint(r).ok_or(cut.clone())?;
        let next_largest = smallest.checked_sub(gap).and_then(|n| n.checked_sub(2)).ok_or(below_zero.clone())?;
        smallest = next_largest.checked_sub(len).ok_or(below_zero.clone())?;
    }
    if ecn {
        for _ in 0..3 {
            varint(r).ok_or(cut.clone())?;
        }
    }
    Ok(Frame::Ack { largest })
}

/// The CRYPTO stream of a connection's Initial packets, put back together from frames in
/// any order, overlapping or repeated. Where frames overlap, the bytes that came first stay.
/// Only the first [`CRYPTO_CAP`] bytes of the stream are kept, and of those only what lies
/// within [`CRYPTO_GAP`] of the bytes that have all arrived from offset 0; what lies beyond
/// is dropped (a client sends what is not acknowledged again).
#[derive(Debug, Clone, Default)]
pub struct CryptoAssembler {
    /// The stream from offset 0, as far as anything has been kept; at most `CRYPTO_CAP`.
    bytes: Vec<u8>,
    /// Which of `bytes` have arrived: one bit each.
    have: Vec<u64>,
    /// How many bytes from offset 0 have all arrived.
    contiguous: usize,
}

impl CryptoAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    fn has(&self, at: usize) -> bool {
        self.have.get(at / 64).is_some_and(|word| word & (1 << (at % 64)) != 0)
    }

    /// The data of one CRYPTO frame.
    pub fn push(&mut self, offset: u64, data: &[u8]) {
        let Some(start) = usize::try_from(offset).ok().filter(|s| *s < CRYPTO_CAP) else { return };
        if data.is_empty() {
            return;
        }
        // Nothing beyond the cap, nor past the hello once its length is known, nor beyond
        // the bound past what has arrived (a frame that goes on from there is what arrives).
        let mut limit = if start <= self.contiguous { CRYPTO_CAP } else { CRYPTO_CAP.min(self.contiguous.saturating_add(CRYPTO_GAP)) };
        if let Some(total) = self.declared() {
            limit = limit.min(total.max(self.contiguous));
        }
        let end = start.saturating_add(data.len()).min(limit);
        if start >= end {
            return;
        }
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
            self.have.resize(end.div_ceil(64), 0);
        }
        for (at, new) in (start..end).zip(data) {
            if !self.has(at) {
                self.bytes[at] = *new;
                self.have[at / 64] |= 1 << (at % 64);
            }
        }
        while self.has(self.contiguous) {
            self.contiguous += 1;
        }
    }

    /// The memory it holds, in bytes.
    pub fn footprint(&self) -> usize {
        self.bytes.capacity() + self.have.capacity() * std::mem::size_of::<u64>()
    }

    /// The length of the ClientHello, its header included, once that header has arrived and
    /// is a ClientHello's.
    fn declared(&self) -> Option<usize> {
        match self.bytes.get(..4) {
            Some(&[1, a, b, c]) if self.contiguous >= 4 => {
                Some(4 + (usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c)))
            }
            _ => None,
        }
    }

    /// The ClientHello handshake message (type 1, a three-byte length, the body) as soon as
    /// all of it has arrived from offset 0: the `raw` of [`ClientHello`]. Bytes after it are
    /// not part of it.
    pub fn client_hello(&self) -> Option<Vec<u8>> {
        let total = self.declared().filter(|total| *total <= self.contiguous)?;
        self.bytes.get(..total).map(<[u8]>::to_vec)
    }

    /// Whether what has arrived shows that no ClientHello will come of it: the stream starts
    /// with another handshake message, or the hello's length says it does not fit in the cap.
    pub fn cannot_complete(&self) -> bool {
        match self.bytes.first() {
            Some(kind) if self.has(0) && *kind != 1 => true,
            _ => self.declared().is_some_and(|total| total > CRYPTO_CAP),
        }
    }
}

/// The QUIC transport parameters of a ClientHello handshake message (what
/// [`CryptoAssembler::client_hello`] gives): the `quic_transport_parameters` extension (57),
/// or when it is absent the drafts' 0xffa5, read into (id, value) pairs in the client's
/// order. `None` when the message is not a whole ClientHello, has neither extension, or the
/// extension does not parse to its end.
pub fn transport_parameters(client_hello: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    let hello = ClientHello::from_recorded(client_hello, 0x0303)?;
    let extension = [0x39, 0xffa5].into_iter().find_map(|id| hello.extensions.iter().find(|e| e.id == id))?;
    let mut r = Reader(&extension.data);
    let mut params = Vec::new();
    while !r.is_empty() {
        let id = varint(&mut r)?;
        let value = varint_len(&mut r).and_then(|len| r.take(len))?;
        params.push((id, value.to_vec()));
    }
    Some(params)
}

#[cfg(test)]
#[path = "quic_tests.rs"]
mod tests;
