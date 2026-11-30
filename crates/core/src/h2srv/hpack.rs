//! Header compression for HTTP/2 (RFC 7541).
//!
//! Written here rather than taken from a crate. What was looked at (2026-11-30): `hpack`
//! 0.3 is abandoned since 2016; `loona-hpack` 0.4.3 (the maintained fork of it, formerly
//! `fluke-hpack`, last released 2024-11) hands fields to a callback in order as byte pairs,
//! which is what is needed, but the callback cannot stop the decoding — a block of one-byte
//! references to a large table entry is walked to its end however early the limit is
//! passed — and it takes a table size update anywhere in a block. This side reads what any
//! client sends, so the decoder stops at the limit and is strict. `h2` keeps its own
//! decoder private.
//!
//! The decoder hands the fields over as an ordered list of byte pairs, exactly as the
//! client sent them: nothing is merged, sorted or lower-cased. The encoder is the simplest
//! correct one: every field a literal without indexing, no Huffman coding, no table.

use std::collections::VecDeque;
use std::sync::OnceLock;

use bytes::{BufMut, Bytes, BytesMut};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    /// The block is not valid HPACK. The connection cannot go on: the two sides' tables
    /// no longer agree.
    Compression(&'static str),
    /// The fields are more than the caller takes. Decoding stopped there, in the middle of
    /// the block, so the table is not what the client's is: the connection cannot go on.
    TooLarge,
}

/// What every field costs beyond its name and value, in the table (RFC 7541 section 4.1)
/// and in SETTINGS_MAX_HEADER_LIST_SIZE (RFC 9113 section 6.5.2).
pub(crate) const FIELD_OVERHEAD: usize = 32;

const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// The Huffman code of RFC 7541 Appendix B: for every byte its code, right aligned, and the
/// code's length in bits. (EOS, thirty ones, is not a symbol a string may contain.)
#[rustfmt::skip]
const HUFFMAN: [(u32, u8); 256] = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28), (0xfffffe5, 28),
    (0xfffffe6, 28), (0xfffffe7, 28), (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28), (0xfffffed, 28), (0xfffffee, 28),
    (0xfffffef, 28), (0xffffff0, 28), (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28),
    (0xffffffa, 28), (0xffffffb, 28), (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
    (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11), (0x3fa, 10), (0x3fb, 10),
    (0xf9, 8), (0x7fb, 11), (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6),
    (0x1c, 6), (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10), (0x1ffa, 13), (0x21, 6),
    (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7),
    (0x69, 7), (0x6a, 7), (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
    (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7), (0xfc, 8), (0x73, 7),
    (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5),
    (0x25, 6), (0x26, 6), (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
    (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5), (0x2b, 6), (0x76, 7),
    (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11), (0x3ffd, 14),
    (0x1ffd, 13), (0xffffffc, 28), (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),
    (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23), (0x3fffd6, 22), (0x7fffda, 23),
    (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
    (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23),
    (0x7fffe2, 23), (0x7fffe3, 23), (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23),
    (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24), (0x3fffda, 22), (0x1fffdd, 21),
    (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
    (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21), (0x3fffdf, 22),
    (0x7fffeb, 23), (0x7fffec, 23), (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
    (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23), (0xfffea, 20), (0x3fffe2, 22),
    (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19), (0x3fffe7, 22), (0x7ffff2, 23),
    (0x3fffe8, 22), (0x1ffffec, 25), (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27),
    (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25), (0x7fff2, 19), (0x1fffe3, 21),
    (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
    (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26), (0xffffffd, 28), (0x7ffffe3, 27),
    (0x7ffffe4, 27), (0x7ffffe5, 27), (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21),
    (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23), (0x3fffea, 22), (0x3fffeb, 22),
    (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27), (0x7ffffe8, 27),
    (0x7ffffe9, 27), (0x7ffffea, 27), (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),
    (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
];

/// The code as a tree: `[left, right]` per node, a child being another node's number, a
/// byte (`LEAF | byte`) or nothing (`NONE`: only where EOS would continue).
const LEAF: u16 = 0x8000;
const NONE: u16 = 0xffff;

fn huffman_tree() -> &'static [[u16; 2]] {
    static TREE: OnceLock<Vec<[u16; 2]>> = OnceLock::new();
    TREE.get_or_init(|| {
        let mut nodes = vec![[NONE; 2]];
        for (byte, (code, len)) in HUFFMAN.iter().enumerate() {
            let mut at = 0usize;
            for bit in (0..*len).rev() {
                let side = (code >> bit & 1) as usize;
                if bit == 0 {
                    nodes[at][side] = LEAF | byte as u16;
                } else if nodes[at][side] == NONE {
                    nodes.push([NONE; 2]);
                    nodes[at][side] = (nodes.len() - 1) as u16;
                    at = nodes.len() - 1;
                } else {
                    at = usize::from(nodes[at][side]);
                }
            }
        }
        nodes
    })
}

/// Decodes a Huffman coded string of at most `max` bytes.
fn huffman_decode(coded: &[u8], max: usize) -> Result<Vec<u8>, Error> {
    let tree = huffman_tree();
    let mut out = Vec::with_capacity((coded.len() + coded.len() / 2).min(max));
    let mut at = 0usize;
    // Since the last symbol: how many bits, and whether they were all ones.
    let (mut pending, mut ones) = (0u8, true);
    for byte in coded {
        for bit in (0..8).rev() {
            let side = usize::from(byte >> bit & 1);
            pending += 1;
            ones &= side == 1;
            match tree[at][side] {
                NONE => return Err(Error::Compression("EOS in a Huffman coded string")),
                next if next & LEAF != 0 => {
                    if out.len() >= max {
                        return Err(Error::TooLarge);
                    }
                    out.push(next as u8);
                    (at, pending, ones) = (0, 0, true);
                }
                next => at = usize::from(next),
            }
        }
    }
    // What is left over must be the beginning of EOS and less than a byte.
    if pending > 7 || !ones {
        return Err(Error::Compression("wrong padding after a Huffman coded string"));
    }
    Ok(out)
}

/// An integer with a prefix of `prefix` bits (RFC 7541 section 5.1), taken off `buf`.
fn take_int(buf: &mut &[u8], prefix: u8) -> Result<usize, Error> {
    let Some((&first, rest)) = buf.split_first() else {
        return Err(Error::Compression("the block ends inside a field"));
    };
    *buf = rest;
    let mask = (1u16 << prefix) - 1;
    let mut value = u64::from(first) & u64::from(mask);
    if value < u64::from(mask) {
        return Ok(value as usize);
    }
    // No size or index in HTTP/2 needs more than 32 bits: five more bytes at most.
    for shift in (0..35).step_by(7) {
        let Some((&byte, rest)) = buf.split_first() else {
            return Err(Error::Compression("the block ends inside an integer"));
        };
        *buf = rest;
        value += u64::from(byte & 0x7f) << shift;
        if value > u64::from(u32::MAX) {
            return Err(Error::Compression("an integer too large"));
        }
        if byte & 0x80 == 0 {
            return Ok(value as usize);
        }
    }
    Err(Error::Compression("an integer too long"))
}

/// A string (RFC 7541 section 5.2) of at most `max` bytes, taken off `buf`.
fn take_string(buf: &mut &[u8], max: usize) -> Result<Bytes, Error> {
    let huffman = buf.first().is_some_and(|b| b & 0x80 != 0);
    let len = take_int(buf, 7)?;
    if len > buf.len() {
        return Err(Error::Compression("a string longer than the block"));
    }
    let (coded, rest) = buf.split_at(len);
    *buf = rest;
    if huffman {
        return huffman_decode(coded, max).map(Bytes::from);
    }
    if len > max {
        return Err(Error::TooLarge);
    }
    Ok(Bytes::copy_from_slice(coded))
}

/// The client's side of the compression: its dynamic table as its blocks build it.
pub(crate) struct Decoder {
    /// Newest first.
    table: VecDeque<(Bytes, Bytes)>,
    /// What the entries count: names, values and 32 each.
    size: usize,
    /// The size the encoder chose; never above `allowed`.
    max: usize,
    /// SETTINGS_HEADER_TABLE_SIZE as we advertised it.
    allowed: usize,
}

impl Decoder {
    pub(crate) fn new(allowed: usize) -> Decoder {
        Decoder { table: VecDeque::new(), size: 0, max: allowed, allowed }
    }

    fn evict(&mut self, room_for: usize) {
        while self.size + room_for > self.max
            && let Some((name, value)) = self.table.pop_back()
        {
            self.size -= name.len() + value.len() + FIELD_OVERHEAD;
        }
    }

    fn insert(&mut self, name: Bytes, value: Bytes) {
        let cost = name.len() + value.len() + FIELD_OVERHEAD;
        self.evict(cost);
        // An entry larger than the table empties it and is not kept.
        if cost <= self.max {
            self.size += cost;
            self.table.push_front((name, value));
        }
    }

    fn entry(&self, index: usize) -> Result<(Bytes, Bytes), Error> {
        match index {
            0 => Err(Error::Compression("index 0")),
            1..=61 => {
                let (name, value) = STATIC_TABLE[index - 1];
                Ok((Bytes::from_static(name.as_bytes()), Bytes::from_static(value.as_bytes())))
            }
            _ => self.table.get(index - 62).cloned().ok_or(Error::Compression("an index beyond the table")),
        }
    }

    /// The fields of one whole header block, in its order. `max_list` is the most they may
    /// come to, counted as SETTINGS_MAX_HEADER_LIST_SIZE counts: names, values and 32 bytes
    /// per field. Beyond it decoding stops at once: no more than that is ever held.
    ///
    /// After an error the decoder must not be used again.
    pub(crate) fn decode(&mut self, block: &[u8], max_list: usize) -> Result<Vec<(Bytes, Bytes)>, Error> {
        let mut buf = block;
        let mut fields: Vec<(Bytes, Bytes)> = Vec::new();
        let mut left = max_list;
        while let Some(&first) = buf.first() {
            // A dynamic table size update: only before the first field of a block.
            if first & 0xe0 == 0x20 {
                if !fields.is_empty() {
                    return Err(Error::Compression("dynamic table size update after a field"));
                }
                let size = take_int(&mut buf, 5)?;
                if size > self.allowed {
                    return Err(Error::Compression("dynamic table size update above the advertised size"));
                }
                self.max = size;
                self.evict(0);
                continue;
            }
            let Some(room) = left.checked_sub(FIELD_OVERHEAD) else { return Err(Error::TooLarge) };
            let (name, value, index_it) = if first & 0x80 != 0 {
                let (name, value) = self.entry(take_int(&mut buf, 7)?)?;
                (name, value, false)
            } else {
                // A literal: with incremental indexing (01), without (0000), never indexed (0001).
                let index_it = first & 0x40 != 0;
                let name = match take_int(&mut buf, if index_it { 6 } else { 4 })? {
                    0 => take_string(&mut buf, room)?,
                    index => self.entry(index)?.0,
                };
                let Some(room) = room.checked_sub(name.len()) else { return Err(Error::TooLarge) };
                (name, take_string(&mut buf, room)?, index_it)
            };
            let Some(rest) = room.checked_sub(name.len() + value.len()) else { return Err(Error::TooLarge) };
            left = rest;
            if index_it {
                self.insert(name.clone(), value.clone());
            }
            fields.push((name, value));
        }
        Ok(fields)
    }
}

/// Writes an integer with a prefix of `prefix` bits under the pattern `first`.
fn put_int(out: &mut impl BufMut, prefix: u8, first: u8, value: usize) {
    let mask = (1usize << prefix) - 1;
    if value < mask {
        out.put_u8(first | value as u8);
        return;
    }
    out.put_u8(first | mask as u8);
    let mut rest = value - mask;
    while rest >= 0x80 {
        out.put_u8(rest as u8 | 0x80);
        rest >>= 7;
    }
    out.put_u8(rest as u8);
}

/// Our side of the compression towards the client. It keeps no table, and says so once.
pub(crate) struct Encoder {
    said: bool,
}

impl Encoder {
    pub(crate) fn new() -> Encoder {
        Encoder { said: false }
    }

    /// One header block for `fields`, in their order.
    pub(crate) fn encode<'a>(&mut self, fields: impl Iterator<Item = (&'a [u8], &'a [u8])>, out: &mut BytesMut) {
        // A table of size 0 is within whatever the client allows, now and after any
        // SETTINGS of its: there is never a later size to acknowledge.
        if !self.said {
            self.said = true;
            out.put_u8(0x20);
        }
        for (name, value) in fields {
            // Literal without indexing, new name.
            out.put_u8(0x00);
            put_int(out, 7, 0, name.len());
            out.extend_from_slice(name);
            put_int(out, 7, 0, value.len());
            out.extend_from_slice(value);
        }
    }
}

#[cfg(test)]
fn huffman_encode(text: &[u8]) -> Vec<u8> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u64, 0u32);
    for byte in text {
        let (code, len) = HUFFMAN[usize::from(*byte)];
        acc = acc << len | u64::from(code);
        bits += u32::from(len);
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (8 - bits)) as u8) | (0xff >> bits));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
    }

    fn fields(decoded: &[(Bytes, Bytes)]) -> Vec<(&str, &str)> {
        decoded.iter().map(|(n, v)| (std::str::from_utf8(n).unwrap(), std::str::from_utf8(v).unwrap())).collect()
    }

    const MAX: usize = 256 * 1024;

    /// The three requests of RFC 7541 Appendix C.3 and C.4 on one connection.
    fn request_sequence(blocks: [&str; 3]) {
        let mut d = Decoder::new(4096);
        let first = d.decode(&hex(blocks[0]), MAX).unwrap();
        assert_eq!(fields(&first), [(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "www.example.com")]);
        let second = d.decode(&hex(blocks[1]), MAX).unwrap();
        assert_eq!(
            fields(&second),
            [(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "www.example.com"), ("cache-control", "no-cache")]
        );
        let third = d.decode(&hex(blocks[2]), MAX).unwrap();
        assert_eq!(
            fields(&third),
            [
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/index.html"),
                (":authority", "www.example.com"),
                ("custom-key", "custom-value")
            ]
        );
        // The dynamic table after the third request, newest first (C.3.3): 164 bytes.
        assert_eq!(d.size, 164);
        let table: Vec<(&[u8], &[u8])> = d.table.iter().map(|(n, v)| (&n[..], &v[..])).collect();
        assert_eq!(
            table,
            [
                (&b"custom-key"[..], &b"custom-value"[..]),
                (&b"cache-control"[..], &b"no-cache"[..]),
                (&b":authority"[..], &b"www.example.com"[..])
            ]
        );
    }

    #[test]
    fn rfc7541_c3_requests_without_huffman() {
        request_sequence([
            "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
            "8286 84be 5808 6e6f 2d63 6163 6865",
            "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
        ]);
    }

    #[test]
    fn rfc7541_c4_requests_with_huffman() {
        request_sequence([
            "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
            "8286 84be 5886 a8eb 1064 9cbf",
            "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
        ]);
    }

    #[test]
    fn rfc7541_c6_first_response_with_huffman() {
        let mut d = Decoder::new(256);
        let block = hex(
            "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 \
             e9ae 82ae 43d3",
        );
        assert_eq!(
            fields(&d.decode(&block, MAX).unwrap()),
            [
                (":status", "302"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
                ("location", "https://www.example.com")
            ]
        );
        assert_eq!(d.size, 222);
    }

    #[test]
    fn every_byte_survives_the_huffman_code() {
        let all: Vec<u8> = (0..=255u8).chain((0..=255u8).rev()).collect();
        let coded = huffman_encode(&all);
        assert_eq!(huffman_decode(&coded, usize::MAX).unwrap(), all);
        // The code is the RFC's: its shortest and longest symbols, and one from the middle.
        assert_eq!(huffman_encode(b"0"), [0b0000_0111]);
        assert_eq!(huffman_encode(b"www.example.com"), hex("f1e3 c2e5 f23a 6ba0 ab90 f4ff"));
        assert_eq!((HUFFMAN[b'a' as usize], HUFFMAN[0], HUFFMAN[22]), ((0x3, 5), (0x1ff8, 13), (0x3fff_fffe, 30)));
    }

    #[test]
    fn huffman_padding_must_be_the_start_of_eos_and_short() {
        // "0" is 00000 and three bits of padding: ones.
        assert_eq!(huffman_decode(&[0b0000_0111], 10).unwrap(), b"0");
        // Padding of zeros.
        assert!(huffman_decode(&[0b0000_0000], 10).is_err());
        // A whole byte of padding.
        assert!(huffman_decode(&[0b0000_0111, 0xff], 10).is_err());
        // EOS itself.
        assert!(huffman_decode(&[0xff, 0xff, 0xff, 0xff], 10).is_err());
        // More than the caller will take.
        assert_eq!(huffman_decode(&huffman_encode(b"abcdef"), 5), Err(Error::TooLarge));
    }

    #[test]
    fn a_table_size_update_above_what_we_advertised_is_a_compression_error() {
        // 001 11111, 4097 - 31 = 4066 = 0xe2 0x1f.
        assert_eq!(Decoder::new(4096).decode(&hex("3f e21f 82"), MAX), Err(Error::Compression("dynamic table size update above the advertised size")));
        // Up to it, it is taken; to zero, the table is emptied.
        let mut d = Decoder::new(4096);
        d.decode(&hex("4003 6162 6303 6465 66"), MAX).unwrap();
        assert_eq!(d.table.len(), 1);
        assert_eq!(fields(&d.decode(&hex("3f e11f 82"), MAX).unwrap()), [(":method", "GET")]);
        assert_eq!(d.table.len(), 1);
        d.decode(&hex("20 82"), MAX).unwrap();
        assert!(d.table.is_empty() && d.size == 0);
        // What no longer fits is not kept, and is still handed over.
        assert_eq!(fields(&d.decode(&hex("4003 6162 6303 6465 66"), MAX).unwrap()), [("abc", "def")]);
        assert!(d.table.is_empty());
    }

    #[test]
    fn a_table_size_update_after_a_field_is_a_compression_error() {
        assert!(matches!(Decoder::new(4096).decode(&hex("82 20"), MAX), Err(Error::Compression(_))));
    }

    #[test]
    fn a_block_that_decodes_to_more_than_the_cap_is_refused_before_it_is_held() {
        let mut d = Decoder::new(4096);
        // One entry of 4000 bytes in the table: literal with indexing, name "a".
        let mut first = hex("40 01 61 7f a11e");
        first.extend_from_slice(&[b'x'; 4000]);
        assert_eq!(d.decode(&first, MAX).unwrap().len(), 1);
        // 60,000 references to it: 240 MB of fields from 60 KB.
        let bomb = vec![0xbe; 60_000];
        let started = std::time::Instant::now();
        assert_eq!(d.decode(&bomb, MAX), Err(Error::TooLarge));
        // It stopped at the cap (some 65 fields), not after going through the block.
        assert!(started.elapsed() < std::time::Duration::from_millis(250), "{:?}", started.elapsed());

        // The cap counts 32 bytes per field, as SETTINGS_MAX_HEADER_LIST_SIZE does: many
        // empty fields are no way around it.
        let mut d = Decoder::new(4096);
        assert_eq!(d.decode(&vec![0x82; 60_000], MAX), Err(Error::TooLarge));
        assert_eq!(d.decode(&vec![0x82; 100], 42 * 100).map(|f| f.len()), Ok(100));
        assert_eq!(d.decode(&vec![0x82; 100], 42 * 100 - 1), Err(Error::TooLarge));
        // A literal longer than what is left of the cap is refused by its length.
        let mut long = hex("00 01 61 7f 8107");
        long.extend_from_slice(&[b'x'; 1024]);
        assert_eq!(Decoder::new(4096).decode(&long, 1000), Err(Error::TooLarge));
        // Also when it is Huffman coded: decoding stops where the cap is.
        let coded = huffman_encode(&[b'x'; 5000]);
        let mut block = vec![0x00, 0x01, b'a'];
        put_int(&mut block, 7, 0x80, coded.len());
        block.extend_from_slice(&coded);
        assert_eq!(Decoder::new(4096).decode(&block, 1000), Err(Error::TooLarge));
    }

    #[test]
    fn what_is_malformed_is_a_compression_error() {
        for block in [
            "80",                // index 0
            "ff ffff ffff ffff", // an integer without end
            "ff ffff ffff 0f",   // one that is too large
            "c7",                // index 71 of an empty dynamic table
            "40",                // a literal that stops after its first byte
            "00 05 6162",        // a string shorter than it says
            "00 01",             // nothing where the string should be
            "40 81 ff 01 61",    // a name whose Huffman coding is only padding, and too much of it
            "3f",                // a size update that stops
        ] {
            let got = Decoder::new(4096).decode(&hex(block), MAX);
            assert!(matches!(got, Err(Error::Compression(_))), "{block}: {got:?}");
        }
    }

    #[test]
    fn no_input_makes_the_decoder_panic() {
        // Noise, and noise that starts like a real block.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut d = Decoder::new(4096);
        for round in 0..20_000 {
            let len = (next() % 64) as usize;
            let mut block: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if round % 2 == 0 {
                block.splice(0..0, hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"));
            }
            let _ = d.decode(&block, 4096);
            assert!(d.size <= 4096);
        }
    }

    #[test]
    fn what_the_encoder_writes_the_decoder_reads() {
        let long = "v".repeat(300);
        let list = [(":status", "200"), ("content-type", "text/plain"), ("set-cookie", "a=1"), ("set-cookie", "b=2"), ("x-long", long.as_str()), ("x-empty", "")];
        let mut e = Encoder::new();
        let mut d = Decoder::new(4096);
        // The decoder's table was in use before our first block.
        d.decode(&hex("4003 6162 6303 6465 66"), MAX).unwrap();
        for round in 0..2 {
            let mut block = BytesMut::new();
            e.encode(list.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())), &mut block);
            // The first block says that we keep no table; later ones say nothing.
            assert_eq!(block[0] == 0x20, round == 0);
            assert_eq!(fields(&d.decode(&block, MAX).unwrap()), list);
            assert!(d.table.is_empty());
        }
    }
}
