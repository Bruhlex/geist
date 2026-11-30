//! Test-only: hellos whose content the tests can state.

/// A complete ClientHello in one TLS record, every byte written out.
#[rustfmt::skip]
pub const SMALL_HELLO: &[u8] = &[
    // record: handshake, TLS 1.0 on the record layer, 178 bytes
    0x16, 0x03, 0x01, 0x00, 0xb2,
    // handshake: client_hello, 174 bytes
    0x01, 0x00, 0x00, 0xae,
    // legacy_version TLS 1.2
    0x03, 0x03,
    // random
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    // session id, 32 bytes
    0x20,
    0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef,
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
    // cipher suites: GREASE 0x0a0a, 0x1301, 0x1302, 0xc02f
    0x00, 0x08, 0x0a, 0x0a, 0x13, 0x01, 0x13, 0x02, 0xc0, 0x2f,
    // compression: null
    0x01, 0x00,
    // extensions, 93 bytes
    0x00, 0x5d,
    // GREASE 0x0a0a, empty
    0x0a, 0x0a, 0x00, 0x00,
    // server_name: example.com
    0x00, 0x00, 0x00, 0x10, 0x00, 0x0e, 0x00, 0x00, 0x0b,
    b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm',
    // supported_groups: GREASE 0x1a1a, x25519, secp256r1
    0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x1a, 0x1a, 0x00, 0x1d, 0x00, 0x17,
    // ec_point_formats: uncompressed
    0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
    // ALPN: h2, http/1.1
    0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2',
    0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
    // signature_algorithms: 0x0403, 0x0804
    0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04,
    // supported_versions: GREASE 0x2a2a, TLS 1.3
    0x00, 0x2b, 0x00, 0x05, 0x04, 0x2a, 0x2a, 0x03, 0x04,
    // key_share: x25519 with a four-byte "key"
    0x00, 0x33, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef,
];

pub fn be16(v: usize) -> [u8; 2] {
    [(v >> 8) as u8, v as u8]
}

pub fn ext_sni(name: &str) -> Vec<u8> {
    let mut d = be16(name.len() + 3).to_vec();
    d.push(0);
    d.extend(be16(name.len()));
    d.extend(name.as_bytes());
    d
}

pub fn ext_alpn(protos: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for p in protos {
        list.push(p.len() as u8);
        list.extend(*p);
    }
    let mut d = be16(list.len()).to_vec();
    d.extend(list);
    d
}

/// u16 values behind a two-byte length (groups, signature algorithms).
pub fn ext_list16(values: &[u16]) -> Vec<u8> {
    let mut d = be16(values.len() * 2).to_vec();
    values.iter().for_each(|v| d.extend(v.to_be_bytes()));
    d
}

/// u16 values behind a one-byte length (supported versions, certificate compression).
pub fn ext_list8(values: &[u16]) -> Vec<u8> {
    let mut d = vec![(values.len() * 2) as u8];
    values.iter().for_each(|v| d.extend(v.to_be_bytes()));
    d
}

/// Key shares as (group, key length); the keys are filler.
pub fn ext_key_shares(shares: &[(u16, usize)]) -> Vec<u8> {
    let mut list = Vec::new();
    for (group, len) in shares {
        list.extend(group.to_be_bytes());
        list.extend(be16(*len));
        list.extend(std::iter::repeat_n(0x5a, *len));
    }
    let mut d = be16(list.len()).to_vec();
    d.extend(list);
    d
}

pub fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let mut m = vec![kind, (n >> 16) as u8, (n >> 8) as u8, n as u8];
    m.extend(body);
    m
}

/// A ClientHello handshake message (no record layer). `exts: None` leaves the extensions
/// block out altogether, as an old client does.
pub fn client_hello_msg(legacy: u16, ciphers: &[u16], exts: Option<&[(u16, Vec<u8>)]>) -> Vec<u8> {
    let mut b = legacy.to_be_bytes().to_vec();
    b.extend([0x11; 32]);
    b.push(0);
    b.extend(be16(ciphers.len() * 2));
    ciphers.iter().for_each(|c| b.extend(c.to_be_bytes()));
    b.extend([1, 0]);
    if let Some(exts) = exts {
        let mut block = Vec::new();
        for (id, data) in exts {
            block.extend(id.to_be_bytes());
            block.extend(be16(data.len()));
            block.extend(data);
        }
        b.extend(be16(block.len()));
        b.extend(block);
    }
    handshake(1, &b)
}

/// The message as TLS records: one record per entry of `sizes`, then the rest in records
/// of at most 16384 bytes.
pub fn records(msg: &[u8], sizes: &[usize]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = msg;
    let mut push = |part: &[u8]| {
        out.extend([0x16, 0x03, 0x01]);
        out.extend(be16(part.len()));
        out.extend(part);
    };
    for &n in sizes {
        let (part, tail) = rest.split_at(n.min(rest.len()));
        push(part);
        rest = tail;
    }
    for part in rest.chunks(16384) {
        push(part);
    }
    out
}
