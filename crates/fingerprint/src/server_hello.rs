//! The ServerHello: what the answering side chose.

use crate::client_hello::{extension, extension_block};
use crate::record::{Hello, Reader, handshake_message};
use crate::Extension;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub legacy_version: u16,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suite: u16,
    pub extensions: Vec<Extension>,
}

/// The random a TLS 1.3 server puts in a ServerHello that is a HelloRetryRequest: the
/// SHA-256 of "HelloRetryRequest" (RFC 8446, 4.1.3).
#[rustfmt::skip]
const RETRY_REQUEST: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// `stream` is what a server sent from the first byte: TLS records. Only the ServerHello is
/// read; the rest of the server's flight, in the same record or after it, is ignored.
pub fn server_hello(stream: &[u8]) -> Hello<ServerHello> {
    let raw = match handshake_message(stream, 2) {
        Hello::Complete((_, raw)) => raw,
        Hello::Incomplete => return Hello::Incomplete,
        Hello::Invalid(why) => return Hello::Invalid(why),
    };
    match parse(raw.get(4..).unwrap_or_default()) {
        Ok(hello) => Hello::Complete(hello),
        Err(why) => Hello::Invalid(format!("server hello: {why}")),
    }
}

fn parse(body: &[u8]) -> Result<ServerHello, &'static str> {
    let mut r = Reader(body);
    let legacy_version = r.u16().ok_or("too short for a version")?;
    let random = r.take(32).and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or("too short for a random")?;
    let session_id = r.vec8().ok_or("session id runs past the message")?;
    if session_id.len() > 32 {
        return Err("session id longer than 32 bytes");
    }
    let cipher_suite = r.u16().ok_or("too short for a cipher suite")?;
    r.u8().ok_or("too short for a compression method")?;
    let extensions = extension_block(&mut r)?;
    Ok(ServerHello { legacy_version, random, session_id: session_id.to_vec(), cipher_suite, extensions })
}

impl ServerHello {
    /// The version chosen: that of supported_versions (43) where the server sent one (TLS
    /// 1.3 does), the legacy version otherwise.
    pub fn version(&self) -> u16 {
        match extension(&self.extensions, 43) {
            Some(&[hi, lo]) => u16::from_be_bytes([hi, lo]),
            _ => self.legacy_version,
        }
    }

    /// Whether this is a HelloRetryRequest and not the server's hello proper.
    pub fn is_retry_request(&self) -> bool {
        self.random == RETRY_REQUEST
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Hello;
    use crate::testutil::*;

    fn server_hello_msg(legacy: u16, random: [u8; 32], cipher: u16, exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut b = legacy.to_be_bytes().to_vec();
        b.extend(random);
        b.extend([4, 9, 8, 7, 6]);
        b.extend(cipher.to_be_bytes());
        b.push(0);
        let mut block = Vec::new();
        for (id, data) in exts {
            block.extend(id.to_be_bytes());
            block.extend(be16(data.len()));
            block.extend(data);
        }
        b.extend(be16(block.len()));
        b.extend(block);
        handshake(2, &b)
    }

    fn complete(stream: &[u8]) -> ServerHello {
        match server_hello(stream) {
            Hello::Complete(h) => h,
            other => panic!("not complete: {other:?}"),
        }
    }

    #[test]
    fn a_tls13_server_hello_parses_and_what_follows_is_ignored() {
        let exts = [(43, vec![3, 4]), (51, vec![0, 29, 0, 2, 1, 2])];
        let msg = server_hello_msg(0x0303, [7; 32], 0x1301, &exts);
        let mut stream = records(&msg, &[]);
        // The rest of a server's first flight: change_cipher_spec, then encrypted records.
        stream.extend(b"\x14\x03\x03\x00\x01\x01\x17\x03\x03\x00\x03abc");
        let h = complete(&stream);
        assert_eq!(h.legacy_version, 0x0303);
        assert_eq!(h.random, [7; 32]);
        assert_eq!(h.session_id, [9, 8, 7, 6]);
        assert_eq!(h.cipher_suite, 0x1301);
        assert_eq!(h.extensions.len(), 2);
        assert_eq!(h.extensions[1].id, 51);
        assert_eq!(h.version(), 0x0304);
        assert!(!h.is_retry_request());
    }

    #[test]
    fn a_tls12_server_hello_has_its_legacy_version() {
        let msg = server_hello_msg(0x0303, [7; 32], 0xc02f, &[(65281, vec![0])]);
        let h = complete(&records(&msg, &[3]));
        assert_eq!(h.version(), 0x0303);
        assert_eq!(h.cipher_suite, 0xc02f);
        // Without an extensions block at all, as TLS 1.0 servers answer.
        let bare = handshake(2, &msg[4..msg.len() - 7]);
        let h = complete(&records(&bare, &[]));
        assert!(h.extensions.is_empty());
        assert_eq!(h.version(), 0x0303);
    }

    #[test]
    fn a_hello_retry_request_is_told_by_its_random() {
        #[rustfmt::skip]
        let magic = [
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
            0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
        ];
        let msg = server_hello_msg(0x0303, magic, 0x1301, &[(43, vec![3, 4])]);
        assert!(complete(&records(&msg, &[])).is_retry_request());
    }

    #[test]
    fn prefixes_are_incomplete_and_other_things_invalid() {
        let msg = server_hello_msg(0x0303, [7; 32], 0x1301, &[(43, vec![3, 4])]);
        let stream = records(&msg, &[11]);
        for n in 0..stream.len() {
            assert_eq!(server_hello(&stream[..n]), Hello::Incomplete, "prefix of {n} bytes");
        }
        assert!(matches!(server_hello(SMALL_HELLO), Hello::Invalid(_)));
        assert!(matches!(server_hello(b"HTTP/1.1 400 Bad Request\r\n"), Hello::Invalid(_)));
        // An alert instead of a hello.
        assert!(matches!(server_hello(b"\x15\x03\x03\x00\x02\x02\x28"), Hello::Invalid(_)));
        // A session id length that runs past the message.
        let mut bad = records(&msg, &[]);
        bad[43] = 0xee;
        assert!(matches!(server_hello(&bad), Hello::Invalid(_)));
        for at in 0..stream.len() {
            for v in [0x00, 0x7f, 0xff] {
                let mut s = stream.clone();
                s[at] = v;
                if let Hello::Complete(h) = server_hello(&s) {
                    let _ = (h.version(), h.is_retry_request());
                }
            }
        }
    }
}
