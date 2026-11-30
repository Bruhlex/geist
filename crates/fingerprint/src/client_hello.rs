//! The ClientHello: the message itself, and what its extensions say.

use base64::Engine as _;

use crate::record::{Hello, Reader, handshake_message, u16s};
use crate::{Fingerprint, Ja4, Transport, names};

/// One extension as sent: its number and its content, untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    pub id: u16,
    pub data: Vec<u8>,
}

/// A ClientHello as the client sent it. The fields are the message's own, in wire order,
/// GREASE included; the methods read single extensions and give nothing (`None`, an empty
/// list) for one that is absent or whose content is malformed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    /// The handshake message: type, length, body. Without the record layer.
    pub raw: Vec<u8>,
    /// The version on the first record.
    pub record_version: u16,
    pub legacy_version: u16,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub compression_methods: Vec<u8>,
    pub extensions: Vec<Extension>,
}

/// `stream` is what the client sent from the first byte: TLS records. A hello split over
/// several records is put together. Bytes after the hello are ignored.
pub fn client_hello(stream: &[u8]) -> Hello<ClientHello> {
    let (record_version, raw) = match handshake_message(stream, 1) {
        Hello::Complete(found) => found,
        Hello::Incomplete => return Hello::Incomplete,
        Hello::Invalid(why) => return Hello::Invalid(why),
    };
    match parse(raw.get(4..).unwrap_or_default()) {
        Ok((legacy_version, random, session_id, cipher_suites, compression_methods, extensions)) => {
            Hello::Complete(ClientHello {
                raw,
                record_version,
                legacy_version,
                random,
                session_id,
                cipher_suites,
                compression_methods,
                extensions,
            })
        }
        Err(why) => Hello::Invalid(format!("client hello: {why}")),
    }
}

type Parsed = (u16, [u8; 32], Vec<u8>, Vec<u16>, Vec<u8>, Vec<Extension>);

fn parse(body: &[u8]) -> Result<Parsed, &'static str> {
    let mut r = Reader(body);
    let legacy_version = r.u16().ok_or("too short for a version")?;
    let random = r.take(32).and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or("too short for a random")?;
    let session_id = r.vec8().ok_or("session id runs past the message")?;
    if session_id.len() > 32 {
        return Err("session id longer than 32 bytes");
    }
    let ciphers = r.vec16().ok_or("cipher suites run past the message")?;
    let cipher_suites = u16s(ciphers).ok_or("cipher suites of odd length")?;
    let compression_methods = r.vec8().ok_or("compression methods run past the message")?;
    let extensions = extension_block(&mut r)?;
    Ok((legacy_version, random, session_id.to_vec(), cipher_suites, compression_methods.to_vec(), extensions))
}

/// The extensions that end a hello: none at all (the message ends before them), or a block
/// that fills the rest of the message exactly.
pub(crate) fn extension_block(r: &mut Reader<'_>) -> Result<Vec<Extension>, &'static str> {
    if r.is_empty() {
        return Ok(Vec::new());
    }
    let block = r.vec16().ok_or("extensions run past the message")?;
    if !r.is_empty() {
        return Err("bytes after the extensions");
    }
    let mut r = Reader(block);
    let mut extensions = Vec::new();
    while !r.is_empty() {
        let id = r.u16().ok_or("extension cut off in its number")?;
        let data = r.vec16().ok_or("extension runs past the extensions")?;
        extensions.push(Extension { id, data: data.to_vec() });
    }
    Ok(extensions)
}

/// The content of the first extension numbered `id`.
pub(crate) fn extension(extensions: &[Extension], id: u16) -> Option<&[u8]> {
    extensions.iter().find(|e| e.id == id).map(|e| e.data.as_slice())
}

/// A whole extension that is one vector behind a one-byte length.
fn only_vec8(data: &[u8]) -> Option<&[u8]> {
    let mut r = Reader(data);
    let v = r.vec8()?;
    r.is_empty().then_some(v)
}

/// A whole extension that is one vector behind a two-byte length.
fn only_vec16(data: &[u8]) -> Option<&[u8]> {
    let mut r = Reader(data);
    let v = r.vec16()?;
    r.is_empty().then_some(v)
}

/// A list of protocol names, each behind a one-byte length, the list behind a two-byte one.
fn protocol_list(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut r = Reader(only_vec16(data)?);
    let mut names = Vec::new();
    while !r.is_empty() {
        names.push(r.vec8()?.to_vec());
    }
    Some(names)
}

fn lossy(names: Vec<Vec<u8>>) -> Vec<String> {
    names.iter().map(|n| String::from_utf8_lossy(n).into_owned()).collect()
}

impl ClientHello {
    fn ext(&self, id: u16) -> Option<&[u8]> {
        extension(&self.extensions, id)
    }

    /// The host name of server_name (0), if it is there and is UTF-8.
    pub fn sni(&self) -> Option<String> {
        let mut r = Reader(only_vec16(self.ext(0)?)?);
        while !r.is_empty() {
            let kind = r.u8()?;
            let name = r.vec16()?;
            if kind == 0 {
                return String::from_utf8(name.to_vec()).ok();
            }
        }
        None
    }

    /// The ALPN protocols as bytes, as JA4 needs them.
    pub(crate) fn alpn_bytes(&self) -> Vec<Vec<u8>> {
        self.ext(16).and_then(protocol_list).unwrap_or_default()
    }

    /// The protocols of ALPN (16), in the client's order. Bytes that are not UTF-8 are
    /// shown as U+FFFD; the extension's data has them as sent.
    pub fn alpn(&self) -> Vec<String> {
        lossy(self.alpn_bytes())
    }

    /// supported_versions (43), GREASE included.
    pub fn supported_versions(&self) -> Vec<u16> {
        self.ext(43).and_then(only_vec8).and_then(u16s).unwrap_or_default()
    }

    /// supported_groups (10), GREASE included.
    pub fn groups(&self) -> Vec<u16> {
        self.ext(10).and_then(only_vec16).and_then(u16s).unwrap_or_default()
    }

    /// signature_algorithms (13).
    pub fn signature_algorithms(&self) -> Vec<u16> {
        self.ext(13).and_then(only_vec16).and_then(u16s).unwrap_or_default()
    }

    /// The groups the client sent a key for in key_share (51), GREASE included.
    pub fn key_share_groups(&self) -> Vec<u16> {
        let read = |data: &[u8]| {
            let mut r = Reader(only_vec16(data)?);
            let mut groups = Vec::new();
            while !r.is_empty() {
                groups.push(r.u16()?);
                r.vec16()?;
            }
            Some(groups)
        };
        self.ext(51).and_then(read).unwrap_or_default()
    }

    /// ec_point_formats (11).
    pub fn ec_point_formats(&self) -> Vec<u8> {
        self.ext(11).and_then(only_vec8).map(<[u8]>::to_vec).unwrap_or_default()
    }

    /// The algorithms of compress_certificate (27).
    pub fn cert_compression(&self) -> Vec<u16> {
        self.ext(27).and_then(only_vec8).and_then(u16s).unwrap_or_default()
    }

    /// application_settings: which of its two numbers the client used (17513, or 17613
    /// that replaced it) and the protocols it names.
    pub fn alps(&self) -> Option<(u16, Vec<String>)> {
        let found = self.extensions.iter().find(|e| e.id == 17513 || e.id == 17613)?;
        Some((found.id, lossy(protocol_list(&found.data)?)))
    }

    /// psk_key_exchange_modes (45).
    pub fn psk_modes(&self) -> Vec<u8> {
        self.ext(45).and_then(only_vec8).map(<[u8]>::to_vec).unwrap_or_default()
    }

    /// record_size_limit (28).
    pub fn record_size_limit(&self) -> Option<u16> {
        match self.ext(28)? {
            &[hi, lo] => Some(u16::from_be_bytes([hi, lo])),
            _ => None,
        }
    }

    /// The signature algorithms of delegated_credential (34).
    pub fn delegated_credentials(&self) -> Vec<u16> {
        self.ext(34).and_then(only_vec16).and_then(u16s).unwrap_or_default()
    }

    /// JA3: the text and its MD5.
    pub fn ja3(&self) -> Fingerprint {
        crate::ja3::ja3(self)
    }

    /// The hello a connection record holds, made anew from the two things of it that are
    /// not derived: the handshake message (`raw`) and the version on the record it came in.
    /// `None` when the message is not a ClientHello.
    pub fn from_recorded(raw: &[u8], record_version: u16) -> Option<ClientHello> {
        let mut stream = Vec::with_capacity(raw.len() + 5 * (raw.len() / 16384 + 1));
        for piece in raw.chunks(16384) {
            stream.push(22);
            stream.extend(record_version.to_be_bytes());
            stream.extend((piece.len() as u16).to_be_bytes());
            stream.extend(piece);
        }
        match client_hello(&stream) {
            Hello::Complete(hello) if hello.raw == raw => Some(hello),
            _ => None,
        }
    }

    /// JA4 and its raw form, of a hello that came over TCP.
    pub fn ja4(&self) -> Ja4 {
        self.ja4_with(Transport::Tcp)
    }

    /// JA4 and its raw form, of a hello that came over `transport`.
    pub fn ja4_with(&self, transport: Transport) -> Ja4 {
        crate::ja4::ja4(self, transport)
    }

    /// The `client_hello` object of a connection record. Numbers are as sent, GREASE
    /// included; `raw` and `record_version` together are all [`ClientHello::from_recorded`]
    /// needs to make the hello anew; `key_shares` are the groups a key was sent for; an extension without a
    /// known name has `null` for it.
    pub fn to_json(&self) -> serde_json::Value {
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let extensions: Vec<serde_json::Value> = self
            .extensions
            .iter()
            .map(|e| serde_json::json!({"id": e.id, "name": names::extension_name(e.id), "data": b64(&e.data)}))
            .collect();
        let ja3 = self.ja3();
        let ja4 = self.ja4();
        serde_json::json!({
            "raw": b64(&self.raw),
            "legacy_version": self.legacy_version,
            "cipher_suites": self.cipher_suites,
            "extensions": extensions,
            "sni": self.sni(),
            "alpn": self.alpn(),
            "supported_versions": self.supported_versions(),
            "groups": self.groups(),
            "signature_algorithms": self.signature_algorithms(),
            "key_shares": self.key_share_groups(),
            "ja3": ja3.text,
            "ja3_hash": ja3.hash,
            "ja4": ja4.ja4,
            "ja4_r": ja4.ja4_r,
            "record_version": self.record_version,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Hello;
    use crate::testutil::*;

    fn complete(stream: &[u8]) -> ClientHello {
        match client_hello(stream) {
            Hello::Complete(h) => h,
            other => panic!("not complete: {other:?}"),
        }
    }

    fn invalid(stream: &[u8]) -> String {
        match client_hello(stream) {
            Hello::Invalid(why) => why,
            other => panic!("not invalid: {other:?}"),
        }
    }

    #[test]
    fn hand_built_hello_parses_to_exact_values() {
        let h = complete(SMALL_HELLO);
        assert_eq!(h.raw, &SMALL_HELLO[5..]);
        assert_eq!(h.record_version, 0x0301);
        assert_eq!(h.legacy_version, 0x0303);
        assert_eq!(h.random.to_vec(), (0u8..32).collect::<Vec<_>>());
        assert_eq!(h.session_id, (0xe0u8..=0xff).collect::<Vec<_>>());
        assert_eq!(h.cipher_suites, [0x0a0a, 0x1301, 0x1302, 0xc02f]);
        assert_eq!(h.compression_methods, [0]);
        let ids: Vec<u16> = h.extensions.iter().map(|e| e.id).collect();
        assert_eq!(ids, [0x0a0a, 0, 10, 11, 16, 13, 43, 51]);
        assert_eq!(h.extensions[0].data, b"");
        assert_eq!(h.extensions[3].data, [1, 0]);
        assert_eq!(h.extensions[5].data, [0, 4, 4, 3, 8, 4]);
        assert_eq!(h.sni().as_deref(), Some("example.com"));
        assert_eq!(h.alpn(), ["h2", "http/1.1"]);
        assert_eq!(h.supported_versions(), [0x2a2a, 0x0304]);
        assert_eq!(h.groups(), [0x1a1a, 29, 23]);
        assert_eq!(h.signature_algorithms(), [0x0403, 0x0804]);
        assert_eq!(h.key_share_groups(), [29]);
        assert_eq!(h.ec_point_formats(), [0]);
        assert_eq!(h.cert_compression(), [] as [u16; 0]);
        assert_eq!(h.alps(), None);
        assert_eq!(h.psk_modes(), [] as [u8; 0]);
        assert_eq!(h.record_size_limit(), None);
        assert_eq!(h.delegated_credentials(), [] as [u16; 0]);
    }

    #[test]
    fn a_hello_split_over_records_parses_identically() {
        let whole = complete(SMALL_HELLO);
        let msg = &SMALL_HELLO[5..];
        let two = records(msg, &[10]);
        let five = records(msg, &[1, 3, 50, 60]);
        assert_eq!(two.len(), SMALL_HELLO.len() + 5);
        assert_eq!(five.len(), SMALL_HELLO.len() + 20);
        assert_eq!(complete(&two), whole);
        assert_eq!(complete(&five), whole);
        // The split may fall inside the four bytes of the handshake header.
        assert_eq!(complete(&records(msg, &[2, 1])), whole);
    }

    #[test]
    fn every_prefix_is_incomplete() {
        for stream in [SMALL_HELLO.to_vec(), records(&SMALL_HELLO[5..], &[1, 3, 50, 60])] {
            for n in 0..stream.len() {
                assert_eq!(client_hello(&stream[..n]), Hello::Incomplete, "prefix of {n} bytes");
            }
            complete(&stream);
        }
    }

    #[test]
    fn bytes_after_the_hello_are_ignored() {
        let whole = complete(SMALL_HELLO);
        let mut stream = SMALL_HELLO.to_vec();
        stream.extend(b"\x17\x03\x03\x00\x02hi and anything else");
        assert_eq!(complete(&stream), whole);
    }

    #[test]
    fn what_is_not_tls_is_invalid() {
        invalid(b"GET / HTTP/1.1\r\n");
        invalid(b"G");
        invalid(b"\x16\x47");
        // An SSLv2 hello.
        invalid(b"\x80\x2e\x01\x00\x02");
        // An alert record.
        invalid(b"\x15\x03\x03\x00\x02\x02\x28");
        // A handshake record that carries a ServerHello.
        invalid(b"\x16\x03\x03\x00\x04\x02\x00\x00\x00");
        invalid(b"\x16\x03\x03\x00\x01\x02");
    }

    #[test]
    fn a_record_with_a_wrong_length_is_invalid() {
        // Empty handshake record.
        invalid(b"\x16\x03\x01\x00\x00");
        // Larger than a TLS plaintext record may be, around a hello that is otherwise fine.
        let msg = client_hello_msg(0x0303, &[0x1301], Some(&[(21, vec![0; 16_400])]));
        let mut big = vec![0x16, 0x03, 0x01];
        big.extend(be16(msg.len()));
        big.extend(&msg);
        assert!(invalid(&big).contains("16384"));
        assert!(invalid(&big[..40]).contains("16384"), "known from the header alone");
        complete(&records(&msg, &[]));
        // The record ends 20 bytes before the hello does, and what follows is no handshake
        // record.
        let mut short = SMALL_HELLO.to_vec();
        short[4] -= 20;
        invalid(&short);
        // The record says one byte more than the hello has: the hello is whole, and what
        // else the record holds is "bytes after the hello".
        let mut long = SMALL_HELLO.to_vec();
        long[4] += 1;
        assert_eq!(complete(&long), complete(SMALL_HELLO));
    }

    #[test]
    fn lengths_inside_the_hello_are_checked() {
        let at = |offset: usize, value: u8| {
            let mut s = SMALL_HELLO.to_vec();
            s[offset] = value;
            s
        };
        // 5 record + 4 handshake + 2 version + 32 random = 43: session id length.
        invalid(&at(43, 33));
        invalid(&at(43, 0xff));
        // 76, 77: cipher suites length. Odd, then beyond the message.
        invalid(&at(77, 7));
        invalid(&at(76, 0xff));
        // 86: compression methods length.
        invalid(&at(86, 0xf0));
        // 88, 89: extensions length, one short and one long.
        invalid(&at(89, 0x5c));
        invalid(&at(89, 0x5e));
        // 92, 93: the first extension's length runs past the block.
        invalid(&at(92, 0x7f));
        // Two bytes behind a well-formed extensions block.
        let mut body = client_hello_msg(0x0303, &[0x1301], Some(&[(0, ext_sni("a.test"))]))[4..].to_vec();
        complete(&records(&handshake(1, &body), &[]));
        body.extend([0, 0]);
        assert!(invalid(&records(&handshake(1, &body), &[])).contains("after the extensions"));
        // A message too short to hold a version and a random.
        invalid(&records(&handshake(1, &[3, 3, 0, 0]), &[]));
        invalid(&records(&handshake(1, &[]), &[]));
    }

    #[test]
    fn a_hello_without_extensions_parses() {
        let h = complete(&records(&client_hello_msg(0x0301, &[4, 5, 10], None), &[]));
        assert_eq!(h.legacy_version, 0x0301);
        assert_eq!(h.cipher_suites, [4, 5, 10]);
        assert!(h.extensions.is_empty());
        assert_eq!(h.sni(), None);
        assert!(h.alpn().is_empty());
    }

    #[test]
    fn a_post_quantum_key_share_parses() {
        let exts = [
            (0, ext_sni("pq.test")),
            (10, ext_list16(&[4588, 29, 23])),
            (51, ext_key_shares(&[(4588, 1216), (29, 32)])),
        ];
        let msg = client_hello_msg(0x0303, &[0x1301], Some(&exts));
        let h = complete(&records(&msg, &[]));
        assert_eq!(h.key_share_groups(), [4588, 29]);
        assert_eq!(h.extensions[2].data.len(), 2 + 4 + 1216 + 4 + 32);
        assert_eq!(h.groups(), [4588, 29, 23]);
    }

    #[test]
    fn a_hello_over_sixteen_kilobytes_spans_records() {
        let exts = [(0, ext_sni("big.test")), (21, vec![0; 20_000]), (16, ext_alpn(&[b"h2"]))];
        let msg = client_hello_msg(0x0303, &[0x1301], Some(&exts));
        let stream = records(&msg, &[]);
        assert_eq!(stream.len(), msg.len() + 10, "two records");
        let h = complete(&stream);
        assert_eq!(h.raw, msg);
        assert_eq!(h.extensions[1].data.len(), 20_000);
        assert_eq!(h.alpn(), ["h2"]);
        for n in [0, 5, 6, 16_389, 16_390, 16_394, stream.len() - 1] {
            assert_eq!(client_hello(&stream[..n]), Hello::Incomplete, "prefix of {n} bytes");
        }
    }

    #[test]
    fn the_less_common_extensions_are_read() {
        let mut alps = be16(3).to_vec();
        alps.extend(b"\x02h2");
        let exts = [
            (11, vec![2, 0, 1]),
            (27, ext_list8(&[2, 1])),
            (28, vec![0x40, 0x01]),
            (34, ext_list16(&[0x0403, 0x0503])),
            (45, vec![1, 1]),
            (17613, alps.clone()),
        ];
        let h = complete(&records(&client_hello_msg(0x0303, &[0x1301], Some(&exts)), &[]));
        assert_eq!(h.ec_point_formats(), [0, 1]);
        assert_eq!(h.cert_compression(), [2, 1]);
        assert_eq!(h.record_size_limit(), Some(0x4001));
        assert_eq!(h.delegated_credentials(), [0x0403, 0x0503]);
        assert_eq!(h.psk_modes(), [1]);
        assert_eq!(h.alps(), Some((17613, vec!["h2".to_string()])));
        let old = [(17513, alps)];
        let h = complete(&records(&client_hello_msg(0x0303, &[0x1301], Some(&old)), &[]));
        assert_eq!(h.alps(), Some((17513, vec!["h2".to_string()])));
    }

    #[test]
    fn an_extension_whose_content_is_malformed_reads_as_absent() {
        let exts = [
            (0, vec![0, 9, 0, 0, 200, b'x']),
            (10, vec![0, 5, 0, 29]),
            (13, vec![0]),
            (16, vec![0, 3, 9, b'h', b'2']),
            (28, vec![1]),
            (43, vec![7, 3, 4]),
            (51, vec![0, 6, 0, 29, 0, 99, 1, 2]),
        ];
        let h = complete(&records(&client_hello_msg(0x0303, &[0x1301], Some(&exts)), &[]));
        assert_eq!(h.extensions.len(), 7, "the hello itself is well formed");
        assert_eq!(h.sni(), None);
        assert!(h.groups().is_empty());
        assert!(h.signature_algorithms().is_empty());
        assert!(h.alpn().is_empty());
        assert_eq!(h.record_size_limit(), None);
        assert!(h.supported_versions().is_empty());
        assert!(h.key_share_groups().is_empty());
        // Fingerprints still come out of it.
        assert!(h.ja3().text.starts_with("771,4865,0-10-13-16-28-43-51,,"));
        assert!(h.ja4().ja4.starts_with("t12d010700_"));
    }

    #[test]
    fn json_is_the_client_hello_object_of_the_connection_record() {
        use base64::Engine as _;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let h = complete(SMALL_HELLO);
        let j = h.to_json();
        let keys: Vec<&str> = j.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "raw", "legacy_version", "cipher_suites", "extensions", "sni", "alpn",
                "supported_versions", "groups", "signature_algorithms", "key_shares", "ja3",
                "ja3_hash", "ja4", "ja4_r", "record_version"
            ]
        );
        // With `raw`, all the hello is made anew from.
        assert_eq!(j["record_version"], 769);
        assert_eq!(ClientHello::from_recorded(&h.raw, 769), Some(h.clone()));
        assert_eq!(ClientHello::from_recorded(&h.raw[..h.raw.len() - 1], 769), None);
        assert_eq!(ClientHello::from_recorded(&[2, 0, 0, 0], 769), None);
        assert_eq!(j["raw"], b64(&SMALL_HELLO[5..]));
        assert_eq!(j["legacy_version"], 771);
        assert_eq!(j["cipher_suites"], serde_json::json!([2570, 4865, 4866, 49199]));
        assert_eq!(j["extensions"][0], serde_json::json!({"id": 2570, "name": "GREASE", "data": ""}));
        assert_eq!(
            j["extensions"][3],
            serde_json::json!({"id": 11, "name": "ec_point_formats", "data": b64(&[1, 0])})
        );
        assert_eq!(j["extensions"][1]["name"], "server_name");
        assert_eq!(j["sni"], "example.com");
        assert_eq!(j["alpn"], serde_json::json!(["h2", "http/1.1"]));
        assert_eq!(j["supported_versions"], serde_json::json!([10794, 772]));
        assert_eq!(j["groups"], serde_json::json!([6682, 29, 23]));
        assert_eq!(j["signature_algorithms"], serde_json::json!([1027, 2052]));
        assert_eq!(j["key_shares"], serde_json::json!([29]));
        assert_eq!(j["ja3"], h.ja3().text);
        assert_eq!(j["ja3_hash"], h.ja3().hash);
        assert_eq!(j["ja4"], h.ja4().ja4);
        assert_eq!(j["ja4_r"], h.ja4().ja4_r);
        // No SNI is null, an extension nobody named has a null name.
        let exts = [(0xfde8, vec![1, 2, 3])];
        let h = complete(&records(&client_hello_msg(0x0303, &[0x1301], Some(&exts)), &[]));
        let j = h.to_json();
        assert!(j["sni"].is_null());
        assert!(j["extensions"][0]["name"].is_null());
    }

    /// Everything that reads a hello, called for its side effect of not panicking.
    fn exercise(stream: &[u8]) {
        if let Hello::Complete(h) = client_hello(stream) {
            let _ = (h.sni(), h.alpn(), h.supported_versions(), h.groups());
            let _ = (h.signature_algorithms(), h.key_share_groups(), h.ec_point_formats());
            let _ = (h.cert_compression(), h.alps(), h.psk_modes(), h.record_size_limit());
            let _ = (h.delegated_credentials(), h.ja3(), h.ja4(), h.to_json());
        }
        let _ = crate::server_hello(stream);
    }

    #[test]
    fn no_prefix_and_no_corruption_panics() {
        let rich = {
            let mut alps = be16(3).to_vec();
            alps.extend(b"\x02h2");
            let exts = [
                (0x3a3a, vec![]),
                (0, ext_sni("fuzz.test")),
                (10, ext_list16(&[0x4a4a, 4588, 29])),
                (11, vec![1, 0]),
                (13, ext_list16(&[0x0403, 0x0804])),
                (16, ext_alpn(&[b"h2", b"http/1.1"])),
                (27, ext_list8(&[2])),
                (28, vec![0x40, 0x01]),
                (34, ext_list16(&[0x0403])),
                (43, ext_list8(&[0x5a5a, 0x0304, 0x0303])),
                (45, vec![1, 1]),
                (51, ext_key_shares(&[(0x4a4a, 1), (29, 32)])),
                (17613, alps),
            ];
            records(&client_hello_msg(0x0303, &[0x1a1a, 0x1301, 0xc02f], Some(&exts)), &[40, 7])
        };
        for valid in [SMALL_HELLO.to_vec(), rich] {
            for n in 0..=valid.len() {
                exercise(&valid[..n]);
            }
            // A fixed linear congruential sequence: the same 2,000 corruptions every run.
            let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
            let mut next = || {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                (state >> 33) as usize
            };
            for _ in 0..2000 {
                let mut s = valid.clone();
                let at = next() % s.len();
                s[at] ^= (next() % 255 + 1) as u8;
                exercise(&s);
                // And the same corruption with the stream cut somewhere.
                let cut = next() % (s.len() + 1);
                exercise(&s[..cut]);
            }
            // Every single byte set to the values that make the largest lengths.
            for at in 0..valid.len() {
                for v in [0x00, 0x7f, 0x80, 0xff] {
                    let mut s = valid.clone();
                    s[at] = v;
                    exercise(&s);
                }
            }
        }
    }
}
