//! JA4, the TLS client fingerprint of FoxIO's specification (technical_details/JA4.md):
//! `a_b_c` with
//!
//! - `a`: the transport (`t` for TLS over TCP, `q` for QUIC), the version, `d` with an SNI
//!   extension and `i` without, the number of cipher suites and of extensions (two digits,
//!   at most 99, GREASE not counted, SNI and ALPN counted), the first and last character
//!   of the first ALPN protocol;
//! - `b`: the cipher suites as four hex digits, sorted, joined with `,`, SHA-256, the
//!   first twelve hex digits;
//! - `c`: the same of the extensions without SNI (0000) and ALPN (0010), followed by `_`
//!   and the signature algorithms in the client's order.
//!
//! `ja4_r` is the same with the lists in place of their hashes.

use sha2::{Digest, Sha256};

use crate::record::hex;
use crate::{ClientHello, is_grease};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ja4 {
    pub ja4: String,
    pub ja4_r: String,
}

/// What carried the hello: the first character of JA4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// TLS over TCP: `t`.
    Tcp,
    /// The CRYPTO frames of QUIC Initial packets: `q`.
    Quic,
}

const NOTHING: &str = "000000000000";

fn version(hello: &ClientHello) -> &'static str {
    let highest = hello.supported_versions().into_iter().filter(|v| !is_grease(*v)).max();
    match highest.unwrap_or(hello.legacy_version) {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    }
}

/// First and last character of the first ALPN protocol; of its hex form when either is
/// not an ASCII letter or digit; `00` without one.
fn alpn(hello: &ClientHello) -> String {
    let protocols = hello.alpn_bytes();
    let Some(first) = protocols.first() else { return "00".into() };
    let (Some(&a), Some(&z)) = (first.first(), first.last()) else { return "00".into() };
    if a.is_ascii_alphanumeric() && z.is_ascii_alphanumeric() {
        return format!("{}{}", char::from(a), char::from(z));
    }
    let hex = hex(first);
    let (a, z) = (hex.chars().next(), hex.chars().last());
    a.into_iter().chain(z).collect()
}

fn hex_list(values: &[u16]) -> String {
    values.iter().map(|v| format!("{v:04x}")).collect::<Vec<_>>().join(",")
}

fn hash12(list: &str) -> String {
    let mut digest = hex(&Sha256::digest(list.as_bytes()));
    digest.truncate(12);
    digest
}

pub(crate) fn ja4(hello: &ClientHello, transport: Transport) -> Ja4 {
    let mut ciphers: Vec<u16> = hello.cipher_suites.iter().copied().filter(|c| !is_grease(*c)).collect();
    let all_extensions: Vec<u16> =
        hello.extensions.iter().map(|e| e.id).filter(|id| !is_grease(*id)).collect();
    let a = format!(
        "{}{}{}{:02}{:02}{}",
        match transport {
            Transport::Tcp => 't',
            Transport::Quic => 'q',
        },
        version(hello),
        if all_extensions.contains(&0) { 'd' } else { 'i' },
        ciphers.len().min(99),
        all_extensions.len().min(99),
        alpn(hello),
    );

    ciphers.sort_unstable();
    let ciphers = hex_list(&ciphers);
    let b = if ciphers.is_empty() { NOTHING.to_string() } else { hash12(&ciphers) };

    let mut extensions: Vec<u16> = all_extensions.into_iter().filter(|id| *id != 0 && *id != 16).collect();
    extensions.sort_unstable();
    let signature_algorithms: Vec<u16> =
        hello.signature_algorithms().into_iter().filter(|s| !is_grease(*s)).collect();
    let mut list = hex_list(&extensions);
    let nothing = list.is_empty();
    if !signature_algorithms.is_empty() {
        list.push('_');
        list.push_str(&hex_list(&signature_algorithms));
    }
    let c = if nothing { NOTHING.to_string() } else { hash12(&list) };

    Ja4 { ja4: format!("{a}_{b}_{c}"), ja4_r: format!("{a}_{ciphers}_{list}") }
}

#[cfg(test)]
mod tests {
    use crate::Hello;
    use crate::client_hello;
    use crate::testutil::*;

    fn hello(legacy: u16, ciphers: &[u16], exts: Option<&[(u16, Vec<u8>)]>) -> crate::ClientHello {
        match client_hello(&records(&client_hello_msg(legacy, ciphers, exts), &[])) {
            Hello::Complete(h) => h,
            other => panic!("not complete: {other:?}"),
        }
    }

    /// The worked example of FoxIO's JA4 specification (technical_details/JA4.md), with
    /// GREASE added in every list as Chrome sends it.
    const CIPHERS: [u16; 16] = [
        0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
        0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ];
    const SIGALGS: [u16; 8] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];

    fn spec_extensions() -> Vec<(u16, Vec<u8>)> {
        vec![
            (0x6a6a, vec![]),
            (0x001b, ext_list8(&[2])),
            (0x0000, ext_sni("example.com")),
            (0x0033, ext_key_shares(&[(0x8a8a, 1), (29, 32)])),
            (0x0010, ext_alpn(&[b"h2", b"http/1.1"])),
            (0x4469, vec![0, 3, 2, b'h', b'2']),
            (0x0017, vec![]),
            (0x002d, vec![1, 1]),
            (0x000d, ext_list16(&SIGALGS)),
            (0x0005, vec![1, 0, 0, 0, 0]),
            (0x0023, vec![]),
            (0x0012, vec![]),
            (0x002b, ext_list8(&[0x9a9a, 0x0304, 0x0303])),
            (0xff01, vec![0]),
            (0x000b, vec![1, 0]),
            (0x000a, ext_list16(&[0x8a8a, 29, 23, 24])),
            (0x0015, vec![0; 30]),
            (0xbaba, vec![0]),
        ]
    }

    const SORTED_CIPHERS: &str =
        "002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9";
    const SORTED_EXTENSIONS: &str =
        "0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01";
    const SIGALGS_IN_ORDER: &str = "0403,0804,0401,0503,0805,0501,0806,0601";

    #[test]
    fn the_specifications_example() {
        let fp = hello(0x0303, &CIPHERS, Some(&spec_extensions())).ja4();
        assert_eq!(fp.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1");
        assert_eq!(
            fp.ja4_r,
            format!("t13d1516h2_{SORTED_CIPHERS}_{SORTED_EXTENSIONS}_{SIGALGS_IN_ORDER}")
        );
    }

    #[test]
    fn order_of_ciphers_and_extensions_does_not_matter_but_that_of_signature_algorithms_does() {
        let reference = hello(0x0303, &CIPHERS, Some(&spec_extensions())).ja4();
        let mut ciphers = CIPHERS;
        ciphers.reverse();
        let mut exts = spec_extensions();
        exts.reverse();
        assert_eq!(hello(0x0303, &ciphers, Some(&exts)).ja4(), reference);

        let mut sigalgs = SIGALGS;
        sigalgs.swap(0, 1);
        let mut exts = spec_extensions();
        exts[8].1 = ext_list16(&sigalgs);
        let swapped = hello(0x0303, &CIPHERS, Some(&exts)).ja4();
        assert!(swapped.ja4.starts_with("t13d1516h2_8daaf6152771_"));
        assert_ne!(swapped.ja4, reference.ja4);
        assert!(swapped.ja4_r.ends_with("_0804,0403,0401,0503,0805,0501,0806,0601"));
    }

    #[test]
    fn the_small_hello() {
        let Hello::Complete(h) = client_hello(SMALL_HELLO) else { panic!() };
        let fp = h.ja4();
        // sha256("1301,1302,c02f") and sha256("000a,000b,000d,002b,0033_0403,0804").
        assert_eq!(fp.ja4, "t13d0307h2_40b44b994229_078775ef5e04");
        assert_eq!(fp.ja4_r, "t13d0307h2_1301,1302,c02f_000a,000b,000d,002b,0033_0403,0804");
    }

    #[test]
    fn no_sni_is_i_and_no_alpn_is_00() {
        let mut exts = spec_extensions();
        exts.retain(|(id, _)| *id != 0 && *id != 16);
        let fp = hello(0x0303, &CIPHERS, Some(&exts)).ja4();
        // The hashed extension list never held SNI and ALPN: only the first part changes.
        assert_eq!(fp.ja4, "t13i151400_8daaf6152771_e5627efa2ab1");
    }

    #[test]
    fn the_version_is_the_highest_supported_version_or_the_legacy_one() {
        let v = |legacy: u16, versions: Option<&[u16]>| {
            let exts: Vec<(u16, Vec<u8>)> =
                versions.map(|v| vec![(43, ext_list8(v))]).unwrap_or_default();
            hello(legacy, &[0x1301], Some(&exts)).ja4().ja4[..3].to_string()
        };
        assert_eq!(v(0x0303, Some(&[0x0303, 0x0304, 0xfafa])), "t13");
        assert_eq!(v(0x0303, Some(&[0x0302, 0x0303])), "t12");
        assert_eq!(v(0x0303, None), "t12");
        assert_eq!(v(0x0302, None), "t11");
        assert_eq!(v(0x0301, None), "t10");
        assert_eq!(v(0x0300, None), "ts3");
        assert_eq!(v(0x0305, None), "t00");
        // Only GREASE in supported_versions: nothing to take from it.
        assert_eq!(v(0x0303, Some(&[0x0a0a])), "t12");
    }

    #[test]
    fn alpn_characters() {
        let a = |protos: &[&[u8]]| {
            let exts = [(16, ext_alpn(protos))];
            let fp = hello(0x0303, &[0x1301], Some(&exts)).ja4().ja4;
            fp[8..10].to_string()
        };
        assert_eq!(a(&[b"h2", b"http/1.1"]), "h2");
        assert_eq!(a(&[b"http/1.1", b"h2"]), "h1");
        assert_eq!(a(&[b"h"]), "hh");
        assert_eq!(a(&[]), "00");
        assert_eq!(a(&[b"", b"h2"]), "00");
        // The specification's examples for values that are not alphanumeric: the first and
        // last character of the value's hex form.
        assert_eq!(a(&[&[0xab]]), "ab");
        assert_eq!(a(&[&[0x20]]), "20");
        assert_eq!(a(&[&[0xab, 0xcd]]), "ad");
        assert_eq!(a(&[&[0x30, 0xab]]), "3b");
        assert_eq!(a(&[&[0xab, 0x30]]), "a0");
        assert_eq!(a(&[b"h-"]), "6d");
    }

    #[test]
    fn counts_stop_at_99_and_leave_grease_out() {
        let ciphers: Vec<u16> = (1..=120).chain([0x0a0a, 0xfafa]).collect();
        let exts: Vec<(u16, Vec<u8>)> =
            (100..205).map(|id| (id, vec![])).chain([(0x1a1a, vec![])]).collect();
        let fp = hello(0x0303, &ciphers, Some(&exts)).ja4();
        assert!(fp.ja4.starts_with("t12i999900_"), "{}", fp.ja4);
        let exts: Vec<(u16, Vec<u8>)> = (100..199).map(|id| (id, vec![])).collect();
        let fp = hello(0x0303, &ciphers[..98], Some(&exts)).ja4();
        assert!(fp.ja4.starts_with("t12i989900_"), "{}", fp.ja4);
    }

    #[test]
    fn nothing_to_hash_is_twelve_zeros() {
        let fp = hello(0x0303, &[], None).ja4();
        assert_eq!(fp.ja4, "t12i000000_000000000000_000000000000");
        // GREASE alone is nothing, and SNI and ALPN alone leave the hashed list empty.
        let exts = [(0, ext_sni("a.test")), (16, ext_alpn(&[b"h2"])), (0x0a0a, vec![])];
        let fp = hello(0x0303, &[0x0a0a], Some(&exts)).ja4();
        assert_eq!(fp.ja4, "t12d0002h2_000000000000_000000000000");
    }

    #[test]
    fn without_signature_algorithms_the_extension_list_ends_without_an_underscore() {
        let exts = [(10, ext_list16(&[29])), (5, vec![1, 0, 0, 0, 0])];
        let fp = hello(0x0303, &[0x1301], Some(&exts)).ja4();
        // sha256("0005,000a")
        assert!(fp.ja4.ends_with("_ecbe99380d04"), "{}", fp.ja4);
        assert_eq!(fp.ja4_r, "t12i010200_1301_0005,000a");
        // GREASE among the signature algorithms is not one.
        let exts = [(13, ext_list16(&[0x0a0a, 0x0403]))];
        let fp = hello(0x0303, &[0x1301], Some(&exts)).ja4();
        assert_eq!(fp.ja4_r, "t12i010100_1301_000d_0403");
    }
}
