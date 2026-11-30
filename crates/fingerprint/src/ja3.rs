//! JA3 as Salesforce defined it: `version,ciphers,extensions,groups,point formats`, each
//! list decimal and joined with `-`, in wire order, GREASE left out; and the MD5 of that.

use md5::{Digest, Md5};

use crate::record::hex;
use crate::{ClientHello, is_grease};

/// A fingerprint that is a text and the hash of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    pub text: String,
    /// Lowercase hex.
    pub hash: String,
}

fn joined(values: impl Iterator<Item = u16>) -> String {
    values.filter(|v| !is_grease(*v)).map(|v| v.to_string()).collect::<Vec<_>>().join("-")
}

pub(crate) fn ja3(hello: &ClientHello) -> Fingerprint {
    let formats: Vec<String> = hello.ec_point_formats().iter().map(u8::to_string).collect();
    let text = format!(
        "{},{},{},{},{}",
        hello.legacy_version,
        joined(hello.cipher_suites.iter().copied()),
        joined(hello.extensions.iter().map(|e| e.id)),
        joined(hello.groups().into_iter()),
        formats.join("-"),
    );
    let hash = hex(&Md5::digest(text.as_bytes()));
    Fingerprint { text, hash }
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

    #[test]
    fn the_published_examples_hash_to_their_published_md5() {
        // Both from the JA3 README (salesforce/ja3).
        let exts = [(0, ext_sni("ja3.test")), (10, ext_list16(&[23, 24, 25])), (11, vec![1, 0])];
        let ciphers = [47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4];
        let fp = hello(769, &ciphers, Some(&exts)).ja3();
        assert_eq!(fp.text, "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0");
        assert_eq!(fp.hash, "ada70206e40642a3e4461f35503241d5");
        // No extensions at all: the fields stay, empty.
        let fp = hello(769, &[4, 5, 10, 9, 100, 98, 3, 6, 19, 18, 99], None).ja3();
        assert_eq!(fp.text, "769,4-5-10-9-100-98-3-6-19-18-99,,,");
        assert_eq!(fp.hash, "de350869b8c85de67a350c8d186f11e6");
    }

    #[test]
    fn grease_is_left_out_of_every_list_and_order_is_the_wire_order() {
        let Hello::Complete(h) = client_hello(SMALL_HELLO) else { panic!() };
        let fp = h.ja3();
        assert_eq!(fp.text, "771,4865-4866-49199,0-10-11-16-13-43-51,29-23,0");
        assert_eq!(fp.hash, "3442bcf0a147219d77955c97d237c986");
    }

    #[test]
    fn the_version_is_the_legacy_version_whatever_supported_versions_says() {
        let exts = [(43, ext_list8(&[0x0304])), (10, ext_list16(&[0xfafa])), (0xfafa, vec![0])];
        let fp = hello(0x0303, &[0xdada, 0x1301], Some(&exts)).ja3();
        assert_eq!(fp.text, "771,4865,43-10,,");
    }
}
