//! The TLS record layer as far as a hello needs it, and the bounds-checked reader every
//! parser here uses.

/// What a byte stream holds where a hello is expected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hello<T> {
    Complete(T),
    /// A hello so far, but not all of it: read more and ask again.
    Incomplete,
    /// Not a hello and no further bytes can make it one. The text says why.
    Invalid(String),
}

/// The largest fragment a plaintext TLS record may carry (RFC 8446, 5.1).
const MAX_FRAGMENT: usize = 1 << 14;
const HANDSHAKE: u8 = 22;

/// Puts together the first handshake message of `stream` from its records and returns the
/// first record's version and the message, its four header bytes included. The message
/// must be of type `kind`. It is complete as soon as its last byte is there, whether or
/// not the record around it is; whatever follows is not looked at.
pub(crate) fn handshake_message(stream: &[u8], kind: u8) -> Hello<(u16, Vec<u8>)> {
    let mut message: Vec<u8> = Vec::new();
    let mut record_version = None;
    let mut rest = stream;
    loop {
        // Judge each header byte as soon as it is there: what is not TLS is known to be
        // not TLS from its first byte, without waiting for five.
        let Some(&content_type) = rest.first() else { return Hello::Incomplete };
        if content_type != HANDSHAKE {
            return Hello::Invalid(format!(
                "record type {content_type} where a handshake record (22) was expected"
            ));
        }
        let Some(&major) = rest.get(1) else { return Hello::Incomplete };
        if major != 3 {
            return Hello::Invalid(format!("record version starts with {major}, not 3"));
        }
        let (Some(header), Some(after)) = (rest.get(..5), rest.get(5..)) else {
            return Hello::Incomplete;
        };
        let version = u16::from_be_bytes([header[1], header[2]]);
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if length == 0 {
            return Hello::Invalid("empty handshake record".into());
        }
        if length > MAX_FRAGMENT {
            return Hello::Invalid(format!("record of {length} bytes, more than 16384"));
        }
        let record_version = *record_version.get_or_insert(version);
        let there = length.min(after.len());
        let (fragment, next) = after.split_at(there);
        message.extend_from_slice(fragment);

        if let Some(&got) = message.first()
            && got != kind
        {
            return Hello::Invalid(format!("handshake message of type {got}, not {kind}"));
        }
        if let Some(head) = message.get(..4) {
            let total = 4 + (usize::from(head[1]) << 16 | usize::from(head[2]) << 8 | usize::from(head[3]));
            if message.len() >= total {
                message.truncate(total);
                return Hello::Complete((record_version, message));
            }
        }
        // A record cut short leaves nothing behind it: the next round finds the stream at
        // its end and says so.
        rest = next;
    }
}

/// Reads forward through a slice; every read that would pass its end is `None`.
pub(crate) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    /// A vector behind a one-byte length.
    pub fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(usize::from(n))
    }

    /// A vector behind a two-byte length.
    pub fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }
}

/// Big-endian u16 values filling `bytes` exactly.
pub(crate) fn u16s(bytes: &[u8]) -> Option<Vec<u16>> {
    if bytes.len() % 2 != 0 {
        return None;
    }
    Some(bytes.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_never_reads_past_the_end() {
        let mut r = Reader(&[1, 2, 3]);
        assert_eq!(r.u16(), Some(0x0102));
        assert_eq!(r.u16(), None);
        assert_eq!(r.take(2), None);
        assert_eq!(r.vec8(), None, "a length of 3 with nothing behind it");
        assert_eq!(Reader(&[0, 1]).vec16(), None);
        assert_eq!(Reader(&[0, 1, 9]).vec16(), Some(&[9][..]));
        assert_eq!(Reader(&[]).u8(), None);
    }

    #[test]
    fn u16s_wants_an_even_length() {
        assert_eq!(u16s(&[0, 1, 2, 3]), Some(vec![1, 0x0203]));
        assert_eq!(u16s(&[0, 1, 2]), None);
        assert_eq!(u16s(&[]), Some(vec![]));
    }

    #[test]
    fn hex_is_lowercase_two_digits_a_byte() {
        assert_eq!(hex(&[0x00, 0x0a, 0xff]), "000aff");
    }
}
