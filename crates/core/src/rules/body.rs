//! Bodies that are to be changed: taking one into memory, undoing its content coding, and
//! giving the message it belongs to a framing that is true of the new body.
//!
//! A body passes the proxy as a stream and is never held — except when a body step of a
//! rewrite rule that matches, or a breakpoint, wants it. Then it is read into memory up to
//! [`EDIT_CAP`] ([`buffer_for_edit`]). A body that is larger is not changed: what was read
//! of it is handed back with the rest of the stream, to go on in order, and the record
//! says that the rule did not apply.
//!
//! A body under a content coding (`gzip`, `deflate`, `br`, `zstd`) is changed decoded
//! ([`decode`]) and sent on as it then is, without the coding: it is not compressed again,
//! and its `content-encoding` line goes ([`reframe`]). A body that does not decode, or is
//! under a coding the proxy cannot undo, is left alone.
//!
//! After a change the message is framed by the new body's length: `content-length` says
//! it, `transfer-encoding` is gone. (HTTP/2 frames a body itself; there the line is only
//! corrected, and the callers leave it out where there was none.)

use std::io;

use bytes::Bytes;
use futures_util::{Stream, StreamExt};

use crate::http1::Header;

/// The largest body a rewrite rule or a breakpoint takes into memory, and the largest a
/// decoded body may be to be changed.
pub const EDIT_CAP: usize = 4 << 20;

/// A body that was asked for whole.
pub enum Buffered<S> {
    /// All of it.
    Whole(Vec<u8>),
    /// It is larger than the cap: what was read of it, and the stream the rest comes from.
    /// Nothing is lost: `head` and then `rest` are the body, in order.
    TooLarge { head: Vec<u8>, rest: S },
    /// It broke off: what had come until then, and why.
    Broken { head: Vec<u8>, error: io::Error },
}

/// Reads `body` into memory when it is at most `cap` bytes long.
pub async fn buffer_for_edit<S>(mut body: S, cap: usize) -> Buffered<S>
where
    S: Stream<Item = io::Result<Bytes>> + Unpin,
{
    let mut head = Vec::new();
    loop {
        match body.next().await {
            Some(Ok(piece)) => {
                head.extend_from_slice(&piece);
                if head.len() > cap {
                    return Buffered::TooLarge { head, rest: body };
                }
            }
            Some(Err(error)) => return Buffered::Broken { head, error },
            None => return Buffered::Whole(head),
        }
    }
}

/// What a head says its body is coded with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Coding {
    /// Nothing (or `identity`): the body is as it is.
    Identity,
    /// One coding the proxy can undo, by its canonical name: `gzip`, `deflate`, `br`, `zstd`.
    Known(&'static str),
    /// Something else, or several: the value of the line.
    Unknown(String),
}

/// The content coding `headers` name.
pub fn coding(headers: &[Header]) -> Coding {
    let lines: Vec<String> = headers.iter().filter(|h| h.name.eq_ignore_ascii_case("content-encoding")).map(|h| String::from_utf8_lossy(&h.value).trim().to_string()).collect();
    let said = lines.join(", ");
    let codings: Vec<&str> = said.split(',').map(str::trim).filter(|c| !c.is_empty() && !c.eq_ignore_ascii_case("identity")).collect();
    match codings.as_slice() {
        [] => Coding::Identity,
        [one] => match crate::render::decode_body(Some(one.as_bytes()), &[], 0) {
            Some((name, _)) => Coding::Known(name),
            None => Coding::Unknown(said),
        },
        _ => Coding::Unknown(said),
    }
}

/// `body` with the content coding `headers` name undone: the body itself when they name
/// none. `None` when it does not decode, when it decodes to more than [`EDIT_CAP`], or
/// when the coding is not one the proxy can undo.
pub fn decode(headers: &[Header], body: &[u8]) -> Option<Vec<u8>> {
    match coding(headers) {
        Coding::Identity => Some(body.to_vec()),
        Coding::Unknown(_) => None,
        Coding::Known(name) => {
            // One byte past the cap tells a body that fits from one that does not.
            let (_, decoded) = crate::render::decode_body(Some(name.as_bytes()), body, EDIT_CAP + 1)?;
            decoded.filter(|decoded| decoded.len() <= EDIT_CAP)
        }
    }
}

/// Gives a head the framing of a body of `body_len` bytes that was changed: its
/// `content-length` says that length (the line that is there is changed where it stands;
/// without one, a line is added at the end), `transfer-encoding` goes, and when the body
/// was changed decoded (`was_encoded`), `content-encoding` goes too.
pub fn reframe(headers: &mut Vec<Header>, body_len: usize, was_encoded: bool) {
    headers.retain(|h| !h.name.eq_ignore_ascii_case("transfer-encoding") && !(was_encoded && h.name.eq_ignore_ascii_case("content-encoding")));
    // A head spelled in capitals gets a line in its style.
    let capitals = headers.iter().any(|h| !h.name.starts_with(':') && h.name.bytes().any(|b| b.is_ascii_uppercase()));
    super::set_header(headers, if capitals { "Content-Length" } else { "content-length" }, body_len.to_string().as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn pieces(of: &[&[u8]]) -> impl Stream<Item = io::Result<Bytes>> + Unpin {
        futures_util::stream::iter(of.iter().map(|piece| Ok(Bytes::copy_from_slice(piece))).collect::<Vec<_>>())
    }

    async fn rest_of(mut stream: impl Stream<Item = io::Result<Bytes>> + Unpin) -> Vec<u8> {
        let mut all = Vec::new();
        while let Some(piece) = stream.next().await {
            all.extend_from_slice(&piece.unwrap());
        }
        all
    }

    fn headers(pairs: &[(&str, &str)]) -> Vec<Header> {
        pairs.iter().map(|(n, v)| Header::new(n, v.as_bytes())).collect()
    }

    #[tokio::test]
    async fn a_body_is_buffered_whole_up_to_the_cap_and_handed_back_in_order_beyond_it() {
        assert!(matches!(buffer_for_edit(pieces(&[]), 8).await, Buffered::Whole(body) if body.is_empty()));
        assert!(matches!(buffer_for_edit(pieces(&[b"abc", b"", b"de"]), 8).await, Buffered::Whole(body) if body == b"abcde"));
        // Exactly the cap is still whole.
        assert!(matches!(buffer_for_edit(pieces(&[b"abcd", b"efgh"]), 8).await, Buffered::Whole(body) if body == b"abcdefgh"));
        // One byte more is not: nothing is lost, nothing comes twice, the order stays.
        let Buffered::TooLarge { head, rest } = buffer_for_edit(pieces(&[b"abcd", b"efghi", b"jk", b"l"]), 8).await else { panic!("a body over the cap was buffered") };
        assert_eq!(head, b"abcdefghi");
        assert_eq!(rest_of(rest).await, b"jkl");
        // A body that breaks off: what had come, and the error.
        let broken = futures_util::stream::iter(vec![Ok(Bytes::from_static(b"abc")), Err(io::Error::other("reset")), Ok(Bytes::from_static(b"never"))]);
        let Buffered::Broken { head, error } = buffer_for_edit(broken, 8).await else { panic!("a broken body passed for a whole one") };
        assert_eq!((head.as_slice(), error.to_string().as_str()), (&b"abc"[..], "reset"));
    }

    fn gzip(text: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(text).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn a_coded_body_is_decoded_or_left_alone() {
        let text = b"hello hello hello hello";
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        zlib.write_all(text).unwrap();
        let zlib = zlib.finish().unwrap();
        let mut br = Vec::new();
        brotli::CompressorWriter::new(&mut br, 4096, 5, 20).write_all(text).unwrap();
        let zstd = zstd::stream::encode_all(&text[..], 3).unwrap();
        for (name, canonical, coded) in [("gzip", "gzip", gzip(text)), ("GZIP ", "gzip", gzip(text)), ("x-gzip", "gzip", gzip(text)), ("deflate", "deflate", zlib), ("br", "br", br), ("zstd", "zstd", zstd)] {
            let head = headers(&[("Content-Type", "text/plain"), ("Content-Encoding", name)]);
            assert_eq!(coding(&head), Coding::Known(canonical), "{name}");
            assert_eq!(decode(&head, &coded).as_deref(), Some(&text[..]), "{name}");
        }
        // No coding: the body is the body.
        for head in [headers(&[("content-type", "text/plain")]), headers(&[("content-encoding", "identity")]), headers(&[("content-encoding", "")])] {
            assert_eq!(coding(&head), Coding::Identity);
            assert_eq!(decode(&head, text).as_deref(), Some(&text[..]));
        }
        // Said to be coded and is not; cut short; a coding nobody here undoes; two of them.
        let gz = headers(&[("content-encoding", "gzip")]);
        assert_eq!(decode(&gz, text), None);
        let whole = gzip(&[b'x'; 5000]);
        assert_eq!(decode(&gz, &whole[..whole.len() / 2]), None);
        for value in ["compress", "gzip, br"] {
            let head = headers(&[("content-encoding", value)]);
            assert_eq!(coding(&head), Coding::Unknown(value.to_string()));
            assert_eq!(decode(&head, &gzip(text)), None, "{value}");
        }
        assert_eq!(coding(&headers(&[("content-encoding", "gzip"), ("Content-Encoding", "br")])), Coding::Unknown("gzip, br".to_string()));
        // A small body that inflates past the cap is not taken.
        let bomb = gzip(&vec![0u8; EDIT_CAP + 1]);
        assert!(bomb.len() < EDIT_CAP / 100);
        assert_eq!(decode(&gz, &bomb), None);
        assert_eq!(decode(&gz, &gzip(&vec![0u8; EDIT_CAP])).map(|body| body.len()), Some(EDIT_CAP));
    }

    #[test]
    fn reframing_says_the_new_length_where_the_old_one_stood() {
        let mut head = headers(&[("Content-Type", "text/html"), ("Content-Length", "10"), ("Content-Encoding", "gzip"), ("Vary", "Accept-Encoding")]);
        reframe(&mut head, 25, true);
        assert_eq!(head, headers(&[("Content-Type", "text/html"), ("Content-Length", "25"), ("Vary", "Accept-Encoding")]));
        // Not decoded: the coding line stays. Chunked: a length takes its place, at the end.
        let mut head = headers(&[("Transfer-Encoding", "chunked"), ("Content-Encoding", "identity"), ("X-A", "1")]);
        reframe(&mut head, 0, false);
        assert_eq!(head, headers(&[("Content-Encoding", "identity"), ("X-A", "1"), ("Content-Length", "0")]));
        // A head in lower case gets a lower-case line; two lengths become one.
        let mut head = headers(&[("content-type", "text/html"), ("content-length", "1"), ("content-length", "1")]);
        reframe(&mut head, 7, false);
        assert_eq!(head, headers(&[("content-type", "text/html"), ("content-length", "7")]));
        let mut head = headers(&[(":method", "POST"), ("content-type", "text/html")]);
        reframe(&mut head, 7, false);
        assert_eq!(head, headers(&[(":method", "POST"), ("content-type", "text/html"), ("content-length", "7")]));
    }
}
