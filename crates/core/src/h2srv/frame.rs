//! HTTP/2 frames (RFC 9113 section 6): reading them off the wire and writing them.
//!
//! [`Decoder`] takes one frame at a time out of a buffer, refusing by the header alone what
//! is larger than was advertised, and puts a header block together from HEADERS and its
//! CONTINUATION frames, between which nothing else may come.

use bytes::{BufMut, Bytes, BytesMut};

use super::Priority;

pub(crate) const DATA: u8 = 0;
pub(crate) const HEADERS: u8 = 1;
pub(crate) const PRIORITY: u8 = 2;
pub(crate) const RST_STREAM: u8 = 3;
pub(crate) const SETTINGS: u8 = 4;
pub(crate) const PUSH_PROMISE: u8 = 5;
pub(crate) const PING: u8 = 6;
pub(crate) const GOAWAY: u8 = 7;
pub(crate) const WINDOW_UPDATE: u8 = 8;
pub(crate) const CONTINUATION: u8 = 9;

pub(crate) mod flag {
    pub(crate) const END_STREAM: u8 = 0x1;
    pub(crate) const ACK: u8 = 0x1;
    pub(crate) const END_HEADERS: u8 = 0x4;
    pub(crate) const PADDED: u8 = 0x8;
    pub(crate) const PRIORITY: u8 = 0x20;
}

/// Error codes (RFC 9113 section 7).
pub(crate) mod code {
    pub(crate) const NO_ERROR: u32 = 0x0;
    pub(crate) const PROTOCOL_ERROR: u32 = 0x1;
    pub(crate) const INTERNAL_ERROR: u32 = 0x2;
    pub(crate) const FLOW_CONTROL_ERROR: u32 = 0x3;
    pub(crate) const STREAM_CLOSED: u32 = 0x5;
    pub(crate) const FRAME_SIZE_ERROR: u32 = 0x6;
    pub(crate) const REFUSED_STREAM: u32 = 0x7;
    pub(crate) const CANCEL: u32 = 0x8;
    pub(crate) const COMPRESSION_ERROR: u32 = 0x9;
    pub(crate) const ENHANCE_YOUR_CALM: u32 = 0xb;
}

/// Setting identifiers (RFC 9113 section 6.5.2).
pub(crate) mod setting {
    pub(crate) const ENABLE_PUSH: u16 = 0x2;
    pub(crate) const MAX_CONCURRENT_STREAMS: u16 = 0x3;
    pub(crate) const INITIAL_WINDOW_SIZE: u16 = 0x4;
    pub(crate) const MAX_FRAME_SIZE: u16 = 0x5;
    pub(crate) const MAX_HEADER_LIST_SIZE: u16 = 0x6;
}

pub(crate) const HEADER_LEN: usize = 9;
/// The largest payload a peer may send that advertised nothing else.
pub(crate) const DEFAULT_MAX_FRAME_SIZE: u32 = 16_384;
/// How many CONTINUATION frames one header block may have. A block of the largest size we
/// take needs sixteen at the default frame size; empty ones add nothing and must still end.
pub(crate) const MAX_CONTINUATIONS: usize = 64;
/// The largest a flow-control window may be, and the largest stream id.
pub(crate) const MAX_WINDOW: i64 = 0x7fff_ffff;

/// What a peer did wrong. `stream: None` ends the connection (GOAWAY), `Some` that stream
/// (RST_STREAM).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Error {
    pub code: u32,
    pub stream: Option<u32>,
    pub why: &'static str,
}

impl Error {
    pub(crate) fn conn(code: u32, why: &'static str) -> Error {
        Error { code, stream: None, why }
    }

    pub(crate) fn stream(stream: u32, code: u32, why: &'static str) -> Error {
        Error { code, stream: Some(stream), why }
    }
}

/// One frame. `padding` is what a padded frame carried beyond its content: the length byte
/// and the padding itself (`0`: not padded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Frame {
    Data { stream: u32, data: Bytes, end_stream: bool, padding: u32 },
    Headers { stream: u32, fragment: Bytes, end_stream: bool, end_headers: bool, priority: Option<Priority>, padding: u32 },
    Priority { stream: u32, priority: Priority },
    RstStream { stream: u32, code: u32 },
    Settings { ack: bool, values: Vec<(u16, u32)> },
    PushPromise { stream: u32, promised: u32, fragment: Bytes, end_headers: bool, padding: u32 },
    Ping { ack: bool, opaque: [u8; 8] },
    GoAway { last_stream: u32, code: u32, debug: Bytes },
    WindowUpdate { stream: u32, increment: u32 },
    Continuation { stream: u32, fragment: Bytes, end_headers: bool },
    Unknown { kind: u8, flags: u8, stream: u32, payload: Bytes },
}

fn put_priority(out: &mut BytesMut, p: &Priority) {
    out.put_u32((p.depends_on & 0x7fff_ffff) | if p.exclusive { 0x8000_0000 } else { 0 });
    out.put_u8((p.weight.clamp(1, 256) - 1) as u8);
}

fn read_priority(b: &[u8]) -> Priority {
    let word = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    Priority { exclusive: word & 0x8000_0000 != 0, depends_on: word & 0x7fff_ffff, weight: u16::from(b[4]) + 1 }
}

impl Frame {
    pub(crate) fn kind(&self) -> u8 {
        match self {
            Frame::Data { .. } => DATA,
            Frame::Headers { .. } => HEADERS,
            Frame::Priority { .. } => PRIORITY,
            Frame::RstStream { .. } => RST_STREAM,
            Frame::Settings { .. } => SETTINGS,
            Frame::PushPromise { .. } => PUSH_PROMISE,
            Frame::Ping { .. } => PING,
            Frame::GoAway { .. } => GOAWAY,
            Frame::WindowUpdate { .. } => WINDOW_UPDATE,
            Frame::Continuation { .. } => CONTINUATION,
            Frame::Unknown { kind, .. } => *kind,
        }
    }

    pub(crate) fn flags(&self) -> u8 {
        let bit = |on: bool, flag: u8| if on { flag } else { 0 };
        match self {
            Frame::Data { end_stream, padding, .. } => bit(*end_stream, flag::END_STREAM) | bit(*padding > 0, flag::PADDED),
            Frame::Headers { end_stream, end_headers, priority, padding, .. } => {
                bit(*end_stream, flag::END_STREAM)
                    | bit(*end_headers, flag::END_HEADERS)
                    | bit(priority.is_some(), flag::PRIORITY)
                    | bit(*padding > 0, flag::PADDED)
            }
            Frame::Settings { ack, .. } | Frame::Ping { ack, .. } => bit(*ack, flag::ACK),
            Frame::PushPromise { end_headers, padding, .. } => bit(*end_headers, flag::END_HEADERS) | bit(*padding > 0, flag::PADDED),
            Frame::Continuation { end_headers, .. } => bit(*end_headers, flag::END_HEADERS),
            Frame::Unknown { flags, .. } => *flags,
            Frame::Priority { .. } | Frame::RstStream { .. } | Frame::GoAway { .. } | Frame::WindowUpdate { .. } => 0,
        }
    }

    pub(crate) fn stream(&self) -> u32 {
        match self {
            Frame::Data { stream, .. }
            | Frame::Headers { stream, .. }
            | Frame::Priority { stream, .. }
            | Frame::RstStream { stream, .. }
            | Frame::PushPromise { stream, .. }
            | Frame::WindowUpdate { stream, .. }
            | Frame::Continuation { stream, .. }
            | Frame::Unknown { stream, .. } => *stream,
            Frame::Settings { .. } | Frame::Ping { .. } | Frame::GoAway { .. } => 0,
        }
    }

    /// The payload's length on the wire.
    pub(crate) fn length(&self) -> usize {
        match self {
            Frame::Data { data, padding, .. } => data.len() + *padding as usize,
            Frame::Headers { fragment, priority, padding, .. } => fragment.len() + *padding as usize + if priority.is_some() { 5 } else { 0 },
            Frame::Priority { .. } => 5,
            Frame::RstStream { .. } | Frame::WindowUpdate { .. } => 4,
            Frame::Settings { values, .. } => values.len() * 6,
            Frame::PushPromise { fragment, padding, .. } => 4 + fragment.len() + *padding as usize,
            Frame::Ping { .. } => 8,
            Frame::GoAway { debug, .. } => 8 + debug.len(),
            Frame::Continuation { fragment, .. } => fragment.len(),
            Frame::Unknown { payload, .. } => payload.len(),
        }
    }

    /// Writes the frame as it goes on the wire. The caller keeps payloads within what the
    /// peer takes (`length()` must fit 24 bits).
    pub(crate) fn encode(&self, out: &mut BytesMut) {
        let length = self.length();
        out.reserve(HEADER_LEN + length);
        out.put_uint(length as u64 & 0xff_ffff, 3);
        out.put_u8(self.kind());
        out.put_u8(self.flags());
        out.put_u32(self.stream() & 0x7fff_ffff);
        let pad = |out: &mut BytesMut, padding: u32| {
            if padding > 0 {
                out.put_u8((padding - 1).min(255) as u8);
            }
        };
        let fill = |out: &mut BytesMut, padding: u32| out.put_bytes(0, padding.saturating_sub(1).min(255) as usize);
        match self {
            Frame::Data { data, padding, .. } => {
                pad(out, *padding);
                out.extend_from_slice(data);
                fill(out, *padding);
            }
            Frame::Headers { fragment, priority, padding, .. } => {
                pad(out, *padding);
                if let Some(priority) = priority {
                    put_priority(out, priority);
                }
                out.extend_from_slice(fragment);
                fill(out, *padding);
            }
            Frame::Priority { priority, .. } => put_priority(out, priority),
            Frame::RstStream { code, .. } => out.put_u32(*code),
            Frame::Settings { values, .. } => {
                for (id, value) in values {
                    out.put_u16(*id);
                    out.put_u32(*value);
                }
            }
            Frame::PushPromise { promised, fragment, padding, .. } => {
                pad(out, *padding);
                out.put_u32(*promised & 0x7fff_ffff);
                out.extend_from_slice(fragment);
                fill(out, *padding);
            }
            Frame::Ping { opaque, .. } => out.extend_from_slice(opaque),
            Frame::GoAway { last_stream, code, debug } => {
                out.put_u32(*last_stream & 0x7fff_ffff);
                out.put_u32(*code);
                out.extend_from_slice(debug);
            }
            Frame::WindowUpdate { increment, .. } => out.put_u32(*increment & 0x7fff_ffff),
            Frame::Continuation { fragment, .. } => out.extend_from_slice(fragment),
            Frame::Unknown { payload, .. } => out.extend_from_slice(payload),
        }
    }
}

/// A header block that is whole: the fragments of HEADERS and its CONTINUATIONs in one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Block {
    pub stream: u32,
    pub end_stream: bool,
    pub priority: Option<Priority>,
    pub bytes: Bytes,
}

/// One frame read, with what its header said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decoded {
    pub frame: Frame,
    pub kind: u8,
    pub flags: u8,
    /// The payload's length on the wire, padding included: what DATA costs in flow control.
    pub length: u32,
    /// With the frame that carries END_HEADERS: the block it completes.
    pub block: Option<Block>,
}

/// A header block that has begun and not ended.
struct Partial {
    stream: u32,
    end_stream: bool,
    priority: Option<Priority>,
    bytes: BytesMut,
    continuations: usize,
}

pub(crate) struct Decoder {
    max_frame_size: u32,
    max_block: usize,
    partial: Option<Partial>,
}

/// Takes the pad length off the front and the padding off the end. Returns what the frame
/// carried beyond its content.
fn unpad(payload: &mut Bytes, flags: u8) -> Result<u32, Error> {
    if flags & flag::PADDED == 0 {
        return Ok(0);
    }
    let Some(&pad) = payload.first() else {
        return Err(Error::conn(code::PROTOCOL_ERROR, "a padded frame without a pad length"));
    };
    let pad = usize::from(pad);
    if pad > payload.len() - 1 {
        return Err(Error::conn(code::PROTOCOL_ERROR, "more padding than the frame is long"));
    }
    let _ = payload.split_to(1);
    payload.truncate(payload.len() - pad);
    Ok(pad as u32 + 1)
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

impl Decoder {
    /// `max_frame_size` is the SETTINGS_MAX_FRAME_SIZE we advertised, `max_block` the most
    /// bytes one header block may have over all its frames.
    pub(crate) fn new(max_frame_size: u32, max_block: usize) -> Decoder {
        Decoder { max_frame_size, max_block, partial: None }
    }

    /// Whether a header block has begun and not ended: HEADERS without END_HEADERS came,
    /// and the CONTINUATION that ends the block has not.
    pub(crate) fn in_block(&self) -> bool {
        self.partial.is_some()
    }

    /// The next frame, taken out of `buf`; `None` when there is not a whole one yet (nothing
    /// is consumed then).
    pub(crate) fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<Decoded>, Error> {
        if buf.len() < HEADER_LEN {
            return Ok(None);
        }
        let length = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]);
        let (kind, flags) = (buf[3], buf[4]);
        let stream = be32(&buf[5..9]) & 0x7fff_ffff;
        if length > self.max_frame_size {
            return Err(Error::conn(code::FRAME_SIZE_ERROR, "a frame larger than SETTINGS_MAX_FRAME_SIZE"));
        }
        // Checked before the payload is waited for: a block in progress admits nothing else.
        if let Some(partial) = &self.partial
            && (kind != CONTINUATION || stream != partial.stream)
        {
            return Err(Error::conn(code::PROTOCOL_ERROR, "a header block was interrupted by another frame"));
        }
        if buf.len() < HEADER_LEN + length as usize {
            return Ok(None);
        }
        let _ = buf.split_to(HEADER_LEN);
        let mut payload = buf.split_to(length as usize).freeze();

        let on_stream = |why| if stream == 0 { Err(Error::conn(code::PROTOCOL_ERROR, why)) } else { Ok(()) };
        let on_connection = |why| if stream != 0 { Err(Error::conn(code::PROTOCOL_ERROR, why)) } else { Ok(()) };
        let mut block = None;
        let frame = match kind {
            DATA => {
                on_stream("DATA on stream 0")?;
                let padding = unpad(&mut payload, flags)?;
                Frame::Data { stream, data: payload, end_stream: flags & flag::END_STREAM != 0, padding }
            }
            HEADERS => {
                on_stream("HEADERS on stream 0")?;
                let padding = unpad(&mut payload, flags)?;
                let priority = if flags & flag::PRIORITY != 0 {
                    if payload.len() < 5 {
                        return Err(Error::conn(code::FRAME_SIZE_ERROR, "HEADERS too short for its priority"));
                    }
                    Some(read_priority(&payload.split_to(5)))
                } else {
                    None
                };
                if payload.len() > self.max_block {
                    return Err(Error::conn(code::ENHANCE_YOUR_CALM, "a header block larger than is taken"));
                }
                let (end_stream, end_headers) = (flags & flag::END_STREAM != 0, flags & flag::END_HEADERS != 0);
                if end_headers {
                    block = Some(Block { stream, end_stream, priority, bytes: payload.clone() });
                } else {
                    self.partial = Some(Partial { stream, end_stream, priority, bytes: BytesMut::from(&payload[..]), continuations: 0 });
                }
                Frame::Headers { stream, fragment: payload, end_stream, end_headers, priority, padding }
            }
            PRIORITY => {
                on_stream("PRIORITY on stream 0")?;
                if payload.len() != 5 {
                    return Err(Error::stream(stream, code::FRAME_SIZE_ERROR, "PRIORITY is not five bytes"));
                }
                Frame::Priority { stream, priority: read_priority(&payload) }
            }
            RST_STREAM => {
                on_stream("RST_STREAM on stream 0")?;
                if payload.len() != 4 {
                    return Err(Error::conn(code::FRAME_SIZE_ERROR, "RST_STREAM is not four bytes"));
                }
                Frame::RstStream { stream, code: be32(&payload) }
            }
            SETTINGS => {
                on_connection("SETTINGS on a stream")?;
                let ack = flags & flag::ACK != 0;
                if payload.len() % 6 != 0 || (ack && !payload.is_empty()) {
                    return Err(Error::conn(code::FRAME_SIZE_ERROR, "SETTINGS of a wrong length"));
                }
                let values = payload.chunks_exact(6).map(|c| (u16::from_be_bytes([c[0], c[1]]), be32(&c[2..]))).collect();
                Frame::Settings { ack, values }
            }
            PUSH_PROMISE => {
                on_stream("PUSH_PROMISE on stream 0")?;
                let padding = unpad(&mut payload, flags)?;
                if payload.len() < 4 {
                    return Err(Error::conn(code::FRAME_SIZE_ERROR, "PUSH_PROMISE too short"));
                }
                let promised = be32(&payload.split_to(4)) & 0x7fff_ffff;
                Frame::PushPromise { stream, promised, fragment: payload, end_headers: flags & flag::END_HEADERS != 0, padding }
            }
            PING => {
                on_connection("PING on a stream")?;
                let Ok(opaque) = <[u8; 8]>::try_from(&payload[..]) else {
                    return Err(Error::conn(code::FRAME_SIZE_ERROR, "PING is not eight bytes"));
                };
                Frame::Ping { ack: flags & flag::ACK != 0, opaque }
            }
            GOAWAY => {
                on_connection("GOAWAY on a stream")?;
                if payload.len() < 8 {
                    return Err(Error::conn(code::FRAME_SIZE_ERROR, "GOAWAY too short"));
                }
                let head = payload.split_to(8);
                Frame::GoAway { last_stream: be32(&head) & 0x7fff_ffff, code: be32(&head[4..]), debug: payload }
            }
            WINDOW_UPDATE => {
                if payload.len() != 4 {
                    return Err(Error::conn(code::FRAME_SIZE_ERROR, "WINDOW_UPDATE is not four bytes"));
                }
                Frame::WindowUpdate { stream, increment: be32(&payload) & 0x7fff_ffff }
            }
            CONTINUATION => {
                on_stream("CONTINUATION on stream 0")?;
                let Some(partial) = &mut self.partial else {
                    return Err(Error::conn(code::PROTOCOL_ERROR, "CONTINUATION without a header block to continue"));
                };
                partial.continuations += 1;
                if partial.continuations > MAX_CONTINUATIONS {
                    return Err(Error::conn(code::ENHANCE_YOUR_CALM, "too many CONTINUATION frames in one header block"));
                }
                if partial.bytes.len() + payload.len() > self.max_block {
                    return Err(Error::conn(code::ENHANCE_YOUR_CALM, "a header block larger than is taken"));
                }
                partial.bytes.extend_from_slice(&payload);
                let end_headers = flags & flag::END_HEADERS != 0;
                if end_headers && let Some(done) = self.partial.take() {
                    block = Some(Block { stream, end_stream: done.end_stream, priority: done.priority, bytes: done.bytes.freeze() });
                }
                Frame::Continuation { stream, fragment: payload, end_headers }
            }
            _ => Frame::Unknown { kind, flags, stream, payload },
        };
        Ok(Some(Decoded { frame, kind, flags, length, block }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BIG: usize = 1 << 20;

    fn wire(frame: &Frame) -> BytesMut {
        let mut out = BytesMut::new();
        frame.encode(&mut out);
        out
    }

    fn decoder() -> Decoder {
        Decoder::new(DEFAULT_MAX_FRAME_SIZE, BIG)
    }

    /// A frame header and payload as a hostile client may write them.
    fn raw(length: u32, kind: u8, flags: u8, stream: u32, payload: &[u8]) -> BytesMut {
        let mut out = BytesMut::new();
        out.extend_from_slice(&length.to_be_bytes()[1..]);
        out.extend_from_slice(&[kind, flags]);
        out.extend_from_slice(&stream.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn priority() -> Priority {
        Priority { exclusive: true, depends_on: 3, weight: 256 }
    }

    #[test]
    fn every_frame_type_round_trips() {
        let b = Bytes::from_static;
        let frames = [
            Frame::Data { stream: 1, data: b(b"hello"), end_stream: true, padding: 0 },
            Frame::Data { stream: 1, data: b(b""), end_stream: false, padding: 0 },
            Frame::Headers { stream: 3, fragment: b(b"\x82\x84"), end_stream: true, end_headers: true, priority: None, padding: 0 },
            Frame::Headers { stream: 5, fragment: b(b"\x82"), end_stream: false, end_headers: true, priority: Some(priority()), padding: 0 },
            Frame::Priority { stream: 7, priority: Priority { exclusive: false, depends_on: 0, weight: 1 } },
            Frame::RstStream { stream: 1, code: code::CANCEL },
            Frame::Settings { ack: false, values: vec![(1, 65_536), (2, 0), (4, 6_291_456), (6, 262_144), (0x4a4a, 7)] },
            Frame::Settings { ack: true, values: vec![] },
            Frame::PushPromise { stream: 1, promised: 2, fragment: b(b"\x82"), end_headers: true, padding: 0 },
            Frame::Ping { ack: false, opaque: *b"12345678" },
            Frame::Ping { ack: true, opaque: [0; 8] },
            Frame::GoAway { last_stream: 9, code: code::ENHANCE_YOUR_CALM, debug: b(b"too much") },
            Frame::WindowUpdate { stream: 0, increment: 15_663_105 },
            Frame::WindowUpdate { stream: 1, increment: 1 },
            Frame::Unknown { kind: 0x42, flags: 0x81, stream: 11, payload: b(b"whatever") },
        ];
        for frame in frames {
            let mut bytes = wire(&frame);
            let length = bytes.len() - HEADER_LEN;
            let got = decoder().decode(&mut bytes).unwrap().expect("a whole frame");
            assert_eq!(got.frame, frame);
            assert_eq!(got.length as usize, length);
            assert_eq!((got.kind, got.flags), (frame.kind(), frame.flags()));
            assert!(bytes.is_empty(), "bytes left after {frame:?}");
        }
    }

    #[test]
    fn a_frame_is_only_taken_when_it_is_whole() {
        let bytes = wire(&Frame::Ping { ack: false, opaque: *b"abcdefgh" });
        let mut d = decoder();
        for cut in 0..bytes.len() {
            let mut part = BytesMut::from(&bytes[..cut]);
            assert!(d.decode(&mut part).unwrap().is_none(), "cut at {cut}");
            assert_eq!(part.len(), cut, "nothing may be consumed of a frame that is not whole");
        }
        // Two frames in one buffer come out one by one.
        let mut two = bytes.clone();
        two.extend_from_slice(&bytes);
        assert!(d.decode(&mut two).unwrap().is_some());
        assert!(d.decode(&mut two).unwrap().is_some());
        assert!(d.decode(&mut two).unwrap().is_none());
    }

    #[test]
    fn padding_is_removed_and_counted() {
        // DATA, PADDED: pad length 3, "hi", three bytes of padding.
        let mut bytes = raw(6, DATA, flag::PADDED | flag::END_STREAM, 1, b"\x03hi\0\0\0");
        let got = decoder().decode(&mut bytes).unwrap().unwrap();
        assert_eq!(got.frame, Frame::Data { stream: 1, data: Bytes::from_static(b"hi"), end_stream: true, padding: 4 });
        // What counts against the flow-control window is the whole payload.
        assert_eq!(got.length, 6);

        // HEADERS, PADDED and PRIORITY: pad length, five bytes of priority, the fragment, padding.
        let mut bytes = raw(10, HEADERS, flag::PADDED | flag::PRIORITY | flag::END_HEADERS, 1, b"\x02\x80\0\0\x03\xff\x82\x84\0\0");
        let got = decoder().decode(&mut bytes).unwrap().unwrap();
        assert_eq!(
            got.frame,
            Frame::Headers {
                stream: 1,
                fragment: Bytes::from_static(b"\x82\x84"),
                end_stream: false,
                end_headers: true,
                priority: Some(priority()),
                padding: 3
            }
        );
        // A padded frame written by us reads back the same.
        let frame = Frame::Data { stream: 1, data: Bytes::from_static(b"abc"), end_stream: false, padding: 9 };
        assert_eq!(decoder().decode(&mut wire(&frame)).unwrap().unwrap().frame, frame);

        // Padding that is longer than what is left of the frame.
        let err = decoder().decode(&mut raw(3, DATA, flag::PADDED, 1, b"\x03hi")).unwrap_err();
        assert_eq!((err.code, err.stream), (code::PROTOCOL_ERROR, None));
        let err = decoder().decode(&mut raw(0, DATA, flag::PADDED, 1, b"")).unwrap_err();
        assert_eq!((err.code, err.stream), (code::PROTOCOL_ERROR, None));
    }

    #[test]
    fn a_frame_above_the_advertised_size_is_a_frame_size_error() {
        // Refused by its header alone: the payload is never waited for, let alone held.
        let mut bytes = raw(DEFAULT_MAX_FRAME_SIZE + 1, DATA, 0, 1, b"");
        let err = decoder().decode(&mut bytes).unwrap_err();
        assert_eq!((err.code, err.stream), (code::FRAME_SIZE_ERROR, None));
        // At the size itself it is waited for.
        let mut bytes = raw(DEFAULT_MAX_FRAME_SIZE, DATA, 0, 1, b"");
        assert!(decoder().decode(&mut bytes).unwrap().is_none());
        // A larger advertised size is honoured.
        let mut bytes = raw(DEFAULT_MAX_FRAME_SIZE + 1, DATA, 0, 1, &vec![0; DEFAULT_MAX_FRAME_SIZE as usize + 1]);
        assert!(Decoder::new(1 << 20, BIG).decode(&mut bytes).unwrap().is_some());
    }

    #[test]
    fn frames_of_a_fixed_size_must_have_it() {
        for (bytes, stream) in [
            (raw(4, PRIORITY, 0, 1, b"\0\0\0\0"), Some(1)),
            (raw(3, RST_STREAM, 0, 1, b"\0\0\0"), None),
            (raw(5, SETTINGS, 0, 0, b"\0\x01\0\0\0"), None),
            (raw(6, SETTINGS, flag::ACK, 0, b"\0\x01\0\0\0\0"), None),
            (raw(7, PING, 0, 0, b"1234567"), None),
            (raw(7, GOAWAY, 0, 0, b"\0\0\0\0\0\0\0"), None),
            (raw(5, WINDOW_UPDATE, 0, 0, b"\0\0\0\x01\0"), None),
        ] {
            let mut bytes = bytes;
            let err = decoder().decode(&mut bytes).unwrap_err();
            assert_eq!((err.code, err.stream), (code::FRAME_SIZE_ERROR, stream), "{}", err.why);
        }
        // HEADERS with the PRIORITY flag and no room for it.
        let err = decoder().decode(&mut raw(4, HEADERS, flag::PRIORITY | flag::END_HEADERS, 1, b"\0\0\0\0")).unwrap_err();
        assert_eq!(err.code, code::FRAME_SIZE_ERROR);
    }

    #[test]
    fn frames_must_be_on_the_kind_of_stream_they_belong_to() {
        for bytes in [
            raw(0, DATA, 0, 0, b""),
            raw(1, HEADERS, flag::END_HEADERS, 0, b"\x82"),
            raw(5, PRIORITY, 0, 0, b"\0\0\0\0\0"),
            raw(4, RST_STREAM, 0, 0, b"\0\0\0\0"),
            raw(0, SETTINGS, 0, 1, b""),
            raw(8, PING, 0, 1, b"12345678"),
            raw(8, GOAWAY, 0, 1, b"\0\0\0\0\0\0\0\0"),
            raw(0, CONTINUATION, flag::END_HEADERS, 0, b""),
        ] {
            let mut bytes = bytes;
            let err = decoder().decode(&mut bytes).unwrap_err();
            assert_eq!((err.code, err.stream), (code::PROTOCOL_ERROR, None), "{}", err.why);
        }
        // The reserved bit of a stream id is not part of the id.
        let mut bytes = raw(4, WINDOW_UPDATE, 0, 0x8000_0001, b"\x80\0\0\x05");
        assert_eq!(decoder().decode(&mut bytes).unwrap().unwrap().frame, Frame::WindowUpdate { stream: 1, increment: 5 });
    }

    #[test]
    fn headers_and_two_continuations_are_put_together() {
        let mut d = decoder();
        let mut bytes = BytesMut::new();
        bytes.extend_from_slice(&raw(7, HEADERS, flag::END_STREAM | flag::PRIORITY, 1, b"\x80\0\0\x03\xff\x82\x84"));
        bytes.extend_from_slice(&raw(1, CONTINUATION, 0, 1, b"\x86"));
        bytes.extend_from_slice(&raw(2, CONTINUATION, flag::END_HEADERS, 1, b"\x41\x00"));

        let first = d.decode(&mut bytes).unwrap().unwrap();
        assert!(matches!(first.frame, Frame::Headers { end_headers: false, end_stream: true, .. }));
        assert!(first.block.is_none());
        let second = d.decode(&mut bytes).unwrap().unwrap();
        assert_eq!(second.frame, Frame::Continuation { stream: 1, fragment: Bytes::from_static(b"\x86"), end_headers: false });
        assert!(second.block.is_none());
        let third = d.decode(&mut bytes).unwrap().unwrap();
        let block = third.block.expect("the block is whole with END_HEADERS");
        assert_eq!((block.stream, block.end_stream, block.priority), (1, true, Some(priority())));
        assert_eq!(&block.bytes[..], b"\x82\x84\x86\x41\x00");

        // A HEADERS frame that is whole in itself is its own block.
        let alone = d.decode(&mut raw(1, HEADERS, flag::END_HEADERS, 3, b"\x82")).unwrap().unwrap();
        let block = alone.block.unwrap();
        assert_eq!((block.stream, block.end_stream, block.priority, &block.bytes[..]), (3, false, None, &b"\x82"[..]));
    }

    #[test]
    fn nothing_may_come_between_the_frames_of_a_header_block() {
        let open = || {
            let mut d = decoder();
            assert!(d.decode(&mut raw(1, HEADERS, 0, 1, b"\x82")).unwrap().is_some());
            d
        };
        // A CONTINUATION for another stream.
        let err = open().decode(&mut raw(1, CONTINUATION, flag::END_HEADERS, 3, b"\x84")).unwrap_err();
        assert_eq!((err.code, err.stream), (code::PROTOCOL_ERROR, None));
        // Any other frame, also one for the connection, also one of an unknown type.
        for other in [
            raw(8, PING, 0, 0, b"12345678"),
            raw(0, DATA, 0, 1, b""),
            raw(1, HEADERS, flag::END_HEADERS, 1, b"\x82"),
            raw(0, 0x42, 0, 1, b""),
        ] {
            let mut other = other;
            let err = open().decode(&mut other).unwrap_err();
            assert_eq!((err.code, err.stream), (code::PROTOCOL_ERROR, None));
        }
        // A CONTINUATION that continues nothing.
        let err = decoder().decode(&mut raw(1, CONTINUATION, flag::END_HEADERS, 1, b"\x84")).unwrap_err();
        assert_eq!((err.code, err.stream), (code::PROTOCOL_ERROR, None));
        // After the block has ended, other frames are welcome again.
        let mut d = open();
        assert!(d.decode(&mut raw(0, CONTINUATION, flag::END_HEADERS, 1, b"")).unwrap().is_some());
        assert!(d.decode(&mut raw(8, PING, 0, 0, b"12345678")).unwrap().is_some());
    }

    #[test]
    fn a_header_block_is_capped_in_bytes_and_in_frames() {
        // In bytes: refused with the frame that goes over, holding no more than the cap.
        let mut d = Decoder::new(DEFAULT_MAX_FRAME_SIZE, 1000);
        assert!(d.decode(&mut raw(600, HEADERS, 0, 1, &[0; 600])).unwrap().is_some());
        let err = d.decode(&mut raw(401, CONTINUATION, 0, 1, &[0; 401])).unwrap_err();
        assert_eq!((err.code, err.stream), (code::ENHANCE_YOUR_CALM, None));
        let err = Decoder::new(DEFAULT_MAX_FRAME_SIZE, 1000).decode(&mut raw(1001, HEADERS, flag::END_HEADERS, 1, &[0; 1001])).unwrap_err();
        assert_eq!((err.code, err.stream), (code::ENHANCE_YOUR_CALM, None));

        // In frames: empty CONTINUATION frames add no bytes and must still come to an end.
        let mut d = decoder();
        assert!(d.decode(&mut raw(1, HEADERS, 0, 1, b"\x82")).unwrap().is_some());
        let mut refused = None;
        for n in 0..=MAX_CONTINUATIONS {
            match d.decode(&mut raw(0, CONTINUATION, 0, 1, b"")) {
                Ok(_) => {}
                Err(e) => {
                    refused = Some((n, e));
                    break;
                }
            }
        }
        let (n, err) = refused.expect("a CONTINUATION flood was never refused");
        assert_eq!(n, MAX_CONTINUATIONS);
        assert_eq!((err.code, err.stream), (code::ENHANCE_YOUR_CALM, None));
    }
}
