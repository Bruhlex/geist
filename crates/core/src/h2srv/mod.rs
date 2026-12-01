//! The proxy's own HTTP/2 server side, at frame level.
//!
//! An off-the-shelf server hands a request over as a map: the pseudo-headers are gone into a
//! URI, the order of the fields is its own, and what the client said about itself in
//! SETTINGS, WINDOW_UPDATE and PRIORITY is never shown. Here every frame is read and written
//! by us: a request's fields arrive in the order they were on the wire, and every frame in
//! and out is reported to a [`FrameLog`].
//!
//! - `frame`: the frame codec, and the putting together of HEADERS + CONTINUATION.
//! - `hpack`: header compression (RFC 7541).
//! - `conn`: the connection: streams, flow control both ways, what a hostile client may not do.

mod conn;
mod frame;
mod hpack;

use crate::http1::Header;

pub(crate) use conn::{Connection, MAX_HEADER_LIST, RecvBody, Request, Respond, field_ok};
pub(crate) use frame::code;

/// Which way a frame went: `In` from the client, `Out` to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dir {
    In,
    Out,
}

/// One frame as it was on the wire, or one change of a stream's state.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct FrameEvent {
    pub at: time::OffsetDateTime,
    pub dir: Dir,
    pub stream: u32,
    /// The frame type as on the wire (`0` for a state change).
    pub kind: u8,
    pub flags: u8,
    /// The payload's length as on the wire, padding included.
    pub length: u32,
    pub detail: Detail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Detail {
    /// `fields` are those of the whole block, CONTINUATION frames included: the event of a
    /// HEADERS frame is reported when its block is complete, before its CONTINUATIONs.
    Headers { fields: Vec<Header>, priority: Option<Priority>, end_stream: bool },
    Data { end_stream: bool },
    Settings { ack: bool, values: Vec<(u16, u32)> },
    WindowUpdate { increment: u32 },
    RstStream { code: u32 },
    Priority(Priority),
    Ping { ack: bool, opaque: [u8; 8] },
    GoAway { last_stream: u32, code: u32, debug: Vec<u8> },
    Continuation,
    PushPromise,
    Unknown,
    /// `open`, `half_closed_remote`, `half_closed_local`, `closed`.
    State(&'static str),
}

/// Priority as HEADERS and PRIORITY frames carry it. `weight` is 1 to 256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Priority {
    pub exclusive: bool,
    pub depends_on: u32,
    pub weight: u16,
}

/// Where every frame of a connection is reported, in wire order per direction. Called from
/// the task that drives the connection: what it does is done before the next frame moves.
pub(crate) trait FrameLog: Send + Sync + 'static {
    fn frame(&self, ev: FrameEvent);

    /// The frames of one round of reading and writing, in order; `evs` is left empty. A log
    /// that writes somewhere can do so once for all of them.
    fn frames(&self, evs: &mut Vec<FrameEvent>) {
        for ev in evs.drain(..) {
            self.frame(ev);
        }
    }
}

/// What the client told about itself before and with its first request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ClientH2 {
    /// The first SETTINGS frame's pairs, in its order.
    pub settings: Vec<(u16, u32)>,
    /// The first WINDOW_UPDATE on stream 0.
    pub window_update: Option<u32>,
    /// PRIORITY frames, by stream.
    pub priorities: Vec<(u32, Priority)>,
    /// The priority in the first request's HEADERS frame.
    pub headers_priority: Option<Priority>,
    /// The first request's pseudo-header names, in its order.
    pub pseudo_order: Vec<String>,
}
