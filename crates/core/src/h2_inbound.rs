//! HTTP/2 from the client, served by the proxy's own frame-level server (`h2srv`). Each
//! stream is one exchange, sent to the site over HTTP/2 as well.
//!
//! A request's fields are recorded exactly as they were on the wire: the pseudo-headers
//! first, in the client's order, then the others in the client's order, a name as often as
//! it was sent. They go to the upstream client in that order, without the pseudo-headers.

use std::io;
use std::sync::Arc;

use bytes::Bytes;
use futures_util::StreamExt;
use tokio::sync::mpsc;

use crate::h2srv::{Connection, FrameLog, RecvBody, Request, Respond, code, field_ok};
use crate::http1::Header;
use crate::listener::{ConnCtx, Io, channel_body, claim_identity, host_of, identify, is_hop_header, note_request_trailers, take_trailers};
use crate::rules::Where;
use crate::rules::apply::HeldBody;
use crate::rules::body::Buffered;
use crate::session::{ExchangeMeta, ExchangeWriter, Outcome};
use crate::upstream::{ClientIdentity, HttpVersion, UpstreamError, UpstreamRequest};

/// Serves one HTTP/2 connection until the client ends it. `authority` is the tunnel's
/// target, used for a request that names none itself.
pub(crate) async fn serve_h2<IO: Io>(io: IO, authority: &str, ctx: &ConnCtx) {
    let limits = ctx.shared.limits;
    // A client that agreed on HTTP/2 and then does not speak it is let go of.
    // Every frame in and out goes to the connection's record.
    let log = ctx.conn.clone().map(|conn| conn as Arc<dyn FrameLog>);
    let handshake = Connection::handshake(io, limits.max_h2_streams, log);
    let Ok(Ok(mut connection)) = tokio::time::timeout(limits.handshake, handshake).await else { return };
    connection.timeouts(limits.idle, limits.head);
    // Accepting is also what moves every stream's bytes; the streams run beside it. An
    // error is the connection's end (it has said GOAWAY): its streams end with it.
    let mut described = false;
    let mut identity = ctx.identity.clone();
    while let Some(Ok(request)) = connection.accept().await {
        // With its first request the client has said all that makes its fingerprint, and
        // all that its identity towards sites is made from. The identity first: the line
        // the record then writes into the index names it.
        if let (false, Some(conn)) = (described, &ctx.conn) {
            let user_agent = request.headers.iter().find(|h| h.name.eq_ignore_ascii_case("user-agent")).map(|h| String::from_utf8_lossy(&h.value).into_owned());
            // The connection is kept moving while that is worked out (it can take a handshake):
            // what the client sends meanwhile is read and answered, its next requests kept.
            // The host this first request goes to: the one it names, else the tunnel's.
            let named = request.headers.iter().find(|h| h.name == ":authority" && !h.value.is_empty()).map(|h| String::from_utf8_lossy(&h.value).into_owned());
            let host = host_of(named.as_deref().unwrap_or(authority));
            let deciding = identify(&ctx.shared, conn, Some((&request.client, request.stream)), user_agent.as_deref(), &host);
            identity = Some(connection.while_driving(deciding).await);
            conn.first_stream(request.stream);
            conn.h2(&request.client);
            described = true;
        }
        let (ctx, authority, identity) = (ctx.clone(), authority.to_string(), identity.clone());
        let tasks = ctx.shared.clone();
        tasks.tasks.spawn(async move { stream(request, &authority, &ctx, identity).await });
    }
}

/// The request body on its way from the client's stream to the upstream client and into
/// the session. Taking a piece off the stream is what gives the client window for more:
/// one piece waits here, a few in the channel, the rest with the client.
struct Upload {
    recv: RecvBody,
    tx: Option<mpsc::Sender<io::Result<Bytes>>>,
    pending: Option<io::Result<Bytes>>,
    /// The client's stream failed (or was reset) while its body was being read.
    broken: bool,
}

impl Upload {
    fn active(&self) -> bool {
        self.tx.is_some()
    }

    /// One step: read a piece, or hand the piece read on. Dropping the future loses nothing.
    async fn step(&mut self, record: &mut ExchangeWriter) {
        let Some(tx) = self.tx.clone() else { return std::future::pending().await };
        if self.pending.is_some() {
            match tx.reserve().await {
                Ok(permit) => {
                    if let Some(piece) = self.pending.take() {
                        if piece.is_err() {
                            self.tx = None;
                        }
                        permit.send(piece);
                    }
                }
                Err(_) => self.tx = None,
            }
            return;
        }
        match self.recv.data().await {
            Some(Ok(piece)) => {
                let _ = record.request_body(&piece);
                self.pending = Some(Ok(piece));
            }
            // The end of the body, and after it the trailers when there are any.
            None => {
                self.tx = None;
                record.request_sent();
                note_request_trailers(record, self.recv.trailers());
            }
            Some(Err(e)) => {
                self.broken = true;
                self.pending = Some(Err(e));
            }
        }
    }
}

/// The fields of `headers` that can go to an HTTP/2 client. A name or value HTTP/2 cannot
/// carry stays in the record and is left out here.
fn for_client(headers: &[Header]) -> Vec<Header> {
    headers
        .iter()
        .filter(|h| !is_hop_header(&h.name) && !h.name.starts_with(':'))
        .map(|h| Header { name: h.name.to_ascii_lowercase(), value: h.value.clone() })
        .filter(|h| field_ok(h.name.as_bytes(), &h.value))
        .collect()
}

/// A short answer of the proxy's own. The stream ends with it.
fn text_response(out: &mut Respond, status: u16, text: &str) {
    let body = Bytes::from(format!("geist: {text}\n"));
    let headers = vec![Header::new("content-type", b"text/plain; charset=utf-8"), Header::new("content-length", body.len().to_string().as_bytes())];
    if out.send_head(status, headers, false).is_ok() {
        let _ = out.send_data(body, true);
    }
}

/// Answers a stream with what a rule made the answer ([`crate::rules::apply::request`]):
/// nothing goes to a site. A request body that is still coming is not read.
///
/// The body is queued as it is read and as the client's windows let it out: of a mapped
/// file one piece is in memory at a time.
async fn answer_canned(mut out: Respond, mut canned: crate::rules::Canned, head_only: bool, mut record: ExchangeWriter) {
    record.response_head(canned.status, canned.headers.clone());
    let bodiless = head_only || canned.is_empty();
    let mut outcome = Outcome::Complete;
    if out.send_head(canned.status, for_client(&canned.headers), bodiless).is_err() {
        outcome = Outcome::Incomplete;
    }
    while !bodiless && outcome == Outcome::Complete {
        match canned.chunk().await {
            Ok(Some(piece)) => {
                let _ = record.response_body(&piece);
                // A body that is all there ends the stream with its one piece.
                let last = canned.file.is_none();
                if out.send_data(piece, last).is_err() || out.sent().await.is_err() {
                    outcome = Outcome::Incomplete;
                }
                if last {
                    break;
                }
            }
            Ok(None) => {
                if out.send_data(Bytes::new(), true).is_err() {
                    outcome = Outcome::Incomplete;
                }
                break;
            }
            // The file ended before the length the head promised.
            Err(e) => {
                out.reset(code::INTERNAL_ERROR);
                outcome = Outcome::Failed(format!("the answer could not be completed: {e}"));
            }
        }
    }
    record.response_done();
    // Written as the client's windows allow; an error is the client taking the stream back.
    if outcome == Outcome::Complete && out.sent().await.is_err() {
        outcome = Outcome::Incomplete;
    }
    let _ = record.finish(outcome);
}

/// One stream: one request and its response.
async fn stream(request: Request, authority: &str, ctx: &ConnCtx, identity: Option<Arc<ClientIdentity>>) {
    let shared = &ctx.shared;
    let Request { stream, headers: mut req_headers, body: mut recv, respond: mut out, .. } = request;
    // The marker of a request Chrome made for the bridge comes off before anything else
    // is made of the fields (see [`crate::bridge`]).
    let bridged = crate::bridge::claim(shared, &mut req_headers, None);
    let pseudo = |name: &str| req_headers.iter().find(|h| h.name == name).map(|h| String::from_utf8_lossy(&h.value).into_owned());
    let method = pseudo(":method").unwrap_or_default();
    let scheme = pseudo(":scheme").unwrap_or_else(|| "https".to_string());
    let named = pseudo(":authority").filter(|a| !a.is_empty());
    let path = pseudo(":path").unwrap_or_else(|| "/".to_string());
    let url = format!("{scheme}://{}{path}", named.as_deref().unwrap_or(authority));

    let meta = ExchangeMeta {
        client: ctx.client.clone(),
        host: host_of(&url),
        method: method.clone(),
        url: url.clone(),
        proto: HttpVersion::H2.as_str().to_string(),
        upstream: shared.upstream.label().to_string(),
        req_headers: req_headers.clone(),
        req_headers_normalised: false,
        req_head_raw: None,
        conn: ctx.conn.as_ref().and_then(|conn| conn.number()),
        stream: Some(stream),
    };
    let Ok(mut record) = shared.session.begin(meta) else {
        out.reset(code::INTERNAL_ERROR);
        return;
    };

    crate::bridge::link(shared, bridged, &mut record);
    // The rules, before anything is said to the client or to a site.
    let mut ruled = match crate::rules::apply::request(shared, &mut record, &method, &url, &req_headers) {
        crate::rules::apply::Request::Untouched => None,
        crate::rules::apply::Request::Forward(ruled) => Some(ruled),
        crate::rules::apply::Request::Answer(canned) => return answer_canned(out, canned, method.eq_ignore_ascii_case("HEAD"), record).await,
        // The stream is reset; the connection and its other streams go on.
        crate::rules::apply::Request::Drop(why) => {
            out.reset(code::CANCEL);
            let _ = record.finish(Outcome::Failed(why));
            return;
        }
    };
    // A request body a rule wants to change is read whole first ([`crate::rules::body`]):
    // nothing has left for the site. Taking it off the stream gives the client its window
    // back, so the connection's other streams are not held up by it.
    let (mut whole_request, mut read_ahead) = (None, None);
    if !recv.is_end_stream()
        && let Some(ruled) = ruled.as_deref_mut().filter(|ruled| ruled.wants_request_body())
    {
        let pieces = Box::pin(futures_util::stream::unfold(&mut recv, |recv| async move { recv.data().await.map(|piece| (piece, recv)) }));
        let read = tokio::select! {
            read = crate::rules::body::buffer_for_edit(pieces, crate::rules::body::EDIT_CAP) => Some(match read {
                Buffered::Whole(body) => Buffered::Whole(body),
                Buffered::TooLarge { head, .. } => Buffered::TooLarge { head, rest: () },
                Buffered::Broken { head, error } => Buffered::Broken { head, error },
            }),
            _ = out.cancelled() => None,
        };
        match read {
            Some(Buffered::Whole(body)) => {
                let _ = record.request_body(&body);
                note_request_trailers(&mut record, recv.trailers());
                let changed = crate::rules::apply::request_body(ruled, &mut record, &body);
                whole_request = Some(changed.unwrap_or(body));
            }
            // It goes on as it came: what was read first, the rest as it comes.
            Some(Buffered::TooLarge { head, rest: () }) => {
                let _ = record.request_body(&head);
                crate::rules::apply::body_too_large(ruled, &mut record, Where::Request);
                read_ahead = Some(Ok(Bytes::from(head)));
            }
            // The client took the stream back, or its body broke off.
            Some(Buffered::Broken { head, .. }) => {
                let _ = record.request_body(&head);
                let _ = record.finish(Outcome::Incomplete);
                return;
            }
            None => {
                let _ = record.finish(Outcome::Incomplete);
                return;
            }
        }
    }
    // A breakpoint holds the request here: nothing of it has left. The connection's other
    // streams go on: what the client still sends of a body too large to be taken whole
    // waits on this stream without being counted against the connection.
    if let Some(ruled) = ruled.as_deref_mut() {
        let too_large = read_ahead.is_some();
        let body = match &whole_request {
            Some(whole) => HeldBody::Whole(whole),
            None if too_large => HeldBody::TooLarge,
            None => HeldBody::None,
        };
        if let Some(holding) = crate::rules::apply::hold_request(ruled, &mut record, body) {
            recv.park(true);
            let decision = tokio::select! {
                decision = shared.holds.hold_as(holding) => Some(decision),
                _ = out.cancelled() => None,
            };
            recv.park(false);
            // Ended here, the client gets no answer: its stream is reset.
            if let Err(ended) = crate::rules::apply::request_released(shared, ruled, &mut record, decision, &mut whole_request, too_large) {
                out.reset(code::CANCEL);
                let _ = record.finish(ended.outcome());
                return;
            }
        }
    }
    // What leaves: the client's request, or what the rules made of it.
    let method_was_head = method.eq_ignore_ascii_case("HEAD");
    let (method, url, req_headers) = match &ruled {
        Some(ruled) => (ruled.out.method.clone(), ruled.out.url.clone(), ruled.out.headers.clone()),
        None => (method, url, req_headers),
    };
    claim_identity(&mut record, identity.as_ref(), &url);
    for note in ctx.notes.iter() {
        record.note(note);
    }
    // The client speaks HTTP/2 and so does the site it asked. A site the rules sent the
    // request to without TLS (Map Remote to an http:// URL) cannot: there is no ALPN to
    // agree on HTTP/2 by.
    let version = if ruled.is_some() && !url.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("https:")) {
        record.note(
            "the rules sent this request to an http:// URL: without TLS the site was asked in HTTP/1.1, which is all the upstream client \
             speaks there; the client was answered in HTTP/2, as it asked",
        );
        HttpVersion::H1
    } else {
        HttpVersion::H2
    };
    if let Some(note) = crate::upstream::not_forwarded_note(&req_headers, version) {
        record.note(&note);
    }

    let (tx, body) = match whole_request {
        // All of it is here: there is nothing more to take from the client.
        Some(whole) => (None, (!whole.is_empty()).then(|| crate::upstream::body_from(whole))),
        None if read_ahead.is_none() && recv.is_end_stream() => (None, None),
        None => {
            let (tx, rx) = mpsc::channel(4);
            (Some(tx), Some(channel_body(rx)))
        }
    };
    let mut upload = Upload { recv, tx, pending: read_ahead, broken: false };
    let connect_to = ctx.chosen_for(&url);
    let url_for_note = connect_to.map(|_| url.clone());
    record.upstream_called();
    if !upload.active() {
        record.request_sent();
    }
    let send = shared.upstream.send(UpstreamRequest {
        method,
        url,
        version,
        // The pseudo-headers are left out by the upstream client's side, not here.
        headers: req_headers,
        body,
        allow_local: ctx.local_ok,
        connect_to,
        identity,
    });
    tokio::pin!(send);

    let answer = loop {
        tokio::select! {
            answer = &mut send => break Some(answer),
            _ = upload.step(&mut record), if upload.active() => {}
            _ = out.cancelled() => break None,
        }
    };
    let res = match answer {
        Some(Ok(res)) => res,
        // The client took the stream back, or its body broke off.
        None => {
            let _ = record.finish(Outcome::Incomplete);
            return;
        }
        Some(Err(_)) if upload.broken => {
            let _ = record.finish(Outcome::Incomplete);
            return;
        }
        Some(Err(UpstreamError::LocalTarget(why))) => {
            record.note("the proxy answered 403 Forbidden: the request was not sent anywhere");
            text_response(&mut out, 403, &why);
            let _ = record.finish(Outcome::Failed(why));
            return;
        }
        Some(Err(e)) => {
            let error = e.to_string();
            record.note("the proxy answered 502 Bad Gateway: there is no response from the site");
            text_response(&mut out, 502, &error);
            let _ = record.finish(Outcome::Failed(error));
            return;
        }
    };

    if let Some(note) = url_for_note.and_then(|url| ctx.chosen_note(&url, res.remote_addr)) {
        record.note(&note);
    }
    ctx.site_addr(&mut record, res.remote_addr);
    // The site's head goes on the record; what the rules make of it is what is delivered.
    let without_body = method_was_head || (100..200).contains(&res.status) || res.status == 204 || res.status == 304;
    let mut answer = crate::rules::apply::response(ruled.as_deref(), &mut record, res.status, &res.headers, without_body);
    if let Some(why) = &res.reordered {
        record.note(why);
    }
    let res_trailers = res.trailers;
    let mut body = res.body;
    // A response body a rule wants to change (or a breakpoint, to show) is read whole
    // before anything of the response is delivered. The request body goes on meanwhile,
    // and the client is watched.
    let (mut whole, mut too_large) = (None, false);
    if answer.wants_body()
        && let Some(ruled) = ruled.as_deref()
    {
        let buffering = crate::rules::body::buffer_for_edit(body, crate::rules::body::EDIT_CAP);
        tokio::pin!(buffering);
        let read = loop {
            tokio::select! {
                read = &mut buffering => break Some(read),
                _ = upload.step(&mut record), if upload.active() => {}
                _ = out.cancelled() => break None,
            }
        };
        body = match read {
            None => {
                let _ = record.finish(Outcome::Incomplete);
                return;
            }
            Some(Buffered::Whole(all)) => {
                let _ = record.response_body(&all);
                record.response_done();
                let changed = crate::rules::apply::response_body(ruled, &mut record, &mut answer, &all, true);
                whole = Some(changed.unwrap_or(all));
                crate::upstream::body_from(Bytes::new())
            }
            // It goes on as it came, and is recorded as it passes: what was read first,
            // then the rest.
            Some(Buffered::TooLarge { head, rest }) => {
                too_large = true;
                crate::rules::apply::body_too_large(ruled, &mut record, Where::Response);
                Box::pin(futures_util::stream::iter([Ok(Bytes::from(head))]).chain(rest))
            }
            Some(Buffered::Broken { head, error }) => {
                too_large = true;
                crate::rules::apply::body_broke_off(ruled, &mut record, Where::Response);
                Box::pin(futures_util::stream::iter([Ok(Bytes::from(head)), Err(error)]))
            }
        };
    }
    // A breakpoint holds the response here: the client has nothing of it, not its head.
    // Its request body goes on to the site meanwhile, and its stream is watched.
    if let Some(ruled) = ruled.as_deref() {
        let held_body = match &whole {
            Some(whole) => HeldBody::Whole(whole),
            None if too_large => HeldBody::TooLarge,
            None => HeldBody::None,
        };
        if let Some(holding) = crate::rules::apply::hold_response(ruled, &mut record, &mut answer, held_body) {
            let waiting = shared.holds.hold_as(holding);
            tokio::pin!(waiting);
            let decision = loop {
                tokio::select! {
                    decision = &mut waiting => break Some(decision),
                    _ = upload.step(&mut record), if upload.active() => {}
                    _ = out.cancelled() => break None,
                }
            };
            // Ended here, the client gets no answer: its stream is reset.
            if let Err(ended) = crate::rules::apply::response_released(shared, &mut record, &mut answer, decision, &mut whole, too_large, true) {
                out.reset(code::CANCEL);
                let _ = record.finish(ended.outcome());
                return;
            }
        }
    }
    let whole_response = whole.is_some();
    if let Some(whole) = whole {
        body = crate::upstream::body_from(whole);
    }
    if out.send_head(answer.status, for_client(&answer.headers), false).is_err() {
        let _ = record.finish(Outcome::Incomplete);
        return;
    }

    // `sending`: something is queued that the client's windows have not let out yet.
    let (mut sending, mut body_done, mut ended) = (true, false, false);
    let outcome = loop {
        if !sending && ended {
            break Outcome::Complete;
        }
        if !sending && body_done {
            // The stream ends with the site's trailers when it sent some (gRPC's status).
            let trailers = take_trailers(&res_trailers);
            let fields = for_client(&trailers);
            let queued = if fields.is_empty() { out.send_data(Bytes::new(), true) } else { out.send_trailers(fields) };
            record.response_trailers(trailers);
            if queued.is_err() {
                break Outcome::Incomplete;
            }
            (sending, ended) = (true, true);
        }
        tokio::select! {
            // As much as the client's windows allow, the rest when they open further.
            written = out.sent(), if sending => match written {
                Ok(()) => sending = false,
                // The client reset the stream or its connection is gone.
                Err(_) => break Outcome::Incomplete,
            },
            _ = out.cancelled(), if !sending => break Outcome::Incomplete,
            // One piece at a time: a slow client slows the site down instead of filling memory.
            piece = body.next(), if !sending && !body_done => match piece {
                Some(Ok(piece)) => {
                    // (A body that was read whole is on the record already, as it came.)
                    if !whole_response {
                        let _ = record.response_body(&piece);
                    }
                    if !piece.is_empty() {
                        if out.send_data(piece, false).is_err() {
                            break Outcome::Incomplete;
                        }
                        sending = true;
                    }
                }
                Some(Err(e)) => {
                    out.reset(code::INTERNAL_ERROR);
                    break Outcome::Failed(format!("the response body broke off: {e}"));
                }
                None => {
                    body_done = true;
                    record.response_done();
                }
            },
            _ = upload.step(&mut record), if upload.active() => {}
        }
    };
    // A response that is whole does not make the exchange whole: the request may not be.
    let mut outcome = outcome;
    if outcome == Outcome::Complete && !upload.recv.is_end_stream() && upload.recv.is_received() {
        // The client had sent all of it and the site answered without taking it all: what
        // was still held here belongs in the record like the rest. Nothing is waited for.
        while let Some(Ok(piece)) = upload.recv.data().await {
            let _ = record.request_body(&piece);
        }
        if upload.recv.is_end_stream() {
            note_request_trailers(&mut record, upload.recv.trailers());
            record.note(
                "the response ended before the request body had been passed on to the site in full: the site answered without waiting for it. \
                 The request body recorded is all the client sent, which is more than the site took",
            );
        }
    }
    if outcome == Outcome::Complete && !upload.recv.is_end_stream() {
        record.note(
            "the response ended before the request body had been sent in full: the site answered without waiting for it. \
             What is recorded of the request body is what had passed until then",
        );
        outcome = Outcome::Incomplete;
    }
    let _ = record.finish(outcome);
}
