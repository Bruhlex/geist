//! HTTP/2 from the client, served by the proxy's own frame-level server (`h2srv`). Each
//! stream is one exchange, sent to the site over HTTP/2 as well, on the path every client
//! stream takes ([`crate::listener::serve_stream`]).
//!
//! A request's fields are recorded exactly as they were on the wire: the pseudo-headers
//! first, in the client's order, then the others in the client's order, a name as often as
//! it was sent. They go to the upstream client in that order, without the pseudo-headers.

use std::io;
use std::sync::Arc;

use bytes::Bytes;

use crate::h2srv::{Connection, FrameLog, RecvBody, Request, Respond, code};
use crate::http1::Header;
use crate::listener::{ConnCtx, Io, Reset, StreamBody, StreamOut, StreamProto, StreamRequest, host_of, identify};
use crate::upstream::ClientIdentity;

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
            // A reverse proxy's requests go to its target, whatever they name.
            let host = match &ctx.reverse {
                Some(listening) => listening.spec.target.host.clone(),
                None => host_of(named.as_deref().unwrap_or(authority)),
            };
            let deciding = identify(ctx, conn, Some((&request.client, request.stream)), user_agent.as_deref(), &host);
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

/// The HTTP/2 server's stream halves as the shared path takes them.
impl StreamBody for RecvBody {
    fn data(&mut self) -> impl std::future::Future<Output = Option<io::Result<Bytes>>> + Send + '_ {
        RecvBody::data(self)
    }

    fn trailers(&mut self) -> Vec<Header> {
        RecvBody::trailers(self)
    }

    fn is_received(&self) -> bool {
        RecvBody::is_received(self)
    }

    fn is_end_stream(&self) -> bool {
        RecvBody::is_end_stream(self)
    }

    fn park(&mut self, parked: bool) {
        RecvBody::park(self, parked);
    }
}

impl StreamOut for Respond {
    fn send_head(&mut self, status: u16, headers: Vec<Header>, end_stream: bool) -> io::Result<()> {
        Respond::send_head(self, status, headers, end_stream)
    }

    fn send_data(&mut self, data: Bytes, end_stream: bool) -> io::Result<()> {
        Respond::send_data(self, data, end_stream)
    }

    fn send_trailers(&mut self, trailers: Vec<Header>) -> io::Result<()> {
        Respond::send_trailers(self, trailers)
    }

    fn sent(&self) -> impl std::future::Future<Output = io::Result<()>> + Send + '_ {
        Respond::sent(self)
    }

    fn cancelled(&self) -> impl std::future::Future<Output = io::Error> + Send + '_ {
        Respond::cancelled(self)
    }

    fn reset(&mut self, why: Reset) {
        Respond::reset(
            self,
            match why {
                Reset::Cancel => code::CANCEL,
                Reset::Internal => code::INTERNAL_ERROR,
            },
        );
    }
}

/// One stream: one request and its response, on the path every client stream takes.
async fn stream(request: Request, authority: &str, ctx: &ConnCtx, identity: Option<Arc<ClientIdentity>>) {
    let Request { stream, headers, body, respond, .. } = request;
    let request = StreamRequest { stream: u64::from(stream), headers, body, out: respond, proto: StreamProto::H2 };
    crate::listener::serve_stream(request, authority, ctx, identity).await
}
