//! The connections `quinn` brings: each is matched with what the demux learnt of it before
//! `quinn` saw it, given its place among the proxy's connections (or a Retry first, under
//! load), its record and its certificate, and served: HTTP/3 through `h3`, every request on
//! the path all client streams take.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::json;

use super::streams::{Conn, H3Body, H3Out, Stopped, fields_of};
use super::{Pending, QuicSide, RETRY_WHEN_HANDSHAKING, Source, Via};
use crate::http1::Header;
use crate::listener::{ConnCtx, Owner, Shared, StreamProto, StreamRequest, host_of, identify, serve_stream};
use crate::upstream::ClientIdentity;

/// How often a connection looks whether its client sends from another address now.
const PATH_LOOK: Duration = Duration::from_millis(250);

/// A connection's place among the proxy's client connections and its part of its client's
/// share (given back when they are dropped).
pub(crate) struct Place {
    pub _share: crate::wg::stack::Share,
    pub _permit: tokio::sync::OwnedSemaphorePermit,
}

/// A handshake under way, counted until it is over, however it ends.
struct Handshaking(Arc<QuicSide>);

impl Handshaking {
    fn new(side: &Arc<QuicSide>) -> Handshaking {
        side.lock().handshaking += 1;
        Handshaking(side.clone())
    }
}

impl Drop for Handshaking {
    fn drop(&mut self) {
        let mut st = self.0.lock();
        st.handshaking = st.handshaking.saturating_sub(1);
    }
}

/// A connection that is being served: when it is over, its packets' counts are said and
/// its ways back let go of.
struct Serving {
    side: Arc<QuicSide>,
    id: u64,
    wire: Arc<super::Wire>,
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.wire.finish();
        self.side.gone(self.id);
    }
}

impl QuicSide {
    /// The configuration a connection is answered with: the endpoint's, with `leaf` (and the
    /// CA after it) as its certificate, `h3`, TLS 1.3, and no session tickets — so no 0-RTT
    /// ever.
    fn server_config(&self, leaf: Arc<rustls::sign::CertifiedKey>) -> Result<quinn::ServerConfig, String> {
        let mut tls = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(crate::tls::OneCertificate(leaf)));
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.send_tls13_tickets = 0;
        tls.max_early_data_size = 0;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|e| e.to_string())?;
        let mut config = self.base.clone();
        config.crypto = Arc::new(crypto);
        Ok(config)
    }

    /// One line in the index for a connection that was refused.
    fn refused(&self, client: SocketAddr, why: &str) {
        if !self.session.recording() {
            return;
        }
        let line = json!({"kind": "quic", "t": crate::render::index_time(self.session.now()), "client": client.to_string(), "reason": why, "conn": null});
        let _ = self.session.append(&line, false);
    }
}

/// Takes the connections `quinn` brings, until the proxy stops.
pub(super) async fn accept(side: Arc<QuicSide>) {
    while let Some(incoming) = side.endpoint.accept().await {
        let Some(shared) = side.shared() else {
            incoming.ignore();
            continue;
        };
        let client = incoming.remote_address();
        // What the demux decided to read, by the client and the connection ID it began with
        // (which a Retry does not change for `quinn`).
        let Some(mut pending) = side.take_pending(client, &incoming.orig_dst_cid()) else {
            incoming.ignore();
            continue;
        };
        // A client that came back with the token of a Retry has proven its address.
        if incoming.remote_address_validated() {
            side.prove(client, pending.local.ip());
        }
        if !incoming.remote_address_validated() && incoming.may_retry() && side.handshaking() >= RETRY_WHEN_HANDSHAKING {
            pending.retried = true;
            side.put_back(pending);
            let _ = incoming.retry();
            continue;
        }
        let source = Source::of(&pending.via, client);
        let Some(place) = side.place(&shared, source) else {
            incoming.refuse();
            side.refused(
                client,
                &format!(
                    "refused (CONNECTION_REFUSED): the proxy serves {} client connections at once, a device or address at most {}, and that many are open",
                    shared.limits.max_connections,
                    crate::wg::stack::per_peer(shared.limits.max_connections)
                ),
            );
            continue;
        };
        let handshaking = Handshaking::new(&side);
        let (serving, tasks) = (side.clone(), shared.clone());
        tasks.tasks.spawn(async move {
            serve(serving, shared, incoming, pending, place, handshaking).await;
        });
    }
}

/// A TLS alert of the client's, as a CONNECTION_CLOSE carries it (0x100 and the alert).
fn alert_of(close: &quinn::ConnectionClose) -> Option<String> {
    let code = u64::from(close.error_code);
    (0x100..0x200).contains(&code).then(|| format!("{:?}", rustls::AlertDescription::from((code - 0x100) as u8)))
}

/// Serves one connection: its handshake, then its requests, until it ends.
async fn serve(side: Arc<QuicSide>, shared: Arc<Shared>, incoming: quinn::Incoming, pending: Pending, place: Place, handshaking: Handshaking) {
    let Pending { via, client, local, opened, wire, retried, .. } = pending;
    let record = side.record_of(&shared, &via, client, local, &opened);
    let _closing = record.closing();
    // Dropped before `_closing`: the place is given back before the record says the
    // connection ended, so whoever reads that end may take the place again.
    let _place = place;
    if retried {
        record.quic_retry();
    }
    wire.attach(record.clone());

    let tunnel = matches!(via, Via::Tunnel { .. });
    let (peer, asked) = match &via {
        Via::Tunnel { name, asked, .. } => (Some(name.clone()), asked.clone()),
        Via::Listener(_) => (None, None),
    };
    let sni = opened.hello.sni();
    let host = local.ip().to_string();
    // The site: the name the hello gives; for a device, without one, the name it asked the
    // proxy's DNS for, without that its address.
    let site = if tunnel { crate::tls::site_of(&host, sni.as_deref(), asked.as_deref()).to_string() } else { sni.clone().unwrap_or_else(|| host.clone()) };
    let leaf = match (&sni, asked.as_deref()) {
        (None, Some(name)) if tunnel => shared.ca.leaf_at(name, local.ip()),
        _ => shared.ca.leaf(sni.as_deref().unwrap_or(&host)),
    };
    let config = match side.server_config(leaf.clone()) {
        Ok(config) => config,
        Err(why) => {
            incoming.refuse();
            return record.handshake_failed(&why);
        }
    };
    let connecting = match incoming.accept_with(Arc::new(config)) {
        Ok(connecting) => connecting,
        Err(e) => return record.handshake_failed(&e.to_string()),
    };
    let conn = match tokio::time::timeout(shared.limits.handshake, connecting).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(quinn::ConnectionError::ConnectionClosed(close))) => {
            if let Some(alert) = alert_of(&close) {
                record.alert("in", &alert);
            }
            return record.handshake_failed(&format!("the client closed the connection: {close}"));
        }
        Ok(Err(e)) => return record.handshake_failed(&e.to_string()),
        Err(_) => return record.handshake_failed("the client did not finish the handshake"),
    };
    drop(handshaking);
    // The handshake is through: the client got what was sent to its address.
    side.prove(client, local.ip());
    let chain: Vec<&[u8]> = leaf.cert.iter().map(|der| der.as_ref()).collect();
    // QUIC is TLS 1.3 and nothing else.
    record.handshake_done_chain(Some("h3"), &chain, Some(0x0304));
    let id = side.live(conn.clone(), tunnel, wire.clone(), (client, local.ip()));
    let _serving = Serving { side: side.clone(), id, wire };

    let ctx = ConnCtx {
        // At the `--h3` listener the client is the launched browser: its requests for the
        // proxy itself go nowhere ([`crate::listener::is_the_proxy`]).
        transparent: !tunnel,
        shared: shared.clone(),
        client: client.to_string(),
        // A UDP client's process is not looked for.
        owner: Arc::new(Owner::new(client, None)),
        local_ok: crate::tls::local_targets_allowed(shared.local_targets, client.ip()),
        // A device chose the address; a launched browser was sent here by its resolver rule,
        // and its requests go where the names they are for resolve.
        chosen: if tunnel { crate::tls::chosen_address(&host, &site, local.port()) } else { None },
        notes: Arc::default(),
        conn: Some(record.clone()),
        identity: None,
        peer,
        asked,
        throttle: Arc::default(),
        reverse: None,
    };
    let authority = crate::listener::authority_for("https", &site, if tunnel { local.port() } else { 443 });
    let stopped = Stopped::default();
    let mut builder = h3::server::builder();
    builder.max_field_section_size(crate::h2srv::MAX_HEADER_LIST as u64);
    let built = builder.build::<Conn, Bytes>(Conn::new(conn.clone(), stopped.clone()));
    let Ok(Ok(mut h3)) = tokio::time::timeout(shared.limits.handshake, built).await else { return };
    // Decided with the first request, which has the client's User-Agent.
    let decided: Arc<tokio::sync::OnceCell<Option<Arc<ClientIdentity>>>> = Arc::default();
    let mut path = tokio::time::interval(PATH_LOOK);
    let mut remote = client;
    loop {
        tokio::select! {
            accepted = h3.accept() => match accepted {
                Ok(Some(resolver)) => {
                    let (ctx, authority, decided, stopped, conn) = (ctx.clone(), authority.clone(), decided.clone(), stopped.clone(), conn.clone());
                    shared.tasks.spawn(async move { request(resolver, &ctx, &authority, decided, stopped, conn).await });
                }
                _ => break,
            },
            // A client that moved (`quinn` followed it): its packets are logged there too.
            _ = path.tick() => {
                let now = conn.remote_address();
                if now != remote {
                    remote = now;
                    side.moved(id, now, local.ip());
                }
            }
        }
    }
}

/// The fields of a request as `h3` hands it over: the pseudo-headers (made from its URI, in
/// the order RFC 9114 lists them: the client's is not known), then the others in the map's
/// order.
fn request_fields(request: &http::Request<()>) -> Vec<Header> {
    let uri = request.uri();
    let mut fields = vec![Header::new(":method", request.method().as_str().as_bytes())];
    if let Some(scheme) = uri.scheme_str() {
        fields.push(Header::new(":scheme", scheme.as_bytes()));
    }
    if let Some(authority) = uri.authority() {
        fields.push(Header::new(":authority", authority.as_str().as_bytes()));
    }
    fields.push(Header::new(":path", uri.path_and_query().map_or("/", |p| p.as_str()).as_bytes()));
    fields.extend(fields_of(request.headers()));
    fields
}

/// One request stream: its head, then the shared path.
async fn request(resolver: h3::server::RequestResolver<Conn, Bytes>, ctx: &ConnCtx, authority: &str, decided: Arc<tokio::sync::OnceCell<Option<Arc<ClientIdentity>>>>, stopped: Stopped, conn: quinn::Connection) {
    let limits = ctx.shared.limits;
    let Ok(Ok((head, stream))) = tokio::time::timeout(limits.head, resolver.resolve_request()).await else { return };
    let id = stream.id().into_inner();
    let (send, recv) = stream.split();
    let headers = request_fields(&head);
    // With its first request the client has said all its identity towards sites is made
    // from; the connection's line goes into the index then.
    let identity = decided
        .get_or_init(|| async {
            let record = ctx.conn.as_ref()?;
            // Over QUIC every request is the plain client's, whoever the client is.
            if ctx.shared.h3_upstream == crate::H3Upstream::Quic {
                let identity = ctx.shared.upstream.plain_quic();
                record.identity(identity.kind(), None, identity.why());
                record.described();
                return Some(identity);
            }
            let user_agent = head.headers().get("user-agent").map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
            let named = head.uri().authority().map(|a| a.as_str().to_string()).unwrap_or_else(|| authority.to_string());
            let host = host_of(&format!("https://{named}/"));
            let identity = identify(&ctx, record, None, user_agent.as_deref(), &host).await;
            record.described();
            Some(identity)
        })
        .await
        .clone();
    let mut body = H3Body::new(recv);
    // A GET or HEAD has no body, nearly always: its stream ends with its head, and that is
    // waited for, so that it goes on as a request without one.
    if head.method() == http::Method::GET || head.method() == http::Method::HEAD {
        let _ = tokio::time::timeout(limits.head, body.settle()).await;
    }
    let out = H3Out::start(send, stopped.take(id), conn, &ctx.shared.tasks);
    serve_stream(StreamRequest { stream: id, headers, body, out, proto: StreamProto::H3 }, authority, ctx, identity).await;
}
