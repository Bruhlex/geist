# What the record does and does not promise

The request head in `raw/` and `http/` is what the client sent. Where the proxy could not
keep or reproduce something, the record says so instead of pretending:

- **HTTP/1 request heads are exact in `raw/`**: `raw/NNNNNN.reqhead` is the head byte for
  byte as it was received (spacing, line ends, the request line), also for a head the
  proxy refused. The `.txt` shows the header lines from those bytes under `>>> REQUEST
  (header lines as the client sent them; …)`; the line above them, `METHOD URL`, is the
  proxy's reading (the absolute URL), not the client's request line. On the way to the
  site, header order and the spelling of names are the client's; lines are sent as
  `Name: value` with CRLF, and an exchange whose client spaced them differently or ended
  lines with a bare LF carries a note saying so.
- **Hop-by-hop headers stay on the hop**: `Connection`, `Keep-Alive`, `Proxy-Connection`,
  `Proxy-Authorization`, `TE`, `Upgrade`, `Transfer-Encoding` and whatever the client
  named in `Connection` are not forwarded, and the exchange has a note naming the ones it
  lost (`not forwarded to the site: …`). `te: trailers` is forwarded on HTTP/2.
- **A request with both `Content-Length` and `Transfer-Encoding`** is refused with `400`
  (recorded), like other heads whose body length can be read two ways.
- **An HTTP/1.0 request** goes to the site as HTTP/1.1; noted on the exchange.
- **Trailers.** Response trailers (gRPC's `grpc-status`) are forwarded to the client and
  recorded (`res_trailers`, `<<< RESPONSE TRAILERS`); to an HTTP/1 client they can only
  follow a chunked body, otherwise a note says they were not sent. Request trailers are
  recorded (`req_trailers`) and **not sent on to the site**; the exchange has a note.
- **A response that ends before the request body was through** (a site that answers `413`
  without reading) is recorded `incomplete` with a note: the request in `raw/` is the part
  that had passed. On HTTP/2 there is one case apart: when the client had already sent its
  whole body (the proxy holds up to 256 KiB of a stream's body that the site has not taken
  yet), the record has all of it and the exchange is `complete`, with a note that the site
  answered without waiting for the body and took less than is recorded.
- **HTTP/2 request headers are the client's, in its order.** The proxy reads HTTP/2 at
  frame level itself: `req_headers` holds the fields of the HEADERS block exactly as they
  were on the wire, the pseudo-headers (`:method`, `:authority`, `:scheme`, `:path`) first
  and in the client's order, a name as often as it was sent, and
  `req_headers_normalised` is `false`. (Sessions recorded by an earlier build have `true`
  there and say `header order normalised by the HTTP/2 server`.) The site gets the fields
  in that order without the pseudo-headers; several lines of one name leave together, and
  the exchange has a note when that moved one.
- **Response header names are lower-cased** and grouped by name: that is how the upstream
  client returns them (`res_headers_normalised` is always true). Toward an HTTP/1 client
  the proxy also declares the framing anew (`content-length` or `transfer-encoding:
  chunked`) and uses the standard reason phrase.
- **Repeated headers that were not adjacent** (`Cookie`, something else, `Cookie`) reach
  the site next to each other, spelled like the first: the upstream client keys headers by
  name. The exchange carries a note naming the header.
- **A chunked upload** is forwarded chunked by the upstream client with its own
  `transfer-encoding: chunked` line; noted on the exchange. `Expect: 100-continue` is
  answered by the proxy itself; noted.
- **No translation between HTTP versions.** A request arrives at the site in the version
  the client spoke.
