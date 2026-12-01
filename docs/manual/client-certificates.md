# Client certificates

A site that asks its clients for a certificate (mutual TLS) is given the one configured for
its host:

```
geist run --client-cert '*.api.shop.example=certs/client.pem,certs/client-key.pem'
```

```
client cert  *.api.shop.example → CN=shop-tester (certs/client.pem), sent when a site asks for one
```

`CERT.pem` is the certificate, followed by those of its chain when there are any;
`KEY.pem` its private key in PKCS#8 (`-----BEGIN PRIVATE KEY-----`; `openssl pkcs8
-topk8 -nocrypt -in key.pem -out key8.pem` converts another form). The key file must be
its owner's alone (`0600`): one that its group or others may read stops the start, and
so does a key that is not PKCS#8, a certificate that cannot be read, or a key and a
certificate that do not belong together. Both are read once, at start. The pattern is an
exact name or `*.suffix` (any name below it); the first pattern that names a host is its,
and a certificate is offered to the hosts its pattern names and to no other — over TLS
only, and only when the site asks for one (nothing of the ClientHello changes with it).

It goes out with the identity the request goes out with. The mirror carries it: a
mirror for a host a certificate is for is rehearsed with the certificate as well, and is
called `mirrored` only when its hello is still the client's. Should it not be, the request
goes out as the nearest profile of the client's family with the certificate, and the
identity's reason says so. A fixed profile and the plain client carry it too. The record
of each request that offered one says which, in a note:
`client certificate CN=shop-tester (certs/client.pem), for hosts matching *.api.shop.example
(--client-cert), was offered on this request's TLS connection to a.api.shop.example: the
site gets it when it asks for one` — the upstream library does not say whether the site
asked, so "offered" is all that is claimed. A request that failed says the same in its
error. What the proxy sends by other means does not carry it, and says so in a note: an
upgrade (WebSocket: the proxy's own TLS client), and HTTP/3 over QUIC (`--h3-upstream
quic`). The ALPN probe does not offer it either; a site that will not finish a handshake
without one is then offered both HTTP versions, as when a probe fails.
