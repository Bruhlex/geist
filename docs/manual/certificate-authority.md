# The certificate authority

To read HTTPS the proxy answers each TLS handshake with a certificate it issues on the
spot, signed by its own root CA. A client only accepts that if it trusts the root.

```
geist ca init                 # creates the CA, prints where ca.pem is
geist ca export --out ca.pem  # the public certificate, for another device or tool
geist ca install              # macOS: trust it in the login keychain (asks to confirm)
geist ca uninstall            # undo that
geist ca serve                # a page with the steps and the certificate over HTTP, for phones (see "Phones and other devices")
```

For phones, see [Phones and other devices](clients.md#phones-and-other-devices).

The CA lives in `~/Library/Application Support/geist/` (`--ca-dir` to change):
`ca.pem` is public, `ca.key` is the private key, mode `0600`. The key never leaves that
directory and no command prints it.

**What trusting it means:** whoever holds `ca.key` can impersonate any site to a client
that trusts `ca.pem`. `ca install` makes every program that uses the macOS keychain such a
client. Install it only on machines you use for this work, and run `ca uninstall` when
you are done. Tools with their own trust store take the certificate by flag instead and
need no install: `curl --cacert ca.pem`, `NODE_EXTRA_CA_CERTS=ca.pem`,
`REQUESTS_CA_BUNDLE=ca.pem`; Firefox and Java have their own import steps.

`run` creates the CA if there is none (as the last step of starting: a start that fails
leaves none behind). It does not check whether anything trusts it. A CA directory or key
file that other users of the machine can get at is warned about on stderr (`chmod 700`
the directory, `chmod 600` the key); a `ca.key` that is not the key of `ca.pem` is an
error.
