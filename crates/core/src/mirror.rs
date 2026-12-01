//! The mirror: an upstream identity built from what a client showed of itself.
//!
//! [`build`] turns a captured ClientHello (and, on HTTP/2, the client's SETTINGS,
//! WINDOW_UPDATE, PRIORITY frames and first HEADERS) into options for the upstream library
//! (`wreq` 0.16.1 on BoringSSL: `wreq::tls::TlsOptions`, `wreq::http2::Http2Options`), or
//! says what stands in the way. What it returns as [`Built::Mirrored`] is a candidate, not
//! yet a claim: before an exchange is labelled `mirrored`, the upstream side sends one
//! ClientHello made from these very options to a listener of its own on loopback and
//! compares it with the client's ([`difference`]). The label is therefore measured, not
//! derived from what the options are believed to do.
//!
//! # From the ClientHello to `TlsOptions`
//!
//! | Part of the hello | Option | Notes |
//! |---|---|---|
//! | cipher suites, in order | `cipher_list` (names joined by `:`), `preserve_tls13_cipher_list(true)` | only suites BoringSSL (as patched for wreq) has a name for: [`cipher`]. No name: not mirrored (LibreSSL's and OpenSSL's `0x00ff`, CCM, ARIA, Camellia, DHE-DSS, …). BoringSSL writes the TLS 1.3 suites first; a client that mixes them fails the rehearsal. |
//! | GREASE (cipher, extensions first and last, group, version, key share) | `grease_enabled` | all or nothing, at BoringSSL's places. Another pattern: not mirrored. The GREASE values themselves are random per connection, for the client and for us. |
//! | extension order | `extension_permutation` (the client's order, GREASE and padding left out), `permute_extensions(false)` | exact order, so JA3 is equal even for Chrome, which shuffles per connection. An extension BoringSSL does not know (e.g. 22 encrypt_then_mac, 49 post_handshake_auth, 50 signature_algorithms_cert, 17 status_request_v2): not mirrored. |
//! | server_name (0) | `tls_sni(false)` on the client for a hello without one | the upstream library names the host of the request's URL, so a mirror holds for requests to the host the client named and for no other ([`Mirror::sni`]). A client that named none is mirrored without a name, to whatever host. |
//! | supported_groups (10) | `curves_list` | [`group`]: P-256/384/521, X25519, X25519MLKEM768, X25519Kyber768Draft00, P256Kyber768Draft00, MLKEM1024, ffdhe2048/3072. Others (X448, brainpool, secp256k1, ffdhe4096+): not mirrored. |
//! | key_share (51) groups | `key_shares` | same groups as above; the keys are ours. |
//! | signature_algorithms (13) | `sigalgs_list` | [`sigalg`]. Others (ed448, rsa_pss_pss_*, SHA-224, DSA): not mirrored. |
//! | ALPN (16) | `alpn_protocols` | `h2`, `http/1.1`, `h3` only. The list goes out as the client sent it, which is why a mirrored request does not force its HTTP version (see `upstream.rs`). |
//! | ALPS (17513 / 17613) | `alps_protocols`, `alps_use_new_codepoint` | |
//! | supported_versions (43) | `min_tls_version`, `max_tls_version` | a contiguous range of TLS 1.0–1.3. |
//! | compress_certificate (27) | `certificate_compressors` | zlib, brotli, zstd, in the client's order. |
//! | psk_key_exchange_modes (45) | `psk_dhe_ke` | `[psk_dhe_ke]` or absent. `[psk_ke, psk_dhe_ke]` (OpenSSL): not mirrored. |
//! | record_size_limit (28) | `record_size_limit` | |
//! | delegated_credential (34) | `delegated_credentials` | |
//! | status_request (5) | `enable_ocsp_stapling` | |
//! | signed_certificate_timestamp (18) | `enable_signed_cert_timestamps` | |
//! | session_ticket (35) | `session_ticket` | sent empty: there is no session to offer. |
//! | renegotiation_info (65281) | `renegotiation` | |
//! | encrypted_client_hello (65037) | `enable_ech_grease`, `aes_hw_override` | the placeholder BoringSSL sends when it has no ECH configuration (HKDF-SHA256, AES-128-GCM or ChaCha20 as the client has it, a payload of 144, 176, 208 or 240 bytes drawn per connection). Anything else in that extension — a real ECH offer, another library's placeholder: not mirrored. |
//! | extended_master_secret (23), ec_point_formats (11) | none | BoringSSL always sends them; a hello without: not mirrored. |
//! | padding (21) | none | BoringSSL pads a hello of 256 to 511 bytes to 512, by its own rule; checked by the rehearsal. Where the ECH placeholder's random length decides whether the hello is under 512 bytes (Chrome before its post-quantum key share, with a short host name), the same client is padded on one connection and not on the next: what the site sees cannot be promised, so it is not mirrored. |
//! | pre_shared_key (41), early_data (42) | none | a session of the client's own cannot be offered in its name: not mirrored. And the mirror never resumes: `pre_shared_key(false)`, so no session is kept and no second connection to a site carries extension 41 where the client's did not. |
//! | the first record's version, legacy_version, compression methods, session id length | none | BoringSSL's; checked by the rehearsal. |
//! | the random, the session id's and the key shares' bytes, the GREASE values | none | random by nature. |
//!
//! # From the HTTP/2 facts to `Http2Options`
//!
//! | What the client sent | Option | Notes |
//! |---|---|---|
//! | SETTINGS ids 1–6, 8, 9 and their values | `header_table_size`, `enable_push`, `max_concurrent_streams`, `initial_window_size`, `max_frame_size`, `max_header_list_size`, `enable_connect_protocol`, `no_rfc7540_priorities` | another id, or one named twice: not mirrored. The library always sends INITIAL_WINDOW_SIZE (4): a client without it is not mirrored. |
//! | their order | `settings_order` | |
//! | WINDOW_UPDATE on stream 0 | `initial_connection_window_size(65535 + increment)` | none sent: 65535, and the library sends none either. An increment below 32767 is one the library keeps to itself (it announces window only from half of 65535 on): not mirrored. |
//! | PRIORITY frames | `priorities` | one per stream at most. |
//! | the priority in the first HEADERS | `headers_stream_dependency` | |
//! | pseudo-header order | `headers_pseudo_order` | of a request with `:method`, `:authority`, `:scheme` and `:path`. |
//! | the first stream's id | `initial_stream_id` | |
//!
//! Not captured, so not mirrored and not claimed: HPACK choices (what is indexed, Huffman),
//! frame sizes and timing, later SETTINGS and WINDOW_UPDATE frames, TCP and IP.

use std::borrow::Cow;

use geist_fingerprint::{ClientHello, is_grease};
use wreq::http2::{Http2Options, Priorities, Priority as H2Priority, PseudoId, PseudoOrder, SettingId, SettingsOrder, StreamDependency, StreamId};
use wreq::tls::compress::CertificateCompressor;
use wreq::tls::{AlpnProtocol, AlpsProtocol, ExtensionType, KeyShare, TlsOptions, TlsVersion};
use wreq_util::Profile;
use wreq_util::emulate::compress::{BrotliCompressor, ZlibCompressor, ZstdCompressor};

use crate::connstore::ClientFacts;
use crate::h2srv::ClientH2;

/// A client's identity as options for the upstream library.
#[derive(Debug, Clone)]
pub(crate) struct Mirror {
    pub tls: TlsOptions,
    /// `None` for a client that speaks HTTP/1.
    pub h2: Option<Http2Options>,
    /// The site the client's hello names. The upstream library names the host of the URL a
    /// request is for: the mirror is the client's hello for requests to this host only.
    /// `None`: the client named no site, and the mirror names none, whatever the host.
    pub sni: Option<String>,
    /// The ALPN list of the client's hello, as the site is offered it.
    pub alpn: Vec<String>,
}

pub(crate) enum Built {
    /// Boxed: the options are large beside the other two.
    Mirrored(Box<Mirror>),
    Nearest { profile: Profile, name: String, why: String },
    Plain { why: String },
}

/// The BoringSSL name of a cipher suite, as `cipher_list` takes it.
fn cipher(id: u16) -> Option<&'static str> {
    Some(match id {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xc009 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        0xc00a => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        0xc013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xc014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0xc023 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        0xc024 => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        0xc027 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        0xc028 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        0xc008 => "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
        0xc012 => "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
        0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256",
        0x009d => "TLS_RSA_WITH_AES_256_GCM_SHA384",
        0x002f => "TLS_RSA_WITH_AES_128_CBC_SHA",
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
        0x003c => "TLS_RSA_WITH_AES_128_CBC_SHA256",
        0x003d => "TLS_RSA_WITH_AES_256_CBC_SHA256",
        0x000a => "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        0x0033 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
        0x0039 => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
        0x0067 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
        0x006b => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
        0x009e => "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        0x009f => "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        _ => return None,
    })
}

/// A group as `curves_list` names it and as a key share.
fn group(id: u16) -> Option<(&'static str, KeyShare)> {
    Some(match id {
        23 => ("P-256", KeyShare::P256),
        24 => ("P-384", KeyShare::P384),
        25 => ("P-521", KeyShare::P521),
        29 => ("X25519", KeyShare::X25519),
        4588 => ("X25519MLKEM768", KeyShare::X25519_MLKEM768),
        0x6399 => ("X25519Kyber768Draft00", KeyShare::X25519_KYBER768_DRAFT00),
        0xfe32 => ("P256Kyber768Draft00", KeyShare::P256_KYBER768_DRAFT00),
        0x0202 => ("MLKEM1024", KeyShare::MLKEM1024),
        256 => ("ffdhe2048", KeyShare::FFDHE2048),
        257 => ("ffdhe3072", KeyShare::FFDHE3072),
        _ => return None,
    })
}

/// A signature algorithm as `sigalgs_list` names it.
fn sigalg(id: u16) -> Option<&'static str> {
    Some(match id {
        0x0201 => "rsa_pkcs1_sha1",
        0x0401 => "rsa_pkcs1_sha256",
        0x0501 => "rsa_pkcs1_sha384",
        0x0601 => "rsa_pkcs1_sha512",
        0x0203 => "ecdsa_sha1",
        0x0403 => "ecdsa_secp256r1_sha256",
        0x0503 => "ecdsa_secp384r1_sha384",
        0x0603 => "ecdsa_secp521r1_sha512",
        0x0804 => "rsa_pss_rsae_sha256",
        0x0805 => "rsa_pss_rsae_sha384",
        0x0806 => "rsa_pss_rsae_sha512",
        0x0807 => "ed25519",
        _ => return None,
    })
}

fn version(v: u16) -> Option<TlsVersion> {
    Some(match v {
        0x0301 => TlsVersion::TLS_1_0,
        0x0302 => TlsVersion::TLS_1_1,
        0x0303 => TlsVersion::TLS_1_2,
        0x0304 => TlsVersion::TLS_1_3,
        _ => return None,
    })
}

/// The extensions BoringSSL can be made to send, or sends anyway.
const KNOWN_EXTENSIONS: [u16; 20] = [0, 5, 10, 11, 13, 16, 18, 21, 23, 27, 28, 34, 35, 43, 45, 51, 17513, 17613, 65037, 65281];

fn names<T: Copy + Into<u32>>(what: &str, ids: &[T], name: impl Fn(T) -> Option<&'static str>) -> Result<String, String> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        out.push(name(*id).ok_or_else(|| format!("{what} 0x{:04x} is not one the upstream library can offer", (*id).into()))?);
    }
    Ok(out.join(":"))
}

/// Where a GREASE value may stand in a list for the hello to be BoringSSL's: first and
/// nowhere else, or nowhere. Returns the list without it.
fn degreased(what: &str, values: &[u16], grease: bool) -> Result<Vec<u16>, String> {
    let rest: Vec<u16> = values.iter().copied().filter(|v| !is_grease(*v)).collect();
    let found = values.len() - rest.len();
    let as_boringssl = if grease { found == 1 && values.first().is_some_and(|v| is_grease(*v)) } else { found == 0 };
    // An absent list has no place for one.
    if as_boringssl || (grease && values.is_empty()) {
        Ok(rest)
    } else {
        Err(format!("GREASE in the {what} is not where the upstream library puts it (first, once, and only together with the others)"))
    }
}

/// The TLS options that should make BoringSSL send this hello, or the first thing in it
/// that no option expresses.
pub(crate) fn tls_options(hello: &ClientHello) -> Result<TlsOptions, String> {
    let has = |id: u16| hello.extensions.iter().any(|e| e.id == id);
    if has(41) {
        return Err("the hello offers a session of the client's own (pre_shared_key): it cannot be offered to the site in the client's name".into());
    }
    if has(42) {
        return Err("the hello announces early data (0-RTT), which the proxy cannot send in the client's name".into());
    }

    let grease = hello.cipher_suites.iter().any(|c| is_grease(*c));
    let ciphers = degreased("cipher suites", &hello.cipher_suites, grease)?;
    let cipher_list = names("cipher suite", &ciphers, cipher)?;

    // Extensions: GREASE first and last (before padding), as BoringSSL has it, or none.
    let ids: Vec<u16> = hello.extensions.iter().map(|e| e.id).collect();
    let body: Vec<u16> = ids.iter().copied().filter(|id| *id != 21).collect();
    let greased: Vec<usize> = body.iter().enumerate().filter(|(_, id)| is_grease(**id)).map(|(at, _)| at).collect();
    let as_boringssl = if grease { greased == [0, body.len().saturating_sub(1)] && body.len() >= 2 } else { greased.is_empty() };
    if !as_boringssl {
        return Err("GREASE among the extensions is not where the upstream library puts it (first and last, and only together with a GREASE cipher suite)".into());
    }
    let order: Vec<u16> = body.into_iter().filter(|id| !is_grease(*id)).collect();
    for (at, id) in order.iter().enumerate() {
        if !KNOWN_EXTENSIONS.contains(id) {
            let name = geist_fingerprint::extension_name(*id).map(|n| format!(" ({n})")).unwrap_or_default();
            return Err(format!("extension {id}{name} is not one the upstream library sends"));
        }
        if order[..at].contains(id) {
            return Err(format!("extension {id} is in the hello twice"));
        }
    }
    for always in [23u16, 11] {
        // ec_point_formats goes with the TLS 1.2 ECDHE suites; a TLS 1.3-only hello has none.
        if !has(always) && (always == 23 || ciphers.iter().any(|c| c >> 8 == 0xc0 || c >> 8 == 0xcc)) {
            let name = geist_fingerprint::extension_name(always).unwrap_or("?");
            return Err(format!("the hello has no {name} extension, which the upstream library always sends"));
        }
    }

    let mut builder = TlsOptions::builder()
        .grease_enabled(grease)
        .permute_extensions(false)
        .extension_permutation(order.iter().map(|id| ExtensionType::from(*id)).collect::<Vec<_>>())
        .preserve_tls13_cipher_list(true)
        .cipher_list(cipher_list)
        // No session is kept, none is offered: every connection to a site begins like the
        // client's own, without pre_shared_key.
        .pre_shared_key(false)
        .session_ticket(has(35))
        .enable_ocsp_stapling(has(5))
        .enable_signed_cert_timestamps(has(18))
        .enable_ech_grease(has(65037))
        .renegotiation(has(65281));

    if let Some(ech) = hello.extensions.iter().find(|e| e.id == 65037) {
        let aead = ech_placeholder(&ech.data).ok_or(
            "the encrypted_client_hello extension is not the placeholder the upstream library sends (a real ECH offer, or another library's)",
        )?;
        // BoringSSL takes AES-128-GCM for it where it believes AES to be fast, ChaCha20 where not.
        builder = builder.aes_hw_override(aead == 1);
        // The placeholder's length is drawn for each connection, and BoringSSL pads a hello
        // of 256 to 511 bytes: when the draw decides on which side of that the hello falls,
        // no two connections of this client need look alike.
        let padding = hello.extensions.iter().find(|e| e.id == 21).map_or(0, |e| 4 + e.data.len());
        let fixed = hello.raw.len() - padding - ech.data.len();
        let (shortest, longest) = (fixed + ECH_FIXED + ECH_PAYLOADS[0], fixed + ECH_FIXED + ECH_PAYLOADS[3]);
        let padded = |len: usize| len > 0xff && len < 0x200;
        if padded(shortest) != padded(longest) {
            return Err(format!(
                "whether this hello is padded depends on a length drawn anew for every connection (the ECH placeholder: the hello is {shortest} to \
                 {longest} bytes without padding, and padded below 512): the site cannot be promised the same extensions"
            ));
        }
    }

    // Versions.
    let versions = if has(43) { degreased("supported versions", &hello.supported_versions(), grease)? } else { vec![hello.legacy_version] };
    let (Some(max), Some(min)) = (versions.iter().max().copied(), versions.iter().min().copied()) else {
        return Err("the hello supports no TLS version".into());
    };
    let (Some(max_version), Some(min_version)) = (version(max), version(min)) else {
        return Err(format!("the hello offers a TLS version the upstream library does not speak (0x{min:04x}–0x{max:04x})"));
    };
    if has(43) != (max >= 0x0304) {
        return Err("supported_versions is there without TLS 1.3, or TLS 1.3 without it: not what the upstream library sends".into());
    }
    builder = builder.min_tls_version(min_version).max_tls_version(max_version);

    // Groups and key shares.
    if has(10) {
        let groups = degreased("supported groups", &hello.groups(), grease)?;
        builder = builder.curves_list(names("group", &groups, |id| group(id).map(|g| g.0))?);
    }
    if has(51) {
        let shares = degreased("key shares", &hello.key_share_groups(), grease)?;
        let mut key_shares = Vec::with_capacity(shares.len());
        for id in &shares {
            key_shares.push(group(*id).ok_or_else(|| format!("a key share for group 0x{id:04x} is not one the upstream library can make"))?.1);
        }
        builder = builder.key_shares(key_shares);
    }
    if has(13) {
        builder = builder.sigalgs_list(names("signature algorithm", &hello.signature_algorithms(), sigalg)?);
    }
    if has(34) {
        builder = builder.delegated_credentials(names("delegated-credential signature algorithm", &hello.delegated_credentials(), sigalg)?);
    }
    if has(28) {
        builder = builder.record_size_limit(hello.record_size_limit().ok_or("the record_size_limit extension is not two bytes")?);
    }
    builder = match hello.psk_modes().as_slice() {
        [] if !has(45) => builder.psk_dhe_ke(false),
        [1] => builder.psk_dhe_ke(true),
        modes => return Err(format!("psk_key_exchange_modes {modes:?} is not what the upstream library sends (psk_dhe_ke alone, or nothing)")),
    };
    if has(27) {
        let mut compressors: Vec<&'static dyn CertificateCompressor> = Vec::new();
        for algorithm in hello.cert_compression() {
            compressors.push(match algorithm {
                1 => &ZlibCompressor,
                2 => &BrotliCompressor,
                3 => &ZstdCompressor,
                other => return Err(format!("certificate compression algorithm {other} is not one the upstream library has")),
            });
        }
        builder = builder.certificate_compressors(compressors);
    }
    if let Some((codepoint, protocols)) = hello.alps() {
        let mut alps = Vec::with_capacity(protocols.len());
        for protocol in &protocols {
            alps.push(match protocol.as_str() {
                "h2" => AlpsProtocol::HTTP2,
                "http/1.1" => AlpsProtocol::HTTP1,
                "h3" => AlpsProtocol::HTTP3,
                other => return Err(format!("application settings for {other:?} are not something the upstream library can offer")),
            });
        }
        builder = builder.alps_protocols(alps).alps_use_new_codepoint(codepoint == 17613);
    } else if has(17513) || has(17613) {
        return Err("the application_settings extension could not be read".into());
    }

    let mut alpn = Vec::new();
    for protocol in hello.alpn() {
        alpn.push(match protocol.as_str() {
            "h2" => AlpnProtocol::HTTP2,
            "http/1.1" => AlpnProtocol::HTTP1,
            "h3" => AlpnProtocol::HTTP3,
            other => return Err(format!("ALPN protocol {other:?} is not one the upstream library can offer")),
        });
    }
    let mut options = builder.build();
    // The builder has no way to say "no ALPN at all"; the field does.
    options.alpn_protocols = has(16).then_some(Cow::Owned(alpn));
    Ok(options)
}

/// The smallest WINDOW_UPDATE the upstream library sends on a new connection: half of the
/// 65535 bytes HTTP/2 begins with (`http2` 0.5: `FlowControl::unclaimed_capacity`).
pub(crate) const SMALLEST_WINDOW_UPDATE: u32 = 65_535 / 2;

/// The HTTP/2 options that should make the library open a connection as the client did.
pub(crate) fn h2_options(h2: &ClientH2, first_stream: Option<u32>) -> Result<Http2Options, String> {
    let mut builder = Http2Options::builder();
    let mut order = Vec::with_capacity(h2.settings.len());
    let flag = |id: u16, value: u32| match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(format!("SETTINGS {id} has the value {value}, which is neither 0 nor 1")),
    };
    for (at, &(id, value)) in h2.settings.iter().enumerate() {
        if h2.settings[..at].iter().any(|(earlier, _)| *earlier == id) {
            return Err(format!("the SETTINGS frame names setting {id} twice"));
        }
        let (setting, next) = match id {
            1 => (SettingId::HeaderTableSize, builder.header_table_size(value)),
            2 => (SettingId::EnablePush, builder.enable_push(flag(id, value)?)),
            3 => (SettingId::MaxConcurrentStreams, builder.max_concurrent_streams(value)),
            4 if value <= 0x7fff_ffff => (SettingId::InitialWindowSize, builder.initial_window_size(value)),
            5 if (16_384..=16_777_215).contains(&value) => (SettingId::MaxFrameSize, builder.max_frame_size(value)),
            6 => (SettingId::MaxHeaderListSize, builder.max_header_list_size(value)),
            8 => (SettingId::EnableConnectProtocol, builder.enable_connect_protocol(flag(id, value)?)),
            9 => (SettingId::NoRfc7540Priorities, builder.no_rfc7540_priorities(flag(id, value)?)),
            4 | 5 => return Err(format!("SETTINGS {id} has the value {value}, which HTTP/2 does not allow")),
            _ => return Err(format!("HTTP/2 setting {id} is not one the upstream library can send")),
        };
        builder = next;
        order.push(setting);
    }
    if !h2.settings.iter().any(|(id, _)| *id == 4) {
        return Err("the client's SETTINGS have no INITIAL_WINDOW_SIZE, which the upstream library always sends".into());
    }
    builder = builder.settings_order(SettingsOrder::builder().extend(order).build());

    let window = 65_535u64 + h2.window_update.unwrap_or(0) as u64;
    // The library announces window on a connection only once what it has not announced
    // yet is half of what the peer knows of (65535 at the start): a smaller increment
    // would be set here and never sent.
    if window > 0x7fff_ffff || h2.window_update.is_some_and(|increment| increment < SMALLEST_WINDOW_UPDATE) {
        return Err(format!(
            "a WINDOW_UPDATE of {} on the connection is not one the upstream library sends (it sends none below {SMALLEST_WINDOW_UPDATE})",
            h2.window_update.unwrap_or(0)
        ));
    }
    builder = builder.initial_connection_window_size(window as u32);

    let dependency = |p: &crate::h2srv::Priority| StreamDependency::new(StreamId::from(p.depends_on & 0x7fff_ffff), (p.weight.clamp(1, 256) - 1) as u8, p.exclusive);
    if !h2.priorities.is_empty() {
        let mut priorities = Vec::with_capacity(h2.priorities.len());
        for (at, (stream, p)) in h2.priorities.iter().enumerate() {
            if *stream == 0 || h2.priorities[..at].iter().any(|(earlier, _)| earlier == stream) {
                return Err(format!("the PRIORITY frames name stream {stream} twice (or stream 0), which the upstream library cannot send"));
            }
            priorities.push(H2Priority::new(StreamId::from(*stream & 0x7fff_ffff), dependency(p)));
        }
        builder = builder.priorities(Priorities::builder().extend(priorities).build());
    }
    if let Some(p) = &h2.headers_priority {
        builder = builder.headers_stream_dependency(dependency(p));
    }

    let mut pseudo = Vec::with_capacity(4);
    for name in &h2.pseudo_order {
        let id = match name.as_str() {
            ":method" => PseudoId::Method,
            ":authority" => PseudoId::Authority,
            ":scheme" => PseudoId::Scheme,
            ":path" => PseudoId::Path,
            other => return Err(format!("the first request has the pseudo-header {other}, whose place the upstream library cannot be told")),
        };
        if pseudo.contains(&id) {
            return Err(format!("the first request has {name} twice"));
        }
        pseudo.push(id);
    }
    if pseudo.len() != 4 {
        return Err(format!(
            "the first request has the pseudo-headers {:?}: the order of all four is not known from it",
            h2.pseudo_order
        ));
    }
    builder = builder.headers_pseudo_order(PseudoOrder::builder().extend(pseudo).build());
    if let Some(id) = first_stream.filter(|id| id % 2 == 1 && *id <= 0x7fff_ffff) {
        builder = builder.initial_stream_id(id);
    }
    Ok(builder.build())
}

/// The lengths BoringSSL draws from for the payload of its ECH placeholder (with the
/// AEAD's tag), and what is before the payload: type, KDF, AEAD, configuration id, a
/// 32-byte key with its length, the payload's length.
const ECH_PAYLOADS: [usize; 4] = [144, 176, 208, 240];
const ECH_FIXED: usize = 1 + 2 + 2 + 1 + 2 + 32 + 2;

/// The AEAD (1: AES-128-GCM, 3: ChaCha20-Poly1305) of an encrypted_client_hello extension
/// that is BoringSSL's placeholder by everything that can be seen of it; `None` for
/// anything else.
fn ech_placeholder(data: &[u8]) -> Option<u16> {
    let aead = u16::from_be_bytes([*data.get(3)?, *data.get(4)?]);
    // An outer hello, HKDF-SHA256, a key of 32 bytes.
    let shaped = data[0] == 0 && data[1..3] == [0, 1] && matches!(aead, 1 | 3) && data.get(6..8) == Some(&[0, 32]);
    (shaped && ECH_PAYLOADS.iter().any(|payload| data.len() == ECH_FIXED + payload)).then_some(aead)
}

/// The key shares of a hello as (group, length of its key), GREASE made one value.
fn key_share_sizes(hello: &ClientHello) -> Vec<(u16, usize)> {
    let mut sizes = Vec::new();
    let Some(data) = hello.extensions.iter().find(|e| e.id == 51).map(|e| &e.data[..]) else { return sizes };
    let mut rest = data.get(2..).unwrap_or_default();
    while rest.len() >= 4 {
        let len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        sizes.push((one_grease(u16::from_be_bytes([rest[0], rest[1]])), len));
        rest = rest.get(4 + len..).unwrap_or_default();
    }
    sizes
}

/// Every GREASE value as one: which of the sixteen a hello carries is random.
fn one_grease(v: u16) -> u16 {
    if is_grease(v) { 0x0a0a } else { v }
}

fn greaseless(values: &[u16]) -> Vec<u16> {
    values.iter().map(|v| one_grease(*v)).collect()
}

/// How a hello of ours differs from the client's in anything a site could tell them apart
/// by; `None` when in nothing. Left out is only what is random by nature: the random, the
/// bytes of the session id and of the key shares, which GREASE values were drawn, the
/// padding's content, the ECH placeholder's key and payload and which of its four lengths
/// was drawn (and with it the padding's length, where both are there: together they make
/// the hello 512 bytes), and the body of session_ticket (empty for us; a ticket of the
/// client's own for a TLS 1.2 session does not change which extensions there are).
pub(crate) fn difference(client: &ClientHello, ours: &ClientHello) -> Option<String> {
    fn differ<T: PartialEq + std::fmt::Debug>(what: &str, client: T, ours: T) -> Option<String> {
        (client != ours).then(|| format!("{what} differs: the client sent {client:?}, the upstream library {ours:?}"))
    }
    let ids = |hello: &ClientHello| greaseless(&hello.extensions.iter().map(|e| e.id).collect::<Vec<_>>());
    let ech = |hello: &ClientHello| hello.extensions.iter().any(|e| e.id == 65037);
    differ("the first record's version", client.record_version, ours.record_version)
        .or_else(|| differ("the legacy version", client.legacy_version, ours.legacy_version))
        .or_else(|| differ("the session id's length", client.session_id.len(), ours.session_id.len()))
        .or_else(|| differ("the compression methods", &client.compression_methods, &ours.compression_methods))
        .or_else(|| differ("the cipher suite list", greaseless(&client.cipher_suites), greaseless(&ours.cipher_suites)))
        .or_else(|| differ("the extension list", ids(client), ids(ours)))
        .or_else(|| differ("supported_groups", greaseless(&client.groups()), greaseless(&ours.groups())))
        .or_else(|| differ("supported_versions", greaseless(&client.supported_versions()), greaseless(&ours.supported_versions())))
        .or_else(|| differ("the key shares (group, key length)", key_share_sizes(client), key_share_sizes(ours)))
        .or_else(|| {
            // The same extensions in the same order: now each one's content.
            client.extensions.iter().zip(&ours.extensions).find_map(|(c, o)| match c.id {
                // Compared above, GREASE aside.
                10 | 43 | 51 => None,
                35 => None,
                65037 => differ("the ECH placeholder (its AEAD; 0 for none)", ech_placeholder(&c.data).unwrap_or(0), ech_placeholder(&o.data).unwrap_or(0)),
                id if is_grease(id) => differ("a GREASE extension's length", c.data.len(), o.data.len()),
                // With a placeholder of drawn length beside it, the padding fills up to the
                // same whole: the hello's length says whether it did.
                21 if ech(client) => differ("the padded hello's length", client.raw.len(), ours.raw.len()),
                21 => differ("the padding's length", c.data.len(), o.data.len()),
                id => {
                    let name = geist_fingerprint::extension_name(id).unwrap_or("?");
                    (c.data != o.data).then(|| format!("extension {id} ({name}) differs: the client sent {:02x?}, the upstream library {:02x?}", c.data, o.data))
                }
            })
        })
}

/// What a rehearsal's result holds for: everything of the hello that [`difference`]
/// compares, and so everything a rehearsal's result can depend on, the site's name among
/// it (the padding depends on its length).
pub(crate) fn rehearsal_key(hello: &ClientHello) -> String {
    let ech = hello.extensions.iter().any(|e| e.id == 65037);
    let hex = |data: &[u8]| data.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut key = format!(
        "{}|{}|sid {}|{:?}|{:?}",
        hello.record_version,
        hello.legacy_version,
        hello.session_id.len(),
        greaseless(&hello.cipher_suites),
        hello.compression_methods,
    );
    // Every extension in its place, with all of its content unless that is random by
    // nature: what is not named here is keyed byte for byte.
    for e in &hello.extensions {
        key.push_str(&match e.id {
            id if is_grease(id) => format!("|grease:{}", e.data.len()),
            10 => format!("|10:{:?}", greaseless(&hello.groups())),
            43 => format!("|43:{:?}", greaseless(&hello.supported_versions())),
            51 => format!("|51:{:?}", key_share_sizes(hello)),
            // A ticket's bytes are the client's own; that the extension is there counts.
            35 => "|35".to_string(),
            65037 => format!("|ech:{:?}", ech_placeholder(&e.data)),
            // Beside a placeholder of drawn length the padding fills up to the same whole.
            21 if ech => format!("|21:whole {}", hello.raw.len()),
            21 => format!("|21:{}", e.data.len()),
            id => format!("|{id}:{}", hex(&e.data)),
        });
    }
    key
}

/// The mirror of a client, or the nearest thing when it cannot be mirrored. `first_stream`
/// is the id of the HTTP/2 client's first stream; `user_agent` its first request's.
pub(crate) fn build(facts: &ClientFacts, first_stream: Option<u32>, user_agent: Option<&str>) -> Built {
    if came_over_quic(&facts.hello) {
        return quic_stand_in(&facts.hello, user_agent);
    }
    let options = tls_options(&facts.hello).and_then(|tls| match &facts.h2 {
        Some(h2) => Ok((tls, Some(h2_options(h2, first_stream)?))),
        None => Ok((tls, None)),
    });
    match options {
        Ok((tls, h2)) => Built::Mirrored(Box::new(Mirror { tls, h2, sni: facts.hello.sni(), alpn: facts.hello.alpn() })),
        Err(why) => nearest(&facts.hello, user_agent, why),
    }
}

/// Whether a hello came over QUIC: it carries `quic_transport_parameters` (57, or the
/// drafts' 0xffa5), which QUIC requires (RFC 9001 8.2) and TLS over TCP never sends.
pub(crate) fn came_over_quic(hello: &ClientHello) -> bool {
    hello.extensions.iter().any(|e| e.id == 57 || e.id == 0xffa5)
}

/// What stands in for an HTTP/3 client whose requests go to sites over TCP: never its
/// mirror. Its hello is the one its QUIC stack sends (TLS 1.3 alone, `h3`, the transport
/// parameters); over TCP the same browser sends another, which this one does not show. So
/// the nearest profile of its family, by its hello's shape where that tells (a QUIC hello
/// of Chrome has no GREASE to tell it by) and else by its User-Agent.
pub(crate) fn quic_stand_in(hello: &ClientHello, user_agent: Option<&str>) -> Built {
    let why = "the client's ClientHello came over QUIC (it carries quic_transport_parameters and offers h3): over TCP this client sends \
               another hello, which this one does not show"
        .to_string();
    match family_of(hello) {
        Some(shape) => nearest_of(shape, user_agent, why),
        None => nearest_by_user_agent(user_agent, why),
    }
}

/// The browser family a hello has the shape of, as `wreq-util` names its profiles.
fn family_of(hello: &ClientHello) -> Option<&'static str> {
    let grease = hello.cipher_suites.iter().any(|c| is_grease(*c));
    let has = |id: u16| hello.extensions.iter().any(|e| e.id == id);
    if grease && (has(17513) || has(17613)) {
        // Chromium: ALPS is its alone.
        Some("chrome")
    } else if !grease && (has(34) || has(28)) {
        // delegated_credential and record_size_limit: NSS.
        Some("firefox")
    } else if grease && hello.cert_compression() == [1] {
        // GREASE without ALPS, certificates compressed with zlib only: Apple's.
        Some("safari")
    } else {
        None
    }
}

/// The version after `marker` in a User-Agent: `Chrome/149.0.0.0` → `[149, 0, 0, 0]`.
fn version_after(user_agent: &str, marker: &str) -> Option<Vec<u32>> {
    let rest = &user_agent[user_agent.find(marker)? + marker.len()..];
    let text: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let parts: Vec<u32> = text.split('.').filter_map(|p| p.parse().ok()).collect();
    (!parts.is_empty()).then_some(parts)
}

/// The profile to stand in for a client that cannot be mirrored: of the family its hello
/// has the shape of (told apart further by the User-Agent: Edge and Opera are Chromium,
/// Safari on a phone or a tablet), the newest not newer than the client's version, else
/// the family's newest. No family: no emulation at all.
pub(crate) fn nearest(hello: &ClientHello, user_agent: Option<&str>, why: String) -> Built {
    let Some(shape) = family_of(hello) else {
        return Built::Plain { why: format!("{why}; and the hello has the shape of no browser family there is a profile for") };
    };
    nearest_of(shape, user_agent, why)
}

/// [`nearest`] for a client of which there is no hello to go by (a request the proxy
/// repeats after its connection's record is gone): the family is the one its User-Agent
/// claims. No such claim: no emulation at all.
pub(crate) fn nearest_by_user_agent(user_agent: Option<&str>, why: String) -> Built {
    let ua = user_agent.unwrap_or_default();
    let shape = if ua.contains("Firefox/") {
        "firefox"
    } else if ["Chrome/", "Chromium/", "Edg/", "OPR/"].iter().any(|marker| ua.contains(marker)) {
        "chrome"
    } else if ua.contains("Safari/") && ua.contains("Version/") {
        "safari"
    } else {
        return Built::Plain { why: format!("{why}; and its User-Agent ({ua:?}) names no browser family there is a profile for") };
    };
    nearest_of(shape, user_agent, format!("{why}; the profile was chosen by the request's User-Agent alone"))
}

/// The profile of the family a client has the `shape` of, by its User-Agent's version.
fn nearest_of(shape: &str, user_agent: Option<&str>, why: String) -> Built {
    let ua = user_agent.unwrap_or_default();
    let (family, wanted) = match shape {
        "chrome" => [("edge", "Edg/"), ("opera", "OPR/"), ("chrome", "Chrome/")]
            .into_iter()
            .find_map(|(family, marker)| version_after(ua, marker).map(|v| (family, Some(v))))
            .unwrap_or(("chrome", None)),
        "firefox" => ("firefox", version_after(ua, "Firefox/")),
        _ => {
            let family = if ua.contains("iPhone") {
                "safari_ios"
            } else if ua.contains("iPad") {
                "safari_ipad"
            } else {
                "safari"
            };
            (family, version_after(ua, "Version/"))
        }
    };
    // `chrome_149`, `safari_17.4.1`: the family, an underscore, a version.
    let mut profiles: Vec<(Vec<u32>, Profile, String)> = Profile::VARIANTS
        .iter()
        .filter_map(|profile| {
            let name = serde_json::to_value(profile).ok()?.as_str()?.to_string();
            let version = name.strip_prefix(family)?.strip_prefix('_')?;
            let parts: Option<Vec<u32>> = version.split('.').map(|p| p.parse().ok()).collect();
            Some((parts?, *profile, name))
        })
        .collect();
    profiles.sort_by(|a, b| a.0.cmp(&b.0));
    // Only the client's major version is compared when the User-Agent gives no more
    // (Chrome's says `149.0.0.0` whatever the build).
    let fits = |v: &Vec<u32>, wanted: &Vec<u32>| v.first() < wanted.first() || (v.first() == wanted.first() && (wanted.len() == 1 || v <= wanted));
    let chosen = wanted.and_then(|wanted| profiles.iter().rfind(|(v, _, _)| fits(v, &wanted))).or(profiles.last());
    match chosen {
        Some((_, profile, name)) => Built::Nearest { profile: *profile, name: name.clone(), why },
        None => Built::Plain { why: format!("{why}; and there is no {family} profile") },
    }
}

#[cfg(test)]
#[path = "mirror_tests.rs"]
mod tests;
