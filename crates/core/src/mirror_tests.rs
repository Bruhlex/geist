use geist_fingerprint::Hello;

use super::*;
use crate::h2srv::Priority;

/// A ClientHello message of these cipher suites and extensions, as the fingerprint crate
/// parses it. `seed` fills what is random.
fn hello_of(ciphers: &[u16], extensions: &[(u16, Vec<u8>)], seed: u8) -> ClientHello {
    let mut body = vec![3, 3];
    body.extend([seed; 32]);
    body.push(32);
    body.extend([seed ^ 0x55; 32]);
    body.extend(((ciphers.len() * 2) as u16).to_be_bytes());
    body.extend(ciphers.iter().flat_map(|c| c.to_be_bytes()));
    body.extend([1, 0]);
    let mut exts = Vec::new();
    for (id, data) in extensions {
        exts.extend(id.to_be_bytes());
        exts.extend((data.len() as u16).to_be_bytes());
        exts.extend(data);
    }
    body.extend((exts.len() as u16).to_be_bytes());
    body.extend(exts);
    let mut stream = vec![0x16, 3, 1];
    stream.extend(((body.len() + 4) as u16).to_be_bytes());
    stream.push(1);
    stream.extend(&(body.len() as u32).to_be_bytes()[1..]);
    stream.extend(body);
    match geist_fingerprint::client_hello(&stream) {
        Hello::Complete(hello) => hello,
        _ => panic!("the test's hello does not parse"),
    }
}

fn list16(values: &[u16]) -> Vec<u8> {
    let mut out = ((values.len() * 2) as u16).to_be_bytes().to_vec();
    out.extend(values.iter().flat_map(|v| v.to_be_bytes()));
    out
}

fn sni(name: &str) -> Vec<u8> {
    let mut out = ((name.len() + 3) as u16).to_be_bytes().to_vec();
    out.push(0);
    out.extend((name.len() as u16).to_be_bytes());
    out.extend(name.as_bytes());
    out
}

fn key_shares(shares: &[(u16, usize)], fill: u8) -> Vec<u8> {
    let mut list = Vec::new();
    for (group, len) in shares {
        list.extend(group.to_be_bytes());
        list.extend((*len as u16).to_be_bytes());
        list.extend(std::iter::repeat_n(fill, *len));
    }
    let mut out = (list.len() as u16).to_be_bytes().to_vec();
    out.extend(list);
    out
}

const CHROME_CIPHERS: [u16; 6] = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0x009c];

/// A hello of Chromium's shape: GREASE where BoringSSL puts it, ALPS, brotli. `grease` is
/// the GREASE value drawn (for all places alike, which is good enough here).
fn chromium(grease: u16, name: &str, fill: u8) -> (Vec<u16>, Vec<(u16, Vec<u8>)>) {
    let mut ciphers = vec![grease];
    ciphers.extend(CHROME_CIPHERS);
    let extensions = vec![
        (grease, vec![]),
        (0, sni(name)),
        (23, vec![]),
        (65281, vec![0]),
        (10, list16(&[grease, 4588, 29, 23, 24])),
        (11, vec![1, 0]),
        (35, vec![]),
        (16, vec![0, 12, 2, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']),
        (5, vec![1, 0, 0, 0, 0]),
        (13, list16(&[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601])),
        (18, vec![]),
        (51, key_shares(&[(grease, 1), (4588, 1216), (29, 32)], fill)),
        (45, vec![1, 1]),
        (43, vec![6, (grease >> 8) as u8, grease as u8, 3, 4, 3, 3]),
        (27, vec![2, 0, 2]),
        (17613, vec![0, 3, 2, b'h', b'2']),
        // Another of the sixteen, as BoringSSL draws two.
        (if grease == 0xfafa { 0x0a0a } else { grease + 0x1010 }, vec![0]),
    ];
    (ciphers, extensions)
}

fn chrome_hello() -> ClientHello {
    let (ciphers, extensions) = chromium(0x0a0a, "example.com", 1);
    hello_of(&ciphers, &extensions, 1)
}

fn with(mut extensions: Vec<(u16, Vec<u8>)>, at: usize, extension: (u16, Vec<u8>)) -> Vec<(u16, Vec<u8>)> {
    extensions.insert(at, extension);
    extensions
}

fn chrome_h2() -> ClientH2 {
    ClientH2 {
        settings: vec![(1, 65536), (2, 0), (4, 6291456), (6, 262144)],
        window_update: Some(15663105),
        priorities: Vec::new(),
        headers_priority: Some(Priority { exclusive: true, depends_on: 0, weight: 256 }),
        pseudo_order: [":method", ":authority", ":scheme", ":path"].map(String::from).to_vec(),
    }
}

fn why(result: Result<TlsOptions, String>) -> String {
    result.err().expect("these options should not have been made")
}

#[test]
fn a_chromium_hello_becomes_options_part_by_part() {
    let options = tls_options(&chrome_hello()).unwrap();
    assert_eq!(options.grease_enabled, Some(true));
    assert_eq!(options.permute_extensions, Some(false));
    assert_eq!(
        options.cipher_list.as_deref(),
        Some("TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_RSA_WITH_AES_128_GCM_SHA256")
    );
    assert_eq!(options.preserve_tls13_cipher_list, Some(true));
    assert_eq!(options.curves_list.as_deref(), Some("X25519MLKEM768:X25519:P-256:P-384"));
    assert_eq!(options.key_shares.as_deref(), Some(&[KeyShare::X25519_MLKEM768, KeyShare::X25519][..]));
    assert_eq!(
        options.sigalgs_list.as_deref(),
        Some("ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512")
    );
    assert_eq!(options.alpn_protocols.as_deref(), Some(&[AlpnProtocol::HTTP2, AlpnProtocol::HTTP1][..]));
    assert_eq!(options.alps_protocols.as_deref(), Some(&[AlpsProtocol::HTTP2][..]));
    assert!(options.alps_use_new_codepoint);
    assert_eq!((options.min_tls_version, options.max_tls_version), (Some(TlsVersion::TLS_1_2), Some(TlsVersion::TLS_1_3)));
    // The client's order, GREASE left out (BoringSSL puts its own first and last).
    let order: Vec<ExtensionType> = [0u16, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43, 27, 17613].map(ExtensionType::from).to_vec();
    assert_eq!(options.extension_permutation.as_deref(), Some(&order[..]));
    assert!(options.session_ticket && options.enable_ocsp_stapling && options.enable_signed_cert_timestamps && options.renegotiation && options.psk_dhe_ke);
    assert!(!options.enable_ech_grease);
    assert_eq!(options.certificate_compressors.as_ref().map(|c| c.len()), Some(1));
    assert_eq!(options.record_size_limit, None);
    // Never a session: no second connection of the mirror offers one.
    assert!(!options.pre_shared_key);
}

#[test]
fn a_hello_without_alpn_gets_none_and_one_for_http1_only_that() {
    let (ciphers, extensions) = chromium(0x0a0a, "example.com", 1);
    let without: Vec<_> = extensions.iter().filter(|(id, _)| *id != 16).cloned().collect();
    assert!(tls_options(&hello_of(&ciphers, &without, 1)).unwrap().alpn_protocols.is_none());
    let http1: Vec<_> = extensions.into_iter().map(|(id, data)| if id == 16 { (id, vec![0, 9, 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']) } else { (id, data) }).collect();
    assert_eq!(tls_options(&hello_of(&ciphers, &http1, 1)).unwrap().alpn_protocols.as_deref(), Some(&[AlpnProtocol::HTTP1][..]));
}

#[test]
fn what_no_option_expresses_is_named() {
    let (ciphers, extensions) = chromium(0x0a0a, "example.com", 1);
    // A session of the client's own.
    let resumed = with(extensions.clone(), extensions.len(), (41, vec![0; 40]));
    assert!(why(tls_options(&hello_of(&ciphers, &resumed, 1))).contains("pre_shared_key"));
    // LibreSSL's and OpenSSL's signalling suite, and suites BoringSSL does not have.
    for unknown in [0x00ffu16, 0xccaa, 0xc0ac] {
        let mut more = ciphers.clone();
        more.push(unknown);
        assert!(why(tls_options(&hello_of(&more, &extensions, 1))).contains(&format!("cipher suite 0x{unknown:04x}")));
    }
    // GREASE somewhere BoringSSL does not put it.
    let mut misplaced = ciphers.clone();
    misplaced.swap(0, 2);
    assert!(why(tls_options(&hello_of(&misplaced, &extensions, 1))).contains("GREASE in the cipher suites"));
    let moved = with(extensions[1..].to_vec(), 3, extensions[0].clone());
    assert!(why(tls_options(&hello_of(&ciphers, &moved, 1))).contains("GREASE among the extensions"));
    // An extension BoringSSL never sends, by number and name.
    let etm = with(extensions.clone(), 4, (22, vec![]));
    let reason = why(tls_options(&hello_of(&ciphers, &etm, 1)));
    assert!(reason.contains("extension 22") && reason.contains("encrypt_then_mac"), "{reason}");
    // Groups, signature algorithms, PSK modes, compression, ALPN it does not have.
    let swap = |id: u16, data: Vec<u8>| -> Vec<(u16, Vec<u8>)> { extensions.iter().map(|(i, d)| if *i == id { (id, data.clone()) } else { (*i, d.clone()) }).collect() };
    assert!(why(tls_options(&hello_of(&ciphers, &swap(10, list16(&[0x0a0a, 29, 30])), 1))).contains("group 0x001e"));
    assert!(why(tls_options(&hello_of(&ciphers, &swap(13, list16(&[0x0403, 0x0808])), 1))).contains("signature algorithm 0x0808"));
    assert!(why(tls_options(&hello_of(&ciphers, &swap(45, vec![2, 0, 1]), 1))).contains("psk_key_exchange_modes"));
    assert!(why(tls_options(&hello_of(&ciphers, &swap(27, vec![2, 0, 9]), 1))).contains("certificate compression algorithm 9"));
    assert!(why(tls_options(&hello_of(&ciphers, &swap(16, vec![0, 5, 4, b's', b'p', b'd', b'y']), 1))).contains("ALPN protocol \"spdy\""));
    assert!(why(tls_options(&hello_of(&ciphers, &swap(51, key_shares(&[(0x0a0a, 1), (30, 56)], 1)), 1))).contains("key share for group 0x001e"));
    // Without what BoringSSL always sends.
    let no_ems: Vec<_> = extensions.iter().filter(|(id, _)| *id != 23).cloned().collect();
    assert!(why(tls_options(&hello_of(&ciphers, &no_ems, 1))).contains("extended_master_secret"));
}

fn ech(payload: usize, aead: u16) -> (u16, Vec<u8>) {
    let mut data = vec![0, 0, 1];
    data.extend(aead.to_be_bytes());
    data.push(7);
    data.extend([0, 32]);
    data.extend([9; 32]);
    data.extend((payload as u16).to_be_bytes());
    data.extend(std::iter::repeat_n(3, payload));
    (65037, data)
}

#[test]
fn an_ech_placeholder_is_mirrored_unless_its_drawn_length_decides_the_padding() {
    // A large hello (a post-quantum key share): never padded, whatever is drawn.
    let (ciphers, extensions) = chromium(0x0a0a, "example.com", 1);
    let large = hello_of(&ciphers, &with(extensions.clone(), 5, ech(176, 1)), 1);
    let options = tls_options(&large).unwrap();
    assert!(options.enable_ech_grease);
    assert_eq!(options.aes_hw_override, Some(true));
    // A client without fast AES takes ChaCha20 for it: so must we.
    let chacha = hello_of(&ciphers, &with(extensions.clone(), 5, ech(176, 3)), 1);
    assert_eq!(tls_options(&chacha).unwrap().aes_hw_override, Some(false));
    assert!(difference(&large, &chacha).unwrap().contains("ECH placeholder"));
    // The draw itself is no difference.
    assert_eq!(difference(&large, &hello_of(&ciphers, &with(extensions.clone(), 5, ech(240, 1)), 2)), None);

    // Something else in that extension: a real offer, or another library's placeholder.
    for other in [(65037u16, vec![0, 0, 1, 0, 1, 7, 0, 32]), ech(100, 1), ech(176, 2)] {
        assert!(why(tls_options(&hello_of(&ciphers, &with(extensions.clone(), 5, other), 1))).contains("not the placeholder"));
    }

    // A small hello (no post-quantum share): around 512 bytes the draw decides whether it
    // is padded, and then nothing can be promised.
    let small: Vec<_> = extensions
        .iter()
        .map(|(id, data)| match id {
            51 => (*id, key_shares(&[(0x0a0a, 1), (29, 32)], 1)),
            10 => (*id, list16(&[0x0a0a, 29, 23, 24])),
            _ => (*id, data.clone()),
        })
        .collect();
    let unpadded = hello_of(&ciphers, &with(small.clone(), 5, ech(144, 1)), 1);
    assert!(unpadded.raw.len() < 512 && unpadded.raw.len() + 96 >= 512, "the test's hello is {} bytes", unpadded.raw.len());
    let reason = why(tls_options(&unpadded));
    assert!(reason.contains("padded") && reason.contains("drawn anew"), "{reason}");
    // Without the placeholder the same small hello is fine: its padding is a matter of
    // its length alone, and the rehearsal sees it.
    assert!(tls_options(&hello_of(&ciphers, &small, 1)).is_ok());
}

#[test]
fn difference_sees_what_a_site_could_and_nothing_that_is_random() {
    let client = chrome_hello();
    // Another connection of the same client: other GREASE values, other keys, another random.
    let (ciphers, extensions) = chromium(0x4a4a, "example.com", 7);
    let again = hello_of(&ciphers, &extensions, 9);
    assert_ne!(client.raw, again.raw);
    assert_eq!(difference(&client, &again), None);
    assert_eq!(rehearsal_key(&client), rehearsal_key(&again));

    let differs = |extensions: Vec<(u16, Vec<u8>)>, ciphers: &[u16]| difference(&client, &hello_of(ciphers, &extensions, 1)).expect("no difference found");
    let (ciphers, extensions) = chromium(0x0a0a, "example.com", 1);
    // Order.
    let mut swapped = extensions.clone();
    swapped.swap(2, 3);
    assert!(differs(swapped, &ciphers).contains("the extension list differs"));
    // One more, one less.
    assert!(differs(with(extensions.clone(), 16, (21, vec![0; 8])), &ciphers).contains("the extension list differs"));
    // The ciphers' order.
    let mut reordered = ciphers.clone();
    reordered.swap(1, 2);
    assert!(differs(extensions.clone(), &reordered).contains("the cipher suite list differs"));
    // The content of single extensions.
    let swap = |id: u16, data: Vec<u8>| -> Vec<(u16, Vec<u8>)> { extensions.iter().map(|(i, d)| if *i == id { (id, data.clone()) } else { (*i, d.clone()) }).collect() };
    assert!(differs(swap(13, list16(&[0x0403, 0x0804])), &ciphers).contains("extension 13 (signature_algorithms) differs"));
    assert!(differs(swap(16, vec![0, 3, 2, b'h', b'2']), &ciphers).contains("extension 16"));
    assert!(differs(swap(10, list16(&[0x0a0a, 29, 23, 24])), &ciphers).contains("supported_groups differs"));
    assert!(differs(swap(51, key_shares(&[(0x0a0a, 1), (29, 32)], 1)), &ciphers).contains("the key shares"));
    assert!(differs(swap(43, vec![4, 0x0a, 0x0a, 3, 4]), &ciphers).contains("supported_versions differs"));
    assert!(differs(swap(0, sni("example.org")), &ciphers).contains("extension 0 (server_name) differs"));
    assert!(differs(swap(17613, vec![0, 9, 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']), &ciphers).contains("extension 17613"));
    // Padding of another length, where nothing random is beside it.
    let padded = hello_of(&ciphers, &with(extensions.clone(), 17, (21, vec![0; 8])), 1);
    assert!(difference(&padded, &hello_of(&ciphers, &with(extensions.clone(), 17, (21, vec![0; 9])), 1)).unwrap().contains("the padding's length"));
}

/// A hello as `hello_of` makes it, with a session id of `session_id` bytes, these
/// compression methods and this version on its record.
fn hello_with(session_id: usize, compression: &[u8], record_version: u16, extensions: &[(u16, Vec<u8>)]) -> ClientHello {
    let (ciphers, _) = chromium(0x0a0a, "example.com", 1);
    let mut body = vec![3, 3];
    body.extend([1; 32]);
    body.push(session_id as u8);
    body.extend(std::iter::repeat_n(7, session_id));
    body.extend(((ciphers.len() * 2) as u16).to_be_bytes());
    body.extend(ciphers.iter().flat_map(|c| c.to_be_bytes()));
    body.push(compression.len() as u8);
    body.extend(compression);
    let mut exts = Vec::new();
    for (id, data) in extensions {
        exts.extend(id.to_be_bytes());
        exts.extend((data.len() as u16).to_be_bytes());
        exts.extend(data);
    }
    body.extend((exts.len() as u16).to_be_bytes());
    body.extend(exts);
    let mut stream = vec![0x16];
    stream.extend(record_version.to_be_bytes());
    stream.extend(((body.len() + 4) as u16).to_be_bytes());
    stream.push(1);
    stream.extend(&(body.len() as u32).to_be_bytes()[1..]);
    stream.extend(body);
    match geist_fingerprint::client_hello(&stream) {
        Hello::Complete(hello) => hello,
        _ => panic!("the test's hello does not parse"),
    }
}

/// A rehearsal's result is remembered by this key: two hellos a rehearsal could tell apart
/// must not share one, or the one is given the other's answer.
#[test]
fn a_rehearsal_is_remembered_for_everything_it_compared() {
    let (_, extensions) = chromium(0x0a0a, "example.com", 1);
    let base = hello_with(32, &[0], 0x0301, &extensions);
    assert_eq!(rehearsal_key(&base), rehearsal_key(&chrome_hello()), "the helper makes another hello than `hello_of`");
    let mut long_grease = extensions.clone();
    long_grease.last_mut().unwrap().1 = vec![0, 0, 0];
    let mut ticket = extensions.clone();
    ticket.iter_mut().find(|(id, _)| *id == 35).unwrap().1 = vec![9; 40];
    let others = [
        ("the session id's length", hello_with(0, &[0], 0x0301, &extensions)),
        ("the compression methods", hello_with(32, &[1, 0], 0x0301, &extensions)),
        ("a GREASE extension's length", hello_with(32, &[0], 0x0301, &long_grease)),
        ("the first record's version", hello_with(32, &[0], 0x0303, &extensions)),
    ];
    for (what, other) in &others {
        // Whatever `difference` tells apart, the key tells apart.
        let found = difference(&base, other).unwrap_or_else(|| panic!("{what}: no difference found"));
        assert!(found.contains(what), "{what}: {found}");
        assert_ne!(rehearsal_key(&base), rehearsal_key(other), "{what}");
    }
    // And what it does not compare is not in the key: a ticket's bytes, the random.
    let ticketed = hello_with(32, &[0], 0x0301, &ticket);
    assert_eq!(difference(&base, &ticketed), None);
    assert_eq!(rehearsal_key(&base), rehearsal_key(&ticketed));
}

/// A mirror knows which site it is the client's hello for, and what that hello offers to
/// speak; a rehearsal's result is kept apart for each site name.
#[test]
fn a_mirror_holds_for_the_site_its_hello_names() {
    let mirror_of = |hello: ClientHello, h2: Option<ClientH2>| match build(&ClientFacts { hello, h2 }, Some(1), None) {
        Built::Mirrored(mirror) => mirror,
        _ => panic!("not mirrored"),
    };
    let one = mirror_of(chrome_hello(), Some(chrome_h2()));
    assert_eq!((one.sni.as_deref(), one.alpn.join(",").as_str(), one.h2.is_some()), (Some("example.com"), "h2,http/1.1", true));
    // The same browser on another connection, to another site.
    let (ciphers, extensions) = chromium(0x8a8a, "other.example", 4);
    assert_eq!(mirror_of(hello_of(&ciphers, &extensions, 4), None).sni.as_deref(), Some("other.example"));
    assert_ne!(rehearsal_key(&hello_of(&ciphers, &extensions, 4)), rehearsal_key(&chrome_hello()));
    // A hello that names no site: a mirror that names none.
    let unnamed: Vec<(u16, Vec<u8>)> = extensions.iter().filter(|(id, _)| *id != 0).cloned().collect();
    let nameless = hello_of(&ciphers, &unnamed, 4);
    assert_eq!(mirror_of(nameless.clone(), None).sni, None);
    assert_ne!(rehearsal_key(&nameless), rehearsal_key(&hello_of(&ciphers, &extensions, 4)));
    // Another order of extensions (Chrome shuffles per connection): another hello to rehearse.
    let mut shuffled = extensions.clone();
    shuffled.swap(4, 9);
    assert_ne!(rehearsal_key(&hello_of(&ciphers, &shuffled, 4)), rehearsal_key(&hello_of(&ciphers, &extensions, 4)));
}

#[test]
fn http2_facts_become_options_or_are_named() {
    let options = h2_options(&chrome_h2(), Some(1)).unwrap();
    assert_eq!((options.header_table_size, options.enable_push, options.initial_window_size, options.max_header_list_size), (Some(65536), Some(false), 6291456, Some(262144)));
    assert_eq!((options.max_concurrent_streams, options.max_frame_size), (None, None));
    assert_eq!(options.initial_conn_window_size, 15663105 + 65535);
    assert_eq!(options.initial_stream_id, Some(1));
    assert!(options.headers_stream_dependency.is_some() && options.headers_pseudo_order.is_some() && options.settings_order.is_some());
    assert!(options.priorities.is_none());

    let changed = |change: &dyn Fn(&mut ClientH2)| {
        let mut h2 = chrome_h2();
        change(&mut h2);
        h2_options(&h2, Some(1))
    };
    let why = |change: &dyn Fn(&mut ClientH2)| changed(change).err().expect("these options should not have been made");
    assert!(why(&|h2| h2.settings.push((7, 1))).contains("setting 7"));
    assert!(why(&|h2| h2.settings.push((0x4a4a, 0))).contains("setting 19018"));
    assert!(why(&|h2| h2.settings.push((1, 4096))).contains("twice"));
    assert!(why(&|h2| h2.settings.retain(|(id, _)| *id != 4)).contains("INITIAL_WINDOW_SIZE"));
    assert!(why(&|h2| h2.settings[1].1 = 2).contains("neither 0 nor 1"));
    assert!(why(&|h2| h2.settings.push((5, 100))).contains("does not allow"));
    assert!(why(&|h2| h2.pseudo_order.truncate(2)).contains("pseudo-headers"));
    assert!(why(&|h2| h2.pseudo_order[3] = ":protocol".into()).contains(":protocol"));
    assert!(why(&|h2| h2.window_update = Some(0x7fff_ffff)).contains("WINDOW_UPDATE"));
    // An increment the library would be set to and never send (it announces window from
    // half of the first 65535 on) is not one to claim; `tests/mirror.rs` has the library
    // show where that line is.
    for kept_back in [1, 1000, SMALLEST_WINDOW_UPDATE - 1] {
        assert!(why(&|h2| h2.window_update = Some(kept_back)).contains("sends none below 32767"), "{kept_back}");
    }
    assert_eq!(changed(&|h2| h2.window_update = Some(SMALLEST_WINDOW_UPDATE)).unwrap().initial_conn_window_size, 65535 + 32767);
    let priority = Priority { exclusive: false, depends_on: 0, weight: 201 };
    assert!(why(&|h2| h2.priorities = vec![(3, priority), (3, priority)]).contains("stream 3 twice"));
    // What Firefox used to open with: PRIORITY frames, and a first stream that is not 1.
    let firefox = changed(&|h2| h2.priorities = vec![(3, priority), (5, priority)]).unwrap();
    assert!(firefox.priorities.is_some());
    // No WINDOW_UPDATE at all: the window HTTP/2 begins with, so that none is sent.
    assert_eq!(changed(&|h2| h2.window_update = None).unwrap().initial_conn_window_size, 65535);
}

fn nearest_name(hello: &ClientHello, user_agent: Option<&str>) -> String {
    match nearest(hello, user_agent, "why".into()) {
        Built::Nearest { name, why, .. } => {
            assert_eq!(why, "why");
            name
        }
        Built::Plain { why } => format!("plain: {why}"),
        Built::Mirrored(_) => unreachable!(),
    }
}

#[test]
fn the_nearest_profile_is_of_the_hellos_family_and_not_newer_than_the_client() {
    let chrome = chrome_hello();
    let ua = |product: &str| format!("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) {product} Safari/537.36");
    assert_eq!(nearest_name(&chrome, None), "chrome_149");
    assert_eq!(nearest_name(&chrome, Some(&ua("Chrome/120.0.0.0"))), "chrome_120");
    // No profile of that very version: the newest older one.
    assert_eq!(nearest_name(&chrome, Some(&ua("Chrome/122.0.0.0"))), "chrome_120");
    // Newer than every profile, or older than every one: the newest.
    assert_eq!(nearest_name(&chrome, Some(&ua("Chrome/200.0.0.0"))), "chrome_149");
    assert_eq!(nearest_name(&chrome, Some(&ua("Chrome/90.0.0.0"))), "chrome_149");
    // Chromium under another name.
    assert_eq!(nearest_name(&chrome, Some(&ua("Chrome/131.0.0.0 Edg/131.0.0.0"))), "edge_131");
    assert_eq!(nearest_name(&chrome, Some(&ua("Chrome/134.0.0.0 OPR/119.0.0.0"))), "opera_119");
    // The hello decides the family, not what the client calls itself.
    assert_eq!(nearest_name(&chrome, Some("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")), "chrome_149");

    // NSS: no GREASE, delegated credentials, a record size limit.
    let (_, extensions) = chromium(0x0a0a, "example.com", 1);
    let firefox: Vec<_> = extensions[1..16].iter().filter(|(id, _)| *id != 17613).cloned().chain([(34, list16(&[0x0403])), (28, vec![0x40, 1])]).collect();
    let firefox = hello_of(&CHROME_CIPHERS, &firefox, 1);
    assert_eq!(nearest_name(&firefox, Some("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")), "firefox_139");
    assert_eq!(nearest_name(&firefox, None), "firefox_151");

    // Apple: GREASE, no ALPS, zlib.
    let (ciphers, extensions) = chromium(0x0a0a, "example.com", 1);
    let safari: Vec<_> = extensions.iter().filter(|(id, _)| *id != 17613).map(|(id, data)| if *id == 27 { (27, vec![2, 0, 1]) } else { (*id, data.clone()) }).collect();
    let safari = hello_of(&ciphers, &safari, 1);
    let ua = |device: &str, version: &str| format!("Mozilla/5.0 ({device}) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{version} Safari/605.1.15");
    assert_eq!(nearest_name(&safari, Some(&ua("Macintosh; Intel Mac OS X 10_15_7", "17.4"))), "safari_17.2.1");
    assert_eq!(nearest_name(&safari, Some(&ua("Macintosh; Intel Mac OS X 10_15_7", "18.3.1"))), "safari_18.3.1");
    assert_eq!(nearest_name(&safari, Some(&ua("iPhone; CPU iPhone OS 18_1 like Mac OS X", "18.1"))), "safari_ios_17.4.1");
    assert_eq!(nearest_name(&safari, None), "safari_26.4");

    // Of no family: nothing is pretended.
    let (_, extensions) = chromium(0x0a0a, "example.com", 1);
    let curl: Vec<_> = extensions[1..16].iter().filter(|(id, _)| *id != 17613 && *id != 27).cloned().collect();
    let plain = nearest_name(&hello_of(&[0x1301, 0xc02b, 0x00ff], &curl, 1), Some("curl/8.7.1"));
    assert!(plain.starts_with("plain: why; and the hello has the shape of no browser family"), "{plain}");
}

/// Without a hello to go by (a repeat after its connection's record is gone) the
/// User-Agent's claim is all there is: its family and version choose, and that is said.
#[test]
fn without_a_hello_the_user_agent_chooses_the_profile_and_the_reason_says_so() {
    let by = |user_agent: Option<&str>| match nearest_by_user_agent(user_agent, "the record is gone".into()) {
        Built::Nearest { name, why, .. } => {
            assert_eq!(why, "the record is gone; the profile was chosen by the request's User-Agent alone");
            name
        }
        Built::Plain { why } => format!("plain: {why}"),
        Built::Mirrored(_) => unreachable!(),
    };
    let chromium = |product: &str| format!("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) {product} Safari/537.36");
    assert_eq!(by(Some(&chromium("Chrome/120.0.0.0"))), "chrome_120");
    assert_eq!(by(Some(&chromium("Chrome/131.0.0.0 Edg/131.0.0.0"))), "edge_131");
    assert_eq!(by(Some("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")), "firefox_139");
    assert_eq!(by(Some("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3.1 Safari/605.1.15")), "safari_18.3.1");
    assert_eq!(by(Some("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1")), "safari_ios_17.4.1");
    // A client that claims no browser gets none.
    for nobody in [None, Some("curl/8.7.1"), Some("")] {
        let plain = by(nobody);
        assert!(plain.starts_with("plain: the record is gone; and its User-Agent") && plain.contains("names no browser family"), "{plain}");
    }
}

#[test]
fn build_mirrors_what_it_can_and_names_the_first_thing_it_cannot() {
    let mirrored = build(&ClientFacts { hello: chrome_hello(), h2: Some(chrome_h2()) }, Some(1), None);
    assert!(matches!(&mirrored, Built::Mirrored(mirror) if mirror.h2.is_some()));
    assert!(matches!(build(&ClientFacts { hello: chrome_hello(), h2: None }, None, None), Built::Mirrored(mirror) if mirror.h2.is_none()));
    // The hello is fine, the HTTP/2 opening is not.
    let mut h2 = chrome_h2();
    h2.settings.push((7, 1));
    match build(&ClientFacts { hello: chrome_hello(), h2: Some(h2) }, Some(1), Some("Chrome/131.0.0.0")) {
        Built::Nearest { name, why, .. } => assert_eq!((name.as_str(), why.contains("setting 7")), ("chrome_131", true), "{why}"),
        _ => panic!("mirrored a setting the library cannot send"),
    }
}
