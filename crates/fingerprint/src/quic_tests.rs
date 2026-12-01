//! The QUIC Initial reader against the RFCs' own samples, against Initials these tests
//! protect themselves (with [`protect`], which makes the RFC 9001 sample bit for bit), and
//! against garbage.

use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

use super::*;
use crate::testutil::*;
use crate::{ClientHello, Transport};

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(digits.len() % 2, 0, "hex of odd length");
    digits.chunks(2).map(|d| u8::from_str_radix(std::str::from_utf8(d).unwrap(), 16).unwrap()).collect()
}

/// The Destination Connection ID of the samples of RFC 9001 and RFC 9369, Appendix A.
const RFC_DCID: &str = "8394c8f03e515708";

/// The CRYPTO frame of the client Initial of RFC 9001 A.2, the same in RFC 9369 A.2: a
/// ClientHello of 241 bytes at offset 0. The payload is this and PADDING to 1162 bytes.
const RFC_CRYPTO_FRAME: &str = "
    060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
    04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
    616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
    04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
    baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
    0d0010000e0403050306030203080408 050806002d00020101001c0002400100
    3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
    75300901100f088394c8f03e51570806 048000ffff";

/// RFC 9001 A.2: the protected client Initial.
const RFC9001_PACKET: &str = "
    c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
    d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399
    1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c
    8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212
    30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5
    457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208
    4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec
    4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3
    485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db
    059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c
    7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8
    9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556
    be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74
    68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a
    c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00
    f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632
    291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964
    25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd
    14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff
    ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198
    e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd
    c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73
    203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f
    cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e
    fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade
    a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047
    90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2
    162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4
    40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0
    6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e
    8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0
    be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400
    54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab
    760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9
    f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4
    056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064
    7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241
    e221af44860018ab0856972e194cd934";

/// RFC 9369 A.2: the protected client Initial of version 2.
const RFC9369_PACKET: &str = "
    d76b3343cf088394c8f03e5157080000 449ea0c95e82ffe67b6abcdb4298b485
    dd04de806071bf03dceebfa162e75d6c 96058bdbfb127cdfcbf903388e99ad04
    9f9a3dd4425ae4d0992cfff18ecf0fdb 5a842d09747052f17ac2053d21f57c5d
    250f2c4f0e0202b70785b7946e992e58 a59ac52dea6774d4f03b55545243cf1a
    12834e3f249a78d395e0d18f4d766004 f1a2674802a747eaa901c3f10cda5500
    cb9122faa9f1df66c392079a1b40f0de 1c6054196a11cbea40afb6ef5253cd68
    18f6625efce3b6def6ba7e4b37a40f77 32e093daa7d52190935b8da58976ff33
    12ae50b187c1433c0f028edcc4c2838b 6a9bfc226ca4b4530e7a4ccee1bfa2a3
    d396ae5a3fb512384b2fdd851f784a65 e03f2c4fbe11a53c7777c023462239dd
    6f7521a3f6c7d5dd3ec9b3f233773d4b 46d23cc375eb198c63301c21801f6520
    bcfb7966fc49b393f0061d974a2706df 8c4a9449f11d7f3d2dcbb90c6b877045
    636e7c0c0fe4eb0f697545460c806910 d2c355f1d253bc9d2452aaa549e27a1f
    ac7cf4ed77f322e8fa894b6a83810a34 b361901751a6f5eb65a0326e07de7c12
    16ccce2d0193f958bb3850a833f7ae43 2b65bc5a53975c155aa4bcb4f7b2c4e5
    4df16efaf6ddea94e2c50b4cd1dfe060 17e0e9d02900cffe1935e0491d77ffb4
    fdf85290fdd893d577b1131a610ef6a5 c32b2ee0293617a37cbb08b847741c3b
    8017c25ca9052ca1079d8b78aebd4787 6d330a30f6a8c6d61dd1ab5589329de7
    14d19d61370f8149748c72f132f0fc99 f34d766c6938597040d8f9e2bb522ff9
    9c63a344d6a2ae8aa8e51b7b90a4a806 105fcbca31506c446151adfeceb51b91
    abfe43960977c87471cf9ad4074d30e1 0d6a7f03c63bd5d4317f68ff325ba3bd
    80bf4dc8b52a0ba031758022eb025cdd 770b44d6d6cf0670f4e990b22347a7db
    848265e3e5eb72dfe8299ad7481a4083 22cac55786e52f633b2fb6b614eaed18
    d703dd84045a274ae8bfa73379661388 d6991fe39b0d93debb41700b41f90a15
    c4d526250235ddcd6776fc77bc97e7a4 17ebcb31600d01e57f32162a8560cacc
    7e27a096d37a1a86952ec71bd89a3e9a 30a2a26162984d7740f81193e8238e61
    f6b5b984d4d3dfa033c1bb7e4f0037fe bf406d91c0dccf32acf423cfa1e70710
    10d3f270121b493ce85054ef58bada42 310138fe081adb04e2bd901f2f13458b
    3d6758158197107c14ebb193230cd115 7380aa79cae1374a7c1e5bbcb80ee23e
    06ebfde206bfb0fcbc0edc4ebec30966 1bdd908d532eb0c6adc38b7ca7331dce
    8dfce39ab71e7c32d318d136b6100671 a1ae6a6600e3899f31f0eed19e3417d1
    34b90c9058f8632c798d4490da498730 7cba922d61c39805d072b589bd52fdf1
    e86215c2d54e6670e07383a27bbffb5a ddf47d66aa85a0c6f9f32e59d85a44dd
    5d3b22dc2be80919b490437ae4f36a0a e55edf1d0b5cb4e9a3ecabee93dfc6e3
    8d209d0fa6536d27a5d6fbb17641cde2 7525d61093f1b28072d111b2b4ae5f89
    d5974ee12e5cf7d5da4d6a31123041f3 3e61407e76cffcdcfd7e19ba58cf4b53
    6f4c4938ae79324dc402894b44faf8af bab35282ab659d13c93f70412e85cb19
    9a37ddec600545473cfb5a05e08d0b20 9973b2172b4d21fb69745a262ccde96b
    a18b2faa745b6fe189cf772a9f84cbfc";

/// The samples' unprotected payload: the CRYPTO frame, then PADDING.
fn rfc_payload() -> Vec<u8> {
    let mut payload = unhex(RFC_CRYPTO_FRAME);
    payload.resize(1162, 0);
    payload
}

/// The samples' ClientHello: the CRYPTO frame without its type, offset and length.
fn rfc_hello() -> Vec<u8> {
    unhex(RFC_CRYPTO_FRAME)[4..].to_vec()
}

/// A variable-length integer in its shortest form (RFC 9000 16).
fn varint(v: u64) -> Vec<u8> {
    match v {
        0..=0x3f => vec![v as u8],
        0x40..=0x3fff => (0x4000 | v as u16).to_be_bytes().to_vec(),
        0x4000..=0x3fff_ffff => (0x8000_0000 | v as u32).to_be_bytes().to_vec(),
        _ => (0xc000_0000_0000_0000 | v).to_be_bytes().to_vec(),
    }
}

fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x06];
    frame.extend(varint(offset));
    frame.extend(varint(data.len() as u64));
    frame.extend(data);
    frame
}

/// The first byte of a client Initial of the keys' version with a packet number of
/// `pn_len` bytes, before header protection.
fn initial_first_byte(version: u32, pn_len: usize) -> u8 {
    let kind = if version == VERSION_2 { 0b01 } else { 0b00 };
    0xc0 | kind << 4 | (pn_len as u8 - 1)
}

/// The protect side, as a client does it (RFC 9001 5.3 and 5.4): a long header with
/// `first` as its first byte (whose low two bits give the packet number's length), a
/// two-byte Length, the payload sealed with AES-128-GCM, then header protection.
fn protect_raw(
    keys: &InitialKeys,
    first: u8,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    pn: u64,
    frames: &[u8],
) -> Vec<u8> {
    let pn_len = usize::from(first & 3) + 1;
    let mut packet = vec![first];
    packet.extend(keys.version.to_be_bytes());
    packet.push(dcid.len() as u8);
    packet.extend(dcid);
    packet.push(scid.len() as u8);
    packet.extend(scid);
    packet.extend(varint(token.len() as u64));
    packet.extend(token);
    let length = pn_len + frames.len() + 16;
    assert!((20..0x4000).contains(&length), "a packet header protection can sample, with a two-byte Length");
    packet.extend((0x4000 | length as u16).to_be_bytes());
    let pn_offset = packet.len();
    packet.extend(&pn.to_be_bytes()[8 - pn_len..]);

    let mut nonce = keys.iv;
    for (n, p) in nonce[4..].iter_mut().zip(pn.to_be_bytes()) {
        *n ^= p;
    }
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &keys.key).unwrap());
    let mut sealed = frames.to_vec();
    let nonce = Nonce::assume_unique_for_key(nonce);
    key.seal_in_place_append_tag(nonce, Aad::from(&packet[..]), &mut sealed).unwrap();
    packet.extend(sealed);

    let hp = HeaderProtectionKey::new(&AES_128, &keys.hp).unwrap();
    let mask = hp.new_mask(&packet[pn_offset + 4..pn_offset + 20]).unwrap();
    packet[0] ^= mask[0] & 0x0f;
    for (byte, m) in packet[pn_offset..pn_offset + pn_len].iter_mut().zip(&mask[1..]) {
        *byte ^= m;
    }
    packet
}

fn protect(
    keys: &InitialKeys,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    pn: u64,
    pn_len: usize,
    frames: &[u8],
) -> Vec<u8> {
    protect_raw(keys, initial_first_byte(keys.version, pn_len), dcid, scid, token, pn, frames)
}

/// splitmix64: the same sequence every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number in `0..n`.
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }

    /// Random bytes, a random number of them in `from..to`.
    fn some_bytes(&mut self, from: usize, to: usize) -> Vec<u8> {
        let n = from + self.below(to - from);
        self.bytes(n)
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.below(i + 1);
            items.swap(i, j);
        }
    }
}

fn assemble(packets: &[InitialPacket]) -> CryptoAssembler {
    let mut assembler = CryptoAssembler::new();
    packets.iter().flat_map(InitialPacket::crypto).for_each(|(offset, data)| assembler.push(offset, data));
    assembler
}

fn mask_of(hp: &[u8; 16], sample: &str) -> Vec<u8> {
    HeaderProtectionKey::new(&AES_128, hp).unwrap().new_mask(&unhex(sample)).unwrap().to_vec()
}

#[test]
fn rfc9001_client_initial_decrypts() {
    let dcid = unhex(RFC_DCID);
    // A.1: the client's secret and keys.
    assert_eq!(
        client_initial_secret(VERSION_1, &dcid).map(|s| s.to_vec()),
        Some(unhex("c00cf151ca5be075ed0ebfb5c80323c4 2d6b7db67881289af4008f1f6c357aea"))
    );
    let keys = initial_keys(VERSION_1, &dcid).expect("the keys of version 1");
    assert_eq!(keys.version, VERSION_1);
    assert_eq!(keys.key.to_vec(), unhex("1f369613dd76d5467730efcbe3b1a22d"));
    assert_eq!(keys.iv.to_vec(), unhex("fa044b2f42a3fd3b46fb255c"));
    assert_eq!(keys.hp.to_vec(), unhex("9f50449e04a0e810283a1e9933adedd2"));
    // A.2: the header protection mask of the sample.
    assert_eq!(mask_of(&keys.hp, "d1b1c98dd7689fb8ec11d242b123dc9b"), unhex("437b9aec36"));

    let datagram = unhex(RFC9001_PACKET);
    assert_eq!(datagram.len(), 1200);
    assert_eq!(version_and_dcid(&datagram), Some((VERSION_1, &dcid[..])));
    let packets = open_initial(&datagram, &keys).expect("the sample opens");
    assert_eq!(packets.len(), 1);
    let p = &packets[0];
    assert_eq!(p.version, VERSION_1);
    assert_eq!(p.dcid, dcid);
    assert!(p.scid.is_empty() && p.token.is_empty());
    assert_eq!(p.packet_number, 2);
    assert_eq!(p.len, 1200);
    assert_eq!(p.payload, rfc_payload(), "the unprotected payload of A.2");
    assert_eq!(p.frames, [Frame::Crypto { offset: 0, data: rfc_hello() }, Frame::Padding(1162 - 245)]);
    assert_eq!(assemble(&packets).client_hello(), Some(rfc_hello()));

    // The protect side the other tests build their packets with makes the sample bit for bit.
    assert_eq!(protect(&keys, &dcid, &[], &[], 2, 4, &rfc_payload()), datagram);
    // The keys of version 2 are not this packet's, nor are those of another connection ID.
    let v2 = initial_keys(VERSION_2, &dcid).unwrap();
    assert_eq!(open_initial(&datagram, &v2), Err(QuicError::Version(VERSION_1)));
    let other = initial_keys(VERSION_1, &dcid[1..]).unwrap();
    assert_eq!(open_initial(&datagram, &other), Err(QuicError::Decrypt));
}

#[test]
fn rfc9369_v2_client_initial_decrypts() {
    let dcid = unhex(RFC_DCID);
    // A.1
    assert_eq!(
        client_initial_secret(VERSION_2, &dcid).map(|s| s.to_vec()),
        Some(unhex("14ec9d6eb9fd7af83bf5a668bc17a7e2 83766aade7ecd0891f70f9ff7f4bf47b"))
    );
    let keys = initial_keys(VERSION_2, &dcid).expect("the keys of version 2");
    assert_eq!(keys.version, VERSION_2);
    assert_eq!(keys.key.to_vec(), unhex("8b1a0bc121284290a29e0971b5cd045d"));
    assert_eq!(keys.iv.to_vec(), unhex("91f73e2351d8fa91660e909f"));
    assert_eq!(keys.hp.to_vec(), unhex("45b95e15235d6f45a6b19cbcb0294ba9"));
    // A.2
    assert_eq!(mask_of(&keys.hp, "ffe67b6abcdb4298b485dd04de806071"), unhex("94a0c95e80"));

    let datagram = unhex(RFC9369_PACKET);
    assert_eq!(datagram.len(), 1200);
    assert_eq!(version_and_dcid(&datagram), Some((VERSION_2, &dcid[..])));
    let packets = open_initial(&datagram, &keys).expect("the sample opens");
    assert_eq!(packets.len(), 1);
    let p = &packets[0];
    assert_eq!((p.version, &p.dcid, p.packet_number, p.len), (VERSION_2, &dcid, 2, 1200));
    assert_eq!(p.payload, rfc_payload(), "the unprotected payload of A.2");
    assert_eq!(p.frames, [Frame::Crypto { offset: 0, data: rfc_hello() }, Frame::Padding(1162 - 245)]);
    assert_eq!(assemble(&packets).client_hello(), Some(rfc_hello()));

    // Version 2's Initial is type 0b01: the first byte before protection is 0xd3.
    assert_eq!(protect(&keys, &dcid, &[], &[], 2, 4, &rfc_payload()), datagram);
    let v1 = initial_keys(VERSION_1, &dcid).unwrap();
    assert_eq!(open_initial(&datagram, &v1), Err(QuicError::Version(VERSION_2)));
    // A version 1 Initial's type bits (0b00) are version 2's Retry: not an Initial.
    let retry_like = protect_raw(&keys, 0xc3, &dcid, &[], &[], 0, &rfc_payload());
    assert_eq!(open_initial(&retry_like, &keys), Err(QuicError::NotInitial));
}

#[test]
fn keys_exist_for_versions_1_and_2_and_connection_ids_of_up_to_20_bytes() {
    assert!(initial_keys(VERSION_1, &[]).is_some(), "a zero-length ID still derives keys");
    assert!(initial_keys(VERSION_2, &[7; 20]).is_some());
    assert_eq!(initial_keys(VERSION_1, &[7; 21]), None);
    assert_eq!(initial_keys(0, &[7; 8]), None, "version negotiation");
    assert_eq!(initial_keys(0xff00_001d, &[7; 8]), None, "a draft");
    assert_eq!(initial_keys(0x1a2a_3a4a, &[7; 8]), None, "a reserved version");
    assert_ne!(initial_keys(VERSION_1, &[7; 8]), initial_keys(VERSION_1, &[7; 9]));

    let datagram = unhex(RFC9001_PACKET);
    assert_eq!(version_and_dcid(&datagram[..14]), Some((VERSION_1, &datagram[6..14])));
    assert_eq!(version_and_dcid(&datagram[..13]), None, "the ID is cut off");
    assert_eq!(version_and_dcid(&[]), None);
    assert_eq!(version_and_dcid(&[0x40, 0, 0, 0, 1, 0]), None, "a short header");
    // Of a version it does not know, the invariant header (RFC 8999): IDs up to 255 bytes.
    let mut unknown = vec![0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 30];
    unknown.extend([9; 30]);
    unknown.push(0);
    assert_eq!(version_and_dcid(&unknown), Some((0x1a2a_3a4a, &[9u8; 30][..])));
}

/// A hello the size of a browser's: a post-quantum key share, transport parameters and an
/// ECH-sized extension make it longer than one Initial packet holds.
fn browser_sized_hello() -> Vec<u8> {
    let mut tp = Vec::new();
    let params = [(0x01u64, varint(30_000)), (0x04, varint(15_728_640)), (0x0f, vec![0xab; 8]), (0x2ab2, vec![])];
    for (id, value) in params {
        tp.extend(varint(id));
        tp.extend(varint(value.len() as u64));
        tp.extend(value);
    }
    let exts = [
        (0x0a0a, vec![]),
        (0, ext_sni("www.example.com")),
        (10, ext_list16(&[0x1a1a, 4588, 29, 23])),
        (13, ext_list16(&[0x0403, 0x0804, 0x0401])),
        (16, ext_alpn(&[b"h3"])),
        (43, ext_list8(&[0x2a2a, 0x0304])),
        (45, vec![1, 1]),
        (51, ext_key_shares(&[(0x1a1a, 1), (4588, 1216), (29, 32)])),
        (57, tp),
        (0xfe0d, vec![0x42; 250]),
        (0xfafa, vec![0]),
    ];
    client_hello_msg(0x0303, &[0x0a0a, 0x1301, 0x1302, 0x1303], Some(&exts))
}

/// A datagram of a test connection and the parts of the hello its packets carry.
struct Datagram {
    bytes: Vec<u8>,
    packets: usize,
    pieces: Vec<(usize, usize)>,
}

/// What may follow a client's last Initial in a datagram, none of it read: zeros padding the
/// datagram, a 0-RTT packet, a packet of another connection, a short-header packet.
fn trailer(rng: &mut Rng, version: u32, dcid: &[u8]) -> Vec<u8> {
    match rng.below(5) {
        0 => vec![0; rng.below(300) + 1],
        1 => {
            let zero_rtt = if version == VERSION_2 { 0b10 } else { 0b01 };
            let mut p = vec![0xc0 | zero_rtt << 4 | rng.below(16) as u8];
            p.extend(version.to_be_bytes());
            p.push(dcid.len() as u8);
            p.extend(dcid);
            p.extend(rng.some_bytes(1, 201));
            p
        }
        2 => {
            let handshake = if version == VERSION_2 { 0b11 } else { 0b10 };
            let mut p = vec![0xc0 | handshake << 4];
            p.extend(version.to_be_bytes());
            p.push(dcid.len() as u8);
            p.extend(dcid);
            p.extend(rng.some_bytes(1, 201));
            p
        }
        3 => {
            // An Initial of another connection: another ID, its own keys.
            let other: Vec<u8> = dcid.iter().map(|b| b ^ 0x55).collect();
            let keys = initial_keys(version, &other).unwrap();
            protect(&keys, &other, &[], &[], 0, 1, &[1, 0, 0, 0])
        }
        _ => {
            let mut p = vec![0x40 | rng.below(64) as u8];
            p.extend(rng.some_bytes(1, 101));
            p
        }
    }
}

/// A client's Initials carrying `hello` in CRYPTO frames: cut at random offsets, pieces
/// stretched over their neighbours, some sent twice, shuffled; PING, ACK and PADDING frames
/// between them; packets of up to 80, 300 or 1100 bytes of frames, one to three of them per
/// datagram, with random packet number lengths; sometimes something after the last Initial;
/// the datagrams sometimes reordered.
fn initials_of(rng: &mut Rng, keys: &InitialKeys, dcid: &[u8], hello: &[u8]) -> Vec<Datagram> {
    let n = hello.len();
    let budget = rng.pick(&[80, 300, 1100]);
    let mut cuts: Vec<usize> = (0..rng.below(16)).map(|_| rng.below(n + 1)).collect();
    cuts.extend((0..=n).step_by(budget.min(700)));
    cuts.push(n);
    cuts.sort_unstable();
    cuts.dedup();
    let mut pieces: Vec<(usize, usize)> = cuts.windows(2).map(|w| (w[0], w[1])).collect();
    for piece in &mut pieces {
        if rng.chance(30) {
            piece.0 = piece.0.saturating_sub(rng.below(60));
        }
        if rng.chance(30) {
            piece.1 = (piece.1 + rng.below(60)).min(n);
        }
    }
    for _ in 0..rng.below(4) {
        let again = rng.pick(&pieces);
        pieces.push(again);
    }
    if rng.chance(20) {
        let at = rng.below(n + 1);
        pieces.push((at, at));
    }
    rng.shuffle(&mut pieces);

    let scid = rng.some_bytes(0, 21);
    let token = if rng.chance(30) { rng.some_bytes(1, 81) } else { Vec::new() };
    // The packets, as (frames, pieces).
    let mut packets: Vec<(Vec<u8>, Vec<(usize, usize)>)> = vec![(Vec::new(), Vec::new())];
    for (start, end) in pieces {
        let frame = crypto_frame(start as u64, &hello[start..end]);
        let current = packets.last_mut().unwrap();
        if !current.0.is_empty() && current.0.len() + frame.len() > budget {
            packets.push((Vec::new(), Vec::new()));
        }
        let current = packets.last_mut().unwrap();
        match rng.below(8) {
            0 => current.0.push(0x01),
            1 => current.0.extend([0x02, 0, 0, 0, 0]),
            2 => current.0.extend([0x03, 0x05, 0x10, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00]),
            3 => current.0.extend(vec![0; rng.below(20) + 1]),
            _ => {}
        }
        current.0.extend(frame);
        current.1.push((start, end));
    }

    let mut datagrams = Vec::new();
    let mut pn = 0u64;
    let mut packets = packets.into_iter().peekable();
    while packets.peek().is_some() {
        let mut datagram = Datagram { bytes: Vec::new(), packets: 0, pieces: Vec::new() };
        for _ in 0..rng.below(3) + 1 {
            let Some((mut frames, pieces)) = packets.next() else { break };
            if rng.chance(30) {
                frames.extend(vec![0; rng.below(200)]);
            }
            frames.resize(frames.len().max(4), 0);
            let pn_len = rng.below(4) + 1;
            datagram.bytes.extend(protect(keys, dcid, &scid, &token, pn, pn_len, &frames));
            datagram.packets += 1;
            datagram.pieces.extend(pieces);
            pn += 1;
        }
        if rng.chance(40) {
            datagram.bytes.extend(trailer(rng, keys.version, dcid));
        }
        datagrams.push(datagram);
    }
    if rng.chance(50) {
        rng.shuffle(&mut datagrams);
    }
    datagrams
}

#[test]
fn the_client_hello_is_rebuilt_from_any_split_of_the_initial() {
    let hellos = [rfc_hello(), browser_sized_hello()];
    assert!(hellos[1].len() > 1600, "more than an Initial holds: {}", hellos[1].len());
    let mut rng = Rng(0x5157_0001);
    let (mut most_datagrams, mut most_packets) = (0, 0);
    for round in 0..400 {
        let version = if round % 2 == 0 { VERSION_1 } else { VERSION_2 };
        let hello = &hellos[round % 3 % 2];
        let dcid = rng.some_bytes(8, 21);
        let keys = initial_keys(version, &dcid).unwrap();
        let datagrams = initials_of(&mut rng, &keys, &dcid, hello);
        most_datagrams = most_datagrams.max(datagrams.len());

        let mut assembler = CryptoAssembler::new();
        let mut arrived = vec![false; hello.len()];
        for datagram in &datagrams {
            // What the proxy does: the keys from the datagram's own header.
            let (v, id) = version_and_dcid(&datagram.bytes).expect("a long header");
            assert_eq!((v, id), (version, &dcid[..]));
            let packets = open_initial(&datagram.bytes, &initial_keys(v, id).unwrap())
                .unwrap_or_else(|e| panic!("round {round}: {e}"));
            assert_eq!(packets.len(), datagram.packets, "round {round}: what follows the Initials is not read");
            most_packets = most_packets.max(packets.len());
            for p in &packets {
                assert_eq!((p.version, &p.dcid), (version, &dcid));
                for (offset, data) in p.crypto() {
                    assembler.push(offset, data);
                }
            }
            for &(start, end) in &datagram.pieces {
                arrived[start..end].iter_mut().for_each(|a| *a = true);
            }
            // Out as soon as every byte is in, and not before.
            let whole = arrived.iter().all(|a| *a);
            assert_eq!(assembler.client_hello().is_some(), whole, "round {round}");
            assert!(!assembler.cannot_complete());
        }
        assert_eq!(assembler.client_hello().as_deref(), Some(&hello[..]), "round {round}");
    }
    // The generator did spread hellos wide: many datagrams, several packets in one.
    assert!(most_datagrams >= 10 && most_packets >= 3, "{most_datagrams} {most_packets}");
    // The rebuilt hello is the one the TCP parser reads.
    let rebuilt = ClientHello::from_recorded(&hellos[1], 0x0303).expect("parses");
    assert_eq!(rebuilt.sni().as_deref(), Some("www.example.com"));
    assert_eq!(rebuilt.alpn(), ["h3"]);
}

#[test]
fn coalesced_packets_are_split_and_the_split_stops_at_what_is_not_this_initial() {
    let dcid = [0x11; 8];
    let keys = initial_keys(VERSION_1, &dcid).unwrap();
    let hello = rfc_hello();
    let first = protect(&keys, &dcid, &[2; 5], &[], 0, 1, &crypto_frame(0, &hello[..100]));
    let second = protect(&keys, &dcid, &[2; 5], &[], 1, 2, &crypto_frame(100, &hello[100..]));
    let mut datagram = [first.clone(), second.clone()].concat();
    let packets = open_initial(&datagram, &keys).unwrap();
    let numbers_and_lengths: Vec<(u64, usize)> = packets.iter().map(|p| (p.packet_number, p.len)).collect();
    assert_eq!(numbers_and_lengths, [(0, first.len()), (1, second.len())]);
    assert_eq!(assemble(&packets).client_hello(), Some(hello.clone()));

    // Zeros after them, a 0-RTT packet, an Initial of another connection, a short header.
    let mut rng = Rng(7);
    for _ in 0..50 {
        let mut d = datagram.clone();
        d.extend(trailer(&mut rng, VERSION_1, &dcid));
        assert_eq!(open_initial(&d, &keys).unwrap().len(), 2);
    }
    // An Initial of this connection that is broken is not skipped: the datagram is.
    let mut broken = second.clone();
    *broken.last_mut().unwrap() ^= 1;
    datagram = [first.clone(), broken].concat();
    assert_eq!(open_initial(&datagram, &keys), Err(QuicError::Decrypt));
    datagram = [first.clone(), second[..second.len() - 1].to_vec()].concat();
    assert!(matches!(open_initial(&datagram, &keys), Err(QuicError::Malformed(_))));

    // What does not start with this connection's Initial is not one.
    assert_eq!(open_initial(&[], &keys), Err(QuicError::NotInitial));
    assert_eq!(open_initial(&[0; 1200], &keys), Err(QuicError::NotInitial));
    let mut zero_rtt = first.clone();
    zero_rtt[0] = (zero_rtt[0] & 0x0f) | 0xd0;
    assert_eq!(open_initial(&zero_rtt, &keys), Err(QuicError::NotInitial));
    let mut short = first.clone();
    short[0] &= 0x7f;
    assert_eq!(open_initial(&short, &keys), Err(QuicError::NotInitial));
    let mut negotiation = first.clone();
    negotiation[1..5].copy_from_slice(&[0, 0, 0, 0]);
    assert_eq!(open_initial(&negotiation, &keys), Err(QuicError::Version(0)));
}

/// One packet of the given frames, opened.
fn open_frames(frames: &[u8]) -> Result<Vec<Frame>, QuicError> {
    let dcid = [0x22; 8];
    let keys = initial_keys(VERSION_1, &dcid).unwrap();
    let packet = protect(&keys, &dcid, &[], &[], 0, 4, frames);
    open_initial(&packet, &keys).map(|mut p| p.remove(0).frames)
}

#[test]
fn frames_an_initial_may_carry_are_read_and_no_others() {
    // PING, a run of PADDING, ACK with two ranges, ACK with ECN counts, CONNECTION_CLOSE.
    let mut frames = vec![0x01, 0, 0, 0];
    frames.extend([0x02, 0x0a, 0x00, 0x02, 0x01, 0x00, 0x01, 0x01, 0x00]);
    // Largest 5, a delay of two bytes, no further ranges, ECN counts of one, two and four bytes.
    frames.extend([0x03, 0x05, 0x40, 0x10, 0x00, 0x02, 0x01, 0x41, 0x00, 0x80, 0x00, 0x00, 0x01]);
    frames.extend([0x1c, 0x0a, 0x06, 0x03]);
    frames.extend(b"bye");
    frames.extend(crypto_frame(0x3fff_ffff_ffff_fffe, b"x"));
    assert_eq!(
        open_frames(&frames),
        Ok(vec![
            Frame::Ping,
            Frame::Padding(3),
            Frame::Ack { largest: 10 },
            Frame::Ack { largest: 5 },
            Frame::ConnectionClose { error_code: 10, frame_type: 6, reason: b"bye".to_vec() },
            Frame::Crypto { offset: 0x3fff_ffff_ffff_fffe, data: b"x".to_vec() },
        ])
    );
    // A frame type written longer than it needs is still its type.
    assert_eq!(open_frames(&[0x40, 0x01, 0, 0]), Ok(vec![Frame::Ping, Frame::Padding(2)]));

    // Frames of other packet types, and types nobody defined.
    for kind in [0x04u64, 0x05, 0x07, 0x08, 0x0f, 0x10, 0x18, 0x1a, 0x1d, 0x1e, 0x30, 0x2ab2] {
        let mut frames = varint(kind);
        frames.extend([0; 8]);
        assert_eq!(open_frames(&frames), Err(QuicError::Frame(kind)), "type 0x{kind:x}");
    }
    let malformed = |frames: &[u8]| matches!(open_frames(frames), Err(QuicError::Malformed(_)));
    // No frames at all.
    assert!(malformed(&[]));
    // CRYPTO data running past the packet, or past the largest offset a stream may have.
    assert!(malformed(&[0x06, 0x00, 0x05, 1, 2, 3]));
    assert!(malformed(&crypto_frame(0x3fff_ffff_ffff_ffff, b"x")));
    // ACK ranges below packet number 0, an ACK cut off in its ranges or its ECN counts.
    assert!(malformed(&[0x02, 0x01, 0x00, 0x00, 0x02]));
    assert!(malformed(&[0x02, 0x0a, 0x00, 0x01, 0x01, 0x08, 0x01]));
    assert!(malformed(&[0x02, 0x0a, 0x00, 0x05, 0x01, 0x00, 0x00]));
    assert!(malformed(&[0x03, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]));
    // A range count of 2^62 - 1 with nothing behind it.
    assert!(malformed(&[0x02, 0x01, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]));
    // A reason running past the packet.
    assert!(malformed(&[0x1c, 0x00, 0x00, 0x10, b'a']));
    // A varint cut off.
    assert!(malformed(&[0x01, 0x01, 0x01, 0x40]));

    // Reserved bits set under header protection.
    let dcid = [0x22; 8];
    let keys = initial_keys(VERSION_1, &dcid).unwrap();
    let packet = protect_raw(&keys, 0xc0 | 0x04 | 3, &dcid, &[], &[], 0, &[1, 0, 0, 0]);
    assert!(matches!(open_initial(&packet, &keys), Err(QuicError::Malformed(_))));
}

#[test]
fn crypto_frames_out_of_order_and_overlapping_assemble() {
    let hello = rfc_hello();
    let mut a = CryptoAssembler::new();
    assert_eq!(a.client_hello(), None);
    a.push(100, &hello[100..]);
    assert_eq!(a.client_hello(), None, "the end first");
    a.push(2, &hello[2..60]);
    a.push(50, &hello[50..120]);
    a.push(0, &[]);
    a.push(1, &hello[1..3]);
    assert_eq!(a.client_hello(), None, "byte 0 is missing");
    assert!(!a.cannot_complete());
    a.push(0, &hello[..1]);
    assert_eq!(a.client_hello(), Some(hello.clone()));
    // Later bytes at offsets already filled change nothing: the first bytes there stay.
    a.push(0, &[0xee; 300]);
    assert_eq!(a.client_hello(), Some(hello.clone()));

    // Complete as soon as the hello is, whatever lies past it or is missing there.
    let mut a = CryptoAssembler::new();
    a.push(400, b"past a gap");
    a.push(0, &hello[..200]);
    a.push(200, &[&hello[200..], b"and more"].concat());
    assert_eq!(a.client_hello(), Some(hello.clone()));

    // Every order of small pieces, some of them twice and overlapping: out only with the last
    // byte missing until then.
    let mut rng = Rng(42);
    for _ in 0..200 {
        let mut pieces = Vec::new();
        let mut at = 0;
        while at < hello.len() {
            let len = rng.below(12) + 1;
            pieces.push((at.saturating_sub(rng.below(3)), (at + len).min(hello.len())));
            at += len;
        }
        for _ in 0..rng.below(5) {
            let again = rng.pick(&pieces);
            pieces.push(again);
        }
        rng.shuffle(&mut pieces);
        let mut a = CryptoAssembler::new();
        let mut arrived = vec![false; hello.len()];
        for (start, end) in pieces {
            a.push(start as u64, &hello[start..end]);
            arrived[start..end].iter_mut().for_each(|x| *x = true);
            assert_eq!(a.client_hello().is_some(), arrived.iter().all(|x| *x));
        }
        assert_eq!(a.client_hello(), Some(hello.clone()));
    }

    // A stream that starts with another handshake message holds no ClientHello.
    let mut a = CryptoAssembler::new();
    a.push(1, &[0, 0, 1, 0]);
    assert!(!a.cannot_complete(), "the type is not known yet");
    a.push(0, &[2]);
    assert_eq!(a.client_hello(), None);
    assert!(a.cannot_complete());
    // The header cut short: not yet.
    let mut a = CryptoAssembler::new();
    a.push(0, &hello[..3]);
    assert_eq!(a.client_hello(), None);
    assert!(!a.cannot_complete());
}

/// What one datagram can make the assembler hold is bounded by what has arrived: a frame
/// far beyond the bytes that have all arrived from offset 0 is not kept (one byte at offset
/// 65534 held 128 KiB per flow), and which bytes have arrived is a bitset. A hello whose
/// pieces come in any order within that bound is put together as before.
#[test]
fn a_frame_far_beyond_what_has_arrived_holds_no_memory() {
    let mut a = CryptoAssembler::new();
    a.push(65534, &[1]);
    a.push(CRYPTO_GAP as u64 + 1, &[1; 100]);
    assert!(a.footprint() <= 64, "one byte far out holds {} bytes", a.footprint());
    assert_eq!(a.client_hello(), None);
    assert!(!a.cannot_complete());

    // Within the bound it is kept, and what it holds is the bound and its bits at most.
    a.push(CRYPTO_GAP as u64 - 100, &[1; 200]);
    assert!(a.footprint() <= CRYPTO_GAP + CRYPTO_GAP / 8 + 64, "{}", a.footprint());

    // The bound moves with what has arrived: a hello of 40 KiB sent from its end backwards
    // never comes together, sent in order it does, and pieces within the bound may come in
    // any order.
    let body = 40 * 1024 - 4;
    let mut message = vec![1, (body >> 16) as u8, (body >> 8) as u8, body as u8];
    message.extend((0..body).map(|i| (i % 251) as u8));
    let mut backwards = CryptoAssembler::new();
    for (i, chunk) in message.chunks(1000).enumerate().rev() {
        backwards.push((i * 1000) as u64, chunk);
    }
    assert_eq!(backwards.client_hello(), None);
    assert!(backwards.footprint() <= CRYPTO_GAP + CRYPTO_GAP / 8 + 4096, "{}", backwards.footprint());
    let mut rng = Rng(7);
    let mut pieces: Vec<(usize, &[u8])> = message.chunks(1000).enumerate().map(|(i, chunk)| (i * 1000, chunk)).collect();
    // Shuffled in windows of eight pieces: never further apart than the bound.
    for window in pieces.chunks_mut(8) {
        rng.shuffle(window);
    }
    let mut a = CryptoAssembler::new();
    for (at, chunk) in pieces {
        a.push(at as u64, chunk);
    }
    assert_eq!(a.client_hello(), Some(message.clone()));
    // What was cut off when it came too early is kept when it comes again.
    for (i, chunk) in message.chunks(1000).enumerate() {
        backwards.push((i * 1000) as u64, chunk);
    }
    assert_eq!(backwards.client_hello(), Some(message));
}

#[test]
fn the_assembler_stops_at_its_cap() {
    // A hello that fills the cap exactly comes out (in order: the bound past what has
    // arrived would cut a hello this long sent backwards, see above).
    let body = CRYPTO_CAP - 4;
    let mut message = vec![1, (body >> 16) as u8, (body >> 8) as u8, body as u8];
    message.extend((0..body).map(|i| (i % 251) as u8));
    let mut a = CryptoAssembler::new();
    for (i, chunk) in message.chunks(1000).enumerate() {
        a.push((i * 1000) as u64, chunk);
    }
    assert_eq!(a.client_hello(), Some(message.clone()));
    assert!(!a.cannot_complete());

    // One byte longer and it never does, though every byte is offered; that is known from
    // the four bytes of its header.
    let body = CRYPTO_CAP - 3;
    let mut message = vec![1, (body >> 16) as u8, (body >> 8) as u8, body as u8];
    message.extend((0..body).map(|i| (i % 251) as u8));
    let mut a = CryptoAssembler::new();
    a.push(0, &message[..4]);
    assert!(a.cannot_complete());
    for (i, chunk) in message.chunks(1000).enumerate() {
        a.push((i * 1000) as u64, chunk);
    }
    assert_eq!(a.client_hello(), None);
    assert!(a.cannot_complete());
    assert!(a.bytes.len() <= CRYPTO_CAP && a.have.len() * 64 <= CRYPTO_CAP);

    // Nothing at or beyond the cap is kept: such pushes hold no memory, whatever the offset.
    let mut a = CryptoAssembler::new();
    a.push(CRYPTO_CAP as u64, &[1; 100]);
    a.push(u64::MAX - 10, &[1; 100]);
    a.push(u64::MAX, &[1]);
    a.push(1 << 62, &[1; 10]);
    assert!(a.bytes.is_empty() && a.have.is_empty());
    // A piece across the cap keeps what lies below it (here the stream has arrived up to
    // there: it is no hello, so its length says nothing).
    a.push(0, &vec![2; CRYPTO_CAP - 10]);
    a.push(CRYPTO_CAP as u64 - 10, &[7; 100]);
    assert_eq!(a.bytes.len(), CRYPTO_CAP);
    assert_eq!(a.have.iter().map(|word| word.count_ones() as usize).sum::<usize>(), CRYPTO_CAP);
    assert_eq!(a.client_hello(), None);
}

#[test]
fn transport_parameters_are_read_in_order() {
    // RFC 9001 A.2's hello, as sent.
    let expected: Vec<(u64, Vec<u8>)> = vec![
        (0x04, unhex("ffffffffffffffff")), // initial_max_data
        (0x05, unhex("8000ffff")),         // initial_max_stream_data_bidi_local
        (0x07, unhex("8000ffff")),         // initial_max_stream_data_uni
        (0x08, unhex("10")),               // initial_max_streams_bidi
        (0x01, unhex("80007530")),         // max_idle_timeout
        (0x09, unhex("10")),               // initial_max_streams_uni
        (0x0f, unhex(RFC_DCID)),           // initial_source_connection_id
        (0x06, unhex("8000ffff")),         // initial_max_stream_data_bidi_remote
    ];
    assert_eq!(transport_parameters(&rfc_hello()), Some(expected));

    let encode = |params: &[(u64, Vec<u8>)]| {
        let mut out = Vec::new();
        for (id, value) in params {
            out.extend(varint(*id));
            out.extend(varint(value.len() as u64));
            out.extend(value);
        }
        out
    };
    // Identifiers of two, four and eight bytes; the draft's extension number.
    let params =
        vec![(0x2ab2u64, vec![]), (0x4752, vec![1, 2, 3]), (0x00ff_0000, vec![9; 70]), (MAX_STREAM, vec![])];
    let hello = |exts: &[(u16, Vec<u8>)]| client_hello_msg(0x0303, &[0x1301], Some(exts));
    assert_eq!(transport_parameters(&hello(&[(0xffa5, encode(&params))])), Some(params.clone()));
    // With both, the RFC's number.
    let other = vec![(0x01u64, vec![5])];
    assert_eq!(
        transport_parameters(&hello(&[(0xffa5, encode(&other)), (0x39, encode(&params))])),
        Some(params.clone())
    );
    assert_eq!(transport_parameters(&hello(&[(0x39, vec![])])), Some(vec![]));

    // None: without the extension, a value running past it, a message that is not a whole
    // ClientHello.
    assert_eq!(transport_parameters(&hello(&[(0, ext_sni("a.test"))])), None);
    assert_eq!(transport_parameters(&hello(&[(0x39, vec![0x01, 0x05, 0x00])])), None);
    assert_eq!(transport_parameters(&hello(&[(0x39, vec![0x40])])), None);
    assert_eq!(transport_parameters(&[2, 0, 0, 0]), None);
    let whole = rfc_hello();
    assert_eq!(transport_parameters(&whole[..whole.len() - 1]), None);
    assert_eq!(transport_parameters(&[]), None);
}

#[test]
fn ja4_of_a_quic_hello_starts_with_q() {
    let keys = initial_keys(VERSION_1, &unhex(RFC_DCID)).unwrap();
    let packets = open_initial(&unhex(RFC9001_PACKET), &keys).unwrap();
    let raw = assemble(&packets).client_hello().unwrap();
    let hello = ClientHello::from_recorded(&raw, 0x0303).expect("the TCP parser reads it");
    assert_eq!(hello.sni().as_deref(), Some("example.com"));

    let quic = hello.ja4_with(Transport::Quic);
    let tcp = hello.ja4();
    assert_eq!(hello.ja4_with(Transport::Tcp), tcp, "TCP callers get what they got");
    // TLS 1.3, an SNI, 2 cipher suites, 11 extensions, the ALPN protocol "alpn".
    assert!(quic.ja4.starts_with("q13d0211an_"), "{}", quic.ja4);
    assert!(tcp.ja4.starts_with("t13d0211an_"), "{}", tcp.ja4);
    assert_eq!(quic.ja4[1..], tcp.ja4[1..]);
    assert!(quic.ja4_r.starts_with("q13d0211an_1301,1302_"), "{}", quic.ja4_r);
    assert_eq!(quic.ja4_r[1..], tcp.ja4_r[1..]);
}

/// Everything that reads a datagram, for its side effect of not panicking: with the keys of
/// the datagram's own header, and with `fixed`. How many times it opened.
fn exercise(datagram: &[u8], fixed: &[&InitialKeys]) -> Vec<Result<usize, QuicError>> {
    let mut outcomes = Vec::new();
    let mut read = |keys: &InitialKeys| {
        let outcome = open_initial(datagram, keys).map(|packets| {
            let mut total = 0;
            for p in &packets {
                total += p.len;
                assert!(p.dcid.len() <= 20 && p.scid.len() <= 20);
            }
            assert!(total <= datagram.len());
            let assembler = assemble(&packets);
            if let Some(hello) = assembler.client_hello() {
                let _ = transport_parameters(&hello);
                let _ = ClientHello::from_recorded(&hello, 0x0303).map(|h| h.ja4_with(Transport::Quic));
            }
            let _ = assembler.cannot_complete();
            packets.len()
        });
        let _ = outcome.as_ref().map_err(ToString::to_string);
        outcomes.push(outcome);
    };
    if let Some((version, dcid)) = version_and_dcid(datagram)
        && let Some(keys) = initial_keys(version, dcid)
    {
        read(&keys);
    }
    for keys in fixed {
        read(keys);
    }
    outcomes
}

/// A varint of `len` bytes holding the largest value that length can.
fn huge_varint(len: usize) -> Vec<u8> {
    match len {
        1 => vec![0x3f],
        2 => vec![0x7f, 0xff],
        4 => vec![0xbf, 0xff, 0xff, 0xff],
        _ => vec![0xff; 8],
    }
}

#[test]
fn garbage_is_an_error_never_a_panic() {
    let dcid = unhex(RFC_DCID);
    let v1 = initial_keys(VERSION_1, &dcid).unwrap();
    let v2 = initial_keys(VERSION_2, &dcid).unwrap();
    let fixed = [&v1, &v2];
    let mut rng = Rng(0x9a4b_a6e0);

    // Valid datagrams to start from: the samples, and two coalesced Initials of our own.
    let own = {
        let hello = browser_sized_hello();
        let first = protect(&v1, &dcid, &[3; 20], &[4; 16], 0, 2, &crypto_frame(0, &hello[..1000]));
        let mut frames = vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        frames.extend(crypto_frame(1000, &hello[1000..]));
        [first, protect(&v1, &dcid, &[3; 20], &[4; 16], 1, 1, &frames)].concat()
    };
    let valid = [unhex(RFC9001_PACKET), unhex(RFC9369_PACKET), own];
    for d in &valid {
        assert!(exercise(d, &fixed).iter().any(Result::is_ok));
    }

    let mut runs = 0;
    let mut sealed_outcomes = [0usize; 3];
    // 1. Random bytes.
    for _ in 0..20_000 {
        let len = rng.below(1500);
        exercise(&rng.bytes(len), &fixed);
        runs += 1;
    }
    // 2. Long headers with random and extreme fields: versions, connection IDs of 0, 20, 21
    //    and 255 bytes, huge token lengths and Lengths.
    for _ in 0..20_000 {
        let mut d = vec![rng.pick(&[0xc0, 0xc3, 0xd0, 0x80, 0xff]) | rng.below(16) as u8];
        let any_version = rng.next() as u32;
        d.extend(rng.pick(&[VERSION_1, VERSION_2, 0, 0x1a2a_3a4a, any_version]).to_be_bytes());
        for _ in 0..2 {
            let any_len = rng.below(256);
            let len = rng.pick(&[0, 8, 20, 21, 255, any_len]);
            d.push(len as u8);
            // As many bytes as it says, or fewer.
            let there = len.min(rng.below(len + 1) + 8);
            d.extend(rng.bytes(there));
        }
        for _ in 0..2 {
            match rng.below(3) {
                0 => d.extend(huge_varint(rng.pick(&[1, 2, 4, 8]))),
                1 => d.extend(varint(rng.below(1300) as u64)),
                _ => d.extend(rng.some_bytes(0, 3)),
            }
        }
        d.extend(rng.some_bytes(0, 1300));
        exercise(&d, &fixed);
        runs += 1;
    }
    // 3. Valid datagrams, damaged: bits flipped, cut, bytes set to what makes the largest
    //    lengths, ID lengths changed, bytes inserted and removed.
    for _ in 0..30_000 {
        let mut d = valid[rng.below(valid.len())].clone();
        match rng.below(6) {
            0 => {
                for _ in 0..rng.below(4) + 1 {
                    let at = rng.below(d.len());
                    d[at] ^= 1 << rng.below(8);
                }
            }
            1 => d.truncate(rng.below(d.len() + 1)),
            2 => {
                let at = if rng.chance(50) { rng.below(60) } else { rng.below(d.len()) };
                d[at] = rng.pick(&[0x00, 0x3f, 0x40, 0x7f, 0x80, 0xbf, 0xc0, 0xff]);
            }
            3 => {
                let at = rng.pick(&[5, 6 + d[5] as usize]);
                if at < d.len() {
                    d[at] = rng.pick(&[0, 1, 19, 20, 21, 255]);
                }
            }
            4 => {
                let at = rng.below(d.len() + 1);
                if rng.chance(50) && at < d.len() {
                    d.remove(at);
                } else {
                    d.insert(at, rng.next() as u8);
                }
            }
            _ => {
                let mut tail = rng.some_bytes(0, 300);
                if rng.chance(50) {
                    tail.insert(0, d[0]);
                }
                d.extend(tail);
            }
        }
        exercise(&d, &fixed);
        runs += 1;
    }
    // 4. Packets that decrypt, whose frames are garbage: random bytes, and valid frames
    //    damaged, with huge varints where the lengths and offsets are.
    let well_formed = {
        let mut f = vec![0x01, 0x00, 0x00];
        f.extend([0x02, 0x0a, 0x00, 0x02, 0x01, 0x00, 0x01, 0x01, 0x00]);
        f.extend([0x03, 0x05, 0x40, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
        f.extend(crypto_frame(0, &rfc_hello()[..60]));
        f.extend([0x1c, 0x0a, 0x06, 0x03, b'b', b'y', b'e']);
        f.extend(crypto_frame(60, &rfc_hello()[60..]));
        f
    };
    for _ in 0..30_000 {
        let mut frames = match rng.below(3) {
            0 => rng.some_bytes(4, 204),
            _ => well_formed.clone(),
        };
        match rng.below(4) {
            0 => {
                let at = rng.below(frames.len());
                frames[at] ^= 1 << rng.below(8);
            }
            1 => frames.truncate(rng.below(frames.len()) + 1),
            2 => {
                let at = rng.below(frames.len());
                let huge = huge_varint(rng.pick(&[1, 2, 4, 8]));
                frames.splice(at..(at + huge.len()).min(frames.len()), huge);
            }
            _ => {
                let at = rng.below(frames.len());
                frames[at] = rng.pick(&[0x00, 0x3f, 0x40, 0x7f, 0x80, 0xbf, 0xc0, 0xff]);
            }
        }
        frames.resize(frames.len().max(4), 0);
        let keys = rng.pick(&fixed);
        let packet = protect(keys, &dcid, &[], &[], 0, rng.below(4) + 1, &frames);
        for outcome in exercise(&packet, &[]) {
            sealed_outcomes[match outcome {
                Ok(_) => 0,
                Err(QuicError::Frame(_)) => 1,
                Err(QuicError::Malformed(_)) => 2,
                Err(other) => panic!("a sealed packet fails to open: {other}"),
            }] += 1;
        }
        runs += 1;
    }
    assert_eq!(runs, 100_000);
    // The frame parser was reached, and said each thing it can say.
    assert!(sealed_outcomes.iter().all(|n| *n > 1000), "{sealed_outcomes:?}");
}
