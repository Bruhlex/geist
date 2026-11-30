//! The QR code of a peer's profile, read back by a decoder that is not this crate's and
//! not the encoder's (`rqrr`): what a phone's camera does. Both forms, as they are shown.

use std::io::Read;

use geist_core::qr;
use geist_core::wg::Peers;

/// How many pixels a module is given when a form is turned into a picture.
const SCALE: usize = 4;

/// Reads the one QR code in a greyscale picture.
fn decode(width: usize, height: usize, luma: impl Fn(usize, usize) -> u8) -> String {
    let mut image = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| luma(x, y));
    let grids = image.detect_grids();
    assert_eq!(grids.len(), 1, "the decoder found {} codes", grids.len());
    let (_, text) = grids[0].decode().expect("the decoder found a code and could not read it");
    text
}

/// The terminal form as a terminal shows it: every character two modules high, the
/// foreground `ink` on a background that is the other, and that background all around.
fn read_terminal(text: &str, ink: u8) -> String {
    let lines: Vec<Vec<char>> = text.lines().map(|line| line.chars().collect()).collect();
    let (columns, rows) = (lines[0].len(), lines.len() * 2);
    let margin = 6;
    let drawn = |x: usize, y: usize| {
        let (Some(x), Some(y)) = (x.checked_sub(margin), y.checked_sub(margin)) else { return false };
        match lines.get(y / 2).and_then(|line| line.get(x)) {
            Some('█') => true,
            Some('▀') => y % 2 == 0,
            Some('▄') => y % 2 == 1,
            _ => false,
        }
    };
    decode((columns + 2 * margin) * SCALE, (rows + 2 * margin) * SCALE, |x, y| if drawn(x / SCALE, y / SCALE) { ink } else { 255 - ink })
}

/// A PNG as this crate writes them, taken apart by the book: the signature, the chunks
/// with their checksums, the header, the compressed rows. Its side in pixels, and one
/// byte a pixel.
fn read_png(png: &[u8]) -> (usize, Vec<u8>) {
    assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n", "not a PNG");
    let (mut at, mut chunks) = (8, Vec::new());
    while at < png.len() {
        let len = u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
        let (kind, data) = (&png[at + 4..at + 8], &png[at + 8..at + 8 + len]);
        let mut crc = flate2::Crc::new();
        crc.update(kind);
        crc.update(data);
        assert_eq!(crc.sum().to_be_bytes(), png[at + 8 + len..at + 12 + len], "the checksum of {} is wrong", String::from_utf8_lossy(kind));
        chunks.push((kind, data));
        at += 12 + len;
    }
    assert_eq!(chunks.iter().map(|(kind, _)| *kind).collect::<Vec<_>>(), [b"IHDR", b"IDAT", b"IEND"]);
    let header = chunks[0].1;
    let (width, height) = (u32::from_be_bytes(header[..4].try_into().unwrap()) as usize, u32::from_be_bytes(header[4..8].try_into().unwrap()) as usize);
    // One bit a pixel, greyscale, not interlaced.
    assert_eq!((width, &header[8..]), (height, &[1u8, 0, 0, 0, 0][..]));
    let mut rows = Vec::new();
    flate2::read::ZlibDecoder::new(chunks[1].1).read_to_end(&mut rows).unwrap();
    let stride = width.div_ceil(8);
    assert_eq!(rows.len(), (stride + 1) * height);
    let mut pixels = Vec::with_capacity(width * height);
    for row in rows.chunks(stride + 1) {
        assert_eq!(row[0], 0, "a row with a filter this reader does not undo");
        pixels.extend((0..width).map(|x| if row[1 + x / 8] & (0x80 >> (x % 8)) != 0 { 255u8 } else { 0 }));
    }
    (width, pixels)
}

#[test]
fn the_qr_code_decodes_to_the_profile() {
    let tmp = tempfile::tempdir().unwrap();
    let peers = Peers::load(&tmp.path().join("wireguard.json")).unwrap();
    peers.add("iPhone").unwrap();
    // An address as a home network has them, and the longest host name there can be.
    for endpoint in ["192.168.178.23:51820".to_string(), format!("{}.{}.example:51820", "a".repeat(63), "b".repeat(63))] {
        let profile = peers.profile("iPhone", &endpoint).unwrap();
        assert!(profile.contains("PrivateKey = ") && profile.contains(&format!("Endpoint = {endpoint}\n")));

        // On a terminal that writes light on dark, and on one that writes dark on light.
        let on_dark = qr::terminal(&profile).unwrap();
        assert_eq!(read_terminal(&on_dark, 255), profile);
        let on_light = qr::terminal_with(&profile, true).unwrap();
        assert_eq!(read_terminal(&on_light, 0), profile);
        // The wrong way round it is a light code on dark, which is not what a scanner
        // is promised to read: the two forms are not the same picture.
        assert_ne!(on_dark, on_light);

        // The PNG: black on white, the quiet zone in it.
        let side = qr::Matrix::of(&profile).unwrap().side();
        let (width, pixels) = read_png(&qr::png(&profile, SCALE).unwrap());
        assert_eq!(width, side * SCALE);
        assert!(pixels[..width * qr::QUIET * SCALE].iter().all(|pixel| *pixel == 255), "the quiet zone is not white");
        assert_eq!(decode(width, width, |x, y| pixels[y * width + x]), profile);
        // One pixel a module is still a code.
        let (small, pixels) = read_png(&qr::png(&profile, 1).unwrap());
        assert_eq!(small, side);
        assert_eq!(decode(side * 3, side * 3, |x, y| pixels[(y / 3) * side + x / 3]), profile);
    }
    // The ordinary profile fits a terminal of eighty columns.
    let ordinary = qr::terminal(&peers.profile("iPhone", "192.168.178.23:51820").unwrap()).unwrap();
    let columns = ordinary.lines().next().unwrap().chars().count();
    assert!(columns <= 80 && ordinary.lines().count() <= 40, "{columns} columns, {} lines", ordinary.lines().count());
}
