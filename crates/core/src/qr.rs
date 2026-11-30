//! A text as a QR code: for a terminal, and as a PNG.
//!
//! What a device scans to join the tunnel is its WireGuard profile ([`crate::wg::Peers::profile`]),
//! some 250 bytes of text. The symbol itself — the bits, the error correction, the mask —
//! is the `qrcode` crate's; what is here is the two ways to show it, each with the quiet
//! zone of [`QUIET`] modules around it that a scanner needs to find the symbol.
//!
//! **A QR code of a profile is the profile**: it holds the peer's private key. Whoever
//! photographs it has the device's place in the tunnel.

use std::io::{self, Write};

use qrcode::{Color, EcLevel, QrCode};

/// How many light modules there are on every side of the symbol.
pub const QUIET: usize = 4;

/// The symbol: `size` modules a side, each dark or light.
pub struct Matrix {
    size: usize,
    dark: Vec<bool>,
}

impl Matrix {
    /// The symbol for `text`, with the lowest level of error correction (L, a twelfth of
    /// it may be unreadable): it is shown on a screen, not printed on a parcel, and is
    /// the smaller for it. An error when the text is longer than a QR code holds (2953
    /// bytes).
    pub fn of(text: &str) -> io::Result<Matrix> {
        let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::L)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("no QR code holds this text ({} bytes): {e}", text.len())))?;
        Ok(Matrix { size: code.width(), dark: code.to_colors().into_iter().map(|color| color == Color::Dark).collect() })
    }

    /// How many modules a side the symbol has, without the quiet zone.
    pub fn size(&self) -> usize {
        self.size
    }

    /// How many modules a side it has with the quiet zone.
    pub fn side(&self) -> usize {
        self.size + 2 * QUIET
    }

    /// Whether the module at `x`, `y` — counted from the corner of the quiet zone — is
    /// dark. The quiet zone, and everything outside, is light.
    pub fn dark(&self, x: usize, y: usize) -> bool {
        let inside = |at: usize| (QUIET..QUIET + self.size).contains(&at);
        inside(x) && inside(y) && self.dark[(y - QUIET) * self.size + (x - QUIET)]
    }
}

/// The code as lines of text, two rows of modules a line (half blocks), for a terminal
/// that writes light on dark: the light modules are the ones that are drawn, so that the
/// code is dark on light as a scanner expects it, quiet zone included. `invert` is for a
/// terminal that writes dark on light: there the dark modules are drawn.
///
/// No escape sequences: only spaces, `█`, `▀` and `▄`.
pub fn terminal_with(text: &str, invert: bool) -> io::Result<String> {
    let matrix = Matrix::of(text)?;
    let side = matrix.side();
    // Whether the module is drawn in the terminal's foreground colour. (A row below the
    // last, when the number of rows is odd, is quiet zone.)
    let ink = |x: usize, y: usize| matrix.dark(x, y) == invert;
    let mut out = String::with_capacity((side * 3 + 1) * side.div_ceil(2));
    for y in (0..side).step_by(2) {
        for x in 0..side {
            out.push(match (ink(x, y), ink(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push('\n');
    }
    Ok(out)
}

/// [`terminal_with`] for a terminal that writes light on dark, as most do.
pub fn terminal(text: &str) -> io::Result<String> {
    terminal_with(text, false)
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc = flate2::Crc::new();
    crc.update(kind);
    crc.update(data);
    out.extend_from_slice(&crc.sum().to_be_bytes());
}

/// The code as a PNG, black on white, each module `scale` pixels a side (at least one,
/// at most 64), the quiet zone included: one bit a pixel, no colour table.
pub fn png(text: &str, scale: usize) -> io::Result<Vec<u8>> {
    let matrix = Matrix::of(text)?;
    let scale = scale.clamp(1, 64);
    let pixels = matrix.side() * scale;
    // Each row: its filter (none), then the pixels, eight to a byte, a set bit white.
    let stride = pixels.div_ceil(8);
    let mut rows = Vec::with_capacity((stride + 1) * pixels);
    for y in 0..pixels {
        rows.push(0);
        let mut row = vec![0u8; stride];
        for x in 0..pixels {
            if !matrix.dark(x / scale, y / scale) {
                row[x / 8] |= 0x80 >> (x % 8);
            }
        }
        rows.extend_from_slice(&row);
    }
    let mut packed = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    packed.write_all(&rows)?;
    let packed = packed.finish()?;

    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header = Vec::with_capacity(13);
    header.extend_from_slice(&(pixels as u32).to_be_bytes());
    header.extend_from_slice(&(pixels as u32).to_be_bytes());
    // One bit a pixel, greyscale; the only compression and filter method there are; not interlaced.
    header.extend_from_slice(&[1, 0, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &header);
    chunk(&mut out, b"IDAT", &packed);
    chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_symbol_has_its_finder_patterns_and_a_quiet_zone() {
        let matrix = Matrix::of("HELLO WORLD").unwrap();
        // Eleven bytes at level L: version 1, 21 modules a side.
        assert_eq!((matrix.size(), matrix.side()), (21, 29));
        // The quiet zone is light, all around, and so is everything beyond it.
        for at in 0..matrix.side() {
            for edge in (0..QUIET).chain(matrix.side() - QUIET..matrix.side() + 2) {
                assert!(!matrix.dark(at, edge) && !matrix.dark(edge, at), "the quiet zone is dark at {at}, {edge}");
            }
        }
        // A finder pattern in three corners: a dark ring of seven, a light ring, a dark
        // square of three. In the fourth corner there is none.
        let finder = |left: usize, top: usize| {
            (0..7).all(|y| {
                (0..7).all(|x| {
                    let ring = x.min(y).min(6 - x).min(6 - y);
                    matrix.dark(QUIET + left + x, QUIET + top + y) == (ring != 1)
                })
            })
        };
        assert!(finder(0, 0) && finder(14, 0) && finder(0, 14));
        assert!(!finder(14, 14));
        // The timing pattern between them: dark and light in turn.
        for at in 8..13 {
            assert_eq!(matrix.dark(QUIET + at, QUIET + 6), at % 2 == 0);
            assert_eq!(matrix.dark(QUIET + 6, QUIET + at), at % 2 == 0);
        }
    }

    #[test]
    fn a_text_longer_than_a_code_holds_is_an_error() {
        assert!(Matrix::of(&"x".repeat(2953)).is_ok());
        let too_long = Matrix::of(&"x".repeat(2954)).map(|_| ()).unwrap_err();
        assert_eq!(too_long.kind(), io::ErrorKind::InvalidInput);
        assert!(too_long.to_string().contains("2954 bytes"), "{too_long}");
        assert!(terminal(&"x".repeat(3000)).is_err() && png(&"x".repeat(3000), 4).is_err());
    }

    #[test]
    fn the_terminal_form_draws_the_light_modules_and_inverted_the_dark_ones() {
        let matrix = Matrix::of("HELLO WORLD").unwrap();
        let (plain, inverted) = (terminal("HELLO WORLD").unwrap(), terminal_with("HELLO WORLD", true).unwrap());
        for (text, invert) in [(&plain, false), (&inverted, true)] {
            let lines: Vec<Vec<char>> = text.lines().map(|line| line.chars().collect()).collect();
            // 29 rows of modules, two a line; every line as wide as the code with its quiet zone.
            assert_eq!(lines.len(), 15);
            assert!(lines.iter().all(|line| line.len() == 29), "{text}");
            assert!(text.chars().all(|c| matches!(c, ' ' | '█' | '▀' | '▄' | '\n')));
            for (row, line) in lines.iter().enumerate() {
                for (x, glyph) in line.iter().enumerate() {
                    let (top, bottom) = (matches!(glyph, '█' | '▀'), matches!(glyph, '█' | '▄'));
                    assert_eq!((top, bottom), (matrix.dark(x, 2 * row) == invert, matrix.dark(x, 2 * row + 1) == invert), "line {row}, column {x}");
                }
            }
        }
        // On a dark terminal the quiet zone is drawn; on a light one it is the paper.
        assert!(plain.starts_with(&"█".repeat(29)) && inverted.starts_with(&" ".repeat(29)));
    }
}
