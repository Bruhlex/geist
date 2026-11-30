// Draws the extension's icons and writes them as PNGs: `node extension/tools/make-icons.mjs`.
// Nothing is downloaded; the files in `icons/` are what this wrote.
//
// The picture: a ring with a dot in it and a line that enters and leaves: traffic passing
// through. It stands on nothing, so Chrome's toolbar shows through, light or dark: pink (the
// navy theme's button pink, deepening to its scrollbar pink) when Chrome is sent through the
// proxy (`on-N.png`), grey when it is not (`off-N.png`). Each colour keeps above 3:1 against a
// white toolbar and against a dark one (#202124). The strokes sit on whole pixels at 16 and 32.

import { deflateSync } from 'node:zlib';
import { mkdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const crcTable = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc = (bytes) => {
  let c = 0xffffffff;
  for (const b of bytes) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};
function chunk(kind, data) {
  const out = Buffer.alloc(12 + data.length);
  out.writeUInt32BE(data.length, 0);
  out.write(kind, 4, 'latin1');
  data.copy(out, 8);
  out.writeUInt32BE(crc(out.subarray(4, 8 + data.length)), 8 + data.length);
  return out;
}

/** Whether the point (x, y) of the unit square is on the mark. In sixteenths: a ring of 11
 *  across and 2 thick, a dot of 3, and a bar 2 high from the edges into the ring. */
function at(x, y) {
  const d = Math.hypot(x - 0.5, y - 0.5);
  const ring = d <= 5.5 / 16 && d >= 3.5 / 16;
  // The bar stops at the ring and goes on behind it; what passes is the dot in the middle.
  const bar = Math.abs(y - 0.5) <= 1 / 16 && ((x >= 0.5 / 16 && x <= 3.5 / 16) || (x >= 12.5 / 16 && x <= 15.5 / 16));
  const dot = d <= 1.6 / 16;
  return ring || bar || dot;
}

const rgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));

/** Colours along the diagonal, from the top left to the bottom right, mixed in sRGB. */
function png(size, [from, to]) {
  const sub = 8;
  const [a, b] = [rgb(from), rgb(to)];
  const rows = Buffer.alloc(size * (1 + size * 4));
  for (let py = 0; py < size; py++) {
    const row = py * (1 + size * 4);
    for (let px = 0; px < size; px++) {
      let mark = 0;
      for (let sy = 0; sy < sub; sy++) {
        for (let sx = 0; sx < sub; sx++) mark += at((px + (sx + 0.5) / sub) / size, (py + (sy + 0.5) / sub) / size);
      }
      const t = (px + py + 1) / (2 * size);
      const o = row + 1 + px * 4;
      for (let k = 0; k < 3; k++) rows[o + k] = Math.round(a[k] + (b[k] - a[k]) * t);
      rows[o + 3] = Math.round((255 * mark) / (sub * sub));
    }
  }
  const head = Buffer.alloc(13);
  head.writeUInt32BE(size, 0);
  head.writeUInt32BE(size, 4);
  head.set([8, 6, 0, 0, 0], 8);
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', head), chunk('IDAT', deflateSync(rows, { level: 9 })), chunk('IEND', Buffer.alloc(0))]);
}

const dir = fileURLToPath(new URL('../icons/', import.meta.url));
mkdirSync(dir, { recursive: true });
// On: #f050aa is 3.3:1 on white and 4.9:1 on #202124, #e91e8c 4.2:1 and 3.9:1.
// Off: #7d8192 is 3.9:1 on white and 4.2:1 on #202124.
for (const [name, colours] of [['on', ['#f050aa', '#e91e8c']], ['off', ['#7d8192', '#7d8192']]]) {
  for (const size of [16, 32, 48, 128]) writeFileSync(`${dir}${name}-${size}.png`, png(size, colours));
}
