// Draws the extension's icons and writes them as PNGs: `node extension/tools/make-icons.mjs`.
// Nothing is downloaded; the files in `icons/` are what this wrote.
//
// The picture: a rounded square, and on it a ring with a dot in it and a line that enters and
// leaves: traffic passing through. Green when Chrome is sent through the proxy (`on-N.png`), slate when it is not.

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

/** How much of the picture covers the point (x, y) of the unit square: [ground, mark]. */
function at(x, y) {
  const r = 0.22;
  const cx = Math.min(Math.max(x, r), 1 - r);
  const cy = Math.min(Math.max(y, r), 1 - r);
  const ground = Math.hypot(x - cx, y - cy) <= r;
  const d = Math.hypot(x - 0.5, y - 0.5);
  const ring = d <= 0.3 && d >= 0.19;
  // The bar stops at the ring and goes on behind it; what passes is the dot in the middle.
  const bar = Math.abs(y - 0.5) <= 0.05 && ((x >= 0.1 && x <= 0.24) || (x >= 0.76 && x <= 0.9));
  const dot = d <= 0.085;
  return [ground, ground && (ring || bar || dot)];
}

function png(size, [r, g, b]) {
  const sub = 4;
  const rows = Buffer.alloc(size * (1 + size * 4));
  for (let py = 0; py < size; py++) {
    const row = py * (1 + size * 4);
    for (let px = 0; px < size; px++) {
      let ground = 0;
      let mark = 0;
      for (let sy = 0; sy < sub; sy++) {
        for (let sx = 0; sx < sub; sx++) {
          const [isGround, isMark] = at((px + (sx + 0.5) / sub) / size, (py + (sy + 0.5) / sub) / size);
          ground += isGround;
          mark += isMark;
        }
      }
      const n = sub * sub;
      const m = ground ? mark / ground : 0;
      const o = row + 1 + px * 4;
      rows[o] = Math.round(r + (255 - r) * m);
      rows[o + 1] = Math.round(g + (255 - g) * m);
      rows[o + 2] = Math.round(b + (255 - b) * m);
      rows[o + 3] = Math.round((255 * ground) / n);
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
for (const [name, colour] of [['on', [0x1f, 0x9d, 0x55]], ['off', [0x4b, 0x55, 0x63]]]) {
  for (const size of [16, 32, 48, 128]) writeFileSync(`${dir}${name}-${size}.png`, png(size, colour));
}
