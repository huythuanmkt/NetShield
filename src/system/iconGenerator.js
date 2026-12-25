'use strict';

/**
 * Pure Node.js PNG icon generator (zero native/external dependencies).
 * Generates crisp anti-aliased shield icons for the Windows desktop window & System Tray.
 */

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

// Precomputed CRC32 table for PNG chunks
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makeChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    const rowStart = y * (stride + 1);
    raw[rowStart] = 0; // filter None
    rgba.copy(raw, rowStart + 1, y * stride, (y + 1) * stride);
  }

  const compressed = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    sig,
    makeChunk('IHDR', ihdr),
    makeChunk('IDAT', compressed),
    makeChunk('IEND', Buffer.alloc(0)),
  ]);
}

function clamp01(v) {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}

function lerp(a, b, t) {
  return a + (b - a) * t;
}

// Signed distance approximation to a modern rounded shield centered at (0, 0) in [-1, 1]
function shieldSdf(nx, ny) {
  const ax = Math.abs(nx);
  // Top arch curve
  const topY = -0.82 + 0.14 * (ax * ax);
  const dyTop = topY - ny;
  // Width narrows smoothly toward bottom point (0, 0.88)
  let halfWidth;
  if (ny < 0.08) {
    // Upper shield body
    const t = clamp01((ny - topY) / (0.08 - topY));
    halfWidth = lerp(0.76, 0.72, t * 0.4);
  } else {
    // Curved lower taper
    const t = clamp01((ny - 0.08) / (0.88 - 0.08));
    halfWidth = 0.74 * Math.pow(1 - t, 0.68);
  }
  const dx = ax - halfWidth;
  const dyBottom = ny - 0.88;
  return Math.max(dyTop, dx, dyBottom);
}

function distToSegment(px, py, x1, y1, x2, y2) {
  const vx = x2 - x1;
  const vy = y2 - y1;
  const wx = px - x1;
  const wy = py - y1;
  const c1 = vx * wx + vy * wy;
  if (c1 <= 0) return Math.hypot(px - x1, py - y1);
  const c2 = vx * vx + vy * vy;
  if (c2 <= c1) return Math.hypot(px - x2, py - y2);
  const b = c1 / c2;
  return Math.hypot(px - (x1 + b * vx), py - (y1 + b * vy));
}

function renderShieldIcon(size, variant) {
  const rgba = Buffer.alloc(size * size * 4);
  const palettes = {
    active: {
      top: [16, 185, 129],     // emerald-500
      bottom: [5, 150, 105],   // emerald-600
      border: [110, 231, 183], // emerald-300
      glyph: [255, 255, 255],
    },
    wifi: {
      top: [6, 182, 212],      // cyan-500
      bottom: [16, 185, 129],  // emerald-500
      border: [165, 243, 252], // cyan-200
      glyph: [255, 255, 255],
    },
    paused: {
      top: [100, 116, 139],    // slate-500
      bottom: [71, 85, 105],   // slate-600
      border: [148, 163, 184], // slate-400
      glyph: [226, 232, 240],
    },
  };
  const pal = palettes[variant] || palettes.active;
  const aa = 2.4 / size;

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const nx = ((x + 0.5) / size) * 2 - 1;
      const ny = ((y + 0.5) / size) * 2 - 1;

      const d = shieldSdf(nx, ny);
      const alpha = clamp01(0.5 - d / aa);
      if (alpha <= 0) continue;

      const gradT = clamp01((ny + 0.85) / 1.75);
      let r = lerp(pal.top[0], pal.bottom[0], gradT);
      let g = lerp(pal.top[1], pal.bottom[1], gradT);
      let b = lerp(pal.top[2], pal.bottom[2], gradT);

      // Subtle inner highlight border
      const borderBand = clamp01(1 - Math.abs(d + 0.055) / 0.045);
      if (borderBand > 0) {
        r = lerp(r, pal.border[0], borderBand * 0.55);
        g = lerp(g, pal.border[1], borderBand * 0.55);
        b = lerp(b, pal.border[2], borderBand * 0.55);
      }

      // Draw crisp center glyph
      let glyphMix = 0;
      if (variant === 'paused') {
        // Two vertical pause bars
        const bar1 = Math.max(Math.abs(nx + 0.16) - 0.075, Math.abs(ny + 0.02) - 0.28);
        const bar2 = Math.max(Math.abs(nx - 0.16) - 0.075, Math.abs(ny + 0.02) - 0.28);
        glyphMix = clamp01(0.5 - Math.min(bar1, bar2) / aa);
      } else if (variant === 'wifi') {
        // Wi-Fi dot + 2 arcs inside shield
        const cy = 0.26;
        const dist = Math.hypot(nx, ny - cy);
        const angle = Math.atan2(ny - cy, nx); // -PI/2 is straight up
        const inCone = Math.abs(angle + Math.PI / 2) < 0.72;
        const dot = dist - 0.085;
        let arc1 = 1;
        let arc2 = 1;
        if (inCone) {
          arc1 = Math.abs(dist - 0.28) - 0.055;
          arc2 = Math.abs(dist - 0.48) - 0.055;
        }
        glyphMix = clamp01(0.5 - Math.min(dot, arc1, arc2) / aa);
      } else {
        // Checkmark glyph
        const seg1 = distToSegment(nx, ny, -0.32, 0.02, -0.08, 0.26);
        const seg2 = distToSegment(nx, ny, -0.08, 0.26, 0.36, -0.24);
        glyphMix = clamp01(0.5 - (Math.min(seg1, seg2) - 0.085) / aa);
      }

      if (glyphMix > 0) {
        r = lerp(r, pal.glyph[0], glyphMix);
        g = lerp(g, pal.glyph[1], glyphMix);
        b = lerp(b, pal.glyph[2], glyphMix);
      }

      const off = (y * size + x) * 4;
      rgba[off] = Math.round(r);
      rgba[off + 1] = Math.round(g);
      rgba[off + 2] = Math.round(b);
      rgba[off + 3] = Math.round(alpha * 255);
    }
  }

  return encodePng(size, size, rgba);
}

/**
 * Package multiple PNG images into a modern multi-resolution Windows .ico file.
 * Supported natively by Windows Vista/7/10/11 and electron-builder / NSIS.
 */
function encodeIcoFromPngs(entries) {
  const count = entries.length;
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // Reserved
  header.writeUInt16LE(1, 2); // Type: 1 = ICO
  header.writeUInt16LE(count, 4);

  const dirEntries = [];
  let offset = 6 + count * 16;

  for (const { size, png } of entries) {
    const entry = Buffer.alloc(16);
    entry[0] = size >= 256 ? 0 : size; // width (0 means 256)
    entry[1] = size >= 256 ? 0 : size; // height (0 means 256)
    entry[2] = 0; // color palette
    entry[3] = 0; // reserved
    entry.writeUInt16LE(1, 4); // color planes
    entry.writeUInt16LE(32, 6); // bits per pixel
    entry.writeUInt32LE(png.length, 8); // image bytes
    entry.writeUInt32LE(offset, 12); // image offset
    dirEntries.push(entry);
    offset += png.length;
  }

  return Buffer.concat([header, ...dirEntries, ...entries.map((e) => e.png)]);
}

function generateAllIcons(assetsDir) {
  const dir = assetsDir || path.join(__dirname, '..', '..', 'assets');
  fs.mkdirSync(dir, { recursive: true });

  const outputs = [
    { file: 'app-icon.png', size: 256, variant: 'wifi' },
    { file: 'icon-active.png', size: 64, variant: 'active' },
    { file: 'icon-wifi.png', size: 64, variant: 'wifi' },
    { file: 'icon-paused.png', size: 64, variant: 'paused' },
  ];

  const created = [];
  for (const o of outputs) {
    const png = renderShieldIcon(o.size, o.variant);
    const outPath = path.join(dir, o.file);
    fs.writeFileSync(outPath, png);
    created.push(outPath);
  }

  // Generate multi-resolution Windows .ico for Electron exe & NSIS installer
  const icoSizes = [256, 64, 48, 32, 16];
  const icoEntries = icoSizes.map((size) => ({
    size,
    png: renderShieldIcon(size, 'wifi'),
  }));
  const icoPath = path.join(dir, 'app-icon.ico');
  fs.writeFileSync(icoPath, encodeIcoFromPngs(icoEntries));
  created.push(icoPath);

  return created;
}

if (require.main === module) {
  const files = generateAllIcons();
  console.log('Generated icons:', files.join(', '));
}

module.exports = {
  generateAllIcons,
  renderShieldIcon,
};
