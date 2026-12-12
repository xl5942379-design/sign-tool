// 纯 JS 生成 4 位数字验证码图片（PNG），不依赖任何图形库。
// 5x7 点阵字体，放大 6 倍，每位数字随机纵向偏移，再加噪点和干扰线。
const zlib = require('zlib');

const FONT = {
  '0': ['01110', '10001', '10011', '10101', '11001', '10001', '01110'],
  '1': ['00100', '01100', '00100', '00100', '00100', '00100', '01110'],
  '2': ['01110', '10001', '00001', '00010', '00100', '01000', '11111'],
  '3': ['11111', '00010', '00100', '00010', '00001', '10001', '01110'],
  '4': ['00010', '00110', '01010', '10010', '11111', '00010', '00010'],
  '5': ['11111', '10000', '11110', '00001', '00001', '10001', '01110'],
  '6': ['00110', '01000', '10000', '11110', '10001', '10001', '01110'],
  '7': ['11111', '00001', '00010', '00100', '01000', '01000', '01000'],
  '8': ['01110', '10001', '10001', '01110', '10001', '10001', '01110'],
  '9': ['01110', '10001', '10001', '01111', '00001', '00010', '01100'],
};

const W = 200;
const H = 76;
const SCALE = 6;
const COLORS = [
  [30, 41, 59], [17, 78, 105], [76, 29, 149],
  [127, 29, 29], [6, 78, 59], [120, 53, 15],
];

function crcTable() {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c;
  }
  return table;
}
const TABLE = crcTable();
function crc32(buf) {
  let c = -1;
  for (let i = 0; i < buf.length; i++) c = TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ -1) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
}
function toPNG(px, w, h) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const raw = Buffer.alloc(h * (w * 4 + 1));
  for (let y = 0; y < h; y++) {
    raw[y * (w * 4 + 1)] = 0;
    px.copy(raw, y * (w * 4 + 1) + 1, y * w * 4, (y + 1) * w * 4);
  }
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

function makeCaptcha() {
  const px = Buffer.alloc(W * H * 4);
  // 浅色底 + 轻微渐变
  for (let y = 0; y < H; y++) {
    for (let x = 0; x < W; x++) {
      const t = (x + y) / (W + H);
      const i = (y * W + x) * 4;
      px[i] = Math.round(247 - 10 * t);
      px[i + 1] = Math.round(249 - 8 * t);
      px[i + 2] = Math.round(252 - 4 * t);
      px[i + 3] = 255;
    }
  }

  let code = '';
  const digitW = 5 * SCALE;
  const gap = 12;
  const totalW = digitW * 4 + gap * 3;
  let x0 = Math.floor((W - totalW) / 2);

  for (let d = 0; d < 4; d++) {
    const digit = String(Math.floor(Math.random() * 10));
    code += digit;
    const rows = FONT[digit];
    const color = COLORS[Math.floor(Math.random() * COLORS.length)];
    const y0 = Math.floor((H - 7 * SCALE) / 2) + Math.floor(Math.random() * 9) - 4;
    for (let r = 0; r < 7; r++) {
      for (let c = 0; c < 5; c++) {
        if (rows[r][c] !== '1') continue;
        for (let sy = 0; sy < SCALE; sy++) {
          for (let sx = 0; sx < SCALE; sx++) {
            const x = x0 + c * SCALE + sx;
            const y = y0 + r * SCALE + sy;
            if (x < 0 || y < 0 || x >= W || y >= H) continue;
            const i = (y * W + x) * 4;
            px[i] = color[0];
            px[i + 1] = color[1];
            px[i + 2] = color[2];
            px[i + 3] = 255;
          }
        }
      }
    }
    x0 += digitW + gap;
  }

  // 干扰线：两条随机的浅色曲线
  for (let l = 0; l < 2; l++) {
    const color = COLORS[Math.floor(Math.random() * COLORS.length)];
    const amp = 6 + Math.random() * 10;
    const phase = Math.random() * Math.PI * 2;
    const baseY = 20 + Math.random() * (H - 40);
    for (let x = 0; x < W; x++) {
      const y = Math.round(baseY + Math.sin(x / 22 + phase) * amp);
      for (let k = 0; k < 2; k++) {
        const yy = y + k;
        if (yy < 0 || yy >= H) continue;
        const i = (yy * W + x) * 4;
        px[i] = Math.round(px[i] * 0.35 + color[0] * 0.65);
        px[i + 1] = Math.round(px[i + 1] * 0.35 + color[1] * 0.65);
        px[i + 2] = Math.round(px[i + 2] * 0.35 + color[2] * 0.65);
      }
    }
  }

  // 噪点
  for (let n = 0; n < 260; n++) {
    const x = Math.floor(Math.random() * W);
    const y = Math.floor(Math.random() * H);
    const i = (y * W + x) * 4;
    const v = Math.floor(Math.random() * 120) + 90;
    px[i] = v;
    px[i + 1] = v;
    px[i + 2] = v;
  }

  return { code, png: toPNG(px, W, H) };
}

module.exports = { makeCaptcha };
