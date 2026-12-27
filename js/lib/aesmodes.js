// AES-128 and its modes in plain JavaScript, no page code. For teaching only: slow and not constant-time.
// It exists because Web Crypto has no ECB, CFB, OFB or XTS. A block is an array of 16 bytes.
// Checked against Node's OpenSSL in tests/aesmodes.test.mjs.

const xt = (a) => ((a << 1) ^ (a & 128 ? 0x11b : 0)) & 255;
const mul = (a, b) => { let r = 0; for (; b; b >>= 1, a = xt(a)) if (b & 1) r ^= a; return r; };

const S = new Array(256), INV = new Array(256);
for (let p = 1, q = 1, i = 0; i < 255; i++) {
  p = p ^ xt(p); // times 3
  q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 255; if (q & 128) q ^= 9; // divided by 3
  const rot = (n) => ((q << n) | (q >> (8 - n))) & 255;
  S[p] = q ^ rot(1) ^ rot(2) ^ rot(3) ^ rot(4) ^ 0x63;
}
S[0] = 0x63;
S.forEach((v, i) => { INV[v] = i; });

const cache = new Map();
function schedule(key) {
  const id = key.join();
  if (cache.has(id)) return cache.get(id);
  const w = [...key];
  for (let i = 16, rc = 1; i < 176; i += 4) {
    let t = w.slice(i - 4, i);
    if (i % 16 === 0) { t = [S[t[1]] ^ rc, S[t[2]], S[t[3]], S[t[0]]]; rc = xt(rc); }
    for (let k = 0; k < 4; k++) w.push(w[i - 16 + k] ^ t[k]);
  }
  const rounds = Array.from({ length: 11 }, (_, r) => w.slice(r * 16, r * 16 + 16));
  cache.set(id, rounds);
  return rounds;
}

export const xor = (a, b) => a.map((v, i) => v ^ b[i]);
export const same = (a, b) => a.every((v, i) => v === b[i]);
const mix = (s, m) => s.map((_, i) => { const c = i - (i % 4); return m.reduce((r, f, k) => r ^ mul(s[c + ((i + k) % 4)], f), 0); });

export function encBlock(key, block) {
  const k = schedule(key);
  let s = xor(block, k[0]);
  for (let r = 1; r <= 10; r++) {
    s = s.map((_, i) => S[s[(i + 4 * (i % 4)) % 16]]); // SubBytes and ShiftRows
    if (r < 10) s = mix(s, [2, 3, 1, 1]);
    s = xor(s, k[r]);
  }
  return s;
}
export function decBlock(key, block) {
  const k = schedule(key);
  let s = [...block];
  for (let r = 10; r >= 1; r--) {
    s = xor(s, k[r]);
    if (r < 10) s = mix(s, [14, 11, 13, 9]);
    s = s.map((_, i) => INV[s[(i + 16 - 4 * (i % 4)) % 16]]);
  }
  return xor(s, k[0]);
}

const addTo = (block, n) => { const b = [...block]; for (let i = 15; n && i >= 0; i--) { n += b[i]; b[i] = n & 255; n >>= 8; } return b; };
const timesAlpha = (t) => { let c = 0; const r = t.map((v) => { const x = ((v << 1) | c) & 255; c = v >> 7; return x; }); if (c) r[0] ^= 0x87; return r; };

// The value that goes into (or masks) AES for each block, for modes that do not depend on the message.
function tweaks({ key2, iv }, n) { const out = [encBlock(key2, iv)]; while (out.length < n) out.push(timesAlpha(out[out.length - 1])); return out; }
const gcmStart = (iv) => [...iv.slice(0, 12), 0, 0, 0, 1];

/** Whole blocks only. o = { key, key2 (XTS), iv (16 bytes: IV, first counter, or sector number) } */
export function encrypt(mode, o, blocks) {
  const { key, iv } = o;
  let prev = iv;
  const T = mode === 'XTS' ? tweaks(o, blocks.length) : null;
  return blocks.map((p, j) => {
    switch (mode) {
      case 'ECB': return encBlock(key, p);
      case 'CBC': return (prev = encBlock(key, xor(p, prev)));
      case 'CFB': return (prev = xor(p, encBlock(key, prev)));
      case 'OFB': return xor(p, (prev = encBlock(key, prev)));
      case 'CTR': return xor(p, encBlock(key, addTo(iv, j)));
      case 'GCM': return xor(p, encBlock(key, addTo(gcmStart(iv), j + 1)));
      case 'XTS': return xor(encBlock(key, xor(p, T[j])), T[j]);
      default: throw new Error(`unknown mode ${mode}`);
    }
  });
}
export function decrypt(mode, o, blocks) {
  const { key, iv } = o;
  const before = (j) => (j ? blocks[j - 1] : iv);
  const T = mode === 'XTS' ? tweaks(o, blocks.length) : null;
  return blocks.map((c, j) => {
    switch (mode) {
      case 'ECB': return decBlock(key, c);
      case 'CBC': return xor(decBlock(key, c), before(j));
      case 'CFB': return xor(c, encBlock(key, before(j)));
      case 'XTS': return xor(decBlock(key, xor(c, T[j])), T[j]);
      default: return encrypt(mode, o, blocks)[j]; // OFB, CTR, GCM: the same XOR again
    }
  });
}

// GCM's tag: every ciphertext block is mixed into one running value.
const big = (b) => b.reduce((r, v) => (r << 8n) | BigInt(v), 0n);
function gf(x, y) {
  let z = 0n;
  for (let i = 127n; i >= 0n; i--) { if ((x >> i) & 1n) z ^= y; y = y & 1n ? (y >> 1n) ^ (0xe1n << 120n) : y >> 1n; }
  return z;
}
export function gcmTag({ key, iv }, blocks) {
  const H = big(encBlock(key, new Array(16).fill(0)));
  let y = 0n;
  blocks.forEach((c) => { y = gf(y ^ big(c), H); });
  y = gf(y ^ BigInt(blocks.length * 128), H) ^ big(encBlock(key, gcmStart(iv)));
  return Array.from({ length: 16 }, (_, i) => Number((y >> BigInt(120 - 8 * i)) & 255n));
}

/** Which turn each block is finished in, with `machines` AES units working at once. */
export function turns(mode, dir, n, machines) {
  const chained = dir === 'enc' ? ['CBC', 'CFB', 'OFB'] : ['OFB'];
  return Array.from({ length: n }, (_, j) => (chained.includes(mode) ? j + 1 : Math.floor(j / machines) + 1));
}

// ---- the experiments on the page: what an attacker or a user would see, block by block ----
export const bitsChanged = (a, b) => xor(a, b).reduce((n, v) => n + v.toString(2).replace(/0/g, '').length, 0);

/** Flip one ciphertext bit in block `at`; what does the receiver get? 'ok' | 'bit' | 'junk' | 'refused' */
export function damage(mode, o, blocks, at) {
  const c = encrypt(mode, o, blocks);
  const bad = c.map((b) => [...b]);
  bad[at][5] ^= 8;
  if (mode === 'GCM' && !same(gcmTag(o, c), gcmTag(o, bad))) return blocks.map(() => 'refused');
  return decrypt(mode, o, bad).map((p, j) => { const n = bitsChanged(p, blocks[j]); return n === 0 ? 'ok' : n === 1 ? 'bit' : 'junk'; });
}
/** Two messages, same key and same IV. 'same' = visibly equal, 'xor' = C⊕C gives away P⊕P, 'safe' */
export function reuse(mode, o, m1, m2) {
  const a = encrypt(mode, o, m1), b = encrypt(mode, o, m2);
  return a.map((c, j) => (same(c, b[j]) ? 'same' : same(xor(c, b[j]), xor(m1[j], m2[j])) ? 'xor' : 'safe'));
}
