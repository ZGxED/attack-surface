// The rules behind the LUKS demos, no page code. Tested in tests/luksmath.test.mjs.

// ---- guessing race. Lecture figures: one guess takes a CPU core about 1 second; a GPU has 5000 cores (slide 17);
// Argon2id needs 256 MB for every guess (slide 18). Battery: Core i7 iteration counts (slide 16).
export const GPU = { cores: 5000, memoryMB: 24 * 1024 };
export const KDFS = {
  battery: { name: 'PBKDF2, created on battery', cost: 202143 / 588761, memoryMB: 0 },
  pbkdf2: { name: 'PBKDF2', cost: 1, memoryMB: 0 },
  argon2id: { name: 'Argon2id, 256 MB', cost: 1, memoryMB: 256 },
};
export const PASSES = {
  common: { name: 'password123', guesses: 1000, why: 'near the top of every list, so about 1,000 guesses' },
  random8: { name: '8 random small letters', guesses: 26 ** 8 / 2, why: '26⁸ possibilities, half of them on average' },
  words5: { name: '5 random words', guesses: 7776 ** 5 / 2, why: '7,776 words in the list, so 7776⁵ possibilities, half on average' },
};
export function race(kdf, pass, gpu = GPU) {
  const k = KDFS[kdf];
  const parallel = k.memoryMB ? Math.min(gpu.cores, Math.floor(gpu.memoryMB / k.memoryMB)) : gpu.cores;
  const perSecond = parallel / k.cost;
  return { parallel, perSecond, seconds: PASSES[pass].guesses / perSecond };
}
export function howLong(s) {
  if (s < 1) return 'less than a second';
  const units = [['year', 31557600], ['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]];
  const [name, size] = units.find(([, z]) => s >= z);
  const n = s / size;
  if (n >= 1e9) return `${Math.round(n / 1e9).toLocaleString('en')} billion years`;
  if (n >= 1e6) return `${Math.round(n / 1e6).toLocaleString('en')} million years`;
  const r = Math.round(n);
  return `${r.toLocaleString('en')} ${name}${r === 1 ? '' : 's'}`;
}

// ---- anti-forensic splitter: n pieces that XOR to the key. (Real LUKS also hashes along the chain.)
const x = (a, b) => a.map((v, i) => v ^ b[i]);
export function split(key, n, random) {
  const pieces = Array.from({ length: n - 1 }, () => random(key.length));
  pieces.push(pieces.reduce(x, key));
  return pieces;
}
export const merge = (pieces) => pieces.reduce(x);

// ---- which disk blocks must be rewritten for an action
export const rewrites = (design, blocks) => (design === 'one' ? { data: blocks, slots: 0 } : { data: 0, slots: 1 });

// ---- Tang's trick with ordinary numbers: Tang multiplies by its secret and never sees the hint
export function blind(hint, noise, secret) {
  const sent = hint + noise, answer = sent * secret;
  return { sent, answer, key: answer - noise * secret };
}
