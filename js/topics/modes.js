// Sheet: Block cipher modes of operation (Lecture 11). Crypto corner.
import { buildSheet, note, code, mistakes } from '../lib/sheet.js';
import { $, $$, esc } from '../lib/util.js';
import { blockVsStream, allModes } from './modes-compare.js';

// ------------------------------------------------------------- bytes for the bit-flip story
// "Pay $100" under CTR. The keystream is a fixed illustrative one, so every number on the page agrees.
const KS = [0x3a, 0x9f, 0x51, 0xc4, 0x07, 0xe2, 0x6b, 0x18];
const bytes = (s) => [...s].map((ch) => ch.charCodeAt(0));
const hex = (a) => a.map((b) => b.toString(16).padStart(2, '0')).join(' ');
const xor = (a, b) => a.map((x, i) => x ^ b[i]);
const P = bytes('Pay $100');
const C = xor(P, KS);
const C2 = C.slice(); C2[5] ^= 0x08; // flip bit 3 of the byte under '1'
const P2 = xor(C2, KS);
const str = (a) => String.fromCharCode(...a);

const SEND = { kind: 'server', name: 'Bank app' };
const journey = {
  aside: 'One encrypted message on the wire: CTR mode, a flipped bit, and a MAC',
  nodes: [
    { id: 'app', kind: 'server', name: 'Bank app', sub: 'encrypts with CTR', zone: 'server' },
    { id: 'wire', kind: 'student', name: 'The network', sub: 'anyone on the path', zone: 'client' },
    { id: 'core', kind: 'database', name: 'Bank core', sub: 'decrypts and pays', zone: 'internal' },
  ],
  wires: { 'app-wire': 'ciphertext', 'wire-core': 'ciphertext' },
  flows: [
    {
      id: 'normal', label: 'Normal transfer', tone: 'good', cast: { app: SEND },
      intro: 'CTR mode encrypts a <b>counter</b> and XORs the result with the message: <code>C = P ⊕ E(K, T)</code>. The receiver XORs again: <code>A ⊕ B ⊕ B = A</code>.',
      steps: [
        { at: 'app', kind: 'req', title: 'The plaintext', say: 'Pay $100. Let me encrypt it.',
          inside: { label: 'P (ASCII bytes)', code: `"${esc(str(P))}"\n${hex(P)}` } },
        { at: 'app', kind: 'req', title: 'XOR with the keystream', say: 'E(K, counter) gives me a keystream. XOR it in.',
          inside: { label: 'C = P ⊕ E(K, T)', code: `P   ${hex(P)}\nKS  ${hex(KS)}   (illustrative)\nC   ${hex(C)}` } },
        { from: 'app', to: 'wire', kind: 'req', title: 'On the wire', by: 'wire', say: 'Just random-looking bytes. I can’t read them.',
          inside: { label: 'Ciphertext', code: hex(C) } },
        { from: 'wire', to: 'core', kind: 'req', title: 'The receiver decrypts', by: 'core', tone: 'good', say: 'C ⊕ same keystream = “Pay $100”.',
          verdict: { tone: 'good', text: 'Confidentiality works: the network never saw the amount.' } },
      ],
    },
    {
      id: 'flip', label: 'Attack: bit flipping', tone: 'bad', cast: { app: SEND, wire: { kind: 'attacker', name: 'Attacker' } },
      intro: 'The attacker has no key. But they know the <b>format</b>: the amount sits at byte 6. In CTR, flipping a ciphertext bit flips the same plaintext bit.',
      steps: [
        { from: 'app', to: 'wire', kind: 'req', title: 'The attacker intercepts C', by: 'wire', mood: 'sly', say: 'I can’t read it… but I know where the “1” is.',
          inside: { label: 'Ciphertext', code: hex(C) } },
        { at: 'wire', kind: 'atk', title: 'Flip one bit', mood: 'sly', say: 'ASCII “1” is 0011 0001. Flip bit 3 → 0011 1001, which is “9”.',
          inside: { label: 'Byte 6 changes', code: `before  ${hex(C)}\nafter   ${C2.map((b, i) => (i === 5 ? `<span class="u-code">${hex([b])}</span>` : hex([b]))).join(' ')}` } },
        { from: 'wire', to: 'core', kind: 'atk', title: 'The receiver decrypts', by: 'core', mood: 'worried', tone: 'bad', say: `“${esc(str(P2))}”. Looks fine to me…`,
          text: 'No key was needed. This is a <b>malleability</b> attack: confidentiality held, <b>integrity</b> failed.',
          inside: { label: 'P′ = C′ ⊕ KS', code: `${hex(P2)}\n"${esc(str(P2))}"` },
          verdict: { tone: 'bad', text: 'The amount changed from $100 to $900, silently.' } },
      ],
    },
    {
      id: 'mac', label: 'With Encrypt-then-MAC', tone: 'fix', cast: { app: SEND, wire: { kind: 'attacker', name: 'Attacker' } },
      intro: 'The sender adds a tag computed over the <b>ciphertext</b> with a <b>separate key K2</b>. The receiver checks the tag <b>before</b> decrypting.',
      steps: [
        { at: 'app', kind: 'req', title: 'Encrypt, then MAC', say: 'C = P ⊕ E(K1, T), then Tag = HMAC(K2, C). Send C ‖ Tag.',
          inside: { label: 'Sent', code: `C    ${hex(C)}\nTag  HMAC(K2, C)` } },
        { at: 'wire', kind: 'atk', title: 'Same bit flip', mood: 'sly', say: 'Flip bit 3 again. I can’t fix the tag: I don’t have K2.' },
        { from: 'wire', to: 'core', kind: 'atk', title: 'The tag doesn’t match', by: 'core', mood: 'calm', tone: 'good', say: 'Tag′ ≠ Tag. Rejected before decryption.',
          verdict: { tone: 'good', text: 'Any change to C is detected. CTR gives speed; the MAC gives integrity.' } },
      ],
    },
  ],
  takeaway: { title: 'The rule', text: 'There is no “one best mode”. <b>ECB</b> leaks patterns. <b>CBC</b> chains blocks with an IV. <b>CTR</b> is fast and parallel but malleable, so pair it with a MAC and never reuse a counter. <b>XTS-AES</b> is built for disks.' },
};

// ------------------------------------------------------------- try it: the picture test (real AES)
const W = 128, H = 128;
function picture() {
  // a padlock on flat ground: big flat areas, like the lecture's image
  const px = new Uint8Array(W * H);
  for (let Y = 0; Y < H; Y++) for (let X = 0; X < W; X++) {
    const x = X / 2, y = Y / 2; // drawn on a 64-unit grid
    let v = 20; // background
    const dx = x - 32, dy = y - 26, r = Math.hypot(dx, dy);
    if (y < 30 && r >= 11 && r <= 17) v = 140; // shackle
    if (y >= 28 && y <= 56 && x >= 10 && x <= 53) v = 220; // body
    if (y >= 34 && y <= 42 && Math.hypot(x - 32, y - 38) <= 4.5) v = 60; // keyhole
    if (y >= 40 && y <= 49 && x >= 30 && x <= 33) v = 60;
    px[Y * W + X] = v;
  }
  return px;
}
const PIC = picture();
function paint(cv, data, plain) {
  const g = cv.getContext('2d');
  const img = g.createImageData(W, H);
  for (let i = 0; i < W * H; i++) {
    const b = data[i];
    const [r, gg, bb] = plain
      ? [[20, 27, 45], [255, 191, 71], [244, 63, 94], [99, 102, 241]][{ 20: 0, 140: 1, 220: 3, 60: 2 }[b] ?? 0]
      : (() => { const o = i - (i % 16); return [data[o], data[o + 1], data[o + 2]]; })(); // one colour per 16-byte block
    img.data.set([r, gg, bb, 255], i * 4);
  }
  g.putImageData(img, 0, 0);
}
async function aes(mode, keyRaw, data) {
  const key = await crypto.subtle.importKey('raw', keyRaw, { name: mode === 'CTR' ? 'AES-CTR' : 'AES-CBC' }, false, ['encrypt']);
  if (mode === 'CBC') {
    const iv = crypto.getRandomValues(new Uint8Array(16));
    return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, key, data)).slice(0, data.length);
  }
  if (mode === 'CTR') {
    const counter = crypto.getRandomValues(new Uint8Array(16));
    return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CTR', counter, length: 64 }, key, data));
  }
  // ECB: WebCrypto has no ECB, but AES-CBC with a zero IV over ONE block is exactly E(K, P).
  const out = new Uint8Array(data.length);
  const zero = new Uint8Array(16);
  const cache = new Map();
  for (let i = 0; i < data.length; i += 16) {
    const blk = data.slice(i, i + 16);
    const k = blk.join(',');
    if (!cache.has(k)) cache.set(k, new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: zero }, key, blk)).slice(0, 16));
    out.set(cache.get(k), i);
  }
  return out;
}

const tryIt = {
  intro: 'A picture encrypted with real AES-128 in your browser. Same key, different modes',
  html: `
  <div class="guided">
    <ol class="g-steps">
      <li data-step="1"><span class="n">1</span><div><p>Encrypt with <strong>ECB</strong>.</p><p>Every 16-pixel block is encrypted alone. Spot the padlock?</p></div></li>
      <li data-step="2"><span class="n">2</span><div><p>Press <strong>New key</strong> and encrypt with ECB again.</p><p>Different colours, same shape: the key doesn’t matter.</p></div></li>
      <li data-step="3"><span class="n">3</span><div><p>Encrypt with <strong>CBC</strong>.</p><p>Each block is XORed with the previous ciphertext first: pure noise.</p></div></li>
      <li data-step="4"><span class="n">4</span><div><p>Encrypt with <strong>CTR</strong>.</p><p>Also noise, with no chaining at all.</p></div></li>
    </ol>
    <div class="stage">
      <div class="mode-switch" role="group" aria-label="Mode">
        <button type="button" data-mode="ECB" aria-pressed="false">ECB</button>
        <button type="button" data-mode="CBC" aria-pressed="false">CBC</button>
        <button type="button" data-mode="CTR" aria-pressed="false">CTR</button>
      </div>
      <button class="btn btn--small" type="button" data-newkey style="margin-left:.5rem">New key</button>
      <div class="pics">
        <figure><canvas width="${W}" height="${H}" data-plain></canvas><figcaption>Original</figcaption></figure>
        <figure><canvas width="${W}" height="${H}" data-cipher></canvas><figcaption data-cap>Pick a mode</figcaption></figure>
      </div>
      <p class="mono-small">Each pixel is one byte. Each 16-pixel strip is one AES block, painted in one colour taken from its ciphertext.</p>
      <p class="mono-small" data-key></p>
      <div data-say aria-live="polite"></div>
    </div>
  </div>`,
  mount(el) {
    const steps = $$('[data-step]', el);
    const done = new Set();
    let keyRaw = crypto.getRandomValues(new Uint8Array(16));
    let keyNo = 1;
    const ecbKeys = new Set();
    const mark = () => {
      const now = [1, 2, 3, 4].find((n) => !done.has(n));
      steps.forEach((li) => {
        const n = Number(li.dataset.step);
        li.classList.toggle('is-done', done.has(n)); li.classList.toggle('is-now', n === now);
        $('.n', li).textContent = done.has(n) ? '✓' : n;
      });
    };
    const showKey = () => { $('[data-key]', el).textContent = `Key ${keyNo}: ${hex([...keyRaw])}`; };
    paint($('[data-plain]', el), PIC, true);
    const say = (k, t, d) => { $('[data-say]', el).innerHTML = `<div class="verdict verdict--${k}">${esc(t)}<small>${d}</small></div>`; };
    if (!globalThis.crypto?.subtle) { say('err', 'This browser has no Web Crypto here.', 'Open the page over https or localhost to run real AES.'); return; }
    const run = async (mode) => {
      $$('[data-mode]', el).forEach((b) => b.setAttribute('aria-pressed', b.dataset.mode === mode));
      const out = await aes(mode, keyRaw, PIC);
      paint($('[data-cipher]', el), out, false);
      $('[data-cap]', el).textContent = `${mode}, key ${keyNo}`;
      if (mode === 'ECB') {
        ecbKeys.add(keyNo); done.add(1);
        if (ecbKeys.size >= 2) done.add(2);
        say('bad', 'The shape leaks.', 'Identical plaintext blocks → identical ciphertext blocks. An attacker sees the structure without the key. Use ECB only for data shorter than one block (e.g. a single AES key).');
      } else if (mode === 'CBC') {
        done.add(3);
        say('fix', 'Nothing leaks.', 'C<sub>j</sub> = E(K, P<sub>j</sub> ⊕ C<sub>j−1</sub>), with a random IV as C<sub>0</sub>. Press CBC again: a new IV gives a completely different picture.');
      } else {
        done.add(4);
        say('fix', 'Nothing leaks.', 'C<sub>j</sub> = P<sub>j</sub> ⊕ E(K, T<sub>j</sub>). Fully parallel, no padding, but malleable: see the bit-flip story above. Never reuse a counter with the same key.');
      }
      mark();
    };
    $$('[data-mode]', el).forEach((b) => b.addEventListener('click', () => run(b.dataset.mode)));
    $('[data-newkey]', el).addEventListener('click', () => {
      keyRaw = crypto.getRandomValues(new Uint8Array(16)); keyNo += 1; showKey();
      const m = $('[data-mode][aria-pressed="true"]', el)?.dataset.mode;
      if (m) run(m);
    });
    showKey(); mark();
  },
};

// ------------------------------------------------------------- for the exam
const ecb = {
  key: 'ecb', title: 'Why modes, ECB', sub: 'the codebook and its leak',
  html: `
    <p>A block cipher (AES) encrypts <strong>one fixed-size block</strong> (128 bits). Messages are longer. A <strong>mode of operation</strong> defines the rules for applying the cipher across many blocks. NIST SP 800-38A defines five: <strong>ECB, CBC, CFB, OFB, CTR</strong>.</p>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Mode</th><th>Description</th><th>Typical use</th></tr></thead>
      <tbody>
        <tr><td>ECB</td><td>Each block encrypted independently</td><td>Single values (e.g. a key)</td></tr>
        <tr><td>CBC</td><td>Each block XORed with the previous ciphertext before encryption</td><td>General-purpose, authentication</td></tr>
        <tr><td>CFB</td><td>Turns the block cipher into a stream cipher (s-bit segments)</td><td>Stream-oriented transmission</td></tr>
        <tr><td>OFB</td><td>Like CFB with a slightly different design</td><td>Noisy channels (satellite)</td></tr>
        <tr><td>CTR</td><td>XORs plaintext with encrypted counter values</td><td>High-speed, parallelizable</td></tr>
      </tbody>
    </table></div>
    <h3>ECB</h3>
    ${code('C<sub>j</sub> = E(K, P<sub>j</sub>)      P<sub>j</sub> = D(K, C<sub>j</sub>)      j = 1 … N')}
    <p>“Codebook”: for a given key, every plaintext block maps to one ciphertext block, like a giant lookup table.</p>
    <div class="two-col">
      <div class="note note--green"><span class="note-t">Advantages</span><p>Simple; parallel encryption and decryption; an error in one block affects only that block.</p></div>
      <div class="note note--red"><span class="note-t">Disadvantages</span><p><b>Identical plaintext blocks → identical ciphertext blocks.</b> Patterns are preserved; blocks can be rearranged, replayed or substituted.</p></div>
    </div>
    ${note('Rule of thumb', '<p>Only use ECB for messages shorter than one block, e.g. encrypting a single AES key. Even with a different key, the image’s structure leaks.</p>', 'amber')}`,
};

const cbc = {
  key: 'cbc', title: 'CBC and CTS', sub: 'chaining, the IV, no padding',
  html: `
    <p>Goal: make each ciphertext block depend on all previous plaintext blocks. Before encrypting a block, XOR it with the previous ciphertext block; the first block uses the <strong>IV</strong>.</p>
    ${code(`Encrypt:  C<sub>1</sub> = E(K, P<sub>1</sub> ⊕ IV)     C<sub>j</sub> = E(K, P<sub>j</sub> ⊕ C<sub>j−1</sub>)
Decrypt:  P<sub>1</sub> = D(K, C<sub>1</sub>) ⊕ IV     P<sub>j</sub> = D(K, C<sub>j</sub>) ⊕ C<sub>j−1</sub>      (IV = C<sub>0</sub>)`)}
    <p>Decrypting a block needs only the current and previous ciphertext, so one corrupted block affects only <strong>two</strong> plaintext blocks.</p>
    <h3>The IV</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Requirement</th><th>Why</th></tr></thead>
      <tbody>
        <tr><td>Unpredictable (random)</td><td>Stops an attacker manipulating the first plaintext block</td></tr>
        <tr><td>Known to both parties</td><td>Needed for decryption (often sent in plain form)</td></tr>
        <tr><td>Unique per message (nonce)</td><td>Same plaintext + same IV + same key = same ciphertext</td></tr>
      </tbody>
    </table></div>
    <p>Two approaches: encrypt a nonce (counter, timestamp, message number) with ECB, or generate a random IV and send it with the ciphertext. <strong>The IV need not be secret, only unpredictable.</strong></p>
    <div class="two-col">
      <div class="note note--green"><span class="note-t">Advantages</span><p>Identical blocks → different ciphertext; good general-purpose mode; decryption parallelizable; usable for authentication (CBC-MAC).</p></div>
      <div class="note note--red"><span class="note-t">Disadvantages</span><p>Encryption is sequential; needs padding if the last block isn’t full.</p></div>
    </div>
    <h3>CBC with Ciphertext Stealing (CTS)</h3>
    <p>Padding (e.g. PKCS#7) makes the ciphertext up to one block longer. Disk sectors and some protocols need ciphertext = plaintext size. CTS “steals” bits from the second-to-last ciphertext block:</p>
    <ol>
      <li>Encrypt P<sub>1</sub> … P<sub>N−1</sub> with normal CBC → C<sub>1</sub> … C<sub>N−1</sub>.</li>
      <li>Pad the short P<sub>N</sub>* with the leftmost b − s bits of C<sub>N−1</sub>.</li>
      <li>Encrypt that block → C<sub>N</sub>.</li>
      <li>Swap and truncate: output C<sub>N</sub> as second-to-last, and the first s bits of C<sub>N−1</sub> as last.</li>
    </ol>
    <p>Same length as the plaintext, no padding, plaintext must be longer than one block. Used in Kerberos and some disk encryption.</p>`,
};

const ctr = {
  key: 'ctr', title: 'CTR', sub: 'fast, malleable, needs a MAC',
  html: `
    ${code(`C<sub>j</sub> = P<sub>j</sub> ⊕ E(K, T<sub>j</sub>)      P<sub>j</sub> = C<sub>j</sub> ⊕ E(K, T<sub>j</sub>)      T<sub>1</sub> = nonce, T<sub>j</sub> = T<sub>1</sub> + j − 1`)}
    <p>Only the <strong>encryption</strong> function is needed, even to decrypt. The last block may be partial: use only the first u bits of E(K, T<sub>N</sub>), so <strong>no padding</strong>.</p>
    <div class="table-wrap"><table class="table"><tbody>
      <tr><td>Hardware efficiency</td><td>All blocks in parallel; pipelining and multiple cores</td></tr>
      <tr><td>Preprocessing</td><td>Counter blocks encrypted before the plaintext arrives</td></tr>
      <tr><td>Random access</td><td>Decrypt block i without blocks 1 … i−1</td></tr>
      <tr><td>Provable security</td><td>At least as secure as the other modes</td></tr>
    </tbody></table></div>
    ${note('Never reuse a counter', '<p>With the same key, a repeated counter gives C<sub>a</sub> ⊕ C<sub>b</sub> = P<sub>a</sub> ⊕ P<sub>b</sub>. With a known P<sub>a</sub>, P<sub>b</sub> = P<sub>a</sub> ⊕ (C<sub>a</sub> ⊕ C<sub>b</sub>).</p>', 'red')}
    <h3>Flip a bit yourself</h3>
    <div class="flipper" data-flipper></div>
    <h3>Encrypt-then-MAC</h3>
    <ol>
      <li>C = P ⊕ E(K<sub>1</sub>, T)</li>
      <li>Tag = HMAC(K<sub>2</sub>, C), with a <strong>separate key</strong></li>
      <li>Send C ‖ Tag. The receiver recomputes the tag; if Tag′ ≠ Tag, reject before decrypting.</li>
    </ol>
    <p>CTR is ideal for high-speed encryption (IPsec, ATM networks), but <strong>always pair it with a MAC</strong> (HMAC, GMAC).</p>`,
  mount(el) {
    const box = $('[data-flipper]', el);
    let c = C.slice();
    let mac = false;
    const draw = () => {
      const p = xor(c, KS);
      const changed = c.some((b, i) => b !== C[i]);
      const bits = (b, i) => [...b.toString(2).padStart(8, '0')].map((bit, k) => `<button type="button" class="bit${(b ^ C[i]) & (128 >> k) ? ' is-flip' : ''}" data-i="${i}" data-k="${7 - k}" aria-label="byte ${i + 1} bit ${7 - k}">${bit}</button>`).join('');
      box.innerHTML = `
        <p class="mono-small">Click any ciphertext bit. Try byte 6, bit 3 (the “1” in $100).</p>
        <div class="flip-grid">${c.map((b, i) => `<div class="flip-byte"><span class="fb-p">${esc(String.fromCharCode(p[i]))}</span><span class="fb-bits">${bits(b, i)}</span><small>byte ${i + 1}</small></div>`).join('')}</div>
        <label class="mono-small" style="display:inline-flex;gap:.4rem;align-items:center;margin-top:.6rem"><input type="checkbox" data-mac ${mac ? 'checked' : ''}> Receiver checks an HMAC tag first</label>
        <div class="verdict verdict--${!changed ? 'ok' : mac ? 'fix' : 'bad'}">${!changed ? `Receiver reads “${esc(str(p))}”.` : mac ? 'Rejected: Tag′ ≠ Tag.' : `Receiver reads “${esc(str(p))}”. Nobody notices.`}<small>${!changed ? 'Untouched ciphertext.' : mac ? 'The attacker can’t make a valid tag without K2, so the change is caught before decryption.' : 'Each flipped ciphertext bit flipped the same plaintext bit. No key needed: only the field’s position.'}</small></div>
        ${changed ? '<button class="btn btn--small" type="button" data-reset style="margin-top:.6rem">Reset</button>' : ''}`;
      $$('.bit', box).forEach((b) => b.addEventListener('click', () => { c[b.dataset.i] ^= 1 << b.dataset.k; draw(); }));
      $('[data-mac]', box).addEventListener('change', (e) => { mac = e.target.checked; draw(); });
      $('[data-reset]', box)?.addEventListener('click', () => { c = C.slice(); draw(); });
    };
    draw();
  },
};

const xts = {
  key: 'xts', title: 'XTS-AES', sub: 'encryption for disks',
  html: `
    <h3>Why disks are different</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Requirement</th><th>Why</th></tr></thead>
      <tbody>
        <tr><td>Ciphertext same size as plaintext</td><td>Disk layout cannot change</td></tr>
        <tr><td>Random access to any block</td><td>Users read/write sectors independently</td></tr>
        <tr><td>Same data at different locations → different ciphertext</td><td>Prevents block-swapping attacks</td></tr>
        <tr><td>Same data rewritten to the same location → same ciphertext</td><td>Deterministic: no room for a per-block IV (accepted risk)</td></tr>
      </tbody>
    </table></div>
    <p><strong>Why not CBC?</strong> No room for a per-sector IV and no random access for writing. <strong>Why not CTR?</strong> Bits can be flipped and there’s no room for an HMAC. Disk encryption targets <strong>confidentiality</strong> only; the primary threat is one-time theft, so deterministic rewrites leak nothing useful.</p>
    <h3>Threats</h3>
    <div class="two-col">
      <div class="note"><span class="note-t">A. One-time physical theft</span><p>A stolen laptop: read once, never write back. Disk encryption stops this attacker completely.</p></div>
      <div class="note note--red"><span class="note-t">B. Write access, no key</span><p>Evil maid, compromised firmware. <b>Bit flipping</b> (flip bit b in C<sub>j−1</sub> → bit b in P<sub>j</sub> flips) and <b>sector copy</b> (copy the $100,000 salary sector over your $1,000 one). Both silent.</p></div>
    </div>
    <h3>Tweakable block cipher</h3>
    ${code(`Regular:    C = E(K, P)
Tweakable:  C = E(K, T, P)      K = secret (security), T = public (variability)
            C = H(T) ⊕ E(K, H(T) ⊕ P)`)}
    <h3>XTS-AES, block j of sector i</h3>
    ${code(`Key = Key1 ‖ Key2 (256 or 512 bits)
T  = E(Key2, i) ⊗ α<sup>j</sup>        i = sector number, j = block in sector, α = primitive element
PP = P<sub>j</sub> ⊕ T
CC = E(Key1, PP)
C<sub>j</sub> = CC ⊕ T`)}
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Same plaintext at…</th><th>Result</th></tr></thead>
      <tbody>
        <tr><td>Same position, same sector</td><td>Same ciphertext (deterministic, required for storage)</td></tr>
        <tr><td>Different position, same sector</td><td>Different (j changes α<sup>j</sup>)</td></tr>
        <tr><td>Same position, different sector</td><td>Different (i changes T)</td></tr>
      </tbody>
    </table></div>
    <p>Partial last block: <strong>ciphertext stealing</strong>, like CBC-CTS. No chaining, so it’s parallel. Standards: IEEE 1619-2007, NIST SP 800-38E. Used in <strong>BitLocker, FileVault, LUKS, dm-crypt</strong>.</p>
    ${note('Limits', '<p>Designed only for storage. <b>No authentication</b>: a modified block decrypts to garbage, but it isn’t detected. (Garbage, not a chosen value: that’s the block-cipher benefit over a stream cipher.)</p>', 'amber')}`,
};

const compare = {
  key: 'compare', title: 'Compare', sub: 'the summary table',
  html: `
    <div class="table-wrap"><table class="table modes-table">
      <thead><tr><th>Feature</th><th>ECB</th><th>CBC</th><th>CBC-CTS</th><th>CTR</th><th>XTS-AES</th></tr></thead>
      <tbody>
        <tr><td>Chaining?</td><td>No</td><td>Yes</td><td>Yes</td><td>No</td><td>No (tweak)</td></tr>
        <tr><td>Parallelizable?</td><td>Yes</td><td>Enc no, Dec yes</td><td>Enc no, Dec yes</td><td>Yes</td><td>Yes</td></tr>
        <tr><td>IV / nonce?</td><td>No</td><td>IV</td><td>IV</td><td>Nonce</td><td>Sector #</td></tr>
        <tr><td>Ciphertext expansion?</td><td>Padding</td><td>Up to 1 block</td><td>None</td><td>None</td><td>None</td></tr>
        <tr><td>Pattern leak?</td><td class="is-bad">Yes!</td><td>No</td><td>No</td><td>No</td><td>No</td></tr>
        <tr><td>Malleable?</td><td>No</td><td>No</td><td>No</td><td class="is-bad">Yes!</td><td>No</td></tr>
        <tr><td>Needs MAC?</td><td>No</td><td>No</td><td>No</td><td class="is-bad">Yes</td><td>No</td></tr>
        <tr><td>Best for…</td><td>Single block</td><td>General</td><td>Fixed-size</td><td>High-speed</td><td>Disk / storage</td></tr>
      </tbody>
    </table></div>
    <ol>
      <li><strong>ECB</strong> encrypts each block independently: never for structured data.</li>
      <li><strong>CBC</strong> chains blocks with XOR: the workhorse for general encryption.</li>
      <li><strong>CBC-CTS</strong> removes padding overhead when ciphertext must match plaintext size.</li>
      <li><strong>CTR</strong> XORs encrypted counters: fully parallel, encryption function only.</li>
      <li><strong>XTS-AES</strong> gives tweakable encryption for disk sectors, in all major full-disk tools.</li>
    </ol>`,
};

const deep = {
  mistakes: [
      ['“A new key fixes ECB”', 'No: identical blocks still match each other under any key. The structure leaks either way.'],
      ['“The IV must be secret”', 'It must be unpredictable and unique; it is often sent in plain form.'],
      ['“CTR is encrypted, so it can’t be changed”', 'Encryption gives confidentiality, not integrity. CTR is malleable: add a MAC.'],
      ['MAC with the same key, or MAC the plaintext', 'The lecture’s recipe is Encrypt-then-MAC over C with a separate key K2.'],
      ['“XTS protects against tampering”', 'It has no authentication; tampering gives undetected garbage.'],
      ['CBC parallel?', 'Decryption yes, encryption no (each block needs the previous ciphertext).'],
  ],
  questions: [
      { q: 'XTS-AES does not detect tampering. Why is a block cipher still better than a stream cipher on disk?', a: 'Flip a bit of XTS ciphertext and the whole 128-bit block decrypts to unpredictable garbage. Flip a bit of a stream cipher (CTR) and exactly that plaintext bit flips: a precise, chosen change.', ref: 'slide 47', suggested: true },
  ],
  beyond: `<p><strong>Not in the slides:</strong> modern systems usually don’t add a MAC by hand. They use an <strong>AEAD</strong> mode such as <strong>AES-GCM</strong>: CTR-style encryption with authentication built in, so a flipped bit is rejected (like the Encrypt-then-MAC fix in this lecture). GCM keeps CTR’s rule, and makes it stricter: never reuse a nonce with the same key.</p>`,
};

export async function render(body, topic) {
  buildSheet(body, topic, {
    before: [blockVsStream, allModes],
    journey,
    tryIt,
    exam: [ecb, cbc, ctr, xts, compare],
    deep,
    memory: 'ECB leaks the picture. CBC chains with an IV. CTR is fast but needs a MAC and a fresh counter. XTS is for disks.',
  });
}
