// The two sections at the top of the modes sheet:
//   1. block cipher vs stream cipher   2. every mode: wiring, four tests, one table
// All bytes and results are computed with real AES (js/lib/aesmodes.js), nothing is typed in.
import { $, $$, esc, reducedMotion } from '../lib/util.js';
import { note } from '../lib/sheet.js';
import { encrypt, decrypt, encBlock, damage, reuse, turns } from '../lib/aesmodes.js';

const fromHex = (s) => s.match(/../g).map((h) => parseInt(h, 16));
const h2 = (b) => b.toString(16).padStart(2, '0');
// Fixed example keys, so everyone in class sees the same bytes.
const O = { key: fromHex('2b7e151628aed2a6abf7158809cf4f3c'), key2: fromHex('603deb1015ca71be2b73aef0857d7781'), iv: fromHex('a1b2c3d4e5f60718293a4b5c00000001') };
const ascii = (s) => [...s].map((c) => c.charCodeAt(0));
const show = (b) => (b === 32 ? '␣' : b > 32 && b < 127 ? esc(String.fromCharCode(b)) : '�');

// ================================================================= 1. block vs stream
const MSG = 'Pay $100 to Mona';
const SHORT = 'Hello';
const FLIP = 5; // the "1"

function kinds(kind) {
  const p = ascii(kind === 'short' ? SHORT : MSG);
  const full = p.length < 16 ? [...p, ...new Array(16 - p.length).fill(16 - p.length)] : p;
  const ks = encBlock(O.key, O.iv);
  const bc = encBlock(O.key, full), sc = p.map((v, i) => v ^ ks[i]);
  const flip = (c) => c.map((v, i) => (kind === 'flip' && i === FLIP ? v ^ 8 : v));
  const bRead = decrypt('ECB', O, [flip(bc)])[0], sRead = flip(sc).map((v, i) => v ^ ks[i]);
  return { p, full, ks, bc: flip(bc), sc: flip(sc), bRead, sRead };
}

const cells = (arr, cls, delay, text = h2, mark = () => '') =>
  `<div class="mc-cells">${arr.map((v, i) => `<span class="mc-cell ${cls} ${mark(i)}" style="--d:${delay(i)}ms">${text(v, i)}</span>`).join('')}</div>`;
const line = (label, html) => `<div class="mc-line"><span class="mc-lbl">${label}</span>${html}</div>`;

function drawKinds(root, kind) {
  const k = kinds(kind);
  const at0 = () => 0, all = (ms) => () => ms, drip = (ms) => (i) => ms + i * 110;
  const hit = (i) => (kind === 'flip' && i === FLIP ? 'is-hit' : '');
  const pad = (i) => (i >= k.p.length ? 'is-pad' : '');
  $('[data-block]', root).innerHTML =
    line('Message', cells(k.full, 'k-p', at0, (v, i) => (i >= k.p.length ? h2(v) : show(v)), pad))
    + '<div class="mc-machine">AES + key<small>takes 16 bytes, mixes them all together</small></div>'
    + line(kind === 'flip' ? 'Ciphertext, one bit flipped on the way' : 'Ciphertext', cells(k.bc, 'k-c', all(1100), h2, hit))
    + (kind === 'flip' ? line('The receiver reads', cells(k.bRead, 'k-p is-junk', all(2300), show)) : '');
  $('[data-stream]', root).innerHTML =
    line('Message', cells(k.p, 'k-p', at0, show))
    + line('⊕ keystream (secret noise made from the key)', cells(k.ks.slice(0, k.p.length), 'k-k', drip(300)))
    + line(kind === 'flip' ? 'Ciphertext, one bit flipped on the way' : 'Ciphertext', cells(k.sc, 'k-c', drip(500), h2, hit))
    + (kind === 'flip' ? line('The receiver reads', cells(k.sRead, 'k-p', all(2900), show, (i) => (i === FLIP ? 'is-junk' : ''))) : '');
  const say = {
    full: ['All 16 bytes come out <b>together</b>. Every output byte depends on every input byte.', 'Bytes come out <b>one at a time</b>. Each one is only: letter ⊕ noise.'],
    short: ['“Hello” is 5 bytes, but the box only takes 16. The other 11 are <b>padding</b>, so the ciphertext grew from 5 to 16 bytes.', '5 bytes in, <b>5 bytes out</b>. No padding: use as much noise as you need, drop the rest.'],
    flip: ['The <b>whole block</b> turned into junk. The attacker broke it, but could not choose the result.', '$100 became <b>$900</b>, and everything else is perfect. The attacker chose the change without the key.'],
  }[kind];
  $('[data-say-b]', root).innerHTML = say[0];
  $('[data-say-s]', root).innerHTML = say[1];
  $$('[data-k]', root).forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.k === kind)));
}

export const blockVsStream = {
  id: 'kinds', title: 'First: block cipher or stream cipher?', aside: 'Two ways to hide a message. Every mode below is one of them',
  html: `
    <div class="mc-bar"><div class="mode-switch" role="group" aria-label="What to send">
      <button type="button" data-k="full" aria-pressed="true">Send a message</button>
      <button type="button" data-k="short" aria-pressed="false">Send a short one</button>
      <button type="button" data-k="flip" aria-pressed="false">Attacker flips one bit</button>
    </div></div>
    <div class="mc-duo">
      <section class="mc-panel k-aes"><h3>Block cipher</h3><p class="mc-idea">Fill a tray of 16 bytes, then scramble the whole tray.</p><div data-block></div><p class="mc-say" data-say-b aria-live="polite"></p></section>
      <section class="mc-panel k-key"><h3>Stream cipher</h3><p class="mc-idea">Make endless secret noise, the <b>keystream</b>, and XOR it onto the message.</p><div data-stream></div><p class="mc-say" data-say-s aria-live="polite"></p></section>
    </div>
    <div class="table-wrap"><table class="table">
      <thead><tr><th></th><th>Block cipher</th><th>Stream cipher</th></tr></thead>
      <tbody>
        <tr><td>Works on</td><td>A fixed block (AES: 128 bits)</td><td>One bit or byte at a time</td></tr>
        <tr><td>The message</td><td>goes <b>through</b> the cipher</td><td>is only <b>XORed</b> with the keystream</td></tr>
        <tr><td>Last piece too short</td><td>Needs padding (or ciphertext stealing)</td><td>Nothing to do</td></tr>
        <tr><td>To decrypt</td><td>Run the cipher backwards, D(K, C)</td><td>Make the same keystream, XOR again</td></tr>
        <tr><td>Never do this</td><td>Encrypt every block alone (ECB): repeats show</td><td>Use the same keystream twice: C<sub>a</sub> ⊕ C<sub>b</sub> = P<sub>a</sub> ⊕ P<sub>b</sub></td></tr>
        <tr><td>Examples</td><td>AES, 3DES</td><td>ChaCha20, RC4 (old and broken)</td></tr>
      </tbody>
    </table></div>
    ${note('The surprise that explains the modes', '<p>The keystream on the right was <b>also made by AES</b>: it encrypted a counter, not your message. So a block cipher can act as a stream cipher. That choice, <b>message through AES</b> or <b>AES makes noise</b>, splits all the modes into two families.</p>', 'green')}`,
  mount(root) {
    $$('[data-k]', root).forEach((b) => b.addEventListener('click', () => drawKinds(root, b.dataset.k)));
    drawKinds(root, 'full');
  },
};

// ================================================================= 2a. the wiring
const X = [116, 256, 396]; // column centres
const sub = (t, n) => `${t}<tspan dy="5" font-size="13">${n}</tspan>`;
const box = (id, k, x, y, w, t) => `<g class="w-node k-${k}" data-n="${id}"><rect x="${x - w / 2}" y="${y - 17}" width="${w}" height="34" rx="8"/><text x="${x}" y="${y + 6}">${t}</text></g>`;
const plus = (id, x, y) => `<g class="w-node k-x" data-n="${id}"><circle cx="${x}" cy="${y}" r="12"/><path d="M${x - 12} ${y}h24M${x} ${y - 12}v24"/></g>`;
const wire = (id, d, k = '') => `<path class="w-wire ${k ? `k-${k}` : ''}" data-e="${id}" d="${d}"/>`;
const each = (f) => X.map(f).join('');
const ids = (s) => [0, 1, 2].map((j) => s + j);
const A = (id, x, y) => box(id, 'aes', x, y, 60, 'AES');

const DRAW = {
  ECB: () => ({ h: 340,
    svg: each((x, j) => wire(`p${j}`, `M${x} 47V151`, 'p') + wire(`o${j}`, `M${x} 189V291`, 'c') + box(`P${j}`, 'p', x, 30, 52, sub('P', j + 1)) + A(`A${j}`, x, 170) + box(`C${j}`, 'c', x, 310, 52, sub('C', j + 1))),
    steps: [
      { e: ids('p'), n: ids('A'), aes: 1, t: 'All three blocks enter AES <b>at the same moment</b>. Look for lines between the columns: there are none.' },
      { e: ids('o'), n: ids('C'), t: 'Done in one turn. But no column knows about the others, so if P<sub>1</sub> = P<sub>3</sub>, then C<sub>1</sub> = C<sub>3</sub>.' },
    ] }),
  CBC: () => ({ h: 340,
    svg: wire('f0', `M58 105H102`, 'iv') + box('IV', 'iv', 34, 105, 44, 'IV')
      + [0, 1].map((j) => wire(`f${j + 1}`, `M${X[j] + 26} 310H${X[j] + 70}V105H${X[j + 1] - 14}`, 'c')).join('')
      + each((x, j) => wire(`p${j}`, `M${x} 47V91`, 'p') + wire(`x${j}`, `M${x} 117V161`) + wire(`o${j}`, `M${x} 199V291`, 'c') + box(`P${j}`, 'p', x, 30, 52, sub('P', j + 1)) + plus(`X${j}`, x, 105) + A(`A${j}`, x, 180) + box(`C${j}`, 'c', x, 310, 52, sub('C', j + 1))),
    steps: [0, 1, 2].flatMap((j) => [
      { e: [`p${j}`, `f${j}`, `x${j}`], n: [`X${j}`, `A${j}`], aes: 1, t: j ? `C<sub>${j}</sub> is ready, so block ${j + 1} can start: P<sub>${j + 1}</sub> ⊕ C<sub>${j}</sub> goes into AES.` : 'The first block has no block before it, so it is XORed with a random <b>IV</b>, then goes into AES. Blocks 2 and 3 must <b>wait</b>.' },
      { e: [`o${j}`], n: [`C${j}`], t: j < 2 ? `C<sub>${j + 1}</sub> comes out. It is sent, <b>and</b> it is needed by the next block.` : 'Three turns for three blocks. Equal message blocks now look different, because each was mixed with something different.' },
    ]) }),
  'CBC-CTS': () => ({ h: 372,
    svg: wire('f0', 'M58 105H102', 'iv') + box('IV', 'iv', 34, 105, 44, 'IV')
      + wire('f1', 'M142 340H186V105H242', 'c') + wire('f2', 'M282 246H326V105H382', 'c')
      + wire('s1', 'M256 263V278L396 306V321', 'c') + wire('s2', 'M396 199V268L256 296V321', 'c')
      + each((x, j) => wire(`p${j}`, `M${x} 47V91`, 'p') + wire(`x${j}`, `M${x} 117V161`) + plus(`X${j}`, x, 105) + A(`A${j}`, x, 180))
      + box('P0', 'p', 116, 30, 52, sub('P', 1)) + box('P1', 'p', 256, 30, 52, sub('P', 2)) + box('P2', 'p', 380, 30, 34, sub('P', 3)) + box('Z', 'iv', 414, 30, 30, '00')
      + wire('o0', 'M116 199V321', 'c') + wire('o1', 'M256 199V227', 'c') + box('Y', 'x', 256, 245, 52, 'Y')
      + box('C0', 'c', 116, 340, 52, sub('C', 1)) + box('C1', 'c', 256, 340, 52, sub('C', 2)) + box('C2', 'c', 396, 340, 34, sub('C', 3)),
    start: ['Z'],
    steps: [
      { e: ['p0', 'f0', 'x0'], n: ['X0', 'A0'], aes: 1, t: 'Starts as normal CBC. Notice P<sub>3</sub>: it is <b>too short</b>, so it is filled up with zeros (00).' },
      { e: ['o0'], n: ['C0'], t: 'C<sub>1</sub> is normal.' },
      { e: ['p1', 'f1', 'x1'], n: ['X1', 'A1'], aes: 1, t: 'Block 2 is chained as usual.' },
      { e: ['o1'], n: ['Y'], t: 'The result, called Y here, is <b>not sent yet</b>.' },
      { e: ['p2', 'f2', 'x2'], n: ['X2', 'A2'], aes: 1, t: 'Y is XORed with P<sub>3</sub> and its zeros. Where the zeros are, the end of Y goes in unchanged. That is the “stealing”.' },
      { e: ['s1', 's2'], n: ['C1', 'C2'], t: '<b>Swap and cut.</b> The full last result is sent second. Only the start of Y is sent last, because its end can be recovered from the other block. Same length as the message.' },
    ] }),
  XTS: () => ({ h: 340,
    svg: each((x, j) => wire(`t${j}`, `M${x - 52} 153V100H${x - 14}`, 'iv') + wire(`u${j}`, `M${x - 52} 187V240H${x - 14}`, 'iv')
      + wire(`p${j}`, `M${x} 47V86`, 'p') + wire(`x${j}`, `M${x} 112V151`) + wire(`a${j}`, `M${x} 189V226`) + wire(`o${j}`, `M${x} 252V291`, 'c')
      + box(`P${j}`, 'p', x, 30, 52, sub('P', j + 1)) + plus(`X${j}`, x, 100) + A(`A${j}`, x, 170) + box(`T${j}`, 'iv', x - 52, 170, 32, sub('T', j + 1)) + plus(`Z${j}`, x, 240) + box(`C${j}`, 'c', x, 310, 52, sub('C', j + 1))),
    start: ids('T'),
    steps: [
      { e: [...ids('p'), ...ids('t'), ...ids('x')], n: [...ids('X'), ...ids('A')], aes: 1, t: 'Each block gets its own <b>tweak</b> T, made from its <b>address</b>: sector number and position. XOR it in, then AES. No column waits.' },
      { e: [...ids('a'), ...ids('u'), ...ids('o')], n: [...ids('Z'), ...ids('C')], t: 'XOR the same tweak again on the way out. Like ECB in speed, but equal blocks at different addresses look different.' },
    ] }),
  CFB: () => ({ h: 340,
    svg: wire('f0', 'M116 47V81', 'iv') + box('IV', 'iv', 116, 30, 52, 'IV')
      + [0, 1].map((j) => wire(`f${j + 1}`, `M${X[j] + 26} 310H${X[j] + 70}V30H${X[j + 1]}V81`, 'c')).join('')
      + each((x, j) => wire(`k${j}`, `M${x} 119V191`, 'key') + wire(`p${j}`, `M${x - 29} 205H${x - 14}`, 'p') + wire(`o${j}`, `M${x} 217V291`, 'c') + A(`A${j}`, x, 100) + box(`P${j}`, 'p', x - 44, 205, 30, sub('P', j + 1)) + plus(`X${j}`, x, 205) + box(`C${j}`, 'c', x, 310, 52, sub('C', j + 1))),
    steps: [0, 1, 2].flatMap((j) => [
      { e: [`f${j}`], n: [`A${j}`], aes: 1, t: j ? `The last <b>ciphertext</b>, C<sub>${j}</sub>, is what AES encrypts next.` : 'The message does <b>not</b> go into AES. The IV does.' },
      { e: [`k${j}`, `p${j}`, `o${j}`], n: [`X${j}`, `C${j}`], t: j < 2 ? `AES gives noise. P<sub>${j + 1}</sub> ⊕ noise = C<sub>${j + 1}</sub>. The next column needs this C<sub>${j + 1}</sub>, so it waited.` : 'Follow the line between the columns: it starts at the <b>ciphertext</b>, below the ⊕. So the noise depends on the message.' },
    ]) }),
  OFB: () => ({ h: 340,
    svg: wire('f0', 'M116 47V81', 'iv') + box('IV', 'iv', 116, 30, 52, 'IV')
      + [0, 1].map((j) => wire(`f${j + 1}`, `M${X[j]} 119V155H${X[j] + 70}V30H${X[j + 1]}V81`, 'key')).join('')
      + each((x, j) => wire(`k${j}`, `M${x} 119V191`, 'key') + wire(`p${j}`, `M${x - 29} 205H${x - 14}`, 'p') + wire(`o${j}`, `M${x} 217V291`, 'c') + A(`A${j}`, x, 100) + box(`P${j}`, 'p', x - 44, 205, 30, sub('P', j + 1)) + plus(`X${j}`, x, 205) + box(`C${j}`, 'c', x, 310, 52, sub('C', j + 1))),
    steps: [
      { e: ['f0'], n: ['A0'], aes: 1, t: 'Same start as CFB: the IV goes into AES.' },
      { e: ['f1'], n: ['A1'], aes: 1, t: 'Here is the difference from CFB: the line leaves <b>above</b> the ⊕. AES encrypts <b>its own output</b>. The message is not involved.' },
      { e: ['f2'], n: ['A2'], aes: 1, t: 'So the whole keystream can be made <b>before the message exists</b>. But only one block after another.' },
      { e: [...ids('k'), ...ids('p'), ...ids('o')], n: [...ids('X'), ...ids('C')], t: 'When the message arrives, just XOR. A damaged ciphertext bit never enters AES, so the damage cannot spread. Good for noisy satellite links.' },
    ] }),
  CTR: () => ({ h: 340,
    svg: each((x, j) => wire(`t${j}`, `M${x} 47V81`, 'iv') + box(`T${j}`, 'iv', x, 30, 64, `N+${j}`) + wire(`k${j}`, `M${x} 119V191`, 'key') + wire(`p${j}`, `M${x - 29} 205H${x - 14}`, 'p') + wire(`o${j}`, `M${x} 217V291`, 'c') + A(`A${j}`, x, 100) + box(`P${j}`, 'p', x - 44, 205, 30, sub('P', j + 1)) + plus(`X${j}`, x, 205) + box(`C${j}`, 'c', x, 310, 52, sub('C', j + 1))),
    start: ids('T'),
    steps: [
      { e: ids('t'), n: ids('A'), aes: 1, t: 'AES encrypts a <b>counter</b>: nonce N, N+1, N+2. Everybody can count, so nobody waits.' },
      { e: [...ids('k'), ...ids('p'), ...ids('o')], n: [...ids('X'), ...ids('C')], t: 'XOR the noise with the message. One turn, no lines between columns, no padding. Want only block 3? Encrypt N+2 and you have it.' },
    ] }),
  GCM: () => ({ h: 470,
    svg: each((x, j) => wire(`t${j}`, `M${x} 47V81`, 'iv') + box(`T${j}`, 'iv', x, 30, 64, `N+${j + 1}`) + wire(`k${j}`, `M${x} 119V191`, 'key') + wire(`p${j}`, `M${x - 29} 205H${x - 14}`, 'p') + wire(`o${j}`, `M${x} 217V273`, 'c') + A(`A${j}`, x, 100) + box(`P${j}`, 'p', x - 44, 205, 30, sub('P', j + 1)) + plus(`X${j}`, x, 205) + box(`C${j}`, 'c', x, 290, 52, sub('C', j + 1))
      + wire(`g${j}`, `M${x} 307V343`, 'c') + box(`H${j}`, 'x', x, 362, 60, 'mix'))
      + wire('h0', 'M146 362H222', 'tag') + wire('h1', 'M286 362H362', 'tag') + wire('h2', 'M396 379V421', 'tag') + box('TAG', 'tag', 396, 440, 60, 'Tag'),
    start: ids('T'),
    steps: [
      { e: ids('t'), n: ids('A'), aes: 1, t: 'The top half is <b>CTR mode</b>: encrypt counters. (N+0 is kept for the tag.)' },
      { e: [...ids('k'), ...ids('p'), ...ids('o')], n: [...ids('X'), ...ids('C')], t: 'XOR with the message, same as CTR.' },
      { e: ['g0', 'g1', 'g2', 'h0', 'h1'], n: ids('H'), t: 'New part: every ciphertext block is mixed into one running value, with a secret made from the key.' },
      { e: ['h2'], n: ['TAG'], t: 'The result is a <b>tag</b>, sent with the message. Change one bit and the tag no longer fits, so the receiver refuses. This is CTR with the MAC built in.' },
    ] }),
};

const MODES = [
  { id: 'ECB', fam: 'thru', full: 'Electronic Codebook', spot: 'No line between the columns, and nothing extra added.', enc: 'C<sub>j</sub> = E(K, P<sub>j</sub>)', dec: 'P<sub>j</sub> = D(K, C<sub>j</sub>)' },
  { id: 'CBC', fam: 'thru', full: 'Cipher Block Chaining', spot: 'Ciphertext goes to the next ⊕, <b>before</b> AES.', enc: 'C<sub>j</sub> = E(K, P<sub>j</sub> ⊕ C<sub>j−1</sub>)', dec: 'P<sub>j</sub> = D(K, C<sub>j</sub>) ⊕ C<sub>j−1</sub>' },
  { id: 'CBC-CTS', fam: 'thru', full: 'CBC with Ciphertext Stealing', spot: 'CBC, but the last two blocks cross over.', enc: 'CBC, swap + cut last two', dec: 'undo the swap, then CBC' },
  { id: 'XTS', fam: 'thru', full: 'XTS-AES, for disks', spot: 'Two ⊕ per block, with the same tweak above and below AES.', enc: 'C<sub>j</sub> = E(K1, P<sub>j</sub> ⊕ T<sub>j</sub>) ⊕ T<sub>j</sub>', dec: 'P<sub>j</sub> = D(K1, C<sub>j</sub> ⊕ T<sub>j</sub>) ⊕ T<sub>j</sub>\nTweak    T<sub>j</sub> = E(K2, sector) ⊗ α<sup>j</sup>' },
  { id: 'CFB', fam: 'noise', full: 'Cipher Feedback', spot: 'The <b>ciphertext</b> goes back into AES.', enc: 'C<sub>j</sub> = P<sub>j</sub> ⊕ E(K, C<sub>j−1</sub>)', dec: 'P<sub>j</sub> = C<sub>j</sub> ⊕ E(K, C<sub>j−1</sub>)' },
  { id: 'OFB', fam: 'noise', full: 'Output Feedback', spot: 'The <b>AES output</b> goes back into AES.', enc: 'O<sub>j</sub> = E(K, O<sub>j−1</sub>),  C<sub>j</sub> = P<sub>j</sub> ⊕ O<sub>j</sub>', dec: 'P<sub>j</sub> = C<sub>j</sub> ⊕ O<sub>j</sub>' },
  { id: 'CTR', fam: 'noise', full: 'Counter', spot: 'A counter goes into AES. No line between the columns.', enc: 'C<sub>j</sub> = P<sub>j</sub> ⊕ E(K, T<sub>j</sub>)', dec: 'P<sub>j</sub> = C<sub>j</sub> ⊕ E(K, T<sub>j</sub>)' },
  { id: 'GCM', fam: 'noise', full: 'Galois/Counter Mode (not in the lecture)', spot: 'CTR on top, a tag at the bottom.', enc: 'CTR, plus Tag over all C<sub>j</sub>', dec: 'Check the Tag first, then CTR' },
];
const FAM = { thru: 'The message goes through AES', noise: 'AES only makes a keystream' };

function mountWiring(root) {
  const stage = $('[data-stage]', root), text = $('[data-step-text]', root), svgBox = $('[data-svg]', root);
  let mode, spec, step, timer = 0, run = 0;
  const q = (id) => $(`[data-e="${id}"]`, svgBox);
  const stop = () => { clearTimeout(timer); timer = 0; $('[data-play]', root).textContent = 'Play'; };

  function draw() {
    const done = spec.steps.slice(0, step), now = spec.steps[step];
    const lit = new Set([...(spec.start || []), ...done.flatMap((s) => s.n)]);
    const past = new Set(done.flatMap((s) => s.e));
    $$('.w-node', svgBox).forEach((n) => {
      const id = n.dataset.n;
      n.classList.toggle('is-on', lit.has(id) || /^(P\d|IV)$/.test(id));
      n.classList.toggle('is-new', now.n.includes(id));
    });
    $$('.w-wire', svgBox).forEach((w) => { w.classList.toggle('is-past', past.has(w.dataset.e)); w.classList.toggle('is-now', now.e.includes(w.dataset.e)); });
    text.innerHTML = now.t;
    $('[data-turns]', root).textContent = spec.steps.slice(0, step + 1).reduce((n, s) => n + (s.aes || 0), 0);
    $('[data-dots]', root).innerHTML = spec.steps.map((_, i) => `<i class="${i < step ? 'on' : i === step ? 'now' : ''}"></i>`).join('');
    $('[data-back]', root).disabled = step === 0;
    $('[data-next]', root).disabled = step === spec.steps.length - 1;
    dots(now.e);
  }
  // One dot per active wire. It keeps repeating, so the movement can be watched as long as you like.
  function dots(edges) {
    const layer = $('.w-dots', svgBox), my = ++run;
    layer.innerHTML = '';
    if (reducedMotion()) return;
    const items = edges.map((e) => {
      const path = q(e), c = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
      c.setAttribute('r', 7); c.setAttribute('class', path.getAttribute('class').replace('w-wire', 'w-dot'));
      layer.append(c);
      return { path, c, len: path.getTotalLength() };
    });
    let t0;
    const frame = (t) => {
      if (my !== run || !root.isConnected) return;
      t0 ??= t;
      const k = Math.min(1, ((t - t0) % 1900) / 1300), s = k * k * (3 - 2 * k);
      items.forEach(({ path, c, len }) => { const p = path.getPointAtLength(len * s); c.setAttribute('cx', p.x); c.setAttribute('cy', p.y); });
      requestAnimationFrame(frame);
    };
    requestAnimationFrame(frame);
  }
  const go = (i) => { step = Math.max(0, Math.min(spec.steps.length - 1, i)); draw(); };
  const tick = () => { timer = setTimeout(() => {
    if (!root.isConnected) return;
    go(step + 1);
    if (step >= spec.steps.length - 1) stop(); else tick();
  }, 3800); };

  function pick(id) {
    stop();
    mode = MODES.find((m) => m.id === id);
    spec = DRAW[id]();
    stage.dataset.fam = mode.fam;
    svgBox.innerHTML = `<svg viewBox="0 0 466 ${spec.h}" role="img" aria-label="${id}: how three blocks are encrypted. The steps are described next to the picture.">${spec.svg}<g class="w-dots"></g></svg>`;
    $('[data-name]', root).innerHTML = `${id} <small>${mode.full}</small>`;
    $('[data-famtag]', root).textContent = FAM[mode.fam];
    $('[data-spot]', root).innerHTML = mode.spot;
    $('[data-form]', root).innerHTML = `Encrypt  ${mode.enc}\nDecrypt  ${mode.dec}`;
    $$('[data-wm]', root).forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.wm === id)));
    go(0);
  }
  $$('[data-wm]', root).forEach((b) => b.addEventListener('click', () => pick(b.dataset.wm)));
  $('[data-back]', root).addEventListener('click', () => { stop(); go(step - 1); });
  $('[data-next]', root).addEventListener('click', () => { stop(); go(step + 1); });
  $('[data-play]', root).addEventListener('click', () => {
    if (timer) { stop(); return; }
    if (step >= spec.steps.length - 1) go(0);
    $('[data-play]', root).textContent = 'Pause'; tick();
  });
  pick('ECB');
}

// ================================================================= 2b. four tests, all modes at once
const TESTED = MODES.filter((m) => m.id !== 'CBC-CTS');
const blocks = (s) => [...s].map((c) => new Array(16).fill(c.charCodeAt(0)));
const letters = (s) => [...s].map((c) => ({ t: c, k: 'plain' }));
const speed = (dir) => (m) => turns(m, dir, 6, 3).map((n) => ({ t: n, k: 'turn', d: n * 700 }));

const TESTS = {
  repeat: {
    name: 'Repeat a block', top: [['The message', letters('ABAACA')]],
    ask: 'The same block A is sent four times. Can someone who sees only the ciphertext notice?',
    row: (m) => { const c = encrypt(m, O, blocks('ABAACA')).map((b) => b.slice(0, 2).map(h2).join('')); return c.map((t) => ({ t, k: c.filter((x) => x === t).length > 1 ? 'bad' : 'ok' })); },
    end: (r) => (r.some((c) => c.k === 'bad') ? 'You can see the repeats' : 'Looks random'),
    say: 'Each cell shows the start of the real ciphertext block. <b>Only ECB fails.</b> Every other mode mixes in something that changes: the previous block, a counter, or an address.',
  },
  flip: {
    name: 'Flip one bit', top: [['Ciphertext, block 3 is hit', [1, 2, 3, 4, 5, 6].map((n) => ({ t: n === 3 ? 'hit' : n, k: n === 3 ? 'bad' : 'plain' }))]],
    ask: 'An attacker, or a bad cable, flips one bit in ciphertext block 3. What does the receiver read?',
    row: (m) => damage(m, O, blocks('ABCDEF'), 2).map((s) => ({ ok: { t: 'ok', k: 'ok' }, bit: { t: '1 bit', k: 'warn' }, junk: { t: 'junk', k: 'bad' }, refused: { t: 'reject', k: 'tag' } }[s])),
    end: (r) => { const s = r.map((c) => c.t); return s[0] === 'reject' ? 'Caught, nothing is accepted' : s.includes('junk') && s.includes('1 bit') ? 'Junk block + one chosen bit' : s.includes('junk') ? 'One junk block' : 'One chosen bit, nothing else'; },
    say: '<b>1 bit</b> is the dangerous one: the attacker chose exactly what changed ($100 → $900). <b>Junk</b> is damage nobody can choose. CBC and CFB hit <b>two</b> blocks, in opposite order. Only GCM <b>notices</b>; the others need a separate MAC.',
  },
  enc: {
    name: 'Speed: encrypt', top: [],
    ask: 'Six blocks and three AES machines that can work together. In which turn is each block finished?',
    row: speed('enc'), end: (r) => `${Math.max(...r.map((c) => c.t))} turns`,
    say: 'The <b>chained</b> modes (CBC, CFB, OFB) use one machine while two do nothing, because each block needs the one before it. OFB can at least do this work <b>before</b> the message arrives. (The small fixed set-up of XTS and GCM is not counted.)',
  },
  dec: {
    name: 'Speed: decrypt', top: [],
    ask: 'Same six blocks, same three machines, but now the receiver decrypts.',
    row: speed('dec'), end: (r) => `${Math.max(...r.map((c) => c.t))} turns`,
    say: '<b>CBC and CFB became fast.</b> The receiver already has all the ciphertext, so no block has to wait. OFB is still slow: its chain is made of AES outputs, which nobody sends.',
  },
  reuse: {
    name: 'Use the same IV twice', top: [['Message 1', letters('ABCDEF')], ['Message 2', letters('ABXDYZ')]],
    ask: 'Two messages, same key, and by mistake the same IV (or counter, or sector). What can someone learn from the two ciphertexts?',
    row: (m) => reuse(m, O, blocks('ABCDEF'), blocks('ABXDYZ')).map((s) => ({ same: { t: 'same', k: 'warn' }, xor: { t: 'P⊕P', k: 'bad' }, safe: { t: 'hidden', k: 'ok' } }[s])),
    end: (r, m) => (m === 'ECB' ? 'Always like this: it has no IV' : m === 'XTS' ? 'Accepted on a disk' : m === 'CBC' ? 'Shows the equal start' : m === 'CFB' ? 'Equal start + one P⊕P' : 'Broken: P⊕P everywhere'),
    say: '<b>same</b>: they see that both blocks are equal. <b>P⊕P</b>: the noise cancels out, so knowing one message gives the other. This is why a counter must <b>never repeat</b> in CTR and GCM. In GCM it also lets an attacker forge tags.',
  },
};

function drawTest(root, id) {
  const T = TESTS[id];
  const strip = (cs, still) => `<div class="mt-strip">${cs.map((c, i) => `<span class="mt-cell mt-${c.k} ${still ? 'is-still' : ''}" style="--d:${c.d ?? 250 + i * 160}ms"><span>${c.t}</span></span>`).join('')}</div>`;
  let fam = '';
  $('[data-test]', root).innerHTML = `
    <p class="mt-ask">${T.ask}</p>
    <div class="mt-grid">
      ${T.top.map(([n, cs]) => `<div class="mt-row mt-row--top"><b>${n}</b>${strip(cs, true)}<span></span></div>`).join('')}
      ${TESTED.map((m) => { const r = T.row(m.id); const head = m.fam !== fam ? `<p class="mt-fam k-${m.fam === 'thru' ? 'aes' : 'key'}">${FAM[fam = m.fam]}</p>` : ''; return `${head}<div class="mt-row"><b>${m.id}</b>${strip(r)}<span class="mt-end">${T.end(r, m.id)}</span></div>`; }).join('')}
    </div>
    <p class="mt-say">${T.say}</p>`;
  $$('[data-ct]', root).forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.ct === id)));
}

// ================================================================= 2c. the table
const ROWS = [
  // mode, what enters AES, needs, parallel enc, parallel dec, padding, bit flip, use
  ['ECB', 'P<sub>j</sub>', 'nothing', 'yes', 'yes', 'yes', '1 junk block', 'One single block, such as a key'],
  ['CBC', 'P<sub>j</sub> ⊕ C<sub>j−1</sub>', 'random IV', 'no', 'yes', 'yes', 'junk + 1 bit in the next', 'General use'],
  ['CBC-CTS', 'as CBC', 'random IV', 'no', 'yes', 'no', 'as CBC, except the last two', 'Size must not grow (Kerberos)'],
  ['XTS', 'P<sub>j</sub> ⊕ T<sub>j</sub>', 'sector number', 'yes', 'yes', 'no', '1 junk block', 'Disks: BitLocker, FileVault, LUKS'],
  ['CFB', 'C<sub>j−1</sub>', 'random IV', 'no', 'yes', 'no', '1 bit + junk in the next', 'Data that arrives in small pieces'],
  ['OFB', 'its own last output', 'IV, never repeated', 'no', 'no', 'no', '1 bit', 'Noisy links (satellite)'],
  ['CTR', 'a counter', 'nonce, never repeated', 'yes', 'yes', 'no', '1 bit', 'High speed, with a MAC'],
  ['GCM', 'a counter', 'nonce, never repeated', 'yes', 'yes', 'no', 'refused', 'Web traffic (TLS), most new systems'],
];
const yn = (v, good) => `<td class="${v === good ? 'mc-yes' : 'mc-no'}">${v}</td>`;
const TABLE = `
  <div class="table-wrap" tabindex="0" role="region" aria-label="All modes compared"><table class="table mc-table">
    <thead><tr><th>Mode</th><th>What enters AES</th><th>Extra input</th><th>Parallel encrypt?</th><th>Parallel decrypt?</th><th>Padding?</th><th>One flipped bit gives</th><th>Used for</th></tr></thead>
    <tbody>${ROWS.map(([m, a, iv, pe, pd, pad, dmg, use], i) => `${i % 4 === 0 ? `<tr class="mc-famrow"><td colspan="8">${i ? FAM.noise : FAM.thru}</td></tr>` : ''}<tr><td><b>${m}</b></td><td>${a}</td><td>${iv}</td>${yn(pe, 'yes')}${yn(pd, 'yes')}${yn(pad, 'no')}<td>${dmg}</td><td>${use}</td></tr>`).join('')}</tbody>
  </table></div>`;

const btn = (m) => `<button type="button" data-wm="${m.id}" aria-pressed="false">${m.id}</button>`;

export const allModes = {
  id: 'allmodes', title: 'All the modes, side by side', aside: 'Same AES in every one. Only the wiring around it changes',
  html: `
    <h3 class="mc-h">See how each one works</h3>
    <div class="mw-pick">
      ${['thru', 'noise'].map((f) => `<div class="mw-fam k-${f === 'thru' ? 'aes' : 'key'}"><span>${FAM[f]}</span><div class="mw-btns" role="group" aria-label="${FAM[f]}">${MODES.filter((m) => m.fam === f).map(btn).join('')}</div></div>`).join('')}
    </div>
    <div class="mw-stage" data-stage>
      <div class="mw-svg" data-svg></div>
      <div class="mw-info">
        <h4 data-name></h4>
        <p class="mw-famtag" data-famtag></p>
        <p class="mw-text" data-step-text aria-live="polite"></p>
        <div class="mw-ctrl">
          <button class="btn btn--small" type="button" data-back>Back</button>
          <button class="btn btn--small btn--primary" type="button" data-next>Next</button>
          <button class="btn btn--small" type="button" data-play>Play</button>
          <div class="step-dots" data-dots aria-hidden="true"></div>
        </div>
        <p class="mw-turns">AES turns so far: <b data-turns>0</b></p>
        <p><b>How to recognise it:</b> <span data-spot></span></p>
        <pre class="code"><code data-form></code></pre>
      </div>
    </div>
    <div class="legend mw-legend">
      <span class="k-p"><i></i>P: message</span><span class="k-c"><i></i>C: ciphertext</span><span class="k-iv"><i></i>IV, counter or tweak</span><span class="k-key"><i></i>keystream</span><span><b>⊕</b> XOR</span>
    </div>

    <h3 class="mc-h">Put them all through the same test</h3>
    <div class="mc-bar"><div class="mode-switch" role="group" aria-label="Test">
      ${Object.entries(TESTS).map(([id, t]) => `<button type="button" data-ct="${id}" aria-pressed="false">${t.name}</button>`).join('')}
    </div></div>
    <div data-test aria-live="polite"></div>
    <p class="mono-small">CBC-CTS behaves like CBC here, except in its last two blocks.</p>

    <h3 class="mc-h">The differences on one page</h3>
    ${TABLE}
    ${note('Careful in the exam', '<p>The lecture’s summary table says CBC is <b>not</b> malleable, and it compares only ECB, CBC, CBC-CTS, CTR and XTS. The test above shows the detail behind that: in CBC an attacker <i>can</i> flip a chosen bit, but it turns the block before it into junk. The lecture says the same on slide 38. In CTR nothing else breaks, so CTR is the lecture’s malleable mode, and the only one its table marks as needing a MAC. In real systems, any mode without a tag needs one if someone could change the data.</p>', 'amber')}
    <p><b>Names you may also meet</b> (not in the lecture): <b>CCM</b> is CTR plus a CBC-MAC, used in Wi-Fi (WPA2). <b>GCM-SIV</b> is a GCM that survives a repeated nonce. <b>PCBC</b> is an old CBC variant from Kerberos 4.</p>`,
  mount(root) {
    mountWiring(root);
    $$('[data-ct]', root).forEach((b) => b.addEventListener('click', () => drawTest(root, b.dataset.ct)));
    drawTest(root, 'repeat');
  },
};
