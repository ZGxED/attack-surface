// Sheet: Full disk encryption and key management, LUKS (Lecture 12). Crypto corner.
import { buildSheet, note, code, mistakes } from '../lib/sheet.js';
import { $, $$, esc } from '../lib/util.js';
import { hardIdeas } from './luks-ideas.js';

const OWNER = { kind: 'student', name: 'Laptop owner' };
const THIEF = { kind: 'attacker', name: 'Thief' };

// ------------------------------------------------------------- follow the request (everyone)
const journey = {
  aside: 'From a typed passphrase to an unlocked disk, then a stolen laptop',
  nodes: [
    { id: 'user', kind: 'student', name: 'Laptop owner', sub: 'types a passphrase', zone: 'client' },
    { id: 'hdr', kind: 'service', name: 'LUKS header', sub: 'key slots (plaintext)', zone: 'crypto' },
    { id: 'disk', kind: 'database', name: 'Encrypted disk', sub: 'AES-XTS, master key', zone: 'internal' },
  ],
  wires: { 'user-hdr': 'passphrase', 'hdr-disk': 'master key' },
  flows: [
    {
      id: 'normal', label: 'Normal unlock', tone: 'good', cast: { user: OWNER },
      intro: 'The disk is encrypted with a random <b>master key (MK)</b>. Your passphrase never touches the data: it only unwraps the MK from a <b>key slot</b>.',
      steps: [
        { at: 'user', kind: 'req', title: 'Type the passphrase', say: 'Boot. Here is my passphrase.' },
        { from: 'user', to: 'hdr', kind: 'req', title: 'Read the key slot', by: 'hdr', mood: 'calm', say: 'Slot 0 is active. Here are its salt and cost settings.',
          inside: { label: 'Key slot 0 (stored in plaintext)', code: 'kdf:   argon2id  time=4  memory=262144 (256 MB)  cpus=4\nsalt:  z6vz4xK7cjan92r…\narea:  encrypted, AF-split master key (4000 stripes)' } },
        { at: 'hdr', kind: 'req', title: 'KDF #1: derive a key', by: 'hdr', mood: 'calm', say: 'Slow on purpose: about 75–80% of all the work.',
          inside: { label: 'Steps 1–4', code: 'DerKey = KDF(passphrase, salt, cost)      ← Argon2id or PBKDF2' } },
        { at: 'hdr', kind: 'req', title: 'Decrypt and merge', by: 'hdr', mood: 'calm', say: 'Decrypt the split key with DerKey, then AF-merge the stripes.',
          inside: { label: 'Steps 5–8', code: 'split MK  = Decrypt(DerKey, key material)\ncandidate = AF-merge(split MK)' } },
        { at: 'hdr', kind: 'req', title: 'KDF #2: check the digest', by: 'hdr', mood: 'happy', tone: 'good', say: 'The candidate’s digest matches the stored one. Right passphrase!',
          inside: { label: 'Steps 9–12', code: 'digest = PBKDF2(candidate, digest salt, digest iterations)\ndigest == stored MK digest  →  master key found\n                         else →  wrong passphrase' } },
        { from: 'hdr', to: 'disk', kind: 'res', title: 'The disk opens', by: 'disk', tone: 'good', say: 'Sectors decrypt on the fly with the MK (AES-XTS).',
          verdict: { tone: 'good', text: 'Transparent: the OS, swap, temp files and free space are all encrypted, and all readable once unlocked.' } },
      ],
    },
    {
      id: 'stolen', label: 'Attack: stolen laptop', tone: 'bad', cast: { user: THIEF },
      intro: 'The laptop is stolen, powered off. The thief has the disk <b>and the header</b>. The crypto isn’t broken: the thief guesses the <b>passphrase</b>, offline.',
      steps: [
        { at: 'disk', kind: 'atk', title: 'The data is unreadable', by: 'disk', mood: 'calm', say: 'Without the master key, every sector is noise.' },
        { from: 'user', to: 'hdr', kind: 'atk', title: 'But the header is plaintext', by: 'user', mood: 'sly', say: 'Salt, iterations, the wrapped key, the digest: I can read them all.',
          inside: { label: 'LUKS1 slot 0', code: 'kdf:   PBKDF2-SHA1   iterations=62,969   ← created on battery\nsalt:  9f1c…\ndigest: 20 bytes (SHA-1)' } },
        { at: 'user', kind: 'atk', title: 'Guess, derive, check, repeat', mood: 'sly', say: 'My GPU runs thousands of guesses at once.',
          inside: { label: 'Offline attack loop', code: 'for p in wordlist:\n    DerKey = PBKDF2(p, salt, iterations)     ← make THIS slow\n    MK = Decrypt(DerKey, key material)\n    if digest(MK) == stored: found!' } },
        { at: 'user', kind: 'atk', title: 'A weak passphrase falls', mood: 'happy', tone: 'bad', say: '“summer2026”. The master key is mine, and so is the disk.',
          text: 'PBKDF2 needs <b>CPU time but almost no memory</b>, so GPUs and ASICs run it massively in parallel. Creating the slot on battery made it ~40–66% weaker too.',
          verdict: { tone: 'bad', text: 'Weak passphrase + CPU-only KDF: the whole disk is exposed.' } },
      ],
    },
    {
      id: 'fixed', label: 'With the fix', tone: 'fix', cast: { user: OWNER },
      intro: 'Same theft, better setup: <b>LUKS2 + Argon2id</b>, a <b>strong passphrase</b>, created plugged in, header backed up off-device.',
      steps: [
        { at: 'user', kind: 'req', title: 'A better setup', say: '20+ characters, made of random words. Argon2id with 256 MB.',
          inside: { label: 'luksFormat', code: 'cryptsetup luksFormat --type luks2 \\\n  --pbkdf argon2id --pbkdf-memory 262144 --iter-time 2000 /dev/sdX1' } },
        { from: 'user', to: 'hdr', kind: 'atk', title: 'The thief reads the header', by: 'user', mood: 'worried', cast: { user: THIEF }, say: 'argon2id, memory=262144… each guess needs 256 MB of RAM.' },
        { at: 'user', kind: 'atk', title: 'The GPU runs out of memory', mood: 'shocked', tone: 'good', say: 'Thousands of cores, but not thousands × 256 MB. And the passphrase isn’t in any list.',
          text: '<b>Memory-hard</b>: memory bandwidth becomes the bottleneck, so the attacker’s hardware advantage shrinks. A long random passphrase makes the list itself useless.',
          verdict: { tone: 'good', text: 'The key slot holds. Without the passphrase, the master key stays wrapped.' } },
      ],
    },
  ],
  takeaway: { title: 'The rule', text: 'One random <b>master key</b> encrypts the disk; each passphrase only <b>wraps</b> it in its own key slot. The header is public, so the <b>KDF</b> (Argon2id) and a <b>strong passphrase</b> are what stand between a thief and your data.' },
};

// ------------------------------------------------------------- try it: a real key-slot header (Web Crypto)
const enc = new TextEncoder();
const hx = (u8, n = 8) => [...u8.slice(0, n)].map((b) => b.toString(16).padStart(2, '0')).join('') + '…';
const ITER = 60000; // small so the demo stays quick; real LUKS benchmarks ~1–2 s
async function deriveKey(pass, salt, iter) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, base, 256));
}
async function ctr(keyBytes, data) { // AES-CTR: wrong key gives garbage, never an error, like LUKS
  const k = await crypto.subtle.importKey('raw', keyBytes, 'AES-CTR', false, ['encrypt']);
  return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CTR', counter: new Uint8Array(16), length: 64 }, k, data));
}
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

const tryIt = {
  intro: 'A tiny LUKS-style header with real PBKDF2 and AES in your browser. Watch what changes, and what never does',
  html: `
  <div class="guided">
    <ol class="g-steps">
      <li data-step="1"><span class="n">1</span><div><p><strong>Unlock</strong> with <code>ali-passphrase</code>.</p><p>Watch the recovery: derive, decrypt, compare digests.</p></div></li>
      <li data-step="2"><span class="n">2</span><div><p><strong>Add a key</strong> for Sara (luksAddKey).</p><p>A new slot wraps the same master key. Disk bytes re-encrypted: 0.</p></div></li>
      <li data-step="3"><span class="n">3</span><div><p><strong>Change</strong> Ali’s passphrase (luksChangeKey).</p><p>Only the wrapping changes, in milliseconds.</p></div></li>
      <li data-step="4"><span class="n">4</span><div><p><strong>Kill</strong> Sara’s slot, then try her passphrase.</p><p>Revoking = overwriting one slot.</p></div></li>
    </ol>
    <div class="stage">
      <div class="luks-row">
        <label>Passphrase <input class="input" data-pass value="ali-passphrase" autocomplete="off" spellcheck="false"></label>
      </div>
      <div class="luks-btns">
        <button class="btn btn--primary btn--small" type="button" data-act="open">cryptsetup open</button>
        <button class="btn btn--small" type="button" data-act="add">luksAddKey (sara-passphrase)</button>
        <button class="btn btn--small" type="button" data-act="change">luksChangeKey (ali → ali-new-passphrase)</button>
        <button class="btn btn--small" type="button" data-act="kill">luksKillSlot 1</button>
      </div>
      <div class="code-label" style="margin-top:1rem">Header <small>plaintext: anyone with the disk can read it</small></div>
      <div class="table-wrap"><table class="table luks-slots"><thead><tr><th>Slot</th><th>State</th><th>Salt</th><th>Iterations</th><th>Wrapped MK</th></tr></thead><tbody data-slots></tbody></table></div>
      <p class="mono-small" data-digest></p>
      <div class="luks-disk"><span>Data area (encrypted with the MK)</span><b data-disk>1 TB</b><small data-reenc>Bytes re-encrypted so far: 0</small></div>
      <div class="code-label" style="margin-top:1rem">Log</div>
      <div class="query-view logs" data-log style="margin-top:.4rem">Ready.</div>
      <div data-say aria-live="polite"></div>
    </div>
  </div>`,
  mount(el) {
    const steps = $$('[data-step]', el);
    const done = new Set();
    const say = (k, t, d) => { $('[data-say]', el).innerHTML = `<div class="verdict verdict--${k}">${esc(t)}<small>${d}</small></div>`; };
    if (!globalThis.crypto?.subtle) { say('err', 'This browser has no Web Crypto here.', 'Open the page over https or localhost.'); return; }
    const MK = crypto.getRandomValues(new Uint8Array(32));
    const dSalt = crypto.getRandomValues(new Uint8Array(16));
    let digest;
    const slots = Array.from({ length: 8 }, () => null);
    let killed = false;
    const mark = () => {
      const now = [1, 2, 3, 4].find((n) => !done.has(n));
      steps.forEach((li) => {
        const n = Number(li.dataset.step);
        li.classList.toggle('is-done', done.has(n)); li.classList.toggle('is-now', n === now);
        $('.n', li).textContent = done.has(n) ? '✓' : n;
      });
    };
    const draw = (hot = -1) => {
      $('[data-slots]', el).innerHTML = slots.map((s, i) => `<tr class="${i === hot ? 'is-hot' : ''}${s ? '' : ' is-off'}"><td>${i}</td><td>${s ? 'ENABLED' : 'DISABLED'}</td><td>${s ? hx(s.salt) : ''}</td><td>${s ? s.iter.toLocaleString('en') : ''}</td><td>${s ? hx(s.wrapped) : ''}</td></tr>`).join('');
      $('[data-digest]', el).textContent = `MK digest = PBKDF2(MK, ${hx(dSalt, 4)}, 1000) = ${digest ? hx(digest) : '…'}`;
    };
    const wrap = async (pass) => {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const dk = await deriveKey(pass, salt, ITER);
      return { salt, iter: ITER, wrapped: await ctr(dk, MK), who: pass };
    };
    const log = (lines) => { $('[data-log]', el).textContent = lines.join('\n'); };
    const unlock = async (pass) => {
      const out = [`Trying passphrase on every enabled slot…`];
      for (let i = 0; i < slots.length; i++) {
        const s = slots[i]; if (!s) continue;
        const t0 = performance.now();
        const dk = await deriveKey(pass, s.salt, s.iter);
        const cand = await ctr(dk, s.wrapped);
        const dg = await deriveKey(String.fromCharCode(...cand), dSalt, 1000);
        const ok = same(dg, digest);
        out.push(`slot ${i}: DerKey ${hx(dk, 4)}  candidate MK ${hx(cand, 4)}  digest ${hx(dg, 4)}  ${ok ? '= stored ✓' : '≠ stored'}  (${Math.round(performance.now() - t0)} ms)`);
        if (ok) return { i, out };
      }
      return { i: -1, out };
    };
    const busy = (on) => $$('[data-act]', el).forEach((b) => { b.disabled = on; });
    draw(); mark(); // show the slot table at once, before the keys are derived
    (async () => {
      busy(true);
      digest = await deriveKey(String.fromCharCode(...MK), dSalt, 1000);
      slots[0] = await wrap('ali-passphrase');
      draw(); busy(false); mark();
    })();
    $$('[data-act]', el).forEach((b) => b.addEventListener('click', async () => {
      busy(true);
      const act = b.dataset.act;
      try {
        if (act === 'open') {
          const pass = $('[data-pass]', el).value;
          const r = await unlock(pass);
          draw(r.i); log(r.out);
          if (r.i >= 0) {
            say('ok', `Unlocked with slot ${r.i}.`, 'The candidate MK’s digest matched the stored digest. The disk itself was never touched.');
            if (pass === 'ali-passphrase') done.add(1);
          } else {
            say('bad', 'No key available with this passphrase.', 'Every slot gave a garbage candidate whose digest didn’t match. LUKS can’t tell “wrong passphrase” from “no such slot”: it just tries them all.');
            if (pass === 'sara-passphrase' && killed) done.add(4);
          }
        } else if (act === 'add') {
          if (slots.some((s) => s?.who === 'sara-passphrase')) { say('err', 'Sara already has a slot.', 'Each passphrase needs one slot; there are 8 in LUKS1, up to 32 in LUKS2.'); return; }
          const i = slots.indexOf(null);
          slots[i] = await wrap('sara-passphrase');
          draw(i); log([`luksAddKey: unlocked the MK with an existing passphrase, then wrapped it for sara in slot ${i} (new random salt).`]);
          say('ok', `Sara now has slot ${i}.`, 'Same master key, different wrapping. Each slot has its own salt. Disk bytes re-encrypted: 0.');
          done.add(2);
        } else if (act === 'change') {
          const i = slots.findIndex((s) => s?.who === 'ali-passphrase');
          if (i < 0) { say('err', 'Ali’s old passphrase is already gone.', 'Try unlocking with ali-new-passphrase.'); return; }
          const t0 = performance.now();
          slots[i] = await wrap('ali-new-passphrase');
          const ms = Math.round(performance.now() - t0);
          draw(i); log([`luksChangeKey: slot ${i} re-wrapped with a new salt in ${ms} ms.`, 'Data area: untouched.']);
          say('ok', `Password changed in ${ms} ms.`, 'With the naive single-key design, the master key IS the password, so this would mean re-encrypting the whole 1 TB disk.');
          done.add(3);
        } else if (act === 'kill') {
          const i = slots.findIndex((s) => s?.who === 'sara-passphrase');
          if (i < 0) { say('err', 'There’s no slot for Sara to kill.', 'Add her key first.'); return; }
          slots[i] = null;
          draw(i); log([`luksKillSlot ${i}: key material overwritten.`, 'Real LUKS AF-splits the 32-byte MK into 4000 stripes (128,000 bytes): destroying ANY stripe makes it unrecoverable, even if the disk keeps ghost copies.']);
          $('[data-pass]', el).value = 'sara-passphrase';
          say('fix', `Slot ${i} is gone.`, 'Now press cryptsetup open with Sara’s passphrase (already typed in for you).');
          killed = true;
        }
      } finally {
        busy(false); mark();
      }
    }));
  },
};

// ------------------------------------------------------------- for the exam
const fde = {
  key: 'fde', title: 'Why FDE', sub: 'data at rest',
  html: `
    <p>Laptops, phones and USB drives hold sensitive data and get lost or stolen. <strong>File-level encryption is not enough</strong>: temp files, swap space, caches, deleted-file remnants and filesystem metadata stay unprotected.</p>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>FDE encrypts</th><th>Why it matters</th></tr></thead>
      <tbody>
        <tr><td>Operating system files</td><td>Prevents offline OS tampering</td></tr>
        <tr><td>Applications and libraries</td><td>Hides installed software</td></tr>
        <tr><td>User data files</td><td>Core confidentiality goal</td></tr>
        <tr><td>Swap partitions</td><td>Prevents leaking RAM contents</td></tr>
        <tr><td>Temporary files</td><td>Prevents metadata leakage</td></tr>
        <tr><td>Free space / deleted remnants</td><td>Prevents recovery of deleted files</td></tr>
      </tbody>
    </table></div>
    <p>Encryption and decryption happen <strong>on the fly, transparently</strong>. Without the key, the disk is inaccessible to any user. Sectors use <strong>XTS-AES</strong> (Lecture 11).</p>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Solution</th><th>Platform</th><th>Open source?</th><th>Mode</th></tr></thead>
      <tbody>
        <tr><td>LUKS / dm-crypt</td><td>Linux</td><td>Yes</td><td>AES-XTS (default)</td></tr>
        <tr><td>BitLocker</td><td>Windows</td><td>No</td><td>AES-XTS</td></tr>
        <tr><td>FileVault 2</td><td>macOS</td><td>No</td><td>AES-XTS</td></tr>
        <tr><td>VeraCrypt</td><td>Cross-platform</td><td>Yes</td><td>AES-XTS, Serpent, Twofish</td></tr>
      </tbody>
    </table></div>`,
};

const hierarchy = {
  key: 'hierarchy', title: 'Key hierarchy', sub: 'one master key, many slots',
  html: `
    <h3>The naive approach: one key</h3>
    <ol>
      <li><strong>Password changes</strong> require re-encrypting the whole disk (terabytes).</li>
      <li><strong>Multiple users</strong> with different passwords are impossible.</li>
      <li><strong>Revoking</strong> a user means a new key and re-encrypting everything.</li>
    </ol>
    <h3>Two-level key hierarchy</h3>
    <div class="two-col">
      <div class="note"><span class="note-t">Level 2: key wrapping (one slot per user)</span><p>password → KDF (Argon2 / PBKDF2) → DerKey. The key slot stores E<sub>DerKey</sub>(MK).</p></div>
      <div class="note note--green"><span class="note-t">Level 1: data encryption</span><p>One random, high-entropy master key (MK) encrypts all the disk data.</p></div>
    </div>
    <p>Change a password → re-encrypt only the MK (milliseconds). Multiple users → each gets their own wrapped copy. Revoke → overwrite their key slot.</p>
    <h3>But passwords are weak</h3>
    <p>A thief has the encrypted disk <strong>and</strong> the header: wrapped MK, salt and iteration counts, all in plaintext. Offline attack:</p>
    <ol><li>Guess a password</li><li><strong>Derive the key</strong> from it</li><li>Try to decrypt the MK</li><li>Check if it’s valid</li><li>Repeat</li></ol>
    <p>Make step 2 as slow as possible → <strong>key derivation functions</strong>.</p>
    <h3>Salt</h3>
    <div class="two-col">
      <div class="note note--red"><span class="note-t">Without salt</span><p>DerKey = KDF(password): the same for everyone. One precomputed (rainbow) table works for all devices.</p></div>
      <div class="note note--green"><span class="note-t">With salt</span><p>DerKey = KDF(password, salt): unique per device/slot. The attacker redoes the work per salt; tables are useless.</p></div>
    </div>
    <p>In LUKS, <strong>each key slot has its own random salt</strong>.</p>`,
};

const kdf = {
  key: 'kdf', title: 'KDFs', sub: 'PBKDF2 vs Argon2id',
  html: `
    <h3>PBKDF2 (PKCS #5 / RFC 8018), used by LUKS1</h3>
    ${code(`DerKey = PBKDF2(PRF, password, salt, iterations, keyLength)

U<sub>1</sub> = PRF(password, salt ‖ i),  U<sub>2</sub> = PRF(password, U<sub>1</sub>), …
T<sub>i</sub> = U<sub>1</sub> ⊕ U<sub>2</sub> ⊕ … ⊕ U<sub>c</sub>
DerKey = T<sub>1</sub> ‖ T<sub>2</sub> ‖ … ‖ T<sub>n</sub>      (first keyLength bytes)`)}
    <p>PRF is typically HMAC-SHA256. The iteration count <strong>c</strong> is the security knob: higher = harder to brute-force, but slower at every boot. LUKS <strong>benchmarks</strong> the hardware at creation to fill ~1 second (<code>--iter-time</code>).</p>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>CPU (Bossi & Visconti, 2016)</th><th>SHA-1 plugged</th><th>Unplugged</th><th>Reduction</th></tr></thead>
      <tbody>
        <tr><td>Intel Atom z520</td><td>31,035</td><td>18,693</td><td>~40%</td></tr>
        <tr><td>Intel Pentium 3556U</td><td>126,617</td><td>62,969</td><td>~50%</td></tr>
        <tr><td>Intel Core i7 4710MQ</td><td>588,761</td><td>202,143</td><td>~66%</td></tr>
      </tbody>
    </table></div>
    <p>Created on battery saver → far fewer iterations → weaker slot. <strong>Create the partition plugged in.</strong></p>
    ${note('PBKDF2’s weakness: CPU-only', '<p>Needs only a few hundred bytes of memory, so GPUs, FPGAs and ASICs parallelize it massively: 1 attempt/s for the user, 5000/s on a 5000-core GPU, millions/s on ASICs. Kept in LUKS1 for compatibility, no longer recommended.</p>', 'red')}
    <h3>Argon2id (LUKS2 default, RFC 9106)</h3>
    ${code('DerKey = Argon2id(password, salt, timeCost, memoryCost, parallelism)')}
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Property</th><th>PBKDF2</th><th>Argon2</th></tr></thead>
      <tbody>
        <tr><td>CPU cost</td><td>Yes (iterations)</td><td>Yes (time cost)</td></tr>
        <tr><td>Memory cost</td><td>No (~few hundred bytes)</td><td>Yes (typically 256 MB+)</td></tr>
        <tr><td>Parallelism cost</td><td>No</td><td>Yes</td></tr>
        <tr><td>GPU/ASIC resistance</td><td>Poor</td><td>Strong (memory bandwidth bottleneck)</td></tr>
      </tbody>
    </table></div>
    <p>Winner of the 2015 Password Hashing Competition. Variants: Argon2d, Argon2i, <strong>Argon2id</strong> (recommended). LUKS2 defaults: <strong>time=4, memory=256 MB, cpus=4</strong>.</p>`,
};

const format = {
  key: 'format', title: 'LUKS format', sub: 'slots, recovery, AF-splitter',
  html: `
    <p>LUKS (Linux Unified Key Setup): Clemens Fruhwirth, 2004. Implemented by <strong>dm-crypt</strong> (kernel) and <strong>cryptsetup</strong> (userspace).</p>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Feature</th><th>LUKS1</th><th>LUKS2</th></tr></thead>
      <tbody>
        <tr><td>Year</td><td>2004</td><td>2018</td></tr>
        <tr><td>Key slots</td><td>8 (fixed)</td><td>Up to 32</td></tr>
        <tr><td>KDF</td><td>PBKDF2 only (HMAC-SHA1)</td><td>PBKDF2 + Argon2id (default)</td></tr>
        <tr><td>Metadata</td><td>Binary header only</td><td>Binary header + JSON</td></tr>
        <tr><td>Redundancy / checksum</td><td>No / no</td><td>Primary + secondary copy / SHA-256</td></tr>
        <tr><td>Online reencryption</td><td>No</td><td>Yes</td></tr>
        <tr><td>Integrity (AEAD)</td><td>No</td><td>Optional (dm-integrity)</td></tr>
        <tr><td>Tokens, detachable header</td><td>No, partial</td><td>Yes, full</td></tr>
        <tr><td>Key digest</td><td>20 bytes (SHA-1)</td><td>Algorithm-agnostic</td></tr>
      </tbody>
    </table></div>
    <h3>LUKS1 layout</h3>
    <p><code>Header | KM1 | KM2 | … | KM8 | encrypted data</code>. Header: magic <code>LUKS\\xba\\xbe</code>, version, cipher name and mode, key length, MK digest (PBKDF2) with its salt and iterations, UUID, 8 slot descriptors. <strong>All plaintext.</strong></p>
    <p>Each slot: active flag, iteration count, <strong>its own salt</strong>, start sector of key material, number of AF stripes. The MK is the same in every slot; only the wrapping differs. Removing a slot requires <strong>physically overwriting</strong> its key material.</p>
    <h3>LUKS2 layout</h3>
    <p><code>Primary binary header (4096 B) | JSON | Secondary binary header | JSON copy | Keyslots area</code>. JSON has 5 mandatory objects: <strong>keyslots, digests, segments, tokens, config</strong>. A detachable header can live on a separate device.</p>
    <h3>Master key recovery: 12 steps</h3>
    <ol>
      <li>Read the passphrase p.</li><li>Read salt s from the active slot.</li><li>Read iteration count c.</li>
      <li>DerKey = KDF(p, s, c) ← <strong>KDF #1</strong>, ~75–80% of the effort</li>
      <li>Read the start sector of key material.</li><li>Read the split MK.</li><li>Decrypt it with DerKey.</li><li>AF-merge → candidate MK.</li>
      <li>Read the digest salt and iterations.</li><li>digest = PBKDF2(candidate, salt, iter) ← <strong>KDF #2</strong>, ~20–25%</li>
      <li>Compare with the stored MK digest.</li><li>Equal → success; otherwise → wrong passphrase.</li>
    </ol>
    <h3>Anti-forensic splitter</h3>
    <p><strong>Data remanence:</strong> overwritten data can survive (magnetic ghosts, SSD wear levelling). So the MK is inflated: <strong>32 bytes × 4000 stripes = 128,000 bytes</strong>. Generate n−1 random stripes, run a diffusion hash chain, and set the last stripe so XOR-merging recovers the key. Recovery needs <strong>all</strong> stripes; destroy any one and the key is gone.</p>
    <h3>LUKS2 extras</h3>
    <p><strong>Tokens</strong> say where to get a passphrase: kernel keyring, TPM2, FIDO2 (YubiKey), PKCS#11 smart card, Tang/Clevis. <strong>Online reencryption</strong>: new MK and cipher, sector by sector in the background, a resilience area for crash recovery, old key wiped at the end. <strong>Conversion</strong>: <code>cryptsetup convert --type luks2 /dev/sdX</code> needs ~12 KB free header space and compatible settings; old slots keep PBKDF2 until re-added.</p>`,
};

const hidden = {
  key: 'hidden', title: 'Deniability, NBDE', sub: 'hidden volumes, Tang and Clevis',
  html: `
    <h3>Plausible deniability (VeraCrypt)</h3>
    <p>With LUKS the header (<code>LUKS\\xba\\xbe</code>) is visible: an adversary knows the disk is encrypted and can demand the passphrase.</p>
    <ol>
      <li>Outer volume with a <strong>decoy</strong> passphrase A and plausible files.</li>
      <li>Hidden volume inside the outer volume’s free space, passphrase B.</li>
      <li>Without B, the hidden header (at 64 KiB) and data look like random bytes.</li>
    </ol>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Limitation</th><th>Why</th></tr></thead>
      <tbody>
        <tr><td>Write protection</td><td>Writing to the outer volume can overwrite the hidden one (unless both passphrases are given)</td></tr>
        <tr><td>Forensic clues</td><td>Timestamps, logs, recently-used lists</td></tr>
        <tr><td>LUKS incompatible</td><td>“LUKS2 should not be used when you need any form of plausible deniability.”</td></tr>
        <tr><td>Detectable patterns</td><td>Advanced forensics may spot volume-within-volume</td></tr>
      </tbody>
    </table></div>
    <p>LUKS partial alternative: a <strong>detached header</strong> on a separate USB, so the disk looks random. Weaker than true deniability.</p>
    <h3>Network-Bound Disk Encryption (NBDE)</h3>
    <p>Hundreds of servers reboot at 3 AM. Options: TPM (tied to hardware), manual entry (doesn’t scale), key in initramfs (defeats the purpose), or <strong>network unlock</strong>: decrypt only when the trusted network is reachable.</p>
    <div class="table-wrap"><table class="table"><tbody>
      <tr><td><strong>Tang</strong></td><td>Server providing key escrow via the McCallum-Relyea exchange</td></tr>
      <tr><td><strong>Clevis</strong></td><td>Client framework that plugs into LUKS for automatic unlock</td></tr>
    </tbody></table></div>
    <ol>
      <li>Setup: the client generates (esk, epk).</li><li>Tang advertises spk.</li><li>K = ECDH(esk, spk) encrypts the LUKS passphrase.</li><li>Store epk in a LUKS2 token; forget esk and K.</li>
      <li>Unlock: send epk <strong>blinded</strong> with a fresh random value.</li><li>Tang does ECDH with ssk and returns the result.</li><li>The client removes the blinding → K → passphrase → unlock.</li>
    </ol>
    <p><strong>Tang never sees K.</strong> It is stateless (stores only its key pair), unauthenticated (security comes from network proximity), and highly available via the <code>sss</code> pin (M-of-N). Pins: <code>tang</code>, <code>tpm2</code>, <code>sss</code>.</p>
    <div class="two-col">
      <div class="note note--green"><span class="note-t">Protects against</span><p>Physical theft of servers/disks; cold boot on stolen hardware; one compromised Tang (with sss).</p></div>
      <div class="note note--red"><span class="note-t">Does not protect against</span><p>An attacker with physical and network access to Tang; an attacker already on the network; Tang’s private key compromised.</p></div>
    </div>`,
};

const practice = {
  key: 'practice', title: 'cryptsetup', sub: 'commands and best practice',
  html: `
    ${code(`sudo cryptsetup luksFormat --type luks2 /dev/sdX1          <span class="cm"># Argon2id by default</span>
sudo cryptsetup open /dev/sdX1 my_encrypted_vol
sudo mkfs.ext4 /dev/mapper/my_encrypted_vol
sudo mount /dev/mapper/my_encrypted_vol /mnt/secure
sudo umount /mnt/secure && sudo cryptsetup close my_encrypted_vol`, '', 'Create and use')}
    ${code(`sudo cryptsetup luksDump /dev/sdX1             <span class="cm"># header: slots, KDF params</span>
sudo cryptsetup luksAddKey /dev/sdX1           <span class="cm"># next free slot (or a key file)</span>
sudo cryptsetup luksKillSlot /dev/sdX1 3       <span class="cm"># remove by slot number</span>
sudo cryptsetup luksChangeKey /dev/sdX1
sudo cryptsetup luksHeaderBackup /dev/sdX1 --header-backup-file /secure/backup/luks-header.bak
sudo cryptsetup luksHeaderRestore /dev/sdX1 --header-backup-file /secure/backup/luks-header.bak`, '', 'Manage key slots')}
    ${code(`sudo clevis luks bind -d /dev/sda2 tang '{"url":"http://tang.example.com"}'
sudo clevis luks bind -d /dev/sda2 sss '{"t":2,"pins":{"tang":{…},"tpm2":{}}}'   <span class="cm"># needs both</span>`, '', 'NBDE')}
    <h3>Best practices</h3>
    <div class="table-wrap"><table class="table"><tbody>
      <tr><td>Format</td><td>LUKS2</td></tr>
      <tr><td>KDF</td><td>Argon2id, not PBKDF2; memory ≥ 256 MB</td></tr>
      <tr><td>Cipher</td><td><code>aes-xts-plain64</code>, 256-bit key = <code>--key-size 512</code> (XTS splits the key)</td></tr>
      <tr><td>Passphrase</td><td>20+ characters or multi-word diceware</td></tr>
      <tr><td>Creation</td><td>Plugged in, at full CPU speed</td></tr>
      <tr><td>Header backup</td><td>Always, to a secure off-device location</td></tr>
      <tr><td>Key rotation</td><td>Add a new passphrase, then kill the old slot</td></tr>
      <tr><td>Servers</td><td>Tang/Clevis with the sss pin</td></tr>
      <tr><td>Evil maid</td><td>Combine FDE with Secure Boot and TPM</td></tr>
    </tbody></table></div>`,
};

const deep = {
  mistakes: [
      ['“Changing my passphrase re-encrypts the disk”', 'Only the master key’s wrapping in one slot changes.'],
      ['“The header is secret”', 'It is plaintext: salts, iterations, the wrapped MK and the digest are all readable.'],
      ['“A good KDF saves a weak passphrase”', 'It only slows each guess. “summer2026” is still near the top of every list.'],
      ['Two KDFs, same job?', 'KDF #1 derives the key that unwraps the MK; KDF #2 (PBKDF2) checks the candidate MK against the stored digest.'],
      ['“Deleting a slot is enough”', 'The key material must be overwritten; the AF-splitter makes partial overwrites enough.'],
      ['“FDE protects a running laptop”', 'Once unlocked, data is readable. FDE protects data at rest (stolen, powered off).'],
      ['“I removed the old passphrase, so it is useless now”', 'An old <b>header backup</b> still contains the old slot, and the old passphrase opens it. Protect the backup. But do keep one: a damaged header means the data is lost, even with the right passphrase.'],
      ['“A token replaces the key slot”', 'A token only says where to get a passphrase (TPM, FIDO2, Tang). The key slot still does the unlocking.'],
      ['“Tang knows my key”', 'Tang only performs ECDH on a blinded value; K is derived on the client.'],
  ],
questions: [
      { q: 'Why can you change a LUKS password in seconds, even on a 4 TB disk?', a: 'Only the small encrypted copy of the master key in your slot changes. The data stays as it is.', ref: 'lecture notes' },
      { q: 'The salt is stored in plain view. Why is that not a problem?', a: 'Its job is to make every slot different, so prepared tables do not work. It does this even when the attacker knows it.', ref: 'lecture notes' },
      { q: 'You enter a wrong passphrase. How does LUKS know it is wrong?', a: 'Decrypting with a wrong key gives garbage, not an error. LUKS computes the digest of the candidate master key and sees that it does not match the stored one.', ref: 'lecture notes' },
      { q: 'You converted a LUKS1 disk to LUKS2. Is it now protected by Argon2id?', a: 'Not yet. The old slots still use PBKDF2. Add a new passphrase (it will use Argon2id), test it, then remove the old slot.', ref: 'lecture notes' },
  ],
  beyond: `<h4>LUKS2 JSON, abridged <span class="qa-ref">slide 25</span></h4>${code(`"keyslots": { "0": {
    "type": "luks2", "key_size": 32,
    "kdf": { "type": "argon2id", "time": 4, "memory": 235980, "cpus": 2, "salt": "z6vz4xK7cjan92r…" },
    "af":  { "type": "luks1", "stripes": 4000, "hash": "sha256" },
    "area": { "type": "raw", "encryption": "aes-xts-plain64", "offset": "32768", "size": "131072" } } },
"segments": { "0": { "type": "crypt", "offset": "4194304", "encryption": "aes-xts-plain64", "sector_size": 512 } },
"digests":  { "0": { "type": "pbkdf2", "keyslots": ["0"], "hash": "sha256", "iterations": 110890, … } }`)}`,
};

export async function render(body, topic) {
  buildSheet(body, topic, {
    journey,
    tryIt,
    after: [hardIdeas],
    exam: [fde, hierarchy, kdf, format, hidden, practice],
    deep,
    memory: 'One master key locks the disk; each passphrase only wraps it. The header is public, so a slow KDF and a strong passphrase do the guarding.',
  });
}
