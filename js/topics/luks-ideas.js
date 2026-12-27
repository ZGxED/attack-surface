// "See the hard ideas" on the LUKS sheet: five small demos for the parts of Lecture 12 that are difficult to picture.
import { $, $$, esc } from '../lib/util.js';
import { KDFS, PASSES, GPU, race, howLong, split, merge, rewrites, blind } from '../lib/luksmath.js';

const choice = (attr, label, items, now) => `<div class="li-choice"><span>${label}</span><div class="mode-switch" role="group" aria-label="${label}">${items.map(([v, t]) => `<button type="button" data-li="${attr}" data-v="${v}" aria-pressed="${v === now}">${t}</button>`).join('')}</div></div>`;
const onChoice = (el, attr, fn) => $$(`[data-li="${attr}"]`, el).forEach((b) => b.addEventListener('click', () => {
  $$(`[data-li="${attr}"]`, el).forEach((o) => o.setAttribute('aria-pressed', String(o === b)));
  fn(b.dataset.v);
}));
const verdict = (k, t, d) => `<div class="verdict verdict--${k}">${t}<small>${d}</small></div>`;
const hex = (a) => a.slice(0, 6).map((b) => b.toString(16).padStart(2, '0')).join(' ') + ' …';
const rnd = (n) => [...crypto.getRandomValues(new Uint8Array(n))];

// ----------------------------------------------------------------- 1. one key or two
const N = 60;
const twoKeys = {
  name: 'Why two keys?',
  html: `
    <p>The same change on two disks. With <b>one key</b>, the password is the disk key. With <b>two keys</b> (LUKS), a random master key locks the disk, and the password only locks a small copy of that key.</p>
    <div class="mc-bar mw-btns li-acts k-c"><button type="button" data-do="change">Change a password</button><button type="button" data-do="add">Add a user</button><button type="button" data-do="remove">Remove a user</button></div>
    <div class="mc-duo">
      <section class="mc-panel k-tagbad"><h3>One key</h3><div class="li-slots"><span>No slots</span></div><div class="li-disk" data-disk="one">${'<i></i>'.repeat(N)}</div><p class="mc-say" data-out="one">All ${N} squares are locked with the password.</p></section>
      <section class="mc-panel k-tag"><h3>Two keys (LUKS)</h3><div class="li-slots" data-slots></div><div class="li-disk" data-disk="two">${'<i></i>'.repeat(N)}</div><p class="mc-say" data-out="two">All ${N} squares are locked with the master key (MK).</p></section>
    </div>`,
  mount(el) {
    let users = 1;
    const slots = (hot = -1) => { $('[data-slots]', el).innerHTML = [0, 1, 2].map((i) => `<span class="${i < users ? 'is-on' : ''} ${i === hot ? 'is-hot' : ''}">Slot ${i}: ${i < users ? 'MK copy' : 'empty'}</span>`).join(''); };
    slots();
    $$('[data-do]', el).forEach((b) => b.addEventListener('click', () => {
      const act = b.dataset.do;
      if (act === 'add' && users === 3) { $('[data-out="two"]', el).innerHTML = 'All three slots in this small demo are used. LUKS1 has 8, LUKS2 up to 32.'; return; }
      if (act === 'remove' && users === 1) { $('[data-out="two"]', el).innerHTML = 'Only one user is left. Killing the last slot would lock everyone out. Add a user first.'; return; }
      let hot = 0;
      if (act === 'add') hot = users++;
      if (act === 'remove') hot = --users;
      slots(hot);
      const one = rewrites('one', N);
      const d = $('[data-disk="one"]', el);
      d.innerHTML = Array.from({ length: one.data }, (_, i) => `<i class="is-redo" style="--d:${i * 45}ms"></i>`).join('');
      $('[data-out="one"]', el).innerHTML = act === 'add' ? 'There is only one password, so the new user must <b>share it</b>. To give them their own, you would have to lock the whole disk again.' : `The key changed, so <b>all ${one.data} squares</b> must be decrypted and locked again. On a real disk: terabytes.`;
      $('[data-out="two"]', el).innerHTML = { change: 'One slot rewritten. <b>0 squares</b> touched. The MK stayed the same.', add: 'One new slot with another copy of the <b>same</b> MK. <b>0 squares</b> touched.', remove: 'One slot overwritten. <b>0 squares</b> touched. The other users notice nothing.' }[act];
    }));
  },
};

// ----------------------------------------------------------------- 2. guessing race
const guessing = {
  name: 'Why does memory stop a GPU?',
  html: `
    <p>A thief has the disk and guesses on a graphics card with ${GPU.cores.toLocaleString('en')} cores and 24 GB of memory. Each square is 50 cores. Try to make the thief wait.</p>
    ${choice('kdf', 'Key slot uses', Object.entries(KDFS).map(([k, v]) => [k, v.name]), 'pbkdf2')}
    ${choice('pass', 'Passphrase', Object.entries(PASSES).map(([k, v]) => [k, v.name]), 'random8')}
    <div class="li-gpu" data-gpu role="img" aria-label="Graphics card cores that can work"></div>
    <p data-gpusay></p>
    <div data-race aria-live="polite"></div>
    <p class="mono-small">Simplified: every core needs 1 second per guess, as in the lecture’s table. Real cards differ, the pattern does not.</p>`,
  mount(el) {
    let kdf = 'pbkdf2', pass = 'random8';
    const draw = () => {
      const r = race(kdf, pass), k = KDFS[kdf], p = PASSES[pass];
      const on = Math.max(1, Math.round(r.parallel / 50));
      $('[data-gpu]', el).innerHTML = Array.from({ length: GPU.cores / 50 }, (_, i) => `<i class="${i < on ? 'is-on' : ''}" style="--d:${(i % 10) * 90}ms"></i>`).join('');
      $('[data-gpusay]', el).innerHTML = k.memoryMB
        ? `Every guess needs 256 MB. 24 GB ÷ 256 MB = <b>${r.parallel} guesses at once</b>. The other cores have no memory to work with.`
        : `Every guess needs almost no memory, so <b>all ${r.parallel.toLocaleString('en')} cores</b> work at once.${kdf === 'battery' ? ' And each guess is about 3 times cheaper, because the slow CPU got a low iteration count that stays forever.' : ''}`;
      const bad = r.seconds < 86400 * 365;
      $('[data-race]', el).innerHTML = verdict(bad ? 'bad' : 'fix', `Found after about ${howLong(r.seconds)}`,
        `${Math.round(r.perSecond).toLocaleString('en')} guesses per second. “${esc(p.name)}”: ${p.why}.${pass === 'common' ? ' <b>No KDF can save a password that is on the list.</b>' : pass === 'words5' ? ' A strong passphrase wins with any KDF. Use both.' : ''}`);
    };
    onChoice(el, 'kdf', (v) => { kdf = v; draw(); });
    onChoice(el, 'pass', (v) => { pass = v; draw(); });
    draw();
  },
};

// ----------------------------------------------------------------- 3. anti-forensic splitter
const splitter = {
  name: 'Why cut the key into 4,000 pieces?',
  html: `
    <p>You remove a user, so LUKS overwrites their slot. But disks are bad at forgetting: an SSD may write somewhere else and <b>keep the old copy</b>. Here it keeps 99% of the old data. Can a thief still get the key?</p>
    ${choice('af', 'The key is stored', [['no', 'In one place (32 bytes)'], ['yes', 'Split into 4,000 pieces']], 'no')}
    <div class="mc-bar"><button class="btn btn--primary btn--small" type="button" data-wipe>Overwrite the slot</button> <button class="btn btn--small" type="button" data-again>Start again</button></div>
    <div class="li-pieces" data-pieces role="img" aria-label="Pieces of the stored key"></div>
    <p class="mono-small" data-legend></p>
    <pre class="code"><code data-keys></code></pre>
    <div data-af aria-live="polite"></div>
    <p class="mono-small">The pieces are real random bytes, joined with XOR. Real LUKS also runs a hash along the chain.</p>`,
  mount(el) {
    let af = 'no', key, pieces, lost;
    const draw = (found) => {
      const many = af === 'yes';
      $('[data-pieces]', el).innerHTML = Array.from({ length: many ? 100 : 1 }, (_, i) => `<i class="${lost.has(i) ? 'is-lost' : ''}"></i>`).join('');
      $('[data-legend]', el).textContent = many ? 'Each square is 40 pieces. 40 × 100 = 4,000 pieces = 128,000 bytes.' : 'One square: the whole key, 32 bytes.';
      $('[data-keys]', el).textContent = `Real key         ${hex(key)}\nThief rebuilds   ${found ? hex(found) : '(slot not deleted yet)'}`;
    };
    const reset = () => { key = rnd(32); pieces = af === 'yes' ? split(key, 4000, rnd) : [key]; lost = new Set(); $('[data-af]', el).innerHTML = ''; $('[data-wipe]', el).disabled = false; draw(); };
    $('[data-wipe]', el).addEventListener('click', () => {
      $('[data-wipe]', el).disabled = true;
      if (af === 'no') {
        draw(pieces[0]);
        $('[data-af]', el).innerHTML = verdict('bad', 'The thief finds the old copy: same key.', 'The slot looks deleted, but the 32 bytes were in the 99% that the disk kept. A small key is easy to miss.');
        return;
      }
      const sq = Math.floor(Math.random() * 100);
      for (let i = 0; i < 40; i++) pieces[sq * 40 + i] = rnd(32); // these 40 pieces, 1%, are really gone
      lost.add(sq);
      draw(merge(pieces));
      $('[data-af]', el).innerHTML = verdict('fix', '3,960 of 4,000 pieces survived, and the key is still gone.', 'All pieces are needed. Like a puzzle that shows nothing until it is complete: losing <b>one</b> piece is enough.');
    });
    $('[data-again]', el).addEventListener('click', reset);
    onChoice(el, 'af', (v) => { af = v; reset(); });
    reset();
  },
};

// ----------------------------------------------------------------- 4. hidden volume
const PARTS = [['outer-h', 'Outer header', 9], ['hidden-h', 'Header 2', 9], ['decoy', 'Decoy files', 28], ['free', '“Free space”', 18], ['secret', 'Secret files', 28], ['backup', 'Backup headers', 8]];
const hiddenVol = {
  name: 'How do you hide a whole disk?',
  html: `
    <p>This is a <b>VeraCrypt</b> disk (LUKS cannot do this). Someone forces the owner to give a passphrase. Try both, then look at it as the investigator.</p>
    ${choice('hv', 'Do this', [['none', 'No passphrase'], ['a', 'Give passphrase A'], ['b', 'Give passphrase B'], ['write', 'Open A and copy a big file']], 'none')}
    <div class="li-vol" data-vol></div>
    <div data-hv aria-live="polite"></div>`,
  mount(el) {
    const state = {
      none: [{}, false, 'ok', 'Everything looks like random bytes.', 'Unlike LUKS, there is no readable header saying “I am encrypted”.'],
      a: [{ 'outer-h': 'open', decoy: 'open', free: 'open-free' }, true, 'ok', 'The outer volume opens: only harmless decoy files.', 'The rest looks like <b>free space full of random bytes</b>. Header 2 also holds random bytes when there is no hidden volume, so nobody can prove there is one.'],
      b: [{ 'hidden-h': 'open', secret: 'open' }, false, 'ok', 'The hidden volume opens: the real files.', 'VeraCrypt tried the passphrase on both headers, and the second one worked. The outer volume is not mounted.'],
      write: [{ 'outer-h': 'open', decoy: 'open', free: 'over' }, true, 'bad', 'The secret files are destroyed.', 'The computer thought that space was free and wrote over it. VeraCrypt can prevent this only if you give <b>both</b> passphrases. Other weak points: recent-file lists and timestamps.'],
    };
    const draw = (v) => {
      const [look, joined, k, t, d] = state[v]; // joined: seen from outside, the hidden volume is just part of the free space
      $('[data-vol]', el).innerHTML = PARTS.filter(([id]) => !(joined && id === 'secret')).map(([id, name, w]) => {
        if (joined && id === 'free') w += 28;
        const s = look[id] || 'noise';
        const label = { noise: 'random', open: name, 'open-free': 'free space', over: 'big file' }[s];
        return `<div class="li-part is-${s}" style="--w:${w}"><b>${label}</b></div>`;
      }).join('');
      $('[data-hv]', el).innerHTML = verdict(k, t, d);
    };
    onChoice(el, 'hv', draw);
    draw('none');
  },
};

// ----------------------------------------------------------------- 5. NBDE
const SECRET = 13, HINT = 7;
const tang = {
  name: 'How can a server unlock itself?',
  html: `
    <p>500 servers restart at 3 AM and nobody is there to type. <b>Clevis</b> runs on each server and asks <b>Tang</b>, a small machine on the trusted network, for help. Restart the server a few times and compare what travels.</p>
    <div class="mc-bar mw-btns li-acts k-c"><button type="button" data-boot="in">Restart in the data centre</button><button type="button" data-boot="out">Restart after it was stolen</button></div>
    <div class="li-nbde">
      <section class="mc-panel k-p"><h3>Clevis</h3><p>On the encrypted server</p><p>Saved: the hint <b>${HINT}</b></p><p data-c>Forgot: the key K</p></section>
      <div class="li-wire" data-wire aria-live="polite"><p>Nothing sent yet.</p></div>
      <section class="mc-panel k-aes"><h3>Tang</h3><p>On the trusted network</p><p>Its secret: <b>${SECRET}</b></p><p data-t>Stores nothing about the servers</p></section>
    </div>
    <div data-nb aria-live="polite"></div>
    <p class="mono-small">Small numbers show the idea only. Here someone listening could divide and find ${SECRET}. The real exchange uses elliptic curves, where that is not possible.</p>`,
  mount(el) {
    $$('[data-boot]', el).forEach((b) => b.addEventListener('click', () => {
      const noise = 10 + Math.floor(Math.random() * 90), r = blind(HINT, noise, SECRET);
      const row = (cls, t, d) => `<p class="${cls}" style="--d:${d}ms">${t}</p>`;
      if (b.dataset.boot === 'out') {
        $('[data-wire]', el).innerHTML = row('to', `Sends ${HINT} + noise ${noise} = <b>${r.sent}</b>`, 100) + row('lost', 'No answer: Tang cannot be reached', 1100);
        $('[data-c]', el).textContent = 'Key K: missing';
        $('[data-t]', el).textContent = 'Never hears the question';
        $('[data-nb]', el).innerHTML = verdict('fix', 'The stolen disk stays locked.', 'The hint alone is useless. NBDE does <b>not</b> help if the thief can also reach Tang, stole Tang’s secret, or takes a server that is still running.');
        return;
      }
      $('[data-wire]', el).innerHTML = row('to', `Sends ${HINT} + noise ${noise} = <b>${r.sent}</b>`, 100) + row('back', `Answers ${r.sent} × ${SECRET} = <b>${r.answer}</b>`, 1100);
      $('[data-c]', el).innerHTML = `Removes the noise: ${r.answer} − ${noise} × ${SECRET} = <b>${r.key}</b> = K`;
      $('[data-t]', el).innerHTML = `Saw only ${r.sent}, never ${HINT} or ${r.key}`;
      $('[data-nb]', el).innerHTML = verdict('ok', `K = ${r.key}. The disk opens with nobody typing.`, 'K unlocks the saved LUKS passphrase. Restart again: the numbers on the network change, K does not. Removing the noise uses Tang’s <b>public</b> value in the real exchange, so Clevis never learns the secret.');
    }));
  },
};

const IDEAS = [twoKeys, guessing, splitter, hiddenVol, tang];
export const hardIdeas = {
  id: 'ideas', title: 'See the hard ideas', aside: 'Five questions the lecture answers. Pick one and break something',
  html: `<div class="mw-btns li-tabs k-c" role="group" aria-label="Question">${IDEAS.map((d, i) => `<button type="button" data-idea="${i}" aria-pressed="false">${d.name}</button>`).join('')}</div><div class="stage" data-ideabox></div>`,
  mount(root) {
    const pick = (i) => {
      $$('[data-idea]', root).forEach((b) => b.setAttribute('aria-pressed', String(Number(b.dataset.idea) === i)));
      const box = $('[data-ideabox]', root);
      box.innerHTML = '<div></div>'; // a fresh element, so old listeners go away
      box.firstElementChild.innerHTML = IDEAS[i].html;
      IDEAS[i].mount(box.firstElementChild);
    };
    $$('[data-idea]', root).forEach((b) => b.addEventListener('click', () => pick(Number(b.dataset.idea))));
    pick(0);
  },
};
