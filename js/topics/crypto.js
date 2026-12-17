// Sheet: Cryptographic failures: password storage and transport (Lecture 9).
import { buildSheet, note, code, mistakes } from '../lib/sheet.js';
import { $, $$, esc } from '../lib/util.js';

const d = (t) => `<span class="u-data">${esc(t)}</span>`;
const c = (t) => `<span class="u-code">${esc(t)}</span>`;
const ALI = { kind: 'student', name: 'Ali' };
const ATK = { kind: 'attacker', name: 'Attacker' };

// ------------------------------------------------------------- follow the request (everyone)
const journey = {
  nodes: [
    { id: 'client', kind: 'student', name: 'Browser', sub: 'the login page', zone: 'client' },
    { id: 'app', kind: 'server', name: 'Web app', sub: 'TLS ends at its proxy', zone: 'server' },
    { id: 'db', kind: 'database', name: 'Database', sub: 'stored verifiers', zone: 'internal' },
  ],
  wires: { 'client-app': 'HTTPS', 'app-db': 'separate hop' },
  flows: [
    {
      id: 'normal', label: 'Normal', tone: 'good', cast: { client: ALI },
      intro: 'Ali logs in. The password travels inside HTTPS, and the database stores only a <b>salted, slow verifier</b>, never the password itself.',
      steps: [
        { at: 'client', kind: 'req', title: 'Ali types the password', say: 'Logging in over <code>https://</code>. The padlock checks the server’s certificate.',
          inside: { label: 'Typed', code: `username: ${d('ali')}\npassword: ${d('welcome')}` } },
        { from: 'client', to: 'app', kind: 'req', title: 'Inside HTTPS, the password is unreadable', by: 'client', say: 'Anyone on the Wi-Fi sees only scrambled bytes.',
          inside: { label: 'What the network sees', code: '17 03 03 00 4a 9c e1 2f 7a … (encrypted)' } },
        { at: 'app', kind: 'req', title: 'TLS ends here', mood: 'calm', say: 'At my proxy the connection is decrypted, so I can read the password again.',
          text: 'HTTPS protects the browser’s connection <b>up to where TLS ends</b>. The proxy → app hop and the database need their own protection and evidence.' },
        { from: 'db', to: 'app', kind: 'res', title: 'The stored verifier comes back', by: 'db', mood: 'calm', say: 'Here’s Ali’s verifier. I don’t know the password.',
          inside: { label: 'Stored for ali', code: '$argon2id$v=19$m=19456,t=2,p=1$<span class="u-data">c2FsdC1hbGk</span>$Jt0…' } },
        { at: 'app', kind: 'res', title: 'password_verify()', mood: 'calm', tone: 'good', say: 'I hash the submitted password with the stored salt and cost, and compare. It matches.',
          inside: { label: 'The check', code: '$accepted = password_verify($submitted, $stored);   // true' } },
        { from: 'app', to: 'client', kind: 'res', title: 'Ali is logged in', by: 'client', tone: 'good', say: 'I’m in.',
          verdict: { tone: 'good', text: 'Normal: protected in transit (to TLS termination) and at rest (a verifier, not the password).' } },
      ],
    },
    {
      id: 'http', label: 'Attack: HTTP login', tone: 'bad', cast: { client: ALI },
      intro: 'The login page is served over plain <code>http://</code>. Someone else on the café Wi-Fi is watching.',
      steps: [
        { at: 'client', kind: 'req', title: 'An HTTP login page', mood: 'happy', say: 'Page loaded from <code>http://</code>. Looks normal to me.',
          text: 'An HTTP page can be <b>altered in transit</b> before Ali even submits it, so an HTTPS form action doesn’t protect the page’s delivery.' },
        { from: 'client', to: 'app', kind: 'atk', title: 'The password crosses the network in the clear', by: 'client', mood: 'happy', say: 'Submitting…',
          inside: { label: 'What the network sees', code: `POST /login HTTP/1.1\n\nusername=ali&amp;password=${c('welcome')}` } },
        { at: 'app', kind: 'res', title: 'A redirect to HTTPS comes too late', mood: 'calm', say: '301 → https://… now everything’s safe!',
          text: 'The credentials were already sent. A later HTTPS redirect <b>cannot take back</b> that request.' },
        { from: 'app', to: 'client', kind: 'atk', title: 'The password was exposed', by: 'client', mood: 'shocked', tone: 'bad', say: 'Wait, my password was readable on the Wi-Fi?',
          verdict: { tone: 'bad', text: 'Transport failure: the password-bearing request went over HTTP.' } },
      ],
    },
    {
      id: 'stolen', label: 'Attack: stolen database', tone: 'bad', cast: { client: ATK },
      intro: 'Now the attacker has a <b>copy</b> of the users table, and this app stored plain SHA-256 digests.',
      steps: [
        { at: 'db', kind: 'atk', title: 'A copy of the table', by: 'client', mood: 'sly', say: 'I have the whole users table. No login needed.',
          inside: { label: 'Copied rows (fast, unsalted SHA-256)', code: ' ali   | 280d44ab…  \n sara  | 280d44ab…   ← same password, same digest!\n mona  | b7c2a4b5…' } },
        { at: 'client', kind: 'atk', title: 'Guessing offline', mood: 'sly', say: 'Hash each candidate on my own computer and compare.',
          text: 'No login request occurs, so <b>online rate limits and lockouts don’t apply</b>. SHA-256 is fast: billions of guesses per second on a GPU.',
          inside: { label: 'Candidates', code: `sha256("classroom123") ≠\nsha256("winter")       ≠\nsha256(${c('"welcome"')})      = 280d44ab… ✓` } },
        { at: 'client', kind: 'atk', title: 'Two accounts cracked at once', mood: 'happy', tone: 'bad', say: 'ali and sara both use <code>welcome</code>. One guess, two accounts.',
          verdict: { tone: 'bad', text: 'Storage failure: a fast, unsalted digest. Identical passwords are visible and precomputed work is shared.' } },
      ],
    },
    {
      id: 'fixed', label: 'With the fix', tone: 'fix', cast: { client: ATK },
      intro: 'HTTPS for the page <em>and</em> the form, HSTS, Secure cookies, and Argon2id verifiers. The attacker steals the table again.',
      steps: [
        { at: 'db', kind: 'atk', title: 'The table now holds salted verifiers', by: 'client', mood: 'sly', say: 'Same passwords… but every row looks different.',
          inside: { label: 'Copied rows (Argon2id, own salt each)', code: ' ali   | $argon2id$…$<span class="u-data">c2FsdC1hbGk</span>$Jt0…\n sara  | $argon2id$…$<span class="u-data">c2FsdC1zYXJh</span>$9qX…\n mona  | $argon2id$…$<span class="u-data">c2FsdC1tb25h</span>$Fe2…' } },
        { at: 'client', kind: 'atk', title: 'Every guess is expensive', mood: 'worried', say: '19 MiB of memory and 2 passes <em>per guess, per account</em>. And no shared work.',
          text: 'Salt: same password → different verifiers, no precomputed tables. Cost: each guess needs more memory and time.' },
        { at: 'client', kind: 'atk', title: 'But weak passwords still fall', mood: 'happy', tone: 'bad', say: '…still, <code>welcome</code> was on my tiny list. Found it.',
          text: 'Positive result on purpose: hashing <b>does not make a known weak password safe</b>. It slows guessing; a strong password like mona’s is out of reach.',
          verdict: { tone: 'good', text: 'Much better: strong passwords survive a stolen table, and logins travel only over HTTPS.' } },
      ],
    },
  ],
  takeaway: { title: 'How to stop it', text: 'Store a <b>salted, slow verifier</b> (<code>password_hash</code> with Argon2id), check it with <code>password_verify</code>, and send the login page <em>and</em> form over HTTPS with HSTS and Secure cookies. Then remember: a weak password is still guessable.' },
};

// ------------------------------------------------------------- try it: offline guessing
const USERS = [['ali', 'welcome'], ['sara', 'welcome'], ['mona', 'Tq7!vR2#pLm9']];
const LIST = ['welcome', 'classroom123', 'winter'];
const SALTS = { ali: 'c2FsdC1hbGk', sara: 'c2FsdC1zYXJh', mona: 'c2FsdC1tb25h' };
async function sha256(s) {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
}
const METHODS = {
  plain: { name: 'Plaintext', store: async (u, p) => p, note: 'The password itself. Anyone who sees the table knows every password.' },
  b64: { name: 'Base64', store: async (u, p) => btoa(p), note: 'Encoding only changes the format. Anyone can decode it, no key needed.' },
  sha: { name: 'SHA-256', store: async (u, p) => sha256(p), note: 'A fast general-purpose hash. Same password → same digest, and attackers try billions per second.' },
  argon: { name: 'Argon2id', store: async (u, p) => `$argon2id$v=19$m=19456,t=2,p=1$${SALTS[u]}$${(await sha256(SALTS[u] + p)).slice(0, 22)}`, note: 'A salted, slow verifier (illustrative string: real Argon2id is computed by PHP). Every row differs; every guess costs 19 MiB and 2 passes.' },
};

const tryIt = {
  intro: 'A made-up users table. Pick how passwords are stored, then guess offline',
  html: `
  <div class="guided">
    <ol class="g-steps">
      <li data-step="1"><span class="n">1</span><div><p>Look at <strong>Plaintext</strong> and <strong>Base64</strong>.</p><p>Both are readable without any guessing: Base64 is not protection.</p></div></li>
      <li data-step="2"><span class="n">2</span><div><p>Choose <strong>SHA-256</strong> and press <strong>Guess offline</strong>.</p><p>ali and sara have the same digest, and the tiny list cracks both at once.</p></div></li>
      <li data-step="3"><span class="n">3</span><div><p>Choose <strong>Argon2id</strong> and guess again.</p><p>Every row differs and each guess is costly. But <code>welcome</code> is still found: weak stays weak.</p></div></li>
    </ol>
    <div class="stage">
      <div class="mode-switch" role="group" aria-label="Storage">
        ${Object.entries(METHODS).map(([k, m], i) => `<button type="button" data-m="${k}" aria-pressed="${i === 0}">${m.name}</button>`).join('')}
      </div>
      <p class="mode-note" data-mnote></p>
      <div class="code-label">Stored in the users table</div>
      <div class="query-view" data-table style="margin-top:.4rem"></div>
      <div style="margin:1rem 0 .4rem"><button class="btn btn--red btn--small" type="button" data-guess>Guess offline with: ${LIST.join(', ')}</button></div>
      <div class="query-view logs" data-out hidden></div>
      <div data-say aria-live="polite"></div>
    </div>
  </div>`,
  mount(el) {
    const steps = $$('[data-step]', el);
    const done = new Set();
    const seen = new Set();
    let m = 'plain';
    const mark = () => {
      const now = [1, 2, 3].find((n) => !done.has(n));
      steps.forEach((li) => {
        const n = Number(li.dataset.step);
        li.classList.toggle('is-done', done.has(n)); li.classList.toggle('is-now', n === now);
        $('.n', li).textContent = done.has(n) ? '✓' : n;
      });
    };
    const paint = async () => {
      $$('[data-m]', el).forEach((b) => b.setAttribute('aria-pressed', b.dataset.m === m));
      $('[data-mnote]', el).textContent = METHODS[m].note;
      const rows = await Promise.all(USERS.map(async ([u, p]) => [u, await METHODS[m].store(u, p)]));
      const counts = {};
      rows.forEach(([, v]) => { counts[v] = (counts[v] || 0) + 1; });
      $('[data-table]', el).innerHTML = rows.map(([u, v]) => ` ${u.padEnd(5)} | ${counts[v] > 1 ? c(v) : esc(v)}`).join('\n')
        + (Object.values(counts).some((n) => n > 1) ? '\n\n<span class="cm">red: identical stored values, so identical passwords</span>' : '');
      $('[data-out]', el).hidden = true;
      $('[data-say]', el).innerHTML = '';
      seen.add(m);
      if (seen.has('plain') && seen.has('b64')) done.add(1);
      mark();
    };
    const guess = async () => {
      const out = [];
      const found = [];
      if (m === 'plain' || m === 'b64') {
        USERS.forEach(([u, p]) => found.push(u));
        out.push(m === 'plain' ? 'No guessing needed: the table holds the passwords.' : 'No guessing needed: atob() decodes every row.');
        USERS.forEach(([u, p]) => out.push(`${u.padEnd(5)} → ${p}`));
      } else {
        let work = 0;
        for (const [u, p] of USERS) {
          const stored = await METHODS[m].store(u, p);
          let hit = null;
          for (const cand of LIST) {
            work += 1;
            if ((await METHODS[m].store(u, cand)) === stored) { hit = cand; break; }
          }
          out.push(`${u.padEnd(5)} → ${hit ? `FOUND "${hit}"` : 'not in the list'}`);
          if (hit) found.push(u);
        }
        out.push('');
        out.push(m === 'sha'
          ? `${work} fast hashes. Unsalted: one digest of "welcome" matches ali AND sara.`
          : `${work} Argon2id computations, each ≈19 MiB and 2 passes, separately per account (own salt).`);
      }
      $('[data-out]', el).hidden = false;
      $('[data-out]', el).textContent = out.join('\n');
      let say;
      if (m === 'sha') { say = { k: 'bad', t: `Cracked ${found.length} of 3 instantly.`, d: 'No login happened, so lockouts never fired. Same digest = same password, so one guess opened two accounts.' }; done.add(2); }
      else if (m === 'argon') { say = { k: 'fix', t: `Still found ${found.length} weak passwords. The strong one survived.`, d: 'Salt removed the shared work and cost made each guess expensive, but <code>welcome</code> was on the list. Hashing slows guessing; it can’t fix a weak password.' }; done.add(3); }
      else say = { k: 'bad', t: 'All 3 passwords readable.', d: m === 'plain' ? 'Nothing to crack.' : 'Base64 is encoding, not encryption or hashing.' };
      $('[data-say]', el).innerHTML = `<div class="verdict verdict--${say.k}">${esc(say.t)}<small>${say.d}</small></div>`;
      mark();
    };
    $$('[data-m]', el).forEach((b) => b.addEventListener('click', () => { m = b.dataset.m; paint(); }));
    $('[data-guess]', el).addEventListener('click', guess);
    paint();
  },
};

// ------------------------------------------------------------- for the exam
const observe = {
  key: 'observe', title: 'Observe', sub: 'stored passwords and offline guesses',
  html: `
    <p><strong>Central question:</strong> if storage or traffic is exposed, what protection does sensitive data retain?</p>
    <h3>Offline guessing</h3>
    <ol>
      <li>Copy a made-up password digest.</li>
      <li>Hash each candidate <strong>locally</strong> and compare.</li>
      <li>Recover the weak password when a candidate matches.</li>
    </ol>
    ${note('No login request occurs', '<p>Online rate limits and lockouts do not control guesses against a copied verifier. Today’s candidates: <code>welcome</code>, <code>classroom123</code>, <code>winter</code>.</p>', 'amber')}
    <h3>Student activity</h3>
    ${code(`php examples/password_lab.php
php examples/check_repair.php`)}
    <ul>
      <li>Record the effective options and both candidate-found messages; compare the two Argon2id verifiers and acceptance results.</li>
      <li>Before repair, three checks fail: <strong>V9-01, V9-02, V9-06</strong>. The three passing ones show weak code can still accept right and reject wrong passwords. That does <em>not</em> prove safe storage.</li>
      <li>Setup: PHP 8+ CLI, no database. If you see SETUP ERROR, use the prepared machine; don’t change the numbers. The exercise explicitly selects Argon2id; <code>PASSWORD_DEFAULT</code> currently selects <strong>bcrypt</strong>.</li>
    </ul>
    <h3>Form delivery and redirects</h3>
    <ol>
      <li>An HTTP login page can be altered before submission.</li>
      <li>Its HTTPS form action does not protect the page’s delivery.</li>
      <li>Credentials sent in an HTTP POST are already exposed.</li>
      <li>A later HTTPS redirect cannot take back that request.</li>
    </ol>
    <h3>Short certificate inspection</h3>
    <p>Open a public HTTPS page (no credentials). Record hostname, date, certificate coverage and validity, the browser’s trust result and protocol, and any teaching proxy (which presents its <em>own</em> certificate). Supported conclusion: an observation about the browser’s current connection only. Backend encryption, password storage and authorization remain unproven.</p>`,
};

const explain = {
  key: 'explain', title: 'Explain', sub: 'salt, cost and verification',
  html: `
    <h3>Encoding, encryption and verifiers</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Operation</th><th>Purpose</th></tr></thead>
      <tbody>
        <tr><td><strong>Base64 encoding</strong></td><td>Changes the format; anyone can decode it</td></tr>
        <tr><td><strong>Encryption</strong></td><td>Recoverable with a key, which you must create, store and replace safely</td></tr>
        <tr><td><strong>SHA-256 digest</strong></td><td>Fast general-purpose hashing; not safe alone for passwords</td></tr>
        <tr><td><strong>Password hashing</strong></td><td>Salted verifier with configurable resource cost</td></tr>
      </tbody>
    </table></div>
    <p>A database client needs the real connection password (so it’s stored retrievably). Login only <em>checks</em> a submitted password, so it stores a <strong>verifier</strong>.</p>
    <h3>Salt and resource cost</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Protection</th><th>What it changes</th><th>What it does not do</th></tr></thead>
      <tbody>
        <tr><td><strong>Salt</strong></td><td>Same password → different verifiers; no shared precomputed work</td><td>Salts aren’t secret (PHP creates them). Doesn’t stop checking a candidate against one record</td></tr>
        <tr><td><strong>Resource cost</strong></td><td>Each guess needs more memory and time</td><td>Make a known weak password safe</td></tr>
      </tbody>
    </table></div>
    <h3>Classroom Argon2id policy</h3>
    <p><code>m = 19456 KiB</code> (19 MiB per hash), <code>t = 2</code> (iterations over the memory), <code>p = 1</code> (threads). One OWASP minimum starting configuration. Measure your hardware under concurrent load before production; tiny-list timings don’t estimate attacker speed.</p>
    <h3>TLS termination and remaining hops</h3>
    <p>Browser → <strong>HTTPS</strong> → TLS termination (plaintext available here) → separate hop to the application (verification API, prepared query) → database and backups (salted verifier). HTTPS with valid certificate checks protects the browser’s connection <strong>to where TLS ends</strong>. The proxy → app hop and the database need their own evidence.</p>
    <h3>Cookie transport and HSTS</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Control</th><th>Purpose / boundary</th></tr></thead>
      <tbody>
        <tr><td>Valid certificate</td><td>Meaningful server identity validation for the connection</td></tr>
        <tr><td><code>Secure</code> cookie</td><td>Cookie only sent over secure connections</td></tr>
        <tr><td><strong>HSTS</strong></td><td>Browser upgrades to HTTPS before sending an insecure request</td></tr>
      </tbody>
    </table></div>
    <p>HSTS is learned from HTTPS: the <strong>very first visit</strong> isn’t protected. Before <code>includeSubDomains</code>, check HTTPS on every subdomain and review renewal and duration.</p>`,
};

const repair = {
  key: 'repair', title: 'Repair', sub: 'the PHP password API',
  html: `
    ${code(`$options  = ['memory_cost' =&gt; 19456, 'time_cost' =&gt; 2, 'threads' =&gt; 1];
$stored   = <span class="hl-good">password_hash</span>($password, PASSWORD_ARGON2ID, $options);
$accepted = <span class="hl-good">password_verify</span>($submitted, $stored);`, 'good', 'Create and check a verifier')}
    <ul>
      <li>Preserve the <strong>entire</strong> encoded verifier string.</li>
      <li>Freshly hashing and comparing strings fails: every hash gets a new salt.</li>
      <li><code>password_verify()</code> reads the algorithm, options and salt from the stored string.</li>
    </ul>
    <h3>Verify before policy replacement</h3>
    ${code(`if (!password_verify($password, $stored)) {
    return false;                               <span class="cm">// reject before changing state</span>
}
if (password_needs_rehash($stored, PASSWORD_ARGON2ID, $options)) {
    $stored = password_hash($password, PASSWORD_ARGON2ID, $options);
}
return true;`, 'good')}
    <p><code>needs_rehash</code> means the algorithm/options differ from the requested policy. It reports a <em>policy difference</em> only, not that the old verifier is weak or leaked. <strong>Verify first; rehash only after a correct password.</strong></p>
    <h3>Student repair (exercise/password_repair.php)</h3>
    <ol>
      <li>Create hashes with <code>PASSWORD_ARGON2ID</code> and <code>LAB_OPTIONS</code>.</li>
      <li>Verify with <code>password_verify()</code>.</li>
      <li>Reject before changing state.</li>
      <li>After acceptance, check policy and replace only when needed.</li>
      <li>Rerun the checker: six API checks should pass.</li>
    </ol>
    <p>The old-policy fixture (<code>m=19456, t=1, p=1</code>) is cheaper on purpose: test data only, never for new accounts.</p>
    <h3>Migration requires a confirmed inventory</h3>
    <p>Inspect credential fields, login/registration/reset code and retained copies. A prefix alone does not prove the format.</p>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Confirmed format or condition</th><th>Migration path</th></tr></thead>
      <tbody>
        <tr><td>Plaintext</td><td>Maintenance conversion: hash each original password, validate each account, check ordinary login, cut over, remove plaintext paths and copies</td></tr>
        <tr><td>Supported password verifier</td><td>Verify with its API; migrate policy after a successful login</td></tr>
        <tr><td>Unknown or unsupported format</td><td>Defined password-reset process</td></tr>
        <tr><td>Known disclosure</td><td>Incident handling, password replacement and session revocation</td></tr>
      </tbody>
    </table></div>
    <p>Backups and old copies still need careful treatment.</p>`,
};

const verify = {
  key: 'verify', title: 'Verify', sub: 'accept, reject and state changes',
  html: `
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Case</th><th>Stored verifier</th></tr></thead>
      <tbody>
        <tr><td>Wrong password</td><td>Unchanged; <span class="tag-bad">reject</span></td></tr>
        <tr><td>Correct password, current policy</td><td>Unchanged; <span class="tag-good">accept</span> (password step passed)</td></tr>
        <tr><td>Correct password, mismatched policy</td><td>Replace safely; retest</td></tr>
      </tbody>
    </table></div>
    <p>Scope: a CLI replacement changes a variable. Saving to a database and creating a session need more integration controls.</p>
    <h3>Verification matrix</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Cases</th><th>Evidence</th></tr></thead>
      <tbody>
        <tr><td>V9-01–02</td><td>Effective policy; independent salts and acceptance</td></tr>
        <tr><td>V9-03–05</td><td>Correct/wrong passwords; whether the verifier changes</td></tr>
        <tr><td>V9-06</td><td>Weak-secret guessing with the tiny candidate list</td></tr>
        <tr><td>V9-07</td><td>Expected saved migration and legitimate use</td></tr>
        <tr><td>V9-08–10</td><td>Expected: reject unsafe connections; normal HTTPS still works</td></tr>
      </tbody>
    </table></div>
    ${note('Transport repair evidence', '<p>The form and its action use HTTPS, no password-bearing HTTP request occurs, and normal HTTPS login still works. State what ran, what changed and what remains expected.</p>')}`,
};

const deep = {
  mistakes: [
      ['“Base64 hides the password”', 'Base64 only changes the format: anyone can decode it.'],
      ['“SHA-256 is enough for passwords”', 'It is fast and general-purpose. Passwords need a salted verifier with resource cost.'],
      ['“The salt must be secret”', 'Salts are not secret; they stop shared precomputed work.'],
      ['“Hash the submitted password and compare strings”', 'Every hash gets a new salt. Use <code>password_verify()</code> with the stored string.'],
      ['“Rehash first, then verify”', 'Verify first; rehash only after a correct password.'],
      ['“Rate limits stop offline guessing”', 'Offline guessing makes no login request at all.'],
      ['“The form action is HTTPS, so the HTTP login page is fine”', 'The page itself can be altered before submission.'],
  ],
  questions: [
      { q: 'Two verifiers differ but both accept the same password. Why?', a: 'Different random <b>salts</b>. <code>password_verify</code> reads each salt from its own string.', ref: 'RQ9-05' },
      { q: 'A wrong password triggers a rehash. What failed?', a: 'The code rehashed before (or without) a successful <code>password_verify</code>. Verify first, then rehash.', ref: 'RQ9-06' },
      { q: 'A routine rehash and a password change both store a new verifier. How do they differ?', a: 'A rehash keeps the <b>same password</b> under a new policy; a password change replaces the secret (and, under our policy, should revoke sessions).', ref: 'RQ9-09' },
      { q: 'A redirect follows an HTTP credential POST. What was protected?', a: 'Nothing for that request: the password was already sent in the clear.', ref: 'RQ9-10' },
      { q: 'Why is the repaired Argon2id fixture still guessed?', a: '<code>welcome</code> is on the candidate list. Cost slows guessing; it can’t make a weak password strong.', suggested: true },
      { q: 'Why doesn’t valid HTTPS prove safe password storage?', a: 'HTTPS covers the connection up to TLS termination only. Storage is a separate control with separate evidence.', suggested: true },
  ],
  beyond: `<p>Mapping (stated in the slides): OWASP <strong>A04:2025</strong> Cryptographic Failures (historically A02:2021).</p>`,
};

export async function render(body, topic) {
  buildSheet(body, topic, {
    journey,
    tryIt,
    exam: [observe, explain, repair, verify],
    deep,
    memory: 'Store a salted, slow verifier and verify before rehashing. HTTPS protects the trip, not the storage, and weak passwords stay weak.',
  });
}
