// The exam plan: the professor's 43-item checklist for the Week 12 Exam (Ch17 TLS), grouped by the nine
// parts. Each item is a tick box saved in this browser, and each part links to the exact
// place on the TLS sheet (#/sheet/tls~<tab>) and to the matching practice questions.
import { $, $$, esc } from './lib/util.js';
import { quizCount } from './questions.js';
import { EXAM } from './exam.js';

const KEY = 'attack-surface:plan';

function getTicks() {
  try { return new Set(JSON.parse(localStorage.getItem(KEY) || '[]')); } catch { return new Set(); }
}
function setTick(n, on) {
  const s = getTicks();
  on ? s.add(n) : s.delete(n);
  try { localStorage.setItem(KEY, JSON.stringify([...s])); } catch { /* ignore */ }
}

// tab = the exam tab on the TLS sheet this part is taught in.
const PARTS = [
  { part: 1, title: 'Web security', pages: 'pp. 534–536', tab: 'web', items: [
    [1, 'Tell a passive attack (eavesdropping) from an active one (altering messages in transit).'],
    [2, 'Name the 4 threats in Table 17.1 and each countermeasure: integrity → cryptographic checksums; confidentiality → encryption and web proxies; denial of service → hard to prevent; authentication → cryptographic techniques.'],
    [3, 'Name the 3 locations of web threats: the web server, the web browser, and the traffic between them.'],
    [4, 'Name the 3 approaches in Figure 17.1 with an example each: network (IPsec), transport (SSL/TLS), application (Kerberos, S/MIME).'],
    [5, 'State the advantage of IPsec (transparent to users and apps) and of application-level security (tailored to the application).'],
  ] },
  { part: 2, title: 'TLS architecture', pages: 'pp. 536–538', tab: 'arch', items: [
    [6, 'Say that TLS evolved from SSL and runs on top of TCP.'],
    [7, 'Name the TLS stack — Handshake, Change Cipher Spec, Alert and Heartbeat over the Record Protocol, over TCP — and that Heartbeat is in a separate RFC.'],
    [8, 'Define a session (an association made by the handshake) and a connection (one temporary link; each connection belongs to a session).'],
    [9, 'Explain why sessions are used: to avoid negotiating new parameters for every connection.'],
    [10, 'Separate the session-state parameters (id, peer certificate, compression, cipher spec, master secret, is-resumable) from the connection-state ones (randoms, write MAC secrets, write keys, IVs, sequence numbers).'],
    [11, 'State the master secret size: 48 bytes (384 bits).'],
  ] },
  { part: 3, title: 'Record Protocol', pages: 'pp. 538–540', tab: 'record', items: [
    [12, 'Name the 2 services of the Record Protocol: confidentiality and message integrity.'],
    [13, 'Put the 5 record steps in order: fragment → compress (optional) → add MAC → encrypt → add header.'],
    [14, 'State the maximum fragment size (2¹⁴ = 16,384 bytes), that compression is optional and lossless, and that the default is null.'],
    [15, 'Say TLS uses HMAC (MD5 or SHA-1 in Ch17), that the MAC covers a sequence number as well as the data, and that it is computed before encryption.'],
    [16, 'Name the record ciphers: block ciphers AES (128/256-bit) and 3DES (168-bit); stream cipher RC4-128.'],
    [17, 'Explain why padding is added (to reach a block multiple) and why its length varies (to make length-based attacks harder).'],
    [18, 'Name the 4 header fields and the 4 content types, and know that application data is opaque to TLS.'],
  ] },
  { part: 4, title: 'Change Cipher Spec & Alert', pages: 'pp. 540–541', tab: 'ccs', items: [
    [19, 'State that Change Cipher Spec is 1 byte (value 1) and copies the pending state into the current state.'],
    [20, 'State that an Alert is 2 bytes: a level (warning = 1, fatal = 2) and an alert code.'],
    [21, 'State what happens after a fatal alert: TLS closes the connection immediately.'],
    [22, 'Give examples — bad_record_mac and handshake_failure are fatal, unsupported_certificate is a warning — and explain what each means.'],
  ] },
  { part: 5, title: 'Handshake Protocol', pages: 'pp. 541–547', tab: 'handshake', items: [
    [23, 'State the purpose of the handshake (authenticate the peers, agree the algorithms and keys) and when it runs (before any application data).'],
    [24, 'Name the 3 fields of a handshake message: type (1 byte), length (3 bytes), content.'],
    [25, 'Name the 4 phases of Figure 17.6 and the messages in each.'],
    [26, 'Explain the client_hello parameters and how the server chooses each in server_hello; know the first element of a cipher suite is the key-exchange method.'],
    [27, 'Explain the role of the Random field: a nonce that helps prevent replay.'],
    [28, 'Explain the 4 key-exchange methods; know anonymous Diffie–Hellman is open to man-in-the-middle, and ephemeral DH is the most secure option.'],
    [29, 'State the purpose of each message: certificate, server_done, client_key_exchange, certificate_verify, finished.'],
  ] },
  { part: 6, title: 'Cryptographic computations', pages: 'pp. 547–549', tab: 'keys', items: [
    [30, 'Explain the 2 stages: a pre-master secret is established, then both sides compute the master secret.'],
    [31, 'Explain how the pre-master secret is set with RSA (client creates it, encrypts with the server’s public key) and with DH (each side computes it).'],
    [32, 'Name the inputs of the master secret (pre-master + the two randoms) and the keys made from it (write MAC secrets, write keys, IVs).'],
    [33, 'State what the PRF does (expands a small secret into longer key material) and that it is built on HMAC.'],
  ] },
  { part: 7, title: 'SSL/TLS attacks', pages: 'pp. 549–550', tab: 'attacks', items: [
    [34, 'Name the 4 attack categories (handshake, record/application data, PKI, other) with one example each.'],
    [35, 'Explain BEAST (a chosen-plaintext attack), CRIME (compression recovers cookies → session hijacking) and the DoS handshake flood.'],
  ] },
  { part: 8, title: 'TLS 1.3', pages: 'p. 551', tab: 'tls13', items: [
    [36, 'State the aim of TLS 1.3 (improve security) and why features were removed (fewer coding errors, smaller attack surface).'],
    [37, 'List what TLS 1.3 removed: compression, non-AEAD ciphers, static RSA and DH key exchange, the timestamp, renegotiation, the Change Cipher Spec protocol, RC4, and MD5/SHA-224 signatures.'],
    [38, 'Say TLS 1.3 uses DH or ECDH and no RSA key exchange, and why: a stolen private key would expose every past handshake, so a fresh key is negotiated each time.'],
    [39, 'Explain the 1-RTT handshake: the client sends its key-exchange data before the cipher suite is agreed.'],
  ] },
  { part: 9, title: 'HTTPS', pages: 'pp. 551–552', tab: 'https', items: [
    [40, 'Define HTTPS and say what the padlock icon means.'],
    [41, 'Name the 3 protections (encryption, data integrity, authentication) and the parts that are encrypted (URL, document, form contents, cookies, HTTP headers).'],
    [42, 'State the connection order: TCP connection → TLS handshake → first HTTP request.'],
    [43, 'State how to close correctly (each side sends close_notify) and what to do if TCP closes without warning (show a security warning).'],
  ] },
];

const TOTAL = PARTS.reduce((n, p) => n + p.items.length, 0);

function itemRow(n, text, ticked) {
  return `<li class="plan-item ${ticked ? 'is-done' : ''}">
    <label>
      <input type="checkbox" data-tick="${n}" ${ticked ? 'checked' : ''}>
      <span class="plan-n">${n}</span>
      <span class="plan-text">${esc(text)}</span>
    </label>
  </li>`;
}

function partCard(p, ticks) {
  const doneHere = p.items.filter(([n]) => ticks.has(n)).length;
  return `<section class="plan-part" aria-labelledby="part-${p.part}">
    <header class="plan-part-head">
      <div>
        <h2 id="part-${p.part}"><span class="plan-part-no">Part ${p.part}</span> ${esc(p.title)}</h2>
        <p class="plan-pages">Stallings, ${esc(p.pages)} · ${doneHere}/${p.items.length} ready</p>
      </div>
      <a class="btn btn--small plan-study" href="#/sheet/tls~${p.tab}">Study this part →</a>
    </header>
    <ul class="plan-list">
      ${p.items.map(([n, t]) => itemRow(n, t, ticks.has(n))).join('')}
    </ul>
  </section>`;
}

function meterHTML(ticks) {
  const done = PARTS.flatMap((p) => p.items.map(([n]) => n)).filter((n) => ticks.has(n)).length;
  const pct = Math.round((done / TOTAL) * 100);
  return `<div class="plan-meter" aria-label="Checklist progress">
    <div class="plan-bar"><span style="width:${pct}%"></span></div>
    <strong data-meter-count>${done} of ${TOTAL}</strong> items ready
  </div>`;
}

export function renderPlan(main) {
  const ticks = getTicks();
  const tlsQ = quizCount(17);
  main.innerHTML = `
  <div class="wrap plan">
    <a class="back" href="#/">← Back to the map</a>
    <header class="plan-head">
      <span class="final-tag">${esc(EXAM.planTag)}</span>
      <h1>${esc(EXAM.planTitle)}</h1>
      <p class="plan-lede">Topic: <strong>${esc(EXAM.topicName)}</strong>. The exam is closed-book, and <strong>every exam question comes from this checklist</strong> — the scope is §17.1–17.3 (pp. 533–552). Tick each item when you can do it without your notes. Your ticks are saved in this browser.</p>
      <p class="plan-scope">SSH (§17.4) is <strong>not</strong> on the exam.</p>
      ${meterHTML(ticks)}
      <div class="plan-actions">
        <a class="btn btn--primary" href="#/sheet/tls">Open the TLS sheet</a>
        <a class="btn" href="#/quiz/17">Practise ${tlsQ} questions</a>
      </div>
    </header>

    <div class="plan-parts">
      ${PARTS.map((p) => partCard(p, ticks)).join('')}
    </div>

    <footer class="plan-foot">
      <p>Each “Study this part →” opens the exact section on the TLS sheet. When every box is ticked, you are ready.</p>
      <button class="btn btn--small" type="button" data-plan-reset>Clear my ticks</button>
    </footer>
  </div>`;

  // Listen on this page's own root (replaced on every render), not on the shared #main,
  // so repeat visits don't stack duplicate handlers.
  const root = $('.plan', main);
  root.addEventListener('change', (e) => {
    const box = e.target.closest('[data-tick]');
    if (!box) return;
    const n = Number(box.dataset.tick);
    setTick(n, box.checked);
    box.closest('.plan-item')?.classList.toggle('is-done', box.checked);
    // refresh both counters
    const ticksNow = getTicks();
    const done = PARTS.flatMap((p) => p.items.map(([m]) => m)).filter((m) => ticksNow.has(m)).length;
    const mc = $('[data-meter-count]', main);
    if (mc) mc.textContent = `${done} of ${TOTAL}`;
    const bar = $('.plan-bar span', main);
    if (bar) bar.style.width = `${Math.round((done / TOTAL) * 100)}%`;
    const head = box.closest('.plan-part')?.querySelector('.plan-pages');
    const card = box.closest('.plan-part');
    if (head && card) {
      const part = PARTS.find((p) => card.querySelector(`#part-${p.part}`));
      if (part) {
        const dh = part.items.filter(([m]) => ticksNow.has(m)).length;
        head.innerHTML = head.innerHTML.replace(/\d+\/\d+ ready/, `${dh}/${part.items.length} ready`);
      }
    }
  });

  const reset = $('[data-plan-reset]', main);
  reset?.addEventListener('click', () => {
    try { localStorage.removeItem(KEY); } catch { /* ignore */ }
    renderPlan(main);
  });
}
