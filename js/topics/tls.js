// Sheet: Transport Layer Security (Stallings Ch17, sections 17.1–17.3). The Week 12 Exam topic.
// Scope and facts follow the assignment checklist and Ch17 (pp. 533–552). SSH (17.4) is out.
import { buildSheet, note, code, mistakes, qa } from '../lib/sheet.js';
import { $, $$, esc } from '../lib/util.js';

const CLIENT = { kind: 'student', name: 'Browser' };
const SERVER = { kind: 'server', name: 'Server' };
const box = (label, body) => ({ label, code: body });

// ------------------------------------------------------------- follow the request (the handshake)
const handshake = {
  aside: 'The handshake, then the record protocol',
  nodes: [
    { id: 'client', kind: 'student', name: 'Browser', sub: 'the client', zone: 'client' },
    { id: 'server', kind: 'server', name: 'Server', sub: 'has an X.509 certificate', zone: 'server' },
  ],
  wires: { 'client-server': 'TCP, then TLS' },
  flows: [
    {
      id: 'handshake', label: 'The handshake', tone: 'good',
      intro: 'TLS runs on top of TCP. Before any application data, the Handshake Protocol authenticates the peers and agrees the algorithms and keys. Figure 17.6 has four phases.',
      steps: [
        { from: 'client', to: 'server', kind: 'req', title: 'Phase 1 — client_hello', mood: 'happy',
          say: 'Here are the TLS versions I support, a random nonce, a session id, and my list of cipher suites.',
          text: 'The <b>random</b> is a nonce that helps stop replay. The first element of each cipher suite is the <b>key-exchange method</b>.',
          inside: box('client_hello', 'version\nrandom (nonce)\nsession id\ncipher suite list\ncompression methods') },
        { from: 'server', to: 'client', kind: 'res', title: 'Phase 1 — server_hello', by: 'server', mood: 'calm',
          say: 'I choose one version, one cipher suite and one compression method, and send my own random.',
          inside: box('server_hello', 'chosen version\nrandom\nsession id\nchosen cipher suite\nchosen compression') },
        { from: 'server', to: 'client', kind: 'res', title: 'Phase 2 — server authentication', by: 'server', mood: 'calm',
          say: 'My certificate so you can check who I am, maybe key-exchange data, then I’m done.',
          text: 'The <b>certificate</b> (X.509) links the server’s public key to its name, signed by a <b>CA</b>. Messages in [ ] are optional.',
          inside: box('Phase 2 messages', 'certificate (X.509)\n[server_key_exchange]\n[certificate_request]\nserver_hello_done') },
        { from: 'client', to: 'server', kind: 'req', title: 'Phase 3 — client_key_exchange', mood: 'happy',
          say: 'I make the pre-master secret. With RSA I encrypt it with your public key; with Diffie–Hellman I send my DH value.',
          text: 'Both sides now derive the same <b>48-byte master secret</b> from the pre-master secret and the two randoms.',
          inside: box('Phase 3 messages', '[certificate]\nclient_key_exchange\n[certificate_verify]') },
        { from: 'client', to: 'server', kind: 'req', title: 'Phase 4 — change_cipher_spec + finished', mood: 'happy',
          say: 'Switching to the new keys now. Here is my finished message.',
          inside: box('from the client', 'change_cipher_spec\nfinished') },
        { from: 'server', to: 'client', kind: 'res', title: 'Phase 4 — change_cipher_spec + finished', by: 'server', mood: 'calm', tone: 'good',
          say: 'Same here. finished.',
          inside: box('from the server', 'change_cipher_spec\nfinished'),
          verdict: { tone: 'good', text: 'Handshake done: the peers are authenticated (unless anonymous) and share keys. Application data can now flow.' } },
      ],
    },
    {
      id: 'record', label: 'The record protocol', tone: 'good',
      intro: 'After the handshake, every message is protected by the Record Protocol: confidentiality (encryption) and message integrity (a MAC). Figure 17.3 has five steps.',
      steps: [
        { at: 'client', kind: 'req', title: 'Application data', mood: 'happy',
          say: 'An HTTP request to send. To TLS this is just opaque bytes.',
          text: 'Application data (for example HTTP) is <b>opaque</b> to TLS.',
          inside: box('from the app', 'GET /account HTTP/1.1\nHost: portal.example.edu\n…') },
        { at: 'client', kind: 'req', title: 'Step 1 — fragment',
          text: 'Break the data into blocks of at most <b>2¹⁴ = 16,384 bytes</b>.' },
        { at: 'client', kind: 'req', title: 'Step 2 — compress (optional)',
          text: 'Optional and must be <b>lossless</b>; the default is <b>null</b>. (TLS 1.3 removes compression — see CRIME.)' },
        { at: 'client', kind: 'req', title: 'Step 3 — add MAC',
          text: 'An <b>HMAC</b> (MD5 or SHA-1 in Ch17) over a <b>sequence number + the data</b>. The MAC is computed <b>before</b> encryption.' },
        { at: 'client', kind: 'req', title: 'Step 4 — encrypt',
          text: 'A block cipher (AES-128/256, 3DES-168) or stream cipher (RC4-128). <b>Padding</b> rounds up to a whole block; a <b>variable</b> padding length hides the true message length.' },
        { from: 'client', to: 'server', kind: 'req', title: 'Step 5 — add header and send', tone: 'good',
          text: 'Content types: <code>change_cipher_spec</code>, <code>alert</code>, <code>handshake</code>, <code>application_data</code>.',
          inside: box('record header', 'content type\nmajor version\nminor version\ncompressed length'),
          verdict: { tone: 'good', text: 'Record Protocol = confidentiality (encryption) + message integrity (MAC over a sequence number).' } },
      ],
    },
  ],
  takeaway: { title: 'The two halves of TLS', text: 'The <b>Handshake</b> agrees who you are talking to and which keys to use. The <b>Record Protocol</b> then protects every message: MAC first, then encrypt.' },
};

// ------------------------------------------------------------- try it (TLS 1.2 vs 1.3)
const COMPARE = [
  ['Key-exchange methods', 'RSA, fixed/ephemeral/anonymous Diffie–Hellman', 'Ephemeral (EC)DH only', 'Fewer, safer choices.'],
  ['RSA key exchange', 'Allowed', 'Removed', 'If the server’s private key is later stolen, every past handshake that used RSA key exchange can be decrypted. (EC)DH negotiates a fresh key each time — forward secrecy.'],
  ['Compression', 'Optional', 'Removed', 'Compression before encryption leaked secrets (the CRIME attack).'],
  ['Change Cipher Spec Protocol', 'Present', 'Removed', 'Simplified: no longer needed in the 1.3 handshake.'],
  ['Renegotiation', 'Allowed', 'Removed', 'A source of attacks and complexity.'],
  ['RC4 cipher', 'Allowed (historically)', 'Removed', 'RC4 is a broken stream cipher.'],
  ['Ciphers without authenticated encryption', 'Allowed', 'Removed', 'Only AEAD (authenticated) ciphers remain, so integrity is always present.'],
  ['MD5 and SHA-224 in signatures', 'Allowed', 'Removed', 'Weak hashes dropped from signatures.'],
  ['32-bit timestamp in client_hello Random', 'Present', 'Removed', 'Not useful; dropped to shrink the attack surface.'],
  ['Handshake speed (round trips)', '2-RTT', '1-RTT', 'The client sends its key-exchange data before the cipher suite is finalised, saving a round trip.'],
];
const tryIt = {
  intro: 'TLS 1.3 mostly removed things. Tap a row to see what changed and why',
  html: `
  <div class="tls-compare">
    <table class="table tls-cmp">
      <thead><tr><th>Comparison point</th><th>TLS 1.2</th><th>TLS 1.3</th></tr></thead>
      <tbody>
        ${COMPARE.map((r, i) => `<tr data-row="${i}" tabindex="0" role="button" aria-expanded="false">
          <td><strong>${esc(r[0])}</strong></td><td>${esc(r[1])}</td><td class="tls-13">${esc(r[2])}</td></tr>`).join('')}
      </tbody>
    </table>
    <div class="tls-why" data-why aria-live="polite"><p>The aim of TLS 1.3 was to improve security: removing features means fewer coding errors and a smaller attack surface. Tap any row above.</p></div>
  </div>`,
  mount(el) {
    const whyEl = $('[data-why]', el);
    const rows = $$('[data-row]', el);
    const show = (i) => {
      rows.forEach((r) => r.setAttribute('aria-expanded', String(Number(r.dataset.row) === i)));
      whyEl.innerHTML = `<p><strong>${esc(COMPARE[i][0])}.</strong> TLS 1.2: ${esc(COMPARE[i][1])}. TLS 1.3: ${esc(COMPARE[i][2])}. — ${esc(COMPARE[i][3])}</p>`;
    };
    rows.forEach((r) => {
      r.addEventListener('click', () => show(Number(r.dataset.row)));
      r.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); show(Number(r.dataset.row)); } });
    });
  },
};

// ------------------------------------------------------------- for the exam (the 9 parts)
const exam = [
  {
    key: 'web', title: 'Web security', sub: 'Part 1',
    html: `
      <p>The Web is a client/server application over TCP/IP, so it needs tailored security. Threats are grouped two ways.</p>
      ${note('Passive vs active', '<p><b>Passive</b> attack: only read or watch, e.g. <b>eavesdropping</b> on traffic. <b>Active</b> attack: change data or impersonate, e.g. <b>altering a message in transit</b>.</p>')}
      <div class="table-wrap"><table class="table">
        <thead><tr><th>Threat (Table 17.1)</th><th>Countermeasure</th></tr></thead>
        <tbody>
          <tr><td><b>Integrity</b> — modify user data / message traffic</td><td>Cryptographic checksums</td></tr>
          <tr><td><b>Confidentiality</b> — eavesdrop, theft of info</td><td>Encryption, Web proxies</td></tr>
          <tr><td><b>Denial of service</b> — flood, fill disk</td><td>Difficult to prevent</td></tr>
          <tr><td><b>Authentication</b> — impersonation, forgery</td><td>Cryptographic techniques</td></tr>
        </tbody>
      </table></div>
      <p>Threats sit in three <b>locations</b>: the Web server, the Web browser, and the network traffic between them.</p>
      ${note('Figure 17.1 — three places to add security', `<ul>
        <li><b>Network level</b> — IPsec. Advantage: <b>transparent</b> to users and applications; general purpose.</li>
        <li><b>Transport level</b> — SSL/TLS (over TCP).</li>
        <li><b>Application level</b> — e.g. Kerberos, S/MIME. Advantage: <b>tailored</b> to the application’s needs.</li>
      </ul>`)}`,
  },
  {
    key: 'arch', title: 'Architecture', sub: 'Part 2',
    html: `
      <p>TLS evolved from <b>SSL</b> and runs <b>on top of TCP</b>. Its stack (Figure 17.2):</p>
      ${code('Handshake | Change Cipher Spec | Alert | Heartbeat     (Heartbeat: separate RFC)\n-------------------- TLS Record Protocol --------------------\n-------------------------- TCP ------------------------------', 'good')}
      ${note('Session vs connection', '<p>A <b>session</b> is an association created by the Handshake Protocol: a set of agreed cryptographic parameters. A <b>connection</b> is one temporary peer-to-peer link, and each connection belongs to one session. We use sessions so we do <b>not</b> renegotiate parameters for every connection.</p>')}
      <div class="table-wrap"><table class="table">
        <thead><tr><th>Session state</th><th>Connection state</th></tr></thead>
        <tbody>
          <tr><td>session id, peer certificate, compression method, cipher spec, master secret, is-resumable</td><td>random values, write MAC secrets, write keys, IVs, sequence numbers</td></tr>
        </tbody>
      </table></div>
      ${note('Remember the number', '<p>The <b>master secret is 48 bytes (384 bits)</b>.')}`,
  },
  {
    key: 'record', title: 'Record Protocol', sub: 'Part 3',
    html: `
      <p>The <b>Record Protocol</b> gives two services: <b>confidentiality</b> and <b>message integrity</b>. Five steps, in order:</p>
      <ol class="flow-steps" style="max-width:var(--measure)">
        <li class="is-on">Fragment — blocks of at most <b>2¹⁴ (16,384) bytes</b></li>
        <li class="is-on">Compress — optional, lossless, default null</li>
        <li class="is-on">Add MAC — HMAC (MD5/SHA-1) over a <b>sequence number + data</b>, <b>before</b> encryption</li>
        <li class="is-on">Encrypt — AES-128/256 or 3DES-168 (block), RC4-128 (stream)</li>
        <li class="is-on">Add header — content type, major/minor version, compressed length</li>
      </ol>
      ${note('Padding', '<p>Added so the length is a multiple of the block size; a <b>variable</b> padding length makes length-based attacks harder.</p>')}
      ${note('Content types', '<p><code>change_cipher_spec</code>, <code>alert</code>, <code>handshake</code>, <code>application_data</code> (application data is opaque to TLS).</p>')}`,
  },
  {
    key: 'ccs', title: 'Cipher Spec & Alert', sub: 'Part 4',
    html: `
      ${note('Change Cipher Spec', '<p>A single byte with value <b>1</b>. It copies the <b>pending</b> state into the <b>current</b> state (switch to the newly agreed keys).</p>')}
      ${note('Alert Protocol', '<p>Two bytes: a <b>level</b> (warning = 1, fatal = 2) and an alert code. After a <b>fatal</b> alert TLS <b>immediately closes</b> the connection. E.g. <code>bad_record_mac</code> and <code>handshake_failure</code> are fatal; <code>unsupported_certificate</code> is a warning.</p>', 'amber')}`,
  },
  {
    key: 'handshake', title: 'Handshake', sub: 'Part 5',
    html: `
      <p>Purpose: <b>authenticate the peers</b> and <b>negotiate the algorithms and keys</b>, before any application data. A handshake message has three fields: <b>type</b> (1 byte), <b>length</b> (3 bytes), <b>content</b>. Four phases (Figure 17.6):</p>
      <div class="table-wrap"><table class="table">
        <tbody>
          <tr><td><b>Phase 1</b></td><td>client_hello, server_hello</td></tr>
          <tr><td><b>Phase 2</b></td><td>certificate*, server_key_exchange*, certificate_request*, server_hello_done</td></tr>
          <tr><td><b>Phase 3</b></td><td>certificate*, client_key_exchange, certificate_verify*</td></tr>
          <tr><td><b>Phase 4</b></td><td>change_cipher_spec, finished (both sides)</td></tr>
        </tbody>
      </table></div>
      <p><small>* optional — not always sent.</small></p>
      ${note('client_hello parameters', '<p>version, random (a <b>nonce</b> against replay), session id, cipher-suite list, compression methods. The server echoes one choice for each in <code>server_hello</code>. The first element of a cipher suite is the <b>key-exchange method</b>.</p>')}
      ${note('Four key-exchange methods', `<ul>
        <li><b>RSA</b> — the client encrypts the pre-master secret with the server’s public key.</li>
        <li><b>Fixed Diffie–Hellman</b> — DH with certified fixed parameters.</li>
        <li><b>Ephemeral Diffie–Hellman</b> — fresh DH values, signed; described as the <b>most secure</b> option.</li>
        <li><b>Anonymous Diffie–Hellman</b> — DH with no authentication; open to <b>man-in-the-middle</b>.</li>
      </ul>`)}`,
  },
  {
    key: 'keys', title: 'Key computations', sub: 'Part 6',
    html: `
      ${note('Two stages (no formulas needed)', '<p>First a <b>pre-master secret</b> is established (RSA: client creates and encrypts it; DH: each side computes it). Then both sides compute the <b>master secret</b> from the pre-master secret + the client and server randoms. From the master secret come the <b>write MAC secrets, write keys and IVs</b>. The <b>PRF</b> (built on HMAC) expands a small secret into longer blocks of key material.</p>')}`,
  },
  {
    key: 'attacks', title: 'Attacks', sub: 'Part 7',
    html: `
      ${note('Four attack categories', `<ul>
        <li>On the <b>handshake</b> protocol.</li>
        <li>On the <b>record and application-data</b> protocols (BEAST, CRIME).</li>
        <li>On the <b>PKI</b> (certificate validation).</li>
        <li><b>Other</b> attacks.</li>
      </ul>`, 'amber')}
      ${note('BEAST, CRIME, DoS', '<p><b>BEAST</b> (Browser Exploit Against SSL/TLS): a <b>chosen-plaintext</b> attack. <b>CRIME</b>: uses <b>data compression</b> to recover web cookies, allowing <b>session hijacking</b>. <b>DoS</b>: floods the server with handshake requests.</p>')}`,
  },
  {
    key: 'tls13', title: 'TLS 1.3', sub: 'Part 8',
    html: `
      <p>The aim of <b>TLS 1.3</b> was to <b>improve security</b>: removing features means fewer coding errors and a smaller attack surface. Try the comparison table above for the full list. The headline:</p>
      ${note('TLS 1.3 key points', '<p>Uses <b>Diffie–Hellman / ECDH</b> and <b>does not allow RSA key exchange</b> (if the private key is stolen, every past RSA handshake is exposed; DH/ECDH makes a fresh key each time). Allows a <b>1-RTT</b> handshake: the client sends key-exchange data before the cipher suite is agreed.</p>')}`,
  },
  {
    key: 'https', title: 'HTTPS', sub: 'Part 9',
    html: `
      ${note('HTTPS', '<p>HTTPS is HTTP over TLS; the <b>padlock</b> means the connection to where TLS terminates is encrypted and the server is authenticated. Three protections: <b>encryption, data integrity, authentication</b>. Encrypted parts: the URL, the document, form contents, cookies and HTTP headers.</p>')}
      ${note('Connect and close', '<p>Order: <b>TCP connection → TLS handshake → first HTTP request</b>. Close correctly: each side sends a <code>close_notify</code> alert. If TCP closes without warning, the client should show a <b>security warning</b>.</p>')}`,
  },
];

// ------------------------------------------------------------- deep dive
const deep = {
  mistakes: [
    ['“A session and a connection are the same thing.”', 'A session is the negotiated set of parameters (from the handshake); a connection is one temporary link. Many connections reuse one session so you don’t renegotiate each time.'],
    ['“Any alert closes the connection.”', 'Only a <b>fatal</b> alert forces an immediate close. A warning does not necessarily end the connection.'],
    ['“TLS encrypts, so it authenticates by itself.”', 'Authentication comes from certificates. <b>Anonymous</b> Diffie–Hellman has no authentication and is open to man-in-the-middle.'],
    ['“TLS 1.3 removes RSA completely.”', 'It removes RSA <b>key exchange</b> (for forward secrecy). RSA can still be used for <b>signatures</b> in certificates.'],
    ['“The MAC is added after encryption.”', 'In TLS (Ch17) the MAC is computed <b>before</b> encryption, over a sequence number + the data (MAC-then-encrypt).'],
  ],
  questions: [
    { q: 'How large is the master secret?', a: '<b>48 bytes (384 bits)</b>, computed from the pre-master secret and the two randoms.', ref: 'checklist 11', suggested: true },
    { q: 'What is the maximum record fragment size?', a: '<b>2¹⁴ = 16,384 bytes</b>.', ref: 'checklist 14', suggested: true },
    { q: 'Put the five Record Protocol steps in order.', a: 'Fragment → compress (optional) → add MAC → encrypt → add header.', ref: 'checklist 13', suggested: true },
    { q: 'Name the four handshake phases.', a: '1: hello. 2: server authentication + key exchange (server_hello_done). 3: client key exchange. 4: change_cipher_spec + finished, both sides.', ref: 'checklist 25', suggested: true },
    { q: 'Why does TLS 1.3 drop RSA key exchange?', a: 'Forward secrecy: a stolen server private key would expose every past RSA handshake. DH/ECDH negotiates a fresh key per handshake.', ref: 'checklist 38', suggested: true },
    { q: 'How is a TLS connection closed correctly?', a: 'Each side sends a <code>close_notify</code> alert. An unexpected TCP close should raise a security warning.', ref: 'checklist 43', suggested: true },
  ],
  beyond: `
    ${note('Scope', '<p>The exam covers <b>17.1–17.3</b> only (pages 533–552). <b>SSH (17.4) is not examined.</b> Every exam question comes from the checklist in the assignment.</p>')}
    <p>Two extra facts worth keeping: the <b>Heartbeat Protocol</b> is defined in a <b>separate RFC</b> (not one of the original three handshake-layer protocols), and application data such as HTTP is <b>opaque</b> to TLS — TLS protects it without understanding it.</p>`,
};

export async function render(main, topic) {
  buildSheet(main, topic, {
    journey: handshake,
    tryIt,
    exam,
    deep,
    memory: 'Handshake agrees <b>who</b> and <b>which keys</b>; the Record Protocol protects <b>every message</b> (MAC, then encrypt). Session = reusable parameters, connection = one link.',
  });
}
