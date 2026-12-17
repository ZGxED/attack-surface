// "Night before the exam": one compact, printable page for all 12 lectures.
// Every fact here comes from the lecture pages, which were checked against the slides.
import { esc, getConf } from './lib/util.js';
import { TOPICS } from './topics/index.js';

const L = (id, n, title, memory, body, badge) => ({ id, n, title, memory, body, badge });
const t = (head, rows) => `<table class="rv-t">${head ? `<thead><tr>${head.map((h) => `<th>${h}</th>`).join('')}</tr></thead>` : ''}<tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
const ul = (items) => `<ul>${items.map((i) => `<li>${i}</li>`).join('')}</ul>`;

const LECTURES = [
  L('foundations', 1, 'What is web security?', 'Security begins by drawing the system and questioning its trust.', `
    ${t(['Term', 'Meaning'], [
      ['Asset', 'Something valuable that needs protection'],
      ['Vulnerability', 'A weakness that can be used or triggered'],
      ['Threat', 'A circumstance or actor capable of causing harm'],
      ['Attack', 'An attempt to exploit a weakness'],
      ['Control', 'A safeguard that prevents, detects or limits harm'],
      ['Risk', 'Possibility and consequence of harm: Likelihood × Impact'],
    ])}
    ${ul([
      '<b>CIA:</b> confidentiality (who can read?), integrity (who can change?), availability (can people use it?). Beyond CIA: authenticity, accountability, privacy, safety.',
      '<b>Attack surface:</b> reachable places where data enters, code runs, identities are accepted or sensitive actions occur.',
      '<b>Trust boundary:</b> where data or control moves between parts with different privileges, owners or trust. Browser data is untrusted at the server, even hidden fields.',
      'Campus portal: <b>B1</b> browser → app (public input), <b>B2</b> app → database (privileged data), <b>B3</b> app → email provider (third party).',
      '<b>Authentication</b> = who are you? <b>Authorization</b> = may you do this action on this object?',
      '<b>Defense in depth:</b> HTTPS → authenticate → authorize the object → parameterized queries → logging. Same weak check twice ≠ depth.',
    ])}`),
  L('recon', 2, 'Web discovery', 'Search what is indexed. Crawl what is linked. Fuzz what is missing. Verify what is real.', `
    ${ul([
      '<b>Gate 0:</b> written scope first. <b>Passive</b> = search index, archives, public code, certificate logs. <b>Active</b> (needs scope) = crawler, ffuf, Host probes. Opening a search result on the target is already active.',
      '<b>Dork operators:</b> <code>site:</code> <code>inurl:</code> <code>intitle:</code> <code>filetype:</code> quotes, minus. One constraint at a time. A dork can’t prove a URL still exists or is vulnerable.',
      '<b>Crawling</b> follows what the app already links (links, forms, parameters, JS endpoints, robots.txt, sitemap). It misses unlinked backups, hidden parameters, virtual hosts. katana default depth is 3.',
      '<b>ffuf:</b> one <code>FUZZ</code> position (path, parameter name, or Host), small list, few threads (<code>-t 10</code>), filter by size (<code>-fs</code>). “Found” = different from a known miss, not “got a 200”.',
      '<b>Four bounds + stop rule:</b> one host, smallest list, low rate, shallow depth; stop if it slows, blocks, redirects out of scope or shows real data.',
      '<b>Verify:</b> replay manually and compare with the miss. A 401 means the page exists and needs login, not that it’s vulnerable.',
    ])}`),
  L('xss', 3, 'Cross-site scripting', 'Classify the flow. Read the context. Fix the sink. Retest the path.', `
    ${t(['Type', 'Journey'], [
      ['Stored', 'Saved, then served later (persistence)'],
      ['Reflected', 'In the request, returned unsafely in the matching response'],
      ['DOM', 'Browser-side code moves data from a source into a dangerous sink'],
    ])}
    ${ul([
      '<b>Decide in order:</b> stored and served later? → stored. In the current response? → reflected. Otherwise inspect the DOM/JS → DOM XSS.',
      'Trace <b>source → flow → sink → context → execution</b>. Risky sinks: <code>innerHTML</code>, <code>outerHTML</code>, <code>document.write</code>, <code>insertAdjacentHTML</code>, <code>eval</code>.',
      '<b>Encode for where the value lands:</b> HTML body, quoted attribute, JavaScript string, URL (validate scheme + percent-encode). Prefer safe APIs: <code>textContent</code>.',
      '<b>Validate</b> = right shape? <b>Sanitize</b> = which markup may stay (allow-list library, e.g. DOMPurify)? <b>Encode</b> = display safely here.',
      '<b>CSP</b> (nonces/hashes, no <code>unsafe-inline</code>, Report-Only first) and <b>Trusted Types</b> are layers, not fixes. <b>HttpOnly</b> stops reading the cookie, not acting as the user.',
      '<b>Retest</b> = the same proof on the same path now fails, and honest input still works.',
      'Traps: “it ran again after a refresh, so it’s stored” (a refresh resends the same URL). Types can overlap: stored delivery + a DOM sink. An echo is a lead, not proof.',
    ])}`),
  L('sqli', 4, 'SQL injection', 'Observe the query. Explain the grammar change. Repair the boundary. Verify the same path.', `
    ${ul([
      '<b>Schema:</b> Observe → Explain → Repair → Verify. Central question: can untrusted text still change SQL grammar, or is it forced to stay a value?',
      '<b>Discovery:</b> baseline → probe (a quote is a clue) → confirm with a repeatable true/false pair. A quote error or reflected input alone does not prove SQLi.',
      '<b>Channels:</b> UNION-based (results in the normal page), error-based (an error carries derived data; a syntax error alone is a clue), boolean blind (true/false difference).',
      '<b>UNION:</b> same number of output columns, compatible types by position, find which positions are displayed. <code>ORDER BY 3</code> works = at least 3.',
      '<b>Source → transformation → sink.</b> Preparing an already-interpolated string does not fix it.',
      '<b>Repair:</b> fixed template with an unquoted <code>?</code> + bound value. Bound quotes stay data; <code>%</code> and <code>_</code> still act as LIKE wildcards. Allow-list structure that can’t be bound (column names, ASC/DESC).',
      '<b>Contain:</b> least privilege (grants belong to the account), quiet errors + server logs. Hiding errors doesn’t stop boolean inference. A WAF is a backstop, not a fix.',
      '<b>Verify both:</b> the original proof fails <i>and</i> normal use works. A redirect or HTTP error alone proves nothing.',
    ])}`),
  L('sqlmap', 5, 'SQLMap', 'Capture. Test. Explain. Repair. Verify. Automate the comparison; explain the result.', `
    ${ul([
      '<code>-u</code> URL + <code>--data</code> POST body, or <code>-r request.txt</code> (a snapshot: doesn’t renew login). <code>-p findUser</code> names the parameter; <code>--param-filter=POST</code> its location; <code>*</code> marks an insertion point (not SQL <code>%</code>).',
      'Course profile: <code>--level=1 --risk=1 --threads=1 --technique=BEU</code>.',
      '<b>--level (1–5)</b> = breadth: cookies from level 2, User-Agent/Referer from 3. <b>--risk (1–3)</b> = 2 adds heavy time-based, 3 adds OR-based (can alter many rows in UPDATE). Neither is a confidence score.',
      '<b>--threads</b> = concurrency, not requests/second (use <code>--delay</code>).',
      'Metadata: <code>--current-db</code>, <code>--current-user</code> (the DB connection, not the web user), <code>--banner</code> (version, not permissions). <code>-D -T -C</code>, <code>--columns --count</code>.',
      'Retest with <code>--flush-session</code> (<code>--fresh-queries</code> is not the same). App login session ≠ SQLMap’s saved state. A negative result = not confirmed by the selected tests.',
      'A later command does not inherit earlier options: repeat the profile. A reported DBMS may be forced (<code>--dbms</code>) or resumed, not discovered.',
    ])}`),
  L('access', 6, 'Broken access control', 'Identity is one input. Authorize identity + action + object, on the server, on every request.', `
    ${ul([
      '<b>Horizontal:</b> another user’s object at the same level. <b>Vertical:</b> an action for a higher role.',
      '<b>IDOR:</b> an object reference exposed through missing authorization. A UUID makes guessing harder but is not a permission check.',
      'Trusting a client-controlled role (e.g. an <code>Admin=true</code> cookie) is a vertical flaw.',
      'A prepared statement stops injection, not cross-user reads: the query must be limited to the permitted object.',
      'Hiding a link does not protect the endpoint. Deny by default; least privilege; the same rule on pages, APIs, downloads and writes.',
      '<b>Verify</b> both allow and deny cases with a valid session (an expected matrix).',
      'Traps: “changed the id, got 200, so IDOR” (read the body: private data under the wrong identity?). “The retest redirected to login, so it’s fixed” (an expired session never reached the ownership check).',
    ])}`),
  L('auth', 7, 'Authentication failures', 'What proof makes the server accept this request as this account?', `
    ${t(['Mechanism', 'Feature'], [
      ['Password guessing', 'Many passwords, one account'],
      ['Password spraying', 'A few common passwords, many accounts'],
      ['Credential stuffing', 'Pairs leaked elsewhere'],
      ['Recovery bypass', 'Replace a password without valid proof'],
      ['MFA bypass', 'Reach protected pages before the second factor'],
    ])}
    ${ul([
      'Reset token = bearer proof: validate purpose, expiry, hash, unused; <b>derive the account from the token</b>, never from a posted username. Single use needs an atomic decision.',
      'Token: <code>random_bytes(32)</code>, store its SHA-256 hash (fine for high-entropy tokens; passwords need a password hash).',
      'MFA states: anonymous → MFA pending (restricted) → verified. Password + PIN is one factor type, not MFA.',
      'Enumeration: generic wording, consistent responses and timing. Long account locks let attackers lock users out.',
      'Session rotation at login, server-side expiry, revocation. Cookie flags don’t enforce MFA or ownership.',
      '<code>auth_epoch</code>: incrementing it revokes old sessions only if central request validation compares it on every request.',
    ])}`),
  L('misconfig', 8, 'Security misconfiguration', 'What does the deployed server expose that the app doesn’t need to?', `
    ${ul([
      'Stack trace with versions proves <b>disclosure</b>, not code execution. A leaked password in source proves disclosure, not that the DB accepts it.',
      '<b>robots.txt is crawler guidance, not access control.</b>',
      'Directory listing (file names) ≠ file retrieval (bytes): a known <code>.bak</code> may still download after <code>-Indexes</code>. Remove artifacts from served locations; rotate leaked secrets.',
      'Validation failure → generic <b>400</b>; unexpected failure → generic <b>500 + reference</b>, details in a protected log. Production PHP: <code>display_errors = Off</code>, <code>log_errors = On</code>.',
      'Headers: <code>CSP frame-ancestors \'none\'</code> (HTTP header only, not &lt;meta&gt;), <code>X-Content-Type-Options: nosniff</code>.',
      'Editing a file doesn’t change the live server: reload and check real responses. A scanner finding starts an investigation.',
    ])}`),
  L('crypto', 9, 'Cryptographic failures', 'Store a slow, salted verifier. Encrypt the whole path.', `
    ${t(['Operation', 'Purpose'], [
      ['Base64', 'Format only; anyone can decode'],
      ['Encryption', 'Recoverable with a key'],
      ['SHA-256', 'Fast hash; not safe alone for passwords'],
      ['Password hashing', 'Salted verifier with resource cost'],
    ])}
    ${ul([
      'Salt: same password → different verifiers; not secret. Cost: each guess is slower. Neither saves a weak password.',
      'Offline guessing makes no login request, so rate limits don’t help.',
      'Classroom Argon2id: <code>m = 19456 KiB, t = 2, p = 1</code>. <code>password_hash</code> / <code>password_verify</code>; verify first, then <code>password_needs_rehash</code>. <code>PASSWORD_DEFAULT</code> = bcrypt today (uses only the first 72 bytes).',
      'An HTTP login page can be altered; credentials POSTed over HTTP are already exposed; a later HTTPS redirect can’t undo it.',
      'HTTPS protects up to TLS termination only. HSTS is learned over HTTPS (first visit unprotected).',
    ])}`),
  L('ssrf', 10, 'Server-side request forgery', 'Can my input make the server fetch something this feature shouldn’t?', `
    ${ul([
      '<b>SSRF:</b> input makes the <i>server</i> send a request it shouldn’t (to internal services you can’t reach). XSS runs in the browser; SSRF’s request comes from the server.',
      '<b>Whose localhost?</b> Ask who sends the request, then read the address. A browser following a redirect is not SSRF.',
      '“Internal” is not a permission. Egress filtering adds a layer; it doesn’t repair the reader.',
      '<b>Small URL filters fail:</b> “contains”, “starts with”, a check-once IP, a redirect from an allowed URL.',
      '<b>Repair:</b> accept a document name from a catalog, never a URL. Transport: no redirect following, 200 only, fixed headers, size and time limits.',
      'Allowed <code>schedule</code> → 302 → refused → app answers <b>502</b>. Two checks: input and response.',
    ])}`),
  L('modes', 11, 'Block cipher modes', 'ECB leaks the picture. CBC chains with an IV. CTR is fast but needs a MAC and a fresh counter. XTS is for disks.', `
    ${ul([
      'ECB: <code>C = E(K, P)</code> per block. Identical blocks → identical ciphertext: only for one-block data (a key).',
      'CBC: <code>C<sub>j</sub> = E(K, P<sub>j</sub> ⊕ C<sub>j−1</sub>)</code>, IV = C<sub>0</sub>: unpredictable and unique, not secret. One bad block affects 2 plaintext blocks.',
      'Five modes: ECB, CBC, CFB, OFB, CTR. CBC encryption is sequential, decryption can run in parallel; CBC needs padding (e.g. PKCS#7), which CTS avoids. CTR: parallel, precomputable, random access, uses only E (even to decrypt).',
      'CBC-CTS: steals bits from C<sub>N−1</sub>; ciphertext = plaintext length (Kerberos, disks).',
      'CTR: <code>C = P ⊕ E(K, T)</code>. A reused counter leaks P<sub>a</sub> ⊕ P<sub>b</sub>. Malleable: flip a bit, flip the plaintext bit (“Pay $100” → “$900”). Fix: Encrypt-then-MAC with a separate key K<sub>2</sub>.',
      'XTS-AES: <code>T = E(Key2, i) ⊗ α<sup>j</sup></code>; two keys; no authentication (tampering → undetected garbage). BitLocker, FileVault, LUKS.',
    ])}`),
  L('luks', 12, 'Full disk encryption (LUKS)', 'One master key locks the disk; each passphrase only wraps it.', `
    ${ul([
      'FDE encrypts OS, apps, data, swap, temp files and free space; file-level encryption leaves those exposed.',
      '<b>Two-level hierarchy:</b> random master key (MK) encrypts data; each passphrase → KDF → DerKey wraps the MK in its own slot. Change password = rewrap MK only.',
      'The header is plaintext (salts, iterations, wrapped MK, digest) → offline guessing → make the KDF slow.',
      '<b>PBKDF2</b>: CPU-only, GPU/ASIC-friendly; iterations benchmarked (~1 s), fewer on battery. <b>Argon2id</b>: memory-hard; LUKS2 default time=4, memory=256 MB, cpus=4.',
      'Recovery: KDF #1 (~75–80% of work) → decrypt + AF-merge → KDF #2 PBKDF2 digest compare.',
      'AF-splitter: 32 B × 4000 stripes = 128,000 B; destroy any stripe → key gone.',
      'Hidden volumes (VeraCrypt) give deniability; LUKS doesn’t. NBDE: Tang (stateless) + Clevis; Tang never sees the key; <code>sss</code> pin for M-of-N.',
      'NBDE doesn’t stop someone who has the disk and can reach Tang, or who takes a running server. Header backup: no header = data gone; an old backup still opens with an old passphrase. <code>--key-size 512</code> for AES-256 because XTS uses two 256-bit keys.',
    ])}`),
  L('tls', 17, 'TLS (Chapter 17)', 'The handshake agrees who you talk to and which keys; the Record Protocol protects every message (MAC, then encrypt). Session = reusable parameters, connection = one link.', `
    ${t(['Threat (Table 17.1)', 'Countermeasure'], [
      ['Integrity', 'Cryptographic checksums'],
      ['Confidentiality', 'Encryption, web proxies'],
      ['Denial of service', 'Difficult to prevent'],
      ['Authentication', 'Cryptographic techniques'],
    ])}
    ${ul([
      '<b>Where to add security (Fig 17.1):</b> network (IPsec, <i>transparent</i>), transport (SSL/TLS), application (Kerberos, S/MIME, <i>tailored</i>). TLS evolved from SSL and runs on <b>TCP</b>.',
      '<b>Session</b> (made by the handshake) vs <b>connection</b> (one temporary link; each belongs to a session); sessions avoid renegotiating per connection. <b>Master secret = 48 bytes (384 bits).</b>',
      '<b>Record Protocol</b> (confidentiality + integrity), 5 steps: fragment (≤ 2¹⁴) → compress (optional, default null) → <b>add MAC (HMAC, over a sequence number, before encryption)</b> → encrypt (AES-128/256, 3DES-168, RC4-128) → add header. Variable padding hides length; app data is opaque.',
      '<b>Change Cipher Spec</b> = 1 byte, value 1 (pending → current). <b>Alert</b> = 2 bytes: level (warning 1, fatal 2); a <b>fatal</b> alert closes at once. <code>bad_record_mac</code>, <code>handshake_failure</code> fatal; <code>unsupported_certificate</code> warning.',
      '<b>Handshake</b> authenticates peers and agrees keys before any data. Message = type (1) + length (3) + content. First cipher-suite element = key exchange; Random = nonce vs replay. <b>Anonymous DH → MITM; ephemeral DH = most secure.</b>',
      '<b>Keys:</b> pre-master (RSA: client encrypts with the server’s public key; DH: each side computes) → master secret (pre-master + both randoms) → MAC secrets, write keys, IVs. The <b>PRF</b> (on HMAC) expands it.',
      '<b>Attacks:</b> on the handshake; on record/app-data (<b>BEAST</b> = chosen-plaintext, <b>CRIME</b> = compression → cookie → session hijack); on the PKI; other. DoS floods handshakes.',
      '<b>TLS 1.3:</b> improves security (fewer features = smaller attack surface). Removes compression, RC4, renegotiation, static RSA/DH, the CCS protocol. Uses DH/ECDH, <b>no RSA key exchange</b> (forward secrecy); <b>1-RTT</b>.',
      '<b>HTTPS</b> = HTTP over TLS; the padlock means encrypted + server authenticated. Protects <b>encryption, integrity, authentication</b>; encrypts URL, document, forms, cookies, headers. Order: <b>TCP → TLS handshake → HTTP</b>. Close with <code>close_notify</code>; an unexpected TCP close → security warning.',
    ])}
    ${t(['Handshake phase', 'Messages (* = optional)'], [
      ['1', 'client_hello, server_hello'],
      ['2', 'certificate*, server_key_exchange*, certificate_request*, server_hello_done'],
      ['3', 'certificate*, client_key_exchange, certificate_verify*'],
      ['4', 'change_cipher_spec, finished (both sides)'],
    ])}`, 'Ch 17'),
];

const OWASP = t(['Lecture', 'Mapping stated in the slides'], [
  ['L6 Access control', 'A01:2025 Broken Access Control (also A01:2021)'],
  ['L7 Authentication', 'A07:2025 Authentication Failures (historical A07:2021)'],
  ['L8 Misconfiguration', 'A02:2025 Security Misconfiguration (historical A05:2021)'],
  ['L9 Cryptographic failures', 'A04:2025 Cryptographic Failures (historical A02:2021)'],
  ['L10 SSRF', 'CWE-918; under A01:2025 (was A10:2021; A10:2025 is a different category)'],
]);
const LETTERS = t(['Letter', 'SQLMap technique', 'Signal'], [
  ['B', 'Boolean-based blind', 'True/false response differences'],
  ['E', 'Error-based', 'Database errors carry output'],
  ['U', 'UNION query-based', 'Results in the normal page'],
  ['S', 'Stacked queries', 'Extra statements after the original'],
  ['T', 'Time-based blind', 'Delay is the true/false signal'],
  ['Q', 'Inline queries', 'Subquery inside the original'],
]);
const MODES = t(['', 'ECB', 'CBC', 'CBC-CTS', 'CTR', 'XTS-AES'], [
  ['Chaining', 'No', 'Yes', 'Yes', 'No', 'No (tweak)'],
  ['Parallel', 'Yes', 'Dec only', 'Dec only', 'Yes', 'Yes'],
  ['IV / nonce', 'No', 'IV', 'IV', 'Nonce', 'Sector #'],
  ['Expansion', 'Padding', '≤ 1 block', 'None', 'None', 'None'],
  ['Pattern leak', '<b>Yes</b>', 'No', 'No', 'No', 'No'],
  ['Malleable', 'No', 'No', 'No', '<b>Yes</b>', 'No'],
  ['Needs MAC', 'No', 'No', 'No', '<b>Yes</b>', 'No'],
  ['Best for', 'One block', 'General', 'Fixed size', 'Speed', 'Disks'],
]);
const LUKS = t(['', 'LUKS1', 'LUKS2'], [
  ['Year', '2004', '2018'],
  ['Key slots', '8 fixed', 'Up to 32'],
  ['KDF', 'PBKDF2 (HMAC-SHA1)', 'Argon2id default (+ PBKDF2)'],
  ['Metadata', 'Binary header', 'Binary header + JSON'],
  ['Redundancy / checksum', 'No / no', 'Two copies / SHA-256'],
  ['Online reencryption', 'No', 'Yes'],
  ['Tokens, detachable header', 'No, partial', 'Yes, full'],
]);
const CONFUSED = t(['Easily confused', 'The difference'], [
  ['Threat vs vulnerability', 'Who/what can harm vs the weakness used'],
  ['Authentication vs authorization', 'Who are you? vs may you do this to this object?'],
  ['Stored vs reflected XSS', 'Persistence vs the matching response; a rerun after refresh isn’t proof of storage'],
  ['Encode vs sanitize', 'Show exactly as typed vs keep allowed markup'],
  ['Prepared statement vs access check', 'Stops injection vs stops cross-user reads'],
  ['--level vs --risk', 'Breadth of tests vs more dangerous test families'],
  ['Directory listing vs file retrieval', 'Names vs bytes: disabling one doesn’t stop the other'],
  ['Hashing vs encryption vs encoding', 'One-way verifier vs key-recoverable vs format only'],
  ['SSRF vs XSS', 'Server sends the request vs browser runs the code'],
  ['CTR vs XTS tampering', 'Precise bit flip vs undetected garbage block'],
  ['MK vs passphrase', 'Encrypts the disk vs only unwraps the MK'],
]);

// Topics the student marked "Shaky" or "Getting there" on their sheets (this browser only).
function shakyHTML() {
  const conf = getConf();
  const weak = TOPICS.filter((t) => conf[t.id] === 'shaky' || conf[t.id] === 'ok')
    .sort((a, b) => (conf[a.id] === 'shaky' ? 0 : 1) - (conf[b.id] === 'shaky' ? 0 : 1) || a.lecture - b.lecture);
  if (!weak.length) return `<p class="rv-shaky rv-shaky--empty">Tip: rate each lecture with “How sure are you?” at the bottom of its page. Your shaky ones will be listed here first.</p>`;
  return `<div class="rv-shaky"><strong>Revise these first</strong> (your own ratings):
    ${weak.map((t) => `<a class="conf-tag conf-${conf[t.id]}" href="#/sheet/${t.id}">L${t.lecture} ${esc(t.short)}</a>`).join(' ')}</div>`;
}

export function renderReview(main) {
  main.innerHTML = `
  <article class="review">
    <header class="rv-head">
      <a class="back" href="#/">← Map</a>
      <h1>Night before the exam</h1>
      <p>12 lectures + Chapter 17 (TLS) in one place: the facts worth remembering, not whole lectures. Each title opens the full page.</p>
      <button class="btn btn--primary" type="button" data-print>Print or save as PDF</button>
      <a class="btn" href="#/connections">Ideas that cross lectures</a>
    </header>
    ${shakyHTML()}
    <div class="rv-grid">
      ${LECTURES.map((l) => `
        <section class="rv-card">
          <h2><a href="#/sheet/${l.id}"><span>${esc(l.badge || ('L' + l.n))}</span>${esc(l.title)}</a></h2>
          <p class="rv-mem">${esc(l.memory)}</p>
          ${l.body}
        </section>`).join('')}
    </div>
    <h2 class="rv-h">Tables to know</h2>
    <div class="rv-grid rv-grid--tables">
      <section class="rv-card"><h3>OWASP mappings</h3>${OWASP}</section>
      <section class="rv-card"><h3>SQLMap technique letters (L5)</h3>${LETTERS}</section>
      <section class="rv-card"><h3>Block cipher modes (L11)</h3>${MODES}</section>
      <section class="rv-card"><h3>LUKS1 vs LUKS2 (L12)</h3>${LUKS}</section>
    </div>
    <section class="rv-card rv-wide"><h3>Easily confused</h3>${CONFUSED}</section>
    <p class="rv-foot">From the CCY3101 lectures. If anything here disagrees with the slides, the slides win.</p>
  </article>`;
  main.querySelector('[data-print]').addEventListener('click', () => window.print());
}
