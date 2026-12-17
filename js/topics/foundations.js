// Sheet: What is web security? Assets, threats, trust boundaries (Lecture 1).
import { buildSheet, note, code, mistakes } from '../lib/sheet.js';
import { $, $$, esc } from '../lib/util.js';

const d = (t) => `<span class="u-data">${esc(t)}</span>`;
const c = (t) => `<span class="u-code">${esc(t)}</span>`;
const ALI = { kind: 'student', name: 'Ali' };
const term = (t) => `<span class="term">${t}</span>`;

// ------------------------------------------------------------- follow the request (everyone)
const journey = {
  aside: 'One request through a campus portal, then the six words we use all semester',
  nodes: [
    { id: 'client', kind: 'student', name: 'Browser', sub: 'untrusted user device', zone: 'client' },
    { id: 'app', kind: 'server', name: 'Web application', sub: 'session checks, rules', zone: 'server' },
    { id: 'db', kind: 'database', name: 'Student database', sub: 'profiles, grades', zone: 'internal' },
  ],
  wires: { 'client-app': 'B1: public input', 'app-db': 'B2: privileged data' },
  flows: [
    {
      id: 'normal', label: 'One request', tone: 'good', cast: { client: ALI },
      intro: 'Ali opens the grades page. Watch what each part checks. A <b>trust boundary</b> (B1, B2) is where data moves between parts with different privileges.',
      steps: [
        { from: 'client', to: 'app', kind: 'req', title: '1. The browser sends a request', by: 'client', say: 'My grades, please. Here’s my session cookie.',
          text: 'Crossing <b>B1</b>: from now on, everything the browser sent is <b>untrusted</b>, even fields the page hid or checked.',
          inside: { label: 'Request', code: `GET /grades\nCookie: session=${d('7f3a…')}` } },
        { at: 'app', kind: 'req', title: '2. Who are you?', say: 'The session is valid: this is Ali. That’s <b>authentication</b>.' },
        { at: 'app', kind: 'req', title: '3. May you?', say: 'Ali may see Ali’s own record. That’s <b>authorization</b>.' },
        { from: 'db', to: 'app', kind: 'res', title: '4. The database returns authorized data', by: 'db', mood: 'calm', say: 'Only Ali’s rows.',
          text: 'Crossing <b>B2</b> into privileged data: the query is parameterized.' },
        { from: 'app', to: 'client', kind: 'res', title: '5. Encoded, over HTTPS', by: 'client', tone: 'good', say: 'My grades. Every part checked the data on the way.',
          verdict: { tone: 'good', text: 'Security checks follow the data: identity at B1, permission for the object, safe access at B2, safe output.' } },
      ],
    },
    {
      id: 'window', label: 'The unlocked window', tone: 'bad', cast: { client: { kind: 'attacker', name: 'Unauthorized user' } },
      intro: 'At home: a laptop, an unlocked window, a burglar. In a web app it’s the same story with different nouns. Each step names one of the <b>six terms</b>.',
      steps: [
        { at: 'db', kind: 'res', title: 'Asset', by: 'db', mood: 'calm', say: 'Student records: something valuable that needs protection.',
          text: `${term('Asset')} At home: the laptop. Here: student records.` },
        { at: 'app', kind: 'atk', title: 'Vulnerability', mood: 'worried', say: 'I never check whose record is requested.',
          text: `${term('Vulnerability')} A weakness that can be used. At home: the unlocked window. Here: a missing access check.` },
        { at: 'client', kind: 'atk', title: 'Threat', mood: 'sly', say: 'I’d like to see records that aren’t mine.',
          text: `${term('Threat')} A circumstance or actor capable of causing harm. At home: someone seeking valuables. Here: an unauthorized user.` },
        { from: 'client', to: 'app', kind: 'atk', title: 'Attack', by: 'client', mood: 'sly', say: 'Give me student 3’s record.',
          text: `${term('Attack')} An attempt to exploit the weakness. At home: entering through the window.`,
          inside: { label: 'Request', code: `GET /record?id=${c('3')}` } },
        { from: 'app', to: 'client', kind: 'atk', title: 'Risk', by: 'client', mood: 'happy', tone: 'bad', say: 'Got it.',
          text: `${term('Risk')} The possibility and consequence of harm: <b>Likelihood × Impact</b>. The same bug matters more in a banking portal than in a blog.`,
          verdict: { tone: 'bad', text: 'Confidentiality failure: a private record reached the wrong person.' } },
      ],
    },
    {
      id: 'fixed', label: 'With controls', tone: 'fix', cast: { client: { kind: 'attacker', name: 'Unauthorized user' } },
      intro: 'A <b>control</b> is a safeguard that prevents, detects or limits harm. <b>Defense in depth</b>: several layers, each against a different failure.',
      steps: [
        { from: 'client', to: 'app', kind: 'atk', title: 'Layer 1: HTTPS', by: 'client', mood: 'sly', say: 'Same request: student 3’s record.',
          text: 'The request travels over HTTPS: nobody on the network can read or change it.' },
        { at: 'app', kind: 'res', title: 'Layers 2–3: authenticate, then authorize', mood: 'calm', tone: 'good', say: 'You’re signed in, but record 3 isn’t yours. Denied.',
          text: `${term('Control')} At home: a lock and an alarm. Here: <b>server-side authorization</b>.` },
        { at: 'db', kind: 'res', title: 'Layer 4: parameterized queries', by: 'db', mood: 'calm', say: 'Even allowed queries can’t be rewritten by input.' },
        { at: 'app', kind: 'res', title: 'Layer 5: logging', mood: 'calm', tone: 'good', say: 'I record the denied attempt, so someone can notice and respond.',
          verdict: { tone: 'good', text: 'Each layer addresses a different failure mode. Repeating the same weak check isn’t depth.' } },
      ],
    },
  ],
  takeaway: { title: 'The big idea', text: 'Security begins by <b>drawing the system</b> and <b>questioning its trust</b>: what is valuable (assets), where data crosses into a different trust level (boundaries), and which check belongs there (controls).' },
};

// ------------------------------------------------------------- try it: impact explorer
const INCIDENTS = [
  { t: 'A public link reveals a private transcript', cia: ['C'], asset: 'Transcript (personal data)', ctrl: 'Authorization on every record' },
  { t: 'An attacker changes the bank account used for refunds', cia: ['I'], asset: 'Payment details', ctrl: 'Server-side authorization, audit records' },
  { t: 'A search request makes the server freeze', cia: ['A'], asset: 'Service availability', ctrl: 'Rate and resource limits, monitoring' },
  { t: 'A stolen administrator session', cia: ['C', 'I', 'A'], asset: 'Everything the admin can reach', ctrl: 'Strong authentication, session controls, least privilege' },
  { t: '“Your password has changed. Your courses are gone.”', cia: ['I', 'A'], asset: 'Identity, course records, registration', ctrl: 'Secure recovery, authorization, backups' },
];
const SYSTEMS = { blog: { name: 'A personal blog', impact: 1, why: 'Only public posts and one author account.' }, portal: { name: 'A university portal', impact: 2, why: 'Grades and personal data of thousands of students.' }, bank: { name: 'A banking portal', impact: 3, why: 'Money, identities and legal obligations.' } };
const tryIt = {
  intro: 'Click around. Nothing to get wrong here',
  html: `
  <div class="guided">
    <ol class="g-steps">
      <li data-step="1"><span class="n">1</span><div><p>Click three different <strong>incidents</strong>.</p><p>See which part of CIA each one hurts.</p></div></li>
      <li data-step="2"><span class="n">2</span><div><p>Click the <strong>stolen administrator session</strong>.</p><p>Real incidents often hit all three at once.</p></div></li>
      <li data-step="3"><span class="n">3</span><div><p>Move the <strong>same bug</strong> between systems.</p><p>Risk depends on context: same bug, different harm.</p></div></li>
    </ol>
    <div class="stage">
      <div class="code-label">Incidents</div>
      <div class="inc-list">${INCIDENTS.map((x, i) => `<button type="button" class="inc" data-i="${i}">${esc(x.t)}</button>`).join('')}</div>
      <div class="cia" data-cia>
        <div data-k="C"><b>C</b>onfidentiality<small>Who can read it?</small></div>
        <div data-k="I"><b>I</b>ntegrity<small>Who can change it?</small></div>
        <div data-k="A"><b>A</b>vailability<small>Can people use it?</small></div>
      </div>
      <div data-inc-say aria-live="polite"></div>
      <div class="code-label" style="margin-top:1.4rem">Same bug, different system: a missing access check</div>
      <div class="mode-switch" role="group" aria-label="System">${Object.entries(SYSTEMS).map(([k, s], i) => `<button type="button" data-s="${k}" aria-pressed="${i === 1}">${s.name}</button>`).join('')}</div>
      <div class="risk" data-risk></div>
    </div>
  </div>`,
  mount(el) {
    const steps = $$('[data-step]', el);
    const done = new Set();
    const seen = new Set();
    const sysSeen = new Set(['portal']);
    const mark = () => {
      const now = [1, 2, 3].find((n) => !done.has(n));
      steps.forEach((li) => {
        const n = Number(li.dataset.step);
        li.classList.toggle('is-done', done.has(n)); li.classList.toggle('is-now', n === now);
        $('.n', li).textContent = done.has(n) ? '✓' : n;
      });
    };
    $$('[data-i]', el).forEach((b) => b.addEventListener('click', () => {
      const x = INCIDENTS[Number(b.dataset.i)];
      $$('[data-i]', el).forEach((y) => y.classList.toggle('is-on', y === b));
      $$('[data-k]', el).forEach((k) => k.classList.toggle('is-hit', x.cia.includes(k.dataset.k)));
      $('[data-inc-say]', el).innerHTML = `<div class="verdict verdict--${x.cia.length > 1 ? 'bad' : 'ok'}">${x.cia.length === 3 ? 'All three: C, I and A.' : `Mostly ${x.cia.map((k) => ({ C: 'confidentiality', I: 'integrity', A: 'availability' })[k]).join(' and ')}.`}<small><b>Asset:</b> ${esc(x.asset)}. <b>A useful control:</b> ${esc(x.ctrl)}.</small></div>`;
      seen.add(b.dataset.i);
      if (seen.size >= 3) done.add(1);
      if (x.cia.length === 3) done.add(2);
      mark();
    }));
    const paintRisk = (k) => {
      const s = SYSTEMS[k];
      const like = 2; // the same reachable bug, same difficulty
      const r = like * s.impact;
      $('[data-risk]', el).innerHTML = `
        <div class="risk-row"><span>Likelihood</span><i style="--v:${like / 3}"></i><small>same bug, equally reachable</small></div>
        <div class="risk-row"><span>Impact</span><i style="--v:${s.impact / 3}"></i><small>${esc(s.why)}</small></div>
        <div class="risk-row is-total"><span>Risk</span><i style="--v:${r / 9}"></i><small>Likelihood × Impact = ${['', 'low', 'medium', 'high'][Math.min(3, Math.ceil(r / 2))]}</small></div>`;
    };
    $$('[data-s]', el).forEach((b) => b.addEventListener('click', () => {
      $$('[data-s]', el).forEach((y) => y.setAttribute('aria-pressed', y === b));
      paintRisk(b.dataset.s); sysSeen.add(b.dataset.s);
      if (sysSeen.size >= 2) done.add(3);
      mark();
    }));
    paintRisk('portal'); mark();
  },
};

// ------------------------------------------------------------- for the exam
const assets = {
  key: 'assets', title: 'Assets and terms', sub: 'what we protect, and the six words',
  html: `
    <p><strong>Definition:</strong> web security protects the data, identities, operations and users of a web system across the browser, network, server and supporting services. A web page is only the visible part: behind forms and buttons sit JavaScript, HTTP endpoints, sessions, authorization rules, databases and dependencies. <strong>Security depends on every connection between these parts.</strong></p>
    <h3>Assets</h3>
    <div class="two-col">
      <div class="note"><span class="note-t">Information assets</span><p>Credentials and session tokens; personal and financial data; grades and course records; source code and configuration.</p></div>
      <div class="note"><span class="note-t">Operational assets</span><p>Service availability; correct business processes; institutional reputation; user trust.</p></div>
    </div>
    <p>Precise question: which asset would cause meaningful harm if someone <em>read</em> it, <em>changed</em> it, or made it <em>unavailable</em>?</p>
    <h3>Six terms for the whole semester</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Term</th><th>Meaning</th><th>At home</th><th>In a web app</th></tr></thead>
      <tbody>
        <tr><td><strong>Asset</strong></td><td>Something valuable that needs protection</td><td>A laptop</td><td>Student records</td></tr>
        <tr><td><strong>Vulnerability</strong></td><td>A weakness that can be used or triggered</td><td>Unlocked window</td><td>Missing access check</td></tr>
        <tr><td><strong>Threat</strong></td><td>A circumstance or actor capable of causing harm</td><td>A person seeking valuables</td><td>Unauthorized user</td></tr>
        <tr><td><strong>Attack</strong></td><td>An attempt to exploit a weakness</td><td>Entry through the window</td><td>Request another student’s record</td></tr>
        <tr><td><strong>Control</strong></td><td>A safeguard that prevents, detects or limits harm</td><td>A lock and alarm</td><td>Server-side authorization</td></tr>
        <tr><td><strong>Risk</strong></td><td>The possibility and consequence of harm</td><td colspan="2">Related to the others, but not the same thing</td></tr>
      </tbody>
    </table></div>
    <h3>Risk = Likelihood × Impact</h3>
    <p>Likelihood ≈ the vulnerability: can an attacker reach it, how hard is it, do controls exist? Impact ≈ asset × threat: which assets, how many users, can we recover? <strong>Risk is contextual</strong>: the same bug has different consequences in a blog and a banking portal.</p>`,
};

const cia = {
  key: 'cia', title: 'CIA and harm', sub: 'classify the impact',
  html: `
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Goal</th><th>Question</th><th>Failure examples</th><th>Useful controls</th></tr></thead>
      <tbody>
        <tr><td><strong>Confidentiality</strong></td><td>Can only authorized people and systems read it?</td><td>Profile URL reveals another student’s data; session token in a public log; backup file exposes DB passwords</td><td>Authentication and authorization; encryption in transit and at rest; careful logging and secrets</td></tr>
        <tr><td><strong>Integrity</strong></td><td>Can we prevent or detect unauthorized changes?</td><td>A student changes a grade request; a script changes payment details; an update from an untrusted source</td><td>Server-side authorization; validation and safe DB operations; digital signatures and audit records</td></tr>
        <tr><td><strong>Availability</strong></td><td>Can authorized users access it when needed?</td><td>One expensive request exhausts the server; a dependency outage blocks logins; ransomware</td><td>Rate and resource limits; redundancy and tested recovery; monitoring and incident response</td></tr>
      </tbody>
    </table></div>
    <p>Confidentiality follows the data wherever it travels. Integrity covers data, code, configuration and decisions. A secure service must also remain dependable.</p>
    <h3>Classify the impact (lecture answers)</h3>
    <ol>
      <li>A public link reveals a private transcript → <strong>confidentiality</strong>.</li>
      <li>An attacker changes the refund bank account → <strong>integrity</strong>.</li>
      <li>A search request freezes the server → <strong>availability</strong>.</li>
      <li>A stolen administrator session → <strong>all three</strong>.</li>
    </ol>
    <h3>Beyond CIA</h3>
    <p><strong>Authenticity</strong> (is this user or server who it claims to be?), <strong>accountability</strong> (can we trace an important action?), <strong>privacy</strong> (do we collect and expose only appropriate personal data?), <strong>safety</strong> (could a digital failure cause physical harm?).</p>
    <h3>Where harm comes from</h3>
    <div class="two-col">
      <div class="note note--red"><span class="note-t">Intentional</span><p>External attackers, dishonest insiders, fraud and abuse, automated bots.</p></div>
      <div class="note"><span class="note-t">Unintentional</span><p>Programming mistakes, misconfiguration, dependency failures, accidental disclosure.</p></div>
    </div>
    <p>Security engineering must handle mistakes as well as attackers.</p>`,
};

const boundaries = {
  key: 'boundaries', title: 'Surface and boundaries', sub: 'where data enters and trust changes',
  html: `
    <p><strong>Attack surface:</strong> the reachable places where data enters, code runs, identities are accepted, or sensitive actions occur. Pages, forms, URLs, headers, cookies, uploads; APIs, mobile clients, admin functions, background jobs; authentication, password recovery, third-party sign-in; dependencies, cloud storage, email, deployment settings. <strong>You cannot protect an interface you don’t know exists.</strong></p>
    <p><strong>Trust boundary:</strong> a point where data or control moves between components with different privileges, owners, assumptions or levels of trust. At each one ask: who produced this data? What can the receiver safely assume? Which identity and permission checks belong here? How could a failed dependency affect the system?</p>
    ${note('Course rule', '<p>Treat browser-controlled data as <strong>untrusted</strong> when it reaches the server, even when the interface hides or validates the field.</p>', 'amber')}
    <h3>Trust boundaries in a campus portal</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Boundary</th><th>Between</th><th>What crosses</th></tr></thead>
      <tbody>
        <tr><td><strong>B1</strong></td><td>Untrusted browser → web application</td><td>Public input and identity</td></tr>
        <tr><td><strong>B2</strong></td><td>Web application → student database</td><td>Privileged data access</td></tr>
        <tr><td><strong>B3</strong></td><td>Web application → email provider</td><td>Third-party dependency (reset links)</td></tr>
      </tbody>
    </table></div>
    <h3>Walk through one request</h3>
    <ol>
      <li>The browser sends a session cookie and a page request.</li>
      <li>The server validates the session and identifies the student.</li>
      <li>The server checks permission for the requested record.</li>
      <li>The database returns the authorized data.</li>
      <li>The server encodes the result and sends an HTTPS response.</li>
    </ol>
    <p><strong>Authentication</strong> answers “Who are you?”. <strong>Authorization</strong> answers “May you perform this action on this object?”.</p>
    <h3>Case study: password reset</h3>
    <p>The user submits an email → the app creates a reset token → an email provider delivers a link (B3) → the browser returns the token → the server accepts a new password. Ask: what could leak? What could be modified? Which step proves identity? When should the token expire? (Lecture 7 answers these.)</p>`,
};

const controls = {
  key: 'controls', title: 'Controls', sub: 'defense in depth, two views',
  html: `
    <div class="two-col">
      <div class="note note--green"><span class="note-t">Prevent</span><p>Authenticate identities; authorize every sensitive action; validate and encode data; use encrypted channels.</p></div>
      <div class="note"><span class="note-t">Detect and recover</span><p>Record useful security events; monitor unusual behavior; limit damage and isolate failures; tested backups and response plans.</p></div>
    </div>
    <p>A control should address a <strong>stated threat to a stated asset</strong>.</p>
    <h3>Defense in depth</h3>
    <ol>
      <li>The browser sends the request over HTTPS.</li>
      <li>The server authenticates the session.</li>
      <li>Authorization protects the requested object.</li>
      <li>Parameterized queries protect the database operation.</li>
      <li>Logging records the sensitive action.</li>
    </ol>
    <p>Each layer addresses a different failure mode. Repeating the same weak check does not create useful depth.</p>
    <h3>Two views of the same system</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>The attacker asks</th><th>The defender asks</th></tr></thead>
      <tbody>
        <tr><td>What can I reach?</td><td>Which assets matter most?</td></tr>
        <tr><td>What does the system trust?</td><td>Where does untrusted data enter?</td></tr>
        <tr><td>Which check can I bypass?</td><td>Which checks must always hold?</td></tr>
        <tr><td>How can small weaknesses connect?</td><td>How will we detect and recover?</td></tr>
      </tbody>
    </table></div>
    <p>Think like an attacker to test assumptions; act like a defender to reduce risk. For every vulnerability this semester: <strong>discover, explain, repair, retest</strong>.</p>`,
};

const deep = {
  mistakes: [
      ['Threat vs vulnerability', 'The threat is who/what can cause harm; the vulnerability is the weakness they use.'],
      ['Vulnerability vs risk', 'The weakness exists either way; risk depends on likelihood and on the asset’s impact.'],
      ['Authentication vs authorization', '“Who are you?” vs “May you do this to this object?”.'],
      ['Hidden field = trusted', 'Anything from the browser is untrusted at the server, hidden or not.'],
      ['More of the same check = depth', 'Depth means different layers against different failures.'],
  ],
  questions: [
      { q: 'Which failure would affect students most during registration week: reading another profile, changing grades, a day offline, or passwords sent unencrypted?', a: 'More than one answer can be good: it depends on the asset, the users, the timing and the impact. During registration week, availability (a day offline) hits everyone at once; changed grades are an integrity failure.', suggested: true },
      { q: 'What part of a web application do you trust most, and what evidence would change your answer?', a: 'There is no single answer; the point is to name the evidence. Trust server-side checks you can verify, never browser-controlled data, and change your answer if a check can be bypassed.', suggested: true },
      { q: 'Exit ticket: for one web app you used today, write one asset, one trust boundary, one plausible threat and one control.', a: 'Example for a food-delivery app: <i>asset</i>: saved payment tokens; <i>boundary</i>: the app server → the payment service; <i>threat</i>: an attacker reading another customer’s order history; <i>control</i>: server-side authorization on every order request.', suggested: true },
  ],
  beyond: `<p><strong>Not in the slides:</strong> a common way to list threats at each trust boundary is <strong>STRIDE</strong>: Spoofing (authenticity), Tampering (integrity), Repudiation (accountability), Information disclosure (confidentiality), Denial of service (availability), Elevation of privilege (authorization). Notice how it lines up with CIA and the “beyond CIA” goals from the lecture.</p>`,
};

export async function render(body, topic) {
  buildSheet(body, topic, {
    journey,
    tryIt,
    exam: [assets, cia, boundaries, controls],
    deep,
    memory: 'Security begins by drawing the system and questioning its trust.',
  });
}
