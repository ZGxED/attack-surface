// Sheet: Cross-site scripting (Lecture 3).
import { buildSheet, note, code, mistakes } from '../lib/sheet.js';
import { $, $$, esc } from '../lib/util.js';

const d = (t) => `<span class="u-data">${esc(t)}</span>`;
const c = (t) => `<span class="u-code">${esc(t)}</span>`;
const PAYLOAD = 'Sam <img src=x onerror=alert(origin)>';
const ENCODED = 'Sam &lt;img src=x onerror=alert(origin)&gt;';
const ALI = { kind: 'student', name: 'Ali' };
const SAM = { kind: 'student', name: 'Sam' };
const ATK = { kind: 'attacker', name: 'Attacker' };

// ------------------------------------------------------------- follow the request (everyone)
const storeSteps = (who, nick, isAtk) => [
  { at: 'client', kind: isAtk ? 'atk' : 'req', title: `${who.name} sets a nickname`, mood: isAtk ? 'sly' : 'happy',
    say: isAtk ? 'My nickname has a little HTML hidden in it.' : 'My nickname is <code>Sam</code>.',
    inside: { label: 'The profile form', code: `nickname: ${d(nick)}` } },
  { from: 'client', to: 'server', kind: isAtk ? 'atk' : 'req', title: 'The form is sent', by: 'client', mood: isAtk ? 'sly' : 'happy',
    say: 'Save my nickname, please.',
    inside: { label: 'The HTTP request', code: `POST /profile\n\nnickname=${d(nick)}` } },
  { from: 'server', to: 'db', kind: isAtk ? 'atk' : 'req', title: 'The nickname is saved', by: 'server',
    say: 'Saved! I’ll show it on the class page.',
    text: isAtk ? 'The value is now <b>stored</b>. Every later visitor will receive it. Storage is what makes this <b>stored XSS</b>.' : '',
    inside: { label: 'Saved in the database', code: `nickname = ${d(nick)}` } },
];
const viewSteps = (nick, mode) => [
  { from: 'client', to: 'server', kind: 'req', title: 'Later, Ali opens the class page', by: 'client', cast: { client: ALI },
    say: 'Let me see who is in my class.',
    inside: { label: 'The HTTP request', code: 'GET /class\nCookie: session=7f3a…' } },
  { from: 'db', to: 'server', kind: 'res', title: 'The saved nickname comes back', by: 'db', mood: 'calm',
    say: 'Here are the members’ nicknames.',
    inside: { label: 'From the database', code: `nickname = ${d(nick)}` } },
  mode === 'fix'
    ? { at: 'server', kind: 'res', title: 'The server encodes it for HTML', mood: 'calm', tone: 'good',
        say: 'I turn &lt; and &gt; into <code>&amp;lt;</code> and <code>&amp;gt;</code>, so the browser shows them as plain text.',
        text: 'This is <b>output encoding</b>, done for the place the value lands: between HTML tags.',
        inside: { label: 'The HTML it builds', code: `&lt;li&gt;${d(ENCODED)}&lt;/li&gt;` } }
    : { at: 'server', kind: mode === 'atk' ? 'atk' : 'res', title: 'The server glues it into the page',
        say: 'I’ll paste the nickname straight into my HTML.',
        text: mode === 'atk' ? 'Red marks the part of the nickname that the browser will read as HTML <b>markup</b>, not as text.' : 'A plain name is just text between the tags.',
        inside: { label: 'The HTML it builds', code: mode === 'atk' ? `&lt;li&gt;${d('Sam ')}${c('<img src=x onerror=alert(origin)>')}&lt;/li&gt;` : `&lt;li&gt;${d(nick)}&lt;/li&gt;` } },
  { from: 'server', to: 'client', kind: mode === 'atk' ? 'atk' : 'res', title: 'The page travels to Ali', by: 'server',
    say: 'Here is your class page.' },
  mode === 'atk'
    ? { at: 'client', kind: 'atk', title: 'Ali’s browser runs the attacker’s code', mood: 'shocked', tone: 'bad',
        say: 'A pop-up?! Code I never wrote just ran on my page.',
        text: 'The browser sees an <code>&lt;img&gt;</code> tag. The image <code>x</code> fails to load, so <code>onerror</code> runs. That script runs <b>as Ali, inside the portal’s origin</b>: it can read the page and do anything the page can do.',
        verdict: { tone: 'bad', text: 'Stored XSS: the attacker’s text became code in someone else’s browser.' } }
    : { at: 'client', kind: 'res', title: mode === 'fix' ? 'Ali sees the nickname as text' : 'Ali sees the class list', tone: 'good',
        say: mode === 'fix' ? 'Someone has a weird nickname with &lt;img&gt; in it. Nothing ran.' : 'There’s Sam in my class.',
        inside: { label: 'What Ali sees on screen', code: esc(mode === 'fix' ? `• ${PAYLOAD}` : '• Sam') },
        verdict: { tone: 'good', text: mode === 'fix' ? 'Attack blocked: the tags show as text. And normal nicknames still look normal.' : 'Normal: the nickname is shown as text.' } },
];

const storedJourney = {
  nodes: [
    { id: 'client', kind: 'student', name: 'Browser', sub: 'the course portal', zone: 'client' },
    { id: 'server', kind: 'server', name: 'Web app', sub: 'builds the HTML', zone: 'server' },
    { id: 'db', kind: 'database', name: 'Database', sub: 'saved profiles', zone: 'internal' },
  ],
  wires: { 'client-server': 'B1 (HTTPS)', 'server-db': 'B2' },
  flows: [
    { id: 'normal', label: 'Normal', tone: 'good', cast: { client: SAM },
      intro: 'Sam sets a nickname. Later, classmate Ali opens the class page and sees it.',
      steps: [...storeSteps(SAM, 'Sam', false), ...viewSteps('Sam', 'normal')] },
    { id: 'attack', label: 'The attack', tone: 'bad', cast: { client: ATK },
      intro: 'Same portal, same code. This time the nickname carries a tiny piece of HTML.',
      steps: [...storeSteps(ATK, PAYLOAD, true), ...viewSteps(PAYLOAD, 'atk')] },
    { id: 'fixed', label: 'With the fix', tone: 'fix', cast: { client: ATK },
      intro: 'The same trick again, but the server now encodes the nickname before putting it in the page.',
      steps: [...storeSteps(ATK, PAYLOAD, true), ...viewSteps(PAYLOAD, 'fix')] },
  ],
  takeaway: { title: 'How to stop it', text: 'Treat what users typed as <b>text</b>, never as code. Encode it for the place it lands (or use <code>textContent</code>), and sanitize with a library only when some HTML is really allowed.' },
};

// Reflected: the value travels in a request and comes straight back in that same response.
const TERM = 'networks';
const reflectSteps = (mode) => {
  const atk = mode !== 'normal';
  const val = atk ? PAYLOAD.replace('Sam ', '') : TERM;
  return [
    ...(atk ? [
      { at: 'atk', kind: 'atk', title: 'The attacker builds a link', mood: 'sly',
        say: 'A search link to the real portal, with HTML hidden in the search term.',
        inside: { label: 'The crafted link', code: `https://portal.example.edu/search?q=${c(val)}` } },
      { from: 'atk', to: 'client', kind: 'atk', title: 'Ali is tricked into clicking it', by: 'client', cast: { client: ALI }, mood: 'happy',
        say: 'A link to our own portal? Looks safe.',
        text: 'Reflected XSS needs the <b>victim</b> to send the request, usually by clicking a crafted link. Nothing is saved anywhere.' },
    ] : []),
    { from: 'client', to: 'server', kind: atk ? 'atk' : 'req', title: atk ? 'Ali’s browser sends the search' : 'Ali searches', by: 'client',
      say: atk ? 'Search for… whatever the link said.' : `Search for <code>${TERM}</code>.`,
      inside: { label: 'The HTTP request (shown decoded)', code: `GET /search?q=${atk ? c(val) : d(val)}\nCookie: session=7f3a…` } },
    mode === 'fix'
      ? { at: 'server', kind: 'res', title: 'The server encodes the term', mood: 'calm', tone: 'good',
          say: 'I encode the search term for HTML before I echo it.',
          inside: { label: 'The HTML it builds', code: `&lt;h2&gt;Results for ${d(esc(val))}&lt;/h2&gt;` } }
      : { at: 'server', kind: atk ? 'atk' : 'res', title: 'The server echoes the term', mood: atk ? 'happy' : 'calm',
          say: 'I put the search term straight into the heading.',
          text: atk ? 'The value is in <b>the response to this same request</b>: that is what makes it <b>reflected</b>.' : '',
          inside: { label: 'The HTML it builds', code: `&lt;h2&gt;Results for ${atk ? c(val) : d(val)}&lt;/h2&gt;` } },
    { from: 'server', to: 'client', kind: atk && mode !== 'fix' ? 'atk' : 'res', title: 'The response comes back', by: 'server', say: 'Here are your results.' },
    mode === 'atk'
      ? { at: 'client', kind: 'atk', title: 'The script runs in Ali’s session', mood: 'shocked', tone: 'bad',
          say: 'A pop-up on the search page?!',
          verdict: { tone: 'bad', text: 'Reflected XSS: request → matching response, nothing stored. A refresh runs it again, which does not make it stored.' } }
      : { at: 'client', kind: 'res', title: mode === 'fix' ? 'The term shows as text' : 'Ali sees the results', tone: 'good',
          say: mode === 'fix' ? 'The heading shows the odd search term as text. Nothing ran.' : `Results for ${TERM}.`,
          verdict: { tone: 'good', text: mode === 'fix' ? 'Encoded for the HTML body, the same value stays data.' : 'Normal: the term is shown as text.' } },
  ];
};
const reflectedJourney = {
  nodes: [
    { id: 'atk', kind: 'attacker', name: 'Attacker', sub: 'sends a link', zone: 'attacker' },
    { id: 'client', kind: 'student', name: 'Browser', sub: 'Ali’s session', zone: 'client' },
    { id: 'server', kind: 'server', name: 'Web app', sub: 'search page', zone: 'server' },
  ],
  wires: { 'atk-client': 'a crafted link', 'client-server': 'B1 (HTTPS)' },
  flows: [
    { id: 'normal', label: 'Normal', tone: 'good', cast: { client: ALI }, intro: 'Ali searches the portal. The search term is shown back in the results heading.', steps: reflectSteps('normal') },
    { id: 'attack', label: 'The attack', tone: 'bad', cast: { client: ALI }, intro: 'The attacker can’t touch the server’s data, so they get Ali to send the request for them.', steps: reflectSteps('atk') },
    { id: 'fixed', label: 'With the fix', tone: 'fix', cast: { client: ALI }, intro: 'Same link, but the server encodes the term for the HTML body before echoing it.', steps: reflectSteps('fix') },
  ],
  takeaway: { title: 'How to stop it', text: 'Encode the echoed value for where it lands (here: HTML body), or render it with a safe text API. Validating the expected shape of a search term helps, but encoding at the sink is the fix.' },
};

// DOM: the page's own JavaScript moves attacker data into a dangerous sink, in the browser.
const SECTION = 'Profile';
const JS_BAD = `const tab = decodeURIComponent(location.hash.slice(1));\ntitle.<span class="u-code">innerHTML</span> = 'Section: ' + tab;`;
const JS_GOOD = `const tab = decodeURIComponent(location.hash.slice(1));\ntitle.<span class="hl-good">textContent</span> = 'Section: ' + tab;`;
const domSteps = (mode) => {
  const atk = mode !== 'normal';
  const val = atk ? PAYLOAD.replace('Sam ', '') : SECTION;
  return [
    ...(atk ? [
      { at: 'atk', kind: 'atk', title: 'The attacker builds a link', mood: 'sly',
        say: 'The payload goes after the <code>#</code>.',
        inside: { label: 'The crafted link', code: `https://portal.example.edu/settings#${c(val)}` } },
      { from: 'atk', to: 'client', kind: 'atk', title: 'Ali clicks it', by: 'client', cast: { client: ALI }, say: 'Settings page, fine.' },
    ] : []),
    { from: 'client', to: 'server', kind: 'req', title: 'The browser asks for the page', by: 'client',
      say: atk ? 'Get /settings…' : `Open my settings, the ${SECTION} section.`,
      text: 'Browsers don’t send the part after <code>#</code> (the <b>fragment</b>) to the server.',
      inside: { label: 'The HTTP request', code: 'GET /settings\nCookie: session=7f3a…\n(no #fragment on the wire)' } },
    { from: 'server', to: 'client', kind: 'res', title: 'The same page for everyone', by: 'server', mood: 'calm',
      say: 'Here’s the settings page and its script. I never saw the fragment.',
      inside: { label: 'Part of the page’s JavaScript', code: mode === 'fix' ? JS_GOOD : JS_BAD } },
    mode === 'atk'
      ? { at: 'client', kind: 'atk', title: 'The page’s own script runs it', mood: 'shocked', tone: 'bad',
          say: 'The page wrote the fragment into itself as HTML. A pop-up!',
          text: 'Source: <code>location.hash</code>. Sink: <code>innerHTML</code>. The unsafe step happened <b>in client-side code</b>: that is what defines DOM XSS, not where the data came from.',
          inside: { label: 'What innerHTML received', code: `Section: ${c(val)}` },
          verdict: { tone: 'bad', text: 'DOM XSS: browser-side source → dangerous sink. The server response never contained the payload.' } }
      : { at: 'client', kind: 'res', title: mode === 'fix' ? 'The fragment shows as text' : 'The section title appears', tone: 'good',
          say: mode === 'fix' ? 'The title shows the odd text. Nothing ran.' : `Section: ${SECTION}.`,
          text: mode === 'fix' ? 'The fix is in the browser code: a safe sink. Encoding on the server can’t help, because the server never handled this value.' : '',
          verdict: { tone: 'good', text: mode === 'fix' ? '<code>textContent</code> always treats the value as text.' : 'Normal: the script shows the section name.' } },
  ];
};
const domJourney = {
  nodes: [
    { id: 'atk', kind: 'attacker', name: 'Attacker', sub: 'sends a link', zone: 'attacker' },
    { id: 'client', kind: 'student', name: 'Browser', sub: 'runs the page’s JS', zone: 'client' },
    { id: 'server', kind: 'server', name: 'Web app', sub: 'serves a static page', zone: 'server' },
  ],
  wires: { 'atk-client': 'a crafted link', 'client-server': 'B1 (no #fragment)' },
  flows: [
    { id: 'normal', label: 'Normal', tone: 'good', cast: { client: ALI }, intro: 'The settings page reads the section name from the URL fragment, in the browser.', steps: domSteps('normal') },
    { id: 'attack', label: 'The attack', tone: 'bad', cast: { client: ALI }, intro: 'The attacker puts HTML in the fragment. The server never sees it; the page’s own script does the damage.', steps: domSteps('atk') },
    { id: 'fixed', label: 'With the fix', tone: 'fix', cast: { client: ALI }, intro: 'Same link. The script now writes with <code>textContent</code> instead of <code>innerHTML</code>.', steps: domSteps('fix') },
  ],
  takeaway: { title: 'How to stop it', text: 'Fix the browser-side sink: use <code>textContent</code> / <code>createTextNode</code>, or sanitize with an allow-list library if HTML is really needed. Careful: the fragment is only one DOM source. Storage, <code>postMessage</code> and even server JSON can be sources too.' },
};

const journey = {
  aside: 'Pick a type: each one is a different data journey',
  variantLabel: 'XSS type',
  variants: [
    { label: 'Stored', note: '<b>Stored:</b> the value is <b>saved</b>, then served later, possibly to another user. Persistence is the key evidence.', spec: storedJourney },
    { label: 'Reflected', note: '<b>Reflected:</b> the value is in a <b>request</b> and comes back unsafely in <b>the matching response</b>. Nothing is saved.', spec: reflectedJourney },
    { label: 'DOM', note: '<b>DOM:</b> the page’s own <b>JavaScript</b> moves the value into a dangerous sink. The unsafe step is client-side.', spec: domJourney },
  ],
};

// ------------------------------------------------------------- try it (guided, everyone)
// The preview never runs anything: the HTML is parsed by DOMParser (inert), cleaned to a
// tiny allow-list, and "would run" is shown as a fake pop-up.
const ALLOWED = new Set(['B', 'I', 'U', 'EM', 'STRONG', 'MARK', 'SMALL', 'BIG', 'H1', 'H2', 'H3', 'P', 'BR', 'SPAN']);
function inspectHTML(html) {
  const doc = new DOMParser().parseFromString(`<body>${html}</body>`, 'text/html');
  let runs = [];
  const walk = (node, out) => {
    node.childNodes.forEach((n) => {
      if (n.nodeType === 3) { out.appendChild(document.createTextNode(n.data)); return; }
      if (n.nodeType !== 1) return;
      const tag = n.tagName;
      [...n.attributes].forEach((a) => {
        if (/^on/i.test(a.name)) runs.push(`${tag.toLowerCase()} ${a.name}="${a.value}"`);
        if (/^\s*javascript:/i.test(a.value)) runs.push(`${tag.toLowerCase()} ${a.name}="${a.value}"`);
      });
      if (tag === 'SCRIPT') { runs.push(`<script>${n.textContent}</script>`); return; }
      if (tag === 'IMG') { const s = document.createElement('span'); s.className = 'fake-img'; s.textContent = 'broken image'; out.appendChild(s); return; }
      if (ALLOWED.has(tag)) { const e = document.createElement(tag); out.appendChild(e); walk(n, e); return; }
      const e = document.createElement('span'); e.className = 'fake-tag'; e.textContent = `<${tag.toLowerCase()}>`; out.appendChild(e); walk(n, out);
    });
  };
  const frag = document.createElement('div');
  walk(doc.body, frag);
  return { frag, runs, hasTags: doc.body.querySelector('*') !== null };
}

const tryIt = {
  intro: 'A pretend course page. Nothing you type can actually run',
  html: `
  <div class="guided">
    <ol class="g-steps">
      <li data-step="1"><span class="n">1</span><div><p>Type a nickname, like <code>Mona</code>.</p><p>The page welcomes you with it, as plain text.</p></div></li>
      <li data-step="2"><span class="n">2</span><div><p>Press <strong>Try the trick</strong>.</p><p>Your nickname now contains HTML. The browser reads it as page code, and the <code>onerror</code> part runs.</p></div></li>
      <li data-step="3"><span class="n">3</span><div><p>Turn on <strong>Encode output</strong>.</p><p>The same nickname now shows up as harmless text. Nothing runs.</p></div></li>
    </ol>
    <div class="stage">
      <div class="field">
        <label for="xss-in">Nickname</label>
        <input class="input" id="xss-in" value="Sam" autocomplete="off" spellcheck="false">
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:.5rem;margin-bottom:1rem">
        <button class="btn btn--red btn--small" type="button" data-trick>Try the trick</button>
        <button class="btn btn--small" type="button" data-bold>Try bold text</button>
        <button class="btn btn--green btn--small" type="button" data-enc aria-pressed="false">Encode output: off</button>
      </div>
      <div class="code-label">The HTML the server sends</div>
      <div class="query-view" data-html style="margin-top:.4rem"></div>
      <div class="code-label" style="margin-top:1rem">What the browser shows</div>
      <div class="browser-mock" aria-live="polite">
        <div class="bm-bar"><i></i><i></i><i></i><span>portal.course.edu/class</span></div>
        <div class="bm-page" data-page></div>
        <div class="bm-alert" data-alert hidden></div>
      </div>
      <div data-say aria-live="polite"></div>
    </div>
  </div>`,
  mount(el) {
    const input = $('#xss-in', el);
    const enc = $('[data-enc]', el);
    const steps = $$('[data-step]', el);
    const done = new Set();
    let encode = false;
    const mark = () => {
      const now = [1, 2, 3].find((n) => !done.has(n));
      steps.forEach((li) => {
        const n = Number(li.dataset.step);
        li.classList.toggle('is-done', done.has(n));
        li.classList.toggle('is-now', n === now);
        $('.n', li).textContent = done.has(n) ? '✓' : n;
      });
    };
    const paint = () => {
      const v = input.value;
      const page = $('[data-page]', el);
      const alertBox = $('[data-alert]', el);
      let say;
      page.innerHTML = '';
      page.append(Object.assign(document.createElement('p'), { className: 'bm-hello' }));
      const hello = $('.bm-hello', page);
      hello.append('Welcome, ');
      if (encode) {
        const encoded = v.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
        $('[data-html]', el).innerHTML = `&lt;p&gt;Welcome, ${d(encoded)}&lt;/p&gt;`;
        hello.append(document.createTextNode(v));
        alertBox.hidden = true;
        if (/[<>]/.test(v)) done.add(3);
        say = { k: 'fix', t: /[<>]/.test(v) ? 'Shown as text. Nothing ran.' : 'Shown as text.', d: '<code>&lt;</code> became <code>&amp;lt;</code> before it reached the browser, so the browser displays the character instead of starting a tag.' };
      } else {
        const r = inspectHTML(v);
        $('[data-html]', el).innerHTML = `&lt;p&gt;Welcome, ${r.hasTags ? c(v) : d(v)}&lt;/p&gt;`;
        hello.append(r.frag);
        alertBox.hidden = !r.runs.length;
        alertBox.innerHTML = r.runs.length ? `<b>portal.course.edu says</b><span>A script ran on this page: <code>${esc(r.runs[0])}</code></span><small>Harmless demo: in a real attack this code could read the page and act as you.</small>` : '';
        if (r.runs.length) done.add(2);
        say = r.runs.length
          ? { k: 'bad', t: 'Your nickname ran as code!', d: 'The browser read your text as HTML, and the event handler executed in the portal’s origin. That is XSS.' }
          : r.hasTags
            ? { k: 'bad', t: 'Your text became HTML.', d: 'Nothing ran this time, but the browser treated your text as page markup. A slightly different nickname could run a script.' }
            : { k: 'ok', t: 'Shown as text.', d: 'A plain nickname has no special characters, so nothing unusual happens.' };
      }
      if (v.trim() && v !== 'Sam') done.add(1);
      $('[data-say]', el).innerHTML = `<div class="verdict verdict--${say.k}">${esc(say.t)}<small>${say.d}</small></div>`;
      mark();
    };
    input.addEventListener('input', paint);
    $('[data-trick]', el).addEventListener('click', () => { input.value = PAYLOAD; paint(); });
    $('[data-bold]', el).addEventListener('click', () => { input.value = 'Sam <b>THE GREAT</b>'; paint(); });
    enc.addEventListener('click', () => {
      encode = !encode;
      enc.setAttribute('aria-pressed', encode);
      enc.textContent = `Encode output: ${encode ? 'on' : 'off'}`;
      paint();
    });
    paint();
  },
};

// ------------------------------------------------------------- for the exam
const classify = {
  key: 'classify', title: 'Classify', sub: 'stored, reflected or DOM',
  html: `
    <p><strong>Definition (lecture):</strong> XSS occurs when attacker-controlled data reaches a browser execution path and is interpreted as active code under the vulnerable application’s <em>origin</em>. The browser is the execution target; the origin is the authority context.</p>
    <h3>Three labels describe three data journeys</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Type</th><th>Journey</th><th>Key evidence</th></tr></thead>
      <tbody>
        <tr><td><strong>Stored</strong></td><td>Attacker data is saved. A later page view brings it back.</td><td><b>Persistence</b></td></tr>
        <tr><td><strong>Reflected</strong></td><td>Attacker data enters a request; the matching response includes it unsafely.</td><td>Request → matching response; no storage needed</td></tr>
        <tr><td><strong>DOM</strong></td><td>Browser-side code reads attacker data and a dangerous sink makes it executable.</td><td>The unsafe transformation is <b>client-side</b></td></tr>
      </tbody>
    </table></div>
    <h3>Decide in this order</h3>
    <ol>
      <li>Was the value <strong>stored and served later</strong>? Yes → <strong>stored</strong>.</li>
      <li>No: does the <strong>current server response</strong> contain the attacker value? Yes → <strong>reflected</strong>.</li>
      <li>No: inspect the live DOM and the JavaScript → <strong>DOM XSS</strong> (browser-side source → dangerous sink).</li>
    </ol>
    ${note('Exam nuance', '<p>A DOM-XSS source can be a URL fragment, storage, a message, or even server-provided data. “The server never sees it” is true for the fragment example, <em>not</em> a universal definition. A payload that runs again after a refresh does <em>not</em> by itself prove stored XSS.</p>', 'amber')}
    <h3>What the script gets, and what it doesn’t</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Inherits</th><th>Does not automatically gain</th></tr></thead>
      <tbody>
        <tr><td>The vulnerable origin’s DOM access</td><td>Operating-system control</td></tr>
        <tr><td>The victim’s authenticated page state</td><td>Cross-origin reads the browser forbids</td></tr>
        <tr><td>Any action the page itself can start</td><td>Server permissions the victim doesn’t have</td></tr>
      </tbody>
    </table></div>
    <p>That is why XSS becomes a <strong>session and account problem</strong>: the script reads what the page can read, acts as the victim, and can rewrite what the victim sees.</p>`,
};

const CONTEXTS = {
  body: { name: 'HTML body', tpl: ['<p>welcome, ', '</p>'], sample: 'Sam <img src=x onerror=alert(origin)>',
    breaks: (v) => /<[a-z!/]/i.test(v), why: 'A <code>&lt;</code> followed by a letter starts a new tag.',
    fix: 'HTML-encode: <code>&lt;</code> → <code>&amp;lt;</code>, <code>&gt;</code> → <code>&amp;gt;</code>, <code>&amp;</code> → <code>&amp;amp;</code>. Better: <code>textContent</code> or template auto-escaping.',
    encode: (v) => v.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;') },
  attr: { name: 'Quoted attribute', tpl: ['<input name="nick" value="', '">'], sample: '" autofocus onfocus="alert(origin)',
    breaks: (v) => v.includes('"'), why: 'A <code>"</code> closes the value early, so the rest becomes new attributes, like an event handler.',
    fix: 'Quote the value <em>and</em> attribute-encode it (<code>"</code> → <code>&amp;quot;</code>). Prefer fixed attributes with safe values.',
    encode: (v) => v.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;') },
  js: { name: 'JavaScript string', tpl: ['<script>const nickname = "', '";</script>'], sample: '"; alert(origin); //',
    breaks: (v) => /["\\]|<\/script/i.test(v), why: 'A <code>"</code> or <code>\\</code> changes the JavaScript code itself; <code>&lt;/script&gt;</code> ends the whole block.',
    fix: 'JavaScript-string encoding at minimum. Better: don’t build code at all. Pass data as JSON or through the DOM.',
    encode: (v) => v.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/</g, '\\u003C') },
  url: { name: 'URL (link target)', tpl: ['<a href="', '">My homepage</a>'], sample: 'javascript:alert(origin)',
    breaks: (v) => /^\s*javascript:/i.test(v) || v.includes('"'), why: 'Encoding alone is not enough: a <code>javascript:</code> link runs code when clicked.',
    fix: 'Validate the <strong>scheme and destination</strong> (allow only <code>https:</code>, for example) and percent-encode data components. Build it with a URL API.',
    encode: (v) => (/^\s*https?:\/\//i.test(v) ? encodeURI(v) : '#blocked-unsafe-scheme') },
};

const trace = {
  key: 'trace', title: 'Trace', sub: 'source → sink → context',
  html: `
    <p>Trace every finding as <strong>source → data flow → sink → context/parser → execution</strong>. Reviewer question: <em>which exact step changed attacker data from “text” into “code”?</em></p>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Common sources</th><th>Risky sinks</th></tr></thead>
      <tbody>
        <tr><td>Query strings and URL fragments</td><td><code>innerHTML</code>, <code>outerHTML</code></td></tr>
        <tr><td>Form fields and request metadata</td><td><code>document.write</code></td></tr>
        <tr><td>Database-backed comments and profiles</td><td><code>insertAdjacentHTML</code></td></tr>
        <tr><td><code>localStorage</code> and similar browser state</td><td>jQuery HTML-writing helpers</td></tr>
        <tr><td><code>postMessage</code> / <code>event.data</code></td><td><code>eval</code>, <code>Function</code>, string timers</td></tr>
      </tbody>
    </table></div>
    <p>Habit: list the sources first, then trace each one to its exact sink. Don’t start from a payload list.</p>

    <h3>Lab: one nickname, four contexts</h3>
    <p>The same value is safe in one place and executable in another. Pick where it lands, type, and see whether it <em>breaks out</em>.</p>
    <div class="lab" data-ctxlab>
      <div class="mode-switch" role="group" aria-label="Context">
        ${Object.entries(CONTEXTS).map(([k, v], i) => `<button type="button" data-ctx="${k}" aria-pressed="${i === 0}">${v.name}</button>`).join('')}
      </div>
      <div class="field" style="margin-top:1rem">
        <label for="ctx-in">Value</label>
        <input class="input" id="ctx-in" autocomplete="off" spellcheck="false">
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:.5rem;margin-bottom:1rem">
        <button class="btn btn--small" type="button" data-ctxplain>Plain value</button>
        <button class="btn btn--red btn--small" type="button" data-ctxsample>Breakout for this context</button>
        <button class="btn btn--green btn--small" type="button" data-ctxfix aria-pressed="false">Context defense: off</button>
      </div>
      <div class="query-view" data-ctxout></div>
      <div data-ctxsay aria-live="polite"></div>
    </div>

    <h3>Read the reflection before you shape a test</h3>
    <ol>
      <li>Submit a plain marker such as <code>XSSMARK42</code>.</li>
      <li>Find it in the raw response <em>and</em> in the live DOM (View Source = what the server sent; Inspector = the DOM after scripts ran).</li>
      <li>Record the characters right before and after it.</li>
      <li>Identify the context: body, attribute, JavaScript or URL.</li>
      <li>Use the smallest harmless proof that fits that context.</li>
    </ol>
    ${note('Why', '<p>A failed generic <code>&lt;script&gt;</code> tag may be evidence of the <em>wrong context</em>, not evidence of safety. Read first, then test one hypothesis.</p>')}`,
  mount(el) {
    const lab = $('[data-ctxlab]', el);
    const input = $('#ctx-in', lab);
    const fixBtn = $('[data-ctxfix]', lab);
    let ctx = 'body';
    let fix = false;
    const paint = () => {
      const C = CONTEXTS[ctx];
      const v = input.value;
      const val = fix ? C.encode(v) : v;
      const broke = !fix && C.breaks(v);
      $('[data-ctxout]', lab).innerHTML = `${esc(C.tpl[0])}${broke ? c(val) : d(val)}${esc(C.tpl[1])}`;
      $('[data-ctxsay]', lab).innerHTML = fix
        ? `<div class="verdict verdict--fix">Defense applied for this context.<small>${C.fix}</small></div>`
        : broke
          ? `<div class="verdict verdict--bad">It breaks out here (${C.name}).<small>${C.why}</small></div>`
          : `<div class="verdict verdict--ok">Stays data here.<small>Try the breakout for this context, or switch context with the same value: what is safe in one place can run in another.</small></div>`;
    };
    $$('[data-ctx]', lab).forEach((b) => b.addEventListener('click', () => {
      ctx = b.dataset.ctx;
      $$('[data-ctx]', lab).forEach((x) => x.setAttribute('aria-pressed', x === b));
      paint();
    }));
    input.addEventListener('input', paint);
    $('[data-ctxplain]', lab).addEventListener('click', () => { input.value = ctx === 'url' ? 'https://sam.example/' : 'Sam'; paint(); });
    $('[data-ctxsample]', lab).addEventListener('click', () => { input.value = CONTEXTS[ctx].sample; paint(); });
    fixBtn.addEventListener('click', () => { fix = !fix; fixBtn.setAttribute('aria-pressed', fix); fixBtn.textContent = `Context defense: ${fix ? 'on' : 'off'}`; paint(); });
    input.value = CONTEXTS.body.sample;
    paint();
  },
};

const fixStep = {
  key: 'fix', title: 'Fix', sub: 'pick the defense for the destination',
  html: `
    <h3>Rule 1: keep data out of code</h3>
    ${code(`element.innerHTML = nickname;     <span class="cm">// parses HTML: unsafe for plain text</span>`, 'bad', 'Unsafe sink')}
    ${code(`element.textContent = nickname;   <span class="cm">// always plain text</span>
document.createTextNode(nickname); <span class="cm">// same idea</span>`, 'good', 'Safe API')}
    <p>Also avoid: data inside <code>onclick="…"</code> or other <code>on…</code> attributes, <code>eval</code> and string-built functions, and string concatenation into <code>&lt;script&gt;</code> blocks. <strong>A safe API beats clever escaping.</strong></p>

    <h3>Defense selector: start from where the data lands</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Destination</th><th>Defense</th></tr></thead>
      <tbody>
        <tr><td>Plain text in the DOM</td><td><code>textContent</code> / <code>createTextNode</code>, framework auto-escape</td></tr>
        <tr><td>Rich HTML allowed</td><td>Sanitize with an allow-list <strong>library</strong>, then use a controlled sink</td></tr>
        <tr><td>URL / redirect value</td><td>Validate scheme and destination; percent-encode the data component</td></tr>
        <tr><td>Inline JS / CSS or a code sink</td><td><strong>Redesign</strong>: keep untrusted data out of code</td></tr>
      </tbody>
    </table></div>

    <h3>Four contexts, four rules</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Destination</th><th>What can go wrong</th><th>Primary defense</th><th>Prefer instead</th></tr></thead>
      <tbody>
        <tr><td>HTML body</td><td>Markup is interpreted</td><td>HTML output encoding</td><td><code>textContent</code> / template auto-escape</td></tr>
        <tr><td>Quoted attribute</td><td>Quote breakout creates new syntax</td><td>Quote the value + attribute encoding</td><td>Fixed attributes with safe values</td></tr>
        <tr><td>JavaScript string</td><td>Quote/backslash changes code</td><td>JavaScript-string encoding</td><td>Pass data through JSON / DOM, not code</td></tr>
        <tr><td>URL value</td><td>Delimiters or unsafe scheme change navigation</td><td>Percent-encode (space → <code>%20</code>) + validate scheme/target</td><td>Construct with a URL API</td></tr>
      </tbody>
    </table></div>
    <p><strong>Encode for the sink where the value lands, not for the field where it was typed.</strong> Reusing the wrong encoder in a new context can recreate XSS.</p>

    <h3>Validate, sanitize, encode: three different jobs</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th></th><th>Question</th><th>Use for</th></tr></thead>
      <tbody>
        <tr><td><strong>Validate</strong></td><td>“Is this the expected shape?” Reject if not.</td><td>Numbers, enums, identifiers, email</td></tr>
        <tr><td><strong>Sanitize</strong></td><td>“Which markup may remain?”</td><td>Rich HTML, with a tested allow-list library (DOMPurify)</td></tr>
        <tr><td><strong>Encode</strong></td><td>“How do I display this safely <em>here</em>?”</td><td>At the output sink, context-specific</td></tr>
      </tbody>
    </table></div>

    <h3>Sanitize vs encode: one comment, two results</h3>
    <p>A student posts: <code>&lt;b&gt;Great&lt;/b&gt; course! &lt;script&gt;...&lt;/script&gt;</code></p>
    <div class="two-col">
      <div class="note"><span class="note-t">Encode</span><p>Page shows: <code>&lt;b&gt;Great&lt;/b&gt; course! &lt;script&gt;...&lt;/script&gt;</code></p><p>Nothing removed; tags appear as text. Use for <b>plain text</b>: names, comments, search terms.</p></div>
      <div class="note note--green"><span class="note-t">Sanitize</span><p>Page shows: <b>Great</b> course!</p><p>Safe <code>&lt;b&gt;</code> kept, <code>&lt;script&gt;</code> deleted. Use for <b>rich HTML you allow</b>: announcements, formatted posts.</p></div>
    </div>
    ${mistakes([
      ['Sanitizing plain text', 'Real content can disappear: <code>x &lt;y and z&gt; w</code> may lose its middle.'],
      ['Encoding rich text', 'Formatting breaks: users see <code>&lt;b&gt;</code> instead of bold.'],
      ['Writing your own regex sanitizer', 'Attackers find the cases you missed.'],
    ])}
    <p><strong>User should see exactly what they typed → encode. User may use some HTML → sanitize.</strong></p>`,
};

const layers = {
  key: 'layers', title: 'Layers and retest', sub: 'CSP, cookies, proving the fix',
  html: `
    <h3>Defense in depth: CSP and Trusted Types</h3>
    <div class="two-col">
      <div class="note"><span class="note-t">Content Security Policy</span><ul>
        <li>Restricts which script sources may run.</li>
        <li>Prefer <b>nonces or hashes</b> to broad host allow-lists.</li>
        <li>Avoid <code>'unsafe-inline'</code>.</li>
        <li>Deploy in <b>Report-Only</b> first when tightening an existing app.</li></ul></div>
      <div class="note"><span class="note-t">Trusted Types</span><ul>
        <li>Protects dangerous DOM sinks in supporting browsers.</li>
        <li>Requires approved transformation policies.</li>
        <li><code>el.innerHTML = userInput;</code> → <code>el.innerHTML = policy.createHTML(userInput);</code> (the policy must sanitize, e.g. DOMPurify).</li></ul></div>
    </div>
    ${note('Layering rule', '<p>CSP and Trusted Types reduce exploitability if a bug survives. They do <strong>not</strong> replace context-correct output handling and safe sinks.</p>', 'amber')}

    <h3>Cookie controls shrink impact, not the root cause</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Setting</th><th>Helps with</th><th>Does not stop</th></tr></thead>
      <tbody>
        <tr><td><code>HttpOnly</code></td><td>Scripts can’t read the session cookie</td><td>The script can still act as the user through the page</td></tr>
        <tr><td><code>Secure</code></td><td>Cookie only sent over HTTPS</td><td>XSS on a real HTTPS page</td></tr>
        <tr><td><code>SameSite</code></td><td>Limits some requests from other sites</td><td>A script already running on the same site</td></tr>
        <tr><td>Short lifetime</td><td>A stolen token stops working sooner</td><td>The XSS bug itself</td></tr>
      </tbody>
    </table></div>

    <h3>Patch and retest the same path</h3>
    <ol class="flow-steps">
      <li><b>Reproduce</b> with a small harmless proof.</li>
      <li><b>Trace</b> source → sink → context.</li>
      <li><b>Fix</b>: encoder, safe sink or sanitizer.</li>
      <li><b>Retest</b>: the <em>same</em> proof must now fail. Still executes? Inspect the context again.</li>
      <li><b>Regress</b>: honest input still works.</li>
      <li><b>Document</b>: proof, root cause, fix, limits.</li>
    </ol>
    ${note('Remember', '<p>A different test after the patch is not a retest. Replay the same path and the same minimal proof.</p>')}

    <h3>Course safety boundary</h3>
    <p>Only authorized course targets, test accounts and synthetic data. Harmless effects only (show the origin, change the designated element). Never harvest cookies or credentials, never send crafted links to real users, reset stored lab content afterwards. Being <em>able</em> to send a request does not mean you are <em>allowed</em> to.</p>`,
};

const deep = {
  mistakes: [
      ['Echo = execution', 'Seeing your text reflected is only a lead, not a finding.'],
      ['One payload everywhere', 'The context decides the syntax a proof needs.'],
      ['DOM means “the server never sees it”', 'The defining flaw is the browser-side transformation, wherever the source came from.'],
      ['Encode input once', 'Encode at each output sink, for that sink’s context.'],
      ['CSP is the fix', 'CSP is a containment layer, not the root-cause repair.'],
      ['No same-path retest', 'A patch claim without the original failing test is unproven.'],
  ],
  questions: [
      { q: 'Which evidence would make you change an XSS classification?', a: 'Evidence about the data’s journey: whether the value is stored and served later (stored), whether the current server response contains it (reflected), or whether browser-side code moves it from a source into a dangerous sink (DOM). Re-running after a refresh alone does not prove storage.', suggested: true },
      { q: 'When is changing the sink safer than trying to encode the same value correctly?', a: 'When the value should simply be text: use <code>textContent</code> / <code>createTextNode</code> instead of <code>innerHTML</code>. A safe API beats clever escaping, and avoids choosing the wrong encoder for the context.', suggested: true },
  ],
  beyond: `<p><strong>Not in the slides:</strong> browsers sometimes <em>rewrite</em> HTML while parsing it (this is called <strong>mutation XSS</strong>). A string that looks harmless to a regex can become markup after the parser fixes it up. That is one more reason the lecture says to sanitize with a maintained allow-list library such as DOMPurify, never with a homemade filter.</p>`,
};

export async function render(body, topic) {
  buildSheet(body, topic, {
    journey,
    tryIt,
    exam: [classify, trace, fixStep, layers],
    deep,
    memory: 'Classify the flow. Read the context. Fix the sink. Retest the path.',
  });
}
