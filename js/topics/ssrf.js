// Sheet: Server-side request forgery (Lecture 10).
import { buildSheet, note, code, mistakes } from '../lib/sheet.js';
import { $, $$, esc } from '../lib/util.js';

const d = (t) => `<span class="u-data">${esc(t)}</span>`;
const c = (t) => `<span class="u-code">${esc(t)}</span>`;
const STU = { kind: 'student', name: 'Student' };
const ATK = { kind: 'attacker', name: 'Attacker' };

const PUBLIC = 'http://resource:8081/public/handbook.txt';
const INTERNAL = 'http://resource:8081/internal/report';

// ------------------------------------------------------------- follow the request (everyone)
const journey = {
  nodes: [
    { id: 'client', kind: 'student', name: 'Browser', sub: '127.0.0.1:8010', zone: 'client' },
    { id: 'app', kind: 'server', name: 'Document reader', sub: 'the fetching app :8080', zone: 'server' },
    { id: 'res', kind: 'service', name: 'Resource', sub: 'internal service :8081', zone: 'internal' },
  ],
  wires: { 'client-app': 'B1', 'app-res': 'internal network' },
  flows: [
    {
      id: 'normal', label: 'Normal', tone: 'good', cast: { client: STU },
      intro: 'The reader shows public documents. The browser tells the app <em>which URL</em> to fetch, and the app fetches it from the internal resource service.',
      steps: [
        { from: 'client', to: 'app', kind: 'req', title: 'Ask for the handbook', by: 'client', say: 'Please show me the public handbook.',
          inside: { label: 'Request 1: browser → app', code: `POST /vulnerable HTTP/1.1\nHost: 127.0.0.1:8010\n\nfile=${d(PUBLIC)}` } },
        { from: 'app', to: 'res', kind: 'req', title: 'The app sends its own request', by: 'app', say: 'Fetching the URL I was given.',
          text: 'This is a <b>second, separate request</b>, sent by the server. Your browser can’t reach <code>resource:8081</code>; the app can.',
          inside: { label: 'Request 2: app → resource', code: `GET ${d('/public/handbook.txt')} HTTP/1.1\nHost: resource:8081` } },
        { from: 'res', to: 'app', kind: 'res', title: 'The resource answers', by: 'res', mood: 'calm', say: 'Here’s the public handbook.',
          inside: { label: 'Resource log', code: '{"path":"/public/handbook.txt","status":200}' } },
        { from: 'app', to: 'client', kind: 'res', title: 'The text is shown', by: 'client', tone: 'good', say: 'Got the handbook.',
          inside: { label: 'Response', code: 'PUBLIC-HANDBOOK: ...' },
          verdict: { tone: 'good', text: 'Normal: an approved public document.' } },
      ],
    },
    {
      id: 'attack', label: 'The attack', tone: 'bad', cast: { client: ATK },
      intro: 'Same feature. Change <em>only</em> the URL inside the form.',
      steps: [
        { from: 'client', to: 'app', kind: 'atk', title: 'Point the app somewhere else', by: 'client', mood: 'sly', say: 'Instead of /public… how about /internal/report?',
          inside: { label: 'Request 1: browser → app', code: `POST /vulnerable HTTP/1.1\nHost: 127.0.0.1:8010\n\nfile=${c(INTERNAL)}` } },
        { at: 'app', kind: 'atk', title: 'The app doesn’t check where it’s going', mood: 'happy', say: 'A URL? I’ll go wherever it says.',
          text: 'The user’s input chooses the <b>destination of the server’s own request</b>. That is SSRF.' },
        { from: 'app', to: 'res', kind: 'atk', title: 'An internal request, made by the server', by: 'app', say: 'GET /internal/report.',
          inside: { label: 'Request 2: app → resource', code: `GET ${c('/internal/report')} HTTP/1.1\nHost: resource:8081` } },
        { from: 'res', to: 'app', kind: 'atk', title: 'The resource trusts every internal sender', by: 'res', mood: 'calm', tone: 'bad', say: 'You’re on the internal network, so here’s the report.',
          text: 'Being “internal” is not a permission. The target service never asks <em>who</em> is calling.',
          inside: { label: 'Resource log', code: '{"path":"/internal/report","status":200}' } },
        { from: 'app', to: 'client', kind: 'atk', title: 'The internal report reaches the attacker', by: 'client', mood: 'happy', tone: 'bad', say: 'An internal report, through the public reader!',
          inside: { label: 'Response', code: c('SYNTHETIC-INTERNAL-CCY3101') + ' (synthetic text)' },
          verdict: { tone: 'bad', text: 'SSRF: the server fetched something this feature should never fetch.' } },
      ],
    },
    {
      id: 'fixed', label: 'With the fix', tone: 'fix', cast: { client: ATK },
      intro: 'The repaired reader (<code>/exercise</code>) accepts a <b>document name</b>, not a URL. The server owns the URLs, and it never follows redirects.',
      steps: [
        { from: 'client', to: 'app', kind: 'atk', title: 'Try a URL again', by: 'client', mood: 'sly', say: 'Same trick: <code>file=…/internal/report</code>.',
          inside: { label: 'Request', code: `POST /exercise\n\nfile=${c(INTERNAL)}` } },
        { at: 'app', kind: 'res', title: 'Wrong field: rejected before any fetch', mood: 'calm', tone: 'good', say: 'I accept exactly one field, <code>document</code>. 400, and I fetch nothing.',
          inside: { label: 'Response', code: 'HTTP/1.1 400 Bad Request' } },
        { from: 'client', to: 'app', kind: 'atk', title: 'Pick an allowed name instead', by: 'client', mood: 'sly', say: 'OK: <code>document=schedule</code>. That one’s allowed…',
          inside: { label: 'Request', code: `POST /exercise\n\ndocument=${d('schedule')}` } },
        { from: 'app', to: 'res', kind: 'req', title: 'The app uses its own catalog URL', by: 'app', mood: 'calm', say: 'schedule → my catalog says /public/schedule.txt.',
          inside: { label: 'Request 2: app → resource', code: `GET ${d('/public/schedule.txt')} HTTP/1.1` } },
        { from: 'res', to: 'app', kind: 'atk', title: 'The allowed URL redirects', by: 'res', mood: 'sly', say: '302: go to /internal/report instead!',
          inside: { label: 'Resource answer', code: `HTTP/1.1 302 Found\nLocation: ${c('/internal/report')}` } },
        { at: 'app', kind: 'res', title: 'The redirect is not followed', mood: 'calm', tone: 'good', say: 'Status 200 only, no redirects. 502, and no second request.',
          text: 'Two separate checks: the <b>input</b> check (schedule is allowed) and the <b>response</b> check (the redirect is refused).' },
        { from: 'app', to: 'client', kind: 'res', title: 'No internal data', by: 'client', mood: 'worried', tone: 'good', say: 'Just a 502. Nothing internal.',
          inside: { label: 'Response', code: 'HTTP/1.1 502 Bad Gateway' },
          verdict: { tone: 'good', text: 'Blocked, and <code>document=handbook</code> still returns the exact public text.' } },
      ],
    },
  ],
  takeaway: { title: 'How to stop it', text: 'Don’t let users choose URLs. Start from the requirement (three documents, not any URL): accept a <b>document name</b> from an approved list, let the <b>server own the URL</b>, and don’t follow redirects.' },
};

// ------------------------------------------------------------- try it: the reader, three ways
const CATALOG = {
  handbook: 'http://resource:8081/public/handbook.txt',
  hours: 'http://resource:8081/public/hours.txt',
  schedule: 'http://resource:8081/public/schedule.txt',
};
// Simulated network. Nothing leaves the page.
function resource(path) {
  if (path === '/public/handbook.txt') return { status: 200, body: 'PUBLIC-HANDBOOK: course rules and contacts' };
  if (path === '/public/hours.txt') return { status: 200, body: 'PUBLIC-HOURS: office hours Sun–Thu' };
  if (path === '/public/schedule.txt') return { status: 302, location: 'http://resource:8081/internal/report' };
  if (path === '/internal/report') return { status: 200, body: 'SYNTHETIC-INTERNAL-CCY3101: internal report (synthetic)' };
  return { status: 404, body: 'Not found' };
}
function fetchSim(raw, follow, logs, hop = 0) {
  let u;
  try { u = new URL(raw); } catch { logs.push('transport  error: not a valid URL'); return { status: 0, body: 'Invalid URL' }; }
  logs.push(`transport  GET ${u.href}`);
  if (u.hostname === 'resource' && u.port === '8081') {
    const r = resource(u.pathname);
    logs.push(`resource   {"path":"${u.pathname}","status":${r.status}}`);
    if (r.status === 302 && follow && hop < 3) return fetchSim(r.location, follow, logs, hop + 1);
    return r;
  }
  if ((u.hostname === '127.0.0.1' || u.hostname === 'localhost') && (u.port === '8080' || u.port === '')) {
    return u.pathname.startsWith('/admin') ? { status: 200, body: 'APP-ADMIN: the reader’s own admin page (localhost = the app itself)' } : { status: 404, body: 'Not found' };
  }
  logs.push('transport  error: could not connect (lab has no outside network)');
  return { status: 0, body: 'Connection failed' };
}

const tryIt = {
  intro: 'A pretend document reader on a pretend network. Watch the server’s logs',
  html: `
  <div class="guided">
    <ol class="g-steps">
      <li data-step="1"><span class="n">1</span><div><p>Press <strong>Fetch</strong> with the handbook URL.</p><p>Your baseline: one handler line, one transport line, one resource line.</p></div></li>
      <li data-step="2"><span class="n">2</span><div><p>Change the URL to <strong>/internal/report</strong>.</p><p>The server fetches a page you could never reach yourself.</p></div></li>
      <li data-step="3"><span class="n">3</span><div><p>Switch to <strong>Small URL filter</strong> and fetch the <strong>schedule</strong> URL.</p><p>It passes the filter… and redirects to the internal report.</p></div></li>
      <li data-step="4"><span class="n">4</span><div><p>Switch to <strong>Document list</strong> and try <code>schedule</code> and a URL.</p><p>Both refused; <code>handbook</code> still works.</p></div></li>
    </ol>
    <div class="stage">
      <div class="mode-switch" role="group" aria-label="Reader version">
        <button type="button" data-m="none" aria-pressed="true">No check</button>
        <button type="button" data-m="filter" aria-pressed="false">Small URL filter</button>
        <button type="button" data-m="list" aria-pressed="false">Document list (repair)</button>
      </div>
      <p class="mode-note" data-mnote></p>
      <div class="field">
        <label for="ssrf-in" data-lbl>file (a URL)</label>
        <input class="input" id="ssrf-in" autocomplete="off" spellcheck="false">
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:.4rem;margin-bottom:1rem" data-presets></div>
      <button class="btn btn--primary btn--small" type="button" data-go>Fetch</button>
      <div class="code-label" style="margin-top:1rem">What the reader shows</div>
      <div class="query-view" data-out style="margin-top:.4rem">(press Fetch)</div>
      <div class="code-label" style="margin-top:1rem">Server logs</div>
      <div class="query-view logs" data-logs style="margin-top:.4rem"></div>
      <div data-say aria-live="polite"></div>
    </div>
  </div>`,
  mount(el) {
    const input = $('#ssrf-in', el);
    const steps = $$('[data-step]', el);
    const done = new Set();
    let mode = 'none';
    const NOTES = {
      none: 'The vulnerable reader: <code>file</code> is any URL, and redirects are followed.',
      filter: 'A “fix” some teams try: the URL must start with <code>http://resource</code>. Redirects are still followed.',
      list: 'The repair: one field, <code>document</code>, must be handbook, hours or schedule. The server owns the URL; no redirects; status 200 only.',
    };
    const PRESETS = {
      url: [['handbook', PUBLIC], ['internal report', INTERNAL], ['schedule', CATALOG.schedule], ['app’s own localhost', 'http://127.0.0.1:8080/admin'], ['look-alike host', 'http://resource.attacker.example/']],
      list: [['handbook', 'handbook'], ['schedule', 'schedule'], ['a URL instead', INTERNAL], ['unknown name', 'grades']],
    };
    const mark = () => {
      const now = [1, 2, 3, 4].find((n) => !done.has(n));
      steps.forEach((li) => {
        const n = Number(li.dataset.step);
        li.classList.toggle('is-done', done.has(n)); li.classList.toggle('is-now', n === now);
        $('.n', li).textContent = done.has(n) ? '✓' : n;
      });
    };
    let listTried = new Set();
    const setMode = (m) => {
      mode = m;
      $$('[data-m]', el).forEach((b) => b.setAttribute('aria-pressed', b.dataset.m === m));
      $('[data-mnote]', el).innerHTML = NOTES[m];
      $('[data-lbl]', el).textContent = m === 'list' ? 'document (a name)' : 'file (a URL)';
      const ps = PRESETS[m === 'list' ? 'list' : 'url'];
      $('[data-presets]', el).innerHTML = ps.map(([l, v]) => `<button class="btn btn--small" type="button" data-v="${esc(v)}">${esc(l)}</button>`).join('');
      $$('[data-v]', el).forEach((b) => b.addEventListener('click', () => { input.value = b.dataset.v; }));
      input.value = m === 'list' ? 'handbook' : PUBLIC;
    };
    const go = () => {
      const v = input.value.trim();
      const logs = [`handler    POST /${mode === 'list' ? 'exercise' : 'vulnerable'}`];
      let r, say;
      if (mode === 'list') {
        if (!Object.hasOwn(CATALOG, v)) {
          r = { status: 400, body: 'HTTP/1.1 400 Bad Request' };
          say = { k: 'fix', t: 'Rejected before any fetch.', d: 'Not one of the three names. One handler line and <b>no</b> transport or resource line.' };
          listTried.add('bad');
        } else {
          const res = fetchSim(CATALOG[v], false, logs);
          if (res.status === 200) { r = { body: res.body }; say = { k: 'fix', t: 'Approved document.', d: 'The server chose the URL from its own catalog.' }; listTried.add('good'); }
          else { r = { body: 'HTTP/1.1 502 Bad Gateway' }; say = { k: 'fix', t: '502: the redirect was refused.', d: 'Schedule is an allowed name, but its answer was a 302. Status 200 only, no redirects: no request for the internal report.' }; listTried.add('redir'); }
        }
        if (listTried.has('good') && listTried.has('bad') && listTried.has('redir')) done.add(4);
      } else {
        if (mode === 'filter' && !v.startsWith('http://resource')) {
          r = { body: 'Blocked by filter' };
          say = { k: 'ok', t: 'The filter blocked it.', d: 'But try the <b>schedule</b> URL, or a look-alike host: a string check is not the requirement.' };
        } else {
          const res = fetchSim(v, true, logs);
          r = { body: res.body };
          const internal = /SYNTHETIC-INTERNAL|APP-ADMIN/.test(res.body);
          if (v === PUBLIC) done.add(1);
          if (internal && mode === 'none') done.add(2);
          if (internal && mode === 'filter') done.add(3);
          say = internal
            ? { k: 'bad', t: mode === 'filter' ? 'The filter passed it, and the redirect led inside!' : 'The server fetched internal content!', d: mode === 'filter' ? 'The URL started with http://resource, so the filter said yes. The answer was a 302 to the internal report, and the reader followed it.' : 'Your input chose where the <b>server</b> sent its own request. The resource log line proves what it fetched.' }
            : res.status === 200
              ? { k: 'ok', t: 'A public document.', d: 'Check the logs: handler → transport → resource.' }
              : { k: 'ok', t: 'Nothing useful came back.', d: 'Look at the transport line: “no resource line” can also just mean a failed connection.' };
        }
      }
      $('[data-out]', el).textContent = r.body;
      $('[data-logs]', el).textContent = logs.join('\n');
      $('[data-say]', el).innerHTML = `<div class="verdict verdict--${say.k}">${esc(say.t)}<small>${say.d}</small></div>`;
      mark();
    };
    $$('[data-m]', el).forEach((b) => b.addEventListener('click', () => setMode(b.dataset.m)));
    $('[data-go]', el).addEventListener('click', go);
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
    setMode('none'); mark();
  },
};

// ------------------------------------------------------------- for the exam
const observe = {
  key: 'observe', title: 'Observe', sub: 'the server fetches an internal report',
  html: `
    <p><strong>Central question:</strong> can my input make the server fetch something this feature should not fetch?</p>
    <p><strong>SSRF:</strong> your input makes the server send a request it should not send. Attacker gives the server a URL → the vulnerable server fetches it without checking → an internal service the attacker can’t reach directly answers the server.</p>
    ${code(`GET /fetch-image?url=https://example.com/cat.jpg        <span class="cm">← legitimate: download a public image</span>
GET /fetch-image?url=<span class="hl-bad">http://127.0.0.1:8080/admin</span>       <span class="cm">← SSRF: for the server, 127.0.0.1 is itself</span>`)}
    <p><strong>Same feature, different URL: the server goes where you point it.</strong></p>
    <h3>Two requests in the lab</h3>
    <div class="table-wrap"><table class="table"><tbody>
      <tr><td><strong>Browser → application</strong></td><td><code>127.0.0.1:8010</code> (the published front port)</td></tr>
      <tr><td><strong>Application → resource</strong></td><td><code>resource:8081</code>. Docker names the service <code>resource</code>; its port is <em>not</em> published</td></tr>
    </tbody></table></div>
    <h3>Activity A</h3>
    ${code(`POST /vulnerable HTTP/1.1
Host: 127.0.0.1:8010
Content-Type: application/x-www-form-urlencoded

file=http%3A%2F%2Fresource%3A8081%2Fpublic%2Fhandbook.txt       <span class="cm">← baseline: PUBLIC-HANDBOOK</span>
file=<span class="hl-bad">http%3A%2F%2Fresource%3A8081%2Finternal%2Freport</span>          <span class="cm">← marker: SYNTHETIC-INTERNAL-CCY3101</span>`)}
    <ol>
      <li><code>bash lab/manage.sh load</code>, <code>bash lab/manage.sh start</code>, open <code>http://127.0.0.1:8010/</code>.</li>
      <li>Save the legitimate handbook request and response.</li>
      <li>Change <em>only</em> <code>file</code> to the internal-report URL.</li>
      <li>Save the marker and the <strong>matching resource log line</strong>.</li>
    </ol>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Log file (.build/lab-runtime/)</th><th>One line means</th></tr></thead>
      <tbody>
        <tr><td><code>handler.jsonl</code></td><td>A request reached one of the three reader routes</td></tr>
        <tr><td><code>transport.jsonl</code></td><td>The app called its transport</td></tr>
        <tr><td><code>resource.jsonl</code></td><td>The resource received this path and recorded its status</td></tr>
      </tbody>
    </table></div>
    <p>Explain: input → fetch → target → returned content. Report what it actually fetched; don’t claim your computer can’t reach the container.</p>`,
};

const explain = {
  key: 'explain', title: 'Explain', sub: 'input chooses the server’s destination',
  html: `
    <h3>Whose localhost?</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Who sends it</th><th>Address</th><th>Where it really goes</th></tr></thead>
      <tbody>
        <tr><td>Your browser</td><td><code>127.0.0.1:8010</code></td><td>The app, published on your computer</td></tr>
        <tr><td>The app</td><td><code>resource:8081</code></td><td>The resource container (Docker name)</td></tr>
        <tr><td>The app</td><td><code>localhost</code></td><td>The app’s <b>own</b> container</td></tr>
        <tr><td>Your browser, after a redirect</td><td>Address in <code>Location</code></td><td>The browser sends the next request. This alone is not SSRF</td></tr>
      </tbody>
    </table></div>
    <p><strong>First ask who sends the request, then read the address.</strong></p>
    <h3>Two trust decisions</h3>
    <ol>
      <li><strong>Fetching app:</strong> which resources may this feature fetch?</li>
      <li><strong>Target service:</strong> who is calling, and may they do this?</li>
    </ol>
    <p>The lab target trusts every internal sender on purpose. <strong>Being “internal” is not a permission.</strong> Egress filtering (rules limiting where a server may connect) adds a layer; it does not repair the reader.</p>
    <h3>Why small URL filters are insufficient</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Filter</th><th>Why it fails</th></tr></thead>
      <tbody>
        <tr><td>Must contain <code>resource</code></td><td><code>http://other-host/?x=resource</code> also matches</td></tr>
        <tr><td>Must start with <code>http://resource</code></td><td><code>http://resource.attacker.example/</code> also matches</td></tr>
        <tr><td>Check only the given URL</td><td>Its answer can be a <b>302</b> to a forbidden URL. Check the response; don’t follow redirects</td></tr>
        <tr><td>Check the IP once</td><td>The name may point to a different IP when the server connects</td></tr>
        <tr><td>Block all private IPs</td><td>Also blocks our legitimate resource service</td></tr>
      </tbody>
    </table></div>
    <p><strong>Start from the requirement: three documents, not any URL.</strong></p>
    <h3>Connections</h3>
    <div class="table-wrap"><table class="table"><tbody>
      <tr><td>XSS (L3)</td><td>XSS runs in the browser; SSRF’s request is sent by the server</td></tr>
      <tr><td>SQLi (L4–5)</td><td>Prepared queries don’t decide which URL the server may fetch</td></tr>
      <tr><td>Access control (L6)</td><td>An internal address is not proof of who is calling or what they may do</td></tr>
      <tr><td>HTTPS (L9)</td><td>HTTPS protects the connection, not the choice of destination</td></tr>
    </tbody></table></div>`,
};

const repair = {
  key: 'repair', title: 'Repair', sub: 'a document name, not a URL',
  html: `
    <p><code>POST /exercise</code> accepts exactly one field, <code>document</code>: one text value (not a list) from <code>handbook</code>, <code>hours</code>, <code>schedule</code>. Anything else → reject, no fetch.</p>
    ${code(`$catalog = [
    'handbook' =&gt; 'http://resource:8081/public/handbook.txt',
    'hours'    =&gt; 'http://resource:8081/public/hours.txt',
    'schedule' =&gt; 'http://resource:8081/public/schedule.txt',
];
// Check: exact fields, text type, name in the catalog.
// Return the catalog URL; never a submitted URL.`, 'good', 'The server owns the URLs')}
    <p>Activity B: edit <code>lab/exercise/document_policy.php</code>, keep <code>document_url(array $input): string</code>, return the catalog URL, otherwise throw <code>InvalidArgumentException</code>. Run <code>bash lab/manage.sh policy</code> and <code>bash lab/manage.sh check</code>.</p>
    <h3>HTTP transport for the repaired reader</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Setting</th><th>Why</th></tr></thead>
      <tbody>
        <tr><td>GET with fixed headers</td><td>Doesn’t copy incoming <code>Cookie</code> or <code>Authorization</code></td></tr>
        <tr><td>No redirect following</td><td>No second address is fetched</td></tr>
        <tr><td>Status 200 only</td><td>Error and redirect pages aren’t shown</td></tr>
        <tr><td>Read up to 4097 bytes</td><td>Reject a body over 4096 bytes</td></tr>
        <tr><td>Two-second read timeout</td><td>Limits each wait for data (the whole request can take longer)</td></tr>
      </tbody>
    </table></div>
    <h3>An allowed URL can redirect</h3>
    <ol>
      <li><code>document=schedule</code> selects its approved public URL.</li>
      <li>The resource answers <strong>302</strong> to the internal report.</li>
      <li>The transport doesn’t follow it; the app answers <strong>502</strong>.</li>
      <li>The resource log gains one line for schedule (302) and <strong>none</strong> for the internal report.</li>
    </ol>
    ${note('Two separate checks', '<p>Input check: schedule is allowed. Response check: the redirect is refused.</p>', 'amber')}`,
};

const verify = {
  key: 'verify', title: 'Verify', sub: 'requests that pass and requests that fail',
  html: `
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Path</th><th>Expected</th></tr></thead>
      <tbody>
        <tr><td>Wrong input</td><td><span class="tag-bad">400 / 405</span> no fetch</td></tr>
        <tr><td><code>handbook</code> / <code>hours</code></td><td><span class="tag-good">200</span> exact public text</td></tr>
        <tr><td><code>schedule</code> (returns 302)</td><td><span class="tag-bad">502</span> no further internal request</td></tr>
      </tbody>
    </table></div>
    <h3>Rejected requests need evidence</h3>
    <ul>
      <li>Old <code>file</code> field, alone or next to a valid document.</li>
      <li>Missing or empty <code>document</code>, a list, or a name outside the catalog.</li>
      <li>Extra host, path, port, method, header or credential fields; GET instead of POST.</li>
    </ul>
    <p>Bad POST input → 400; GET → 405. Each adds <strong>one handler line</strong> and no transport or resource line. “No resource line” alone could also mean a failed connection.</p>
    <h3>Checks beyond the input gate</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Case</th><th>Expected</th></tr></thead>
      <tbody>
        <tr><td>handbook and hours</td><td>Exact public text</td></tr>
        <tr><td>Valid request + synthetic credentials and a changed Host</td><td>200. Resource sees <code>Host: resource:8081</code>, no Cookie, no Authorization</td></tr>
        <tr><td>schedule (302)</td><td>502; no request for the internal report</td></tr>
        <tr><td>4096 / 4097-byte body</td><td>200 / 502</td></tr>
        <tr><td>Upstream 503</td><td>General 502; no upstream error text</td></tr>
      </tbody>
    </table></div>
    <h3>What the local repair does not cover</h3>
    <p>Docker names and configuration must stay trusted; real services must still check who is calling; HTTPS, total time limits and egress rules need real tests; <code>/vulnerable</code> stays vulnerable on purpose. <strong>A green local run supports this endpoint’s rules only.</strong></p>
    <h3>Short evidence-based report</h3>
    <ol>
      <li>The requirement and the two destinations.</li>
      <li>Baseline, SSRF request, marker and resource log line.</li>
      <li>The cause and your changed <code>document_url</code>.</li>
      <li>Both checkers before and after your repair, with the handbook request and the schedule redirect.</li>
      <li>One deployment check you did not run, with its expected result.</li>
    </ol>`,
};

const deep = {
  mistakes: [
      ['“localhost means my computer”', 'First ask who sends the request: for the app, localhost is its own container.'],
      ['“Internal callers can be trusted”', 'Being internal is not a permission.'],
      ['“Contains / starts-with checks are enough”', '<code>http://resource.attacker.example/</code> also starts with <code>http://resource</code>.'],
      ['“The URL was allowed, so the fetch is safe”', 'An allowed URL can answer with a redirect: check the response too.'],
      ['“Block every private IP”', 'That also blocks the legitimate internal resource.'],
      ['“Egress filtering fixes SSRF”', 'It adds a layer; it does not repair the reader.'],
      ['“No resource log line proves the request was rejected”', 'It could also mean a failed connection.'],
  ],
  questions: [
      { q: 'The internal marker appears. Which log line proves the server fetched it?', a: 'The <b>resource</b> log line for <code>/internal/report</code> (with the matching handler and transport lines).', ref: 'RQ10-03' },
      { q: 'The allowed document redirects to the internal report. Which check matters?', a: 'The <b>response</b> check: don’t follow redirects; accept status 200 only.', ref: 'RQ10-07' },
      { q: 'Every request was rejected, so no credentials reached the resource. Was forwarding tested?', a: 'No. Forwarding must be tested with a <b>valid</b> request carrying synthetic credentials.', ref: 'RQ10-09' },
      { q: 'The reference passes but your endpoint fails. Is the repair done?', a: 'No. Run the checks on your own <code>/exercise</code> route.', ref: 'RQ10-11' },
      { q: 'Which program sent the request that returned the internal report?', a: 'The document reader application, not your browser.' },
      { q: 'What proves that a rejected request reached the repaired route?', a: 'Its handler log line (with no transport or resource line).' },
      { q: 'Which legitimate operation still works after the repair?', a: 'Fetching the handbook and hours documents.' },
  ],
  beyond: `<p>Mapping (stated in the slides): <strong>CWE-918</strong>. OWASP lists SSRF under <strong>A01:2025</strong> Broken Access Control; in 2021 it was <strong>A10:2021</strong> (A10:2025 is a different category).</p>`,
};

export async function render(body, topic) {
  buildSheet(body, topic, {
    journey,
    tryIt,
    exam: [observe, explain, repair, verify],
    deep,
    memory: 'Ask who sends the request. Don’t accept URLs: accept a name, let the server own the URL, refuse redirects.',
  });
}
