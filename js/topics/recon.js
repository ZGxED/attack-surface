// Sheet: Web discovery / reconnaissance (Lecture 2).
import { buildSheet, note, code, mistakes } from '../lib/sheet.js';
import { $, $$, esc } from '../lib/util.js';

const d = (t) => `<span class="u-data">${esc(t)}</span>`;
const c = (t) => `<span class="u-code">${esc(t)}</span>`;
const TESTER = { kind: 'attacker', name: 'Tester' };

// ------------------------------------------------------------- follow the request (everyone)
const journey = {
  aside: 'Search, crawl, fuzz, verify: one stage at a time',
  nodes: [
    { id: 'search', kind: 'service', name: 'Search engine', sub: 'its copy (index) of the web', zone: 'attacker' },
    { id: 'me', kind: 'attacker', name: 'Tester', sub: 'with written scope', zone: 'attacker' },
    { id: 'target', kind: 'server', name: 'Target site', sub: 'portal.example.edu', zone: 'server' },
  ],
  wires: { 'search-me': 'PASSIVE', 'me-target': 'ACTIVE: needs authorization' },
  flows: [
    {
      id: 'search', label: '1. Search', tone: 'good', cast: { me: TESTER },
      intro: 'The portal looks empty: one page and a login button. First, ask the <b>search engine’s copy</b>. This sends nothing to the target.',
      steps: [
        { from: 'me', to: 'search', kind: 'req', title: 'A focused dork', by: 'me', say: 'What did the engine index under this domain, as PDFs?',
          inside: { label: 'The query (keep it: it’s evidence)', code: `${d('site:example.edu')} ${d('filetype:pdf')}` } },
        { from: 'search', to: 'me', kind: 'res', title: 'Indexed clues come back', by: 'search', mood: 'calm', say: 'Here’s what I saw <em>when I last visited</em>.',
          inside: { label: 'Results', code: 'portal.example.edu/old-portal/handbook.pdf\nportal.example.edu/reports/2024.pdf' } },
        { at: 'me', kind: 'res', title: 'Clues, not proof', mood: 'calm', tone: 'good', say: 'Record query, URL, title, date. These may be stale.',
          text: 'Search results are <b>historical clues</b> until the authorized target is checked directly. Opening a result on the target is already <b>active</b>.',
          verdict: { tone: 'good', text: 'Passive: public copies only. No request reached the target.' } },
      ],
    },
    {
      id: 'crawl', label: '2. Crawl', tone: 'good', cast: { me: TESTER },
      intro: 'Now <b>active</b> (scope confirmed): a crawler fetches pages and follows what the site itself links to.',
      steps: [
        { from: 'me', to: 'target', kind: 'req', title: 'Fetch the seed URL', by: 'me', say: 'Shallow first: depth 1.',
          inside: { label: 'Command', code: 'katana -u "$BASE_URL" -d 1' } },
        { from: 'target', to: 'me', kind: 'res', title: 'Parse, then queue what’s linked', by: 'target', mood: 'calm', say: 'Here’s my home page: links, a form, a script.',
          inside: { label: 'Extracted', code: 'link    /login\nform    GET /search  q=\nscript  /static/app.js → /api/users\nhint    robots.txt, sitemap.xml' } },
        { at: 'me', kind: 'res', title: 'A map, not a dump', mood: 'calm', tone: 'good', say: 'Each row: source command, key output, what it changes in my test plan.',
          text: 'A crawler finds <b>connected</b> content. It can’t see unlinked folders, hidden parameters or other virtual hosts: that’s what fuzzing is for.',
          verdict: { tone: 'good', text: 'Reachable structure mapped: paths, forms, parameters, script endpoints.' } },
      ],
    },
    {
      id: 'fuzz', label: '3. Fuzz', tone: 'bad', cast: { me: TESTER },
      intro: 'Guess <b>names nobody links to</b>: one FUZZ position, a small list, compared against a known miss.',
      steps: [
        { from: 'me', to: 'target', kind: 'req', title: 'Baseline: one known miss', by: 'me', say: 'What does “not found” look like on this site?',
          inside: { label: 'Request', code: 'GET /zz-surely-missing' } },
        { from: 'target', to: 'me', kind: 'res', title: 'A “soft 404”', by: 'target', mood: 'calm', say: '200 OK… “Sorry, page not found”.',
          text: 'The miss returns <b>200</b>, so status alone tells you nothing. Its size (900 bytes) is the signal to filter.',
          inside: { label: 'Response', code: 'HTTP/1.1 200 OK   size: 900   words: 48\n\nSorry, page not found' } },
        { from: 'me', to: 'target', kind: 'atk', title: 'Small list, calm rate', by: 'me', mood: 'sly', say: 'Ten threads, a short list, filter size 900.',
          inside: { label: 'Command', code: 'ffuf -u BASE_URL/FUZZ -w common.txt -t 10 -fs 900' } },
        { from: 'target', to: 'me', kind: 'res', title: 'Only the differences remain', by: 'target', mood: 'shocked', say: 'Some names answered differently.',
          inside: { label: 'Standouts', code: `/api      ${c('401')}  size 64\n/backup   ${c('403')}  size 199\n/old-site ${c('200')}  size 3305` },
          verdict: { tone: 'good', text: '“Found” means <b>different from the miss</b>, not “got a 200”.' } },
      ],
    },
    {
      id: 'verify', label: '4. Verify', tone: 'fix', cast: { me: TESTER },
      intro: 'A tool hit is a hypothesis. Replay it by hand before it goes on the map.',
      steps: [
        { from: 'me', to: 'target', kind: 'req', title: 'Replay the exact standout', by: 'me', say: 'Same URL, by hand, with curl.',
          inside: { label: 'Command', code: 'curl -i BASE_URL/api/' } },
        { from: 'target', to: 'me', kind: 'res', title: 'Compare with the miss', by: 'target', mood: 'calm', say: '401, and a distinct JSON error.',
          inside: { label: 'Response', code: 'HTTP/1.1 401 Unauthorized\n\n{"error":"login required"}' } },
        { at: 'me', kind: 'res', title: 'Write it conservatively', mood: 'calm', tone: 'good', say: '“/api/ returns 401 with a distinct JSON error; manually reproduced.”',
          text: 'Not “/api/ is vulnerable because ffuf found a 401”. A 401 only means the page exists and needs a login.',
          verdict: { tone: 'good', text: 'Confirmed map entry, with its evidence triple: command, key output, what it adds.' } },
      ],
    },
  ],
  takeaway: { title: 'The memory line', text: '<b>Search</b> what is indexed. <b>Crawl</b> what is linked. <b>Fuzz</b> what is missing. <b>Verify</b> what is real. And every active step stays inside written scope.' },
};

// ------------------------------------------------------------- try it: a pretend ffuf
const SITE = {
  path: {
    base: 'GET /FUZZ', miss: { s: 200, size: 900, w: 48 },
    hits: { login: { s: 200, size: 2140, w: 310, body: 'Student portal login form' }, admin: { s: 302, size: 0, w: 0, body: 'Location: /login  (redirect to a known page)' },
      api: { s: 401, size: 64, w: 4, body: '{"error":"login required"}' }, backup: { s: 403, size: 199, w: 18, body: 'Forbidden' }, 'old-site': { s: 200, size: 3305, w: 520, body: '<title>Portal (2019 version)</title>' } },
    list: ['admin', 'api', 'backup', 'images', 'login', 'old-site', 'test', 'uploads', 'wp-admin', 'zz-nope'],
  },
  param: {
    base: 'GET /page?FUZZ=key', miss: { s: 200, size: 1200, w: 160 },
    hits: { debug: { s: 200, size: 1890, w: 260, body: 'page + a debug panel with timings' } },
    list: ['admin', 'debug', 'id', 'lang', 'page', 'q', 'sort', 'test'],
  },
  host: {
    base: 'Host: FUZZ.example.edu', miss: { s: 200, size: 900, w: 48 },
    hits: { portal: { s: 200, size: 2140, w: 310, body: 'The normal portal (already known)' }, staging: { s: 200, size: 2610, w: 402, body: '<title>Portal STAGING</title>' } },
    list: ['dev', 'mail', 'portal', 'staging', 'test', 'vpn', 'www'],
  },
};

const tryIt = {
  intro: 'A pretend target and a pretend ffuf. Nothing leaves your browser',
  html: `
  <div class="guided">
    <ol class="g-steps">
      <li data-step="1"><span class="n">1</span><div><p>Press <strong>Measure a miss</strong>.</p><p>On this site, a page that doesn’t exist still answers 200. Note its size.</p></div></li>
      <li data-step="2"><span class="n">2</span><div><p>Press <strong>Run ffuf</strong> with no filter.</p><p>Almost every row is the same miss: a status code alone proves nothing.</p></div></li>
      <li data-step="3"><span class="n">3</span><div><p>Turn on <strong>Filter the miss size</strong> and run again.</p><p>Only the responses that differ from the miss remain.</p></div></li>
      <li data-step="4"><span class="n">4</span><div><p>Click <strong>Verify</strong> on a standout.</p><p>Replay it by hand; only then does it go on your map.</p></div></li>
    </ol>
    <div class="stage">
      <div class="mode-switch" role="group" aria-label="FUZZ position">
        <button type="button" data-m="path" aria-pressed="true">Path</button>
        <button type="button" data-m="param" aria-pressed="false">Parameter name</button>
        <button type="button" data-m="host" aria-pressed="false">Virtual host</button>
      </div>
      <div class="query-view" data-cmd style="margin-top:.8rem"></div>
      <div style="display:flex;flex-wrap:wrap;gap:.5rem;margin:.8rem 0">
        <button class="btn btn--small" type="button" data-miss>Measure a miss</button>
        <button class="btn btn--green btn--small" type="button" data-filter aria-pressed="false">Filter the miss size: off</button>
        <button class="btn btn--primary btn--small" type="button" data-run>Run ffuf</button>
      </div>
      <div data-results></div>
      <div data-say aria-live="polite"></div>
      <div class="code-label" style="margin-top:1rem">Your attack-surface map</div>
      <ul class="recon-map" data-map><li class="empty">Nothing confirmed yet.</li></ul>
    </div>
  </div>`,
  mount(el) {
    const steps = $$('[data-step]', el);
    const done = new Set();
    let m = 'path', filter = false, missKnown = {};
    const map = new Map();
    const mark = () => {
      const now = [1, 2, 3, 4].find((n) => !done.has(n));
      steps.forEach((li) => {
        const n = Number(li.dataset.step);
        li.classList.toggle('is-done', done.has(n)); li.classList.toggle('is-now', n === now);
        $('.n', li).textContent = done.has(n) ? '✓' : n;
      });
    };
    const say = (k, t, dd) => { $('[data-say]', el).innerHTML = `<div class="verdict verdict--${k}">${esc(t)}<small>${dd}</small></div>`; mark(); };
    const cmd = () => {
      const S = SITE[m];
      const fs = filter && missKnown[m] ? ` -fs ${S.miss.size}` : '';
      $('[data-cmd]', el).innerHTML = m === 'path' ? `ffuf -u BASE_URL/${c('FUZZ')} -w common.txt -t 10${fs}`
        : m === 'param' ? `ffuf -w burp-parameter-names.txt:FUZZ -u BASE_URL/page?${c('FUZZ')}=key -t 10${fs}`
          : `ffuf -w subdomains-top.txt:FUZZ -u http://TARGET_IP/ -H 'Host: ${c('FUZZ')}.example.edu' -t 10${fs}`;
    };
    const res = (w) => SITE[m].hits[w] || { ...SITE[m].miss, body: m === 'param' ? 'the normal page, unchanged' : 'Sorry, page not found' };
    const label = (w) => (m === 'path' ? `/${w}` : m === 'param' ? `?${w}=key` : `${w}.example.edu`);
    const paintMap = () => {
      $('[data-map]', el).innerHTML = map.size ? [...map.values()].map((x) => `<li>${x}</li>`).join('') : '<li class="empty">Nothing confirmed yet.</li>';
    };
    const run = () => {
      const S = SITE[m];
      const rows = S.list.map((name) => ({ ...res(name), name }));
      const shown = filter && missKnown[m] ? rows.filter((r) => r.size !== S.miss.size) : rows;
      $('[data-results]', el).innerHTML = `
        <div class="table-wrap"><table class="table ffuf">
          <thead><tr><th>FUZZ</th><th>Status</th><th>Size</th><th>Words</th><th></th></tr></thead>
          <tbody>${shown.map((r) => `<tr class="${r.size === S.miss.size ? 'is-miss' : 'is-hit'}"><td><code>${esc(r.name)}</code></td><td>${r.s}</td><td>${r.size}</td><td>${r.w}</td><td>${r.size !== S.miss.size ? `<button class="btn btn--small" type="button" data-ver="${esc(r.name)}">Verify</button>` : ''}</td></tr>`).join('')}</tbody>
        </table></div>`;
      $$('[data-ver]', el).forEach((b) => b.addEventListener('click', () => {
        const w = b.dataset.ver, r = res(w);
        map.set(`${m}:${w}`, `<b>${esc(label(w))}</b> returns ${r.s} (${r.size} bytes): ${esc(r.body)}. Manually reproduced.`);
        paintMap(); done.add(4);
        say('fix', `Verified ${label(w)}.`, `Replayed by hand: <code>${r.s}</code>, ${r.size} bytes, “${esc(r.body)}”. Added to the map with its evidence. Note: it may exist without being vulnerable or accessible.`);
      }));
      if (!filter || !missKnown[m]) {
        if (m === 'path') done.add(2);
        say('ok', `${rows.length} results, most identical.`, `Rows with size ${S.miss.size} look exactly like the miss. ${missKnown[m] ? 'Turn on the filter.' : 'Measure a miss first so you know what to filter.'}`);
      } else {
        done.add(3);
        say('ok', `${shown.length} standouts left.`, 'These differ from the miss in size. Status 200, 401 or 403 doesn’t matter by itself: the difference does. Now verify one.');
      }
    };
    $$('[data-m]', el).forEach((b) => b.addEventListener('click', () => {
      m = b.dataset.m;
      $$('[data-m]', el).forEach((x) => x.setAttribute('aria-pressed', x === b));
      $('[data-results]', el).innerHTML = ''; cmd();
    }));
    $('[data-miss]', el).addEventListener('click', () => {
      missKnown[m] = true; done.add(1); cmd();
      const S = SITE[m];
      say('ok', `Baseline miss: ${S.miss.s}, ${S.miss.size} bytes, ${S.miss.w} words.`, m === 'param' ? 'An unknown parameter name leaves the page unchanged.' : 'A made-up name still gets <b>200</b> (a “soft 404”). So the size is the signal, not the status.');
    });
    const f = $('[data-filter]', el);
    f.addEventListener('click', () => { filter = !filter; f.setAttribute('aria-pressed', filter); f.textContent = `Filter the miss size: ${filter ? 'on' : 'off'}`; cmd(); });
    $('[data-run]', el).addEventListener('click', run);
    cmd(); mark();
  },
};

// ------------------------------------------------------------- for the exam
const search = {
  key: 'search', title: 'Search', sub: 'the index, not the target',
  html: `
    <p><strong>Organizer:</strong> Gate 0 (written scope) → <strong>Search</strong> public indexes → <strong>Crawl</strong> reachable links → <strong>Fuzz</strong> unlinked names → <strong>Verify</strong> manual proof + map. Each stage reduces uncertainty; none turns a clue into a finding by itself.</p>
    <h3>Gate 0: passive or active?</h3>
    <div class="two-col">
      <div class="note note--green"><span class="note-t">Passive</span><p>Search index, public archives, public code and certificate logs.</p></div>
      <div class="note note--red"><span class="note-t">Active (needs explicit scope)</span><p>Crawler requests, ffuf requests, Host/header probes. Opening a search result on the target is already active.</p></div>
    </div>
    <p>If a step sends a request to the target: explicit authorization, rate limits and stop conditions apply.</p>
    <h3>A Google dork</h3>
    <p>A focused search query combining ordinary terms with operators to narrow <em>indexed</em> results. It can expose forgotten public pages, file types, path patterns and old naming. It cannot prove the URL still exists, the content is current, a protected resource is accessible, or that anything is vulnerable.</p>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Operator</th><th>Question</th><th>Example</th></tr></thead>
      <tbody>
        <tr><td><code>site:</code></td><td>What did the engine index under this domain?</td><td><code>site:example.edu</code></td></tr>
        <tr><td><code>inurl:</code></td><td>Which indexed URLs contain this word?</td><td><code>site:example.edu inurl:admin</code></td></tr>
        <tr><td><code>intitle:</code></td><td>Which indexed pages use this title text?</td><td><code>site:example.edu intitle:"index of"</code></td></tr>
        <tr><td><code>filetype:</code></td><td>Which indexed files have this type?</td><td><code>site:example.edu filetype:pdf</code></td></tr>
        <tr><td>Quotes</td><td>Where does this exact phrase appear?</td><td><code>site:example.edu "student portal"</code></td></tr>
        <tr><td>Minus sign</td><td>Which noisy term or host to exclude?</td><td><code>site:example.edu -site:www.example.edu</code></td></tr>
      </tbody>
    </table></div>
    <p><strong>Build one constraint at a time</strong>: a good query answers one discovery question and gives a small reviewable set. Piling on operators makes results impossible to interpret or reproduce.</p>
    <h3>Record before touching anything</h3>
    <p>Exact query, result URL and title, snippet or file type, date. Classify: already-known, new path to check later, stale-looking, or <strong>outside scope: record, do not follow</strong>. The query is part of the evidence.</p>
    <h3>Pitfalls</h3>
    <p>Stale index; redirect surprise to an out-of-scope host; snippet overconfidence; operator drift pulling in third parties; and a public result does not authorize deeper testing. If following a result would leave the assigned hosts, stop at the result and record it.</p>`,
};

const crawl = {
  key: 'crawl', title: 'Crawl', sub: 'follow the reachable graph',
  html: `
    <p>Seed URL → crawler (<strong>fetch → parse → queue</strong>) → links and redirects, forms and parameters, JavaScript endpoints, <code>robots.txt</code> and sitemap → new URLs re-enter the queue → attack-surface map. A crawler discovers relationships the application already exposes; it doesn’t guess names.</p>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>From HTML and responses</th><th>From application hints</th></tr></thead>
      <tbody>
        <tr><td>Links and redirects</td><td>JavaScript API endpoints</td></tr>
        <tr><td>Forms, methods, field names</td><td><code>robots.txt</code> and <code>sitemap.xml</code></td></tr>
        <tr><td>Query parameters</td><td>Comments and email-like strings</td></tr>
        <tr><td>Referenced scripts and resources</td><td>New paths for the map</td></tr>
      </tbody>
    </table></div>
    ${code(`python3 ReconSpider.py "$BASE_URL"
katana -u "$BASE_URL" -d 1`, '', 'Bounded crawling')}
    <p>Before: confirm the exact host is assigned; crawl shallow first (katana’s default depth is <strong>3</strong>); add <code>-jc</code> only if JavaScript endpoints are needed; decide how out-of-scope redirects are handled. After: deduplicate, separate links/forms/parameters, manually open only high-value in-scope leads.</p>
    <h3>A map, not a dump</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Crawler output</th><th>Map field</th><th>Next question</th></tr></thead>
      <tbody>
        <tr><td><code>/login</code></td><td>Path / auth boundary</td><td>Which method, cookies and parameters appear?</td></tr>
        <tr><td><code>/api/users</code></td><td>API path</td><td>Public, user or admin trust level?</td></tr>
        <tr><td><code>q=</code></td><td>Input parameter</td><td>Where is it reflected or processed?</td></tr>
        <tr><td>JavaScript URL</td><td>Client-side dependency</td><td>Which endpoints or routes does it reveal?</td></tr>
        <tr><td><code>/uploads/</code></td><td>Stored-content path</td><td>What file operations are exposed?</td></tr>
      </tbody>
    </table></div>
    <p>One <strong>evidence triple</strong> per row: source command, key output, and what it changes in the test plan.</p>
    <h3>What crawling misses</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Invisible to a crawler</th><th>Why</th><th>Example</th></tr></thead>
      <tbody>
        <tr><td>Unlinked directories and backups</td><td>No link points to the name</td><td><code>/backup/</code>, <code>index.php.bak</code></td></tr>
        <tr><td>Hidden parameter names</td><td>No page exposes the parameter</td><td><code>/profile?debug=1</code></td></tr>
        <tr><td>Private/staging virtual hosts</td><td>The Host header selects a different site</td><td><code>staging.example.edu</code> on the same IP</td></tr>
        <tr><td>Alternate names and extensions</td><td>No inbound reference</td><td><code>config.php.old</code>, <code>report.xlsx</code></td></tr>
      </tbody>
    </table></div>`,
};

const fuzz = {
  key: 'fuzz', title: 'Fuzz', sub: 'structured guessing with ffuf',
  html: `
    <p>Place the marker <code>FUZZ</code> in <strong>exactly one</strong> request location, feed a bounded candidate list, and compare each response with a known miss.</p>
    <div class="two-col">
      <div class="note note--green"><span class="note-t">Good question</span><p>Does one of these common paths exist? Does this endpoint accept one of these parameter names? Does the server recognize one of these virtual hosts?</p></div>
      <div class="note note--red"><span class="note-t">Bad question</span><p>What if I try everything everywhere? Which passwords work? Which session/token values are valid?</p></div>
    </div>
    <h3>The bounded ffuf loop</h3>
    <p>1 <strong>Baseline</strong> (one known miss) → 2 <strong>Place FUZZ</strong> (path / param / Host) → 3 <strong>Send</strong> (small list, calm rate) → 4 <strong>Filter</strong> (code + size + words) → 5 <strong>Verify</strong> (manual replay). “Found” doesn’t mean “got a 200”: it means <em>different from the miss</em>. A 403 can be a lead; a 200 of 900 bytes saying “Sorry, page not found” is a miss.</p>
    ${code(`ffuf -u BASE_URL/FUZZ -w common.txt -t 10`, '', 'Path discovery')}
    ${code(`ffuf -w burp-parameter-names.txt:FUZZ -u BASE_URL/page?FUZZ=key -fs MISS_SIZE`, '', 'Parameter-name discovery (the value stays fixed; GET and POST tested separately)')}
    ${code(`ffuf -w subdomains-top1million-5000.txt:FUZZ -u http://TARGET_IP/ -H 'Host: FUZZ.example.edu' -fs MISS_SIZE`, '', 'Virtual-host discovery')}
    <p>For virtual hosts, unknown names may all get the same default page with status 200, so size/title differences are the signal. Treat a standout as a new in-scope host only if the scope permits that name.</p>
    <h3>Four bounds and a stop rule, before every active run</h3>
    <div class="table-wrap"><table class="table"><tbody>
      <tr><td><strong>Target</strong></td><td>One assigned host</td></tr>
      <tr><td><strong>List</strong></td><td>Smallest useful set</td></tr>
      <tr><td><strong>Rate</strong></td><td>Few threads + timeout</td></tr>
      <tr><td><strong>Depth</strong></td><td>Shallow, no recursion</td></tr>
      <tr><td><strong>Stop</strong></td><td>If the target slows, blocks, redirects outside scope, or reveals unexpected real data</td></tr>
    </tbody></table></div>`,
};

const verify = {
  key: 'verify', title: 'Verify', sub: 'manual proof before the map',
  html: `
    <ol>
      <li>Replay the exact standout request with curl, browser or proxy Repeater.</li>
      <li>Compare it with the known miss: status, length, title, body, redirect.</li>
      <li>Interpret conservatively: a resource may exist without being vulnerable or accessible.</li>
      <li>Record the command, key response lines, and what it adds to the map.</li>
    </ol>
    <div class="two-col">
      <div class="note note--green"><span class="note-t">Confirmed map entry</span><p>“/api/ returns 401 and a distinct JSON error; manually reproduced.”</p></div>
      <div class="note note--red"><span class="note-t">Overclaim</span><p>“/api/ is vulnerable because ffuf found a 401.”</p></div>
    </div>
    <p>401 only means “you need to log in”: the page exists, not that it’s broken.</p>
    <h3>Lab: search, crawl, fuzz, verify</h3>
    <ol>
      <li><strong>Search:</strong> two focused <code>site:</code> queries; record one useful indexed clue.</li>
      <li><strong>Crawl:</strong> one bounded crawler; extract paths, forms, parameters, script references.</li>
      <li><strong>Fuzz:</strong> establish one miss, then one small path list with <code>ffuf -t 10</code>.</li>
      <li><strong>Verify:</strong> manually replay one crawler lead and one fuzzing lead.</li>
      <li><strong>Map:</strong> add only confirmed hosts, paths and inputs, each with an evidence triple.</li>
    </ol>
    <h3>Course safety boundary</h3>
    <p>Only the assigned scope; small lists, few threads, generous timeouts, shallow depth. Never use discovery tooling to guess passwords, tokens or real user identifiers. Stop on a stop condition, preserve minimal evidence, notify staff. <strong>A search result, link, crawler edge or ffuf hit does not extend permission.</strong></p>`,
};

const deep = {
  mistakes: [
      ['Treating a search snippet as current proof', 'The index is a historical copy.'],
      ['Treating crawler output as complete coverage', 'Crawlers miss everything unlinked.'],
      ['Treating one status code as “found”', 'Compare status, size, words and lines with a measured miss.'],
      ['Running a giant list before measuring a miss', 'Baseline first, then a small list.'],
      ['Following redirects or new hosts beyond scope', 'Stop and record instead.'],
      ['Saving noisy output without commands or interpretation', 'Keep the evidence triple for every row.'],
  ],
  after: `<p><strong>Discovery is a sequence of hypotheses. Each tool should answer one question at a time.</strong></p>`,
  questions: [
      { q: 'Which stage gives you the most confidence: search, crawl, fuzz or verify?', a: 'Verify: a manual replay compared with a known miss is the only stage that confirms something. Search, crawl and fuzz produce leads; none turns a clue into a finding by itself.', suggested: true },
      { q: 'What evidence would make you move from one stage to the next?', a: 'A recorded, in-scope lead: an indexed clue worth checking, crawled paths and parameters (plus the gaps a crawler can’t see), then a standout response that differs from the known miss, always inside written scope and the stop rules.', suggested: true },
  ],
  beyond: `<p><strong>Not in the slides:</strong> many sites publish <code>/.well-known/security.txt</code> (RFC 9116): who to contact about a security issue, and often a link to their policy. It tells you how to report. It is <strong>not</strong> permission to test: scope still comes from your written authorization, exactly as in Gate 0.</p>`,
};

export async function render(body, topic) {
  buildSheet(body, topic, {
    journey,
    tryIt,
    exam: [search, crawl, fuzz, verify],
    deep,
    memory: 'Search what is indexed. Crawl what is linked. Fuzz what is missing. Verify what is real.',
  });
}
