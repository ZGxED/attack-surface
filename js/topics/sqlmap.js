// Sheet: SQLMap (Lecture 5).
import { buildSheet, note, code, mistakes } from '../lib/sheet.js';
import { $, $$, esc } from '../lib/util.js';

const d = (t) => `<span class="u-data">${esc(t)}</span>`;
const c = (t) => `<span class="u-code">${esc(t)}</span>`;
const TESTER = { kind: 'attacker', name: 'Tester + sqlmap' };
const STU = { kind: 'student', name: 'Student' };

// ------------------------------------------------------------- follow the request (everyone)
const journey = {
  aside: 'The same Find User request from Lecture 4, now tested by a tool',
  nodes: [
    { id: 'me', kind: 'student', name: 'Browser', sub: 'POST findUser', zone: 'attacker' },
    { id: 'app', kind: 'server', name: 'find-user.php', sub: 'PHP/MySQLi', zone: 'server' },
    { id: 'db', kind: 'database', name: 'Database', sub: 'table: logins', zone: 'internal' },
  ],
  wires: { 'me-app': 'HTTP', 'app-db': 'SQL' },
  flows: [
    {
      id: 'normal', label: 'Normal search', tone: 'good', cast: { me: STU },
      intro: 'First, capture <b>one valid request</b>: the baseline. Searching <code>ali</code> finds ali and khalid.',
      steps: [
        { from: 'me', to: 'app', kind: 'req', title: 'A normal search', by: 'me', say: 'Search the directory for <code>ali</code>.',
          inside: { label: 'request.txt (keep the blank line before the body)', code: `POST /find-user.php HTTP/1.1\nHost: 127.0.0.1:8000\nContent-Type: application/x-www-form-urlencoded\nCookie: session=LAB_SESSION_ONLY\n\nfindUser=${d('ali')}` } },
        { from: 'app', to: 'db', kind: 'req', title: 'The handler glues it in', by: 'app', say: 'Building my LIKE query.',
          inside: { label: 'SQL', code: `SELECT id, username, display_name\nFROM logins WHERE username LIKE '%${d('ali')}%'` } },
        { from: 'app', to: 'me', kind: 'res', title: 'Baseline result', by: 'me', tone: 'good', say: 'ali and khalid. Saving this as my baseline.',
          verdict: { tone: 'good', text: 'A stable baseline: same request, same data, same answer every time.' } },
      ],
    },
    {
      id: 'tool', label: 'SQLMap tests it', tone: 'bad', cast: { me: TESTER },
      intro: 'sqlmap replays the captured request many times, changing only <code>findUser</code>, and compares the responses.',
      steps: [
        { at: 'me', kind: 'atk', title: 'An explicit detection profile', mood: 'sly', say: 'Only findUser, gentle settings, three techniques.',
          inside: { label: 'Command', code: 'sqlmap -r request.txt -p findUser \\\n  --level=1 --risk=1 --threads=1 --technique=BEU' } },
        { from: 'me', to: 'app', kind: 'atk', title: 'A generated “true” test', by: 'me', mood: 'sly', say: 'Same request, findUser now carries a true condition.',
          inside: { label: 'Generated request (simplified)', code: `findUser=${d('ali')}${c("%' AND 1=1 #")}` } },
        { from: 'app', to: 'me', kind: 'res', title: 'Same rows as the baseline', by: 'app', say: 'ali, khalid.' },
        { from: 'me', to: 'app', kind: 'atk', title: 'A generated “false” test', by: 'me', mood: 'sly', say: 'Now a false condition.',
          inside: { label: 'Generated request (simplified)', code: `findUser=${d('ali')}${c("%' AND 1=2 #")}` } },
        { from: 'app', to: 'me', kind: 'res', title: 'No rows', by: 'app', say: '(nothing)' },
        { at: 'me', kind: 'atk', title: 'sqlmap reports a technique', mood: 'happy', tone: 'bad', say: 'True/false differ, so: boolean-based blind.',
          text: 'That is exactly Lecture 4’s manual pair, automated. The output is a <b>claim to verify</b>: which request, which signal, fresh or resumed?',
          inside: { label: 'Output (illustrative)', code: "POST parameter 'findUser' appears to be\n'AND boolean-based blind' injectable\nback-end DBMS: MySQL" },
          verdict: { tone: 'bad', text: 'Confirmed (with a manual replay): the input changes the SQL logic.' } },
      ],
    },
    {
      id: 'fixed', label: 'After the fix', tone: 'fix', cast: { me: TESTER },
      intro: 'The handler now uses <code>LIKE ?</code> with a separately bound pattern. Retest with <b>fresh</b> tool state and valid login state.',
      steps: [
        { at: 'me', kind: 'atk', title: 'Fresh evidence, not a cached claim', mood: 'calm', say: 'Same profile, plus <code>--flush-session</code>.',
          inside: { label: 'Command', code: 'sqlmap -r request.txt -p findUser \\\n  --level=1 --risk=1 --threads=1 --technique=BEU \\\n  --flush-session --output-dir=evidence/after' } },
        { from: 'me', to: 'app', kind: 'atk', title: 'The same generated tests', by: 'me', mood: 'calm', say: 'True test, false test…',
          inside: { label: 'Generated request', code: `findUser=${d("ali%' AND 1=1 #")}` } },
        { from: 'app', to: 'db', kind: 'req', title: 'The pattern is a bound value', by: 'app', mood: 'calm', tone: 'good', say: 'The template is fixed; the whole input is just a value.',
          inside: { label: 'SQL', code: `SELECT id, username, display_name\nFROM logins WHERE username LIKE <span class="ph">?</span>\n-- bound: "%ali%' AND 1=1 #%"` } },
        { from: 'app', to: 'me', kind: 'res', title: 'No difference to exploit', by: 'me', mood: 'calm', tone: 'good', say: 'True and false look the same. Not injectable with these tests.',
          text: 'A negative result means <b>non-confirmation by the selected tests</b>. Also replay the original manual proof and check that <code>ali</code>, apostrophes and wildcards still work.',
          verdict: { tone: 'good', text: 'Effect gone, normal search still works, and the evidence is fresh.' } },
      ],
    },
  ],
  takeaway: { title: 'The rule', text: 'SQLMap <b>repeats</b> the comparison; you <b>explain</b> it. Capture one valid request, test with an explicit profile, explain the reported technique with the query, repair with <code>LIKE ?</code>, then verify with fresh tool state and normal searches.' },
};

// ------------------------------------------------------------- try it: build and read a run
const TECH = { B: 'Boolean-based blind', E: 'Error-based', U: 'UNION query-based', S: 'Stacked queries', T: 'Time-based blind', Q: 'Inline queries' };
const tryIt = {
  intro: 'Build the command, run it against a pretend portal, and judge the output',
  html: `
  <div class="guided">
    <ol class="g-steps">
      <li data-step="1"><span class="n">1</span><div><p>Press <strong>Run</strong> with the course profile.</p><p>The vulnerable handler is detected with B, E and U.</p></div></li>
      <li data-step="2"><span class="n">2</span><div><p>Tick <strong>--current-db</strong> and run again.</p><p>Metadata answers one question: the database name.</p></div></li>
      <li data-step="3"><span class="n">3</span><div><p>Switch the handler to <strong>Repaired</strong> and run, <em>without</em> --flush-session.</p><p>The tool resumes its old claim: a stale result!</p></div></li>
      <li data-step="4"><span class="n">4</span><div><p>Tick <strong>--flush-session</strong> and run again.</p><p>Fresh tests: not injectable. Now replay the manual proof too.</p></div></li>
    </ol>
    <div class="stage">
      <div class="sm-grid">
        <label>--level <select class="input" data-o="level">${[1, 2, 3, 4, 5].map((n) => `<option>${n}</option>`).join('')}</select></label>
        <label>--risk <select class="input" data-o="risk">${[1, 2, 3].map((n) => `<option>${n}</option>`).join('')}</select></label>
        <label>--threads <select class="input" data-o="threads">${[1, 2, 4, 10].map((n) => `<option>${n}</option>`).join('')}</select></label>
      </div>
      <div class="sm-checks" aria-label="Techniques">
        <span>--technique</span>${Object.keys(TECH).map((k) => `<label title="${TECH[k]}"><input type="checkbox" data-t="${k}" ${'BEU'.includes(k) ? 'checked' : ''}> ${k}</label>`).join('')}
      </div>
      <div class="sm-checks">
        <span>actions</span>
        <label><input type="checkbox" data-a="current-db"> --current-db</label>
        <label><input type="checkbox" data-a="current-user"> --current-user</label>
        <label><input type="checkbox" data-a="banner"> --banner</label>
        <label><input type="checkbox" data-a="columns"> -D course_portal -T logins --columns --count</label>
        <label><input type="checkbox" data-a="flush"> --flush-session</label>
      </div>
      <div class="sm-checks">
        <span>the lab</span>
        <label><input type="radio" name="sm-h" data-h="vuln" checked> Vulnerable handler</label>
        <label><input type="radio" name="sm-h" data-h="fixed"> Repaired handler</label>
        <label><input type="checkbox" data-expired> Login session expired</label>
      </div>
      <div class="code-label" style="margin-top:.8rem">Command</div>
      <div class="query-view" data-cmd style="margin-top:.4rem"></div>
      <div data-warn></div>
      <button class="btn btn--primary btn--small" type="button" data-run style="margin-top:.8rem">Run (simulated)</button>
      <div class="code-label" style="margin-top:1rem">Output <small>illustrative</small></div>
      <div class="query-view logs" data-out style="margin-top:.4rem">(press Run)</div>
      <div data-say aria-live="polite"></div>
    </div>
  </div>`,
  mount(el) {
    const steps = $$('[data-step]', el);
    const done = new Set();
    let stored = null; // what sqlmap's saved session remembers
    const get = () => ({
      level: $('[data-o=level]', el).value, risk: $('[data-o=risk]', el).value, threads: $('[data-o=threads]', el).value,
      tech: $$('[data-t]', el).filter((x) => x.checked).map((x) => x.dataset.t).join(''),
      a: Object.fromEntries($$('[data-a]', el).map((x) => [x.dataset.a, x.checked])),
      fixed: $('[data-h=fixed]', el).checked, expired: $('[data-expired]', el).checked,
    });
    const mark = () => {
      const now = [1, 2, 3, 4].find((n) => !done.has(n));
      steps.forEach((li) => {
        const n = Number(li.dataset.step);
        li.classList.toggle('is-done', done.has(n)); li.classList.toggle('is-now', n === now);
        $('.n', li).textContent = done.has(n) ? '✓' : n;
      });
    };
    const paint = () => {
      const o = get();
      const parts = ['sqlmap -r request.txt -p findUser', `--level=${o.level} --risk=${o.risk} --threads=${o.threads} --technique=${o.tech || '(none)'}`];
      const acts = [];
      if (o.a['current-db']) acts.push('--current-db');
      if (o.a['current-user']) acts.push('--current-user');
      if (o.a.banner) acts.push('--banner');
      if (o.a.columns) acts.push('-D course_portal -T logins --columns --count');
      if (o.a.flush) acts.push('--flush-session');
      if (acts.length) parts.push(acts.join(' '));
      $('[data-cmd]', el).textContent = parts.join(' \\\n  ');
      const warn = [];
      if (o.level !== '1') warn.push(`<b>--level=${o.level}</b> tests more inputs and payload shapes${Number(o.level) >= 2 ? ' (cookies from level 2' + (Number(o.level) >= 3 ? ', User-Agent/Referer from level 3' : '') + ')' : ''}. It is not a confidence score.`);
      if (o.risk === '2') warn.push('<b>--risk=2</b> adds heavy time-based tests.');
      if (o.risk === '3') warn.push('<b>--risk=3</b> adds OR-based tests, which can alter many rows in an UPDATE context.');
      if (o.threads !== '1') warn.push(`<b>--threads=${o.threads}</b> is a concurrency limit, not a requests-per-second cap (use --delay for spacing).`);
      if (/[ST]/.test(o.tech)) warn.push('S/T are stacked and time-heavy techniques; the course default is BEU.');
      $('[data-warn]', el).innerHTML = warn.map((w) => `<p class="sm-warn">${w}</p>`).join('');
    };
    const run = () => {
      const o = get();
      const out = [`[*] starting sqlmap (illustrative)`, `[INFO] testing POST parameter 'findUser'`];
      let say;
      if (o.a.flush) { stored = null; out.push('[INFO] flushing session file'); }
      if (o.expired) {
        out.push("[WARNING] got a 302 redirect to '/login.php'", '[WARNING] POST parameter \'findUser\' does not seem to be injectable');
        say = { k: 'err', t: 'Inconclusive, not secure.', d: 'The login session expired, so every test hit the login redirect, never the search handler. The app’s session and sqlmap’s saved state are separate: refresh the login.' };
      } else if (stored && !o.a.flush && o.fixed) {
        out.push('[INFO] resuming back-end DBMS \'mysql\'', 'sqlmap resumed the following injection point(s) from stored session:', `  Parameter: findUser (POST)  Type: ${TECH[stored[0]]}`);
        say = { k: 'bad', t: 'A stale, resumed claim!', d: 'The code changed, but sqlmap reused its cached detection. This output says nothing about the repaired handler. Add <code>--flush-session</code>.' };
        done.add(3);
      } else {
        const hits = o.fixed ? [] : [...o.tech].filter((k) => 'BEUT'.includes(k));
        if (hits.length) {
          hits.forEach((k) => out.push(`[INFO] POST parameter 'findUser' is '${TECH[k]}' injectable`));
          out.push('back-end DBMS: MySQL');
          stored = hits;
          if (o.a['current-db']) out.push("current database: 'course_portal'");
          if (o.a['current-user']) out.push("current user: 'portal_app@localhost'   ← the DB connection, not the web user");
          if (o.a.banner) out.push("banner: '8.0.x'   ← a version string, not a list of permissions");
          if (o.a.columns) out.push('Database: course_portal  Table: logins  [4 columns]', '  id int | username varchar | display_name varchar | password varchar', '  [6 entries]   ← metadata only, not a row dump');
          say = o.a['current-db'] || o.a['current-user'] || o.a.banner || o.a.columns
            ? { k: 'bad', t: 'Detected, plus the metadata you asked for.', d: 'Pick the fact that answers the exercise question. It doesn’t replace the original confirmation or the repair.' }
            : { k: 'bad', t: `Injectable: ${hits.join(', ')}.`, d: 'Now explain it: find a generated request, replay it by hand, and connect it to the LIKE query built by interpolation.' };
          if (o.tech.includes('B') && o.tech.includes('E') && o.tech.includes('U') && o.level === '1' && o.risk === '1') done.add(1);
          if (o.a['current-db']) done.add(2);
        } else {
          out.push("[WARNING] all tested parameters do not appear to be injectable");
          say = o.fixed
            ? { k: 'fix', t: 'Not injectable with these tests, and the evidence is fresh.', d: 'That means non-confirmation by the selected tests. Also replay the original manual proof and check ali, apostrophes and wildcards.' }
            : { k: 'err', t: 'Nothing found, but the bug is real.', d: 'Your technique selection left out every signal this page gives. A negative scan is not proof of a secure query.' };
          if (o.fixed && o.a.flush) done.add(4);
        }
      }
      $('[data-out]', el).textContent = out.join('\n');
      $('[data-say]', el).innerHTML = `<div class="verdict verdict--${say.k}">${esc(say.t)}<small>${say.d}</small></div>`;
      mark();
    };
    $$('select, input', el).forEach((x) => x.addEventListener('change', paint));
    $('[data-run]', el).addEventListener('click', run);
    paint(); mark();
  },
};

// ------------------------------------------------------------- for the exam
const capture = {
  key: 'capture', title: 'Capture', sub: 'one valid request',
  html: `
    <p><strong>Schema:</strong> Capture → Test → Explain → Repair → Verify. Running example: the Lecture 4 PHP/MySQLi directory search, <code>POST findUser</code>, table <code>logins</code>, columns <code>id, username, display_name</code>. SQLMap automates the tests; the query explanation makes the result meaningful.</p>
    <h3>What SQLMap automates</h3>
    <ol>
      <li>Mutate the parameter with SQL-oriented tests.</li>
      <li>Compare responses or timing.</li>
      <li>Identify usable SQL injection techniques.</li>
      <li>Fingerprint the back-end DBMS.</li>
      <li><em>Optionally</em> enumerate or exploit further.</li>
    </ol>
    <p>Capability is not authorization, and more impact is not better evidence. Course role: a <strong>controlled verifier after manual reasoning</strong>.</p>
    <h3>Two ways to supply the same POST</h3>
    ${code(`sqlmap -u "http://127.0.0.1:8000/find-user.php" --data="findUser=ali" -p findUser
sqlmap -r request.txt -p findUser`)}
    <p><code>-u</code> = URL, <code>--data</code> = POST body; <code>-r</code> reads method, body and headers from a captured file. A request file is a <strong>snapshot</strong>: it does not renew authentication or rotating tokens.</p>
    ${code(`POST /find-user.php HTTP/1.1
Host: 127.0.0.1:8000
Content-Type: application/x-www-form-urlencoded
Cookie: session=LAB_SESSION_ONLY

findUser=ali`, '', 'request.txt (keep the blank line)')}
    <p>Keep one working file for testing and a separate cleaned copy for sharing.</p>
    <h3>Authenticated requests need valid state</h3>
    <p>Capture the correct endpoint and body, required cookies and headers, and the current anti-CSRF token if used. Watch for session expiry and login redirects, rotating tokens, pagination, timestamps, caches, rate limiting and error pages.</p>
    ${note('Two kinds of state', '<p>The application’s <b>login session</b> decides access. SQLMap’s <b>saved target information</b> decides what the tool can resume. Refreshing one does not refresh the other.</p>', 'amber')}`,
};

const test = {
  key: 'test', title: 'Test', sub: 'an explicit profile',
  html: `
    ${code(`sqlmap -r request.txt -p findUser \\
  --level=1 --risk=1 --threads=1 --technique=BEU`, 'good', 'First run')}
    <div class="table-wrap"><table class="table"><tbody>
      <tr><td><code>-r</code></td><td>Captured request</td><td><code>-p</code></td><td>Named parameter</td></tr>
      <tr><td><code>--level</code></td><td>Test breadth (1–5)</td><td><code>--risk</code></td><td>Allowed test families (1–3)</td></tr>
      <tr><td><code>BEU</code></td><td>Boolean, error, UNION</td><td><code>--threads=1</code></td><td>Concurrency, not requests/second</td></tr>
      <tr><td><code>--delay</code></td><td>Spacing between requests</td><td></td><td></td></tr>
    </tbody></table></div>
    <h3>The six technique letters</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Code</th><th>Technique</th><th>What it observes or uses</th></tr></thead>
      <tbody>
        <tr><td><b>B</b></td><td>Boolean-based blind</td><td>True/false response differences</td></tr>
        <tr><td><b>E</b></td><td>Error-based</td><td>Database errors carry useful output</td></tr>
        <tr><td><b>U</b></td><td>UNION query-based</td><td>In-band output via a compatible UNION</td></tr>
        <tr><td><b>S</b></td><td>Stacked queries</td><td>Additional statements after the original</td></tr>
        <tr><td><b>T</b></td><td>Time-based blind</td><td>Response delay is the true/false signal</td></tr>
        <tr><td><b>Q</b></td><td>Inline queries</td><td>Injected subquery inside the original</td></tr>
      </tbody>
    </table></div>
    <p>The course starts with BEU: it maps to earlier lectures and avoids stacked/time-heavy behavior.</p>
    <h3>Don’t confuse --level with --risk</h3>
    <div class="two-col">
      <div class="note"><span class="note-t">--level (1–5)</span><p>Broadens payloads and boundaries. Without explicit selection, <b>cookies enter at level 2</b>, <b>User-Agent/Referer at level 3</b>.</p></div>
      <div class="note note--red"><span class="note-t">--risk (1–3)</span><p>1 is the default. <b>2</b> adds heavy time-based tests; <b>3</b> adds OR-based tests, which can alter many rows in an UPDATE context.</p></div>
    </div>
    <p>Raising <strong>level</strong> tests more inputs and payload shapes; raising <strong>risk</strong> adds stronger, more dangerous payload types. Neither is a confidence score.</p>
    <h3>Select the parameter and its location</h3>
    ${code(`sqlmap -r request.txt -p findUser --param-filter=POST ...
findUser=ali*        <span class="cm">← * marks an insertion point; not the SQL wildcard %</span>`)}
    <h3>Watch generated requests</h3>
    ${code(`... --proxy=http://127.0.0.1:8080`)}
    <p>Confirm the proxy is listening and forwarding. An interception pause can look like a timeout. <code>-t traffic.txt</code> also records traffic; keep private headers out of shared evidence.</p>`,
};

const explainStep = {
  key: 'explain', title: 'Explain', sub: 'output as claims to verify',
  html: `
    <ol>
      <li><strong>Parameter and location</strong>: e.g. <code>findUser (POST)</code>.</li>
      <li><strong>Technique</strong>: which observable signal supports the claim?</li>
      <li><strong>DBMS</strong>: a reported fingerprint vs a value forced with <code>--dbms</code>.</li>
      <li><strong>Evidence</strong>: identify a generated request and explain its response.</li>
    </ol>
    ${note('Fresh or resumed?', '<p>Look for cached/resumed information. Record the command, tool version, application state and a manual replay. A printed result alone does not establish that the <em>current</em> handler was tested.</p>', 'amber')}
    <h3>Choose evidence for the question</h3>
    ${code(`... --current-db --current-user --banner`, '', 'Metadata (keep the detection profile!)')}
    <div class="table-wrap"><table class="table"><tbody>
      <tr><td><code>--current-db</code></td><td>Current database name</td></tr>
      <tr><td><code>--current-user</code></td><td>The database <b>connection</b> identity, not the logged-in web user</td></tr>
      <tr><td><code>--banner</code></td><td>Version/banner information, not a list of permissions</td></tr>
      <tr><td><code>--dbs</code> / <code>-D</code></td><td>Visible database names / select one</td></tr>
      <tr><td><code>--tables</code> / <code>-T</code></td><td>Table names / select one</td></tr>
      <tr><td><code>--columns</code> / <code>-C</code></td><td>Column names and types / select columns</td></tr>
      <tr><td><code>--count</code></td><td>Row count</td></tr>
    </tbody></table></div>
    <p>If the lab asks for directory rows, select only its directory fields; metadata alone is not a row dump.</p>
    <h3>Connect the evidence to the claim</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Observation</th><th>What it supports</th></tr></thead>
      <tbody>
        <tr><td>Repeated true/false contrast</td><td>A condition-dependent effect, once attributed to SQL</td></tr>
        <tr><td>Database name or banner</td><td>That fact was retrieved through the tested channel</td></tr>
        <tr><td>Directory rows</td><td>A demonstrated result path; sensitivity depends on the data</td></tr>
        <tr><td>Negative result after patch</td><td>Non-confirmation by the selected tests; verify the code and original proof</td></tr>
      </tbody>
    </table></div>`,
};

const repairStep = {
  key: 'repair', title: 'Repair', sub: 'bind the pattern',
  html: `
    ${code(`$q = "SELECT id, username, display_name FROM logins
      WHERE username LIKE '<span class="hl-bad">%$s%</span>'";`, 'bad', 'Before: interpolation')}
    ${code(`$stmt = $conn->prepare('SELECT id, username, display_name
                        FROM logins WHERE username LIKE <span class="hl-good">?</span>');
$pattern = '%' . $s . '%';
$stmt->bind_param('s', <span class="hl-good">$pattern</span>);
$stmt->execute();`, 'good', 'After: fixed LIKE ? template, separately bound pattern')}
    <p>Preserve the search contract: ordinary search, names with apostrophes, and the intended wildcard behaviour (<code>%</code> and <code>_</code> are still wildcards inside a bound pattern).</p>`,
};

const verifyStep = {
  key: 'verify', title: 'Verify', sub: 'fresh evidence + normal use',
  html: `
    ${code(`sqlmap -r request.txt -p findUser \\
  --level=1 --risk=1 --threads=1 --technique=BEU \\
  <span class="hl-good">--flush-session</span> --output-dir=evidence/after`, 'good', 'Retest the repaired handler')}
    <ol>
      <li>Repair with <code>LIKE ?</code> and a separately bound pattern.</li>
      <li>Replay the <strong>original manual proof</strong> through the repaired handler.</li>
      <li>Verify ordinary search, apostrophes and intended wildcards.</li>
      <li>Run <strong>fresh</strong> detection with valid application state; keep the limits of the chosen tests.</li>
    </ol>
    <p><code>--fresh-queries</code> refreshes saved query results; it is <em>not</em> the same as clearing target session information.</p>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Application state</th><th>SQLMap state</th></tr></thead>
      <tbody><tr><td>Valid login and tokens; correct method and fixture; reach the repaired handler</td><td>Fresh target information; separate before/after records; same endpoint and parameter</td></tr></tbody>
    </table></div>
    <div class="two-col">
      <div class="note note--green"><span class="note-t">Security check</span><p>Replay the original proof: the added SQL effect disappears.</p></div>
      <div class="note"><span class="note-t">Functional check</span><p>ali, quotes and wildcards follow the search contract.</p></div>
    </div>
    <h3>What the report contains</h3>
    <div class="table-wrap"><table class="table"><tbody>
      <tr><td><strong>Request and observation</strong></td><td>Command, version, settings; route, method, parameter, state; reported technique and DBMS; a generated request and a supporting replay</td></tr>
      <tr><td><strong>Engineering explanation</strong></td><td>Source, transformation, database sink; fixed template and bound value; fresh tool result and limits; original-proof and normal-input results</td></tr>
    </tbody></table></div>
    <p>Before accepting the result, confirm the repaired handler ran: an expired login, error page, stale tool result or changing dataset can invalidate the comparison.</p>`,
};

const deep = {
  mistakes: [
      ['Treating --level or --risk as confidence scores', 'They change what is tested, not how sure the result is.'],
      ['Calling one thread a requests-per-second limit', '<code>--threads</code> is concurrency; <code>--delay</code> spaces requests.'],
      ['Reusing cached detection after a code change', 'Use <code>--flush-session</code> for a fresh retest.'],
      ['Assuming a later command inherits earlier options', 'Each invocation needs its own explicit profile (<code>--level</code>, <code>--risk</code>, <code>--technique</code>…).'],
      ['Trusting a reported DBMS as discovered', 'It may be forced with <code>--dbms</code> or resumed from saved session data.'],
      ['Confusing the web login session with SQLMap’s saved state', 'Refreshing one does not refresh the other.'],
      ['Dropping the explicit profile from a later enumeration command', 'Keep <code>--level/--risk/--threads/--technique</code> when adding actions.'],
      ['Treating a login redirect or a negative scan as proof of a secure query', 'It may be inconclusive: check the handler was reached.'],
      ['Reporting metadata or rows without explaining the construction flaw', 'Connect every conclusion to the request, query and observed effect.'],
  ],
  questions: [
      { q: 'What additional confidence can SQLMap provide after a manual finding?', a: 'Repeatable generated tests on the same request and parameter, a reported technique and DBMS fingerprint, and after the fix a fresh negative with an explicit profile. It repeats the comparison; you still explain the query and the root cause.', suggested: true },
      { q: 'Which observation would make a negative retest inconclusive?', a: 'An expired login or a redirect to the login page, an error page, a resumed (stale) result without <code>--flush-session</code>, or a changed dataset: the repaired handler may never have been tested.', ref: 'slide 24', suggested: true },
      { q: 'How would you distinguish application state from tool state?', a: 'Application state is the login session, cookies and tokens that decide access; tool state is SQLMap’s saved target information that it can resume. Refreshing one does not refresh the other.', ref: 'slide 18', suggested: true },
  ],
  beyond: `<p><strong>From the professor’s notes (§5.6, §5.9):</strong> keep each run’s evidence apart. Before the fix, save into <code>--output-dir=evidence/before</code> with a traffic file <code>-t evidence/before-http.txt</code>; after the fix, retest with <code>--flush-session --output-dir=evidence/after</code>. Then the “before” and “after” claims can never mix.</p>`,
};

export async function render(body, topic) {
  buildSheet(body, topic, {
    journey,
    tryIt,
    exam: [capture, test, explainStep, repairStep, verifyStep],
    deep,
    memory: 'Capture. Test. Explain. Repair. Verify. Automate the comparison; explain the result.',
  });
}
