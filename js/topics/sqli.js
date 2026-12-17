// Detail D: SQL injection (Lecture 4)
import { buildSheet, note, code, mistakes } from '../lib/sheet.js';
import { renderQuery, run, runPrepared, getDB } from '../lib/sqlengine.js';
import { $, $$, esc } from '../lib/util.js';
import { journey as loginJourney, unionJourney, booleanJourney } from './sqli-journey.js';

const journey = {
  aside: 'Pick a scenario: each one is the normal flow, the attack, then the fix',
  variantLabel: 'Scenario',
  variants: [
    { label: 'Login bypass', note: '<b>Login bypass</b> (login.php): the input changes a WHERE condition, and the handler trusts the first row.', spec: loginJourney },
    { label: 'UNION', note: '<b>UNION-based</b> (find-user.php): results come back in the normal page. Measure the shape, then find the printed positions.', spec: unionJourney },
    { label: 'Boolean (true/false)', note: '<b>Boolean</b> (find-user.php): no data printed; a true/false pair changes the result. The confirmation step, and the basis of blind inference.', spec: booleanJourney },
  ],
};

const PASSWORDS = ['ali-2026', 'sara.secret', 'khalid#pass', 'green-door', 'team-one-pw', 'team-x-pw'];

// ---------------------------------------------------------------- try it (guided, everyone)
const tryIt = {
  intro: 'A real database runs in your browser with made-up users',
  html: `
  <div class="guided">
    <ol class="g-steps">
      <li data-step="1"><span class="n">1</span><div><p>Type a username, like <code>sara</code>.</p><p>It sits inside the quotes, in a grey box: the database reads it as a name.</p></div></li>
      <li data-step="2"><span class="n">2</span><div><p>Press <strong>Try the trick</strong>.</p><p>Red means your text escaped the quotes and became part of the SQL itself.</p></div></li>
      <li data-step="3"><span class="n">3</span><div><p>Turn on <strong>Prepared statement</strong> and try again.</p><p>The question stays fixed. Your text is sent separately, so the trick finds nobody.</p></div></li>
    </ol>
    <div class="stage">
      <div class="field">
        <label for="try-in">Username</label>
        <input class="input" id="try-in" value="ali" autocomplete="off" spellcheck="false">
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:.5rem;margin-bottom:1rem">
        <button class="btn btn--red btn--small" type="button" data-trick>Try the trick</button>
        <button class="btn btn--green btn--small" type="button" data-prep aria-pressed="false">Prepared statement: off</button>
      </div>
      <div class="code-label">What the server asks the database</div>
      <div class="query-view" data-q style="margin-top:.4rem"></div>
      <div class="query-legend">
        <span class="k-data">your text as a name</span>
        <span class="k-code">your text as SQL code</span>
        <span class="k-cmt">ignored</span>
      </div>
      <div class="bound" data-bound></div>
      <div data-say aria-live="polite"></div>
    </div>
  </div>`,
  mount(el) {
    const input = $('#try-in', el);
    const prep = $('[data-prep]', el);
    const steps = $$('[data-step]', el);
    const done = new Set();
    let prepared = false;
    const mark = () => {
      const now = [1, 2, 3].find((n) => !done.has(n));
      steps.forEach((li) => {
        const n = Number(li.dataset.step);
        li.classList.toggle('is-done', done.has(n));
        li.classList.toggle('is-now', n === now);
        $('.n', li).textContent = done.has(n) ? '✓' : n;
      });
    };
    const paint = async () => {
      const v = input.value;
      let res, say;
      if (!prepared) {
        const pre = "SELECT username FROM logins\nWHERE username = '";
        const sql = pre + v + "'";
        const r = renderQuery(sql, [[pre.length, pre.length + v.length]]);
        $('[data-q]', el).innerHTML = r.html;
        $('[data-bound]', el).textContent = '';
        res = await run(sql);
        if (r.userBecameCode) done.add(2);
        const names = res.error ? null : res.rows.map((x) => x[0]);
        say = res.error
          ? { k: 'err', t: 'The database got confused.', d: 'Your quotes don’t match up, so the SQL is broken. Attackers use errors like this as a first clue.' }
          : r.userBecameCode
            ? { k: 'bad', t: names.length > 1 ? `The database returned all ${names.length} users!` : names.length ? `Matched ${names[0]} with a trick.` : 'Your text changed the question.', d: 'Part of what you typed was read as SQL code, so it rewrote the question.' }
            : { k: 'ok', t: names.length ? `Found: ${names.join(', ')}` : 'No user with that name.', d: 'Your text stayed a plain name. Nothing unusual happened.' };
      } else {
        $('[data-q]', el).innerHTML = 'SELECT username FROM logins\nWHERE username = <span class="ph">?</span>';
        $('[data-bound]', el).textContent = `sent separately: ${JSON.stringify(v)}`;
        res = await runPrepared('SELECT username FROM logins WHERE username = ?', [v]);
        const names = res.rows.map((x) => x[0]);
        if (/['#]|or\s/i.test(v)) done.add(3);
        say = { k: 'fix', t: names.length ? `Found: ${names.join(', ')}` : 'No user with that exact name.', d: 'With a prepared statement your text can only ever be a value. Quotes and # are just characters.' };
      }
      if (v.trim() && v !== 'ali') done.add(1);
      $('[data-say]', el).innerHTML = `<div class="verdict verdict--${say.k}">${esc(say.t)}<small>${say.d}</small></div>`;
      mark();
    };
    input.addEventListener('input', paint);
    $('[data-trick]', el).addEventListener('click', () => { input.value = "ali' OR 1=1 #"; paint(); });
    prep.addEventListener('click', () => {
      prepared = !prepared;
      prep.setAttribute('aria-pressed', prepared);
      prep.textContent = `Prepared statement: ${prepared ? 'on' : 'off'}`;
      paint();
    });
    paint(); // render the query from the default value immediately (don't wait for the DB)
    mark();
  },
};

// ---------------------------------------------------------------- observe: find-user lab
const FIND_PRESETS = [
  ['Baseline', [['ali', 'normal search: save these rows']]],
  ['Probe', [["'", 'one quote: does anything break?']]],
  ['Confirm with a true/false pair', [["ali%' AND 1=1 #", 'true: same rows as baseline'], ["ali%' AND 1=2 #", 'false: no rows']]],
  ['Count the columns', [["' ORDER BY 3 #", 'works: at least 3 columns'], ["' ORDER BY 4 #", 'error: exactly 3']]],
  ['UNION evidence', [
    ["' AND 1=2 UNION SELECT 0,'MARK_USER','MARK_NAME' #", 'which positions does the page print?'],
    ["' AND 1=2 UNION SELECT id,username,display_name FROM logins WHERE username='sara' #", 'retrieve a chosen row'],
    ["' AND 1=2 UNION SELECT id,username,password FROM logins #", 'impact: a column the page never meant to show'],
  ]],
];

function findUserLab() {
  return `
  <div class="lab" data-lab="find">
    <div class="lab-head">
      <h4>Lab: the Find User search</h4>
      <div class="mode-switch" role="group" aria-label="Handler version">
        <button type="button" data-mode="vuln" aria-pressed="true">Vulnerable handler</button>
        <button type="button" data-mode="safe" aria-pressed="false">Repaired handler</button>
      </div>
    </div>
    <p>This is the lecture’s course portal. The search box sends <code>findUser</code> to the server, which builds a query against the <code>logins</code> table. The page prints the <code>username</code> and <code>display_name</code> columns. It runs a real database inside your browser, filled with made-up accounts.</p>
    <div class="two-col">
      <div>
        <div class="app-window">
          <div class="app-bar"><span class="dots"><i></i><i></i><i></i></span><span class="url">http://127.0.0.1:8000/find-user.php</span></div>
          <div class="app-body">
            <form class="inline-form" data-form>
              <label class="sr-only" for="find-in" style="position:absolute;left:-9999px">Find user</label>
              <input class="input" id="find-in" value="ali" autocomplete="off" spellcheck="false">
              <button class="btn" type="submit">Search</button>
            </form>
            <div data-results style="margin-top:1rem"></div>
          </div>
        </div>
        <div class="presets" data-presets style="margin-top:1rem">
          ${FIND_PRESETS.map(([g, items]) => `
            <span class="presets-label">${g}</span>
            ${items.map(([v, t]) => `<button class="btn btn--small" type="button" data-v="${esc(v)}" title="${esc(t)}">${esc(v)}</button>`).join('')}
          `).join('')}
        </div>
      </div>
      <div>
        <div class="code-label" style="color:var(--chalk-dim)">The request</div>
        <pre class="code" data-req style="margin-top:.4rem"></pre>
        <div class="code-label" style="color:var(--chalk-dim)">What the server sends to the database</div>
        <div class="query-view" data-query style="margin-top:.4rem"></div>
        <div class="query-legend">
          <span class="k-data">your input as a value</span>
          <span class="k-code">your input as SQL code</span>
          <span class="k-cmt">commented out</span>
        </div>
        <div class="bound" data-bound></div>
        <div data-verdict aria-live="polite"></div>
      </div>
    </div>
  </div>`;
}

async function mountFindLab(root) {
  const lab = $('[data-lab="find"]', root);
  let mode = 'vuln';
  const input = $('#find-in', lab);

  const go = async () => {
    const v = input.value;
    $('[data-req]', lab).textContent = `POST /find-user.php HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n\nfindUser=${encodeURIComponent(v).replace(/%20/g, '+')}`;
    let res, verdict;
    if (mode === 'vuln') {
      const pre = "SELECT id, username, display_name\nFROM logins\nWHERE username LIKE '%";
      const sql = pre + v + "%'";
      const r = renderQuery(sql, [[pre.length, pre.length + v.length]]);
      $('[data-query]', lab).innerHTML = r.html;
      $('[data-bound]', lab).textContent = '';
      res = await run(sql);
      verdict = judgeFind(v, r, res);
    } else {
      $('[data-query]', lab).innerHTML = 'SELECT id, username, display_name\nFROM logins\nWHERE username LIKE <span class="ph">?</span>';
      $('[data-bound]', lab).textContent = `bound separately: pattern = ${JSON.stringify('%' + v + '%')}`;
      res = await runPrepared('SELECT id, username, display_name FROM logins WHERE username LIKE ?', ['%' + v + '%']);
      verdict = { kind: 'fix', t: 'The SQL text did not change.', d: 'Your input travelled separately as the value of <code>?</code>. Quotes, <code>#</code> and keywords are just characters to search for. <code>%</code> and <code>_</code> still act as LIKE wildcards, which is the search’s intended behaviour.' };
    }
    $('[data-results]', lab).innerHTML = renderRows(res);
    $('[data-verdict]', lab).innerHTML = `<div class="verdict verdict--${verdict.kind}">${verdict.t}<small>${verdict.d}</small></div>`;
  };

  $('[data-form]', lab).addEventListener('submit', (e) => { e.preventDefault(); go(); });
  $$('[data-v]', lab).forEach((b) => b.addEventListener('click', () => { input.value = b.dataset.v; go(); }));
  $$('.mode-switch button', lab).forEach((b) => b.addEventListener('click', () => {
    mode = b.dataset.mode;
    $$('.mode-switch button', lab).forEach((x) => x.setAttribute('aria-pressed', x === b));
    go();
  }));
  $('[data-results]', lab).innerHTML = '<p class="loading">Starting the database…</p>';
  await getDB();
  go();
}

function renderRows(res) {
  if (res.error) return `<div class="db-error">${esc(res.error)}</div>`;
  if (!res.rows.length) return '<p class="result-empty">No users found.</p>';
  // the page shows only positions 2 and 3
  return `<table class="result-table"><thead><tr><th>username</th><th>display name</th></tr></thead><tbody>
    ${res.rows.map((r) => {
      const leak = PASSWORDS.includes(String(r[2])) || /^MARK_/.test(String(r[1]));
      return `<tr class="${leak ? 'leak' : ''}"><td>${esc(r[1])}</td><td>${esc(r[2])}</td></tr>`;
    }).join('')}</tbody></table>`;
}

function judgeFind(v, r, res) {
  if (res.error && /order\s+by/i.test(v)) {
    return { kind: 'bad', t: 'ORDER BY 4 failed, so the query has exactly 3 columns.', d: 'ORDER BY 3 worked and ORDER BY 4 fails, so this fixed query returns exactly 3 output columns. A UNION SELECT must also return 3.' };
  }
  if (res.error && /union/i.test(v)) {
    return { kind: 'bad', t: 'UNION failed: the column counts differ.', d: 'Both SELECTs must return the same number of columns. Count them with ORDER BY first.' };
  }
  if (res.error) {
    return { kind: 'err', t: 'The database returned an error, and the page showed it.', d: 'A quote error is a <strong>clue</strong>, not proof. Confirm with a repeatable true/false pair before claiming SQL injection. Showing raw database errors is also a misconfiguration (sheet H).' };
  }
  if (!r.userBecameCode) {
    return { kind: 'ok', t: 'Your input stayed inside the quotes.', d: 'It was read as a search value. This is the baseline: save the rows, status and page shape so you can compare later responses with it.' };
  }
  if (/union/i.test(v)) {
    const leaked = res.rows.some((row) => PASSWORDS.includes(String(row[2])));
    return leaked
      ? { kind: 'bad', t: 'UNION pulled a column the page was never meant to show.', d: 'The second SELECT returned passwords through the normal result table. Both SELECTs had three columns, and the page printed positions 2 and 3.' }
      : { kind: 'bad', t: 'A second SELECT was added with UNION.', d: '<code>AND 1=2</code> removed the original rows, so every row you see came from your SELECT. The markers show which positions the page prints: 2 and 3.' };
  }
  if (/order\s+by/i.test(v)) {
    return { kind: 'bad', t: 'Your input added an ORDER BY clause.', d: 'Sorting by column 3 works, so the query has at least 3 output columns. If ORDER BY 4 fails, it has exactly 3. That is the width a UNION SELECT must match.' };
  }
  if (/1\s*=\s*2/.test(v)) {
    return { kind: 'bad', t: 'False condition: no rows.', d: 'Compare with the <code>AND 1=1</code> request. True keeps the baseline rows, false removes them. A repeatable difference caused by SQL logic confirms the injection.' };
  }
  if (/1\s*=\s*1/.test(v)) {
    return { kind: 'bad', t: 'True condition: the same rows as the baseline.', d: 'On its own this proves little. Now send the <code>AND 1=2</code> version. If that returns nothing, your input is controlling the WHERE logic.' };
  }
  return { kind: 'bad', t: 'Your input changed the query’s grammar.', d: 'Part of what you typed is being read as SQL code, not as a value.' };
}

// ---------------------------------------------------------------- observe: login lab
const LOGIN_PRESETS = [
  ['ali', 'ali-2026', 'correct login'],
  ['ali', 'wrong', 'wrong password'],
  ["admin' OR 1=1 #", 'x', 'the lecture’s bypass'],
  ["ali' #", 'x', 'comment out the password check'],
  ["' OR '1'='1", "' OR '1'='1", 'no comment, AND precedence'],
];

function loginLab() {
  return `
  <div class="lab" data-lab="login">
    <div class="lab-head">
      <h4>Lab: authentication bypass</h4>
      <div class="mode-switch" role="group" aria-label="Handler version">
        <button type="button" data-mode="vuln" aria-pressed="true">Vulnerable handler</button>
        <button type="button" data-mode="safe" aria-pressed="false">Repaired handler</button>
      </div>
    </div>
    <p>The deliberately insecure login builds <code>WHERE username='…' AND password='…'</code> and accepts the <strong>first row returned</strong> as your identity.</p>
    <div class="two-col">
      <div>
        <div class="app-window">
          <div class="app-bar"><span class="dots"><i></i><i></i><i></i></span><span class="url">http://127.0.0.1:8000/login.php</span></div>
          <form class="app-body" data-form>
            <div class="field"><label for="lg-u">Username</label><input class="input" id="lg-u" value="ali" autocomplete="off" spellcheck="false"></div>
            <div class="field"><label for="lg-p">Password</label><input class="input" id="lg-p" value="ali-2026" autocomplete="off" spellcheck="false"></div>
            <button class="btn" type="submit">Sign in</button>
            <div data-outcome style="margin-top:1rem"></div>
          </form>
        </div>
        <div class="presets">
          <span class="presets-label">Try these (username / password)</span>
          ${LOGIN_PRESETS.map(([u, p, t]) => `<button class="btn btn--small" type="button" data-u="${esc(u)}" data-p="${esc(p)}" title="${esc(t)}">${esc(u)} / ${esc(p)}</button>`).join('')}
        </div>
      </div>
      <div>
        <div class="code-label" style="color:var(--chalk-dim)">What the server sends to the database</div>
        <div class="query-view" data-query style="margin-top:.4rem"></div>
        <div class="bound" data-bound></div>
        <div data-verdict aria-live="polite"></div>
      </div>
    </div>
  </div>`;
}

async function mountLoginLab(root) {
  const lab = $('[data-lab="login"]', root);
  let mode = 'vuln';
  const u = $('#lg-u', lab), p = $('#lg-p', lab);

  const go = async () => {
    const U = u.value, P = p.value;
    let outcome, verdict;
    if (mode === 'vuln') {
      const a = "SELECT id, username FROM logins\nWHERE username='";
      const b = "' AND password='";
      const sql = a + U + b + P + "'";
      const r = renderQuery(sql, [[a.length, a.length + U.length], [a.length + U.length + b.length, a.length + U.length + b.length + P.length]]);
      $('[data-query]', lab).innerHTML = r.html;
      $('[data-bound]', lab).textContent = '';
      const res = await run(sql);
      if (res.error) {
        outcome = `<div class="db-error">${esc(res.error)}</div>`;
        verdict = { kind: 'err', t: 'Syntax error.', d: 'The quotes no longer balance. A clue that input reaches the SQL text.' };
      } else if (res.rows.length) {
        const who = res.rows[0][1];
        outcome = `<div class="verdict verdict--${r.userBecameCode ? 'bad' : 'ok'}" style="margin:0">Signed in as ${esc(who)}</div>`;
        verdict = r.userBecameCode
          ? { kind: 'bad', t: `Signed in as ${esc(who)} without knowing the password.`, d: who !== 'admin' && /admin/.test(U)
              ? `You aimed at admin but got <strong>${esc(who)}</strong>: the condition matched every row (${res.rows.length}), and the handler took the first one. The first row is not necessarily admin.`
              : r.commentedOut ? 'The comment removed the password condition, so only the username was checked.' : 'Your quotes rewrote the condition. Remember <code>AND</code> binds tighter than <code>OR</code>, so <code>… OR \'1\'=\'1\'</code> at the end is true for every row.' }
          : { kind: 'ok', t: 'Normal login.', d: 'The values stayed inside their quotes.' };
      } else {
        outcome = '<div class="verdict verdict--err" style="margin:0">Invalid username or password</div>';
        verdict = { kind: 'ok', t: 'No row matched.', d: r.userBecameCode ? 'Your input changed the grammar, but this version of the condition matched nothing.' : 'The values stayed inside their quotes.' };
      }
    } else {
      $('[data-query]', lab).innerHTML = 'SELECT id, username, password_hash FROM logins\nWHERE username = <span class="ph">?</span>';
      $('[data-bound]', lab).textContent = `bound separately: username = ${JSON.stringify(U)}, then password_verify() in PHP`;
      const res = await runPrepared('SELECT id, username, password FROM logins WHERE username = ?', [U]);
      const row = res.rows?.[0];
      const ok = row && row[2] === P; // stands in for password_verify() against a stored hash
      outcome = ok
        ? `<div class="verdict verdict--fix" style="margin:0">Signed in as ${esc(row[1])}</div>`
        : '<div class="verdict verdict--err" style="margin:0">Invalid username or password</div>';
      verdict = { kind: 'fix', t: ok ? 'Correct login still works.' : 'Bypass rejected.', d: 'The account lookup is parameterized, so the username is only a value. The password is then checked in application code against the stored hash (sheet I covers <code>password_verify</code>).' };
    }
    $('[data-outcome]', lab).innerHTML = outcome;
    $('[data-verdict]', lab).innerHTML = `<div class="verdict verdict--${verdict.kind}">${verdict.t}<small>${verdict.d}</small></div>`;
  };

  $('[data-form]', lab).addEventListener('submit', (e) => { e.preventDefault(); go(); });
  $$('[data-u]', lab).forEach((b) => b.addEventListener('click', () => { u.value = b.dataset.u; p.value = b.dataset.p; go(); }));
  $$('.mode-switch button', lab).forEach((b) => b.addEventListener('click', () => {
    mode = b.dataset.mode;
    $$('.mode-switch button', lab).forEach((x) => x.setAttribute('aria-pressed', x === b));
    go();
  }));
  await getDB();
  go();
}

const observe = {
  key: 'observe', title: 'Observe', sub: 'establish a baseline, then compare',
  html: `
    <p>Finding SQL injection is a comparison, not a guess. The lecture’s workflow: <strong>baseline</strong> (normal input, save the reply), <strong>probe</strong> (one quote, record the change), <strong>confirm</strong> (a true/false pair whose difference repeats), then optionally <strong>UNION evidence</strong> to show the effect on returned data.</p>
    ${findUserLab()}
    ${loginLab()}
    ${note('Stage: finding the bug', '<p>A quote error, quote recovery or reflected input <strong>alone</strong> does not establish SQL injection. Confirmation means a repeatable change in SQL logic, under the same session and request state, that you can explain with the executed query.</p>')}
  `,
  async mount(el) { await Promise.all([mountFindLab(el), mountLoginLab(el)]); },
};

// ---------------------------------------------------------------- explain
const explain = {
  key: 'explain', title: 'Explain', sub: 'show how data changed the SQL',
  html: `
    <h3>Describe it as a source-to-sink path</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Part</th><th>In the Find User case</th></tr></thead>
      <tbody>
        <tr><td><strong>Source</strong></td><td>The POST field <code>findUser</code> (name the exact parameter and method)</td></tr>
        <tr><td><strong>Transformation</strong></td><td>String interpolation: <code>"... LIKE '%$s%'"</code></td></tr>
        <tr><td><strong>Sink</strong></td><td><code>$conn->query($q)</code>, the database API call, and the account and table it reaches</td></tr>
        <tr><td><strong>Proof</strong></td><td>Baseline versus a confirmed change in meaning: the true/false pair</td></tr>
      </tbody>
    </table></div>
    ${code(`$s = $_POST['findUser'];
$q = "SELECT id, username, display_name
      FROM logins
      WHERE username LIKE '<span class="hl-bad">%$s%</span>'";   <span class="cm">// unsafe step: interpolation</span>
$result = $conn->query($q);                    <span class="cm">// sink</span>`, 'bad', 'Vulnerable handler')}
    ${note('Careful', '<p>The API name alone does not establish a flaw. And calling <code>prepare()</code> on a string that was <em>already</em> interpolated repairs nothing.</p>')}

    <h3>Authentication bypass changes boolean logic</h3>
    ${code(`SELECT id, username FROM logins
WHERE username='<span class="hl-bad">admin' OR 1=1 #</span>' AND password='x';`, 'bad')}
    <ol>
      <li>The quote ends the username value.</li>
      <li><code>OR 1=1</code> makes the condition true for every row.</li>
      <li><code>#</code> comments out the rest, including the password check.</li>
      <li>The handler accepts the <strong>first returned row</strong>. In the lecture's fixture that is <strong>ali (id 7)</strong>: there is no admin account at all.</li>
    </ol>

    <h3>UNION returns extra rows through the page</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Rule</th><th>What it means</th></tr></thead>
      <tbody>
        <tr><td>Same width</td><td>Both SELECTs must return the same number of columns. Count the query’s <em>output</em> columns, not the table’s.</td></tr>
        <tr><td>Compatible types</td><td>Each added expression must suit the column in that position.</td></tr>
        <tr><td>Rendered positions</td><td>Use markers to see which positions the page prints. Here: 2 and 3, not the id.</td></tr>
        <tr><td>Retrieval</td><td>Replace the markers with chosen fields and explain how they reach the page.</td></tr>
      </tbody>
    </table></div>
    <p><code>' ORDER BY 3 #</code> working means <em>at least</em> three columns. An out-of-range error at <code>ORDER BY 4</code> establishes <em>exactly</em> three. <code>AND 1=2</code> suppresses the original rows so only your SELECT shows.</p>

    <h3>Three channels for getting information out</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Channel</th><th>How the answer comes back</th></tr></thead>
      <tbody>
        <tr><td>UNION-based</td><td>Added SELECT results appear through the application’s normal result rendering.</td></tr>
        <tr><td>Error-based</td><td>A database error message carries data derived from a query expression. A plain syntax error is only a discovery clue.</td></tr>
        <tr><td>Boolean blind</td><td>You infer the answer from a repeatable true/false difference, like rows present versus absent.</td></tr>
      </tbody>
    </table></div>
    ${note('Shared cause', '<p>In every channel, input changes the SQL expression. Hiding errors removes one channel but does not repair the query construction.</p>', 'red')}
  `,
};

// ---------------------------------------------------------------- repair
const repair = {
  key: 'repair', title: 'Repair', sub: 'separate values from SQL structure',
  html: `
    <p>The fix is a boundary: the SQL <strong>template is code</strong> written by the developer, the <strong>bound parameters are data</strong> supplied by the user. They travel to the database separately, so a quote in the data can never close anything.</p>
    <div class="two-col">
      <div>${code(`$s = $_POST['findUser'];
$q = "SELECT id, username, display_name
      FROM logins
      WHERE username LIKE '%$s%'";
$result = $conn->query($q);`, 'bad', 'Before: glued into the SQL text')}</div>
      <div>${code(`$stmt = $conn->prepare(
  "SELECT id, username, display_name
   FROM logins WHERE username LIKE <span class="hl-good">?</span>"
);
$pattern = "%" . $s . "%";
$stmt->bind_param("s", $pattern);
$stmt->execute();
$result = $stmt->get_result();`, 'good', 'After: fixed template, separate value')}</div>
    </div>
    <ul>
      <li>Leave <code>?</code> unquoted. Bind the variable (by reference in MySQLi).</li>
      <li>Same search behaviour: quotes in the input stay data, while <code>%</code> and <code>_</code> still work as LIKE wildcards.</li>
      <li><code>get_result()</code> requires mysqlnd. Handle failures from both <code>prepare</code> and <code>execute</code>.</li>
    </ul>

    <h3>Placeholders are for values, not every SQL token</h3>
    <div class="two-col">
      <div class="note note--amber"><span class="note-t">Bind these as values</span>
        <p>Usernames and search text, numeric IDs, dates, status values, form fields: anything inside WHERE, INSERT or UPDATE.</p></div>
      <div class="note"><span class="note-t">Allow-list structure that cannot be bound</span>
        <p>Column or table names picked by the app, <code>ASC</code> versus <code>DESC</code>, other fixed keywords. Map the user’s choice to one of your own constants.</p></div>
    </div>
    ${code(`$dir = ($_GET['sort'] ?? '') === 'desc' ? 'DESC' : 'ASC';   <span class="cm">// allow-list: only two outcomes exist</span>
$stmt = $conn->prepare("SELECT username FROM logins ORDER BY username $dir");`, 'good', 'Structure: pick from your own list')}

    <h3>Same rule in every language</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>API family</th><th>Safe construction</th></tr></thead>
      <tbody>
        <tr><td>PHP / MySQLi</td><td>Prepare SQL with <code>?</code>, then bind the value with the correct type.</td></tr>
        <tr><td>Python DB API</td><td>Use the driver’s paramstyle and pass values separately to <code>execute</code>, never through string formatting.</td></tr>
        <tr><td>Node PostgreSQL</td><td>Numbered placeholders like <code>$1</code>, with the values array passed separately.</td></tr>
        <tr><td>ORMs</td><td>Use bound APIs. Raw SQL with interpolation, even inside an ORM, reintroduces injection.</td></tr>
      </tbody>
    </table></div>

    <h3>Contain the damage if another flaw gets through</h3>
    <div class="two-col">
      <div><h4 style="font-size:1.25rem;margin-bottom:.4rem">Least privilege</h4>
        <p>A read-only feature uses a SELECT-only database account. Never connect as root. Grants belong to the account, so a shared account keeps all its grants. Read-only access can still expose confidential rows.</p>
        <p><em>Design test:</em> if this query were abused despite your fix, which tables and operations could the account still reach?</p></div>
      <div><h4 style="font-size:1.25rem;margin-bottom:.4rem">Quiet errors</h4>
        <p>The browser gets a generic failure message with no SQL text, table names or error details. The server log keeps the detail for debugging, without passwords or session tokens. Quiet errors do <strong>not</strong> stop boolean inference.</p></div>
    </div>
    <h3>Defense in depth for database access</h3>
    <ol>
      <li><strong>Parameterize</strong> values so input cannot become SQL grammar.</li>
      <li><strong>Allow-list</strong> unavoidable structure such as sort direction.</li>
      <li><strong>Validate</strong> narrow formats for correctness and business rules.</li>
      <li><strong>Least privilege</strong> so the account cannot reach unnecessary data.</li>
      <li><strong>Safe errors and logging</strong> so failures are not a convenient oracle.</li>
      <li>A <strong>WAF</strong> is a backstop, not a fix.</li>
    </ol>
    ${note('Layering principle', '<p>Each layer addresses a different failure. Repeating the same weak string filter twice is not defense in depth.</p>')}
  `,
};

// ---------------------------------------------------------------- verify
const CASES = [
  { input: 'ali', kind: 'normal', expect: ['ali', 'khalid'], why: 'ali still finds the expected users' },
  { input: "o'neil", kind: 'normal', expect: ["o'neil"], why: 'names with quotes work' },
  { input: 'a_i', kind: 'normal', expect: ['ali', 'khalid'], why: 'wildcards follow the search rules' },
  { input: 'team_1', kind: 'normal', expect: ['team_1', 'teamX1'], why: '_ is still a LIKE wildcard: team_1 also matches teamX1' },
  { input: "ali%' AND 1=2 #", kind: 'attack', why: 'the original proof no longer changes the logic' },
  { input: "' AND 1=2 UNION SELECT id,username,password FROM logins #", kind: 'attack', why: 'no extra rows can be added' },
];

const verify = {
  key: 'verify', title: 'Verify', sub: 'old proof fails, normal use works',
  html: `
    <p>A fix counts only when <strong>both</strong> checks pass: the original proof no longer produces the unauthorized SQL effect, <em>and</em> legitimate behaviour still works. A redirect or an HTTP error alone does not prove a fix.</p>
    <ol class="flow-steps" style="max-width:var(--measure)">
      <li class="is-on">Trace: source → string building → database call.</li>
      <li class="is-on is-amber">Repair the construction: bind values, allow-list structure.</li>
      <li class="is-on is-amber">Contain: least privilege, quiet errors and logs.</li>
      <li class="is-on">Replay the original proof. Effect still there? Go back to the trace.</li>
      <li class="is-on">Check normal behaviour: login, search, quotes in names. Feature broken? Back to repair.</li>
      <li class="is-on">Document before/after evidence, then ship.</li>
    </ol>
    <div class="lab" data-lab="regress">
      <div class="lab-head"><h4>Lab: run the regression checks</h4><button class="btn btn--amber" type="button" data-run>Run all checks on both handlers</button></div>
      <p>Each case runs against the real in-page database, through the vulnerable handler and through the repaired one.</p>
      <div class="table-wrap"><table class="table" data-table>
        <thead><tr><th>Input</th><th>Check</th><th>Vulnerable handler</th><th>Repaired handler</th></tr></thead>
        <tbody>${CASES.map((c) => `<tr><td><code>${esc(c.input)}</code></td><td>${c.why}</td><td>—</td><td>—</td></tr>`).join('')}</tbody>
      </table></div>
      <div data-sum></div>
    </div>
    ${note('Notice', '<p>The attack case <code>ali%\' AND 1=2 #</code> returns <em>zero rows on both handlers</em>. Same output, different reason: before the fix the false condition removed every row, after the fix no username contains that literal text. Judge the SQL effect, not just the screen.</p>', 'amber')}
  `,
  mount(el) {
    const lab = $('[data-lab="regress"]', el);
    $('[data-run]', lab).addEventListener('click', async () => {
      const rows = $$('tbody tr', lab);
      let pass = 0;
      for (let i = 0; i < CASES.length; i++) {
        const c = CASES[i];
        const pre = "SELECT id, username, display_name FROM logins WHERE username LIKE '%";
        const sql = pre + c.input + "%'";
        const rq = renderQuery(sql, [[pre.length, pre.length + c.input.length]]);
        const vr = await run(sql);
        const sr = await runPrepared('SELECT id, username, display_name FROM logins WHERE username LIKE ?', ['%' + c.input + '%']);
        const cell = (res, grammarChanged) => {
          const names = res.error ? null : res.rows.map((r) => String(r[1]));
          let ok;
          if (c.kind === 'normal') ok = names && JSON.stringify(names) === JSON.stringify(c.expect);
          else ok = !grammarChanged && !(names || []).some((n) => PASSWORDS.includes(n));
          const shown = res.error ? 'database error' : names.length ? names.join(', ') : 'no rows';
          const detail = c.kind === 'attack' && grammarChanged ? 'grammar changed' : shown;
          return { ok, html: `<span style="color:${ok ? 'var(--amber)' : 'var(--red-text)'};font-family:var(--f-draft);font-weight:600">${ok ? 'Pass' : 'Fail'}</span> <span style="color:var(--chalk-dim)">${esc(detail)}</span>` };
        };
        const a = cell(vr, rq.userBecameCode);
        const b = cell(sr, false);
        if (b.ok) pass++;
        const tds = rows[i].children;
        tds[2].innerHTML = a.html; tds[3].innerHTML = b.html;
      }
      $('[data-sum]', lab).innerHTML = `<div class="verdict verdict--${pass === CASES.length ? 'fix' : 'bad'}">Repaired handler: ${pass} of ${CASES.length} checks pass.<small>The vulnerable handler fails the quote-in-name case too: SQL injection bugs often break legitimate users before attackers find them.</small></div>`;
    });
  },
};

// ---------------------------------------------------------------- deep dive
const deep = {
  mistakes: [
      ['“The quote caused an error, so it’s SQLi.”', 'An error is a discovery clue. Confirmation needs a repeatable true/false difference you can explain with the executed SQL.'],
      ['“We hid the errors, so it’s fixed.”', 'Quiet errors remove one information channel. The query is still built by gluing strings, and boolean inference still works.'],
      ['“We call prepare(), so it’s safe.”', 'Preparing an already-interpolated string changes nothing. The value must be bound, not concatenated.'],
      ['“We filter out bad characters.”', 'Guessing bad characters is not the control. Data/code separation is. Validation helps only for narrow formats.'],
      ['“Bind the column name too.”', 'Placeholders hold values only. Structure such as column names and ASC/DESC must come from an allow-list.'],
      ['“The WAF blocks it.”', 'A WAF is a backstop. The root cause is still in the code.'],
      ['“Results changed after the fix, so the fix broke search.”', 'Different results can be legitimate. Check the search contract: substrings, quotes, wildcards.'],
      ['“The login bypass logs you in as admin.”', 'The handler takes the first returned row. With OR 1=1 that is whoever comes first, not necessarily admin.'],
      ['“Parameterized means the data is protected.”', 'A safe query can still return the wrong person’s rows. Who may read which record is access control, sheet F.'],
  ],
  questions: [
      { q: 'Which SQL value in a real application is easiest to parameterize correctly?', a: 'Ordinary values inside WHERE, INSERT and UPDATE, such as a username, search text, a numeric id or a date: they go in a placeholder and are bound as data.', ref: 'slide 15', suggested: true },
      { q: 'Which structural choice would still need an allow list?', a: 'Structure that cannot be bound: a column or table name chosen by application logic, or ASC versus DESC.', ref: 'slide 15', suggested: true },
      { q: 'What evidence would convince you the repair is complete?', a: 'Both halves: the exact original input, reaching the repaired handler with valid session state, no longer produces the SQL effect, <b>and</b> normal use still works (login, the ali search, names with quotes, intended wildcards).', ref: 'slides 20–21', suggested: true },
  ],
  beyond: `<div class="table-wrap"><table class="table">
      <tbody>
        <tr><td><strong>Comments in MySQL/MariaDB</strong> <span class="qa-ref">slide 7</span></td><td><code>#</code> comments to the end of the line. <code>--</code> needs whitespace after it. In a URL, <code>#</code> must be sent as <code>%23</code> or the browser treats it as a fragment.</td></tr>
        <tr><td><strong>Precedence</strong> <span class="qa-ref">slide 5</span></td><td><code>AND</code> binds tighter than <code>OR</code>. That is why <code>' OR '1'='1</code> in both fields works without a comment.</td></tr>
        <tr><td><strong>ORDER BY counting</strong> <span class="qa-ref">slide 9</span></td><td>Success at N means at least N output columns. A confirmed out-of-range error at N+1 means exactly N, for that fixed query.</td></tr>
        <tr><td><strong>Missing output</strong> <span class="qa-ref">slide 9</span></td><td>If UNION rows don’t appear, consider pagination, type conversion or how the app handles results before concluding anything.</td></tr>
        <tr><td><strong>LIKE after binding</strong> <span class="qa-ref">slides 14–15</span></td><td><code>%</code> and <code>_</code> are still wildcards inside a bound pattern. Handle intended wildcard behaviour explicitly.</td></tr>
        <tr><td><strong>Real authentication</strong> <span class="qa-ref">slide 7</span></td><td>Parameterized account lookup, then verify the stored password <em>hash</em> in application code. Never compare passwords in SQL.</td></tr>
      </tbody>
    </table></div>`,
};

export async function render(body, topic) {
  buildSheet(body, topic, {
    journey,
    tryIt,
    exam: [observe, explain, repair, verify],
    deep,
    memory: 'Observe the query. Explain the grammar change. Repair the boundary. Verify the same path.',
  });
}
