// Sheet: Broken access control (Lecture 6).
import { buildSheet, note, code, mistakes } from '../lib/sheet.js';
import { $, $$, esc } from '../lib/util.js';


// Inspector views (illustrative headers): request, response, and what the server decided.
const INS_REQ = (id) => `GET /grades?id=${id} HTTP/1.1\nHost: portal.course.edu\nCookie: session=7f3a…   <- Ali's session, unchanged`;
const INS_OK = [
  { tab: 'Request', code: INS_REQ(1) },
  { tab: 'Response', code: 'HTTP/1.1 200 OK\nContent-Type: text/html\n\nGrades for student 1 (Ali): B+, A-' },
  { tab: 'Server decision', code: 'identity: session -> user 1 (Ali)\naction:   read grades\nobject:   student 1, owner = 1\nresult:   ALLOW (own record)' },
];
const INS_BAD = [
  { tab: 'Request', code: INS_REQ(3) },
  { tab: 'Response', code: 'HTTP/1.1 200 OK\nContent-Type: text/html\n\nGrades for student 3 (Sara): …' },
  { tab: 'Server decision', code: 'identity: session -> user 1 (Ali)\naction:   read grades\nobject:   student 3, owner = 3\nresult:   ALLOW  <- ownership never checked\n\nThe 200 alone is not the evidence: the body shows\nprivate data under the wrong identity.' },
];
const INS_FIX = [
  { tab: 'Request', code: INS_REQ(3) },
  { tab: 'Response', code: 'HTTP/1.1 403 Forbidden\n\nYou can only view your own grades.' },
  { tab: 'Server decision', code: 'identity: session -> user 1 (Ali)\naction:   read grades\nobject:   student 3, owner = 3\nresult:   DENY (403: logged in, not permitted)\n\nNot 401: Ali IS logged in. A redirect to login would\nmean the session expired and the check never ran.' },
];
const d = (t) => `<span class="u-data">${esc(t)}</span>`;
const c = (t) => `<span class="u-code">${esc(t)}</span>`;
const ALI = { kind: 'student', name: 'Ali' };

// Fictional portal data.
const STUDENTS = { 1: 'ali', 2: 'khalid', 3: 'sara' };
const GRADES = {
  1: [['CCY3101', 'B+'], ['CCY3102', 'A-']],
  2: [['CCY3101', 'C'], ['CCY3102', 'B']],
  3: [['CCY3101', 'A'], ['CCY3102', 'A']],
};
const rows = (id) => ` student | course  | grade\n---------+---------+------\n${GRADES[id].map(([k, g]) => ` ${STUDENTS[id].padEnd(7)} | ${k} | ${g}`).join('\n')}`;

// ------------------------------------------------------------- follow the request (everyone)
const req = (id) => `GET /grades?id=${id === 1 ? d('1') : c(String(id))}\nCookie: session=${d('ali-session')}`;
const journey = {
  nodes: [
    { id: 'client', kind: 'student', name: 'Ali', sub: 'logged in as Ali', zone: 'client' },
    { id: 'server', kind: 'server', name: 'Web app', sub: 'grades page', zone: 'server' },
    { id: 'db', kind: 'database', name: 'Database', sub: 'table: grades', zone: 'internal' },
  ],
  wires: { 'client-server': 'B1 (HTTPS)', 'server-db': 'B2 (SQL)' },
  flows: [
    {
      id: 'normal', label: 'Normal', tone: 'good', cast: { client: ALI },
      intro: 'Ali is logged in and opens their own grades. Ali’s student ID is 1.',
      steps: [
        { at: 'client', kind: 'req', title: 'Ali clicks “My grades”', say: 'Let me check my grades.',
          inside: { label: 'The link', code: '/grades?id=1' } },
        { from: 'client', to: 'server', kind: 'req', title: 'The request carries Ali’s session', by: 'client', say: 'Here’s my session cookie, so you know it’s me.',
          inside: { label: 'The HTTP request', code: req(1) } },
        { at: 'server', kind: 'req', title: 'Who is asking, and for what?', say: 'Session says <b>Ali (1)</b>. Asking for student <b>1</b>. That’s their own record: allowed.',
          text: '<b>Authentication</b> told us who signed in. <b>Authorization</b> decides whether that person may do <em>this action</em> on <em>this object</em>.' },
        { from: 'server', to: 'db', kind: 'req', title: 'The server asks for student 1', by: 'server', say: 'Grades for student 1, please.',
          inside: { label: 'The SQL (prepared, safe from injection)', code: 'SELECT course, grade FROM grades\nWHERE student_id = <span class="ph">?</span>    -- bound: 1' } },
        { from: 'db', to: 'server', kind: 'res', title: 'Ali’s rows come back', by: 'db', mood: 'calm', say: 'Here are student 1’s grades.',
          inside: { label: 'Rows', code: rows(1) } },
        { inspect: INS_OK, from: 'server', to: 'client', kind: 'res', title: 'Ali sees their grades', by: 'client', tone: 'good', say: 'B+ and A-. Not bad!',
          verdict: { tone: 'good', text: 'Normal: the owner reads their own private record.' } },
      ],
    },
    {
      id: 'attack', label: 'The attack', tone: 'bad', cast: { client: { kind: 'student', name: 'Ali' } },
      intro: 'Same logged-in Ali, same session. Ali just changes one number in the address bar: Sara is student 3.',
      steps: [
        { at: 'client', kind: 'atk', title: 'Ali edits the URL', mood: 'sly', say: 'What if I change <code>id=1</code> to <code>id=3</code>?',
          inside: { label: 'The edited link', code: `/grades?id=${c('3')}` } },
        { from: 'client', to: 'server', kind: 'atk', title: 'Same session, different object', by: 'client', mood: 'sly', say: 'Still my own session cookie. I’m still Ali.',
          inside: { label: 'The HTTP request', code: req(3) } },
        { at: 'server', kind: 'atk', title: 'The server checks who, but not whose', mood: 'happy', say: 'Session is valid: it’s Ali. You want student 3? Sure!',
          text: 'The server <b>authenticated</b> Ali, but never asked “is record 3 Ali’s?”. That missing ownership check is the bug.' },
        { from: 'server', to: 'db', kind: 'atk', title: 'A perfectly safe query… for the wrong person', by: 'server', say: 'Grades for student 3, please.',
          text: 'The prepared statement stops SQL injection, but it does not decide <b>who may read which rows</b>.',
          inside: { label: 'The SQL', code: 'SELECT course, grade FROM grades\nWHERE student_id = <span class="ph">?</span>    -- bound: 3' } },
        { from: 'db', to: 'server', kind: 'res', title: 'Sara’s rows come back', by: 'db', mood: 'calm', say: 'Here are student 3’s grades.',
          inside: { label: 'Rows', code: rows(3) } },
        { inspect: INS_BAD, from: 'server', to: 'client', kind: 'atk', title: 'Ali reads Sara’s private grades', by: 'client', mood: 'shocked', tone: 'bad', say: 'Wait… these are Sara’s grades!',
          verdict: { tone: 'bad', text: 'Horizontal access-control failure (IDOR): another user’s private data, same privilege level.' } },
      ],
    },
    {
      id: 'fixed', label: 'With the fix', tone: 'fix', cast: { client: ALI },
      intro: 'Ali tries <code>id=3</code> again. This time the server compares the requested ID with the session’s ID before reading anything.',
      steps: [
        { at: 'client', kind: 'atk', title: 'Ali edits the URL again', mood: 'sly', say: 'Let’s try <code>id=3</code> one more time.',
          inside: { label: 'The edited link', code: `/grades?id=${c('3')}` } },
        { from: 'client', to: 'server', kind: 'atk', title: 'Same session, different object', by: 'client', mood: 'sly', say: 'Still my session.',
          inside: { label: 'The HTTP request', code: req(3) } },
        { at: 'server', kind: 'atk', title: 'The server checks ownership first', mood: 'calm', tone: 'good', say: 'You are Ali (1). You asked for 3. 1 ≠ 3: <b>denied</b>.',
          text: 'The identity comes from the <b>server session</b>, never from the URL. The database is never even asked.',
          inside: { label: 'The check', code: 'if ($requestedId !== $viewerId) {\n    http_response_code(403); exit;\n}' } },
        { inspect: INS_FIX, from: 'server', to: 'client', kind: 'res', title: 'Ali gets 403 Forbidden', by: 'client', mood: 'worried', tone: 'good', say: 'Forbidden. Only my own grades, then.',
          inside: { label: 'The HTTP response', code: 'HTTP/1.1 403 Forbidden' },
          verdict: { tone: 'good', text: 'Denied, with no private data. And Ali’s own grades (id=1) still work.' } },
      ],
    },
  ],
  takeaway: { title: 'How to stop it', text: 'On the server, for every request, check <b>identity + action + object</b>: who is asking (from the session), what they want to do, and whether that specific record is theirs. Deny unless a rule allows it.' },
};

// ------------------------------------------------------------- try it: a mini Repeater
const tryIt = {
  intro: 'Like Burp Repeater: edit the request, send it, read the response',
  html: `
  <div class="guided">
    <ol class="g-steps">
      <li data-step="1"><span class="n">1</span><div><p>Press <strong>Send</strong> as it is.</p><p>You are Ali (student 1) reading your own grades. This is your baseline.</p></div></li>
      <li data-step="2"><span class="n">2</span><div><p>Change <strong>id</strong> to <code>3</code> and send.</p><p>Same session, another student’s record: horizontal.</p></div></li>
      <li data-step="3"><span class="n">3</span><div><p>Open <strong>/admin</strong> and set the cookie <code>Admin=true</code>.</p><p>A student reaching an admin action: vertical.</p></div></li>
      <li data-step="4"><span class="n">4</span><div><p>Turn on <strong>Server checks</strong> and replay both.</p><p>Both attacks are denied, and your own grades still load.</p></div></li>
    </ol>
    <div class="stage">
      <div class="rep-row">
        <label>Page
          <select class="input" data-path><option value="grades">/grades?id=</option><option value="admin">/admin</option></select>
        </label>
        <label data-idwrap>id
          <select class="input" data-id><option value="1">1 (Ali)</option><option value="2">2 (Khalid)</option><option value="3">3 (Sara)</option></select>
        </label>
        <label>Cookie Admin=
          <select class="input" data-admin><option value="false">false</option><option value="true">true</option></select>
        </label>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:.5rem;margin:.2rem 0 1rem">
        <button class="btn btn--primary btn--small" type="button" data-send>Send</button>
        <button class="btn btn--green btn--small" type="button" data-checks aria-pressed="false">Server checks: off</button>
      </div>
      <div class="code-label">Request</div>
      <div class="query-view" data-req style="margin-top:.4rem"></div>
      <div class="code-label" style="margin-top:1rem">Response</div>
      <div class="query-view" data-res style="margin-top:.4rem">(press Send)</div>
      <div data-say aria-live="polite"></div>
    </div>
  </div>`,
  mount(el) {
    const path = $('[data-path]', el), id = $('[data-id]', el), admin = $('[data-admin]', el), checks = $('[data-checks]', el);
    const steps = $$('[data-step]', el);
    const done = new Set();
    let on = false;
    const mark = () => {
      const now = [1, 2, 3, 4].find((n) => !done.has(n));
      steps.forEach((li) => {
        const n = Number(li.dataset.step);
        li.classList.toggle('is-done', done.has(n)); li.classList.toggle('is-now', n === now);
        $('.n', li).textContent = done.has(n) ? '✓' : n;
      });
    };
    const blocked = { horizontal: false, vertical: false };
    const showReq = () => {
      const isAdmin = path.value === 'admin';
      $('[data-idwrap]', el).hidden = isAdmin;
      const target = isAdmin ? c('/admin') : `/grades?id=${id.value === '1' ? d('1') : c(id.value)}`;
      const ck = admin.value === 'true' ? c('Admin=true') : d('Admin=false');
      $('[data-req]', el).innerHTML = `GET ${target} HTTP/1.1\nHost: portal.course.edu\nCookie: session=${d('ali-session')}; ${ck}`;
    };
    const send = () => {
      showReq();
      const isAdmin = path.value === 'admin';
      let res, say;
      if (isAdmin) {
        const claimsAdmin = admin.value === 'true';
        if (!on && claimsAdmin) {
          res = 'HTTP/1.1 200 OK\n\n<h1>Admin panel</h1>\nUsers: ali, khalid, sara   [Delete user]';
          say = { k: 'bad', t: 'You reached the admin panel as a student!', d: 'The server trusted a cookie the browser controls. <code>Admin=true</code> is a <em>claim</em>, not a role. Vertical failure.' };
          done.add(3);
        } else if (on && claimsAdmin) {
          res = 'HTTP/1.1 403 Forbidden';
          say = { k: 'fix', t: 'Denied.', d: 'The server looked up Ali’s permissions in its own records (no <code>manage_users</code>) and ignored the cookie.' };
          blocked.vertical = true;
        } else {
          res = 'HTTP/1.1 403 Forbidden';
          say = { k: 'ok', t: 'Denied, as expected for a student.', d: on ? 'Server checks are on.' : 'Now try setting the Admin cookie to <code>true</code>.' };
        }
      } else {
        const want = Number(id.value);
        if (want === 1) {
          res = `HTTP/1.1 200 OK\n\n${rows(1)}`;
          say = { k: on ? 'fix' : 'ok', t: 'Your own grades.', d: on ? 'Legitimate use still works with the checks on. That matters as much as the denials.' : 'Baseline saved: the session is Ali, the record is Ali’s.' };
          done.add(1);
        } else if (!on) {
          res = `HTTP/1.1 200 OK\n\n${rows(want)}`;
          say = { k: 'bad', t: `You are reading ${STUDENTS[want][0].toUpperCase() + STUDENTS[want].slice(1)}’s private grades!`, d: 'The session still says Ali. Only the object reference changed, and the server never checked ownership. Horizontal failure (IDOR).' };
          done.add(2);
        } else {
          res = 'HTTP/1.1 403 Forbidden';
          say = { k: 'fix', t: 'Denied.', d: `Session Ali (1) ≠ requested ${want}. The rule is self-only; no data was read.` };
          blocked.horizontal = true;
        }
      }
      if (on && blocked.horizontal && blocked.vertical) done.add(4);
      $('[data-res]', el).textContent = res;
      $('[data-say]', el).innerHTML = `<div class="verdict verdict--${say.k}">${esc(say.t)}<small>${say.d}</small></div>`;
      mark();
    };
    [path, id, admin].forEach((s) => s.addEventListener('change', showReq));
    $('[data-send]', el).addEventListener('click', send);
    checks.addEventListener('click', () => {
      on = !on;
      checks.setAttribute('aria-pressed', on);
      checks.textContent = `Server checks: ${on ? 'on' : 'off'}`;
      if (!on) { blocked.horizontal = false; blocked.vertical = false; }
    });
    showReq(); mark();
  },
};

// ------------------------------------------------------------- for the exam
const observe = {
  key: 'observe', title: 'Observe', sub: 'replay, change the object, keep the identity',
  html: `
    <p><strong>Central question:</strong> I am logged in. Does that let me read another user’s private information or perform an admin-only action?</p>
    <h3>Horizontal lab: User ID controlled by request parameter</h3>
    <ol>
      <li>Log in as the lab’s test user <code>wiener</code>, open <em>My account</em>.</li>
      <li>Find the request in Proxy HTTP history, send it to <strong>Repeater</strong>.</li>
      <li>Send it unchanged. Note the account name and the private API key: <strong>baseline</strong>.</li>
      <li>Change <em>only</em> <code>id=wiener</code> → <code>id=carlos</code>. Keep the session: the requester is still wiener.</li>
      <li>Look for carlos’s private API key; submit it to complete the lab.</li>
    </ol>
    ${code(`GET /my-account?id=<span class="hl-bad">carlos</span> HTTP/1.1
Host: &lt;same-lab-host&gt;
Cookie: session=&lt;same-wiener-session&gt;`, 'bad', 'Change the object, keep the identity')}
    <h3>Read the result before claiming a finding</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Observation</th><th>What it establishes</th></tr></thead>
      <tbody>
        <tr><td>HTTP 200 alone</td><td>A response arrived; inspect its meaning.</td></tr>
        <tr><td>Login page or redirect</td><td>The request may lack a valid session.</td></tr>
        <tr><td>Changed account label alone</td><td>A clue; check whether private data is exposed.</td></tr>
        <tr><td>carlos’s API key under wiener’s session</td><td><strong>Cross-user private access</strong>.</td></tr>
      </tbody>
    </table></div>
    <p>Save the request difference and a redacted response excerpt. Never include reusable session tokens in a report.</p>
    <h3>Vertical demo: User role controlled by request parameter</h3>
    ${code(`GET /admin HTTP/1.1
Cookie: session=&lt;current-session&gt;; <span class="hl-bad">Admin=true</span>`, 'bad')}
    <p>Request <code>/admin</code> as an ordinary user, keep that result, then change only <code>Admin=false</code> → <code>true</code>. The flaw is trusting an <strong>unsigned, client-controlled role claim</strong>.</p>`,
};

const explain = {
  key: 'explain', title: 'Explain', sub: 'the missing server-side decision',
  html: `
    <h3>Identity is only one input to the decision</h3>
    <div class="table-wrap"><table class="table"><tbody>
      <tr><td><strong>Authentication</strong></td><td>Who signed in?</td></tr>
      <tr><td><strong>Session management</strong></td><td>Which identity belongs to this request?</td></tr>
      <tr><td><strong>Authorization</strong></td><td>May that identity perform <em>this action</em> on <em>this object</em>?</td></tr>
    </tbody></table></div>
    <p>Request → resolve identity from the trusted server session → authorize (identity + action + object) → allow, otherwise deny. <strong>The session identifies Ali. A URL naming Sara does not change Ali into Sara.</strong></p>
    <h3>Two directions</h3>
    <div class="two-col">
      <div class="note"><span class="note-t">Horizontal</span><p>Another user’s private object at the <b>same</b> privilege level (Ali → Sara’s record).</p></div>
      <div class="note note--red"><span class="note-t">Vertical</span><p>An action reserved for a <b>more privileged</b> role (student → admin-only action).</p></div>
    </div>
    <p>An admin’s access to grades is a separate policy choice, not an automatic entitlement.</p>
    <h3>Why binding the ID is not enough</h3>
    ${code(`// $requestedId is a validated positive integer from the URL.
$stmt = $conn->prepare('SELECT student_id, course_code, grade
                        FROM grades WHERE student_id = ?');
$stmt->bind_param('i', <span class="hl-bad">$requestedId</span>);
$stmt->execute();`, 'bad', 'Valid session, missing ownership restriction')}
    <p>Binding stops this value changing the SQL grammar, but the statement never restricts results to <code>$viewerId</code>. <strong>A query can be injection-safe and still expose the wrong person’s data.</strong></p>
    <h3>IDOR: a reference is not permission</h3>
    <p>An <strong>Insecure Direct Object Reference</strong> exposes an object through missing or ineffective authorization. References can be numbers, usernames, filenames or opaque strings. A predictable ID helps discovery but is <em>not</em> the missing check; a UUID reduces guessing, but a leaked one still needs authorization. Public records may legitimately be readable.</p>
    ${note('Say it precisely', '<p>An authenticated student could select another student’s private record because the server checked identity but did not enforce record ownership.</p>', 'amber')}
    <h3>Hidden links are a different problem</h3>
    <p>Removing an admin menu item does not protect the handler: direct requests reach the same endpoint. Every action endpoint needs its own check. A discovered path (e.g. via <code>robots.txt</code> or ffuf) becomes an access-control finding only when restricted data or actions are exposed.</p>`,
};

const repair = {
  key: 'repair', title: 'Repair', sub: 'enforce object and action permissions',
  html: `
    <h3>Repair 1: an own-grades page needs no ID at all</h3>
    ${code(`if (!isset($_SESSION['user_id'])) { http_response_code(401); exit; }
<span class="hl-good">$viewerId = (int) $_SESSION['user_id'];</span>   <span class="cm">// from trusted login code, never from the request</span>
$stmt = $conn->prepare('SELECT student_id, course_code, grade
                        FROM grades WHERE student_id = ?');
$stmt->bind_param('i', <span class="hl-good">$viewerId</span>);`, 'good')}
    <h3>Repair 2: check a requested record before reading it</h3>
    ${code(`$requestedId = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
if ($requestedId === false || $requestedId === null) { http_response_code(400); exit; }
<span class="hl-good">if ($requestedId !== $viewerId) { http_response_code(403); exit; }</span>
// Only now run the bound grades query with $requestedId.`, 'good')}
    <p>The rule is <strong>self-only</strong>: no implicit admin exception. If staff need access, define and enforce that permission separately.</p>
    <h3>Repair 3: resolve privileges on the server</h3>
    ${code(`$actor = requireAuthenticatedUser();            <span class="cm">// server session → account</span>
<span class="hl-good">if (!hasPermission($actor, 'manage_users')) { http_response_code(403); exit; }</span>
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(405); header('Allow: POST'); exit; }
requireValidCsrfToken();
// Validate target and business rules, then perform the action.`, 'good')}
    <p>The three helpers are the application’s own functions, not PHP built-ins. CSRF protection addresses a separate threat; it does <strong>not</strong> replace authorization.</p>
    <h3>Same rule on every route</h3>
    <ul>
      <li>Check identity, action and object on every relevant request: HTML pages, JSON APIs, downloads and write endpoints.</li>
      <li><strong>Deny by default</strong>; least privilege.</li>
      <li>Restrict the data query to the permitted object, not just the page that shows it.</li>
    </ul>
    ${mistakes([
      ['Hide the link', 'The endpoint still answers direct requests.'],
      ['Replace the ID with a UUID', 'Harder to guess, still no permission check.'],
      ['Add a prepared statement', 'Stops injection, not cross-user reads.'],
    ])}`,
};

const verify = {
  key: 'verify', title: 'Verify', sub: 'denials and normal use',
  html: `
    <p>Choose a case (identity + action + object) → replay with a valid session → inspect body, state and response → compare with the policy. Test <strong>allow cases and deny cases</strong>.</p>
    <ul>
      <li>Replay the original cross-user request under a valid student session: expect no private data; for a write, no state change.</li>
      <li>Confirm the owner can still read the intended record.</li>
      <li>Verify admin actions with both an ordinary and a legitimately privileged identity.</li>
    </ul>
    <h3>Expected results after the repair</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Identity</th><th>Request</th><th>Expected</th></tr></thead>
      <tbody>
        <tr><td>Anonymous</td><td>Read Ali’s grades</td><td><span class="tag-bad">Deny</span> no private grades</td></tr>
        <tr><td>Ali</td><td>Read Ali’s grades</td><td><span class="tag-good">Allow</span> Ali’s grades</td></tr>
        <tr><td>Ali</td><td>Read Sara’s grades</td><td><span class="tag-bad">Deny</span> no Sara data</td></tr>
        <tr><td>Sara</td><td>Read Sara’s grades</td><td><span class="tag-good">Allow</span> Sara’s grades</td></tr>
        <tr><td>Ali</td><td>Manage users</td><td><span class="tag-bad">Deny</span> no account change</td></tr>
        <tr><td>User administrator</td><td>Manage users</td><td><span class="tag-good">Allow</span> a valid permitted action</td></tr>
        <tr><td>User administrator</td><td>Read Sara’s grades</td><td><span class="tag-bad">Deny</span> under our self-only rule</td></tr>
      </tbody>
    </table></div>
    ${note('Careful', '<p>The user-administrator role manages accounts; it has no grade-reading permission here. A different policy means a different matrix. Hosted Academy labs can’t be patched: these are <em>proposed</em> regression tests, so label observed vs expected results.</p>')}`,
};

const deep = {
  mistakes: [
      ['“Logged in” means allowed', 'Authentication does not grant permission for every object.'],
      ['A changed ID or HTTP 200 proves it', 'Only private data reaching the wrong identity proves it.'],
      ['The prepared statement handles it', 'It decides grammar, not who may read the rows.'],
      ['A UUID fixes it', 'An unguessable reference still needs an authorization decision.'],
      ['The Admin cookie says so', 'A client cookie is not a trusted role source.'],
      ['The retest was denied, so it’s fixed', 'An expired session during retesting does not prove the ownership repair.'],
  ],
  after: `<p>Always explain the <strong>identity, requested action, target object and actual outcome</strong>.</p>`,
  questions: [
      { q: 'Why can <code>findUser</code> show Sara’s public directory entry while Ali’s request for Sara’s private grades must fail?', a: 'The directory entry is public data that the feature is meant to show; public records may legitimately be readable. Private grades need an authorization decision: identity (Ali) + action (read) + object (Sara’s record) is denied under the self-only rule.', suggested: true },
      { q: 'What changes if a tutor may read grades only for an assigned class?', a: 'The policy changes, so the matrix changes: define a separate tutor permission, enforce on the server that the record belongs to a student in the tutor’s assigned class, and test both allow and deny cases. It is not an automatic entitlement.', suggested: true },
  ],
  beyond: `<p>Mapping (stated in the slides): OWASP <strong>A01:2021</strong> and <strong>A01:2025</strong> Broken Access Control.</p>`,
};

export async function render(body, topic) {
  buildSheet(body, topic, {
    journey,
    tryIt,
    exam: [observe, explain, repair, verify],
    deep,
    memory: 'Logged in is not the same as allowed. Check identity, action and object on the server, on every route.',
  });
}
