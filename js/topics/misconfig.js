// Sheet: Security misconfiguration (Lecture 8).
import { buildSheet, note, code, mistakes } from '../lib/sheet.js';
import { $, $$, esc } from '../lib/util.js';


const d = (t) => `<span class="u-data">${esc(t)}</span>`;
const c = (t) => `<span class="u-code">${esc(t)}</span>`;
const SHOP = { kind: 'student', name: 'Shopper' };
const ATK = { kind: 'attacker', name: 'Attacker' };

// A fictional framework name, so nothing here is a hosted-lab answer.
const TRACE = `HTTP/1.1 500 Internal Server Error

java.lang.NumberFormatException: For input string: "example"
  at java.lang.Integer.parseInt(Integer.java:652)
  at shop.ProductController.show(ProductController.java:41)
  ...
${'ExampleFramework 4.2.1'}`;
const BAK = `// ProductTemplate.java  (old copy left on the server)
...
ConnectionBuilder.from("org.postgresql.Driver", "postgres",
    "postgres", "<span class="u-code">s3cr3t-db-password</span>")`;

// ------------------------------------------------------------- follow the request (everyone)
// Inspector views (illustrative): the public response vs. what stays in the protected log.
const INS_BAD = [
  { tab: 'Request', code: 'GET /product?productId=example HTTP/1.1\nHost: shop.example' },
  { tab: 'Response', code: TRACE },
  { tab: 'What it proves', code: 'Proves:   disclosure (paths, classes, framework version)\nDoes NOT: code execution, or that the version is vulnerable' },
];
const INS_FIX = [
  { tab: 'Response (bad ID)', code: 'HTTP/1.1 400 Bad Request\nX-Content-Type-Options: nosniff\nContent-Security-Policy: frame-ancestors \'none\'\n\nInvalid product ID.' },
  { tab: 'Response (.bak)', code: 'GET /backup/ProductTemplate.java.bak HTTP/1.1\n\nHTTP/1.1 404 Not Found' },
  { tab: 'Protected log', code: 'validation: productId="example" is not a positive integer -> 400\n(an unexpected failure would be: generic 500 + a reference,\n with the details only here)' },
  { tab: 'Normal use', code: 'GET /product?productId=1 HTTP/1.1\n\nHTTP/1.1 200 OK   <- the product page still works' },
];

const journey = {
  nodes: [
    { id: 'client', kind: 'student', name: 'Browser', sub: 'visiting the shop', zone: 'client' },
    { id: 'web', kind: 'server', name: 'Web server', sub: 'serves files, passes requests on', zone: 'server' },
    { id: 'app', kind: 'service', name: 'Application', sub: 'runs the code', zone: 'server' },
  ],
  wires: { 'client-web': 'B1 (HTTPS)', 'web-app': 'inside the server' },
  flows: [
    {
      id: 'normal', label: 'Normal', tone: 'good', cast: { client: SHOP },
      intro: 'A shopper opens product 1. The web server passes the request to the application, which builds the page.',
      steps: [
        { from: 'client', to: 'web', kind: 'req', title: 'Open a product', by: 'client', say: 'Show me product 1.',
          inside: { label: 'The HTTP request', code: `GET /product?productId=${d('1')} HTTP/1.1` } },
        { from: 'web', to: 'app', kind: 'req', title: 'The web server hands it on', by: 'web', mood: 'calm', say: 'That’s for the application.' },
        { at: 'app', kind: 'res', title: 'The application builds the page', mood: 'calm', say: '1 is a valid product ID. Here’s the page.' },
        { from: 'web', to: 'client', kind: 'res', title: 'The product page arrives', by: 'client', tone: 'good', say: 'Nice lamp.',
          inside: { label: 'The response', code: 'HTTP/1.1 200 OK\n\n<h1>Desk lamp</h1> ...' },
          verdict: { tone: 'good', text: 'Normal: only the intended content reaches the browser.' } },
      ],
    },
    {
      id: 'error', label: 'Attack: error message', tone: 'bad', cast: { client: ATK },
      intro: 'Change <em>one</em> field to something the code doesn’t expect, and read what comes back.',
      steps: [
        { from: 'client', to: 'web', kind: 'atk', title: 'A non-number product ID', by: 'client', mood: 'sly', say: 'What if the ID isn’t a number?',
          inside: { label: 'The HTTP request', code: `GET /product?productId=${c('example')} HTTP/1.1` } },
        { from: 'web', to: 'app', kind: 'atk', title: 'Passed to the application', by: 'web', mood: 'calm', say: 'For the application.' },
        { at: 'app', kind: 'atk', title: 'The code crashes', mood: 'shocked', tone: 'bad', say: '“example” isn’t a number! I’ll just print the whole error…',
          text: 'Nobody validated the input, and debug output is on in production.' },
        { inspect: INS_BAD, from: 'web', to: 'client', kind: 'atk', title: 'The stack trace reaches the attacker', by: 'client', mood: 'happy', tone: 'bad', say: 'File paths, class names, and the exact framework version!',
          inside: { label: 'The response', code: esc(TRACE) },
          verdict: { tone: 'bad', text: 'Information disclosure. Limit: it helps identify the technology; it does not prove code execution.' } },
      ],
    },
    {
      id: 'backup', label: 'Attack: backup file', tone: 'bad', cast: { client: ATK },
      intro: 'This time the application never runs: the web server hands out an old file by itself.',
      steps: [
        { from: 'client', to: 'web', kind: 'atk', title: 'Read robots.txt', by: 'client', mood: 'sly', say: 'What does the site ask search engines to skip?',
          inside: { label: 'The response', code: 'User-agent: *\nDisallow: /backup' } },
        { from: 'client', to: 'web', kind: 'atk', title: 'Open /backup/', by: 'client', mood: 'sly', say: 'Let’s look inside /backup.',
          text: '<code>robots.txt</code> is advice for crawlers, not access control.',
          inside: { label: 'Directory listing', code: 'Index of /backup\n  ProductTemplate.java.bak' } },
        { at: 'web', kind: 'atk', title: 'The web server serves the file directly', mood: 'happy', say: 'A file in my folder? Here you go.',
          text: 'The <b>web server</b> answers from its files. The application code never runs, so app-level error handling can’t help.' },
        { from: 'web', to: 'client', kind: 'atk', title: 'Source code with a password', by: 'client', mood: 'happy', tone: 'bad', say: 'Old source code… with the database password in it!',
          inside: { label: 'GET /backup/ProductTemplate.java.bak', code: BAK },
          verdict: { tone: 'bad', text: 'Credential disclosure. Limit: it does not prove the database accepts it or is reachable.' } },
      ],
    },
    {
      id: 'fixed', label: 'With the fix', tone: 'fix', cast: { client: ATK },
      intro: 'Same two tricks against a production configuration: validation + generic errors, and no artifacts in the served folder.',
      steps: [
        { from: 'client', to: 'web', kind: 'atk', title: 'The bad product ID again', by: 'client', mood: 'sly', say: '<code>productId=example</code> one more time.' },
        { at: 'app', kind: 'res', title: 'The input is validated first', mood: 'calm', tone: 'good', say: 'Not a positive integer: that’s a plain 400. No details.',
          inside: { label: 'The response', code: 'HTTP/1.1 400 Bad Request\n\nInvalid product ID.' } },
        { from: 'client', to: 'web', kind: 'atk', title: 'The backup file again', by: 'client', mood: 'sly', say: 'And the .bak file?' },
        { at: 'web', kind: 'res', title: 'The file isn’t there any more', mood: 'calm', tone: 'good', say: 'Only the reviewed public files are in my folder. 404.',
          text: 'Disabling the listing alone is not enough: a known file name still works. The artifact must be <b>removed</b>, and the leaked password <b>rotated</b>.',
          inside: { label: 'The response', code: 'HTTP/1.1 404 Not Found' } },
        { inspect: INS_FIX, from: 'web', to: 'client', kind: 'res', title: 'Nothing useful leaks', by: 'client', mood: 'worried', tone: 'good', say: 'Nothing to learn here.',
          verdict: { tone: 'good', text: 'Blocked, and product 1 still loads normally.' } },
      ],
    },
  ],
  takeaway: { title: 'How to stop it', text: 'Expose only what the application needs: <b>generic errors</b> for users and details in protected logs, <b>only reviewed public files</b> in the served folder, defaults and debug pages removed. Then check the live server, not just the config file.' },
};

// ------------------------------------------------------------- try it: configure the server
const REQS = {
  valid: { label: '/product?productId=1', layer: 'app' },
  bad: { label: '/product?productId=example', layer: 'app' },
  robots: { label: '/robots.txt', layer: 'web' },
  dir: { label: '/backup/', layer: 'web' },
  bak: { label: '/backup/ProductTemplate.java.bak', layer: 'web' },
};
const tryIt = {
  intro: 'You are the admin. Flip the settings and see what a visitor receives',
  html: `
  <div class="guided">
    <ol class="g-steps">
      <li data-step="1"><span class="n">1</span><div><p>Send <strong>productId=example</strong>.</p><p>With debug errors on, the visitor gets a full stack trace.</p></div></li>
      <li data-step="2"><span class="n">2</span><div><p>Open <strong>/backup/</strong>, then the <strong>.bak</strong> file.</p><p>The web server lists the folder and serves old source code.</p></div></li>
      <li data-step="3"><span class="n">3</span><div><p>Turn <strong>Directory listing</strong> off only, and fetch the .bak again.</p><p>Still served! Hiding the list doesn’t stop a known file name.</p></div></li>
      <li data-step="4"><span class="n">4</span><div><p>Turn errors <strong>off</strong>, <strong>remove</strong> the backup, then send the valid product.</p><p>The attacks find nothing, and the normal page still works.</p></div></li>
    </ol>
    <div class="stage">
      <div class="cfg">
        <button type="button" class="cfg-t" data-cfg="debug" aria-pressed="true"><b>Debug errors</b><span></span></button>
        <button type="button" class="cfg-t" data-cfg="listing" aria-pressed="true"><b>Directory listing</b><span></span></button>
        <button type="button" class="cfg-t" data-cfg="backup" aria-pressed="true"><b>Backup file in /backup</b><span></span></button>
      </div>
      <div class="rep-row" style="margin-top:1rem">
        <label>Request
          <select class="input" data-r>${Object.entries(REQS).map(([k, v]) => `<option value="${k}">GET ${v.label}</option>`).join('')}</select>
        </label>
      </div>
      <button class="btn btn--primary btn--small" type="button" data-send>Send</button>
      <div class="code-label" style="margin-top:1rem">Response <small data-layer></small></div>
      <div class="query-view" data-res style="margin-top:.4rem">(press Send)</div>
      <div data-say aria-live="polite"></div>
    </div>
  </div>`,
  mount(el) {
    const cfg = { debug: true, listing: true, backup: true };
    const steps = $$('[data-step]', el);
    const done = new Set();
    let sawDir = false, sawBak = false;
    const mark = () => {
      const now = [1, 2, 3, 4].find((n) => !done.has(n));
      steps.forEach((li) => {
        const n = Number(li.dataset.step);
        li.classList.toggle('is-done', done.has(n)); li.classList.toggle('is-now', n === now);
        $('.n', li).textContent = done.has(n) ? '✓' : n;
      });
    };
    const paintCfg = () => $$('[data-cfg]', el).forEach((b) => {
      const k = b.dataset.cfg;
      b.setAttribute('aria-pressed', cfg[k]);
      $('span', b).textContent = k === 'backup' ? (cfg[k] ? 'present' : 'removed') : (cfg[k] ? 'on' : 'off');
    });
    const send = () => {
      const r = $('[data-r]', el).value;
      let res, say;
      if (r === 'valid') {
        res = 'HTTP/1.1 200 OK\n\n<h1>Desk lamp</h1> ...';
        const safe = !cfg.debug && !cfg.listing && !cfg.backup;
        say = { k: safe ? 'fix' : 'ok', t: 'The product page loads.', d: safe ? 'Legitimate use still works with the production settings.' : 'Your baseline.' };
        if (safe) done.add(4);
      } else if (r === 'bad') {
        if (cfg.debug) { res = TRACE; say = { k: 'bad', t: 'Stack trace and framework version leaked.', d: 'Internal implementation details reach the visitor. That helps identify the technology; it does not prove code execution.' }; done.add(1); }
        else { res = 'HTTP/1.1 400 Bad Request\n\nInvalid product ID.'; say = { k: 'fix', t: 'Generic 400.', d: 'Validation rejects a non-integer before use. Unexpected failures would get a generic 500 with a reference number; details go to protected logs.' }; }
      } else if (r === 'robots') {
        res = 'HTTP/1.1 200 OK\n\nUser-agent: *\nDisallow: /backup';
        say = { k: 'ok', t: 'A hint, not a lock.', d: '<code>robots.txt</code> is guidance for crawlers, not access control.' };
      } else if (r === 'dir') {
        if (cfg.listing) { res = `HTTP/1.1 200 OK\n\nIndex of /backup\n${cfg.backup ? '  ProductTemplate.java.bak' : '  (empty)'}`; say = { k: cfg.backup ? 'bad' : 'ok', t: 'Directory listing is on.', d: 'Listing exposes discoverable file names.' }; sawDir = true; }
        else { res = 'HTTP/1.1 403 Forbidden'; say = { k: 'fix', t: 'Listing disabled.', d: '<code>Options -Indexes</code> stops the folder listing. But what about a file whose name you already know?' }; }
      } else {
        if (cfg.backup) {
          res = BAK.replace(/<[^>]+>/g, '');
          say = cfg.listing
            ? { k: 'bad', t: 'Source code with a database password!', d: 'The web server served the file without running any application code.' }
            : { k: 'bad', t: 'Still served, even with listing off!', d: 'Disabling the listing hides names; it does not stop a direct request for a known file. Remove the artifact (and rotate the password).' };
          sawBak = true;
          if (!cfg.listing) done.add(3);
        } else { res = 'HTTP/1.1 404 Not Found'; say = { k: 'fix', t: '404: the file is gone.', d: 'Only reviewed public files are deployed. The leaked password must still be rotated by its owners.' }; }
      }
      if (sawDir && sawBak) done.add(2);
      $('[data-layer]', el).textContent = REQS[r].layer === 'web' ? '(answered by the web server)' : '(answered by the application)';
      $('[data-res]', el).textContent = res;
      $('[data-say]', el).innerHTML = `<div class="verdict verdict--${say.k}">${esc(say.t)}<small>${say.d}</small></div>`;
      mark();
    };
    $$('[data-cfg]', el).forEach((b) => b.addEventListener('click', () => { cfg[b.dataset.cfg] = !cfg[b.dataset.cfg]; paintCfg(); }));
    $('[data-send]', el).addEventListener('click', send);
    paintCfg(); mark();
  },
};

// ------------------------------------------------------------- for the exam
const observe = {
  key: 'observe', title: 'Observe', sub: 'valid request vs error response',
  html: `
    <p><strong>Central question:</strong> what does the deployed server expose that the application does not need to expose?</p>
    <h3>Lab 1: Information disclosure in error messages</h3>
    <ol>
      <li>Open a real product; send its request to Repeater and duplicate it, so the <strong>baseline</strong> stays available.</li>
      <li>Change <em>only</em> the parameter value to a non-integer, e.g. <code>productId=example</code>.</li>
      <li>Compare body and headers with the baseline; locate the stack trace and framework/version text.</li>
      <li>Submit the version from <em>your</em> evidence; write a repair with a negative and a legitimate-use test.</li>
    </ol>
    ${code(`GET /product?productId=<span class="hl-bad">example</span> HTTP/1.1
Host: YOUR-ERROR-LAB-HOST`, 'bad', 'One-field mutation')}
    <h3>A finding with a clear limit</h3>
    <div class="table-wrap"><table class="table"><tbody>
      <tr><td><strong>Exposure</strong></td><td>Internal implementation details reach the client.</td></tr>
      <tr><td><strong>Consequence</strong></td><td>Better technology identification for further investigation.</td></tr>
      <tr><td><strong>Limit</strong></td><td>No demonstrated code execution or account access.</td></tr>
    </tbody></table></div>
    <h3>Lab 2 (demo): Source code disclosure via backup files</h3>
    <ol>
      <li>Inspect <code>/robots.txt</code>; follow the <code>/backup</code> hint.</li>
      <li>Retrieve <code>ProductTemplate.java.bak</code> directly.</li>
      <li>Identify the disclosed database credential and submit it privately.</li>
    </ol>
    <p>It exposes Java source containing a Postgres password. It does <em>not</em> establish a database login. <code>robots.txt</code> is crawler guidance, not access control.</p>`,
};

const explain = {
  key: 'explain', title: 'Explain', sub: 'the information and the path',
  html: `
    <h3>Exposure across the deployed stack</h3>
    <p>Browser → <strong>web server / proxy</strong> (files and headers) → <strong>application</strong> (validation and errors) → public response. The application can emit a trace even when the proxy is configured carefully, and a web server can serve an old file <strong>without running application code</strong>.</p>
    <h3>Evidence and consequences</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Evidence</th><th>Proves</th><th>Does not prove</th></tr></thead>
      <tbody>
        <tr><td>Stack trace with file paths and a framework version</td><td>The server discloses internal details</td><td>Code execution or a working exploit</td></tr>
        <tr><td>Source file containing a password</td><td>Credential disclosure</td><td>That the database accepts it or is reachable</td></tr>
        <tr><td>Missing header in a scanner report</td><td>The header is absent</td><td>That an attack is possible for this app</td></tr>
      </tbody>
    </table></div>
    <h3>Input errors vs unexpected failures</h3>
    <div class="two-col">
      <div class="note"><span class="note-t">Expected validation failure</span><p>Check shape and range before use; malformed identifier → generic <b>400</b>. Test this path directly.</p></div>
      <div class="note"><span class="note-t">Unexpected operational failure</span><p>Handle at the request boundary → generic <b>500 + opaque reference</b>. Test with a separate controlled failure.</p></div>
    </div>
    <p>A generic 400 does <strong>not</strong> exercise the unexpected-exception handler. <strong>Hiding an error never repairs the flaw that caused it.</strong></p>
    <h3>Separate repairs for separate causes</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Problem</th><th>Repair responsibility</th></tr></thead>
      <tbody>
        <tr><td>Unnecessary diagnostics in responses</td><td>Production runtime settings and safe error handling</td></tr>
        <tr><td>Unsafe SQL construction</td><td>Prepared statements and input handling</td></tr>
        <tr><td>Exploitable dependency</td><td>Investigate affected use; update or remove it</td></tr>
      </tbody>
    </table></div>
    <h3>Directory listing vs file retrieval</h3>
    ${code(`GET /backup/ HTTP/1.1                          <span class="cm">← listing: exposes file names</span>
GET /backup/ProductTemplate.java.bak HTTP/1.1  <span class="cm">← retrieval: returns the bytes</span>`)}
    <p>Two separate request targets. A known-file request may still return bytes after listing is disabled. Remove unnecessary files from every served location, replace exposed credentials, and verify the new configuration.</p>`,
};

const repair = {
  key: 'repair', title: 'Repair', sub: 'errors, deployment, headers',
  html: `
    <h3>Public errors, protected diagnosis</h3>
    <p>Unexpected failure → request boundary → public <strong>generic 500 + reference</strong>, and a protected log event with the code and the <em>same</em> reference for operators. Exclude passwords, tokens and raw SQL/request bodies from the event. Protect log access.</p>
    ${code(`try {
    $body = $render();                 <span class="cm">// returns HTML; emits nothing</span>
} catch (Throwable $failure) {
    error_log('event=portal_request_failed ref=' . $incident);
    http_response_code(500);
    header('Content-Type: text/plain; charset=UTF-8');
    echo 'Unable to complete request. Reference: ' . $incident;
    return;
}`, 'good', 'Application error boundary')}
    ${code(`; php.ini for the active WEB SAPI
display_errors = Off
display_startup_errors = Off
log_errors = On
error_reporting = E_ALL
error_log = /var/log/course-portal/php-error.log`, 'good', 'Production PHP')}
    <p>Keep the log outside the served tree. Confirm the <em>web</em> SAPI’s effective settings: CLI configuration can differ. Logging does not sanitize messages or suppress explicit application output.</p>
    <h3>Release artifacts and private storage</h3>
    <p>Reviewed release → only public artifacts in the served tree (<code>public/</code> + <code>assets/</code>). Backups, logs and secrets live in private storage with no web mapping. Check aliases, symlinks and storage mappings. After a real secret leaks, its owners <strong>rotate/revoke</strong> it and update consumers.</p>
    ${code(`&lt;Directory "/srv/course-portal/public"&gt;
    <span class="hl-good">Options -Indexes</span>
    &lt;FilesMatch "(?i)\\.bak$"&gt;
        <span class="hl-good">Require all denied</span>
    &lt;/FilesMatch&gt;
&lt;/Directory&gt;`, 'good', 'Apache 2.4 fragment')}
    <p>The <code>.bak</code> rule denies one extension only: still <em>remove</em> the artifacts. Check the config, reload the right service, inspect public responses.</p>
    <h3>Headers with specific purposes</h3>
    <div class="table-wrap"><table class="table"><tbody>
      <tr><td><code>Content-Security-Policy: frame-ancestors 'none'</code></td><td>No other site may show the page in a frame. Only if it never needs embedding. Must be an HTTP header: it does <b>not</b> work in a <code>&lt;meta&gt;</code> tag. Report-only only reports.</td></tr>
      <tr><td><code>X-Content-Type-Options: nosniff</code></td><td>The browser must trust the declared Content-Type. Send correct types, then check pages, scripts and styles still load.</td></tr>
    </tbody></table></div>
    <p>Decide who sets each header (app, web server or proxy) and check the final response, including error pages. These headers do not stop a direct download of a backup file.</p>
    <h3>Defaults and unnecessary features</h3>
    <p>A default <code>admin/admin</code> account, a forgotten <code>/phpinfo.php</code> or debug endpoint, an unused management page: each is extra attack surface. Remove unused features and accounts, replace default credentials, restrict admin pages. Verify both sides: anonymous and ordinary users denied, administrators can still work.</p>`,
};

const verify = {
  key: 'verify', title: 'Verify', sub: 'negative and legitimate requests',
  html: `
    <h3>Effective configuration after deployment</h3>
    <ol>
      <li>Identify the serving host, active virtual host, PHP SAPI and proxy.</li>
      <li>Review the change and run the stack’s configuration checks.</li>
      <li>Reload/redeploy through the normal release process.</li>
      <li>Repeat public requests; inspect bodies, headers and protected log events.</li>
      <li>Preserve ordinary pages, login, directory search and static assets.</li>
    </ol>
    ${note('Key point', '<p>Editing a file does not change the live server. A syntax check only shows the file’s format is valid. Only a real request to the live server shows what users actually receive.</p>', 'amber')}
    <h3>Expected regression checks</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Repair</th><th>Negative request</th><th>Legitimate-use control</th></tr></thead>
      <tbody>
        <tr><td>Errors</td><td>Malformed input; separately a controlled failure</td><td>Valid input still returns intended content</td></tr>
        <tr><td>Artifacts</td><td>Known backup URL and the directory target</td><td>Public pages and assets still load</td></tr>
        <tr><td>Headers</td><td>A browser framing attempt; the final error response</td><td>Top-level navigation and assets work</td></tr>
        <tr><td>Defaults</td><td>Anonymous / ordinary-user management request</td><td>Authorized workflow still succeeds</td></tr>
      </tbody>
    </table></div>
    <h3>Scanner findings</h3>
    <p>A scanner finding <strong>starts</strong> an investigation. Keep the actual request and response, identify the exposure, the control’s purpose and the supported consequence, and recheck the public path after a repair. No Nikto scan or score target is required.</p>`,
};

const deep = {
  mistakes: [
      ['“A stack trace proves an exploit”', 'It proves disclosure of internal details, not code execution.'],
      ['“robots.txt hides /backup”', 'robots.txt is crawler guidance, not access control.'],
      ['“<code>-Indexes</code> stops the backup download”', 'Listing exposes names; a known-file request still returns the bytes.'],
      ['“A leaked password means database access”', 'It proves credential disclosure, not that the database accepts it or is reachable.'],
      ['“Hiding the error fixes the cause”', 'Hiding an error never repairs the flaw that caused it.'],
      ['“I edited the config, so the server is fixed”', 'Only a real request to the live server shows what users receive.'],
      ['“A scanner says a header is missing, so we are vulnerable”', 'It proves the header is absent, not that an attack works on this app.'],
  ],
  questions: [
      { q: 'What would you need before claiming a framework exploit?', a: 'Evidence of an actual exploit (e.g. code execution) for this deployment. A version string only supports identification.', ref: 'RQ8-01' },
      { q: 'Does hiding SQL errors repair injection?', a: 'No. It changes disclosure; the unsafe query may still run. Prepared statements repair it.', ref: 'RQ8-03' },
      { q: 'Does disabling listing prevent a known-file GET?', a: 'No. <code>Options -Indexes</code> addresses <code>GET /backup/</code>, not <code>GET /backup/ProductTemplate.java.bak</code>.', ref: 'RQ8-06' },
      { q: 'Does a generic 400 verify the 500 handler?', a: 'No. Validation failures and unexpected exceptions are different paths; test the 500 with a controlled failure.', ref: 'RQ8-11' },
      { q: 'Exit task: state one observed disclosure, its responsible layer and a matching repair, one negative test and one legitimate-use control, and what your evidence does not yet establish.', a: 'Example: <i>observed</i>: <code>productId=example</code> returns a stack trace with the framework version. <i>Layer</i>: application error handling. <i>Repair</i>: validate the id (generic 400) and a request-boundary handler (generic 500 + reference, details in a protected log). <i>Negative test</i>: the malformed id shows no trace. <i>Legitimate use</i>: a valid id still shows the product. <i>Not established</i>: any code execution.', suggested: true },
  ],
  beyond: `<p>Mapping (stated in the slides): OWASP <strong>A02:2025</strong> Security Misconfiguration (historically A05:2021).</p>`,
};

export async function render(body, topic) {
  buildSheet(body, topic, {
    journey,
    tryIt,
    exam: [observe, explain, repair, verify],
    deep,
    memory: 'Expose only what is needed: generic errors outside, details in protected logs, only reviewed files served. Verify on the live server.',
  });
}
