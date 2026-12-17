// Sheet: Authentication failures (Lecture 7).
import { buildSheet, note, code, mistakes } from '../lib/sheet.js';
import { $, $$, esc } from '../lib/util.js';


// Inspector views (illustrative): the final reset request, its response, the server's record.
const INS_OK = [
  { tab: 'Response', code: 'HTTP/1.1 302 Found\nLocation: /login' },
  { tab: 'Server log', code: 'reset: token hash found -> account wiener, purpose reset,\n       unused, not expired\nwrite: password of wiener (account taken from the TOKEN)\n       token marked used, in the same transaction' },
];
const INS_BAD = [
  { tab: 'Reset response', code: 'HTTP/1.1 302 Found\nLocation: /login' },
  { tab: 'Then: login as carlos', code: 'POST /login HTTP/1.1\n\nusername=carlos&amp;password=(the attacker’s new password)\n\nHTTP/1.1 302 Found\nSet-Cookie: session=…; Secure; HttpOnly; SameSite=Lax\nLocation: /my-account?id=carlos' },
  { tab: 'Server log', code: 'reset: token = (empty), never validated\nwrite: password of carlos (account taken from the FORM)\n\nThe evidence is the real effect: logging in as carlos.\nA 302 or 200 on the reset alone proves nothing.' },
];
const INS_FIX = [
  { tab: 'Response', code: 'HTTP/1.1 400 Bad Request\n\nInvalid or expired link.' },
  { tab: 'Server log', code: 'reset: token hash lookup -> 0 rows\nresult: reject, NO write\ncarlos: password unchanged' },
];
const d = (t) => `<span class="u-data">${esc(t)}</span>`;
const c = (t) => `<span class="u-code">${esc(t)}</span>`;
const WIENER = { kind: 'student', name: 'wiener' };
const ATK = { kind: 'attacker', name: 'wiener (attacker)' };

// ------------------------------------------------------------- follow the request (everyone)
const blank = '<span class="u-code"><i>empty</i></span>';
const resetReq = (tok, user) =>
  `POST /forgot-password?temp-forgot-password-token=${tok ? d(tok) : blank}\n\n` +
  `temp-forgot-password-token=${tok ? d(tok) : blank}&amp;username=${user === 'wiener' ? d(user) : c(user)}&amp;new-password-1=${d('***')}&amp;new-password-2=${d('***')}`;

const journey = {
  nodes: [
    { id: 'client', kind: 'student', name: 'Browser', sub: 'reset password page', zone: 'client' },
    { id: 'server', kind: 'server', name: 'Web app', sub: 'reset handler', zone: 'server' },
    { id: 'db', kind: 'database', name: 'Database', sub: 'users + reset tokens', zone: 'internal' },
  ],
  wires: { 'client-server': 'B1 (HTTPS)', 'server-db': 'B2 (SQL)' },
  flows: [
    {
      id: 'normal', label: 'Normal reset', tone: 'good', cast: { client: WIENER },
      intro: 'wiener forgot their password. The reset email contains a link with a long random <b>token</b>: that token is the proof.',
      steps: [
        { at: 'client', kind: 'req', title: 'wiener opens the email link', say: 'I clicked the link in my email and typed a new password.',
          inside: { label: 'The link from the email', code: `/forgot-password?temp-forgot-password-token=${d('9f2c…e71a')}` } },
        { from: 'client', to: 'server', kind: 'req', title: 'The final reset request', by: 'client', say: 'Here is my token and my new password.',
          text: 'Notice the form <em>also</em> sends a <code>username</code>. It is a hidden field, but hidden fields are still editable.',
          inside: { label: 'The HTTP request', code: resetReq('9f2c…e71a', 'wiener') } },
        { from: 'server', to: 'db', kind: 'req', title: 'The server checks the token', by: 'server', mood: 'calm', say: 'Is this token real, unused and not expired? And whose is it?',
          inside: { label: 'Look up the token’s hash', code: 'SELECT account_id, purpose, expires_at, used\nFROM reset_tokens WHERE token_hash = <span class="ph">?</span>' } },
        { from: 'db', to: 'server', kind: 'res', title: 'The token belongs to wiener', by: 'db', mood: 'calm', tone: 'good', say: 'Valid: account <b>wiener</b>, purpose reset, unused, not expired.',
          inside: { label: 'Token record', code: ' account | purpose | expires | used\n---------+---------+---------+-----\n wiener  | reset   | 12:40   | no' } },
        { at: 'server', kind: 'res', title: 'Change the password, use up the token', mood: 'calm', say: 'Changing <b>wiener</b>’s password (from the token, not the form) and marking the token used.' },
        { inspect: INS_OK, from: 'server', to: 'client', kind: 'res', title: 'Done', by: 'client', tone: 'good', say: 'Password changed. I can log in again.',
          verdict: { tone: 'good', text: 'Normal recovery: a valid proof for an account changes only that account.' } },
      ],
    },
    {
      id: 'attack', label: 'The attack', tone: 'bad', cast: { client: ATK },
      intro: 'In Burp Repeater, wiener replays the final request with <b>both token values blank</b> and <code>username=carlos</code>.',
      steps: [
        { at: 'client', kind: 'atk', title: 'Blank the token, change the username', mood: 'sly', say: 'No token at all… and let’s make it Carlos’s account.',
          inside: { label: 'Edited in Repeater', code: resetReq('', 'carlos') } },
        { from: 'client', to: 'server', kind: 'atk', title: 'The request arrives with no proof', by: 'client', mood: 'sly', say: 'Let’s see if the server even checks.',
          inside: { label: 'The HTTP request', code: resetReq('', 'carlos') } },
        { at: 'server', kind: 'atk', title: 'The server trusts the form', mood: 'happy', say: 'A username and two matching passwords? Looks fine to me!',
          text: 'The final write never validates the token. It takes the target account from the <b>posted username</b>.' },
        { from: 'server', to: 'db', kind: 'atk', title: 'Carlos’s password is replaced', by: 'server', say: 'Update the password for carlos.',
          inside: { label: 'The SQL', code: `UPDATE users SET password_hash = <span class="ph">?</span>\nWHERE username = <span class="ph">?</span>    -- bound: ${c('carlos')}` } },
        { inspect: INS_BAD, from: 'server', to: 'client', kind: 'atk', title: 'The attacker logs in as Carlos', by: 'client', mood: 'happy', tone: 'bad', say: 'New browser, log in as carlos with my password… I’m in.',
          verdict: { tone: 'bad', text: 'Account takeover through recovery: no guessing, no token prediction. The proof simply wasn’t required.' } },
      ],
    },
    {
      id: 'fixed', label: 'With the fix', tone: 'fix', cast: { client: ATK },
      intro: 'Same edited request. The server now validates the token at the final write and takes the account <b>from the token record</b>.',
      steps: [
        { at: 'client', kind: 'atk', title: 'Same trick', mood: 'sly', say: 'Blank token, <code>username=carlos</code> again.',
          inside: { label: 'Edited in Repeater', code: resetReq('', 'carlos') } },
        { from: 'client', to: 'server', kind: 'atk', title: 'The request arrives with no proof', by: 'client', mood: 'sly', say: 'Fingers crossed.' },
        { from: 'server', to: 'db', kind: 'atk', title: 'The server looks up the token first', by: 'server', mood: 'calm', say: 'Show me the record for this token.',
          inside: { label: 'Look up the token’s hash', code: 'SELECT account_id, purpose, expires_at, used\nFROM reset_tokens WHERE token_hash = <span class="ph">?</span>' } },
        { from: 'db', to: 'server', kind: 'res', title: 'No such token', by: 'db', mood: 'calm', say: 'Nothing matches. (0 rows)' },
        { inspect: INS_FIX, from: 'server', to: 'client', kind: 'res', title: 'Rejected', by: 'client', mood: 'worried', tone: 'good', say: 'Invalid or expired link. Carlos’s password didn’t change.',
          text: 'Even with a <em>valid</em> token for wiener plus <code>username=carlos</code>, the server would change only wiener: the posted username has no authority.',
          verdict: { tone: 'good', text: 'Blocked, and a normal reset with a real token still works.' } },
      ],
    },
  ],
  takeaway: { title: 'How to stop it', text: 'Every step that grants account access needs <b>server-validated proof</b>: check the reset token at the final write, take the account from the token record, use it once, and on protected pages require the session to have <b>completed</b> all factors (MFA).' },
};

// ------------------------------------------------------------- try it: the 2FA skip
const tryIt = {
  intro: 'A pretend login with a second step (2FA). You know Carlos’s password, but not the code',
  html: `
  <div class="guided">
    <ol class="g-steps">
      <li data-step="1"><span class="n">1</span><div><p>Press <strong>Log in as carlos</strong>.</p><p>The password is right, so the server asks for the 4-digit code. The session is now <em>MFA pending</em>.</p></div></li>
      <li data-step="2"><span class="n">2</span><div><p>Don’t enter a code. Press <strong>Go to /my-account</strong>.</p><p>You skip the second step and request the protected page directly.</p></div></li>
      <li data-step="3"><span class="n">3</span><div><p>Turn on <strong>Server guard</strong> and try the skip again.</p><p>The page now checks the session’s stage, not just “is someone logged in”.</p></div></li>
      <li data-step="4"><span class="n">4</span><div><p>Press <strong>Enter the right code</strong>, then open the page.</p><p>Completed authentication still works normally.</p></div></li>
    </ol>
    <div class="stage">
      <div class="mfa-states" data-states>
        <span data-st="anon">Anonymous</span><i></i><span data-st="pending">Password OK, MFA pending</span><i></i><span data-st="verified">MFA verified</span>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:.5rem;margin:1rem 0">
        <button class="btn btn--small" type="button" data-login>Log in as carlos</button>
        <button class="btn btn--small" type="button" data-code>Enter the right code</button>
        <button class="btn btn--red btn--small" type="button" data-skip>Go to /my-account</button>
        <button class="btn btn--small" type="button" data-logout>Log out</button>
        <button class="btn btn--green btn--small" type="button" data-guard aria-pressed="false">Server guard: off</button>
      </div>
      <div class="code-label">Session stored on the server</div>
      <div class="query-view" data-sess style="margin-top:.4rem"></div>
      <div class="code-label" style="margin-top:1rem">Response</div>
      <div class="query-view" data-res style="margin-top:.4rem">(nothing yet)</div>
      <div data-say aria-live="polite"></div>
    </div>
  </div>`,
  mount(el) {
    const steps = $$('[data-step]', el);
    const done = new Set();
    let stage = 'anon';
    let guard = false;
    let blockedSkip = false;
    const mark = () => {
      const now = [1, 2, 3, 4].find((n) => !done.has(n));
      steps.forEach((li) => {
        const n = Number(li.dataset.step);
        li.classList.toggle('is-done', done.has(n)); li.classList.toggle('is-now', n === now);
        $('.n', li).textContent = done.has(n) ? '✓' : n;
      });
    };
    const paintSess = () => {
      $$('[data-st]', el).forEach((s) => s.classList.toggle('is-on', s.dataset.st === stage));
      $('[data-sess]', el).innerHTML = stage === 'anon'
        ? '(no session)'
        : `user_id    = ${d('carlos')}\nauth_stage = ${stage === 'pending' ? c('password_ok') : d('mfa_verified')}`;
    };
    const say = (k, t, dd, res) => {
      if (res !== undefined) $('[data-res]', el).textContent = res;
      $('[data-say]', el).innerHTML = `<div class="verdict verdict--${k}">${esc(t)}<small>${dd}</small></div>`;
      paintSess(); mark();
    };
    $('[data-login]', el).addEventListener('click', () => {
      stage = 'pending'; done.add(1);
      say('ok', 'Password accepted. Enter your 4-digit code.', 'The server records that <em>only the password</em> has passed. This is a restricted, pending state.', 'HTTP/1.1 302 Found\nLocation: /login2');
    });
    $('[data-code]', el).addEventListener('click', () => {
      if (stage === 'anon') return say('err', 'Log in first.', 'The code check belongs to a pending login.', 'HTTP/1.1 302 Found\nLocation: /login');
      stage = 'verified';
      say('fix', 'Code accepted. Fully signed in.', 'Only now is the session promoted to <code>mfa_verified</code>.', 'HTTP/1.1 302 Found\nLocation: /my-account');
    });
    $('[data-skip]', el).addEventListener('click', () => {
      if (stage === 'anon') return say('ok', 'Not logged in.', 'No session at all: the page redirects to login.', 'HTTP/1.1 302 Found\nLocation: /login');
      if (stage === 'verified') {
        if (guard && blockedSkip) done.add(4);
        return say(guard ? 'fix' : 'ok', 'My account: carlos', 'Completed authentication, normal use works.', 'HTTP/1.1 200 OK\n\nMy account: carlos\nEmail: carlos@carlos-montoya.net');
      }
      if (!guard) {
        done.add(2);
        return say('bad', 'You are in Carlos’s account without the code!', 'The page only asked “is there a user_id?”, not “did <em>every</em> required factor succeed?”. The second step was simply skipped.', 'HTTP/1.1 200 OK\n\nMy account: carlos\nEmail: carlos@carlos-montoya.net');
      }
      blockedSkip = true; done.add(3);
      return say('fix', 'Denied: authentication required.', 'The guard checks <code>auth_stage === \'mfa_verified\'</code> on every protected route, before any private output.', 'HTTP/1.1 401 Unauthorized\n\nAuthentication required');
    });
    $('[data-logout]', el).addEventListener('click', () => { stage = 'anon'; say('ok', 'Logged out.', 'The server deleted the session.', 'HTTP/1.1 302 Found\nLocation: /login'); });
    const g = $('[data-guard]', el);
    g.addEventListener('click', () => { guard = !guard; g.setAttribute('aria-pressed', guard); g.textContent = `Server guard: ${guard ? 'on' : 'off'}`; });
    paintSess(); mark();
  },
};

// ------------------------------------------------------------- for the exam
const observe = {
  key: 'observe', title: 'Observe', sub: 'normal reset vs missing proof',
  html: `
    <p><strong>Central question:</strong> what proof makes the server accept a request as belonging to <em>this</em> account?</p>
    <h3>Ways to obtain account access</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Mechanism</th><th>Distinguishing feature</th></tr></thead>
      <tbody>
        <tr><td><strong>Password guessing</strong></td><td>Many candidate passwords against <b>one</b> account</td></tr>
        <tr><td><strong>Password spraying</strong></td><td>A few common passwords across <b>many</b> accounts</td></tr>
        <tr><td><strong>Credential stuffing</strong></td><td>Reuse username/password pairs leaked elsewhere</td></tr>
        <tr><td><strong>Recovery bypass</strong></td><td>Replace a password without valid recovery proof</td></tr>
        <tr><td><strong>MFA bypass</strong></td><td>Reach protected behavior before the second factor succeeds</td></tr>
      </tbody>
    </table></div>
    <p><strong>Username enumeration</strong> reveals which accounts exist. It can assist another attack, but on its own it does not prove takeover.</p>
    <h3>Lab: Password reset broken logic (wiener:peter)</h3>
    <ol>
      <li>Do an ordinary reset of your own account; keep the final password-submission request as a <strong>baseline</strong>.</li>
      <li>The token appears in the URL <em>and</em> the body; the form also supplies a <code>username</code>. Hidden inputs remain editable.</li>
      <li>In Repeater, blank the token in both places, keep your own username, send, and check the <em>actual</em> password change.</li>
      <li>Start a fresh reset; in its final submission keep both tokens blank and set <code>username=carlos</code>.</li>
      <li>In a fresh logged-out browser, log in as Carlos with the new password and open My account: the state change plus login prove impact.</li>
    </ol>
    ${note('Precise', '<p>A token-shaped value in a request does not show the server validates it. This is a validation failure in recovery: no guessing of Carlos’s old password, no token prediction. Inspect the outcome, don’t treat HTTP 200 as proof.</p>', 'amber')}
    <h3>Demo: 2FA simple bypass (carlos:montoya)</h3>
    <p>Complete your own flow to learn the account URL. Log in with Carlos’s known password; at the verification prompt, request <code>/my-account</code> directly. Conclusion: the application permits protected access <strong>before</strong> its required second step succeeds. Nothing was guessed or cracked.</p>`,
};

const explain = {
  key: 'explain', title: 'Explain', sub: 'missing binding or missing step',
  html: `
    <h3>Authentication vs authorization</h3>
    <div class="two-col">
      <div class="note"><span class="note-t">Lecture 6: authorization</span><p>Ali has a valid session. Can Ali read Sara’s private data? The server checks the action and object.</p></div>
      <div class="note"><span class="note-t">Lecture 7: authentication</span><p>Has the required proof succeeded? Can recovery replace Sara’s password without it? Does the session record completed MFA?</p></div>
    </div>
    <h3>The authentication surface</h3>
    <p><strong>Recovery</strong> (reset proof) → <strong>Login</strong> (all factors) → <strong>Session</strong> (identity) → <strong>Route</strong> (validate, then authorize). Recovery can replace a secret used at login; a session carries the result of authentication across requests; every protected request still needs authorization.</p>
    <h3>Reset proof and account binding</h3>
    <p>The token is a <strong>bearer proof</strong>. The server validates it (purpose, expiry, hash, unused) and <strong>derives the account from the token record</strong>. A posted username has no authority. If A’s token arrives with <code>username=B</code>, B’s password must stay unchanged. Then commit A’s password and consume the proof.</p>
    <h3>Authentication state with required MFA</h3>
    <div class="mfa-states mfa-static"><span>Anonymous</span><i></i><span>Password OK: MFA pending (restricted)</span><i></i><span class="is-on">MFA verified → authorize</span></div>
    <p>Abandon or expiry returns pending to anonymous; logout, expiry or revoke ends a verified session. The server keeps <em>pending identity</em> separate from <em>completed authentication</em>. Password plus PIN is the <strong>same factor type</strong>, so it isn’t MFA.</p>
    <h3>Login responses and enumeration</h3>
    <div class="two-col">
      <div class="note note--red"><span class="note-t">Leak</span><p>Unknown account → “Invalid username”; existing → “Incorrect password”. A failed login reveals an account name.</p></div>
      <div class="note note--green"><span class="note-t">Repair</span><p>Generic wording; consistent status, redirects and structure; comparable processing paths to reduce <b>timing</b> leaks.</p></div>
    </div>
    <p>Equal wording alone does not prove enumeration is fixed: timing can still differ.</p>`,
};

const repair = {
  key: 'repair', title: 'Repair', sub: 'validate proof, enforce state',
  html: `
    <h3>Recovery token lifecycle</h3>
    ${code(`$token     = bin2hex(random_bytes(32));   <span class="cm">// 32 random bytes = 64 hex characters</span>
$tokenHash = hash('sha256', $token);`, 'good')}
    <ul>
      <li>Store the <b>hash</b> with account ID, purpose, expiry and consumption state.</li>
      <li>Deliver the raw token through a registered recovery channel, using a trusted HTTPS URL.</li>
      <li>Validate at the final write, <b>consume once</b>, then require ordinary login.</li>
    </ul>
    ${note('Why SHA-256 is fine here', '<p>It protects a <em>high-entropy</em> token at rest. Passwords need a password-hashing API instead (Lecture 9). Keep raw tokens out of logs.</p>')}
    <h3>Single use requires an atomic decision</h3>
    <p>If request A and request B both read “unused” before either writes, both change the password. Fix: lock and recheck inside a database transaction, or use a correct conditional update. Commit the password, the token consumption and the <code>auth_epoch</code> increment <strong>together</strong>. Session validation must check the new epoch: a DB transaction does not delete PHP file or Redis sessions by itself.</p>
    <h3>A server-side guard for protected routes</h3>
    ${code(`$id    = $_SESSION['user_id'] ?? null;
$stage = $_SESSION['auth_stage'] ?? null;
if (!is_int($id) || $id <= 0 || <span class="hl-good">$stage !== 'mfa_verified'</span>) {
    http_response_code(401);
    exit('Authentication required');
}`, 'good')}
    <p>Run it after central expiry, revocation and epoch checks; apply it to <b>every</b> protected route and API before private output or state changes; then authorize action and object as in Lecture 6.</p>
    <h3>Throttling without easy account denial</h3>
    <ul>
      <li>Track account targeting <em>and</em> source/risk signals in shared server-side state.</li>
      <li>Bounded delays, attempt budgets and monitoring. A source-only counter misses distributed attacks.</li>
      <li>A permanent or long account lock lets an attacker lock the real user out.</li>
      <li>Cover login, recovery requests, reset redemption and MFA attempts.</li>
    </ul>
    <p>Rate limits reduce guessing; they do not repair a reset handler that accepts missing proof.</p>
    <h3>Session lifecycle and cookies</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Control</th><th>What it addresses</th></tr></thead>
      <tbody>
        <tr><td>Session rotation</td><td>Retire old IDs at login and privilege changes</td></tr>
        <tr><td>Server-side expiry</td><td>Idle and absolute limits, independent of the browser</td></tr>
        <tr><td>Logout / revocation</td><td>Reject saved session credentials later</td></tr>
        <tr><td><code>Secure</code></td><td>Cookie only over secure transport</td></tr>
        <tr><td><code>HttpOnly</code></td><td>Scripts can’t read the cookie value</td></tr>
        <tr><td><code>SameSite</code></td><td>Restricts some cross-site cookie sending</td></tr>
      </tbody>
    </table></div>
    <p>Cookie flags don’t enforce MFA or ownership. <code>HttpOnly</code> doesn’t stop XSS making authenticated requests; <code>SameSite=Lax</code> doesn’t replace CSRF defenses.</p>
    <h3>Who does what in the portal</h3>
    <div class="table-wrap"><table class="table"><tbody>
      <tr><td><strong>Login service</strong></td><td>Parameterized lookup + <code>password_verify</code>; generic failures and throttling</td></tr>
      <tr><td><strong>Recovery service</strong></td><td>Token-derived account, expiry, atomic consumption; notify the owner, invalidate prior sessions</td></tr>
      <tr><td><strong>MFA verifier</strong></td><td>Pending account, challenge expiry, attempt limit, single use; promote only after success</td></tr>
      <tr><td><strong>Session middleware</strong></td><td>Identity/assurance, epoch, expiry, revocation; guards before protected behavior</td></tr>
    </tbody></table></div>`,
};

const verify = {
  key: 'verify', title: 'Verify', sub: 'rejected requests and normal recovery',
  html: `
    <h3>Expected tests: recovery</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Test</th><th>Expected after the repair</th></tr></thead>
      <tbody>
        <tr><td>Missing, invalid or expired proof</td><td><span class="tag-bad">Deny</span> no password change</td></tr>
        <tr><td>Valid A token + submitted B</td><td>B unchanged; target derives from the token</td></tr>
        <tr><td>Same token submitted again</td><td>No second password change</td></tr>
        <tr><td>Two concurrent redemptions</td><td>At most one commits</td></tr>
        <tr><td>Valid ordinary reset</td><td><span class="tag-good">Allow</span> A logs in with the new password; old one fails</td></tr>
        <tr><td>Prior session after reset</td><td>Epoch check rejects it (our policy)</td></tr>
      </tbody>
    </table></div>
    <h3>Expected tests: MFA and sessions</h3>
    <div class="table-wrap"><table class="table">
      <thead><tr><th>Test</th><th>Expected after the repair</th></tr></thead>
      <tbody>
        <tr><td>Password only, direct account/API request</td><td><span class="tag-bad">Deny</span> no protected data or action</td></tr>
        <tr><td>Wrong, expired, reused or wrong-account code</td><td>No promotion; attempt budget enforced</td></tr>
        <tr><td>Correct required factors</td><td><span class="tag-good">Allow</span> new authenticated session, normal use</td></tr>
        <tr><td>Logout, then replay saved cookie</td><td>Server rejects access</td></tr>
        <tr><td>Idle/absolute expiry, then replay</td><td>Server rejects access</td></tr>
        <tr><td>Authenticated A requests B’s private record</td><td>Lecture 6 authorization still applies</td></tr>
      </tbody>
    </table></div>
    ${note('Evidence', '<p>These are expected outcomes, not executed results. Check actual password and session <em>state</em>: a 200, 302 or 401 alone is insufficient. Keep other state valid when isolating one check: an unrelated expired session does not prove the MFA guard works.</p>', 'amber')}`,
};

const deep = {
  mistakes: [
      ['“The form has a token, so it’s validated”', 'Only the server’s behaviour with a missing/invalid token shows that.'],
      ['“The username field is hidden”', 'Hidden inputs are editable. The account must come from the validated token.'],
      ['“Read unused, then write”', 'Two concurrent requests can both pass. Make it atomic.'],
      ['“Password verified = authenticated”', 'Not while a required second factor is pending.'],
      ['“Same error wording fixes enumeration”', 'Timing and response structure can still leak.'],
      ['“Lock the account after 3 tries”', 'Now the attacker can lock the real user out.'],
      ['“We got a 401, so it’s fixed”', 'Also show legitimate login and recovery still work, and check real state.'],
  ],
  questions: [
      { q: 'A reset form contains a long random token. Which observation shows the final write validates it?', a: 'Blank or remove the token (in the URL and the body) and send the final submission: the password must <b>not</b> change. Check the real state (the old password still works). A token-shaped value in the request proves nothing.', ref: 'RQ7-03', suggested: true },
      { q: 'Two requests read “unused” before either writes. What must change in the repair?', a: 'Make the decision atomic: lock and recheck inside a database transaction (or a correct conditional update), and commit the password, the token consumption and the auth_epoch increment together.', ref: 'RQ7-06', suggested: true },
      { q: 'The victim’s password is known, but the MFA code is not. What must every protected route require?', a: 'A server-side guard: a valid user id <b>and</b> <code>auth_stage = mfa_verified</code>, checked on every protected route and API before any private output or state change.', ref: 'RQ7-07', suggested: true },
      { q: 'A team reports only HTTP 401 after a patch. What legitimate-flow and state evidence is missing?', a: 'Proof that legitimate login and recovery still work (A logs in with the new password; the old one fails) and checks of the real password and session state. A 200, 302 or 401 alone is insufficient.', ref: 'RQ7-12', suggested: true },
  ],
  beyond: `<p>Mapping (stated in the slides): OWASP <strong>A07:2025</strong> Authentication Failures (historically A07:2021 Identification and Authentication Failures).</p>`,
};

export async function render(body, topic) {
  buildSheet(body, topic, {
    journey,
    tryIt,
    exam: [observe, explain, repair, verify],
    deep,
    memory: 'Account access needs server-validated proof: the token decides the account, used once, and protected routes require completed MFA.',
  });
}
