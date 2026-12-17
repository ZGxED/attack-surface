// Ideas that cross lectures: each thread links the places where the same idea comes back.
// Used by the #/connections page (a grid: threads × lectures) and by a block on every sheet.
import { TOPICS, byId, lecShort } from './topics/index.js';
import { $, $$, esc } from './lib/util.js';

// links: { topicId: 'how this idea shows up in that lecture' }
export const THREADS = [
  {
    id: 'untrusted', title: 'Browser data is untrusted at the server',
    idea: 'Anything the browser sends can be edited, hidden fields included. The server decides.',
    links: {
      foundations: 'Trust boundary B1: a hidden, client-validated discount field is still untrusted.',
      access: 'An <code>Admin=true</code> cookie or a posted user id is user-editable: take identity from the session.',
      auth: 'The reset handler took the account from a posted <code>username</code> instead of the token.',
      sqli: 'Input glued into SQL became grammar.',
      xss: 'Input placed into HTML became markup.',
      ssrf: 'A URL in a form field chose where the server’s own request went.',
    },
  },
  {
    id: 'injection-vs-authz', title: 'Safe from injection ≠ allowed to see it',
    idea: 'A prepared statement fixes how a query is built, not whom it answers.',
    links: {
      sqli: 'Bind values so input stays data.',
      access: '<code>WHERE student_id = ?</code> with a bound, requester-supplied id still returns someone else’s grades.',
      foundations: 'Authentication = who are you; authorization = may you do this action on this object.',
    },
  },
  {
    id: 'authn-authz', title: 'Who you are vs. what you may do',
    idea: 'Logging in proves identity only. Every object and action still needs a permission decision.',
    links: {
      foundations: 'Defense in depth: authenticate, then authorize the object.',
      access: 'Identity + action + object, checked on the server on every request.',
      auth: 'Lecture 7 asks “is this really the account?”: proof the server itself validated.',
    },
  },
  {
    id: 'https-limits', title: 'HTTPS protects the trip, not the decision',
    idea: 'Encryption in transit doesn’t make the sender honest or the request allowed.',
    links: {
      foundations: 'HTTPS on B1 protects the trip; the server must still treat the content as untrusted.',
      sqli: 'The login bypass travels inside HTTPS just fine.',
      crypto: 'HTTPS protects only up to TLS termination; HSTS is learned over HTTPS (the first visit is unprotected).',
      ssrf: 'HTTPS does not decide whether the reader should fetch that URL.',
      xss: 'The <code>Secure</code> cookie flag doesn’t stop XSS on a real HTTPS page.',
      tls: 'TLS is what HTTPS runs on; it protects data up to TLS termination and authenticates the server by certificate, but decides nothing about the request itself.',
    },
  },
  {
    id: 'baseline', title: 'Compare with a known baseline',
    idea: 'A result means something only next to a known normal (or known miss) response.',
    links: {
      recon: 'A “hit” is anything that differs from the known miss: status, size and title together.',
      sqli: 'Baseline search, then a repeatable true/false pair on a term that matches.',
      sqlmap: 'SQLMap automates the comparison; you still explain it.',
      auth: 'Capture the normal reset first, then change one thing.',
      misconfig: 'A valid request, then one changed request; read the full body.',
      ssrf: 'Record the legitimate fetch, then change only the URL.',
    },
  },
  {
    id: 'clue-not-proof', title: 'A clue is not proof',
    idea: 'Discovery, an echo or an error starts an investigation; it doesn’t finish one.',
    links: {
      recon: 'A dork result is a historical clue; a 401 means “exists, needs login”, not “vulnerable”.',
      xss: 'An echo is a lead; the proof is code running in the application’s origin.',
      sqli: 'A quote error is a clue; confirm with a true/false difference.',
      sqlmap: 'A negative result means “not confirmed by the selected tests”.',
      misconfig: 'A stack trace proves disclosure, not code execution; a scanner finding starts an investigation.',
      access: 'Changing the id and getting 200 isn’t IDOR until the body shows private data under the wrong identity.',
    },
  },
  {
    id: 'verify', title: 'Verify both halves',
    idea: 'The original proof now fails, and normal use still works, on the same path.',
    links: {
      xss: 'Retest the exact original path, and check honest input still displays.',
      sqli: 'Replay the original proof and run normal searches (quotes in names, wildcards).',
      sqlmap: '<code>--flush-session</code> retest plus the manual pair plus an ordinary search.',
      access: 'An expected matrix: allowed cases still pass, denied cases are refused.',
      auth: 'The bad reset is refused and ordinary login and recovery still work.',
      misconfig: 'Check the effective public response, and that product 1 still loads.',
      ssrf: 'Good requests, rejected requests, and the redirect, each with log evidence.',
    },
  },
  {
    id: 'stale-session', title: 'An expired session fakes a result',
    idea: 'If the request never reached the code, the result says nothing about the code.',
    links: {
      sqlmap: '<code>request.txt</code> is a snapshot: an expired cookie turns every test into a login redirect.',
      access: 'A retest that redirects to login never reached the ownership check.',
      auth: 'Sessions need server-side expiry and revocation (<code>auth_epoch</code>, checked centrally).',
    },
  },
  {
    id: 'allow-list', title: 'Allow-list what is expected',
    idea: 'Name what is allowed instead of trying to block what is bad.',
    links: {
      sqli: 'Column names and ASC/DESC can’t be bound: choose from a fixed list.',
      xss: 'Sanitize with an allow-list library; for URLs allow only <code>http</code>/<code>https</code>.',
      access: 'Deny by default; grant the least privilege.',
      ssrf: 'Accept a document name from a catalog; the server owns the URL.',
      misconfig: 'Serve only reviewed public files; choose headers from requirements.',
    },
  },
  {
    id: 'layers', title: 'Layers limit damage; they don’t fix the root cause',
    idea: 'Useful containment, but the vulnerable construction is still there.',
    links: {
      xss: 'CSP, Trusted Types and HttpOnly limit damage; fixing the sink is the job.',
      sqli: 'A WAF is a backstop; least privilege and quiet errors contain impact.',
      ssrf: 'Egress filtering adds a layer; it doesn’t repair the reader.',
      auth: 'Generic messages and rate limits reduce abuse; they don’t add a missing proof check.',
      foundations: 'Defense in depth = different layers, not the same weak check twice.',
    },
  },
  {
    id: 'slow-guess', title: 'Offline guessing needs a slow, salted function',
    idea: 'When the attacker holds the verifier, only cost per guess and a strong secret help.',
    links: {
      crypto: 'Stolen password hashes: salt + Argon2id cost. Rate limits don’t help offline.',
      luks: 'The LUKS header is readable: salt + slow KDF (PBKDF2 or memory-hard Argon2id).',
      auth: 'Reset tokens are high-entropy, so a fast SHA-256 of the token is fine; passwords are not.',
    },
  },
  {
    id: 'integrity', title: 'Encryption alone doesn’t stop tampering',
    idea: 'Confidentiality and integrity are different goals.',
    links: {
      foundations: 'CIA: integrity is its own goal.',
      modes: 'CTR is malleable (“Pay $100” → “$900”): add a MAC (Encrypt-then-MAC).',
      luks: 'XTS has no authentication: tampering gives undetected garbage.',
      tls: 'The Record Protocol adds a MAC for integrity; anonymous Diffie–Hellman gives encryption with no authentication (man-in-the-middle).',
    },
  },
];

const threadsFor = (id) => THREADS.filter((t) => t.links[id]);

// The block shown on each sheet.
export function connectionsHTML(topicId) {
  const list = threadsFor(topicId);
  if (!list.length) return '';
  return `<ul class="cx-list">${list.map((t) => `
    <li class="cx-item">
      <p class="cx-title"><strong>${esc(t.title)}</strong></p>
      <p class="cx-here">Here: ${t.links[topicId]}</p>
      <p class="cx-also">Also in: ${Object.keys(t.links).filter((k) => k !== topicId).map((k) => {
        const o = byId(k);
        return `<a href="#/sheet/${k}">L${o.lecture} ${esc(o.short)}</a>`;
      }).join(', ')}</p>
    </li>`).join('')}</ul>
    <p class="cx-more"><a href="#/connections">See all connections</a></p>`;
}

// The #/connections page: a grid of threads × lectures, and the detail of the picked thread.
export function renderConnections(main) {
  const cols = TOPICS.slice().sort((a, b) => a.lecture - b.lecture);
  main.innerHTML = `
  <div class="wrap cx-page">
    <nav class="sheet-nav" aria-label="Navigation"><a href="#/">Back to the map</a></nav>
    <h1>Connections</h1>
    <p class="lead">The same few ideas come back across the course. Exam questions often test one of them in a new setting. Pick a row to see where it appears.</p>
    <div class="table-wrap"><table class="cx-grid">
      <thead><tr><th scope="col">Idea</th>${cols.map((t) => `<th scope="col"><a href="#/sheet/${t.id}" title="${esc(t.title)}">${lecShort(t)}</a></th>`).join('')}</tr></thead>
      <tbody>${THREADS.map((th, i) => `<tr data-row="${i}">
        <th scope="row"><button type="button" class="cx-row" data-pick="${i}" aria-pressed="${i === 0}">${esc(th.title)}</button></th>
        ${cols.map((t) => `<td>${th.links[t.id] ? `<span class="cx-dot z-${t.zone}" title="${esc(t.short)}" aria-label="appears in L${t.lecture}"></span>` : ''}</td>`).join('')}
      </tr>`).join('')}</tbody>
    </table></div>
    <section class="cx-detail" aria-live="polite"></section>
  </div>`;
  const detail = $('.cx-detail', main);
  const pick = (i) => {
    const th = THREADS[i];
    $$('[data-pick]', main).forEach((b) => b.setAttribute('aria-pressed', String(Number(b.dataset.pick) === i)));
    $$('tr[data-row]', main).forEach((r) => r.classList.toggle('is-on', Number(r.dataset.row) === i));
    detail.innerHTML = `<h2>${esc(th.title)}</h2><p class="cx-idea">${esc(th.idea)}</p>
      <ul class="cx-where">${cols.filter((t) => th.links[t.id]).map((t) => `
        <li class="z-${t.zone}"><a href="#/sheet/${t.id}"><b>${lecShort(t)}</b> ${esc(t.short)}</a><span>${th.links[t.id]}</span></li>`).join('')}</ul>`;
  };
  $$('[data-pick]', main).forEach((b) => b.addEventListener('click', () => pick(Number(b.dataset.pick))));
  pick(0);
}
