// Practice question bank, in the course's own exam style: a short scenario, one best
// answer (A–D), a one-line model justification (what earns the 2 marks), and why each
// other option is wrong (what earns the bonus mark). Grounded in the student notes and
// the past quizzes. Not official questions: a study aid for reasoning, not answers to leak.
//
// Lecture 4 (SQL injection) is intentionally absent. Use its lecture page to revise it.
import { TOPICS, byId } from './topics/index.js';
import { $, $$, esc, getConf } from './lib/util.js';

// q = { lec, level: 'easy'|'medium'|'hard', topic, scenario?, q, options:[...4],
//       answer: index, why:[...4], justify, ref }
export const BANK = [
  // ---------------------------------------------------------------- L1 Foundations
  {
    lec: 1, level: 'easy', topic: 'foundations',
    scenario: 'One morning, students find their course selections have been changed by someone else. The portal stayed online the whole time, and no student reports seeing anyone else’s grades.',
    q: 'Which CIA goal is most directly harmed by the changed course selections?',
    options: [
      'Availability — the service could not be used',
      'Confidentiality — protected data was read by unauthorised people',
      'Integrity — records were changed without authorisation',
      'Availability and confidentiality together',
    ],
    answer: 2,
    why: [
      'The portal stayed online and usable, so availability was not the failure here.',
      'Nobody reports reading data they shouldn’t; the harm is to the data’s correctness, not its secrecy.',
      'The records were altered by someone not allowed to: that is an integrity failure.',
      'Neither availability nor confidentiality was the harm described; only the data’s correctness changed.',
    ],
    justify: 'Changing records without authorisation breaks integrity; the service stayed up (availability) and nothing was read (confidentiality).',
    ref: 'L1, CIA triad',
  },
  {
    lec: 1, level: 'medium', topic: 'foundations',
    scenario: 'A team reviews the portal code. The grades page never checks that the requested student_id belongs to the logged-in student. No one has used this yet. The team writes it down.',
    q: 'Which word best describes what the team found?',
    options: [
      'A vulnerability — a weak point that someone could use',
      'A threat — a person or thing that can cause harm',
      'An attack — a real attempt to use a weak point',
      'A risk — how likely the harm is, and how big',
    ],
    answer: 0,
    why: [
      'A weakness that exists in the system but has not been used is exactly a vulnerability.',
      'A threat is the actor or circumstance that could cause harm, not the weakness itself.',
      'No one has exploited it, so there is no attack — an attack is an actual attempt.',
      'Risk is likelihood × impact, a measure, not the flaw the team found.',
    ],
    justify: 'A weak point in the system that no one has yet used is a vulnerability; a threat is the actor, an attack is the attempt, a risk is the likelihood × impact.',
    ref: 'L1, key terms',
  },
  {
    lec: 1, level: 'medium', topic: 'foundations',
    scenario: 'A fee page has a hidden field <code>&lt;input type="hidden" name="discount" value="0"&gt;</code>. JavaScript sets and validates it, and the UI gives no way to edit it. The server reads <code>discount</code> and uses it directly. A developer says: “It’s hidden and validated on the client, so the server can trust it.”',
    q: 'Can the server trust the submitted discount, and what is the right fix?',
    options: [
      'Browser-controlled data is untrusted at the server boundary; re-enforce the discount rule server-side',
      'The developer is right: a hidden, client-validated field is trusted input',
      'It becomes trusted once the page is served over HTTPS',
      'The fix is a stronger client-side validation regex',
    ],
    answer: 0,
    why: [
      'The browser sits outside the server’s trust boundary, so any value it sends — hidden or not — must be re-checked server-side.',
      '“Hidden” and “client-validated” control only the screen; the request itself can still be edited.',
      'HTTPS protects the data in transit; it does not make the sender honest.',
      'A stronger check in the browser is still in the browser, so the same bypass remains.',
    ],
    justify: 'Everything from the browser crosses trust boundary B1 as untrusted; a hidden, client-validated field can still be edited in the request, so the server must re-enforce the rule.',
    ref: 'L1, trust boundaries',
  },

  // ---------------------------------------------------------------- L2 Recon
  {
    lec: 2, level: 'easy', topic: 'recon',
    scenario: 'Against the authorised target <code>portal.example.edu</code>, a student runs <code>site:portal.example.edu inurl:admin</code>. The engine returns <code>/admin-panel/</code> with a login-form snippet, indexed months ago.',
    q: 'What does this result establish on its own?',
    options: [
      '/admin-panel/ currently exists and is reachable on the target',
      'A historical clue only: it was indexed at some point and must be verified directly',
      'An administrative interface is exposed and therefore vulnerable',
      'Permission to include /admin-panel/ in active testing',
    ],
    answer: 1,
    why: [
      'The index can be stale; the page may have moved or gone since it was crawled.',
      'A dork queries the search engine’s index, a historical copy — it is a lead to verify against the target.',
      'An indexed page, even if present, is not thereby vulnerable: discovery is not vulnerability.',
      'Permission comes from the written scope, never from a search result.',
    ],
    justify: 'Dorks read the search engine’s index, a historical copy; the result is a clue to verify in scope, and proves neither existence today nor vulnerability.',
    ref: 'L2, slides 2–3, 11',
  },
  {
    lec: 2, level: 'medium', topic: 'recon',
    scenario: 'During bounded path discovery, the baseline for a definitely-missing path is 200, 9,014 bytes, body “page not found”. ffuf shows: <code>/backup</code> 200/9,014 (same body), <code>/uploads</code> 200/4,555 (different title+body), <code>/admin</code> 403/245 (distinct error). A teammate says “Only the two 200s count; ignore the 403.”',
    q: 'What is the correct reading?',
    options: [
      'The teammate is right: both 200s are findings, the 403 is just a block',
      '/admin’s 403 proves it is misconfigured and broken, so it is the top result',
      'Only /backup counts — a 200 is the only status that marks a hit',
      'A clue is any response that differs from the known miss (status, size, title together): /uploads and /admin differ; /backup matches the miss',
    ],
    answer: 3,
    why: [
      '/backup matches the miss exactly, so it is not a finding, and a 403 is still a real difference worth checking.',
      'A 403 means “exists but blocked”, not “broken”; it is a clue, not automatically the most important result.',
      '“Only 200 counts” is status-only thinking: it keeps the miss (/backup) and drops a real clue (/admin).',
      'Judging status, size and title together separates real clues from the known miss.',
    ],
    justify: 'A hit is anything that differs from the known miss across status, size and title: /uploads and /admin differ (the 403 means “exists, blocked”), while /backup matches the miss and is not a finding.',
    ref: 'L2, bounded discovery',
  },
  {
    lec: 2, level: 'medium', topic: 'recon',
    scenario: 'A student replays a discovered path by hand and gets <code>HTTP 401 Unauthorized</code>.',
    q: 'What does the 401 establish?',
    options: [
      'The path is vulnerable, because it responded instead of 404',
      'The resource exists and requires authentication — not that it is vulnerable',
      'The path is out of scope and must be dropped',
      'Nothing: only a 200 is ever meaningful',
    ],
    answer: 1,
    why: [
      'Needing a login is the control working, not a weakness; responding is not vulnerability.',
      'A 401 tells you the endpoint is there and gated by auth, which is a verified fact to record, not an exploit.',
      'Scope is decided by written authorisation, not by a status code.',
      'Non-200 responses (401, 403, differences in size/title) are often the most informative clues.',
    ],
    justify: 'A 401 confirms the resource exists and is gated by authentication; existence and a gate are facts to record, not evidence of a vulnerability.',
    ref: 'L2, verify against the target',
  },

  // ---------------------------------------------------------------- L3 XSS
  {
    lec: 3, level: 'easy', topic: 'xss',
    scenario: 'Three scenarios: (1) a saved nickname runs later when another student views the profile; (2) a search term in a crafted link is echoed into the response and runs, nothing stored; (3) JS reads <code>location.hash</code> and writes it with <code>innerHTML</code>; the server never receives the value.',
    q: 'How are these classified?',
    options: [
      '1 = reflected, 2 = stored, 3 = server-side XSS',
      '1 = DOM, 2 = reflected, 3 = stored',
      '1 = stored, 2 = stored, 3 = DOM',
      '1 = stored, 2 = reflected, 3 = DOM',
    ],
    answer: 3,
    why: [
      '(1) is saved then served (stored), and (3) runs via a browser-side sink (DOM), so this mapping is wrong.',
      '(1) persists, so it is stored, not DOM; (3) is never saved, so it is not stored.',
      '(2) is not saved anywhere — it returns in the matching response, which is reflected, not stored.',
      'Persistence → stored; request echoed into its matching response → reflected; browser-side source into a sink → DOM.',
    ],
    justify: 'Classify by how the data travelled: saved then served is stored, echoed back in the matching response is reflected, and a browser-side source reaching a sink is DOM.',
    ref: 'L3, slides 7–8',
  },
  {
    lec: 3, level: 'hard', topic: 'xss',
    scenario: 'A profile “homepage” value is placed into a link’s <code>href</code>. The developer correctly HTML-encodes it. An attacker stores <code>javascript:alert(origin)</code> — no quotes or angle brackets — yet clicking the link runs script in the portal’s origin.',
    q: 'Why did correct HTML encoding not prevent this, and what is the fix?',
    options: [
      'A strict CSP makes javascript: links harmless, so nothing else is needed',
      'The encoding library is buggy; switching libraries fixes it',
      'Encoding can’t stop a javascript: scheme; validate the scheme/destination and build the URL with a URL API',
      'HTML-encode the value again, more strictly',
    ],
    answer: 2,
    why: [
      'CSP is a containment layer, not the context-correct fix for a URL sink; “nothing else needed” is the “CSP is the fix” mistake.',
      'The encoder did its job; the requirement was wrong for a URL context, not the library.',
      'In a URL the danger is the scheme, not delimiters, and a well-formed javascript: URL survives HTML encoding — allow only http/https and build with a URL API.',
      'Re-encoding for HTML does nothing: the value is a URL, and HTML encoding never touches the javascript: scheme.',
    ],
    justify: 'HTML encoding handles delimiters, not schemes, and javascript: is a well-formed URL; the context-correct fix is scheme/destination validation (allow http/https) for the href sink.',
    ref: 'L3, slides 11, 17',
  },
  {
    lec: 3, level: 'medium', topic: 'xss',
    scenario: 'A tester finds that input is echoed on the page and runs. They refresh the page and it runs again, and conclude: “It ran again after a refresh, so it’s stored XSS.”',
    q: 'Is the reasoning sound?',
    options: [
      'Yes — running again after a refresh proves persistence',
      'No — a refresh resends the same URL, so reflected or DOM would also run again; persistence must be shown separately',
      'Yes — only stored XSS survives any page reload',
      'No — reflected XSS can never run twice',
    ],
    answer: 1,
    why: [
      'A refresh just resends the same request, so “runs again” is expected for reflected and DOM too — it is not persistence.',
      'To call it stored you must show the value was saved server-side and comes back in a separate request or session.',
      'Reflected and DOM payloads re-run on any reload of the same URL; survival is not unique to stored.',
      'Reflected XSS runs every time the crafted request is sent, including on refresh.',
    ],
    justify: 'A refresh resends the same URL, so reflected and DOM bugs also re-run; stored needs separate evidence that the value was saved and returns in another request or session.',
    ref: 'L3, slide 24 (reasoning mistakes)',
  },

  // ---------------------------------------------------------------- L6 Broken access control
  {
    lec: 6, level: 'easy', topic: 'access',
    scenario: 'A student changes <code>id=7</code> to <code>id=8</code> on the grades page and receives <code>HTTP 200</code>.',
    q: 'Does the 200 establish broken access control?',
    options: [
      'Yes — a 200 on another id is proof of IDOR',
      'Not yet — read the body: broken access control needs another user’s private data returned under your identity',
      'No — a 200 can never indicate a problem',
      'Yes — any status other than 403 proves the object is unprotected',
    ],
    answer: 1,
    why: [
      'A 200 only means the request succeeded; it does not show whose data came back.',
      'The evidence is private data belonging to another user, returned while you are authenticated as yourself.',
      'A 200 that returns someone else’s private record is exactly the problem — status alone is not the test.',
      'The body matters, not the status: a 200 with your own empty record is fine, a 403 may be the control working.',
    ],
    justify: 'A 200 alone proves nothing; IDOR is shown when the response body contains another user’s private data under your own identity.',
    ref: 'L6, RQ6-03; common mistakes',
  },
  {
    lec: 6, level: 'medium', topic: 'access',
    scenario: 'A developer fixes the grades endpoint to use a prepared statement: <code>WHERE student_id = ?</code> with the id bound from the request. They report “parameterised now, so it’s secure.”',
    q: 'Is the access-control problem fixed?',
    options: [
      'Yes — a prepared statement makes the query safe',
      'No — binding stops SQL injection, but a requester-supplied id can still point at another student’s record',
      'Yes — once the id is bound, only the owner’s rows are returned',
      'No — prepared statements are slower and should be avoided here',
    ],
    answer: 1,
    why: [
      'Parameterising fixes how the query is built, not whom it is allowed to answer.',
      'The bound id still comes from the request, so id=8 fetches student 8’s grades unless ownership is checked.',
      'Binding changes nothing about ownership: the WHERE still trusts whatever id was supplied.',
      'Prepared statements are the right tool for injection; the issue is a missing authorisation check, not performance.',
    ],
    justify: 'A prepared statement prevents injection, not unauthorised reads; the id is still attacker-chosen, so the server must check the record belongs to the session user.',
    ref: 'L6, RQ6-04',
  },
  {
    lec: 6, level: 'medium', topic: 'access',
    scenario: 'An app decides admin rights from a cookie <code>Admin=false</code>. A user edits it to <code>Admin=true</code> and reaches the admin page. A teammate says “the cookie said false, so normal users are safe.”',
    q: 'What is the flaw and the fix?',
    options: [
      'The cookie is user-editable; the server must decide the role from trusted server-side state',
      'No flaw — the default of false protects normal users',
      'Set the cookie to HttpOnly and the problem is solved',
      'Rename the cookie so attackers can’t guess it',
    ],
    answer: 0,
    why: [
      'Anything in the browser can be changed, so the role must be looked up on the server, not read from a cookie.',
      'A default value means nothing when the client can overwrite it before sending.',
      'HttpOnly stops scripts reading the cookie; the user can still edit and send it, so it doesn’t fix the trust problem.',
      'Obscuring the name is not a control: the value is still client-controlled.',
    ],
    justify: 'A role carried in a cookie is user-editable; the server must derive privileges from trusted server-side state (the session → a looked-up role), never from client data.',
    ref: 'L6, common mistakes; vertical escalation',
  },
  {
    lec: 6, level: 'hard', topic: 'access',
    scenario: 'After fixing cross-user reads, a tester replays <code>id=8</code> as user 7 and is redirected to the login page. They credit the ownership repair.',
    q: 'What must be checked before crediting the fix?',
    options: [
      'Nothing — a redirect to login means the check now blocks it',
      'Whether the session was still valid: an expired session never reached the ownership check, so it proves nothing',
      'Only that the HTTP status is 403 and not 302',
      'That the database now rejects id=8 at the query level',
    ],
    answer: 1,
    why: [
      'A login redirect can simply mean the session expired, so the ownership code may never have run.',
      'The replay must happen with a valid session; only then does a denial test the ownership check itself.',
      'A specific status is not the point — the point is that the request actually reached the authorisation decision.',
      'Access control belongs in the application’s authorisation logic, not as a database-level reject of a valid id.',
    ],
    justify: 'A redirect to login may mean the session expired, so the request never reached the ownership check; verify with a valid session that the denial comes from the authorisation decision.',
    ref: 'L6, RQ6-09',
  },

  // ---------------------------------------------------------------- L7 Authentication
  {
    lec: 7, level: 'easy', topic: 'auth',
    scenario: 'Three attacks: (1) many passwords against one account; (2) a few common passwords against many accounts; (3) username+password pairs leaked from another site.',
    q: 'What are these called, in order?',
    options: [
      'Guessing, stuffing, spraying',
      'Guessing, spraying, credential stuffing',
      'Spraying, guessing, stuffing',
      'Stuffing, spraying, guessing',
    ],
    answer: 1,
    why: [
      'Stuffing uses leaked pairs and spraying uses few passwords across many accounts, so this order is scrambled.',
      'Many-to-one is guessing, few-across-many is spraying, reused leaked pairs is credential stuffing.',
      '(1) many passwords on one account is guessing, not spraying.',
      'Leaked pairs is stuffing, but (1) is guessing, not stuffing — the order is reversed.',
    ],
    justify: 'Many passwords on one account is guessing; a few common passwords across many accounts is spraying; replaying pairs leaked elsewhere is credential stuffing.',
    ref: 'L7, slide 6; RQ7-02',
  },
  {
    lec: 7, level: 'medium', topic: 'auth',
    scenario: 'The final password-reset request carries a <code>token</code> and also a hidden <code>username</code>. An attacker blanks the token and sets <code>username=carlos</code>, and the server changes carlos’s password.',
    q: 'What is the missing rule?',
    options: [
      'The server must derive the account from the validated token, never from a posted username',
      'The username field should be read-only in the browser',
      'The token should be longer so it can’t be blanked',
      'HTTPS on the reset form would have stopped it',
    ],
    answer: 0,
    why: [
      'The token is the proof; the account to change must come from the token record, not from editable form data.',
      'A read-only field in the UI is still editable in the request, so it changes nothing.',
      'Length doesn’t matter when the server ignores the token and trusts the username.',
      'HTTPS protects the trip; it does not make the posted username trustworthy.',
    ],
    justify: 'A reset token is bearer proof: validate it (purpose, expiry, hash, unused) and take the target account from the token record, never from a posted username.',
    ref: 'L7, slide 13',
  },
  {
    lec: 7, level: 'medium', topic: 'auth',
    scenario: 'A session has passed the password step but not the MFA step. The protected account page loads anyway for that session.',
    q: 'What is wrong?',
    options: [
      'Nothing — passing the password is enough to be authenticated',
      'A password-verified session must stay restricted until the server confirms the MFA stage on each protected route',
      'MFA only matters for admin accounts',
      'The password and a PIN together already count as MFA',
    ],
    answer: 1,
    why: [
      'Password-only is a partial state; full authentication requires the second factor to be verified.',
      'Protected routes must check a server-side stage (anonymous → MFA pending → verified) every request.',
      'The policy requires MFA for protected routes regardless of role.',
      'A password and a PIN are both “something you know” — one factor type, not multi-factor.',
    ],
    justify: 'A password-verified session is only “MFA pending” and must stay restricted until the server confirms the verified stage on each protected route.',
    ref: 'L7, slides 16–18',
  },
  {
    lec: 7, level: 'hard', topic: 'auth',
    scenario: 'A single-use reset token is enforced as: check it is unused, then mark it used. Under load, two requests with the same token both succeed.',
    q: 'Why, and what fixes it?',
    options: [
      'The token was too short; lengthen it',
      'Check-then-mark is a race: two requests both read “unused” before either marks it; make the check-and-mark one atomic decision',
      'The database was offline; add a retry',
      'Single-use is impossible; allow the token twice by design',
    ],
    answer: 1,
    why: [
      'Length has nothing to do with two concurrent requests passing the same check.',
      'Between the read and the write, a second request can read the same “unused” state; an atomic update (or transaction) closes the window.',
      'Both requests succeeding is a concurrency bug, not an outage.',
      'Single use is the requirement; the fix is atomicity, not abandoning it.',
    ],
    justify: 'Check-unused-then-mark-used has a gap where two requests both see “unused”; make consuming the token one atomic operation so only one can win.',
    ref: 'L7, slide 15',
  },

  // ---------------------------------------------------------------- L8 Security misconfiguration
  {
    lec: 8, level: 'easy', topic: 'misconfig',
    scenario: 'A non-numeric product id triggers a full stack trace showing file paths, class names and the exact framework version.',
    q: 'What does this prove?',
    options: [
      'Remote code execution on the server',
      'Information disclosure — not code execution, and not that the version is exploitable',
      'That the database accepts the leaked connection string',
      'Nothing of any value to an attacker',
    ],
    answer: 1,
    why: [
      'Seeing an error is not running code; a stack trace is output, not execution.',
      'It reveals internal details (paths, framework, version) — useful disclosure, but only disclosure.',
      'A trace may name a component without proving any credential works or any service is reachable.',
      'Disclosed paths and versions are genuinely useful to an attacker, so it is not valueless.',
    ],
    justify: 'A stack trace proves information disclosure (paths, classes, version); it does not prove code execution or that the disclosed version is actually exploitable.',
    ref: 'L8, slides 4–6',
  },
  {
    lec: 8, level: 'medium', topic: 'misconfig',
    scenario: 'A site’s <code>robots.txt</code> contains <code>Disallow: /backup</code>. A developer argues this keeps <code>/backup</code> private.',
    q: 'Is robots.txt access control?',
    options: [
      'Yes — Disallow blocks access to the path',
      'No — robots.txt is crawler guidance; it can even point attackers at the path. Access control must be enforced server-side',
      'Yes, as long as search engines obey it',
      'No — but renaming the folder makes it private',
    ],
    answer: 1,
    why: [
      'Disallow asks well-behaved crawlers not to index; it does not stop anyone from requesting the path.',
      'It is advice to bots and actually advertises sensitive paths; real protection is an authorisation check on the server.',
      'Even if every search engine obeys it, a person can still open the URL directly.',
      'Renaming is obscurity, not a control; the path is still reachable if someone finds it.',
    ],
    justify: 'robots.txt is guidance for crawlers, not an access control — it can even reveal sensitive paths; the resource must be protected by a server-side authorisation check.',
    ref: 'L8, unnecessary exposure',
  },
  {
    lec: 8, level: 'medium', topic: 'misconfig',
    scenario: 'Directory listing is turned off (<code>-Indexes</code>). A tester still downloads <code>/backup/ProductTemplate.java.bak</code> by its known name.',
    q: 'What does this show?',
    options: [
      'Disabling the listing removed the files, so this is impossible',
      'Listing (seeing names) and retrieval (getting bytes) are different: a known file can still be fetched — remove the artifact and rotate any leaked secret',
      'The .bak extension makes the file automatically private',
      'Only a 200 on the directory root counts as a finding',
    ],
    answer: 1,
    why: [
      'Turning off the index hides the file names; it does not delete the files.',
      'A known path still returns its bytes, so the artifact must actually be removed and any secret in it rotated.',
      'An extension does not restrict access; the server will serve .bak like any other file.',
      'The retrievable file is the finding, regardless of what the directory root returns.',
    ],
    justify: 'Disabling the listing only hides names; a known path still downloads, so remove the artifact from served locations and rotate any leaked secret.',
    ref: 'L8, directory listing vs retrieval',
  },
  {
    lec: 8, level: 'hard', topic: 'misconfig',
    scenario: 'A developer edits a config file to disable debug errors, then closes the editor and reports the misconfiguration fixed.',
    q: 'What is missing before crediting the fix?',
    options: [
      'Nothing — editing the file is the fix',
      'Reload/restart so the change is live, then check the effective public response and confirm normal use still works',
      'Delete the config file entirely',
      'Only a scanner re-run is needed; the live response doesn’t matter',
    ],
    answer: 1,
    why: [
      'An edited file on disk is not the running configuration until it is reloaded.',
      'The test is the response the public actually receives after reload, plus a check that normal use still works.',
      'Deleting the config would break the app, not verify the fix.',
      'A scanner result is a lead; the authoritative evidence is the effective public response.',
    ],
    justify: 'Editing a file doesn’t change the live server; reload, then verify against the effective public response that the exposure is gone and normal use still works.',
    ref: 'L8, verify the effective response',
  },

  // ---------------------------------------------------------------- L9 Cryptographic failures
  {
    lec: 9, level: 'easy', topic: 'crypto',
    scenario: 'A developer stores passwords “encoded with Base64” and calls them protected.',
    q: 'Why does this fail?',
    options: [
      'Base64 uses a weak key that should be rotated',
      'Base64 is a reversible format, not a secret: anyone can decode it, so it protects nothing',
      'Base64 is fine as long as it is done twice',
      'Base64 is a hash, so it only fails for short passwords',
    ],
    answer: 1,
    why: [
      'Base64 has no key at all; it is an encoding, not encryption.',
      'It is a public, reversible transformation — decoding needs no secret, so stored passwords are effectively plaintext.',
      'Encoding twice is still trivially reversible; repetition adds no secrecy.',
      'Base64 is not a hash; it is fully reversible regardless of length.',
    ],
    justify: 'Base64 is a reversible encoding with no secret, so anyone can decode it; passwords need a salted, slow one-way verifier, not an encoding.',
    ref: 'L9, slide 5; RQ9-01',
  },
  {
    lec: 9, level: 'medium', topic: 'crypto',
    scenario: 'A database of Argon2id password verifiers (with salts) is stolen. An account uses <code>summer2026</code>. The site has strict login rate limiting and lockout.',
    q: 'Does the salt, cost and rate limiting protect this account?',
    options: [
      'Yes — the salt and Argon2 cost make it uncrackable',
      'No — offline guessing never touches the login, so rate limits don’t apply, and salt/cost only slow each guess; a weak password still falls',
      'Yes — lockout stops the attacker after a few tries',
      'No — but only because Argon2id is reversible',
    ],
    answer: 1,
    why: [
      'Salt and cost raise the per-guess price; they cannot save a password that is in any dictionary.',
      'The attacker guesses against the stolen verifier on their own machine, so login rate limits and lockout are irrelevant, and a weak password is found quickly.',
      'Lockout only affects the live login; it does nothing against offline guessing on a copy.',
      'Argon2id is a one-way function, not reversible; the weakness is the guessable password, not the algorithm.',
    ],
    justify: 'Offline guessing runs against the stolen verifier without ever hitting the login, so rate limits don’t apply; salt and cost only slow each guess, so a weak password still falls.',
    ref: 'L9, slides 6–7; RQ9-03, RQ9-04',
  },
  {
    lec: 9, level: 'hard', topic: 'crypto',
    scenario: 'A login form is served over HTTP but its <code>action</code> points to an HTTPS URL, and the site also sends an HTTPS redirect. A developer says the credentials are safe.',
    q: 'Are they?',
    options: [
      'Yes — the form posts to HTTPS, so the password is encrypted',
      'No — the HTTP page can be altered before submit, and a redirect happens only after the insecure request was already sent',
      'Yes — the redirect upgrades the connection in time',
      'No — but only because the certificate might be self-signed',
    ],
    answer: 1,
    why: [
      'An attacker on the path can rewrite the HTTP page (including the action) before the user ever submits.',
      'The page itself was delivered insecurely, and a redirect fires after the plaintext request, so it can’t undo exposure; HSTS is learned only over HTTPS.',
      'A redirect acts after the first insecure request; it cannot protect data already sent.',
      'The certificate is not the issue here; the delivery of the login page over HTTP is.',
    ],
    justify: 'An HTTP-delivered login page can be modified in transit, and a redirect fires only after the insecure request is sent; the page and its POST must both be over HTTPS, ideally with HSTS.',
    ref: 'L9, slides 18–21; RQ9-10',
  },

  // ---------------------------------------------------------------- L11 Block cipher modes
  {
    lec: 11, level: 'easy', topic: 'modes',
    scenario: 'An image with large uniform regions is encrypted with AES in ECB mode. The shapes are still visible in the ciphertext, even with different keys.',
    q: 'Why, and when is ECB acceptable?',
    options: [
      'The key was too short; ECB is fine with AES-256',
      'Identical plaintext blocks map to identical ciphertext, so patterns leak; ECB is only acceptable for data shorter than one block (e.g. a single key)',
      'ECB adds an IV, which leaked the pattern',
      'ECB is always safe; the image tool was broken',
    ],
    answer: 1,
    why: [
      'Key length doesn’t matter: ECB maps equal blocks to equal ciphertext at any key size.',
      'Because each block is encrypted independently, repeated plaintext blocks reveal structure; it is safe only below one block.',
      'ECB has no IV at all — that absence is exactly why patterns show.',
      'ECB is not always safe; the leakage is inherent to the mode, not the tool.',
    ],
    justify: 'ECB encrypts each block independently, so identical plaintext blocks give identical ciphertext and patterns leak; it is acceptable only for data smaller than one block, such as a single key.',
    ref: 'L11, ECB',
  },
  {
    lec: 11, level: 'medium', topic: 'modes',
    scenario: 'A system encrypts “Pay $100” with AES-CTR. An attacker who knows the format flips chosen bits of the ciphertext and the plaintext becomes “Pay $900”, with no key.',
    q: 'What property is this, and what is the fix?',
    options: [
      'A weak key; rotate it',
      'CTR is malleable — flipping a ciphertext bit flips that plaintext bit; add integrity with Encrypt-then-MAC (a separate MAC key)',
      'The counter was too large; shrink it',
      'Switch to ECB, which prevents bit-flipping',
    ],
    answer: 1,
    why: [
      'The key is never needed for this attack, so rotation doesn’t address it.',
      'CTR XORs plaintext with a keystream, so a ciphertext bit-flip maps directly to the plaintext; a MAC detects tampering.',
      'Counter size is unrelated; the malleability is inherent to XOR-stream encryption without authentication.',
      'ECB leaks patterns and is not an integrity mechanism; it would not stop meaningful tampering.',
    ],
    justify: 'CTR is a stream (XOR with keystream), so flipping a ciphertext bit flips the same plaintext bit; add integrity with Encrypt-then-MAC under a separate key.',
    ref: 'L11, CTR malleability',
  },
  {
    lec: 11, level: 'medium', topic: 'modes',
    scenario: 'A team needs to encrypt disk sectors: the ciphertext must be the same size as the plaintext, allow random access, and the same plaintext at different locations must look different.',
    q: 'Which mode fits, and what is its limitation?',
    options: [
      'CBC — its IV gives per-sector variation with no downside',
      'XTS-AES — a position-dependent tweak (two keys) gives variation with no size change, but it provides no authentication',
      'ECB — simplest and gives random access',
      'CTR — its counter already authenticates each sector',
    ],
    answer: 1,
    why: [
      'CBC needs a per-sector IV there is no room to store, and it is vulnerable to bit-flipping/copying; it is not ideal for disks.',
      'XTS uses a tweak from the sector and block position (two keys) to vary identical plaintext with no expansion — but it does not detect tampering.',
      'ECB leaks patterns because identical blocks repeat, which is exactly what disk encryption must avoid.',
      'CTR provides no authentication, and a predictable counter on disk would be malleable.',
    ],
    justify: 'XTS-AES uses a position-based tweak (two keys) so identical plaintext differs by location with no size change; its limitation is no authentication, so tampering yields undetected garbage.',
    ref: 'L11, XTS-AES',
  },

  // ---------------------------------------------------------------- L12 Full disk encryption (LUKS)
  {
    lec: 12, level: 'easy', topic: 'luks',
    scenario: 'A laptop uses LUKS. The user changes their passphrase on a multi-terabyte encrypted disk, and it completes almost instantly.',
    q: 'Why is it instant?',
    options: [
      'The disk was re-encrypted in the background with a faster key',
      'The data key (master key) never changes; a passphrase only wraps a copy of it in a key slot, so only that small wrapped copy is rewritten',
      'LUKS skips encrypting most of the disk',
      'The old and new passphrases produce the same key',
    ],
    answer: 1,
    why: [
      'No bulk re-encryption happens on a password change; that is the whole point of the design.',
      'A random master key encrypts the data; each passphrase derives a key that wraps a copy of the MK in its slot, so changing it rewrites only that slot.',
      'The disk is fully encrypted with the master key; nothing is skipped.',
      'Different passphrases derive different wrapping keys; the shared secret is the master key underneath.',
    ],
    justify: 'A random master key encrypts the data and each passphrase only wraps a copy of it in a slot; changing the passphrase rewrites one small wrapped copy, not the disk.',
    ref: 'L12, two-level key hierarchy',
  },
  {
    lec: 12, level: 'medium', topic: 'luks',
    scenario: 'The LUKS header is readable to anyone with the disk: it holds salts, iteration counts, the wrapped master key and a digest. A student worries this readability is the weakness.',
    q: 'Is the readable header the problem, and what actually matters?',
    options: [
      'Yes — the header should be encrypted so attackers learn nothing',
      'No — by Kerckhoffs’s principle, security rests on the passphrase; the salt blocks precomputed tables and a slow KDF makes each offline guess expensive',
      'Yes — hiding the method is what keeps the disk safe',
      'No — the header is useless to an attacker, so passphrase strength is irrelevant',
    ],
    answer: 1,
    why: [
      'The computer must read the header to unlock, so the method is necessarily knowable; secrecy comes from the passphrase.',
      'The header enables offline guessing, so the defence is a per-slot salt plus a deliberately slow KDF — and a strong passphrase.',
      'Hiding the method is security by obscurity; Kerckhoffs’s principle says the system should be safe even when the method is known.',
      'The header does enable offline guessing, so passphrase strength is very much relevant.',
    ],
    justify: 'The header must be readable to unlock, so security rests on the passphrase (Kerckhoffs); the salt stops precomputed tables and the slow KDF makes each offline guess costly.',
    ref: 'L12, readable header; KDF',
  },
  {
    lec: 12, level: 'medium', topic: 'luks',
    scenario: 'An admin removes a user by deleting that user’s key-slot entry from the header. Later they learn the user’s old passphrase still unlocks the disk from a backup.',
    q: 'What went wrong, and what is correct?',
    options: [
      'The backup was the problem; delete all backups',
      'Deleting the slot entry leaves the wrapped key material on disk; <code>luksKillSlot</code> overwrites the key material itself',
      'The passphrase must be changed on every slot instead',
      'Nothing — old passphrases always keep working in LUKS',
    ],
    answer: 1,
    why: [
      'Backups are a real hazard, but the live disk itself was still unlockable, which is the direct bug.',
      'Only overwriting the slot’s key material (luksKillSlot) truly revokes it; removing a header entry can leave the encrypted key recoverable.',
      'You revoke one user by killing their slot, not by rotating every other slot’s passphrase.',
      'A properly killed slot stops working; the issue was that the key material was not actually overwritten.',
    ],
    justify: 'Deleting a slot entry can leave the wrapped key material on disk; luksKillSlot overwrites that material, which is what actually revokes the passphrase.',
    ref: 'L12, AF-splitter; luksKillSlot',
  },
];

// L5 (SQLMap) and L10 (SSRF): interpreting tool output and reasoning about defences.
export const EXTRA = [
  // ---------------------------------------------------------------- L5 SQLMap
  {
    lec: 5, level: 'medium', topic: 'sqlmap',
    scenario: 'Before reporting, a teammate wants “more confidence” and proposes re-running the lab scan at <code>--level=5 --risk=3</code> on the shared course portal.',
    q: 'What is wrong with this reasoning?',
    options: [
      'Nothing: the highest settings always give the most reliable result',
      '--level tests more inputs and payload shapes; --risk adds stronger, more intrusive families — neither is a confidence score',
      'It is safe to max out because SQLMap is read-only by design',
      '--level and --risk are the same control, so setting both is redundant',
    ],
    answer: 1,
    why: [
      '“Highest = most confidence” is the first mistake the lecture names; the knobs change what is tested, not how sure you are.',
      '--level (1–5) widens which inputs and payload shapes are tried; --risk (1–3) adds heavier families — confidence comes from explained evidence, not a dial.',
      'SQLMap is not read-only by design: higher-risk payloads can change data, so capability is not safety.',
      'They are different controls: level is breadth of inputs, risk is payload family/danger.',
    ],
    justify: 'Level widens inputs and payload shapes; risk adds stronger families — neither is a confidence score. Confidence comes from evidence you can explain, justified from the request and the signal.',
    ref: 'L5, slide 13; common mistakes',
  },
  {
    lec: 5, level: 'medium', topic: 'sqlmap',
    scenario: 'On Tuesday, <code>sqlmap -r request.txt -p findUser --level=1 --risk=1 --technique=BEU</code> reports findUser injectable. On Thursday the same command with <code>--flush-session</code> reports “not injectable”, and the responses are redirects to the login page. Nothing in the application changed.',
    q: 'What is the most likely explanation?',
    options: [
      'Adding --flush-session cleared the injection SQLMap had found',
      'request.txt is a snapshot: it does not renew authentication, so the saved session expired and the tests hit the login redirect, never reaching the handler',
      'SQLMap needs --risk=3 for pages behind a login',
      'The parameter silently moved from POST to GET',
    ],
    answer: 1,
    why: [
      '--flush-session only clears SQLMap’s saved notes so it starts fresh; it cannot remove a real injection in the app.',
      'The stored cookie in request.txt expired, so every request was redirected to login and the tests never reached the real handler.',
      '--risk only adds stronger payloads; it cannot log you back in, so it would still hit the login page.',
      'The request is still POST; nothing moved, and that would not cause login redirects.',
    ],
    justify: 'request.txt is a saved snapshot whose session expired, so Thursday’s tests were redirected to login and never reached the handler — a “not injectable” result there proves nothing about the code.',
    ref: 'L5, slides 18–19; exam_71 Q1',
  },
  {
    lec: 5, level: 'medium', topic: 'sqlmap',
    scenario: 'A report states: “<code>--current-user</code> returned <code>app_db@localhost</code>, so the logged-in portal user is app_db.”',
    q: 'Is that interpretation correct?',
    options: [
      'Yes — --current-user shows who is logged into the portal',
      'No — it reports the database connection’s identity, not the web application’s logged-in user',
      'Yes — but only if --level is 3 or higher',
      'No — --current-user shows the operating-system user',
    ],
    answer: 1,
    why: [
      'It concerns the database layer, not the portal’s session user.',
      '--current-user is the account the application uses to connect to the database, which is unrelated to who logged into the website.',
      'Level changes which inputs are tested; it does not change what --current-user means.',
      'It is the database account, not the OS user.',
    ],
    justify: '--current-user reports the database connection’s identity, not the web application’s logged-in user — the two are different accounts at different layers.',
    ref: 'L5, metadata; common mistakes',
  },
  {
    lec: 5, level: 'hard', topic: 'sqlmap',
    scenario: 'After repairing the handler (<code>LIKE ?</code> with a bound pattern), a developer re-runs the detection command with <code>--flush-session</code> into a new folder. SQLMap reports “not injectable”; the scan’s responses were login pages. Separately, the original manual pair now returns no rows. The ticket says “Repair verified by tool + manual evidence.”',
    q: 'What is missing?',
    options: [
      'Nothing — a fresh negative scan plus a failed manual proof is complete',
      'The scan never reached the repaired handler (login pages), and no ordinary search (e.g. ali) was checked to show the feature still works',
      'Only a --banner check to confirm the DBMS is unchanged',
      'The manual pair failing already proves it; the scan was unnecessary',
    ],
    answer: 1,
    why: [
      'A scan that only saw login pages did not exercise the fixed code, and a fix that blocks every search would also make the manual pair return nothing.',
      'You must confirm the test reached the repaired handler and that normal searches still return their expected rows — both halves.',
      '--banner only reports the database version; it does not prove the fixed code path ran.',
      'The manual pair failing is necessary but not sufficient: a broken repair that blocks everything passes it too.',
    ],
    justify: 'The scan hit login pages, so it never reached the fix, and a repair that blocks every search would also empty the manual pair; verify the code path was reached and that an ordinary search still works.',
    ref: 'L5, slides 21–24; exam_71 Q5',
  },

  // ---------------------------------------------------------------- L10 SSRF
  {
    lec: 10, level: 'medium', topic: 'ssrf',
    scenario: 'A page fetches a document the user names. Logs show the server itself retrieved an internal-only report after a user supplied a URL pointing at <code>127.0.0.1</code>. A developer says “that’s just localhost, it’s the user’s own machine.”',
    q: 'Whose localhost is it, and why does this matter?',
    options: [
      'The user’s browser — so there is no server-side problem',
      'The server’s own localhost: the application makes the second request, so 127.0.0.1 means the server’s internal services, which the user could never reach directly',
      'The database’s localhost, which is always safe',
      'It is ambiguous and therefore harmless',
    ],
    answer: 1,
    why: [
      'The fetch is made by the server, not the browser, so the address resolves on the server.',
      'In SSRF the server sends the second request, so 127.0.0.1 is the server’s own loopback — reaching internal services the user has no direct route to.',
      'It is the application server’s loopback, and reaching internal services that way is exactly the danger.',
      'It is not ambiguous: ask which program sends the request, then read the address from there.',
    ],
    justify: 'The application makes the second request, so the address is read from the server: 127.0.0.1 is the server’s own loopback, letting the user reach internal services they could never contact directly.',
    ref: 'L10, slides 7, 10; whose localhost',
  },
  {
    lec: 10, level: 'medium', topic: 'ssrf',
    scenario: 'A reviewer argues that the internal report endpoint is fine because “it only trusts internal callers, and we’ll add egress filtering.”',
    q: 'What is the gap?',
    options: [
      '“Internal” is a network location, not a permission; and egress filtering adds a layer but does not repair the reader that chose the destination',
      'Egress filtering fully fixes SSRF, so nothing is missing',
      'The internal endpoint is safe because external users can’t reach it',
      'Only HTTPS between services is missing',
    ],
    answer: 0,
    why: [
      'Trusting “internal” senders is a second weakness, and egress rules are containment, not a fix for the feature that lets input choose the destination.',
      'Egress filtering limits where the server can go; it does not stop the server being told to fetch an allowed-but-sensitive target.',
      'The whole problem is that the server reaches it on the user’s behalf, so “external users can’t reach it” misses the point.',
      'HTTPS protects the transport; it does not decide whether the fetch should happen.',
    ],
    justify: '“Internal” is a location, not an authorisation, and egress filtering only contains; the real repair is the reader — the server must decide the destination, not the user’s input.',
    ref: 'L10, slides 11–12',
  },
  {
    lec: 10, level: 'hard', topic: 'ssrf',
    scenario: 'A developer “cleans” the URL: it must contain the allowed host and start with <code>https://</code>, and the IP is checked once before fetching.',
    q: 'Why can this still fail?',
    options: [
      'It cannot fail; a contains-and-prefix check is sufficient',
      'Substring/prefix checks are bypassable, a check-once IP can change before the fetch (TOCTOU), and an allowed URL can still redirect to an internal target',
      'It fails only because https was required instead of http',
      'The only issue is that the allowed host should be lowercase',
    ],
    answer: 1,
    why: [
      'Small string filters are exactly what the lecture warns against; they do not constrain the real destination.',
      'A “contains” or “starts with” test is evaded with crafted URLs, the resolved IP can change between the check and the fetch, and a permitted URL may 302 to an internal address.',
      'The scheme is not the weakness; the structure of the check is.',
      'Case is a detail; the structural bypasses remain regardless.',
    ],
    justify: 'Substring and prefix checks don’t pin the real destination, a check-once IP is a TOCTOU gap, and an allowed URL can redirect inward — so accept a name from a catalog and let the server own the URL and refuse redirects.',
    ref: 'L10, slides 12, 18',
  },
  {
    lec: 10, level: 'medium', topic: 'ssrf',
    scenario: 'After repair, the server accepts only a document name, builds the URL itself, and the transport refuses redirects. A tester sends an allowed name whose catalogued URL returns <code>302 Found</code> to an internal report; the app answers <code>502</code>.',
    q: 'What does this show about verifying SSRF repairs?',
    options: [
      'The 502 is a bug; redirects should be followed to be user-friendly',
      'Two separate checks matter — the input (a name, not a URL) and the response (refuse redirects): the 502 proves the redirect was not followed',
      'The repair failed because the internal report was reached',
      'Only the input check matters; the response is irrelevant',
    ],
    answer: 1,
    why: [
      'Following the redirect is exactly the SSRF path; refusing it (502) is the transport doing its job.',
      'Checking the input chooses the destination safely, and checking the response (no redirect, 200 only, limits) stops an allowed URL from leading inward.',
      'The internal report was not reached — the redirect was refused, which is why the app returned 502.',
      'The response check is essential: an allowed URL can still redirect, so the transport must refuse it.',
    ],
    justify: 'A safe repair checks both the input (a catalogued name, not a URL) and the response (refuse redirects, 200 only); the 502 shows the redirect toward the internal report was correctly not followed.',
    ref: 'L10, slides 15–18',
  },
];

export const hasQuiz = (lec) => [...BANK, ...EXTRA].some((q) => q.lec === lec);
export const quizCount = (lec) => [...BANK, ...EXTRA].filter((q) => q.lec === lec).length;

// ---------------------------------------------------------------- UI
const LEVEL_LABEL = { easy: 'Easy', medium: 'Medium', hard: 'Advanced' };

function all() { return [...BANK, ...EXTRA].sort((a, b) => a.lec - b.lec); }

export function renderQuiz(main, lecFilter) {
  const bank = all();
  const lecs = [...new Set(bank.map((q) => q.lec))];
  let pool = lecFilter && lecs.includes(lecFilter) ? bank.filter((q) => q.lec === lecFilter) : bank;
  let i = 0;
  let answered = 0;
  let correct = 0;
  const seen = new Set();

  main.innerHTML = `
  <div class="wrap quiz">
    <nav class="sheet-nav" aria-label="Navigation"><a href="#/">Back to the map</a></nav>
    <h1>Practice questions</h1>
    <p class="lead">The course’s own style: a scenario, one best answer, and a one-line reason. After you answer, it shows the model justification and why each other option is wrong — the bonus-mark part. No timer. Lecture 4 is revised on its own page.</p>
    <div class="quiz-bar">
      <label>Lecture
        <select class="input" data-lec>
          <option value="0">All lectures (${bank.length})</option>
          ${lecs.map((n) => { const t = byId(bank.find((q) => q.lec === n).topic); return `<option value="${n}" ${n === lecFilter ? 'selected' : ''}>L${n} ${esc(t.short)} (${bank.filter((q) => q.lec === n).length})</option>`; }).join('')}
        </select>
      </label>
      <span class="quiz-score" data-score aria-live="polite"></span>
    </div>
    <div class="quiz-card" data-card></div>
    <div class="quiz-ctrl">
      <button class="btn" type="button" data-prev>Back</button>
      <span class="quiz-count" data-count></span>
      <button class="btn btn--primary" type="button" data-next>Next</button>
    </div>
  </div>`;

  const card = $('[data-card]', main);
  const scoreEl = $('[data-score]', main);
  const countEl = $('[data-count]', main);

  const render = () => {
    const q = pool[i];
    const t = byId(q.topic);
    const picked = seen.has(q) ? q._picked : undefined;
    const done = picked !== undefined;
    card.innerHTML = `
      <div class="quiz-meta"><a class="quiz-lec z-${t.zone}" href="#/sheet/${q.topic}">L${q.lec} ${esc(t.short)}</a><span class="quiz-level quiz-level--${q.level}">${LEVEL_LABEL[q.level]}</span></div>
      ${q.scenario ? `<p class="quiz-scenario">${q.scenario}</p>` : ''}
      <p class="quiz-q">${q.q}</p>
      <ol class="quiz-opts" type="A">
        ${q.options.map((o, k) => {
          const isAns = k === q.answer;
          const cls = ['quiz-opt'];
          if (done) { if (isAns) cls.push('is-correct'); else if (k === picked) cls.push('is-wrong'); }
          return `<li><button type="button" class="${cls.join(' ')}" data-opt="${k}" ${done ? 'disabled' : ''}>
            <span class="quiz-letter">${String.fromCharCode(65 + k)}</span><span class="quiz-otext">${o}</span>
            ${done ? `<span class="quiz-mark">${isAns ? '✓' : k === picked ? '✗' : ''}</span>` : ''}
          </button>
          ${done ? `<p class="quiz-why ${isAns ? 'is-correct' : ''}">${isAns ? 'Correct. ' : ''}${q.why[k]}</p>` : ''}</li>`;
        }).join('')}
      </ol>
      ${done ? `<div class="quiz-reveal">
        <p class="quiz-model"><strong>Model answer (${String.fromCharCode(65 + q.answer)}):</strong> ${q.justify}</p>
        <p class="quiz-ref">${esc(q.ref)} · <a href="#/sheet/${q.topic}">open the lecture</a></p>
      </div>` : ''}`;
    countEl.textContent = `Question ${i + 1} of ${pool.length}`;
    $('[data-prev]', main).disabled = i === 0;
    $('[data-next]', main).textContent = i === pool.length - 1 ? 'Start again' : 'Next';
    scoreEl.textContent = answered ? `Correct: ${correct} of ${answered}` : '';
  };

  card.addEventListener('click', (e) => {
    const b = e.target.closest('[data-opt]');
    if (!b) return;
    const q = pool[i];
    if (seen.has(q)) return;
    const pick = Number(b.dataset.opt);
    q._picked = pick;
    seen.add(q);
    answered += 1;
    if (pick === q.answer) correct += 1;
    render();
  });

  $('[data-prev]', main).addEventListener('click', () => { if (i > 0) { i -= 1; render(); } });
  $('[data-next]', main).addEventListener('click', () => { i = (i + 1) % pool.length; render(); });
  $('[data-lec]', main).addEventListener('change', (e) => {
    const n = Number(e.target.value);
    pool = n ? bank.filter((q) => q.lec === n) : bank;
    i = 0; render();
  });

  render();
}
