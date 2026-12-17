# Notes

## Decisions log
| Date | Decision | Why |
|---|---|---|
| 2026-12-16 | English, interactive, one site for the whole class | Classmates are on different levels |
| 2026-12-16 | Only content from the PDFs, Ch17 (TLS) excluded | Ch17 is only a report assignment |
| 2026-12-16 | Free hosting on GitHub Pages, public repo | No cost, always online, no accounts needed |
| 2026-12-16 | Footer credits the course and the lecturer; "the slides win" | It is a student aid, not official material |
| 2026-12-16 | v1 blueprint style judged **too hard** for low-level students | Too much small text, details shown first |
| 2026-12-16 | v2: colourful dark theme, zones client / server / internal | Clearer organisation, more inviting |
| 2026-12-16 | v2: simple first (comic, then guided lab), lecture detail folded | Beginners shouldn't hit the hard parts first |
| 2026-12-16 | v2: crypto lectures 11–12 in a separate "crypto corner" | They aren't web attacks |
| 2026-12-16 | v2: cartoon characters with speech bubbles | Easiest way to follow an attack |
| 2026-12-16 | Build the base first and get approval before going deep | The user's request |

## Technical notes
- SQL labs use a real SQLite (sql.js, WebAssembly) in the page. MySQL syntax is translated: `#` comments are stripped before running, and SQLite error text is reworded to match MySQL messages.
- Progress ("studied") is saved in `localStorage`, per browser. There is no backend.
- Sheets are ES modules in `js/topics/`, loaded on demand when opened.

## Lecture notes (content source)
Every lecture follows **Observe → Explain → Repair → Verify**. The running example is a PHP/MySQLi course portal (`logins` table, `findUser` search, users ali, khalid, sara). The hosted labs are PortSwigger (users wiener and carlos).

**L1 What is web security.** Asset, vulnerability, threat, attack, control, risk. Risk = likelihood × impact. CIA, plus authenticity, accountability, privacy and safety. Attack surface. Trust boundaries: B1 public input, B2 privileged data, B3 third party. "Treat browser-controlled data as untrusted." Defense in depth. One request walk-through in 5 steps.

**L2 Discovery.** Search → Crawl → Fuzz → Verify. Passive vs active (active needs authorization). Dorks: `site:`, `inurl:`, `intitle:`, `filetype:`, quotes, minus. A crawler follows links and doesn't guess names. ffuf: baseline miss, one FUZZ position, filter by size/words, not just status. Paths, parameter names, vhosts. Four bounds (target, list, rate, depth) and a stop rule. *Memory line:* Search what is indexed. Crawl what is linked. Fuzz what is missing. Verify what is real.

**L3 XSS.** Stored (persisted), reflected (request → matching response), DOM (browser-side source → sink). Source → sink → context → execution. Four contexts: HTML body, attribute, JS string, URL. Fixes: `textContent`, context encoding, sanitize (DOMPurify) only for rich HTML. CSP and Trusted Types are defense in depth. HttpOnly limits impact but doesn't fix XSS. *Memory line:* Classify the flow. Read the context. Fix the sink. Retest the path.

**L4 SQL injection.** Baseline, probe with `'`, confirm with a `AND 1=1` / `AND 1=2` pair. Bypass: `admin' OR 1=1 #` (the first row is not necessarily admin). UNION: same column count (ORDER BY 3 / 4), rendered positions. Channels: UNION, error-based, boolean blind. Fix: prepared statements, allow-list structure, least privilege, quiet errors, WAF only as backstop. *Memory line:* Observe the query. Explain the grammar change. Repair the boundary. Verify the same path.

**L5 SQLMap.** `-r request.txt -p findUser --level=1 --risk=1 --threads=1 --technique=BEU`. Techniques BEUSTQ. Level = breadth (cookies at 2, UA/Referer at 3). Risk 2 adds heavy time-based tests, risk 3 adds OR-based tests (dangerous in UPDATE). `--current-db`, `--current-user`, `--banner`. `--flush-session` for a fresh retest. App session ≠ SQLMap's saved state. *Memory line:* Capture. Test. Explain. Repair. Verify.

**L6 Broken access control.** Authentication, session management, authorization. Horizontal (Ali → Sara's grades, `id=wiener → carlos`) vs vertical (`Admin=false → true` cookie). IDOR: a reference is not permission, and UUIDs don't fix it. A prepared statement doesn't decide who may read rows. Fix: identity from the server session, ownership check, `hasPermission`, every route. Verify with allow and deny cases (matrix).

**L7 Authentication failures.** Guessing, spraying, stuffing, recovery bypass, MFA bypass, enumeration. Reset lab: blank the token, set `username=carlos`. 2FA bypass: go straight to `/my-account`. Fix: derive the account from the token record, hash the token, expiry, single use in an atomic transaction, `auth_epoch`, `auth_stage === 'mfa_verified'`. Throttling without permanent lockout. Session rotation, expiry, cookie flags.

**L8 Security misconfiguration.** Verbose errors (`productId=example` → stack trace). Backup file `/backup/ProductTemplate.java.bak` found via robots.txt. Listing vs direct file retrieval (`Options -Indexes` stops listing only). Generic 500 with a reference ID, details in protected logs. `display_errors=Off`. Headers: CSP `frame-ancestors 'none'`, `nosniff`. Remove defaults, debug pages, `phpinfo`. Hiding errors doesn't fix SQLi.

**L9 Password storage and HTTPS.** Encoding vs encryption vs hashing vs password hashing. Offline guessing ignores rate limits. Salt makes hashes unique, cost slows each guess, and neither saves a weak password. Argon2id m=19456 t=2 p=1. `password_hash`, `password_verify`, `password_needs_rehash` (verify first). Migration paths. TLS termination: plaintext after the proxy. An HTTP login form is already exposed, and a later redirect can't undo it. Secure cookie, HSTS (the first visit is unprotected).

**L10 SSRF.** Input chooses where the server sends its own request. "Whose localhost?" Naive filters fail (contains, starts-with, redirect, DNS change, block-all-private). Fix: accept a document name and look up the URL in a server-side catalog. No redirects, status 200 only, size and time limits, no forwarded cookies. CWE-918, now under A01:2025.

**L11 Block cipher modes.** ECB leaks patterns (the image demo). CBC chains with an IV (random, unique, not secret). CBC-CTS avoids padding. CTR: parallel, random access, but malleable ("Pay $100" → "$900") and a reused nonce leaks P⊕P, so use encrypt-then-MAC. XTS-AES for disks: tweak = sector + block, no expansion, no integrity.

**L12 FDE and LUKS.** Why full-disk encryption (swap, temp files). Two-level key hierarchy: one master key wrapped in each key slot, so changing a password is cheap. KDFs: PBKDF2 (CPU only) vs Argon2id (memory-hard, LUKS2 default). LUKS1 vs LUKS2. Master key recovery in 12 steps. AF-splitter (4000 stripes). Hidden volumes (VeraCrypt). NBDE with Tang/Clevis (McCallum-Relyea, the sss pin). `cryptsetup` commands, best practices.
