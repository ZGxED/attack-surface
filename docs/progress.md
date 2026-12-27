# Progress

Last updated: 2026-12-27

## Now
**v2 is live** (all 12 sheets). XSS has Stored / Reflected / DOM diagrams; SQLi has Login bypass / UNION / Boolean scenarios. Content checked against the professor's notes. A practice question bank is live for all lectures except L4 (38 questions). From the roadmap: Connections page + per-sheet block, an Inspector (request / response / server log tabs) on the L6–L8 diagrams, and a self-rating (“How sure are you?”) feeding the map and the review page. Not done: exam simulation (blocked), full attack labs, spaced repetition.

## Phases
- [x] Phase 0: first version (blueprint map + full SQLi sheet), published
- [x] Phase 1: base v2 built locally (zone map, crypto corner, simple-first sheet, characters). Waiting for approval to publish.
- [x] Phase 2: SQLi, XSS, Access control, Authentication
- [x] Phase 3: Misconfiguration, SSRF, Password storage and HTTPS
- [x] Phase 4: Recon, SQLMap, Foundations
- [x] Phase 5: Crypto corner: Modes of operation, LUKS
- [ ] Phase 6: polish and final checks

## Sheets
| Sheet | Lecture | Follow the request | Guided lab | For the exam | Deep dive | Published |
|---|---|---|---|---|---|---|
| Foundations | 1 | done (one request, the six terms, controls) | done (CIA impact + same bug, different risk) | done | done | no |
| Recon | 2 | done (search, crawl, fuzz, verify) | done (pretend ffuf, soft-404 filter) | done | done | no |
| XSS | 3 | done (stored XSS: normal/attack/fix) | done (pretend browser, encode toggle) | done (classify, trace + 4-context lab, fix, layers) | done | no |
| SQL injection | 4 | done (normal/attack/fix) | done (3 guided steps) | done (moved into fold) | done | v1 only |
| SQLMap | 5 | done (baseline, BEU detection, fresh retest) | done (command builder, stale session, expired login) | done | done | no |
| Access control | 6 | done (IDOR: normal/attack/fix) | done (mini Repeater: id + Admin cookie) | done | done | no |
| Authentication | 7 | done (reset broken logic) | done (2FA skip + server guard) | done | done | no |
| Misconfiguration | 8 | done (error message + backup file) | done (server config toggles) | done | done | no |
| Passwords and HTTPS | 9 | done (HTTP login + stolen DB) | done (offline guessing, 4 storage methods) | done | done | no |
| SSRF | 10 | done (internal report + redirect) | done (3 reader versions + server logs) | done | done | no |
| Modes of operation | 11 | done (CTR bit flip + Encrypt-then-MAC) | done (real AES picture: ECB/CBC/CTR) + bit flipper | done | done | no |
| Disk encryption (LUKS) | 12 | done (unlock, stolen laptop, Argon2id) | done (real PBKDF2 key slots: add/change/kill) | done | done | no |

## Changelog

- **2026-12-27, LUKS sheet.** New open section "See the hard ideas" below the lab (`js/topics/luks-ideas.js`, via `after` in `buildSheet`): one key vs two, guessing race (PBKDF2 / battery / Argon2id), anti-forensic splitter, hidden volume, Tang and Clevis. Rules in `js/lib/luksmath.js`, tested. The Deep dive now has the four "Check yourself" questions from the lecture notes and two more common mistakes (old header backup, tokens).

- **2026-12-27, all modes compared.** Two open sections at the top of the Modes sheet (`js/topics/modes-compare.js`, via the new optional `before` in `buildSheet`). (1) Block cipher vs stream cipher: same message through both, a short message, a flipped bit. (2) All modes: animated wiring for ECB, CBC, CBC-CTS, XTS, CFB, OFB, CTR and GCM, grouped as "message goes through AES" / "AES only makes a keystream"; five tests run on every mode; one table. Results are computed by `js/lib/aesmodes.js` and checked against OpenSSL (`npm test`). CFB and OFB are only named in the lecture; GCM is extra and labelled so. Slide 25 says CTS takes the *leftmost* b − s bits of C(N−1); the drawing follows the figure on slide 23 (zeros, then XOR), where the *end* of that block is reused.

- **2026-12-17, review fixes.** Corrected four answers to match the lecture notes: L10 SSRF (repair = no redirect following + server-side catalog, checking input and response), L7 ("password guessing", not "brute force"), L11 (ECB only for one-block data such as a key), Ch17 alert question (distractors now from Ch17 only). Added 9 TLS questions for checklist items 4, 16, 24, 29, 30, 32, 34, 36, 40, so all 43 items now have a question (TLS 45, total 140). Fixed stacked change handlers on the plan page.

- **2026-12-17, usability pass + Week 12 Exam labelling.** Renamed the home/plan exam card to "Week 12 Exam" (covers Chapter 17 TLS, 20 marks, MCQ), all its labels centralized in js/exam.js for easy removal after the exam; added a "the final exam covers everything" line. Counter now reads "N of 13 topics"; the review says "12 lectures + Chapter 17" and gains a Chapter 17 section. Added a "Ch 17 · TLS" chip on the map's B1/HTTPS boundary. Split the TLS "For the exam" into nine Part-tabs so each plan "Study this part →" opens its own anchor. First-visit onboarding card (dismissible, "How to use" re-opens it) and a "Continue where you left off" button. Pre-rendered the SQLi lab query (and the LUKS slot table) on load so no box is empty before the user types. Kept the professor's "every question comes from the checklist" wording (prof's call over the softer phrasing).

- **2026-12-17, comprehensive question bank.** Every lecture now has a bank deep enough to test the whole lecture after studying it: L1–L12 at 7–8 questions each (was 3–4), plus 36 for TLS — 131 in total. Lecture 4 (SQL injection) now has its own 7-question bank, grounded in the lecture notes (login bypass as the first returned row, the true/false pair vs a quote error, ORDER BY column counting, parameterized repair fixing construction not authorization, parameterizing LIKE, UNION requirements). Every question validated: options/why lengths match, answers in range.

- **2026-12-17, TLS final added.** Scope change: Ch17 TLS is now IN scope (it is the final — a 5-mark report + a 15-mark closed-book MCQ, per Assignment.pdf). New sheet `#/sheet/tls` (topic `tls`, shown as "Chapter 17"): handshake + record-protocol diagrams, an interactive TLS 1.2 vs 1.3 table, the 9 report parts as exam tabs, deep-dive confusions/attacks. 36 TLS MCQs (5 options A–E, the assignment format) in the quiz, every item on the assignment checklist. A "Final exam" banner on the home page. Report itself is the student's own work — not written here.

- **2026-12-17, question bank.** `#/quiz`: 38 exam-style questions (scenario, one best answer A–D, one-line model justification, and why each other option is wrong), for every lecture except L4. Lecture filter + per-question reveal + a correct/answered tally; deep link `#/quiz/<lec>`. Each sheet links to its own lecture's questions. L5 and L10 wrote without a safety block this time; L4 stays out by design.

- **2026-12-17, roadmap (light).** `#/connections`: 12 cross-lecture ideas as a grid (ideas × lectures) with details, also folded on every sheet. Journey steps accept `inspect: [{tab, code}]`; used on access, auth and misconfig. Self-rating per sheet (`attack-surface:confidence`), shown on map chips and as "Revise these first" on the review page.

- **2026-12-17, notes pass.** XSS: type selector with Stored, Reflected and DOM diagrams (each normal / attack / fix). SQLi: scenario selector with Login bypass, UNION (ORDER BY count, marker positions) and Boolean (true/false pair, the "term that matches nothing" trap). The lab database now matches the lecture-4 fixture (logins ids 7–12, no admin, separate staff table); a team_1 wildcard regression case was added. Review page: facts added from the student notes (L3, L5, L6, L7, L11, L12, L9), and tables scroll on phones. Beyond the Lecture added to foundations, recon, xss, sqlmap and modes.
- **2026-12-16:** v1 published: blueprint map, SQLi sheet with a real in-browser database, labs checked against the lecture.
- **2026-12-16:** Feedback: too hard for low-level students. Agreed on v2: colourful zones, simple-first sheets, crypto corner, characters. Planning docs added.
- **2026-12-17:** Base v2 built locally: colourful dark theme, Fredoka + Atkinson Hyperlegible fonts, 4 zones with characters, "Follow one request", crypto corner with an ECB/CBC pixel teaser, new sheet layout. SQLi re-tested: every lab result still matches the lecture.
- **2026-12-17:** "Follow one request" rebuilt: it used to auto-play too fast with nothing moving. Now you step through it with Back / Next (or the arrow keys). An envelope travels across the map: cyan for the request, green for the response, red for the attacker. Each step shows what actually travels (cookie, SQL, HTML), the check made there, and "if this check is missing" with a link to the topic, whose chip lights up on the map. The last step is the attacker's turn. On phones the explanation appears right under the active zone.
- **2026-12-17:** Every sheet now has a "Follow the request" diagram, right after the comic (`js/lib/journey.js`). It draws the parts involved (for SQLi: browser, web app, database), and an envelope travels hop by hop. At each hop a popup shows exactly what is inside (form fields, HTTP request, the SQL with the user's input marked, matching rows, the response). Three tabs: Normal, The attack, With the fix. Built for SQLi (`js/topics/sqli-journey.js`); every new topic gets one.
- **2026-12-17:** The comic now has three stories, with **Normal** first (Ali logs in correctly), then The attack, then With the fix. Every topic opens with the normal flow.
- **2026-12-17:** The comic ("In 30 seconds") and "Follow the request" were telling the same story twice, so they are merged into one section. The diagram now carries the comic's speech bubbles (characters talk in plain words at each hop) above the real data, the attacker stands in the browser box for the attack and fix tabs, and "How to stop it" sits underneath. `comic.js` and its styles were removed.
- **2026-12-17:** Built XSS, Access control, Authentication, Misconfiguration, SSRF, Passwords and HTTPS. Each has the request diagram (normal/attack/fix), a guided lab, the 4-step exam fold from the slides and a deep dive. All clicked through automatically, with no errors.
- **2026-12-17:** Remaining sheets built in the same format: Foundations (L1), Recon (L2), SQLMap (L5), Modes of operation (L11, real AES in the browser: the ECB picture leak and a CTR bit flipper), LUKS (L12, real PBKDF2 + AES key slots). All 12 topics are open. Each was clicked through automatically, and every sheet was checked at 360px wide (one XSS overflow fixed). The "For the exam" stepper now fits 5–6 tabs.
- **2026-12-17:** v2 published to GitHub Pages (commit 59cae06).
- **2026-12-17:** Added a "Night before the exam" review (`#/review`, `js/review.js`): all 12 lectures in one place, OWASP mappings (only the ones the slides state), SQLMap letters, modes table, LUKS1 vs LUKS2, easily confused pairs. It prints to about 4 A4 pages. Linked from the home page.
- **2026-12-17:** Every Deep dive now has the same three parts: Common Mistakes (marked as student mistakes, not slide errors), Discussion Questions (tap to reveal, no scores; answers not given in the slides are labelled "Suggested answer, from the slides"), and Beyond the Lecture (mappings and extra detail, with slide numbers).
