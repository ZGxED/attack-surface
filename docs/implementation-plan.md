# Attack Surface: implementation plan

## Goal
A free, always-online interactive page that helps the **whole CCY3101 class** revise Software Security.
Classmates range from zero level to expert, so every topic must be **simple first, deep on demand**.

Live site: https://zgxed.github.io/attack-surface/ (GitHub Pages, free, public repo `ZGxED/attack-surface`)

## Principles
1. **Simple first.** The first thing on every sheet is a 30-second comic strip that anyone can follow.
2. **Depth is opt-in.** The lecture's Observe → Explain → Repair → Verify and the deep dive are folded away until opened.
3. **Colour means something.** Each zone has its own colour. Red always means attack, green always means safe or fixed.
4. **Only the PDFs.** Content comes from lectures 1–12. Ch17 (TLS) is out of scope (report assignment only).
5. **No cost, no backend.** Plain HTML/CSS/JS, no build step, everything runs in the browser.

## Information architecture

### Home page
1. Header: site name, one-line purpose, the user's progress.
2. **Start here** banner → Foundations (Lecture 1: assets, CIA, risk, trust boundaries).
3. **The map**, as four coloured zones from left to right (stacked top to bottom on phones):

| Zone | Colour | Topics (chips) |
|---|---|---|
| Attacker | red | Recon: search, crawl, fuzz (L2), SQLMap (L5) |
| Client side | cyan | Cross-site scripting (L3) |
| Server side | violet | Misconfiguration (L8), Access control (L6), Authentication (L7), SSRF (L10) |
| Internal side (DBMS) | amber | SQL injection (L4), Password storage and HTTPS (L9) |

   HTTPS is the arrow between client and server. Trust boundaries B1 and B2 are dashed lines between the zones.
4. "Follow one request" button: lights up each zone in turn with a caption (Lecture 1, slide 23).
5. **Crypto corner**, a separate pink section below the map: Modes of operation (L11), Disk encryption with LUKS (L12).

### Sheet layout (every topic)
1. Header in the zone's colour: title, lecture number, zone.
2. **Follow the request** (replaces the old comic): the parts involved are drawn (browser, web app, database, internal service…) and an envelope travels hop by hop. At each hop, the character there speaks one plain-words line (the beginner layer), and the popup below shows the real data: form fields, HTTP request, SQL, rows, response. Tabs: **Normal** → **The attack** → **With the fix**, ending with a green "How to stop it" box.
3. **Try it:** one guided lab with numbered steps ("Step 1: click this. What happened?").
4. **For the exam** (folded): the lecture's Observe → Explain → Repair → Verify, full labs, code fixes.
5. **Deep dive** (folded): common mistakes, edge cases, lecture questions.
6. Memory line (the lecture's own one-line summary) and "Mark as studied".

## Design system v2
- Background: deep navy `#161A2E`, surfaces `#1F2440` / `#282E52`, text `#EEF0FF`, dim text `#A8AED6`.
- Zones: attacker `#FF5D6C`, client `#2DD4E8`, server `#A78BFA`, internal `#FBBF24`, crypto `#F472B6`.
- Meaning: attack/unsafe `#FF5D6C`, safe/fixed `#4ADE80`.
- Type: **Fredoka** (rounded, friendly) for headings, chips and characters. **Atkinson Hyperlegible** (designed for readability) for body text. **JetBrains Mono** for code only.
- Characters: flat SVG faces in their zone colour, with speech bubbles.

## Phases
The exam is within a week of 2026-12-16, so each phase ends with something usable.

| Phase | What | Status |
|---|---|---|
| 0 | First version: blueprint map + SQLi sheet, published | done (superseded) |
| 1 | **Base v2**: colours, zone map, crypto corner, new sheet layout, SQLi moved into it | in progress, needs the user's approval |
| 2 | Core web sheets: SQLi (finish comic + guided lab), XSS, Access control, Authentication | after approval |
| 3 | Server sheets: Misconfiguration, SSRF, Password storage and HTTPS | |
| 4 | Attacker sheets: Recon, SQLMap; Foundations | |
| 5 | Crypto corner: Modes of operation (picture encryption, bit flip), LUKS (safe with many keys) | |
| 6 | Polish: phone check, accessibility pass, share link preview image | |

## Per-sheet checklist
- [ ] Comic strip (3–4 panels) and the one-sentence fix
- [ ] Guided lab, beginner-proof, with fictional data only
- [ ] For the exam: Observe, Explain, Repair, Verify, faithful to the slides
- [ ] Deep dive: reasoning mistakes and lecture questions
- [ ] Memory line copied from the lecture
- [ ] Tested on desktop and a 390px phone, no console errors
- [ ] Published, `progress.md` updated

## Testing
- Local preview: `python3 -m http.server` in the site folder.
- Headless Chrome screenshots at 1440px and 390px.
- Scripted click-through of every lab (expected results compared with the lecture).

## Deploy
`git push` to `main` → GitHub Pages rebuilds in about a minute.
