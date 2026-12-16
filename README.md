# Attack Surface

An interactive blueprint of a web system for revising **CCY3101 Software Security** (AAST, Fall 2026).
Click any part of the drawing to open a detail sheet: a plain-language picture for beginners, then the
lecture's Observe → Explain → Repair → Verify loop with labs that run entirely in your browser.

A student-made revision aid based on the lectures by Dr. Hassan Yakout. Not official course material:
if anything here disagrees with the slides, the slides win.

Plain HTML, CSS and JavaScript with no build step. The SQL labs use [sql.js](https://github.com/sql-js/sql.js)
(SQLite compiled to WebAssembly, MIT licence), vendored in `vendor/`.

To run locally: `python3 -m http.server` in this folder, then open http://localhost:8000.
