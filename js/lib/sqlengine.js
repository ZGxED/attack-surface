// A real SQLite database running in the page (sql.js), seeded like the lecture's fixture
// (logins ids 7-12, a separate staff table; practice passwords added for the login lab), plus a tiny MySQL-flavoured
// tokenizer that marks which characters of a query came from the user and what
// the parser turned them into: string data, SQL code, or comment.
import { esc } from './util.js';

let dbPromise = null;

const FIXTURE = `
CREATE TABLE logins (id INTEGER PRIMARY KEY, username TEXT, password TEXT, display_name TEXT);
INSERT INTO logins VALUES
  (7,  'ali',    'ali-2026',     'Ali Hassan'),
  (8,  'sara',   'sara.secret',  'Sara Ahmed'),
  (9,  'khalid', 'khalid#pass',  'Khalid Omar'),
  (10, 'o''neil','green-door',   'Nora O''Neil'),
  (11, 'team_1', 'team-one-pw',  'Team One'),
  (12, 'teamX1', 'team-x-pw',    'Team Example');
CREATE TABLE staff (id INTEGER PRIMARY KEY, username TEXT, display_name TEXT);
INSERT INTO staff VALUES (101, 'mona', 'Mona Adel'), (102, 'tarek', 'Tarek Samir');
CREATE TABLE grades (student_id INTEGER, course_code TEXT, grade TEXT);
INSERT INTO grades VALUES (7,'CCY3101','B+'),(8,'CCY3101','A'),(9,'CCY3101','C');
`;

export function getDB() {
  if (!dbPromise) {
    dbPromise = (async () => {
      if (!window.initSqlJs) {
        await new Promise((resolve, reject) => {
          const s = document.createElement('script');
          s.src = 'vendor/sql-wasm.js';
          s.onload = resolve; s.onerror = () => reject(new Error('sql.js failed to load'));
          document.head.appendChild(s);
        });
      }
      const SQL = await window.initSqlJs({ locateFile: (f) => `vendor/${f}` });
      const db = new SQL.Database();
      db.run(FIXTURE);
      return db;
    })();
  }
  return dbPromise;
}

/**
 * Classify every character of a MySQL-style query.
 * Returns an array of kinds: 'str' | 'code' | 'cmt' | 'quote'
 * Handles '...' strings with '' and \' escapes, # comments and "-- " comments.
 */
export function classify(sql) {
  const kinds = new Array(sql.length);
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    if (ch === "'") {
      kinds[i++] = 'quote';
      while (i < sql.length) {
        if (sql[i] === '\\' && i + 1 < sql.length) { kinds[i] = kinds[i + 1] = 'str'; i += 2; continue; }
        if (sql[i] === "'" && sql[i + 1] === "'") { kinds[i] = kinds[i + 1] = 'str'; i += 2; continue; }
        if (sql[i] === "'") { kinds[i++] = 'quote'; break; }
        kinds[i++] = 'str';
      }
      continue;
    }
    // MySQL: '#' comments to end of line; '--' needs whitespace (or end) after it.
    if (ch === '#' || (ch === '-' && sql[i + 1] === '-' && (i + 2 >= sql.length || /\s/.test(sql[i + 2])))) {
      while (i < sql.length && sql[i] !== '\n') kinds[i++] = 'cmt';
      continue;
    }
    kinds[i++] = 'code';
  }
  return kinds;
}

/** Translate MySQL comment syntax so SQLite runs the same meaning. */
export function toSQLite(sql) {
  const k = classify(sql);
  let out = '';
  for (let i = 0; i < sql.length; i++) {
    if (k[i] === 'cmt') { // drop comment text entirely
      continue;
    }
    out += sql[i];
  }
  return out;
}

/**
 * Render a query as HTML, marking the user's characters.
 * userRanges: [[start, end), ...] positions in `sql` that came from the user.
 * Returns { html, userBecameCode, commentedOut }
 */
export function renderQuery(sql, userRanges) {
  const kinds = classify(sql);
  const isUser = (i) => userRanges.some(([a, b]) => i >= a && i < b);
  let html = '';
  let cur = null;
  let buf = '';
  let userBecameCode = false;
  let commentedOut = false;
  const flush = () => { if (buf) html += cur ? `<span class="${cur}">${esc(buf)}</span>` : esc(buf); buf = ''; };
  for (let i = 0; i < sql.length; i++) {
    const k = kinds[i];
    const u = isUser(i);
    let cls = null;
    if (k === 'cmt') { cls = 'comment'; if (!u) commentedOut = true; }
    else if (u && (k === 'code' || k === 'quote')) { cls = 'u-code'; if (sql[i].trim()) userBecameCode = true; }
    else if (u) cls = 'u-data';
    if (cls !== cur) { flush(); cur = cls; }
    buf += sql[i];
  }
  flush();
  return { html, userBecameCode, commentedOut };
}

/** Run SQL (MySQL flavour) against the fixture. Returns { columns, rows } or { error }. */
export async function run(sql) {
  const db = await getDB();
  try {
    const res = db.exec(toSQLite(sql));
    if (!res.length) return { columns: [], rows: [] };
    return { columns: res[0].columns, rows: res[0].values };
  } catch (e) {
    return { error: mysqlMessage(e.message) };
  }
}

// The lab pretends to be MySQL/MariaDB like the lecture, so translate SQLite's wording.
function mysqlMessage(msg) {
  let m = msg.match(/(\d+)\w* ORDER BY term out of range/i);
  if (m) {
    const n = msg.match(/between 1 and (\d+)/);
    return `Unknown column '${n ? Number(n[1]) + 1 : '?'}' in 'order clause'`;
  }
  if (/same number of result columns/i.test(msg)) return 'The used SELECT statements have a different number of columns';
  if (/no such column: (\w+)/i.test(msg)) return `Unknown column '${msg.match(/no such column: (\w+)/i)[1]}' in 'field list'`;
  if (/no such table: (\w+)/i.test(msg)) return `Table 'course_portal.${msg.match(/no such table: (\w+)/i)[1]}' doesn't exist`;
  if (/unrecognized token|syntax error|incomplete input/i.test(msg))
    return 'You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version';
  return msg;
}

/** Run a parameterized statement: the SQL text never contains the values. */
export async function runPrepared(sql, params) {
  const db = await getDB();
  let stmt;
  try {
    stmt = db.prepare(sql);
    stmt.bind(params);
    const rows = [];
    let columns = [];
    while (stmt.step()) { columns = stmt.getColumnNames(); rows.push(stmt.get()); }
    return { columns, rows };
  } catch (e) {
    return { error: e.message };
  } finally {
    stmt?.free();
  }
}
