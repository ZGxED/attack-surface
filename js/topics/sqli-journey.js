// SQL injection, drawn: the same login travels browser → web app → database three ways.
import { esc } from '../lib/util.js';

const d = (t) => `<span class="u-data">${esc(t)}</span>`;   // the user's text, staying data
const c = (t) => `<span class="u-code">${esc(t)}</span>`;   // the user's text, turned into SQL code
const m = (t) => `<span class="comment">${esc(t)}</span>`;  // commented out, ignored
const ph = (t) => `<span class="ph">${esc(t)}</span>`;      // placeholder

const ROWS_ALL = ` id | username\n----+---------\n  1 | ali\n  2 | khalid\n  3 | sara\n  4 | admin\n  5 | o'neil\n  6 | mona`;
const TRICK_FORM = `username: ${d("admin' OR 1=1 #")}\npassword: ${d('x')}`;
const TRICK_HTTP = `POST /login\n\nusername=${d("admin' OR 1=1 #")}&amp;password=${d('x')}`;

export const journey = {
  nodes: [
    { id: 'client', kind: 'student', name: 'Browser', sub: 'the login page', zone: 'client' },
    { id: 'server', kind: 'server', name: 'Web app', sub: 'the login handler', zone: 'server' },
    { id: 'db', kind: 'database', name: 'Database', sub: 'table: logins', zone: 'internal' },
  ],
  wires: { 'client-server': 'B1 (HTTPS)', 'server-db': 'B2 (SQL)' },
  flows: [
    {
      id: 'normal', label: 'Normal login', tone: 'good', cast: { client: { kind: 'student', name: 'Ali' } },
      intro: 'First, what is supposed to happen. Ali logs in with the right password.',
      steps: [
        { at: 'client', kind: 'req', title: 'Ali fills in the login form', say: 'I type my username <code>ali</code> and my password.',
          inside: { label: 'What Ali types', code: `username: ${d('ali')}\npassword: ${d('ali-2026')}` } },
        { from: 'client', to: 'server', kind: 'req', title: 'The browser sends the form', by: 'client', say: 'Off it goes to the server.',
          text: 'It travels inside HTTPS and crosses trust boundary B1. From here on, the server must treat it as untrusted.',
          inside: { label: 'The HTTP request', code: `POST /login\n\nusername=${d('ali')}&amp;password=${d('ali-2026')}` } },
        { at: 'server', kind: 'req', title: 'The web app writes an SQL question', say: 'I put your name inside the quotes of my question.',
          text: 'This handler builds the query by gluing the input between quotes. The grey boxes are what Ali typed: they stay inside the quotes, so they are just values.',
          inside: { label: 'The SQL it builds', code: `SELECT * FROM logins\nWHERE username='${d('ali')}' AND password='${d('ali-2026')}'` } },
        { from: 'server', to: 'db', kind: 'req', title: 'The question goes to the database', by: 'server', say: 'Database, is there a user with this name and password?',
          text: 'It crosses trust boundary B2, into the part of the system that holds everyone\'s data.' },
        { at: 'db', kind: 'res', title: 'The database checks every row', mood: 'calm', tone: 'good', say: 'Yes: exactly one. Ali.',
          text: 'Only one row has that username <b>and</b> that password.',
          inside: { label: 'Rows that match', code: ' id | username\n----+---------\n  1 | ali' } },
        { from: 'db', to: 'server', kind: 'res', title: 'One row comes back', by: 'server', say: 'A match, so the password was right.',
          text: 'The web app sees a match, so the password must have been right.' },
        { from: 'server', to: 'client', kind: 'res', title: 'Ali is logged in', by: 'client', tone: 'good', say: 'I’m in. Welcome, ali!',
          inside: { label: 'The HTTP response', code: 'HTTP/1.1 200 OK\nSet-Cookie: session=7f3a…\n\nWelcome, ali' },
          verdict: { tone: 'good', text: 'Normal login: the right user with the right password.' } },
      ],
    },
    {
      id: 'attack', label: 'The attack', tone: 'bad', cast: { client: { kind: 'attacker', name: 'Attacker' } },
      intro: 'Same form, same code. The attacker knows no password, only a trick.',
      steps: [
        { at: 'client', kind: 'atk', title: 'The attacker types a trick as the username', mood: 'sly', say: 'My username is <code>admin\' OR 1=1 #</code>. Password? Anything.',
          text: 'The password can be anything.',
          inside: { label: 'What the attacker types', code: TRICK_FORM } },
        { from: 'client', to: 'server', kind: 'atk', title: 'It looks like any other login', by: 'client', mood: 'sly', say: 'Just a normal login… nothing to see here.',
          text: 'HTTPS does not help here: it protects the trip, not what is inside the envelope.',
          inside: { label: 'The HTTP request', code: TRICK_HTTP } },
        { at: 'server', kind: 'atk', title: 'The web app glues it into the SQL', say: 'I’ll glue your name straight into my question.',
          text: 'The <b>\'</b> in the input closes the quote early. <b>OR 1=1</b> becomes real SQL, and <b>#</b> turns the password check into a comment. Red means the input became code; struck through means ignored.',
          inside: { label: 'The SQL it builds', code: `SELECT * FROM logins\nWHERE username='${d('admin')}${c("' OR 1=1 #")}${m("' AND password='x'")}` } },
        { from: 'server', to: 'db', kind: 'atk', title: 'A different question reaches the database', by: 'server', say: 'Database, here is my question.',
          text: 'The database cannot tell which part came from the user. It simply runs the SQL it receives.',
          inside: { label: 'What the database actually reads', code: `SELECT * FROM logins\nWHERE username='admin' ${c('OR 1=1')}` } },
        { at: 'db', kind: 'res', title: '1=1 is true for every row', mood: 'shocked', tone: 'bad', say: '1=1 is always true, and # hid the password check. Every user matches!',
          text: 'So the condition matches all 6 users. The password was never checked.',
          inside: { label: 'Rows that match', code: ROWS_ALL } },
        { from: 'db', to: 'server', kind: 'res', title: 'Six rows come back', by: 'server', say: 'Rows came back, so someone logged in. I’ll take the first: ali.',
          text: 'The handler only asks "is there a row?" and takes the first one: <b>ali</b>.' },
        { from: 'server', to: 'client', kind: 'res', title: 'The attacker is logged in', by: 'client', mood: 'happy', tone: 'bad', say: 'I’m in as ali, and I never knew a password!',
          inside: { label: 'The HTTP response', code: 'HTTP/1.1 200 OK\nSet-Cookie: session=91bc…\n\nWelcome, ali' },
          verdict: { tone: 'bad', text: 'Logged in as ali without knowing any password.' } },
      ],
    },
    {
      id: 'fixed', label: 'With the fix', tone: 'fix', cast: { client: { kind: 'attacker', name: 'Attacker' } },
      intro: 'The same trick again, but the web app now uses a prepared statement.',
      steps: [
        { at: 'client', kind: 'atk', title: 'The attacker types the same trick', mood: 'sly', say: 'Same trick: <code>admin\' OR 1=1 #</code>',
          inside: { label: 'What the attacker types', code: TRICK_FORM } },
        { from: 'client', to: 'server', kind: 'atk', title: 'The same request arrives', by: 'client', mood: 'sly', say: 'Let’s see if it still works.',
          inside: { label: 'The HTTP request', code: TRICK_HTTP } },
        { at: 'server', kind: 'atk', title: 'The question is written in advance', mood: 'calm', tone: 'good', say: 'My question is fixed. Your name goes separately and can only ever be a name.',
          text: 'A prepared statement fixes the SQL first, with <b>?</b> where the values go. The input is sent separately, as values only.',
          inside: { label: 'What the web app sends', code: `SELECT * FROM logins\nWHERE username=${ph('?')} AND password=${ph('?')}\n\nvalues, sent separately:\n  1: ${d("admin' OR 1=1 #")}\n  2: ${d('x')}` } },
        { from: 'server', to: 'db', kind: 'atk', title: 'Question and values travel apart', by: 'server', mood: 'calm', say: 'Here is the question, and here are the values.',
          text: 'The question was fixed before the input arrived, so nothing in the input can change it. The quote and the # are just characters now.' },
        { at: 'db', kind: 'res', title: 'The database looks for that exact name', mood: 'calm', tone: 'good', say: 'Nobody is literally called that. No match.',
          text: `It searches for a user literally called ${d("admin' OR 1=1 #")}. There is none.`,
          inside: { label: 'Rows that match', code: ' id | username\n----+---------\n (0 rows)' } },
        { from: 'db', to: 'server', kind: 'res', title: 'Nothing comes back', by: 'server', mood: 'calm', say: 'No row, no login.',
          text: 'No row means no login.' },
        { from: 'server', to: 'client', kind: 'res', title: 'The attack fails', by: 'client', mood: 'worried', say: 'Login failed. My quote is just a normal character now.',
          inside: { label: 'The HTTP response', code: 'HTTP/1.1 200 OK\n\nInvalid username or password' },
          verdict: { tone: 'good', text: 'Attack blocked, and Ali can still log in normally.' } },
      ],
    },
  ],
  takeaway: { title: 'How to stop it', text: 'Use a prepared statement. The SQL question is written in advance, and what the user types is sent separately as a value, so it can never change the question.' },
};
