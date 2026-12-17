// SQL injection, drawn: the same login travels browser → web app → database three ways.
import { esc } from '../lib/util.js';

const d = (t) => `<span class="u-data">${esc(t)}</span>`;   // the user's text, staying data
const c = (t) => `<span class="u-code">${esc(t)}</span>`;   // the user's text, turned into SQL code
const m = (t) => `<span class="comment">${esc(t)}</span>`;  // commented out, ignored
const ph = (t) => `<span class="ph">${esc(t)}</span>`;      // placeholder

const ROWS_ALL = ` id | username\n----+---------\n  7 | ali\n  8 | sara\n  9 | khalid\n 10 | o'neil\n 11 | team_1\n 12 | teamX1`;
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
          inside: { label: 'Rows that match', code: ' id | username\n----+---------\n  7 | ali' } },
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
          text: 'So the condition matches all 6 users. The password was never checked. Notice: there is no admin account at all.',
          inside: { label: 'Rows that match', code: ROWS_ALL } },
        { from: 'db', to: 'server', kind: 'res', title: 'Six rows come back', by: 'server', say: 'Rows came back, so someone logged in. I’ll take the first: ali.',
          text: 'The handler only asks "is there a row?" and takes the first one. With no ORDER BY, that is <b>ali</b> (id 7), not an admin.' },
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

// ------------------------------------------------------------- the directory search (find-user.php)
// The lecture's second handler: WHERE username LIKE '%$s%'. Data from the lecture's fixture.
const STUDENT = { kind: 'student', name: 'Ali' };
const TESTER = { kind: 'attacker', name: 'Tester' };
const SEARCH_NODES = [
  { id: 'client', kind: 'student', name: 'Browser', sub: 'Find User page', zone: 'client' },
  { id: 'server', kind: 'server', name: 'Web app', sub: 'find-user.php', zone: 'server' },
  { id: 'db', kind: 'database', name: 'Database', sub: 'logins, staff', zone: 'internal' },
];
const SEARCH_WIRES = { 'client-server': 'B1 (HTTPS)', 'server-db': 'B2 (SQL)' };
const Q = (inner) => `SELECT id, username, display_name\nFROM logins\nWHERE username LIKE '%${inner}%'`;
const QX = (inner) => `SELECT id, username, display_name\nFROM logins\nWHERE username LIKE '%${inner}${m("%'")}`;
const QB = `SELECT id, username, display_name\nFROM logins\nWHERE username LIKE ${ph('?')}`;
const ALI_ROWS = ' id | username | display_name\n----+----------+-------------\n  7 | ali      | Ali Hassan\n  9 | khalid   | Khalid Omar';
const NONE = ' id | username | display_name\n----+----------+-------------\n (0 rows)';
const baseline = [
  { at: 'client', kind: 'req', title: 'A normal search', say: 'Find users matching <code>ali</code>.',
    inside: { label: 'The HTTP request', code: `POST /find-user.php\n\nfindUser=${d('ali')}` } },
  { at: 'server', kind: 'req', title: 'The search is glued into LIKE', by: 'server', say: 'I put your text between <code>%…%</code>.',
    inside: { label: 'The SQL it builds', code: Q(d('ali')) } },
  { from: 'server', to: 'client', kind: 'res', title: 'Two rows: the baseline', by: 'client', tone: 'good', mood: 'happy', say: 'ali and khalid (k-h-<b>ali</b>-d).',
    text: 'Save this. Every later test is compared with this <b>baseline</b>.',
    inside: { label: 'Rows shown', code: ALI_ROWS } },
];
const fixedSteps = (input, meaning) => [
  { at: 'server', kind: 'atk', title: 'The query is fixed in advance', mood: 'calm', tone: 'good', say: 'The SQL is written first. Your text travels separately.',
    inside: { label: 'What the web app sends', code: `${QB}\n\nvalue, sent separately:\n  ${d('%' + input + '%')}` } },
  { at: 'db', kind: 'res', title: 'It searches for the literal text', mood: 'calm', tone: 'good', say: `No username contains ${meaning}.`,
    inside: { label: 'Rows', code: NONE } },
  { from: 'server', to: 'client', kind: 'res', title: 'And normal use still works', by: 'client', tone: 'good', say: 'Searching <code>ali</code> still finds ali and khalid.',
    text: 'Zero rows alone proves nothing: a fix that blocks <b>every</b> search would also return zero rows. Verify both halves.',
    inside: { label: 'Baseline, after the fix', code: ALI_ROWS },
    verdict: { tone: 'good', text: 'Repaired: the old proof no longer changes the logic, and the baseline search still works.' } },
];

export const unionJourney = {
  nodes: SEARCH_NODES, wires: SEARCH_WIRES,
  flows: [
    { id: 'normal', label: 'Normal search', tone: 'good', cast: { client: STUDENT },
      intro: 'The directory search shows <b>username</b> and <b>display name</b> for each match.', steps: baseline },
    { id: 'attack', label: 'UNION evidence', tone: 'bad', cast: { client: TESTER },
      intro: 'In the course lab: first measure the result shape, then see which positions the page prints. Harmless marker text only.',
      steps: [
        { at: 'client', kind: 'atk', title: 'Count the output columns', mood: 'sly', say: '<code>\' ORDER BY 3 #</code> works. <code>\' ORDER BY 4 #</code> gives “out of range”.',
          text: 'Works at 3 = <b>at least</b> 3. A clear out-of-range error at 4 = <b>exactly</b> 3, for this query. It counts the <b>selected</b> columns, not every column in the table.',
          inside: { label: 'The SQL for ORDER BY 4', code: QX(`${c("' ORDER BY 4 #")}`) } },
        { at: 'client', kind: 'atk', title: 'Mark each position', mood: 'sly', say: 'Three columns, so three values: a number and two marker strings.',
          inside: { label: 'What the tester sends', code: `findUser=${d("' AND 1=2 UNION SELECT 0,'MARK_USER','MARK_NAME' #")}` } },
        { at: 'server', kind: 'atk', title: 'The input becomes a second SELECT', say: 'I glue it in as usual…',
          text: '<code>AND 1=2</code> empties the first SELECT, so only the added row shows. UNION needs the <b>same number</b> of columns and <b>compatible types</b>, position by position.',
          inside: { label: 'The SQL it builds', code: QX(`${c("' AND 1=2 UNION SELECT 0,'MARK_USER','MARK_NAME' #")}`) } },
        { from: 'server', to: 'client', kind: 'atk', title: 'The page prints positions 2 and 3', by: 'client', mood: 'shocked', tone: 'bad', say: 'MARK_USER and MARK_NAME appear. The 0 (position 1) is never shown.',
          text: 'That is the <b>output channel</b>: positions 2 and 3 are displayed. Position 1 is selected but not printed, which is not a failure.',
          inside: { label: 'What the page shows', code: ' username  | display_name\n-----------+-------------\n MARK_USER | MARK_NAME' } },
        { at: 'client', kind: 'atk', title: 'Same shape, another table', mood: 'sly', say: 'The fixture’s <code>staff</code> table has the same three-column shape.',
          text: 'Rows from a table the search never meant to show now appear in the normal page. That is why UNION evidence matters.',
          inside: { label: 'What the page shows', code: ` username | display_name\n----------+-------------\n mona     | Mona Adel\n tarek    | Tarek Samir` },
          verdict: { tone: 'bad', text: 'UNION-based: results come back in the normal page. Shape first (ORDER BY), then positions (markers).' } },
      ] },
    { id: 'fixed', label: 'With the fix', tone: 'fix', cast: { client: TESTER },
      intro: 'The same marker input against the repaired handler: <code>LIKE ?</code> with a bound pattern.',
      steps: [
        { at: 'client', kind: 'atk', title: 'The same marker input', mood: 'sly', say: 'Let’s replay the original proof.',
          inside: { label: 'What the tester sends', code: `findUser=${d("' AND 1=2 UNION SELECT 0,'MARK_USER','MARK_NAME' #")}` } },
        ...fixedSteps("' AND 1=2 UNION…", 'that strange text'),
      ] },
  ],
  takeaway: { title: 'What to remember', text: 'ORDER BY n counts the selected columns (works at 3, errors at 4 → exactly 3). Markers show which positions print. The repair is the same as always: a bound value can’t add a second SELECT.' },
};

export const booleanJourney = {
  nodes: SEARCH_NODES, wires: SEARCH_WIRES,
  flows: [
    { id: 'normal', label: 'Normal search', tone: 'good', cast: { client: STUDENT },
      intro: 'Start from the baseline: one ordinary search, and what it returns.', steps: baseline },
    { id: 'attack', label: 'True / false pair', tone: 'bad', cast: { client: TESTER },
      intro: 'No data is printed. One clean question: does a true condition and a false condition change the result?',
      steps: [
        { at: 'client', kind: 'atk', title: 'The true probe', mood: 'sly', say: 'Search <code>ali%\' AND 1=1 #</code>.',
          inside: { label: 'The SQL it builds', code: QX(`${d('ali')}${c("%' AND 1=1 #")}`) } },
        { from: 'server', to: 'client', kind: 'atk', title: 'Same rows as the baseline', by: 'client', say: 'ali, khalid. Just like the baseline.',
          inside: { label: 'Rows shown', code: ALI_ROWS } },
        { at: 'client', kind: 'atk', title: 'The false probe', mood: 'sly', say: 'Now <code>ali%\' AND 1=2 #</code>.',
          inside: { label: 'The SQL it builds', code: QX(`${d('ali')}${c("%' AND 1=2 #")}`) } },
        { from: 'server', to: 'client', kind: 'atk', title: 'No rows', by: 'client', mood: 'shocked', tone: 'bad', say: 'Only 1=1 → 1=2 changed, and the rows vanished.',
          text: 'A <b>repeatable</b> true/false difference means the input changed the SQL logic. This is the confirmation step, and also how <b>boolean blind</b> inference reads one yes/no answer per request.',
          inside: { label: 'Rows shown', code: NONE },
          verdict: { tone: 'bad', text: 'Confirmed: true keeps the baseline, false removes it. A quote error or an echo alone would only have been a clue.' } },
        { at: 'client', kind: 'atk', title: 'Trap: a term that matches nothing', mood: 'worried', say: 'With <code>mona</code> both probes return no rows…',
          text: 'mona is only in <code>staff</code>, not <code>logins</code>, so true and false both give zero rows and look the same. The pair is <b>uninformative</b>, not a negative. Use a term that matches, like ali.' },
      ] },
    { id: 'fixed', label: 'With the fix', tone: 'fix', cast: { client: TESTER },
      intro: 'Replay the same pair against the repaired handler.',
      steps: [
        { at: 'client', kind: 'atk', title: 'The same pair again', mood: 'sly', say: '<code>ali%\' AND 1=1 #</code> and <code>ali%\' AND 1=2 #</code>.' },
        ...fixedSteps("ali%' AND 1=1 #", 'that literal text (both probes)'),
      ] },
  ],
  takeaway: { title: 'What to remember', text: 'Baseline → probe (a clue) → confirm with a repeatable true/false pair on a term that matches. After the fix, both probes are just text, and the baseline still works.' },
};
