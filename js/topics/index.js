// Registry of detail sheets. `spots` are the map callouts that point at this sheet.
// `ready: false` sheets show on the map but open a "being drawn" placeholder.
export const TOPICS = [
  { id: 'foundations', letter: 'A', title: 'Assets, risk and trust boundaries', lecture: 1, spots: ['boundaries'], where: 'The whole drawing', blurb: 'What we protect, from whom, and where trust changes.', ready: false },
  { id: 'recon',       letter: 'B', title: 'Discovery: search, crawl, fuzz', lecture: 2, spots: ['attacker'], where: 'Attacker’s side', blurb: 'Turning a small-looking site into an attack-surface map.', ready: false },
  { id: 'xss',         letter: 'C', title: 'Cross-site scripting', lecture: 3, spots: ['browser'], where: 'Browser', blurb: 'Attacker data becoming code in the victim’s page.', ready: false },
  { id: 'sqli',        letter: 'D', title: 'SQL injection', lecture: 4, spots: ['query'], where: 'Application → database', blurb: 'Input that changes the grammar of a SQL query.', ready: true, module: './sqli.js' },
  { id: 'sqlmap',      letter: 'E', title: 'SQLMap', lecture: 5, spots: ['sqlmap'], where: 'Attacker → database path', blurb: 'Automating the SQL injection test, then explaining it.', ready: false },
  { id: 'access',      letter: 'F', title: 'Broken access control', lecture: 6, spots: ['gate'], where: 'Application', blurb: 'Logged in is not the same as allowed.', ready: false },
  { id: 'auth',        letter: 'G', title: 'Authentication failures', lecture: 7, spots: ['login', 'email'], where: 'Application + email', blurb: 'Password reset, MFA and sessions.', ready: false },
  { id: 'misconfig',   letter: 'H', title: 'Security misconfiguration', lecture: 8, spots: ['webserver'], where: 'Web server', blurb: 'What the server shows that it never needed to.', ready: false },
  { id: 'crypto',      letter: 'I', title: 'Password storage and HTTPS', lecture: 9, spots: ['db', 'wire'], where: 'Database + network', blurb: 'Salts, Argon2id and what TLS really protects.', ready: false },
  { id: 'ssrf',        letter: 'J', title: 'Server-side request forgery', lecture: 10, spots: ['fetcher'], where: 'Application → internal service', blurb: 'Making the server fetch what you should not reach.', ready: false },
  { id: 'modes',       letter: 'K', title: 'Block cipher modes', lecture: 11, spots: ['disk'], where: 'Disk', blurb: 'ECB, CBC, CTS, CTR and XTS-AES.', ready: false },
  { id: 'luks',        letter: 'L', title: 'Full disk encryption (LUKS)', lecture: 12, spots: ['disk-keys'], where: 'Disk', blurb: 'Key slots, KDFs and unlocking a disk.', ready: false },
];

export const byId = (id) => TOPICS.find((t) => t.id === id);
