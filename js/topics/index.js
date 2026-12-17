// Registry of sheets. `zone` decides where the chip sits on the home map and the sheet's colour.
// Zones: start, attacker, client, server, internal, crypto.
// `ready: false` sheets show on the map but open a "coming soon" note.
export const ZONES = {
  start:    { name: 'Start here', tag: 'the basics' },
  attacker: { name: 'Attacker', tag: 'outside, untrusted' },
  client:   { name: 'Client side', tag: 'the browser' },
  server:   { name: 'Server side', tag: 'web server and application' },
  internal: { name: 'Internal side', tag: 'database and internal services' },
  crypto:   { name: 'Crypto corner', tag: 'protecting stored data' },
};

export const TOPICS = [
  { id: 'foundations', zone: 'start', title: 'Assets, risk and trust boundaries', short: 'The basics', lecture: 1, blurb: 'What we protect, from whom, and where trust changes.', ready: true, module: './foundations.js' },
  { id: 'recon',     zone: 'attacker', title: 'Discovery: search, crawl, fuzz', short: 'Recon', lecture: 2, blurb: 'Finding every page and input before testing anything.', ready: true, module: './recon.js' },
  { id: 'sqlmap',    zone: 'attacker', title: 'SQLMap', short: 'SQLMap', lecture: 5, blurb: 'A tool that automates SQL injection tests.', ready: true, module: './sqlmap.js' },
  { id: 'xss',       zone: 'client', title: 'Cross-site scripting (XSS)', short: 'XSS', lecture: 3, blurb: 'Attacker text becoming code in someone else’s page.', ready: true, module: './xss.js' },
  { id: 'misconfig', zone: 'server', title: 'Security misconfiguration', short: 'Misconfiguration', lecture: 8, blurb: 'Errors, backup files and settings that say too much.', ready: true, module: './misconfig.js', part: 'web' },
  { id: 'access',    zone: 'server', title: 'Broken access control', short: 'Access control', lecture: 6, blurb: 'Logged in is not the same as allowed.', ready: true, module: './access.js', part: 'app' },
  { id: 'auth',      zone: 'server', title: 'Authentication failures', short: 'Authentication', lecture: 7, blurb: 'Password reset, MFA and sessions.', ready: true, module: './auth.js', part: 'app' },
  { id: 'ssrf',      zone: 'server', title: 'Server-side request forgery (SSRF)', short: 'SSRF', lecture: 10, blurb: 'Tricking the server into fetching internal pages.', ready: true, module: './ssrf.js', part: 'app' },
  { id: 'sqli',      zone: 'internal', title: 'SQL injection', short: 'SQL injection', lecture: 4, blurb: 'Input that rewrites the database’s question.', ready: true, module: './sqli.js', part: 'db' },
  { id: 'crypto',    zone: 'internal', title: 'Password storage and HTTPS', short: 'Passwords and HTTPS', lecture: 9, blurb: 'Salts, Argon2id and what HTTPS really protects.', ready: true, module: './crypto.js', part: 'db' },
  { id: 'modes',     zone: 'crypto', title: 'Block cipher modes of operation', short: 'Modes of operation', lecture: 11, blurb: 'Why ECB leaks pictures, and how CBC, CTR and XTS fix it.', ready: true, module: './modes.js' },
  { id: 'luks',      zone: 'crypto', title: 'Full disk encryption (LUKS)', short: 'Disk encryption', lecture: 12, blurb: 'One master key in a safe, opened by many keys.', ready: true, module: './luks.js' },
  { id: 'tls',       zone: 'crypto', title: 'Transport Layer Security (TLS)', short: 'TLS', lecture: 17, refLabel: 'Chapter 17', final: true, blurb: 'How HTTPS protects data in transit: the handshake, the record protocol and TLS 1.3.', ready: true, module: './tls.js' },
];

export const byId = (id) => TOPICS.find((t) => t.id === id);
export const lecShort = (t) => (t.refLabel ? 'Ch 17' : 'L' + t.lecture);
