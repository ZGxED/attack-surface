// Home page: coloured zones (attacker → client → server → internal) + crypto corner.
import { TOPICS, ZONES, byId } from './topics/index.js';
import { character } from './lib/characters.js';
import { $, $$, esc, getDone, getConf, reducedMotion, getLast, getFlag, setFlag } from './lib/util.js';
import { EXAM } from './exam.js';

const CONF_STATE = { shaky: 'Shaky', ok: 'Getting there', sure: 'Confident' };
function chip(t, done) {
  const conf = getConf()[t.id];
  const state = conf ? CONF_STATE[conf] : done.has(t.id) ? 'Studied' : t.ready ? 'Open' : 'Soon';
  const cls = ['chip', `z-${t.zone}`, t.ready ? 'is-ready' : 'is-soon', done.has(t.id) ? 'is-done' : '', conf ? `conf-${conf}` : ''].join(' ');
  return `<a class="${cls}" href="#/sheet/${t.id}">
    <span class="chip-num" aria-hidden="true">${done.has(t.id) ? '✓' : (t.refLabel ? 'Ch17' : `L${t.lecture}`)}</span>
    <span class="chip-body"><span class="chip-title">${esc(t.short)}</span><span class="chip-sub">${t.refLabel || ('Lecture ' + t.lecture)}</span></span>
    <span class="chip-state">${state}</span>
  </a>`;
}

const chipsFor = (zone, part, done) =>
  TOPICS.filter((t) => t.zone === zone && (!part || t.part === part)).map((t) => chip(t, done)).join('');

const browserArt = `
<svg viewBox="0 0 120 90" width="104" height="78" aria-hidden="true">
  <rect x="4" y="6" width="112" height="80" rx="10" fill="#1F2440" stroke="#2DD4E8" stroke-width="3"/>
  <path d="M4 26 H116" stroke="#2DD4E8" stroke-width="3"/>
  <circle cx="16" cy="16" r="3.5" fill="#FF5D6C"/><circle cx="27" cy="16" r="3.5" fill="#FBBF24"/><circle cx="38" cy="16" r="3.5" fill="#4ADE80"/>
  <rect x="16" y="38" width="60" height="8" rx="4" fill="#2DD4E8" opacity=".7"/>
  <rect x="16" y="52" width="88" height="6" rx="3" fill="#A8AED6" opacity=".5"/>
  <rect x="16" y="64" width="70" height="6" rx="3" fill="#A8AED6" opacity=".5"/>
</svg>`;

// One ordinary request, following Lecture 1's walk-through, then the attacker's turn.
// kind: req (cyan envelope), res (green), atk (red). topic: the chip that breaks if this check fails.
const TRACE = [
  { on: 'client', kind: 'req', t: 'You click "My grades"',
    c: 'Your browser builds a request and attaches your session cookie, so the server can tell it is you.',
    wire: 'GET /grades\nCookie: session=7f3a…' },
  { on: 'link-cs', kind: 'req', t: 'Across the internet, inside HTTPS', topic: 'crypto',
    c: 'HTTPS wraps the request so nobody on the network can read or change it. It now crosses trust boundary B1: from here on, the server must treat it as untrusted.',
    fail: 'No HTTPS: anyone on the Wi-Fi can read the cookie.' },
  { on: 'server', kind: 'req', t: 'The web server receives it', topic: 'misconfig',
    c: 'The web server (Apache, Nginx…) accepts the request and hands it to the application.',
    fail: 'Default pages, debug errors or open folders give secrets away.' },
  { on: 'server', kind: 'req', t: 'Who are you?', topic: 'auth',
    c: 'The application reads your session cookie and finds out who you are. This is authentication.',
    fail: 'Weak login or guessable sessions: someone else becomes "you".' },
  { on: 'server', kind: 'req', t: 'Are you allowed?', topic: 'access',
    c: 'Knowing who you are is not enough. It checks that these grades are yours to see. This is authorization (access control).',
    fail: 'Change ?id=5 to ?id=6 and read a classmate\'s grades.' },
  { on: 'link-si', kind: 'req', t: 'The server asks the database', topic: 'sqli',
    c: 'The question crosses trust boundary B2. It is written in advance, and your ID goes in separately as a value (a prepared statement).',
    wire: 'SELECT course, grade FROM grades\nWHERE student_id = ?',
    fail: 'Input glued into the SQL can rewrite the question.' },
  { on: 'internal', kind: 'res', t: 'The database answers', topic: 'crypto',
    c: 'It sends back only your rows. Passwords stored here are hashed, never in plain text.',
    wire: 'CCY3101 | A\nCCY3102 | B+',
    fail: 'Plain or weakly hashed passwords leak if the database is stolen.' },
  { on: 'server', kind: 'res', t: 'The server builds the page', topic: 'xss',
    c: 'It puts the data into HTML encoded as text, so anything inside it is shown, not run.',
    wire: '<td>CCY3101</td><td>A</td>',
    fail: 'Unencoded data can become a script in someone\'s browser.' },
  { on: 'client', kind: 'res', t: 'Your grades appear', 
    c: 'Every zone checked the request on the way. That is a normal, safe request.' },
  { on: 'attacker', kind: 'atk', t: 'Now the attacker\'s turn', topics: ['recon', 'sqlmap', 'ssrf'],
    c: 'The attacker sends the same kind of request, but with crafted input. They first map the system (Recon), may automate it (SQLMap), or trick the server into calling internal services for them (SSRF). Every topic on this map is one of the checks above going wrong.' },
];

export function renderHome(main) {
  const done = getDone();
  const pct = done.size / TOPICS.length;
  const C = 2 * Math.PI * 17;
  const start = TOPICS.find((t) => t.zone === 'start');

  const onboarded = getFlag('onboarded');
  const last = getLast();
  const lastId = last.startsWith('#/sheet/') ? last.slice('#/sheet/'.length).split('~')[0] : '';
  const lastTopic = lastId ? byId(lastId) : null;

  main.innerHTML = `
  <div class="wrap">
    <header class="home-head">
      <div>
        <h1>Attack Surface</h1>
        <p>Pick a part of the system and see how it gets attacked, and how to stop it.</p>
        <button class="how-link" type="button" data-how>How to use this site</button>
      </div>
      <span class="spacer"></span>
      <div class="progress-pill" aria-label="Your progress">
        <svg class="progress-ring" viewBox="0 0 42 42" aria-hidden="true"><circle class="bg" cx="21" cy="21" r="17"/><circle class="fg" cx="21" cy="21" r="17" stroke-dasharray="${C}" stroke-dashoffset="${C * (1 - pct)}"/></svg>
        <span>${done.size} of ${TOPICS.length} topics<small>studied · saved in this browser</small></span>
      </div>
    </header>

    <section class="onboard" data-onboard ${onboarded ? 'hidden' : ''} aria-label="How to use this site">
      <button class="onboard-x" type="button" data-how-close aria-label="Close">×</button>
      <h2>New here? Three steps.</h2>
      <ol>
        <li>Pick a lecture from the map below.</li>
        <li>Read it, watch the animation, try the lab.</li>
        <li>Answer the questions at the end and mark it studied.</li>
      </ol>
      <button class="btn btn--primary" type="button" data-how-got>Got it</button>
    </section>

    ${lastTopic ? `<a class="resume" href="${esc(last)}">
      <span class="resume-ic" aria-hidden="true">↩</span>
      <span>Continue where you left off<small>${esc(lastTopic.title)}</small></span>
      <span class="btn btn--small go">Resume</span>
    </a>` : ''}

    ${EXAM.show ? `<a class="final-banner" href="${EXAM.cardHref}">
      <span class="final-tag">${esc(EXAM.tag)}</span>
      <span class="final-body">
        <strong>${esc(EXAM.cardTitle)}</strong>
        <span>${esc(EXAM.cardSub)} Work through the plan — a checklist that links to the exact section for each item, then the practice questions.</span>
      </span>
      <span class="btn btn--primary go">${esc(EXAM.cardCta)}</span>
    </a>` : ''}

    <p class="covers-all">The final exam covers everything on this site.</p>

    <a class="start start--wide z-start" href="#/sheet/${start.id}">
      ${character('student', 'happy', { size: 64, label: 'student' })}
      <div>
        <h2>New to security? Start here</h2>
        <p>${esc(start.blurb)} Lecture 1, in five minutes.</p>
      </div>
      <span class="btn btn--primary go">Start with the basics</span>
    </a>

    <section class="map" aria-label="Map of a web system">
      <div class="zones">
        <div class="zone z-attacker" data-zone="attacker">
          <div class="zone-head"><span class="zone-dot"></span><h2>${ZONES.attacker.name}</h2></div>
          <p class="zone-tag">${ZONES.attacker.tag}</p>
          <div class="zone-art">${character('attacker', 'sly', { size: 96, label: 'attacker' })}</div>
          <p class="zone-note">Explores the system and sends crafted input.</p>
          ${chipsFor('attacker', null, done)}
        </div>

        <div class="link" data-zone="link-ac" aria-hidden="true"><span class="lbls"><span class="link-lbl">tricks</span></span></div>

        <div class="zone z-client" data-zone="client">
          <div class="zone-head"><span class="zone-dot"></span><h2>${ZONES.client.name}</h2></div>
          <p class="zone-tag">${ZONES.client.tag}</p>
          <div class="zone-art">${character('student', 'happy', { size: 84, label: 'student' })}${browserArt}</div>
          <p class="zone-note">Runs the page and keeps your session cookie.</p>
          ${chipsFor('client', null, done)}
        </div>

        <div class="link" data-zone="link-cs">
          <span class="lbls-top" aria-hidden="true"><span class="link-lbl">HTTPS</span></span>
          <span class="lbls" aria-hidden="true"><span class="link-lbl is-boundary">B1</span></span>
          <a class="link-chip z-crypto" href="#/sheet/tls" aria-label="Chapter 17: TLS — HTTPS lives on this client-to-server connection">Ch 17 · TLS</a>
        </div>

        <div class="zone z-server" data-zone="server">
          <div class="zone-head"><span class="zone-dot"></span><h2>${ZONES.server.name}</h2></div>
          <p class="zone-tag">${ZONES.server.tag}</p>
          <div class="zone-art">${character('server', 'happy', { size: 96, label: 'server' })}</div>
          <div class="part-box"><h3>Web server</h3>${chipsFor('server', 'web', done)}</div>
          <div class="part-box"><h3>Application</h3>${chipsFor('server', 'app', done)}</div>
        </div>

        <div class="link" data-zone="link-si" aria-hidden="true">
          <span class="lbls-top"><span class="link-lbl">SQL</span></span>
          <span class="lbls"><span class="link-lbl is-boundary">B2</span></span>
        </div>

        <div class="zone z-internal" data-zone="internal">
          <div class="zone-head"><span class="zone-dot"></span><h2>${ZONES.internal.name}</h2></div>
          <p class="zone-tag">${ZONES.internal.tag}</p>
          <div class="zone-art">${character('database', 'happy', { size: 92, label: 'database' })}${character('service', 'calm', { size: 66, label: 'internal service' })}</div>
          <div class="part-box"><h3>Database</h3>${chipsFor('internal', 'db', done)}</div>
          <p class="zone-note">Internal services: only the server can reach them, which is what SSRF abuses.</p>
        </div>
      </div>

      <div class="map-foot">
        <div class="legend" aria-label="Legend">
          <span class="z-attacker"><i></i>attacker</span>
          <span class="z-client"><i></i>client side</span>
          <span class="z-server"><i></i>server side</span>
          <span class="z-internal"><i></i>internal side</span>
          <span>B1, B2 = trust boundaries</span>
        </div>
        <span class="spacer"></span>
        <button class="btn btn--primary z-client" type="button" data-trace>Follow one request</button>
      </div>
      <div class="packet" aria-hidden="true" hidden>${character('email', 'happy', { size: 46 })}<span class="packet-lbl"></span></div>
      <div class="trace-box" data-kind="idle">
        <div class="trace-text" aria-live="polite">
          <p class="trace-idle">New here? Press <strong>Follow one request</strong> and walk a normal request through every zone, one step at a time. Each step shows which topic breaks if that check is missing.</p>
        </div>
        <div class="trace-ctrl" hidden>
          <span class="step-dots" aria-hidden="true">${TRACE.map(() => '<i></i>').join('')}</span>
          <span class="spacer"></span>
          <button class="btn btn--small" type="button" data-tback>Back</button>
          <button class="btn btn--small btn--primary z-client" type="button" data-tnext>Next</button>
          <button class="btn btn--small" type="button" data-tclose aria-label="Close the walk-through">Close</button>
        </div>
      </div>
    </section>

    <section class="corner z-crypto" aria-labelledby="corner-h">
      <div class="corner-head"><span class="zone-dot"></span><h2 id="corner-h">${ZONES.crypto.name}</h2></div>
      <p>Not web attacks: these two lectures are about keeping stored data secret, all the way down to the hard disk.</p>
      <div class="corner-grid">
        ${TOPICS.filter((t) => t.zone === 'crypto' && !t.final).map((t) => cryptoCard(t, done)).join('')}
      </div>
    </section>

    <section class="tools" aria-label="Study tools">
      <h2 class="tools-h">Study tools</h2>
      <div class="starts">
        <a class="start z-review" href="#/review">
          <svg class="char" viewBox="0 0 64 64" width="64" height="64" aria-hidden="true"><rect x="12" y="6" width="40" height="52" rx="6" fill="#262B4D" stroke="#FBBF24" stroke-width="3"/><rect x="20" y="16" width="24" height="4" rx="2" fill="#FBBF24"/><rect x="20" y="26" width="24" height="3" rx="1.5" fill="#A8AED6"/><rect x="20" y="33" width="20" height="3" rx="1.5" fill="#A8AED6"/><rect x="20" y="40" width="24" height="3" rx="1.5" fill="#A8AED6"/><rect x="20" y="47" width="14" height="3" rx="1.5" fill="#A8AED6"/></svg>
          <div>
            <h2>Night before the exam</h2>
            <p>All 12 lectures in one printable review: key facts, tables and easily confused pairs.</p>
          </div>
          <span class="btn btn--primary go">Open the review</span>
        </a>

        <a class="start z-cx" href="#/connections">
          <svg class="char" viewBox="0 0 64 64" width="64" height="64" aria-hidden="true"><path d="M16 18 L46 24 L22 46 L48 48" fill="none" stroke="#A8AED6" stroke-width="3" stroke-linecap="round"/><circle cx="16" cy="18" r="7" fill="#2DD4E8"/><circle cx="46" cy="24" r="7" fill="#A78BFA"/><circle cx="22" cy="46" r="7" fill="#FBBF24"/><circle cx="48" cy="48" r="7" fill="#F472B6"/></svg>
          <div>
            <h2>Connections</h2>
            <p>Twelve ideas that come back across the lectures, and where each one appears.</p>
          </div>
          <span class="btn btn--primary go">See the connections</span>
        </a>

        <a class="start z-quiz" href="#/quiz">
          <svg class="char" viewBox="0 0 64 64" width="64" height="64" aria-hidden="true"><circle cx="32" cy="32" r="26" fill="#262B4D" stroke="#4ADE80" stroke-width="3"/><path d="M24 26 a8 8 0 1 1 11 7 c-2 1.5-3 3-3 6" fill="none" stroke="#4ADE80" stroke-width="4" stroke-linecap="round"/><circle cx="32" cy="46" r="2.6" fill="#4ADE80"/></svg>
          <div>
            <h2>Practice questions</h2>
            <p>Exam-style scenarios with one best answer, the model reason, and why each other option is wrong.</p>
          </div>
          <span class="btn btn--primary go">Practise now</span>
        </a>
      </div>
    </section>
  </div>`;

  drawPixels(main);
  wireTrace(main);
  wireOnboard(main);
}

// The dismissible "how to use" card, and the header link that brings it back.
function wireOnboard(main) {
  const card = $('[data-onboard]', main);
  if (!card) return;
  const open = () => { card.hidden = false; card.scrollIntoView({ block: 'nearest' }); };
  const close = (remember) => { card.hidden = true; if (remember) setFlag('onboarded', true); };
  $('[data-how]', main)?.addEventListener('click', open);
  $('[data-how-got]', card)?.addEventListener('click', () => close(true));
  $('[data-how-close]', card)?.addEventListener('click', () => close(true));
}

function cryptoCard(t, done) {
  const art = t.id === 'modes'
    ? `<div class="pix" aria-hidden="true">
         <figure><canvas width="8" height="8" data-pix="plain"></canvas><figcaption>picture</figcaption></figure>
         <figure><canvas width="8" height="8" data-pix="ecb"></canvas><figcaption>ECB</figcaption></figure>
         <figure><canvas width="8" height="8" data-pix="cbc"></canvas><figcaption>CBC</figcaption></figure>
       </div>`
    : `<svg viewBox="0 0 130 96" width="150" height="110" aria-hidden="true">
         <rect x="27" y="8" width="76" height="70" rx="10" fill="#F472B6"/>
         <rect x="35" y="16" width="60" height="54" rx="6" fill="#161A2E" opacity=".25"/>
         <circle cx="65" cy="43" r="15" fill="#FDE2F0"/><circle cx="65" cy="43" r="5" fill="#F472B6"/>
         <path d="M65 28 v7 M65 51 v7 M50 43 h7 M73 43 h7" stroke="#F472B6" stroke-width="3"/>
         <g fill="#FBBF24">
           <circle cx="14" cy="88" r="6"/><rect x="18" y="86" width="16" height="4" rx="2"/>
           <circle cx="65" cy="88" r="6"/><rect x="69" y="86" width="16" height="4" rx="2"/>
           <circle cx="112" cy="88" r="6"/><rect x="92" y="86" width="16" height="4" rx="2"/>
         </g>
       </svg>`;
  return `<a class="crypto-card ${t.ready ? 'is-ready' : ''}" href="#/sheet/${t.id}">
    ${art}
    <div>
      <h3>${esc(t.title)}</h3>
      <p>${esc(t.blurb)}</p>
      <span class="chip-state">Lecture ${t.lecture}, ${getConf()[t.id] ? CONF_STATE[getConf()[t.id]].toLowerCase() : done.has(t.id) ? 'studied' : t.ready ? 'open' : 'soon'}</span>
    </div>
  </a>`;
}

// Tiny ECB-vs-CBC teaser: the same heart, "encrypted" two ways.
function drawPixels(root) {
  const HEART = ['........', '.XX..XX.', 'XXXXXXXX', 'XXXXXXXX', '.XXXXXX.', '..XXXX..', '...XX...', '........'];
  let seed = 7;
  const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  const palette = ['#F472B6', '#2DD4E8', '#A78BFA', '#FBBF24', '#4ADE80', '#FF5D6C', '#EEF0FF', '#3A4170'];
  $$('canvas[data-pix]', root).forEach((cv) => {
    const g = cv.getContext('2d');
    for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) {
      const on = HEART[y][x] === 'X';
      let col;
      if (cv.dataset.pix === 'plain') col = on ? '#F472B6' : '#282E52';
      else if (cv.dataset.pix === 'ecb') col = on ? '#FBBF24' : '#2DD4E8'; // same block in → same block out
      else col = palette[Math.floor(rnd() * palette.length)];
      g.fillStyle = col; g.fillRect(x, y, 1, 1);
    }
  });
}

function wireTrace(root) {
  const map = $('.map', root);
  const box = $('.trace-box', root);
  const text = $('.trace-text', box);
  const ctrl = $('.trace-ctrl', box);
  const dots = $$('.step-dots i', box);
  const packet = $('.packet', root);
  const plabel = $('.packet-lbl', packet);
  const start = $('[data-trace]', root);
  const back = $('[data-tback]', box);
  const next = $('[data-tnext]', box);
  const KIND = { req: 'request', res: 'response', atk: 'crafted' };
  const TOPIC_NAME = Object.fromEntries(TOPICS.map((t) => [t.id, t]));
  let i = -1;
  const home = box.parentNode, homeNext = box.nextSibling;
  const narrow = () => window.matchMedia('(max-width: 1080px)').matches;

  const target = (s) => $(`[data-zone="${s.on}"]`, root);
  function place(animate = true) {
    if (i < 0) return;
    const el = target(TRACE[i]);
    const m = map.getBoundingClientRect();
    const r = el.getBoundingClientRect();
    const isLink = TRACE[i].on.startsWith('link');
    const x = isLink ? r.left + r.width / 2 - 23 : r.right - 70;
    const y = isLink ? r.top + r.height / 2 - 23 : r.top + 14;
    packet.style.transition = animate && !reducedMotion() ? '' : 'none';
    packet.style.transform = `translate(${x - m.left}px, ${y - m.top}px)`;
  }

  function show(n) {
    i = Math.max(0, Math.min(TRACE.length - 1, n));
    const s = TRACE[i];
    const hints = s.topics || (s.topic ? [s.topic] : []);
    $$('[data-zone]', root).forEach((z) => z.classList.toggle('is-active', z.dataset.zone === s.on));
    $$('.chip', root).forEach((c) => c.classList.toggle('is-hint', hints.some((h) => c.getAttribute('href') === `#/sheet/${h}`)));
    dots.forEach((d, j) => { d.classList.toggle('on', j < i); d.classList.toggle('now', j === i); });
    box.dataset.kind = s.kind;
    packet.dataset.kind = s.kind;
    packet.hidden = false;
    plabel.textContent = KIND[s.kind];
    const topicLinks = hints.map((h) => TOPIC_NAME[h]).filter(Boolean)
      .map((t) => `<a class="trace-topic z-${t.zone}" href="#/sheet/${t.id}">${esc(t.short)} <small>L${t.lecture}</small></a>`).join('');
    text.innerHTML = `
      <p class="trace-step">Step ${i + 1} of ${TRACE.length}</p>
      <h3>${esc(s.t)}</h3>
      <p>${esc(s.c)}</p>
      ${s.wire ? `<pre class="trace-wire">${esc(s.wire)}</pre>` : ''}
      ${s.fail ? `<p class="trace-fail"><b>If this check is missing:</b> ${esc(s.fail)} ${topicLinks}</p>` : topicLinks ? `<p class="trace-fail">${topicLinks}</p>` : ''}`;
    back.disabled = i === 0;
    next.textContent = i === TRACE.length - 1 ? 'Start again' : 'Next';
    // On narrow screens the zones stack: put the explanation right under the active zone.
    if (narrow()) {
      target(s).after(box);
      box.scrollIntoView({ block: 'end', behavior: reducedMotion() ? 'auto' : 'smooth' });
    } else if (box.parentNode !== home) home.insertBefore(box, homeNext);
    place();
  }

  function close() {
    i = -1;
    packet.hidden = true;
    box.dataset.kind = 'idle';
    box.classList.remove('is-on');
    ctrl.hidden = true;
    start.hidden = false;
    $$('.is-active, .is-hint', root).forEach((z) => z.classList.remove('is-active', 'is-hint'));
    if (box.parentNode !== home) home.insertBefore(box, homeNext);
    text.innerHTML = '<p class="trace-idle">Press <strong>Follow one request</strong> to walk it through again.</p>';
    start.focus();
  }

  start.addEventListener('click', () => {
    ctrl.hidden = false; start.hidden = true; box.classList.add('is-on');
    place(false);
    show(0);
    next.focus();
  });
  next.addEventListener('click', () => show(i === TRACE.length - 1 ? 0 : i + 1));
  back.addEventListener('click', () => show(i - 1));
  $('[data-tclose]', box).addEventListener('click', close);
  box.addEventListener('keydown', (e) => {
    if (i < 0) return;
    if (e.key === 'ArrowRight') { e.preventDefault(); show(i + 1); }
    if (e.key === 'ArrowLeft') { e.preventDefault(); show(i - 1); }
    if (e.key === 'Escape') close();
  });
  // Phones fire resize while scrolling (the address bar), so only re-lay out when the layout really changes.
  let wasNarrow = narrow();
  window.addEventListener('resize', () => {
    if (i < 0) return;
    if (narrow() !== wasNarrow) { wasNarrow = narrow(); show(i); } else place(false);
  });
}
