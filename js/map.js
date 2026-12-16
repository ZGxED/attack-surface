// The main drawing: a schematic of one web system with detail callouts.
import { TOPICS } from './topics/index.js';
import { $, $$, esc, getDone, reducedMotion, sleep } from './lib/util.js';

// Callout bubble positions. `to` is where the leader line ends (omit for none).
// `comp` is the component that lights up together with the bubble.
const CALLOUTS = {
  boundaries: { x: 512, y: 150, comp: null },
  attacker:   { x: 418, y: 52, to: [395, 78], comp: 'attacker' },
  sqlmap:     { x: 470, y: 214, to: [440, 214], comp: 'attacker' },
  browser:    { x: 470, y: 770, to: [440, 755], comp: 'browser' },
  wire:       { x: 470, y: 545, to: [500, 486], comp: 'wire' },
  webserver:  { x: 660, y: 690, to: [660, 648], comp: 'webserver' },
  login:      { x: 1072, y: 362, comp: 'app' },
  gate:       { x: 1072, y: 472, comp: 'app' },
  fetcher:    { x: 1072, y: 582, comp: 'app' },
  query:      { x: 1072, y: 692, comp: 'app' },
  email:      { x: 1452, y: 80, to: [1422, 100], comp: 'email' },
  db:         { x: 1452, y: 560, to: [1422, 580], comp: 'db' },
  disk:       { x: 1188, y: 812, to: [1220, 812], comp: 'disk' },
  'disk-keys':{ x: 1552, y: 812, to: [1520, 812], comp: 'disk' },
};

// One ordinary request, following Lecture 1's "walk through one request".
const TRACE = [
  { at: [250, 470], comp: 'browser', t: 'Browser', c: 'The browser sends the session cookie and a request for the grades page.' },
  { at: [515, 470], comp: 'wire', t: 'Network', c: 'The request crosses boundary B1 inside HTTPS. From here on, everything the browser sent is untrusted input.' },
  { at: [660, 470], comp: 'webserver', t: 'Web server', c: 'TLS ends here and the request is passed to the application.' },
  { at: [960, 360], comp: 'app', t: 'Authentication', c: 'The server validates the session and identifies the student: who are you?' },
  { at: [960, 470], comp: 'app', t: 'Authorization', c: 'The server checks permission for the requested record: may you do this action on this object?' },
  { at: [960, 690], comp: 'app', t: 'Query', c: 'A parameterized query asks the database for that student’s rows only.' },
  { at: [1320, 600], comp: 'db', t: 'Database', c: 'Crossing boundary B2, the database returns the authorized data.' },
  { at: [960, 690], comp: 'app', t: 'Encode', c: 'The server encodes the result for the HTML page it is building.' },
  { at: [250, 470], comp: 'browser', t: 'Response', c: 'The HTTPS response arrives. Security checks followed the data the whole way.' },
];

function svgMarkup() {
  const done = getDone();
  const bubbles = [];
  for (const t of TOPICS) {
    for (const spot of t.spots) {
      const c = CALLOUTS[spot];
      if (!c) continue;
      const cls = ['callout', done.has(t.id) ? 'is-done' : '', t.ready ? '' : 'is-soon'].join(' ');
      bubbles.push(`
        <a class="${cls}" href="#/sheet/${t.id}" data-topic="${t.id}" data-comp="${c.comp || ''}"
           aria-label="Detail ${t.letter}: ${esc(t.title)} (Lecture ${t.lecture})">
          ${c.to ? `<line class="leader" x1="${c.x}" y1="${c.y}" x2="${c.to[0]}" y2="${c.to[1]}"/>` : ''}
          <circle class="bubble" cx="${c.x}" cy="${c.y}" r="21"/>
          <text x="${c.x}" y="${c.y + 1}">${t.letter}</text>
          <circle class="tick" cx="${c.x + 16}" cy="${c.y - 16}" r="6"/>
        </a>`);
    }
  }

  return `
<svg class="map-svg" viewBox="0 0 1600 880" role="img" aria-labelledby="map-title map-desc">
  <title id="map-title">Blueprint of a web system</title>
  <desc id="map-desc">An attacker and a user's browser on the left, connected over HTTPS to a web server and an application.
  The application talks to an email provider, an internal service and a database, which sits on an encrypted disk.
  Lettered callouts link to the detail sheet for each topic.</desc>
  <defs>
    <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="#DCEBF7"/></marker>
    <marker id="arrow-dim" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="#7FA8CC"/></marker>
    <marker id="arrow-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse">
      <path d="M0 0 L10 5 L0 10 z" fill="#FF7A66"/></marker>
    <pattern id="hatch" width="8" height="8" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
      <line x1="0" y1="0" x2="0" y2="8" stroke="rgba(220,235,247,.18)" stroke-width="2"/></pattern>
    <filter id="glow" x="-100%" y="-100%" width="300%" height="300%">
      <feGaussianBlur stdDeviation="5" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
  </defs>

  <!-- trust zones -->
  <rect class="zone" x="22" y="22" width="460" height="836"/>
  <text class="zone-lbl" x="40" y="846">UNTRUSTED: ANYONE'S DEVICE</text>
  <rect class="zone" x="545" y="232" width="1033" height="626"/>
  <text class="zone-lbl" x="562" y="846">UNIVERSITY SYSTEMS</text>
  <rect class="zone" x="1160" y="22" width="418" height="178"/>
  <text class="zone-lbl" x="1176" y="188">EXTERNAL SERVICE</text>

  <!-- trust boundaries (Lecture 1, B1–B3) -->
  <g class="boundaries" data-comp="boundaries">
    <path class="boundary" d="M512 30 V850"/>
    <text class="lbl-xs" x="520" y="46">B1</text>
    <text class="lbl-xs" x="520" y="62">public input</text>
    <path class="boundary" d="M1168 250 V850"/>
    <text class="lbl-xs" x="1176" y="270">B2</text>
    <text class="lbl-xs" x="1176" y="286">privileged data</text>
    <path class="boundary" d="M780 214 H1570"/>
    <text class="lbl-xs" x="790" y="206">B3 third-party dependency</text>
  </g>

  <!-- ATTACKER -->
  <g class="component" data-comp="attacker">
    <rect class="hit" x="60" y="70" width="380" height="190"/>
    <rect class="ink-fill" x="60" y="78" width="380" height="170"/>
    <path class="ink" d="M60 104 H440"/>
    <circle class="ink-thin" cx="78" cy="91" r="5"/><circle class="ink-thin" cx="94" cy="91" r="5"/>
    <text class="lbl" x="112" y="99" style="font-size:18px">Attacker’s terminal</text>
    <g style="font-family:var(--f-code)">
      <text class="lbl-sm" x="76" y="136" style="font-family:'JetBrains Mono',monospace;font-size:13px">$ site:example.edu inurl:admin</text>
      <text class="lbl-sm" x="76" y="162" style="font-family:'JetBrains Mono',monospace;font-size:13px">$ katana -u $BASE -d 1</text>
      <text class="lbl-sm" x="76" y="188" style="font-family:'JetBrains Mono',monospace;font-size:13px">$ ffuf -u $BASE/FUZZ -w common.txt</text>
      <text class="lbl-sm" x="76" y="214" style="font-family:'JetBrains Mono',monospace;font-size:13px">$ sqlmap -r request.txt -p findUser</text>
    </g>
  </g>
  <path d="M440 236 C 500 250, 540 330, 578 392" fill="none" stroke="#FF7A66" stroke-width="2" stroke-dasharray="8 6" marker-end="url(#arrow-red)"/>
  <text class="lbl-xs" x="548" y="300" style="fill:#FFA394">crafted</text><text class="lbl-xs" x="548" y="316" style="fill:#FFA394">requests</text>

  <!-- BROWSER -->
  <g class="component" data-comp="browser">
    <rect class="hit" x="60" y="320" width="380" height="490"/>
    <rect class="ink-fill" x="60" y="330" width="380" height="470"/>
    <path class="ink" d="M60 362 H440"/>
    <path class="ink-thin" d="M72 362 V340 H190 V362"/>
    <text class="lbl-xs" x="82" y="356">Student portal</text>
    <rect class="ink-thin" x="76" y="374" width="348" height="26"/>
    <text class="lbl-xs" x="86" y="392">https://portal.example.edu/grades</text>
    <text class="lbl" x="80" y="436">Browser</text>
    <text class="lbl-sm" x="80" y="460">runs JavaScript, keeps local state</text>
    <!-- DOM tree -->
    <g class="ink-thin">
      <rect x="100" y="492" width="70" height="28"/><rect x="100" y="556" width="70" height="28"/>
      <rect x="200" y="556" width="70" height="28"/><rect x="300" y="556" width="90" height="28"/>
      <rect x="200" y="620" width="70" height="28"/>
      <path d="M135 520 V540 H345 V556 M135 540 V556 M235 540 V556 M235 584 V620"/>
    </g>
    <text class="lbl-xs" x="114" y="511">html</text><text class="lbl-xs" x="116" y="575">head</text>
    <text class="lbl-xs" x="216" y="575">body</text><text class="lbl-xs" x="314" y="575">script</text>
    <text class="lbl-xs" x="222" y="639">p</text>
    <text class="lbl-xs" x="290" y="510">the DOM: the live page</text>
    <!-- cookie jar -->
    <path class="ink-thin" d="M92 700 h80 v62 h-80 z M100 692 h64 v8 h-64 z"/>
    <circle class="ink-thin" cx="120" cy="730" r="9"/><circle class="ink-thin" cx="146" cy="742" r="7"/>
    <text class="lbl-sm" x="186" y="724">session cookie</text>
    <text class="lbl-xs" x="186" y="744">HttpOnly, Secure, SameSite</text>
  </g>

  <!-- NETWORK -->
  <g class="component" data-comp="wire">
    <rect class="hit" x="440" y="452" width="140" height="40"/>
    <path class="flow" d="M440 462 H578"/>
    <path class="flow" d="M578 480 H442"/>
    <rect x="501" y="456" width="22" height="18" fill="#0A2B4E" stroke="#DCEBF7" stroke-width="1.5"/>
    <path d="M505 456 v-6 a7 7 0 0 1 14 0 v6" fill="none" stroke="#DCEBF7" stroke-width="1.5"/>
    <text class="lbl-xs" x="522" y="508">HTTPS</text>
  </g>

  <!-- WEB SERVER / PROXY -->
  <g class="component" data-comp="webserver">
    <rect class="hit" x="580" y="370" width="160" height="280"/>
    <rect class="ink-fill" x="580" y="380" width="160" height="268"/>
    <text class="lbl" x="594" y="410" style="font-size:19px">Web server</text>
    <text class="lbl-xs" x="594" y="428">and proxy</text>
    <g class="ink-thin">
      <rect x="592" y="444" width="136" height="40"/><rect x="592" y="494" width="136" height="40"/>
      <rect x="592" y="544" width="136" height="40"/><rect x="592" y="594" width="136" height="40"/>
    </g>
    <text class="lbl-xs" x="602" y="469">TLS termination</text>
    <text class="lbl-xs" x="602" y="519">error pages</text>
    <text class="lbl-xs" x="602" y="569">files, /backup/</text>
    <text class="lbl-xs" x="602" y="619">response headers</text>
  </g>
  <path class="flow" d="M740 470 H798"/>

  <!-- APPLICATION -->
  <g class="component" data-comp="app">
    <rect class="hit" x="800" y="290" width="320" height="480"/>
    <rect class="ink-fill" x="800" y="292" width="320" height="476"/>
    <text class="lbl" x="816" y="320">Application</text>
    <text class="lbl-xs" x="930" y="320">business rules, checks</text>
    <g class="ink-thin">
      <rect x="816" y="334" width="288" height="56"/>
      <rect x="816" y="444" width="288" height="56"/>
      <rect x="816" y="554" width="288" height="56"/>
      <rect x="816" y="664" width="288" height="56"/>
      <path d="M960 390 V444 M960 500 V554 M960 610 V664" stroke-dasharray="3 4"/>
    </g>
    <text class="lbl-sm" x="830" y="360" style="fill:#DCEBF7">Login, MFA and sessions</text>
    <text class="lbl-xs" x="830" y="378">who are you?</text>
    <text class="lbl-sm" x="830" y="470" style="fill:#DCEBF7">Access check</text>
    <text class="lbl-xs" x="830" y="488">may you do this to this object?</text>
    <text class="lbl-sm" x="830" y="580" style="fill:#DCEBF7">Document fetcher</text>
    <text class="lbl-xs" x="830" y="598">the server makes its own requests</text>
    <text class="lbl-sm" x="830" y="690" style="fill:#DCEBF7">Query builder</text>
    <text class="lbl-xs" x="830" y="708">turns input into SQL</text>
  </g>

  <!-- EMAIL -->
  <g class="component" data-comp="email">
    <rect class="hit" x="1220" y="56" width="200" height="110"/>
    <rect class="ink-fill" x="1220" y="64" width="200" height="96"/>
    <path class="ink-thin" d="M1236 82 h44 v30 h-44 z M1236 82 l22 16 l22 -16"/>
    <text class="lbl" x="1292" y="98" style="font-size:19px">Email provider</text>
    <text class="lbl-xs" x="1292" y="118">delivers reset links</text>
  </g>
  <path class="flow-dim" d="M1000 334 C 1000 220, 1100 112, 1216 112"/>
  <text class="lbl-xs" x="1112" y="160">reset link</text>

  <!-- INTERNAL SERVICE -->
  <rect class="zone" x="1196" y="296" width="236" height="140" style="stroke-dasharray:6 4"/>
  <text class="lbl-xs" x="1206" y="428">internal network only</text>
  <g class="component" data-comp="internal">
    <rect class="hit" x="1216" y="310" width="200" height="100"/>
    <rect class="ink-fill" x="1216" y="312" width="200" height="96"/>
    <text class="lbl" x="1232" y="342" style="font-size:19px">Internal service</text>
    <text class="lbl-xs" x="1232" y="364" style="font-family:'JetBrains Mono',monospace;font-size:12px">resource:8081</text>
    <text class="lbl-xs" x="1232" y="384" style="font-family:'JetBrains Mono',monospace;font-size:12px">/internal/report</text>
  </g>
  <path class="flow-dim" d="M1104 582 C 1150 582, 1160 380, 1212 370"/>
  <text class="lbl-xs" x="1120" y="520" transform="rotate(-70 1130 520)">GET url</text>

  <!-- DATABASE -->
  <g class="component" data-comp="db">
    <rect class="hit" x="1216" y="480" width="210" height="240"/>
    <path class="ink-fill" d="M1220 510 a100 22 0 0 1 200 0 v180 a100 22 0 0 1 -200 0 z"/>
    <path class="ink" d="M1220 510 a100 22 0 0 0 200 0"/>
    <path class="ink-thin" d="M1220 560 a100 22 0 0 0 200 0"/>
    <text class="lbl" x="1290" y="556" style="font-size:19px">DBMS</text>
    <text class="lbl-xs" x="1246" y="612">logins</text>
    <text class="lbl-xs" x="1330" y="612">grades</text>
    <text class="lbl-xs" x="1246" y="642">password verifiers</text>
    <text class="lbl-xs" x="1246" y="672" style="font-family:'JetBrains Mono',monospace;font-size:11px">$argon2id$v=19$m=19456…</text>
  </g>
  <path class="flow" d="M1104 690 C 1150 690, 1170 640, 1216 630"/>
  <text class="lbl-xs" x="1128" y="660">SQL</text>

  <!-- DISK -->
  <path class="ink-thin" d="M1320 712 V770" stroke-dasharray="3 4"/>
  <g class="component" data-comp="disk">
    <rect class="hit" x="1220" y="770" width="300" height="80"/>
    <rect class="ink-fill" x="1220" y="776" width="300" height="70"/>
    <g class="ink-thin">
      <path d="M1258 776 v70 M1296 776 v70 M1334 776 v70 M1372 776 v70 M1410 776 v70 M1448 776 v70 M1486 776 v70"/>
    </g>
    <rect class="hatch" x="1221" y="777" width="298" height="68"/>
    <text class="lbl-sm" x="1232" y="868" style="fill:#DCEBF7">Disk, encrypted sector by sector</text>
  </g>

  <!-- callouts -->
  ${bubbles.join('')}

  <!-- travelling request -->
  <circle class="packet" r="9" cx="-50" cy="-50" aria-hidden="true"/>
</svg>`;
}

export function renderMap(container) {
  container.innerHTML = `
  <p class="pan-hint">Swipe sideways to see the whole drawing, or use the index below.</p>
  <div class="map-wrap">
    ${svgMarkup()}
    <div class="callout-tip" role="status" aria-live="polite"></div>
  </div>
  <div class="map-toolbar">
    <div class="legend" aria-label="Legend">
      <span><i class="l-normal"></i>normal data flow</span>
      <span><i class="l-attack"></i>attacker</span>
      <span><i class="l-fix"></i>repair</span>
      <span><i class="l-boundary"></i>trust boundary</span>
    </div>
    <span class="spacer"></span>
    <button class="btn" type="button" data-trace>Trace one request</button>
  </div>
  <p class="trace-caption" aria-live="polite">Click a lettered bubble to open its detail sheet, or trace one ordinary request through the system first.</p>`;

  wireCallouts(container);
  wireTrace(container);
}

function wireCallouts(root) {
  const wrap = $('.map-wrap', root);
  const tip = $('.callout-tip', root);
  const svg = $('svg', root);

  const light = (comp, on) => {
    if (!comp) return;
    $$(`.component[data-comp="${comp}"]`, svg).forEach((g) => g.classList.toggle('is-lit', on));
  };

  $$('.callout', svg).forEach((a) => {
    const t = TOPICS.find((x) => x.id === a.dataset.topic);
    const show = () => {
      a.classList.add('is-lit');
      light(a.dataset.comp, true);
      tip.innerHTML = `${esc(t.title)}<small>Lecture ${t.lecture}${t.ready ? '' : ' (sheet coming soon)'}</small>`;
      const b = a.querySelector('circle.bubble').getBoundingClientRect();
      const w = wrap.getBoundingClientRect();
      let left = b.left - w.left + b.width + 8;
      if (left + 260 > w.width) left = b.left - w.left - 270;
      tip.style.left = `${Math.max(4, left)}px`;
      tip.style.top = `${b.top - w.top - 6}px`;
      tip.classList.add('is-on');
    };
    const hide = () => {
      a.classList.remove('is-lit');
      light(a.dataset.comp, false);
      tip.classList.remove('is-on');
    };
    a.addEventListener('mouseenter', show);
    a.addEventListener('focus', show);
    a.addEventListener('mouseleave', hide);
    a.addEventListener('blur', hide);
  });

  // Hovering a component lights its bubbles too.
  $$('.component', svg).forEach((g) => {
    const comp = g.dataset.comp;
    const bubbles = $$(`.callout[data-comp="${comp}"]`, svg);
    g.addEventListener('mouseenter', () => { g.classList.add('is-lit'); bubbles.forEach((b) => b.classList.add('is-lit')); });
    g.addEventListener('mouseleave', () => { g.classList.remove('is-lit'); bubbles.forEach((b) => b.classList.remove('is-lit')); });
    g.addEventListener('click', () => { if (bubbles[0]) bubbles[0].dispatchEvent(new MouseEvent('click', { bubbles: true })); });
  });
}

function wireTrace(root) {
  const btn = $('[data-trace]', root);
  const cap = $('.trace-caption', root);
  const svg = $('svg', root);
  const dot = $('.packet', svg);
  let running = false;

  const moveTo = (from, to, ms) => new Promise((resolve) => {
    if (reducedMotion()) { dot.setAttribute('cx', to[0]); dot.setAttribute('cy', to[1]); return resolve(); }
    const start = performance.now();
    const step = (now) => {
      const k = Math.min(1, (now - start) / ms);
      const e = k < 0.5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2;
      dot.setAttribute('cx', from[0] + (to[0] - from[0]) * e);
      dot.setAttribute('cy', from[1] + (to[1] - from[1]) * e);
      k < 1 ? requestAnimationFrame(step) : resolve();
    };
    requestAnimationFrame(step);
  });

  btn.addEventListener('click', async () => {
    if (running) return;
    running = true; btn.disabled = true;
    let prev = TRACE[0].at;
    for (let i = 0; i < TRACE.length; i++) {
      const s = TRACE[i];
      $$('.component', svg).forEach((g) => g.classList.toggle('is-lit', g.dataset.comp === s.comp));
      cap.innerHTML = `<strong>${i + 1} of ${TRACE.length}: ${s.t}</strong>${s.c}`;
      await moveTo(prev, s.at, i === 0 ? 1 : 900);
      prev = s.at;
      await sleep(reducedMotion() ? 2600 : 1700);
    }
    $$('.component', svg).forEach((g) => g.classList.remove('is-lit'));
    dot.setAttribute('cx', -50); dot.setAttribute('cy', -50);
    cap.innerHTML = '<strong>That was the safe path.</strong>Every lettered bubble marks a place where one of these steps can fail. Open one to see how.';
    btn.textContent = 'Trace it again';
    btn.disabled = false; running = false;
  });
}

// Small locator thumbnail used at the top of each sheet.
const LOC = {
  attacker: [60, 78, 380, 170], browser: [60, 330, 380, 470], wire: [440, 452, 140, 40],
  webserver: [580, 380, 160, 268], app: [800, 292, 320, 476], email: [1220, 64, 200, 96],
  db: [1220, 488, 200, 224], disk: [1220, 776, 300, 70], internal: [1216, 312, 200, 96],
};
export function locatorSVG(topic) {
  const comps = new Set(topic.spots.map((s) => CALLOUTS[s]?.comp).filter(Boolean));
  const boxes = Object.entries(LOC).map(([k, [x, y, w, h]]) =>
    `<rect class="loc-box ${comps.has(k) ? 'loc-on' : ''}" x="${x}" y="${y}" width="${w}" height="${h}"/>`).join('');
  return `<svg class="locator" viewBox="0 0 1600 880" aria-hidden="true">${boxes}</svg>`;
}
