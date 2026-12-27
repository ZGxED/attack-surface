// Shared layout for every topic sheet (simple first, deep on demand):
//   hero → Follow the request (journey: normal, attack, fix) → Try it (guided lab) → For the exam (folded) → Deep dive (folded) → memory line
import { TOPICS, ZONES } from '../topics/index.js';
import { character } from './characters.js';
import { journeyHTML, mountJourney } from './journey.js';
import { $, $$, esc, getDone, setDone, getConf, setConf, CONF_LEVELS } from './util.js';
import { connectionsHTML } from '../connections.js';
import { hasQuiz, quizCount } from '../questions.js';

const ZONE_CHAR = { start: 'student', attacker: 'attacker', client: 'student', server: 'server', internal: 'database', crypto: 'service' };

export function renderSheetShell(main, topic) {
  const z = ZONES[topic.zone];
  main.innerHTML = `
  <article class="sheet z-${topic.zone}">
    <nav class="sheet-nav" aria-label="Sheet navigation">
      <a href="#/">Back to the map</a>
      <span class="zone-pill">${z.name}</span>
    </nav>
    <header class="sheet-hero">
      <div>
        <h1>${esc(topic.title)}</h1>
        <p class="meta">${topic.refLabel || ('Lecture ' + topic.lecture)}, ${esc(z.name.toLowerCase())}: ${esc(z.tag)}</p>
        <p class="lead">${esc(topic.blurb)}</p>
      </div>
      <div class="chars" aria-hidden="true">
        ${topic.zone !== 'attacker' ? character('attacker', 'sly', { size: 92 }) : ''}
        ${character(ZONE_CHAR[topic.zone], 'worried', { size: 92 })}
      </div>
    </header>
    <div class="sheet-body"></div>
  </article>`;
  return $('.sheet-body', main);
}

const openSection = (s) => `<section class="block" id="sec-${s.id}" aria-labelledby="b-${s.id}">
      <div class="block-head"><h2 id="b-${s.id}">${s.title}</h2><span class="level level--easy">everyone</span><span class="aside">${s.aside}</span></div>
      ${s.html}
    </section>`;

/**
 * spec = {
 *   journey: see journey.js: the request drawn hop by hop, normal / attack / fixed, with speech bubbles
 *   before: [{ id, title, aside, html, mount?(el) }],   // optional: open sections above the journey
 *   after:  same as before, but below Try it
 *   tryIt:  { intro?, html, mount?(el) },
 *   exam:   [{ key, title, sub, html, mount?(el) }],   // Observe, Explain, Repair, Verify
 *   deep:   { html, mount?(el) },
 *   memory: string,
 * }
 */
export function buildSheet(body, topic, spec) {
  const steps = spec.exam;
  const before = spec.before || [], after = spec.after || [];
  body.innerHTML = `
    ${before.map(openSection).join('')}
    <section class="block" aria-labelledby="b-journey">
      <div class="block-head"><h2 id="b-journey">Follow the request</h2><span class="level level--easy">everyone</span><span class="aside">${spec.journey.aside || 'The normal way first, then the attack, then the fix'}</span></div>
      ${spec.journey.variants ? `<div class="j-variants">
        <span class="j-variants-lbl">${esc(spec.journey.variantLabel || 'Type')}</span>
        <div class="mode-switch" role="group" aria-label="${esc(spec.journey.variantLabel || 'Type')}">${spec.journey.variants.map((v, i) => `<button type="button" data-variant="${i}" aria-pressed="${i === 0}">${esc(v.label)}</button>`).join('')}</div>
        <p class="j-variant-note">${spec.journey.variants[0].note || ''}</p>
      </div>` : ''}
      <div class="journey-wrap">${journeyHTML(spec.journey.variants ? spec.journey.variants[0].spec : spec.journey)}</div>
    </section>

    <section class="block" aria-labelledby="b-try">
      <div class="block-head"><h2 id="b-try">Try it yourself</h2><span class="level level--easy">everyone</span><span class="aside">${spec.tryIt.intro || 'Follow the steps, nothing can break'}</span></div>
      <div class="try-body">${spec.tryIt.html}</div>
    </section>
    ${after.map(openSection).join('')}

    <details class="fold block" data-fold="exam">
      <summary><h2>For the exam</h2><span class="level level--exam">lecture ${topic.lecture}</span><span class="aside">${steps.map((x) => x.title).join(' → ')}, in the order of the slides</span><span class="chev" aria-hidden="true">+</span></summary>
      <div class="fold-body">
        <div class="stepper" role="tablist" aria-label="Lecture steps">
          ${steps.map((s, i) => `
            <button role="tab" type="button" id="tab-${s.key}" aria-controls="panel-${s.key}" aria-selected="${i === 0}" tabindex="${i === 0 ? 0 : -1}">
              <span class="n">${i + 1}</span><span>${s.title}<small>${s.sub}</small></span>
            </button>`).join('')}
        </div>
        ${steps.map((s, i) => `
          <div class="step-panel" role="tabpanel" id="panel-${s.key}" aria-labelledby="tab-${s.key}" ${i ? 'hidden' : ''}>
            ${s.html}
            ${i < steps.length - 1 ? `<div class="step-next"><button class="btn" type="button" data-goto="${i + 1}">Next: ${steps[i + 1].title}</button></div>` : ''}
          </div>`).join('')}
        ${hasQuiz(topic.lecture) ? `<p class="exam-practise"><a class="btn btn--primary" href="#/quiz/${topic.lecture}">Practise ${quizCount(topic.lecture)} question${quizCount(topic.lecture) === 1 ? '' : 's'} on this lecture →</a></p>` : ''}
      </div>
    </details>

    <details class="fold" data-fold="deep">
      <summary><h2>Deep dive</h2><span class="level level--deep">advanced</span><span class="aside">Common mistakes, discussion questions, beyond the lecture</span><span class="chev" aria-hidden="true">+</span></summary>
      <div class="fold-body deep-body">${deepHTML(spec.deep)}</div>
    </details>

    ${connectionsHTML(topic.id) ? `<details class="fold" data-fold="cx">
      <summary><h2>Connections</h2><span class="level level--easy">everyone</span><span class="aside">Where this lecture’s ideas come back in other lectures</span><span class="chev" aria-hidden="true">+</span></summary>
      <div class="fold-body">${connectionsHTML(topic.id)}</div>
    </details>` : ''}

    <div class="memory" role="note" aria-label="Memory line">
      <span class="m-tag">Remember</span>
      <p class="m-line">${spec.memory}</p>
    </div>

    <div class="sheet-foot">
      <button class="btn done-toggle" type="button" aria-pressed="false">Mark as studied</button>
      <div class="conf" role="group" aria-label="How sure are you about this lecture?">
        <span class="conf-lbl">How sure are you?</span>
        ${CONF_LEVELS.map(([v, l]) => `<button type="button" class="conf-btn" data-conf="${v}" aria-pressed="false">${l}</button>`).join('')}
      </div>
      <span class="spacer"></span>
      ${nextLink(topic)}
    </div>`;

  if (spec.journey.variants) {
    const wrap = $('.journey-wrap', body);
    const pick = (i) => {
      const v = spec.journey.variants[i];
      $$('[data-variant]', body).forEach((b) => b.setAttribute('aria-pressed', String(Number(b.dataset.variant) === i)));
      $('.j-variant-note', body).innerHTML = v.note || '';
      wrap.innerHTML = journeyHTML(v.spec);
      mountJourney(wrap, v.spec);
    };
    $$('[data-variant]', body).forEach((b) => b.addEventListener('click', () => pick(Number(b.dataset.variant))));
    mountJourney(wrap, spec.journey.variants[0].spec);
  } else {
    mountJourney($('.journey-wrap', body), spec.journey);
  }
  [...before, ...after].forEach((s) => s.mount?.($(`#sec-${s.id}`, body)));
  spec.tryIt.mount?.($('.try-body', body));

  // Labs inside folded sections start only when first opened.
  const exam = $('[data-fold="exam"]', body);
  let examReady = false;
  exam.addEventListener('toggle', () => {
    if (exam.open && !examReady) { examReady = true; steps.forEach((s) => s.mount?.($(`#panel-${s.key}`, body))); }
  });
  const deep = $('[data-fold="deep"]', body);
  let deepReady = false;
  body.addEventListener('click', (e) => {
    const b = e.target.closest('.qa-btn');
    if (!b) return;
    const open = b.getAttribute('aria-expanded') === 'true';
    b.setAttribute('aria-expanded', String(!open));
    b.nextElementSibling.hidden = open;
    b.textContent = open ? 'Show answer' : 'Hide answer';
  });
  deep.addEventListener('toggle', () => { if (deep.open && !deepReady) { deepReady = true; spec.deep.mount?.($('.deep-body', body)); } });

  wireStepper(body);
  wireDone(body, topic);
  wireConf(body, topic);
}

function wireConf(body, topic) {
  const btns = $$('[data-conf]', body);
  const paint = () => { const v = getConf()[topic.id]; btns.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.conf === v))); };
  btns.forEach((b) => b.addEventListener('click', () => {
    setConf(topic.id, getConf()[topic.id] === b.dataset.conf ? null : b.dataset.conf);
    paint();
  }));
  paint();
}

function nextLink(topic) {
  const i = TOPICS.indexOf(topic);
  const next = TOPICS.slice(i + 1).find((t) => t.ready) || TOPICS.find((t) => t.ready && t !== topic);
  return next ? `<a class="btn" href="#/sheet/${next.id}">Next topic: ${esc(next.short)}</a>` : '<a class="btn" href="#/">Back to the map</a>';
}

function wireStepper(body) {
  const tabs = $$('.stepper [role="tab"]', body);
  const select = (i, focus) => {
    tabs.forEach((t, j) => {
      t.setAttribute('aria-selected', i === j);
      t.tabIndex = i === j ? 0 : -1;
      $(`#${t.getAttribute('aria-controls')}`, body).hidden = i !== j;
    });
    if (focus) tabs[i].focus();
  };
  tabs.forEach((t, i) => {
    t.addEventListener('click', () => select(i));
    t.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight') select((i + 1) % tabs.length, true);
      if (e.key === 'ArrowLeft') select((i - 1 + tabs.length) % tabs.length, true);
    });
  });
  $$('[data-goto]', body).forEach((b) => b.addEventListener('click', () => {
    select(Number(b.dataset.goto), true);
    $('.stepper', body).scrollIntoView({ block: 'start' });
  }));
}

function wireDone(body, topic) {
  const btn = $('.done-toggle', body);
  const paint = () => {
    const on = getDone().has(topic.id);
    btn.setAttribute('aria-pressed', on);
    btn.textContent = on ? '✓ Studied' : 'Mark as studied';
  };
  btn.addEventListener('click', () => { setDone(topic.id, !getDone().has(topic.id)); paint(); });
  paint();
}

// ---- content helpers used by topic modules ----
export const note = (title, html, kind = '') =>
  `<div class="note ${kind ? `note--${kind}` : ''}"><span class="note-t">${title}</span>${html}</div>`;

export const code = (src, kind = '', label = '') =>
  `${label ? `<div class="code-label code-label--${kind === 'bad' ? 'bad' : 'good'}">${label}</div>` : ''}<pre class="code ${kind ? `code--${kind}` : ''}"><code>${src}</code></pre>`;

export const mistakes = (items) =>
  `<ul class="mistakes">${items.map(([t, d]) => `<li><strong>${t}</strong><span>${d}</span></li>`).join('')}</ul>`;

// Tap-to-reveal questions: [{ q, a, ref?, suggested? }]. No scores, no timer: active recall only.
export const qa = (items) => `<ol class="qa-list">${items.map((x) => `
  <li class="qa">
    <p class="qa-q">${x.q}${x.ref ? ` <span class="qa-ref">${x.ref}</span>` : ''}</p>
    <button class="btn btn--small qa-btn" type="button" aria-expanded="false">Show answer</button>
    <div class="qa-a" hidden>${x.suggested ? '<small>Suggested answer, from the slides</small>' : ''}${x.a}</div>
  </li>`).join('')}</ol>`;

// Deep dive, the same three parts on every sheet.
// deep = { mistakes: [[t, d]], after?, questions?: [...qa], noQuestions?, beyond?, mount? }
function deepHTML(d) {
  if (d.html) return d.html;
  return `
    <h3 class="deep-h">Common Mistakes</h3>
    <p class="deep-note">Reasoning errors and easily confused ideas that students make. These are not errors in the slides.</p>
    ${mistakes(d.mistakes)}${d.after || ''}
    <h3 class="deep-h">Discussion Questions</h3>
    ${d.questions?.length
      ? `<p class="deep-note">From the lecture. Say your answer first, then reveal it.</p>${qa(d.questions)}`
      : `<p class="deep-note">${d.noQuestions || 'This lecture ends without discussion questions.'}</p>`}
    ${d.beyond ? `<h3 class="deep-h">Beyond the Lecture</h3><p class="deep-note">Extra detail and context. Where something comes from the slides, the slide is named.</p>${d.beyond}` : ''}`;
}
