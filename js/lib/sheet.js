// Shared layout for every detail sheet:
//   head → beginner picture → Observe/Explain/Repair/Verify → deep dive → memory line
import { TOPICS } from '../topics/index.js';
import { $, $$, esc, getDone, setDone } from './util.js';

export function renderSheetShell(main, topic, locator) {
  main.innerHTML = `
  <article class="sheet">
    <nav class="sheet-nav" aria-label="Sheet navigation">
      <a href="#/">Back to the drawing</a>
      <span class="crumb">Detail ${topic.letter} of ${TOPICS.length}</span>
      <span class="spacer"></span>
      ${locator}
    </nav>
    <header class="sheet-head">
      <div class="big-bubble" aria-hidden="true">${topic.letter}</div>
      <div>
        <h1>${esc(topic.title)}</h1>
        <p class="meta" style="margin:0">Lecture ${topic.lecture}, drawn at: ${esc(topic.where)}</p>
      </div>
    </header>
    <div class="sheet-body"></div>
  </article>`;
  return $('.sheet-body', main);
}

/**
 * spec = {
 *   lead: html,
 *   picture: { title, html, mount?(el) },
 *   steps: [{ key, title, sub, html, mount?(el) }]  // Observe, Explain, Repair, Verify
 *   deep: { html, mount?(el) },
 *   memory: string,
 * }
 */
export function buildSheet(body, topic, spec) {
  const steps = spec.steps;
  body.innerHTML = `
    <p class="sheet-lead">${spec.lead}</p>

    <section class="part" aria-labelledby="pic-h">
      <div class="part-head"><h2 id="pic-h">${spec.picture.title || 'The picture'}</h2><span class="aside">Start here if this topic is new to you</span></div>
      <div class="pic-body">${spec.picture.html}</div>
    </section>

    <section class="part" aria-labelledby="steps-h">
      <div class="part-head"><h2 id="steps-h">The lecture, step by step</h2><span class="aside">Try the attack, understand it, fix it, prove the fix</span></div>
      <div class="stepper" role="tablist" aria-label="Lecture steps">
        ${steps.map((s, i) => `
          <button role="tab" id="tab-${s.key}" aria-controls="panel-${s.key}" aria-selected="${i === 0}" tabindex="${i === 0 ? 0 : -1}">
            <span class="n">${i + 1}</span><span>${s.title}<small>${s.sub}</small></span>
          </button>`).join('')}
      </div>
      ${steps.map((s, i) => `
        <div class="step-panel" role="tabpanel" id="panel-${s.key}" aria-labelledby="tab-${s.key}" ${i ? 'hidden' : ''}>
          ${s.html}
          ${i < steps.length - 1 ? `<div class="step-next"><button class="btn" type="button" data-goto="${i + 1}">Next: ${steps[i + 1].title}</button></div>` : ''}
        </div>`).join('')}
    </section>

    <details class="deep">
      <summary><h2>Deep dive</h2><span class="aside">Exam traps, edge cases and common reasoning mistakes</span><span class="chev" aria-hidden="true">+</span></summary>
      <div class="deep-body">${spec.deep.html}</div>
    </details>

    <div class="memory" role="note" aria-label="Memory line">
      <span class="m-tag">Memory line</span>
      <p class="m-line" style="margin:0;max-width:none">${spec.memory}</p>
    </div>

    <div class="sheet-foot">
      <button class="btn btn--amber done-toggle" type="button" aria-pressed="false">Mark this sheet as studied</button>
      <span class="spacer"></span>
      ${nextLink(topic)}
    </div>`;

  // picture / steps / deep may need live behaviour
  spec.picture.mount?.($('.pic-body', body));
  steps.forEach((s) => s.mount?.($(`#panel-${s.key}`, body)));
  spec.deep.mount?.($('.deep-body', body));

  wireStepper(body);
  wireDone(body, topic);
}

function nextLink(topic) {
  const i = TOPICS.indexOf(topic);
  const next = TOPICS.slice(i + 1).find((t) => t.ready) || TOPICS.find((t) => t.ready && t !== topic);
  return next ? `<a class="btn" href="#/sheet/${next.id}">Next sheet: ${next.letter}. ${esc(next.title)}</a>` : '';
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
    btn.textContent = on ? 'Studied' : 'Mark this sheet as studied';
  };
  btn.addEventListener('click', () => { setDone(topic.id, !getDone().has(topic.id)); paint(); });
  paint();
}

// ---- small content helpers used by topic modules ----
export const note = (title, html, kind = '') =>
  `<div class="note ${kind ? `note--${kind}` : ''}"><span class="note-t">${title}</span>${html}</div>`;

export const code = (src, kind = '', label = '') =>
  `${label ? `<div class="code-label code-label--${kind === 'bad' ? 'bad' : 'good'}">${label}</div>` : ''}<pre class="code ${kind ? `code--${kind}` : ''}"><code>${src}</code></pre>`;

export const mistakes = (items) =>
  `<ul class="mistakes">${items.map(([t, d]) => `<li><strong>${t}</strong><span>${d}</span></li>`).join('')}</ul>`;
