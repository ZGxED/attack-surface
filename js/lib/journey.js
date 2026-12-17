// "Follow the request": a drawn path (browser → server → database …) with an envelope that
// travels hop by hop, and a popup that opens at each hop showing exactly what is inside.
//
// spec = {
//   nodes: [{ id, kind, name, sub, zone }],          // in order, left to right
//   wires: { 'client-server': 'HTTPS · B1', … },     // optional labels for the wire between two nodes
//   flows: [{ id, label, tone: 'good'|'bad'|'fix', intro, cast?: { nodeId: { kind, name } }, steps: [
//     { at: 'server' } or { from: 'client', to: 'server' },
//     kind: 'req'|'res'|'atk', title,
//     say: plain-words speech bubble (the beginner's line), by: node id of the speaker, mood, tone: 'bad'|'good',
//     text: the explanation, inside: { label, code (HTML) }: the real data, verdict: { tone, text },
//     inspect?: [{ tab, code }]: tabbed views of the same moment (request / response / server log) }
//   ]}],
//   takeaway: { title, text },
// }
// cast swaps who stands in a box for one flow (e.g. the attacker at the browser); a step may carry
// its own cast, which holds from that step on (e.g. later, the victim opens the page).
import { character } from './characters.js';
import { $, $$, esc, reducedMotion } from './util.js';

// Inspector: several views of one moment (request, response, server log…). inspect: [{ tab, code }]
const inspectorHTML = (views) => `<div class="j-insp">
  <div class="j-insp-bar" role="tablist" aria-label="Inspector"><span class="j-insp-lbl">Inspector</span>${views.map((v, j) => `<button type="button" role="tab" data-itab="${j}" aria-selected="${j === 0}">${esc(v.tab)}</button>`).join('')}</div>
  ${views.map((v, j) => `<pre class="query-view j-insp-pane" ${j ? 'hidden' : ''}>${v.code}</pre>`).join('')}
  <small class="j-insp-note">Headers and log lines are illustrative: real values differ per server.</small>
</div>`;

const KIND_LABEL = { req: 'request', res: 'response', atk: 'crafted' };

const nodeInner = (n, who) => `
  <span class="j-char">${character(who.kind, 'happy', { size: 64, label: who.name })}</span>
  <b>${esc(who.name)}</b><small>${esc(n.sub || '')}</small>`;

export function journeyHTML(spec) {
  const parts = [];
  spec.nodes.forEach((n, i) => {
    if (i) {
      const a = spec.nodes[i - 1].id, b = n.id;
      const lbl = spec.wires?.[`${a}-${b}`];
      parts.push(`<div class="j-wire" data-wire="${a}-${b}">${lbl ? `<span class="j-wire-lbl">${esc(lbl)}</span>` : ''}</div>`);
    }
    parts.push(`<div class="j-node z-${n.zone}" data-node="${n.id}">${nodeInner(n, n)}</div>`);
  });
  return `<div class="journey">
    <div class="j-tabs" role="tablist" aria-label="Which request">
      ${spec.flows.map((f, i) => `<button type="button" role="tab" data-flow="${f.id}" data-tone="${f.tone}" aria-selected="${i === 0}">${esc(f.label)}</button>`).join('')}
    </div>
    <p class="j-intro"></p>
    <div class="j-stage">
      ${parts.join('')}
      <div class="j-env" aria-hidden="true">${character('email', 'happy', { size: 40 })}<span class="j-env-lbl"></span></div>
    </div>
    <div class="j-pop" aria-live="polite"></div>
    <div class="j-ctrl">
      <span class="step-dots" aria-hidden="true"></span>
      <span class="spacer"></span>
      <button class="btn btn--small" type="button" data-jback>Back</button>
      <button class="btn btn--primary" type="button" data-jnext>Next</button>
    </div>
    ${spec.takeaway ? `<div class="takeaway">
      ${character('server', 'happy', { size: 54, label: 'server' })}
      <div><strong>${esc(spec.takeaway.title)}</strong><p>${spec.takeaway.text}</p></div>
    </div>` : ''}
  </div>`;
}

export function mountJourney(root, spec) {
  const stage = $('.j-stage', root);
  const env = $('.j-env', root);
  const envLbl = $('.j-env-lbl', root);
  const pop = $('.j-pop', root);
  const intro = $('.j-intro', root);
  const dotsEl = $('.step-dots', root);
  const back = $('[data-jback]', root);
  const next = $('[data-jnext]', root);
  const tabs = $$('.j-tabs [role="tab"]', root);
  let flow = spec.flows[0];
  let i = 0;

  function spot(s) {
    const st = stage.getBoundingClientRect();
    if (s.at) {
      const r = $(`[data-node="${s.at}"]`, stage).getBoundingClientRect();
      return { x: r.left + r.width / 2 - st.left, y: r.top - st.top - 20, el: r };
    }
    const w = $(`[data-wire="${s.from}-${s.to}"]`, stage) || $(`[data-wire="${s.to}-${s.from}"]`, stage);
    const r = w.getBoundingClientRect();
    return { x: r.left + r.width / 2 - st.left, y: r.top + r.height / 2 - st.top - 26 };
  }

  function castAt(n) {
    const cast = { ...(flow.cast || {}) };
    flow.steps.slice(0, n + 1).forEach((st) => Object.assign(cast, st.cast || {}));
    return cast;
  }

  function show(n, animate = true) {
    i = Math.max(0, Math.min(flow.steps.length - 1, n));
    const s = flow.steps[i];
    const p = spot(s);
    env.style.transition = animate && !reducedMotion() ? '' : 'none';
    env.style.transform = `translate(${p.x - 22}px, ${p.y - 22}px)`;
    env.dataset.kind = s.kind;
    envLbl.textContent = KIND_LABEL[s.kind];

    $$('[data-node]', stage).forEach((el) => el.classList.toggle('is-on', el.dataset.node === s.at));
    $$('[data-wire]', stage).forEach((el) => {
      const on = el.dataset.wire === `${s.from}-${s.to}` || el.dataset.wire === `${s.to}-${s.from}`;
      el.classList.toggle('is-on', on);
      el.dataset.dir = on && el.dataset.wire === `${s.to}-${s.from}` ? 'back' : 'fwd';
    });

    $$('i', dotsEl).forEach((d, j) => { d.classList.toggle('on', j < i); d.classList.toggle('now', j === i); });
    pop.dataset.kind = s.kind;
    pop.style.setProperty('--px', `${Math.max(24, Math.min(p.x, stage.clientWidth - 24))}px`);
    const cast = castAt(i);
    spec.nodes.forEach((n) => {
      const w = cast[n.id] || n;
      const el = $(`[data-node="${n.id}"]`, stage);
      if (el.dataset.who !== w.name) { el.innerHTML = nodeInner(n, w); el.dataset.who = w.name; }
    });
    const byId = s.by || s.at || s.from;
    const node = spec.nodes.find((n) => n.id === byId);
    const who = cast[byId] || node;
    pop.innerHTML = `
      <p class="j-step">Step ${i + 1} of ${flow.steps.length}: ${esc(s.title)}</p>
      ${s.say ? `<div class="j-say">
        <span class="j-say-who z-${node.zone}">${character(who.kind, s.mood || 'happy', { size: 52, label: who.name })}<small>${esc(who.name)}</small></span>
        <p class="j-bubble ${s.tone ? `is-${s.tone}` : ''}">${s.say}</p>
      </div>` : ''}
      ${s.text ? `<p class="j-text">${s.text}</p>` : ''}
      ${s.inside ? `<div class="j-inside"><span class="j-inside-lbl">${esc(s.inside.label || 'Inside the envelope')}</span><pre class="query-view">${s.inside.code}</pre></div>` : ''}
      ${s.inspect ? inspectorHTML(s.inspect) : ''}
      ${s.verdict ? `<p class="j-verdict is-${s.verdict.tone}">${s.verdict.text}</p>` : ''}`;
    back.disabled = i === 0;
    const k = spec.flows.indexOf(flow);
    const after = spec.flows[k + 1];
    next.textContent = i < flow.steps.length - 1 ? 'Next' : after ? `Next: ${after.label.toLowerCase()}` : 'Start again';
  }

  function pick(id) {
    flow = spec.flows.find((f) => f.id === id);
    tabs.forEach((t) => t.setAttribute('aria-selected', t.dataset.flow === id));
    root.dataset.tone = flow.tone;
    intro.innerHTML = flow.intro || '';
    dotsEl.innerHTML = flow.steps.map(() => '<i></i>').join('');
    show(0, false);
  }

  pop.addEventListener('click', (e) => {
    const t = e.target.closest('[data-itab]');
    if (!t) return;
    const box = t.closest('.j-insp');
    $$('[data-itab]', box).forEach((b) => b.setAttribute('aria-selected', String(b === t)));
    $$('.j-insp-pane', box).forEach((p, j) => { p.hidden = String(j) !== t.dataset.itab; });
  });
  tabs.forEach((t) => t.addEventListener('click', () => pick(t.dataset.flow)));
  next.addEventListener('click', () => {
    if (i < flow.steps.length - 1) return show(i + 1);
    const k = spec.flows.indexOf(flow);
    pick(spec.flows[(k + 1) % spec.flows.length].id);
  });
  back.addEventListener('click', () => show(i - 1));
  root.addEventListener('keydown', (e) => {
    if (e.target.closest('input, textarea')) return;
    if (e.key === 'ArrowRight') { e.preventDefault(); show(i + 1); }
    if (e.key === 'ArrowLeft') { e.preventDefault(); show(i - 1); }
  });
  const onResize = () => (root.isConnected ? show(i, false) : window.removeEventListener('resize', onResize));
  window.addEventListener('resize', onResize);
  pick(spec.flows[0].id);
}
