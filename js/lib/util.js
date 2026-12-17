// Small shared helpers.

export const esc = (s) => String(s)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

export function el(html) {
  const t = document.createElement('template');
  t.innerHTML = html.trim();
  return t.content.firstElementChild;
}

export const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- progress, stored only in this browser ----
const KEY = 'attack-surface:done';
export function getDone() {
  try { return new Set(JSON.parse(localStorage.getItem(KEY) || '[]')); } catch { return new Set(); }
}
export function setDone(id, on) {
  const s = getDone();
  on ? s.add(id) : s.delete(id);
  try { localStorage.setItem(KEY, JSON.stringify([...s])); } catch { /* private mode: ignore */ }
  return s;
}

// ---- last sheet opened, for "Continue where you left off" ----
const LAST = 'attack-surface:last';
export function getLast() { try { return localStorage.getItem(LAST) || ''; } catch { return ''; } }
export function setLast(hash) { try { localStorage.setItem(LAST, hash); } catch { /* private mode: ignore */ } }

// ---- small one-off flags (e.g. onboarding dismissed) ----
const FLAGS = 'attack-surface:flags';
export function getFlag(name) {
  try { return JSON.parse(localStorage.getItem(FLAGS) || '{}')[name] === true; } catch { return false; }
}
export function setFlag(name, on) {
  try {
    const f = JSON.parse(localStorage.getItem(FLAGS) || '{}');
    if (on) f[name] = true; else delete f[name];
    localStorage.setItem(FLAGS, JSON.stringify(f));
  } catch { /* private mode: ignore */ }
}

// ---- self-rating per topic ("How sure are you?"), stored only in this browser ----
const CONF = 'attack-surface:confidence';
export const CONF_LEVELS = [['shaky', 'Shaky'], ['ok', 'Getting there'], ['sure', 'Confident']];
export function getConf() {
  try { return JSON.parse(localStorage.getItem(CONF) || '{}'); } catch { return {}; }
}
export function setConf(id, level) {
  const c = getConf();
  if (level) c[id] = level; else delete c[id];
  try { localStorage.setItem(CONF, JSON.stringify(c)); } catch { /* private mode: ignore */ }
  return c;
}
