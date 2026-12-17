// Router: "#/" home map, "#/sheet/<id>" a topic sheet ("#/sheet/<id>~<tab>" opens an exam tab),
// "#/review" the one-page review, "#/connections" the ideas map, "#/quiz" the practice questions,
// "#/plan" the exam plan & checklist.
import { byId } from './topics/index.js';
import { renderHome } from './map.js';
import { renderReview } from './review.js';
import { renderConnections } from './connections.js';
import { renderQuiz } from './questions.js';
import { renderPlan } from './plan.js';
import { renderSheetShell } from './lib/sheet.js';
import { $, $$, esc, setLast } from './lib/util.js';

const main = $('#main');

// Open a specific "For the exam" tab (used by the exam plan's deep links).
function openExamTab(tabKey) {
  const fold = $('[data-fold="exam"]', main);
  if (!fold) return;
  fold.open = true; // fires 'toggle', which lazily mounts the panels
  requestAnimationFrame(() => {
    const tab = $(`#tab-${tabKey}`, main);
    if (tab) { tab.click(); fold.scrollIntoView({ block: 'start' }); }
  });
}

async function renderTopic(id, tabKey) {
  const topic = byId(id);
  if (!topic) { location.hash = '#/'; return; }
  setLast(location.hash); // remember for "Continue where you left off"
  document.title = `${topic.title} | Attack Surface`;
  const body = renderSheetShell(main, topic);
  if (!topic.ready) {
    body.innerHTML = `
      <div class="note"><span class="note-t">This sheet is coming soon.</span>
      <p>It will cover Lecture ${topic.lecture}: ${esc(topic.blurb)} For now, try a sheet marked “Open” on the map.</p></div>`;
    return;
  }
  body.innerHTML = '<p class="loading">Loading the sheet…</p>';
  try {
    const mod = await import(topic.module.replace('./', './topics/'));
    body.innerHTML = '';
    await mod.render(body, topic);
    if (tabKey) openExamTab(tabKey);
  } catch (err) {
    console.error(err);
    body.innerHTML = '<div class="note note--red"><span class="note-t">This sheet failed to load.</span><p>Reload the page. If it keeps failing, the file may be missing from the site.</p></div>';
  }
}

function route() {
  const m = location.hash.match(/^#\/sheet\/([\w-]+)(?:~([\w-]+))?/);
  window.scrollTo(0, 0);
  if (m) {
    renderTopic(m[1], m[2]);
    const h = $('.sheet-hero h1', main);
    if (h) { h.setAttribute('tabindex', '-1'); h.focus({ preventScroll: true }); }
  } else if (location.hash.startsWith('#/review')) {
    document.title = 'Night before the exam | Attack Surface';
    renderReview(main);
  } else if (location.hash.startsWith('#/connections')) {
    document.title = 'Connections | Attack Surface';
    renderConnections(main);
  } else if (location.hash.startsWith('#/plan')) {
    document.title = 'Exam plan | Attack Surface';
    renderPlan(main);
  } else if (location.hash.startsWith('#/quiz')) {
    document.title = 'Practice questions | Attack Surface';
    const qm = location.hash.match(/^#\/quiz\/(\d+)/);
    renderQuiz(main, qm ? Number(qm[1]) : 0);
  } else {
    document.title = 'Attack Surface';
    renderHome(main);
  }
}

window.addEventListener('hashchange', route);
route();
