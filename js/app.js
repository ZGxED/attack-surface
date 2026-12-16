// Router: "#/" is the drawing, "#/sheet/<id>" is a detail sheet.
import { TOPICS, byId } from './topics/index.js';
import { renderMap, locatorSVG } from './map.js';
import { renderSheetShell } from './lib/sheet.js';
import { $, esc, getDone } from './lib/util.js';

const main = $('#main');

function renderHome() {
  document.title = 'Attack Surface';
  const done = getDone();
  const ready = TOPICS.filter((t) => t.ready).length;
  main.innerHTML = `
  <section class="drawing" aria-label="The drawing">
    <div class="sheet-border">
      <div class="title-block">
        <div>
          <h1 class="tb-name">Attack Surface</h1>
          <p class="tb-sub" style="margin:0">One web system, drawn so you can see where it breaks and how it gets fixed.</p>
        </div>
        <dl class="tb-meta">
          <dt>Course</dt><dd>CCY3101 Software Security</dd>
          <dt>Sheets</dt><dd>${TOPICS.length} details, ${ready} drawn</dd>
          <dt>You studied</dt><dd data-progress-text>${done.size} of ${TOPICS.length}</dd>
          <dd style="grid-column:1/-1" aria-hidden="true"><span class="tb-progress"><span style="width:${(done.size / TOPICS.length) * 100}%"></span></span></dd>
        </dl>
      </div>
      <div class="map-host"></div>
    </div>
  </section>

  <section class="index" aria-labelledby="index-h">
    <h2 id="index-h">Drawing index</h2>
    <p>Every detail sheet, in lecture order. Each one starts with a plain picture for beginners, then follows the lecture: observe the attack, explain it, repair it, verify the repair.</p>
    <div class="table-wrap">
    <table class="index-table">
      <thead><tr><th scope="col">Detail</th><th scope="col">Topic</th><th scope="col" class="where-h">Where on the drawing</th><th scope="col">Lecture</th><th scope="col" class="state">Status</th></tr></thead>
      <tbody>
        ${TOPICS.map((t) => `
        <tr class="is-row ${done.has(t.id) ? 'is-done' : ''}" data-href="#/sheet/${t.id}">
          <td><span class="det">${t.letter}</span></td>
          <td><a href="#/sheet/${t.id}">${esc(t.title)}</a></td>
          <td class="where">${esc(t.where)}</td>
          <td>${t.lecture}</td>
          <td class="state">${done.has(t.id) ? 'Studied' : t.ready ? 'Ready' : 'Being drawn'}</td>
        </tr>`).join('')}
      </tbody>
    </table>
    </div>
  </section>`;

  renderMap($('.map-host', main));
  main.querySelectorAll('tr[data-href]').forEach((tr) =>
    tr.addEventListener('click', (e) => { if (e.target.tagName !== 'A') location.hash = tr.dataset.href; }));
}

async function renderTopic(id) {
  const topic = byId(id);
  if (!topic) { location.hash = '#/'; return; }
  document.title = `${topic.letter}. ${topic.title} | Attack Surface`;
  const body = renderSheetShell(main, topic, locatorSVG(topic));
  if (!topic.ready) {
    body.innerHTML = `
      <div class="note"><span class="note-t">This sheet is still being drawn.</span>
      <p>It will cover Lecture ${topic.lecture}: ${esc(topic.blurb)} Check back soon, or open a finished sheet from the drawing.</p></div>`;
    return;
  }
  body.innerHTML = '<p class="loading">Loading the sheet…</p>';
  try {
    const mod = await import(topic.module.replace('./', './topics/'));
    body.innerHTML = '';
    await mod.render(body, topic);
  } catch (err) {
    console.error(err);
    body.innerHTML = `<div class="note note--red"><span class="note-t">This sheet failed to load.</span><p>Reload the page. If it keeps failing, the file may be missing from the site.</p></div>`;
  }
}

function route() {
  const m = location.hash.match(/^#\/sheet\/([\w-]+)/);
  if (m) renderTopic(m[1]); else renderHome();
  const target = m ? $('.sheet-head h1', main) : null;
  window.scrollTo(0, 0);
  if (target) target.setAttribute('tabindex', '-1'), target.focus({ preventScroll: true });
}

window.addEventListener('hashchange', route);
route();
