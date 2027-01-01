'use strict';
let days = 1, data;
const get = id => document.getElementById(id);
function add(parent, tag, value) {
  const item = document.createElement(tag);
  if (value !== undefined) item.textContent = value;
  parent.append(item);
  return item;
}
function render() {
  for (const b of document.querySelectorAll('button')) b.setAttribute('aria-pressed', Number(b.dataset.days) === days);
  for (const id of ['facts', 'range', 'alerts', 'tables']) get(id).replaceChildren();
  const status = get('time');
  status.className = 'bad';
  if (!data || !data.tables.length) {
    status.textContent = data?.alerts?.[0] || 'Données indisponibles. Vérifier le service de surveillance.';
    return;
  }
  const age = Date.now() / 1000 - data.stamp;
  const stale = age > 180 || age < -60;
  status.textContent = (stale ? 'Relevé périmé ou horloge décalée · ' : 'Dernier relevé · ') + new Date(data.stamp * 1000).toLocaleString('fr-FR');
  if (!stale) status.className = '';
  for (const [label, value] of [['Hauteur', data.height], ['Bloc finalisé localement', data.final ?? '—'], ['Témoins concordants', data.checked + ' / ' + data.witnesses]]) {
    const group = add(get('facts'), 'div');
    add(group, 'dt', label);
    add(group, 'dd', value);
  }
  if (data.stamp - data.start < days * 86400) get('range').textContent = 'Historique partiel depuis le ' + new Date(data.start * 1000).toLocaleString('fr-FR');
  for (const note of data.alerts) {
    if (/ · (1|7|30) j · /.test(note) && !note.includes(' · ' + days + ' j · ')) continue;
    const li = add(get('alerts'), 'li', note);
    if (/^(CRITIQUE|DIVERGENCE|RÉORGANISATION|DANGER)/.test(note)) li.className = 'bad';
  }
  for (const group of data.tables.filter(t => t.days === days)) {
    const card = add(get('tables'), 'section');
    add(card, 'h2', group.algo + ' · ' + group.count + ' blocs');
    if (!group.count) { add(card, 'small', 'Aucun bloc observé.'); continue; }
    if (group.count < 30) add(card, 'small', 'Échantillon réduit. Alertes par identifiant suspendues.');
    const table = add(card, 'table');
    const head = add(add(table, 'thead'), 'tr');
    for (const title of ['Identifiant déclaré', 'Blocs', 'Confirmés', 'Part du travail']) add(head, 'th', title);
    const body = add(table, 'tbody');
    for (const row of group.groups) {
      const tr = add(body, 'tr');
      tr.className = row.level;
      add(tr, 'td', row.name);
      add(tr, 'td', row.blocks);
      add(tr, 'td', row.backed);
      const cell = add(tr, 'td', row.share.toLocaleString('fr-FR') + ' %');
      const bar = add(cell, 'progress');
      bar.max = 100;
      bar.value = row.share;
    }
  }
}
async function refresh() {
  try {
    const response = await fetch('/monitoring.json', { cache: 'no-store', signal: AbortSignal.timeout(10000) });
    if (!response.ok) throw Error();
    data = await response.json();
    render();
  } catch { data = null; render(); }
  setTimeout(refresh, 60000);
}
for (const b of document.querySelectorAll('button')) b.onclick = () => { days = Number(b.dataset.days); render(); };
refresh();
