'use strict';
// EmThreat GUI. Everything from the feed (URLs, domains, targets) is untrusted:
// it is only ever inserted with textContent through h(), never as HTML, and
// phishing URLs are shown defanged and never as links.

const app = {
  state: null,           // /api/state
  software: null,        // /api/software
  stackName: localStorage.getItem('emthreat.stack') || '',
  window: localStorage.getItem('emthreat.window') || '7',
  source: localStorage.getItem('emthreat.source') || '',
  threat: localStorage.getItem('emthreat.threat') || '',
  sort: { software: { key: 'score', dir: -1 } },
};

// ---------- helpers ----------

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === 'class') el.className = value;
    else if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
    else if (key === 'dataset') Object.assign(el.dataset, value);
    else el.setAttribute(key, value === true ? '' : value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

const svgNS = 'http://www.w3.org/2000/svg';
function s(tag, attrs, ...children) {
  const el = document.createElementNS(svgNS, tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
    else el.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

function params(extra) {
  const p = new URLSearchParams({ window: app.window, ...(extra || {}) });
  if (app.source) p.set('source', app.source);
  if (app.threat) p.set('threat', app.threat);
  return p.toString();
}

async function api(path, options) {
  const res = await fetch(path, options);
  if (res.status === 401 && path !== '/api/login') {
    showLogin();
    throw new Error('Sign in first');
  }
  if (!res.ok) {
    let detail = res.statusText;
    try { detail = (await res.json()).detail || detail; } catch (_) { /* not JSON */ }
    throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
  }
  return res.json();
}

const fmt = new Intl.NumberFormat();
const num = (n) => fmt.format(n);
const day = (iso) => (iso ? new Date(iso).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : '');
const defang = (url) => url.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');

function safeHref(url) {
  try { return new URL(url).protocol === 'https:' ? url : null; } catch (_) { return null; }
}

// A link that searches the history for this value (a pivot). Values come from
// feeds, so they are only ever text, and the query is URI-encoded.
function pivot(text, query) {
  if (text === null || text === undefined || text === '') return '';
  return h('a', { class: 'pivot', href: '#/search/' + encodeURIComponent(query), title: `Search ${query}` }, String(text));
}

function copy(text, button) {
  navigator.clipboard.writeText(text).then(() => {
    if (!button) return;
    const old = button.textContent;
    button.textContent = 'Copied';
    setTimeout(() => { button.textContent = old; }, 1200);
  });
}

function download(name, rows) {
  const esc = (v) => {
    let t = String(v ?? '');
    if (/^[=+\-@]/.test(t)) t = "'" + t;          // keep spreadsheets from running formulas
    return /[",\n]/.test(t) ? '"' + t.replace(/"/g, '""') + '"' : t;
  };
  const blob = new Blob([rows.map((r) => r.map(esc).join(',')).join('\n') + '\n'], { type: 'text/csv' });
  const a = h('a', { href: URL.createObjectURL(blob), download: name });
  document.body.append(a); a.click(); a.remove();
}

const STATUS_TEXT = {
  new: 'New', emerging: 'Emerging', active: 'Active', quiet: 'Quiet',
};
const STATUS_HELP = {
  new: 'First seen inside the window',
  emerging: 'Distinct domains in the window are at least twice the weekly average of the 8 weeks before',
  active: 'Seen inside the window',
  quiet: 'Not seen inside the window',
};
function statusChip(status) {
  return h('span', { class: `chip ${status}`, title: STATUS_HELP[status] }, h('span', { class: 'dot' }), STATUS_TEXT[status]);
}

// Known exploited CVEs (CISA KEV) for a software row. A name-only match is a lead.
function kevBadge(kev) {
  if (!kev) return '';
  const title = `${kev.count} known exploited CVE(s) in CISA KEV, latest ${kev.latest_cve} added ${kev.latest}` +
    (kev.name_only ? '. Matched by name only: check it.' : '') + (kev.ransomware ? '. Used in ransomware campaigns.' : '');
  return h('span', { class: ['kev', kev.name_only ? 'lead' : '', kev.ransomware ? 'ransom' : ''].join(' '), title },
    `KEV ${kev.count}${kev.name_only ? '?' : ''}`);
}

const toastEl = document.getElementById('toast');
let toastTimer = null;
function toast(text) {
  toastEl.textContent = text;
  toastEl.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { toastEl.hidden = true; }, 5000);
}

function filtersActive() {
  return Boolean(app.source || app.threat);
}

// ---------- session, roles ----------

function canWrite() {
  const sess = app.session;
  return !sess || !sess.auth || (sess.user && ['analyst', 'admin'].includes(sess.user.role));
}

function isAdmin() {
  const sess = app.session;
  return !sess || !sess.auth || (sess.user && sess.user.role === 'admin');
}

async function loadSession() {
  app.session = await api('/api/session');
  renderUser();
}

function renderUser() {
  const box = document.getElementById('user-box');
  const sess = app.session;
  if (!sess || !sess.auth || !sess.user) { box.hidden = true; return; }
  box.hidden = false;
  box.replaceChildren(...[h('span', {}, `${sess.user.name} · ${sess.user.role}`),
    isAdmin() ? h('button', { type: 'button', class: 'ghost small', onclick: openUsers }, 'Users') : null,
    h('button', { type: 'button', class: 'ghost small', onclick: async () => {
      await fetch('/api/logout', { method: 'POST' });
      location.reload();
    } }, 'Sign out')].filter(Boolean));
}

function showLogin() {
  const dlg = document.getElementById('login-dialog');
  if (dlg.open) return;
  for (const d of document.querySelectorAll('dialog[open]')) d.close();
  document.getElementById('login-error').textContent = '';
  dlg.showModal();
}

document.getElementById('login-dialog').addEventListener('cancel', (e) => e.preventDefault());
document.getElementById('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.target;
  const err = document.getElementById('login-error');
  const btn = document.getElementById('login-submit');
  btn.disabled = true; err.textContent = '';
  try {
    await api('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: form.elements.name.value.trim(), password: form.elements.password.value }) });
    form.reset();
    document.getElementById('login-dialog').close();
    await start();
  } catch (error) { err.textContent = error.message; }
  finally { btn.disabled = false; }
});

// Users (admins).
async function renderUsers() {
  const list = document.getElementById('users-list');
  const r = await api('/api/users');
  list.replaceChildren(...r.users.map((u) => {
    const role = h('select', { class: 'triage-select', onchange: async (e) => {
      try { await api('/api/users/' + encodeURIComponent(u.name), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ role: e.target.value }) }); toast(`${u.name} is now ${e.target.value}.`); }
      catch (error) { document.getElementById('users-error').textContent = error.message; renderUsers(); }
    } }, r.roles.map((x) => h('option', { value: x, selected: x === u.role }, x)));
    return h('div', { class: 'view-row' }, h('strong', {}, u.name), role, h('span', { class: 'muted' }, `since ${day(u.created_at)}`), h('span', { class: 'spacer' }),
      h('button', { type: 'button', class: 'small ghost danger', onclick: async () => {
        try { await api('/api/users/' + encodeURIComponent(u.name), { method: 'DELETE' }); renderUsers(); }
        catch (error) { document.getElementById('users-error').textContent = error.message; }
      } }, 'Remove'));
  }));
}

async function openUsers() {
  document.getElementById('users-error').textContent = '';
  document.getElementById('users-dialog').showModal();
  try { await renderUsers(); } catch (error) { document.getElementById('users-error').textContent = error.message; }
}

document.getElementById('user-add').addEventListener('click', async () => {
  const name = document.getElementById('new-user-name');
  const pw = document.getElementById('new-user-password');
  try {
    await api('/api/users', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: name.value.trim(), password: pw.value, role: document.getElementById('new-user-role').value }) });
    toast(`Added ${name.value.trim()}.`);
    name.value = ''; pw.value = '';
    document.getElementById('users-error').textContent = '';
    renderUsers();
  } catch (error) { document.getElementById('users-error').textContent = error.message; }
});

// ---------- triage ----------

const TRIAGE_TEXT = { new: 'New', investigating: 'Investigating', benign: 'Benign', actioned: 'Actioned' };

function triageChip(t) {
  if (!t) return h('span', { class: 'muted' }, '—');
  return h('span', { class: `chip t-${t.status}`, title: t.owner ? `Owner: ${t.owner}` : 'No owner' },
    h('span', { class: 'dot' }), TRIAGE_TEXT[t.status], t.owner ? h('span', { class: 'muted' }, ` · ${t.owner}`) : null);
}

function triageUrl(kind, key) {
  return `/api/triage/${kind}/${key.split('/').map(encodeURIComponent).join('/')}`;
}

async function saveTriage(kind, key, changes) {
  const r = await api(triageUrl(kind, key), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(changes) });
  app.software = await api('/api/software?' + params());
  return r;
}

function historyText(e) {
  if (e.field === 'alert') return 'alert sent';
  if (e.field === 'notes') return 'edited the notes';
  if (e.field === 'tags') return `tags: ${(e.new || []).join(', ') || 'none'}`;
  return `${e.field}: ${e.old || '—'} → ${e.new || '—'}`;
}

// A card to record the team's decision on one item, with its history.
function triagePanel(kind, key, title) {
  const holder = h('div', { class: 'card' }, h('p', { class: 'muted' }, 'Loading triage…'));
  (async () => {
    let r;
    try { r = await api(triageUrl(kind, key)); } catch (err) { holder.replaceChildren(h('p', { class: 'error' }, err.message)); return; }
    const item = r.item || { status: 'new', owner: '', notes: '', tags: [] };
    const ro = !canWrite();
    const status = h('select', { disabled: ro }, r.statuses.map((x) => h('option', { value: x, selected: x === item.status }, TRIAGE_TEXT[x])));
    const owner = h('input', { value: item.owner, placeholder: 'Who is on it', disabled: ro, maxlength: 80 });
    const tags = h('input', { value: item.tags.join(', '), placeholder: 'e.g. web team, patched', disabled: ro });
    const notes = h('textarea', { placeholder: 'What you checked, what you found, what was done', disabled: ro, maxlength: 10000 });
    notes.value = item.notes;
    const msg = h('span', { class: 'muted' });
    const mine = app.session && app.session.user ? app.session.user.name : '';
    const save = h('button', { type: 'button', class: 'small', disabled: ro, onclick: async () => {
      save.disabled = true;
      try {
        await saveTriage(kind, key, { status: status.value, owner: owner.value, tags: tags.value, notes: notes.value });
        toast(`${title}: ${TRIAGE_TEXT[status.value]}.`);
        holder.replaceWith(triagePanel(kind, key, title));
      } catch (err) { msg.className = 'error'; msg.textContent = err.message; save.disabled = false; }
    } }, 'Save decision');
    holder.replaceChildren(...[
      h('div', { class: 'toolbar', style: 'margin-top:0' }, h('h2', { style: 'margin:0' }, 'Team decision'), r.item ? triageChip(r.item) : null, h('span', { class: 'spacer' }),
        r.item ? h('span', { class: 'muted' }, `Updated ${ago(r.item.updated_at)}${r.item.updated_by ? ' by ' + r.item.updated_by : ''}`) : h('span', { class: 'muted' }, 'Not triaged yet')),
      h('div', { class: 'triage-panel' },
        h('label', {}, 'Status', status),
        h('label', {}, 'Owner', h('div', { class: 'row', style: 'grid-column:auto' }, owner,
          mine && !ro ? h('button', { type: 'button', class: 'ghost small', onclick: () => { owner.value = mine; } }, 'Me') : null)),
        h('label', { class: 'full' }, 'Tags, comma separated', tags),
        h('label', { class: 'full' }, 'Notes', notes),
        h('div', { class: 'row' }, save, msg, ro ? h('span', { class: 'muted' }, 'Viewers cannot change triage.') : null)),
      r.history.length ? h('details', {}, h('summary', { class: 'muted' }, `History (${r.history.length})`),
        h('ul', { class: 'history' }, r.history.map((e) => h('li', {}, `${day(e.at)} ${new Date(e.at).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })} · ${e.by || '?'} · ${historyText(e)}`)))) : null].filter(Boolean));
  })();
  return holder;
}

async function viewTriage() {
  const f = app.triageFilter || (app.triageFilter = { status: '', kind: '', owner: '' });
  const qs = new URLSearchParams(Object.entries(f).filter(([, v]) => v));
  const r = await api('/api/triage?' + qs.toString());
  const link = (i) => i.kind === 'software' ? h('a', { href: '#/software/' + encodeURIComponent(i.key) }, catalogName(i.key))
    : i.kind === 'indicator' ? h('a', { href: '#/search/' + encodeURIComponent(i.key) }, h('span', { class: 'mono' }, i.key))
      : i.kind === 'kit' ? h('a', { href: '#/kits/' + encodeURIComponent(i.key) }, h('span', { class: 'mono' }, i.key))
      : h('span', { class: 'mono' }, '/' + i.key);
  const sel = (key, options, label) => h('select', { onchange: (e) => { f[key] = e.target.value; route(); } },
    h('option', { value: '' }, label), options.map((o) => h('option', { value: o, selected: f[key] === o }, o)));
  const cov = r.coverage;
  return h('div', {},
    h('h1', {}, 'Triage'),
    h('p', { class: 'muted' }, 'What the team decided about software, paths, indicators and kit clusters. Benign hosts and IPs are left out of exports; benign software is not alerted again.'),
    h('div', { class: 'tiles' }, r.statuses.map((x) => tile(r.counts[x] || 0, TRIAGE_TEXT[x].toLowerCase())),
      h('div', { class: 'tile' }, h('div', { class: 'value' }, cov.alerted ? `${Math.round(cov.share * 100)}%` : '—'),
        h('div', { class: 'label' }, cov.alerted ? `of ${num(cov.alerted)} alerted items have a decision (target 80%)` : 'alerted items with a decision; none alerted yet'))),
    h('div', { class: 'toolbar' }, sel('status', r.statuses, 'Any status'), sel('kind', ['software', 'path', 'indicator', 'kit'], 'Any kind'),
      h('input', { type: 'search', placeholder: 'Owner', value: f.owner, onchange: (e) => { f.owner = e.target.value.trim(); route(); } }),
      h('span', { class: 'spacer' }), h('span', { class: 'muted' }, `${num(r.items.length)} items`)),
    r.items.length ? h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Item', 'Kind', 'Status', 'Tags', 'Notes', 'Updated', 'By'].map((x) => h('th', {}, x)))),
      h('tbody', {}, r.items.map((i) => h('tr', {},
        h('td', {}, link(i)), h('td', { class: 'muted' }, i.kind), h('td', {}, triageChip(i)),
        h('td', {}, i.tags.join(', ')), h('td', { class: 'muted' }, i.notes.length > 90 ? i.notes.slice(0, 90) + '…' : i.notes),
        h('td', {}, day(i.updated_at)), h('td', { class: 'muted' }, i.updated_by))))))
      : h('div', { class: 'empty' }, h('p', {}, filtersActive() || f.status || f.kind || f.owner ? 'Nothing matches these filters.' : 'Nothing triaged yet.'),
        h('p', { class: 'hint' }, 'Open a software, an unmapped path or a search for an IP or host, and record a decision under Team decision.')));
}

// ---------- exports and briefs ----------

function exportMenu(ids, label) {
  const tlp = h('select', { class: 'triage-select' }, (app.state.tlp || ['amber']).map((t) => h('option', { value: t, selected: t === 'amber' }, `TLP:${t.toUpperCase()}`)));
  const link = (fmt, text, ext) => {
    const a = h('a', { href: '#', download: `emthreat-${fmt}.${ext}` }, text);
    const update = () => {
      const p = new URLSearchParams(params({ tlp: tlp.value }));
      for (const id of ids || []) p.append('software', id);
      a.href = `/api/export/${fmt}?` + p.toString();
    };
    update(); tlp.addEventListener('change', update);
    return a;
  };
  return h('details', { class: 'menu' }, h('summary', {}, 'Export ▾'),
    h('div', { class: 'menu-body' },
      h('span', { class: 'muted' }, `URLs in the window${label ? ' for ' + label : ''}, without hosts or IPs triaged benign.`),
      h('label', {}, 'Marking ', tlp),
      link('stix', 'STIX 2.1 bundle', 'json'), link('misp', 'MISP event', 'json'),
      link('blocklist', 'Blocklist (CSV)', 'csv'), link('domains', 'Domain list', 'txt'),
      h('a', { href: '/api/docs', target: '_blank', rel: 'noopener' }, 'API for SOAR tools ↗')));
}

function briefMenu(software) {
  const q = new URLSearchParams(params(software ? { software } : {})).toString();
  return h('details', { class: 'menu' }, h('summary', {}, software ? 'Brief ▾' : 'Weekly brief ▾'),
    h('div', { class: 'menu-body' },
      h('span', { class: 'muted' }, software ? 'One page to forward: trend, exploits, decision, paths, hosting.' : 'New and emerging software, each stack, new KEV entries, triage progress.'),
      h('a', { href: '/api/brief.pdf?' + q, download: '' }, 'PDF'),
      h('a', { href: '/api/brief.md?' + q, download: '' }, 'Markdown (charts embedded)')));
}

async function clearFilters() {
  app.source = ''; app.threat = '';
  localStorage.setItem('emthreat.source', ''); localStorage.setItem('emthreat.threat', '');
  await loadState(); route();
}

// ---------- tooltip ----------

const tooltip = document.getElementById('tooltip');
function showTip(event, lines) {
  tooltip.replaceChildren(...lines.map((l, i) => h('div', { class: i ? 'muted' : '' }, l)));
  tooltip.hidden = false;
  const x = Math.min(event.clientX + 14, window.innerWidth - tooltip.offsetWidth - 8);
  tooltip.style.left = x + 'px';
  tooltip.style.top = (event.clientY + 14) + 'px';
}
function hideTip() { tooltip.hidden = true; }

// ---------- charts ----------

function sparkline(values, weeks) {
  const w = 104, hgt = 24, n = values.length, gap = 1;
  const bw = (w - gap * (n - 1)) / n;
  const max = Math.max(1, ...values);
  const svg = s('svg', { class: 'spark', width: w, height: hgt, viewBox: `0 0 ${w} ${hgt}`, role: 'img',
    'aria-label': `Weekly distinct domains, last ${n} weeks: ${values.join(', ')}` });
  values.forEach((v, i) => {
    const bh = v ? Math.max(2, (v / max) * (hgt - 2)) : 1;
    svg.append(s('rect', {
      class: v ? '' : 'zero', x: i * (bw + gap), y: hgt - bh, width: bw, height: bh, rx: Math.min(1.5, bw / 2),
      onmousemove: (e) => showTip(e, [`${num(v)} domains`, `Week of ${day(weeks[i])}`]),
      onmouseleave: hideTip,
    }));
  });
  return svg;
}

function weeklyChart(values, weeks, markers) {
  const W = 900, H = 220, m = { t: 12, r: 8, b: 26, l: 36 };
  const iw = W - m.l - m.r, ih = H - m.t - m.b;
  const n = values.length, step = iw / n, bw = Math.max(2, step - 2);
  const max = Math.max(1, ...values);
  const ticks = niceTicks(max);
  const top = ticks[ticks.length - 1];
  const y = (v) => m.t + ih - (v / top) * ih;
  const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img',
    'aria-label': 'Distinct domains per week' });
  for (const t of ticks) {
    svg.append(s('line', { class: 'gridline', x1: m.l, x2: W - m.r, y1: y(t), y2: y(t) }));
    svg.append(s('text', { x: m.l - 6, y: y(t) + 4, 'text-anchor': 'end' }, num(t)));
  }
  values.forEach((v, i) => {
    const x = m.l + i * step + (step - bw) / 2;
    const bh = Math.max(v ? 2 : 0, y(0) - y(v));
    const bar = s('rect', { class: 'bar', x, y: y(0) - bh, width: bw, height: bh, rx: Math.min(4, bw / 2) });
    const hit = s('rect', { x: m.l + i * step, y: m.t, width: step, height: ih, fill: 'transparent',
      onmousemove: (e) => { bar.classList.add('hover'); showTip(e, [`${num(v)} distinct domains`, `Week of ${day(weeks[i])}`]); },
      onmouseleave: () => { bar.classList.remove('hover'); hideTip(); } });
    svg.append(bar, hit);
    const every = Math.ceil(n / 8);
    if (i % every === 0 && n - 1 - i >= every / 2 || i === n - 1) {
      svg.append(s('text', { x: m.l + i * step + step / 2, y: H - 8, 'text-anchor': 'middle' },
        new Date(weeks[i]).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })));
    }
  });
  // Disclosure markers (KEV date added, catalog references): a dashed line in
  // the week the date falls in, so the lag between disclosure and attack shows.
  const placed = new Set();
  for (const mk of markers || []) {
    const t = new Date(mk.date).getTime();
    const i = weeks.findIndex((w) => { const start = new Date(w).getTime(); return t >= start && t < start + 7 * 864e5; });
    if (i < 0 || placed.has(i)) continue;
    placed.add(i);
    const x = m.l + i * step + step / 2;
    svg.append(s('line', { class: 'marker', x1: x, x2: x, y1: m.t, y2: m.t + ih }));
    const nearEnd = x > W - 90;
    svg.append(s('text', { class: 'marker-label', x: nearEnd ? x - 3 : x + 3, y: m.t + 10 + 12 * (placed.size % 2 ? 0 : 1),
      'text-anchor': nearEnd ? 'end' : 'start' }, mk.short || mk.label));
    svg.append(s('rect', { x: x - 4, y: m.t, width: 8, height: ih, fill: 'transparent',
      onmousemove: (e) => showTip(e, [mk.label, `${mk.title || ''} ${day(mk.date)}`.trim()]), onmouseleave: hideTip }));
  }
  return svg;
}

function niceTicks(max) {
  const raw = max / 4;
  const mag = Math.pow(10, Math.floor(Math.log10(raw)));
  const stepSize = [1, 2, 5, 10].map((k) => k * mag).find((k) => k >= raw) || mag * 10;
  const ticks = [];
  for (let t = 0; t <= max + stepSize - 1e-9; t += stepSize) ticks.push(Math.round(t * 100) / 100);
  if (ticks.length < 2) ticks.push(stepSize);
  return ticks;
}

// ---------- stack ----------

function currentStack() {
  return (app.state?.stacks || []).find((st) => st.name === app.stackName) || null;
}

function inStack(row, stack) {
  if (!stack) return false;
  const set = new Set(stack.software);
  return set.has(row.id) || set.has(row.family);
}

function catalogName(id) {
  const sw = (app.state?.catalog || []).find((c) => c.id === id);
  return sw ? sw.name : id;
}

// ---------- data loading ----------

async function loadState() {
  app.state = await api('/api/state?' + params());
  app.software = await api('/api/software?' + params());
  renderTop();
  renderHealth();
  renderViews();
}

// ---------- feed health ----------

const HEALTH_TEXT = { ok: 'OK', stale: 'Stale', error: 'Error', never: 'Not fetched yet' };

function renderHealth() {
  const el = document.getElementById('health');
  const hl = app.state.health;
  if (!hl || !hl.feeds.length) { el.replaceChildren(); return; }
  const chips = hl.feeds.map((f) => {
    const lines = [`${f.title}: ${HEALTH_TEXT[f.status]}`,
      f.ago ? `Last ${f.imported ? 'import' : 'fetch'} ${f.ago} ago` : 'Never fetched',
      `${num(f.recent_imported)} URLs added in the last ${hl.days} days, ${num(f.stored)} stored`];
    if (f.reason && f.status !== 'ok') lines.push(f.reason);
    return h('button', { type: 'button', class: `chip ${f.status}`, 'aria-label': lines.join('. '),
      onmousemove: (e) => showTip(e, lines), onmouseleave: hideTip, onclick: () => { hideTip(); openFeeds(); } },
    h('span', { class: 'dot' }), f.title, h('span', { class: 'meta' }, f.ago ? ` ${f.ago} · ${num(f.recent_imported)} in ${hl.days}d` : ' never'));
  });
  const kev = app.state.kev;
  const kevLines = kev ? [`CISA KEV ${kev.version}: ${num(kev.count)} known exploited CVEs`, `Released ${day(kev.released)}${kev.stale ? ', more than a week old' : ''}`]
    : ['CISA KEV not downloaded', 'Exploit context on software rows needs it'];
  chips.push(h('button', { type: 'button', class: `chip ${kev ? (kev.stale ? 'stale' : 'ok') : 'never'}`,
    onmousemove: (e) => showTip(e, kevLines), onmouseleave: hideTip,
    onclick: () => { hideTip(); openFeeds(true); } }, h('span', { class: 'dot' }), 'CISA KEV',
  h('span', { class: 'meta' }, kev ? ` ${kev.age_days ?? '?'}d old` : ' not downloaded')));
  const label = { ok: 'Feeds healthy', stale: 'Some feeds are stale', error: 'A feed has a problem', never: 'Feeds' }[hl.overall];
  el.replaceChildren(h('span', { class: 'label' }, label + ':'), ...chips);
}

function renderTop() {
  const st = app.state;
  const stackSel = document.getElementById('stack-select');
  if (!st.stacks.find((x) => x.name === app.stackName)) app.stackName = st.stacks[0]?.name || '';
  stackSel.replaceChildren(
    ...st.stacks.map((x) => h('option', { value: x.name, selected: x.name === app.stackName }, x.name)),
    h('option', { value: '__new__' }, '+ New stack'));
  document.getElementById('edit-stack').disabled = !app.stackName;
  document.getElementById('window-select').value = app.window;
  const srcSel = document.getElementById('source-select');
  srcSel.replaceChildren(h('option', { value: '' }, 'All'),
    ...st.sources.map((x) => h('option', { value: x, selected: x === app.source }, x)));
  document.getElementById('threat-select').value = app.threat;
  const sm = st.summary;
  document.getElementById('summary').textContent = sm.urls
    ? `${num(sm.urls)} URLs on ${num(sm.domains)} domains, ${day(sm.first)} to ${day(sm.last)}. ` +
      `${Math.round((100 * sm.matched_urls) / sm.urls)}% mapped to software. Window: the ${sm.window_days} days up to ${day(sm.as_of)}.`
    : 'No data yet. Open Feeds to fetch phishing feeds, or import a file.';
}

// ---------- views ----------

const view = document.getElementById('view');

function emptyData() {
  if (app.state.total && filtersActive()) {
    return h('div', { class: 'empty' },
      h('h1', {}, 'Nothing matches these filters'),
      h('p', {}, `The history has ${num(app.state.total)} URLs, but none from ${[app.source && `the ${app.source} feed`, app.threat && `threat type ${app.threat}`].filter(Boolean).join(' with ')}.`),
      h('button', { onclick: clearFilters }, 'Clear filters'));
  }
  return h('div', { class: 'empty' },
    h('h1', {}, 'No phishing URLs yet'),
    h('p', {}, 'Fetch free feeds such as OpenPhish and PhishStats now, add keys for PhishTank, URLhaus or paid feeds, or import a file you downloaded.'),
    h('p', {}, h('button', { onclick: () => openFeeds() }, 'Open feeds'), ' ', h('button', { class: 'ghost', onclick: () => openImport() }, 'Import file')));
}

function softwareTable(rows, weeks, { stack, showFamily = true, compact = false } = {}) {
  const sortState = app.sort.software;
  const cols = [
    { key: 'name', label: 'Software' },
    { key: 'status', label: 'Status' },
    { key: 'kev', label: 'Exploited', title: 'Known exploited CVEs in CISA KEV' },
    { key: 'triage', label: 'Triage', sortable: false },
    { key: 'recent_domains', label: 'Domains in window', num: true },
    { key: 'baseline_avg', label: 'Weekly average before', num: true },
    { key: 'score', label: 'Change', num: true },
    { key: 'weekly', label: `Last ${weeks.length} weeks`, sortable: false },
    { key: 'domains', label: 'Domains, all time', num: true },
    { key: 'last_seen', label: 'Last seen' },
  ];
  const order = { new: 0, emerging: 1, active: 2, quiet: 3 };
  const sorted = compact ? rows : [...rows].sort((a, b) => {
    const k = sortState.key;
    const val = (r) => (k === 'status' ? -order[r.status] : k === 'kev' ? (r.kev ? r.kev.count : 0) : r[k]);
    const av = val(a), bv = val(b);
    if (av < bv) return -sortState.dir;
    if (av > bv) return sortState.dir;
    return b.domains - a.domains;
  });
  const thead = h('tr', {}, cols.map((c) => h('th', {
    title: c.title || null,
    class: [c.num ? 'num' : '', !compact && c.sortable !== false ? 'sortable' : ''].join(' '),
    onclick: compact || c.sortable === false ? null : () => {
      sortState.dir = sortState.key === c.key ? -sortState.dir : (c.key === 'name' ? 1 : -1);
      sortState.key = c.key;
      route();
    },
  }, c.label, !compact && sortState.key === c.key ? (sortState.dir > 0 ? ' ▲' : ' ▼') : '')));
  const body = sorted.map((r) => h('tr', { class: inStack(r, stack) ? 'in-stack' : '' },
    h('td', {}, h('a', { href: '#/software/' + encodeURIComponent(r.id) }, r.name),
      showFamily && r.parent ? h('div', { class: 'muted' }, catalogName(r.parent)) : null,
      !r.known && r.parent ? h('div', { class: 'muted' }, 'Named from its path') : null),
    h('td', {}, statusChip(r.status)),
    h('td', {}, kevBadge(r.kev)),
    h('td', {}, triageChip(r.triage)),
    h('td', { class: 'num' }, num(r.recent_domains)),
    h('td', { class: 'num' }, r.baseline_avg.toFixed(1)),
    h('td', { class: 'num', title: '(domains in window + 1) / (weekly average before + 1)' }, '×' + r.score.toFixed(1)),
    h('td', {}, sparkline(r.weekly, weeks)),
    h('td', { class: 'num' }, num(r.domains)),
    h('td', {}, day(r.last_seen))));
  if (!body.length) {
    body.push(h('tr', {}, h('td', { colspan: cols.length, class: 'muted' }, 'No software matches. Clear the name or kind filter to see everything.')));
  }
  return h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, thead), h('tbody', {}, body)));
}

function exportRows(rows) {
  return [['id', 'name', 'kind', 'family', 'status', 'domains_in_window', 'weekly_avg_before', 'change', 'domains_all_time', 'urls_all_time', 'first_seen', 'last_seen', 'kev_cves', 'kev_latest_cve', 'kev_latest_added'],
    ...rows.map((r) => [r.id, r.name, r.kind, r.family, r.status, r.recent_domains, r.baseline_avg, r.score, r.domains, r.urls, r.first_seen, r.last_seen,
      r.kev ? r.kev.count : 0, r.kev ? r.kev.latest_cve : '', r.kev ? r.kev.latest : ''])];
}

function viewStack() {
  if (!app.state.summary.urls) return emptyData();
  const stack = currentStack();
  if (!stack) {
    return h('div', { class: 'empty' },
      h('h1', {}, 'Pick the software you run'),
      h('p', {}, 'A stack is the list of platforms and plugins you care about. EmThreat ranks phishing activity against them so the relevant trends come first.'),
      h('button', { onclick: () => openStackEditor(null) }, 'Create a stack'));
  }
  const { weeks, software } = app.software;
  const mine = software.filter((r) => inStack(r, stack));
  const hot = mine.filter((r) => r.status === 'new' || r.status === 'emerging');
  const newChildren = mine.filter((r) => r.parent && r.status === 'new');
  const outside = software.filter((r) => !inStack(r, stack) && (r.status === 'new' || r.status === 'emerging')).slice(0, 10);
  const missing = stack.software.filter((id) => !software.some((r) => r.id === id));
  app.pageHunt = hot.length ? () => openHunt({ stack: stack.name }, `stack ${stack.name}`) : null;
  return h('div', {},
    h('h1', {}, `Stack: ${stack.name}`),
    h('p', { class: 'muted' }, `${stack.software.map(catalogName).join(', ')}.`),
    h('div', { class: 'tiles' },
      tile(mine.filter((r) => r.recent_domains).length, 'stack items seen in the window'),
      tile(hot.length, 'new or emerging'),
      tile(newChildren.length, 'plugins or components first seen in the window'),
      tile(mine.reduce((a, r) => Math.max(a, r.recent_domains), 0), 'most domains for one item in the window')),
    h('div', { class: 'toolbar' }, h('h2', { style: 'margin:0' }, 'Your stack, most urgent first'), h('span', { class: 'spacer' }),
      h('button', { class: 'ghost small', onclick: () => download(`emthreat-${stack.name}.csv`, exportRows(mine)) }, 'Export CSV'),
      mine.length ? exportMenu(mine.map((r) => r.id), `stack ${stack.name}`) : null,
      briefMenu(''),
      h('button', { class: 'small', disabled: !hot.length, title: hot.length ? '' : 'Nothing in this stack is new or emerging',
        onclick: () => openHunt({ stack: stack.name }, `stack ${stack.name}`) }, 'Hunt on my servers')),
    mine.length ? softwareTable(mine, weeks, { stack, compact: true })
      : h('div', { class: 'card' }, h('p', { class: 'muted', style: 'margin-top:0' }, 'Nothing from this stack appears in the data yet. That is good news, or the feeds have not caught it: check the feed health above, or add more software to the stack.'),
        h('button', { class: 'small ghost', onclick: () => openStackEditor(stack) }, 'Edit stack')),
    missing.length ? h('p', { class: 'muted' }, `Not seen in the data: ${missing.map(catalogName).join(', ')}.`) : null,
    outside.length ? [h('h2', {}, 'Rising outside your stack'),
      h('p', { class: 'muted' }, 'Not in your stack, shown so a broad campaign is not missed.'),
      softwareTable(outside, weeks, { compact: true })] : null);
}

function tile(value, label) {
  return h('div', { class: 'tile' }, h('div', { class: 'value' }, num(value)), h('div', { class: 'label' }, label));
}

function viewSoftware() {
  if (!app.state.summary.urls) return emptyData();
  const stack = currentStack();
  const { weeks, software } = app.software;
  const kinds = [...new Set(software.map((r) => r.kind))].sort();
  const filter = app.softwareFilter || (app.softwareFilter = { text: '', kind: '', families: false });
  const rows = software.filter((r) =>
    (!filter.text || r.name.toLowerCase().includes(filter.text) || r.id.includes(filter.text)) &&
    (!filter.kind || r.kind === filter.kind) && (!filter.families || !r.parent));
  rows.sort((a, b) => inStack(b, stack) - inStack(a, stack));
  const tableHolder = h('div', {}, softwareTable(rows, weeks, { stack }));
  return h('div', {},
    h('h1', {}, 'Software seen in phishing URLs'),
    h('p', { class: 'muted' }, 'Every recurring path mapped to the software it indicates. Your stack is highlighted. Counts are distinct domains, so many URLs on one compromised site count once.'),
    h('div', { class: 'toolbar' },
      h('input', { type: 'search', placeholder: 'Filter by name', value: filter.text,
        oninput: (e) => { filter.text = e.target.value.toLowerCase(); rerender(); } }),
      h('select', { onchange: (e) => { filter.kind = e.target.value; rerender(); } },
        h('option', { value: '' }, 'All kinds'), kinds.map((k) => h('option', { value: k, selected: k === filter.kind }, k))),
      h('label', {}, h('input', { type: 'checkbox', checked: filter.families, onchange: (e) => { filter.families = e.target.checked; rerender(); } }), ' Platforms only'),
      h('span', { class: 'spacer' }),
      h('span', { class: 'muted' }, `${num(rows.length)} shown`),
      h('button', { class: 'ghost small', onclick: () => download('emthreat-software.csv', exportRows(rows)) }, 'Export CSV')),
    tableHolder);
  function rerender() {
    const el = viewSoftware();
    view.replaceChildren(el);
    const input = el.querySelector('input[type=search]');
    input.focus(); input.setSelectionRange(input.value.length, input.value.length);
  }
}

async function viewDetail(id) {
  let d;
  try {
    d = await api(`/api/software/${encodeURIComponent(id)}?` + params());
  } catch (err) {
    return h('div', { class: 'empty' }, h('h1', {}, 'Not in this view'), h('p', {}, err.message + '.'),
      h('p', { class: 'hint' }, filtersActive() || app.window !== '30' ? 'It may only appear outside the current window, source or threat filter.' : 'It may not have been seen in any feed yet.'),
      h('p', {}, h('a', { href: '#/software' }, '← All software')));
  }
  const stack = currentStack();
  const regex = d.paths.map((p) => '/' + p.pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
  const pathsList = d.paths.map((p) => '/' + p.pattern).join('\n');
  const refs = d.references.map((r) => {
    const href = safeHref(r.url);
    return h('li', {}, href ? h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, r.title) : r.title, r.date ? h('span', { class: 'muted' }, ` (${r.date})`) : null);
  });
  const btnRegex = h('button', { class: 'ghost small', onclick: (e) => copy(regex, e.target) }, 'Copy as log-search regex');
  const btnList = h('button', { class: 'ghost small', onclick: (e) => copy(pathsList, e.target) }, 'Copy path list');
  const btnHunt = h('button', { class: 'small', onclick: () => openHunt({ software: [d.id] }, d.name) }, 'Hunt on my servers');
  const actions = h('div', { class: 'toolbar' }, h('span', { class: 'spacer' }), exportMenu([d.id], d.name), briefMenu(d.id), btnHunt);
  app.pageHunt = () => openHunt({ software: [d.id] }, d.name);
  const ex = d.exploits || { kev: [], cves: [] };
  const markers = ex.kev.filter((e) => e.match === 'catalog').map((e) => ({ date: e.date_added, label: `${e.cve}: ${e.name}`, short: 'KEV', title: 'Added to CISA KEV' }));
  if (ex.disclosed) markers.push({ date: ex.disclosed, label: 'Disclosed (earliest catalog reference)', short: 'Disclosed', title: '' });
  const kevCves = new Set(ex.kev.map((e) => e.cve));
  const otherCves = ex.cves.filter((c) => !kevCves.has(c.cve));
  const exploits = h('div', {},
    h('h2', {}, 'Exploit context'),
    ex.kev.length ? [
      h('p', { class: 'muted' }, `${ex.kev.length} known exploited CVE(s) in CISA KEV. Dashed lines on the chart above mark when each was added, so you can see how fast attacks followed.`),
      h('div', { class: 'table-wrap exploits' }, h('table', {},
        h('thead', {}, h('tr', {}, ['CVE', 'Vulnerability', 'Added to KEV', 'Due', 'Ransomware', 'Match'].map((x) => h('th', {}, x)))),
        h('tbody', {}, ex.kev.map((e) => h('tr', {},
          h('td', { class: 'mono' }, safeHref(e.url) ? h('a', { href: e.url, target: '_blank', rel: 'noopener noreferrer' }, e.cve) : e.cve),
          h('td', {}, e.name, h('div', { class: 'muted' }, e.description)),
          h('td', {}, day(e.date_added)), h('td', {}, day(e.due_date)),
          h('td', {}, e.ransomware ? h('span', { class: 'kev' }, 'Known') : h('span', { class: 'muted' }, 'Unknown')),
          h('td', { class: 'muted', title: e.match === 'name' ? 'The plugin or component name appears in the KEV entry; confirm it is the same software' : 'Tied in the catalog' }, e.match === 'name' ? 'Name only' : 'Catalog'))))))]
      : h('p', { class: 'muted' }, ex.kev_info ? 'No known exploited CVEs in CISA KEV for this software.' : 'CISA KEV has not been downloaded yet. ',
        ex.kev_info ? null : h('button', { class: 'small ghost', onclick: () => openFeeds(true) }, 'Get KEV')),
    lagText(ex.lag),
    otherCves.length ? h('p', {}, 'Other CVEs from the catalog: ', otherCves.flatMap((c, i) => [i ? ', ' : '', h('a', { href: c.url, target: '_blank', rel: 'noopener noreferrer', class: 'mono' }, c.cve)])) : null);
  return h('div', {},
    h('p', {}, h('a', { href: '#/software' }, '← All software'), d.parent ? [' · ', h('a', { href: '#/software/' + encodeURIComponent(d.parent) }, catalogName(d.parent))] : null),
    h('h1', {}, d.name, ' ', statusChip(d.status), ' ', inStack(d, stack) ? h('span', { class: 'chip user' }, 'In your stack') : null,
      ex.kev.length ? [' ', kevBadge({ count: ex.kev.length, latest: ex.kev[0].date_added, latest_cve: ex.kev[0].cve, ransomware: ex.kev.some((e) => e.ransomware), name_only: ex.kev.every((e) => e.match === 'name') })] : null),
    h('p', { class: 'muted' }, [d.kind, d.platform].filter(Boolean).join(' · '), d.known ? '' : ' · named automatically from its path'),
    d.description ? h('p', {}, d.description) : null,
    actions,
    h('div', { class: 'tiles' },
      tile(d.recent_domains, `domains in the last ${app.window} days`),
      tile(d.baseline_avg, 'weekly average in the 8 weeks before'),
      tile(d.domains, 'domains, all time'),
      tile(d.urls, 'URLs, all time')),
    h('div', { class: 'card' }, h('h2', { style: 'margin-top:0' }, 'Distinct domains per week'),
      weeklyChart(d.weekly, d.weeks, markers),
      h('p', { class: 'muted' }, `First seen ${day(d.first_seen)}, last seen ${day(d.last_seen)}.`)),
    exploits,
    triagePanel('software', d.id, d.name),
    detectionPanel(d),
    refs.length ? [h('h2', {}, 'References'), h('ul', { class: 'refs' }, refs)] : null,
    d.children_rows.length ? [h('h2', {}, 'Plugins, themes and components'), softwareTable(d.children_rows, d.weeks, { stack, showFamily: false, compact: true })] : null,
    h('div', { class: 'toolbar' }, h('h2', { style: 'margin:0' }, 'Paths seen'), h('span', { class: 'spacer' }), btnRegex, btnList),
    h('p', { class: 'muted' }, 'Search your own web server logs for these paths to check whether attackers have probed you. Hunt on my servers gives ready-made Splunk, Sentinel and Elastic queries, Sigma and YARA rules.'),
    h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Path'), h('th', { class: 'num' }, 'Domains'), h('th', { class: 'num' }, 'URLs'))),
      h('tbody', {}, d.paths.map((p) => h('tr', {}, h('td', { class: 'mono' }, '/' + p.pattern), h('td', { class: 'num' }, num(p.domains)), h('td', { class: 'num' }, num(p.urls))))))),
    h('details', { class: 'card' }, h('summary', {}, 'Matched by these fingerprints'),
      h('ul', {}, d.fingerprints.map((f) => h('li', {}, h('code', {}, f.path), ` ${f.confidence} confidence`, f.user_defined ? ' (your label)' : '', f.note ? h('span', { class: 'muted' }, ` · ${f.note}`) : null)))),
    h('div', { class: 'cols' },
      h('div', {}, h('h2', {}, 'Top domains'), simpleTable(['Domain', 'URLs'], d.top_domains.map((x) => [pivot(x.domain, 'host:' + x.domain), x.urls]))),
      h('div', {}, h('h2', {}, 'Brands targeted'), d.targets.length ? simpleTable(['Target', 'URLs'], d.targets.map((x) => [pivot(x.target, 'brand:' + x.target), x.urls])) : h('p', { class: 'muted' }, 'The feed did not include targets.'))),
    h('div', { class: 'cols' },
      h('div', {}, h('h2', {}, 'Hosting networks'), d.networks.length
        ? simpleTable(['Network', 'Domains'], d.networks.map((x) => [pivot(`AS${x.asn}${x.as_name ? ' ' + x.as_name : ''}`, 'asn:' + x.asn), x.domains]))
        : h('p', { class: 'muted' }, 'No ASN data yet. PhishTank and PhishStats include it; enrichment adds it for other feeds.')),
      h('div', {}, h('h2', {}, 'Hosting countries'), d.countries.length
        ? simpleTable(['Country', 'Domains'], d.countries.map((x) => [pivot(x.country, 'country:' + x.country), x.domains]))
        : h('p', { class: 'muted' }, 'No country data yet.'))),
    h('h2', {}, 'Most recent URLs'),
    h('p', { class: 'muted' }, 'Defanged for safety. Copy gives the original URL.'),
    h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Submitted'), h('th', {}, 'URL'), h('th', {}, 'IP'), h('th', {}, 'ASN'), h('th', {}, 'Country'), h('th', {}, 'Target'), h('th', {}, 'Feeds'), h('th', {}, ''))),
      h('tbody', {}, d.samples.map((x) => h('tr', {}, h('td', {}, day(x.submitted_at)), h('td', { class: 'url mono' }, pivot(defang(x.url), 'host:' + x.domain)),
        h('td', { class: 'mono' }, pivot(x.ip, 'ip:' + x.ip)), h('td', { class: 'mono' }, x.asn ? pivot('AS' + x.asn, 'asn:' + x.asn) : ''), h('td', {}, pivot(x.country, 'country:' + x.country)), h('td', {}, pivot(x.target, 'brand:' + x.target)),
        h('td', { class: 'muted' }, (x.sources || []).join(', ')),
        h('td', {}, h('button', { class: 'ghost small', onclick: (e) => copy(x.url, e.target) }, 'Copy'))))))));
}

function simpleTable(headers, rows) {
  return h('div', { class: 'table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, headers.map((x, i) => h('th', { class: i ? 'num' : '' }, x)))),
    h('tbody', {}, rows.map((r) => h('tr', {}, r.map((c, i) => h('td', { class: i ? 'num' : 'mono' }, i ? num(c) : c)))))));
}

async function viewUnmapped() {
  if (!app.state.summary.urls) return emptyData();
  const minDomains = app.unmappedMin || 2;
  const data = await api('/api/unmapped?' + params({ min_domains: minDomains }));
  const showBenign = !!app.unmappedShowBenign;
  const rows = data.patterns.filter((r) => showBenign || !r.triage || r.triage.status !== 'benign');
  const hiddenBenign = data.patterns.length - rows.length;
  const triageSelect = (r) => h('select', { class: 'triage-select', disabled: !canWrite(), title: 'Triage this path',
    onchange: async (e) => {
      try { await saveTriage('path', r.pattern, { status: e.target.value }); toast(`/${r.pattern}: ${TRIAGE_TEXT[e.target.value]}.`); route(); }
      catch (err) { toast(err.message); }
    } }, ['new', 'investigating', 'benign', 'actioned'].map((x) => h('option', { value: x, selected: (r.triage ? r.triage.status : 'new') === x }, TRIAGE_TEXT[x])));
  return h('div', {},
    h('h1', {}, 'Recurring paths with no known software'),
    h('p', { class: 'muted' }, 'These paths repeat across domains but match nothing in the catalog. Label one and every URL with it is mapped automatically from then on. Generic folders such as images/ are hidden.'),
    h('div', { class: 'toolbar' },
      h('label', {}, 'At least ', h('input', { type: 'number', min: 1, value: minDomains, style: 'width:64px',
        onchange: (e) => { app.unmappedMin = Math.max(1, parseInt(e.target.value, 10) || 1); route(); } }), ' domains'),
      h('label', {}, h('input', { type: 'checkbox', checked: showBenign, onchange: (e) => { app.unmappedShowBenign = e.target.checked; route(); } }),
        ` Show paths triaged benign${hiddenBenign ? ` (${hiddenBenign})` : ''}`),
      h('span', { class: 'spacer' }), h('span', { class: 'muted' }, `${num(rows.length)} paths`),
      h('button', { class: 'ghost small', onclick: () => openShare().catch((err) => toast(err.message)) }, 'Share with other teams…'),
      h('button', { class: 'ghost small', onclick: () => download('emthreat-unmapped.csv', [['pattern', 'domains', 'urls', 'urls_in_window'], ...rows.map((r) => [r.pattern, r.domains, r.urls, r.recent_urls])]) }, 'Export CSV')),
    rows.length ? h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Path'), h('th', { class: 'num' }, 'Domains'), h('th', { class: 'num' }, 'URLs'), h('th', { class: 'num' }, 'URLs in window'), h('th', {}, 'Examples'), h('th', {}, 'Suggested software'), h('th', {}, 'Triage'), h('th', {}, ''))),
      h('tbody', {}, rows.map((r) => h('tr', {},
        h('td', { class: 'mono' }, '/' + r.pattern, r.community && r.community.packs ? h('div', { class: 'muted', style: 'font-family:inherit' }, `Other teams: ${num(r.community.domains)} domains in ${r.community.packs} pack(s)`) : null),
        h('td', { class: 'num' }, num(r.domains)),
        h('td', { class: 'num' }, num(r.urls)),
        h('td', { class: 'num' }, num(r.recent_urls)),
        h('td', { class: 'url' }, h('details', {}, h('summary', {}, `${r.samples.length} examples`), r.samples.map((u) => h('div', { class: 'mono' }, defang(u))))),
        h('td', {}, suggestionCell(r)),
        h('td', {}, triageSelect(r)),
        h('td', {}, h('button', { class: 'small ghost', onclick: () => openLabel(r.pattern) }, 'Label…')))))))
      : h('p', { class: 'card muted' }, 'Every recurring path is mapped. Lower the domain threshold to see rarer paths.'));
}

// One click turns a suggestion into a catalog label.
async function acceptSuggestion(pattern, sg, button) {
  if (button) button.disabled = true;
  const path = sg.path || pattern;
  const body = { pattern: path, software_id: sg.software_id, confidence: sg.confidence, note: `Suggested: ${sg.reason}` };
  if (sg.new) Object.assign(body, { name: sg.name, kind: sg.kind });
  try {
    await api('/api/labels', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    toast(`Labelled /${path} as ${sg.name}. Matching URLs are mapped from now on; edit user_catalog.toml to undo.`);
    await loadState(); route();
  } catch (err) {
    if (button) button.disabled = false;
    toast(`Could not save the label: ${err.message}`);
  }
}

function suggestionCell(r) {
  const list = r.suggestions || [];
  if (!list.length) return h('span', { class: 'muted' }, 'No suggestion');
  const [top, ...rest] = list;
  const addBtn = (sg, cls) => {
    const b = h('button', { class: `small ${cls || ''}`, title: `Label /${sg.path || r.pattern} as ${sg.name} (${sg.confidence} confidence)`,
      onclick: () => acceptSuggestion(r.pattern, sg, b) }, sg.new ? `Add as ${sg.name}` : `Add to ${sg.name}`);
    return b;
  };
  return h('div', { class: 'suggest' },
    h('div', {}, addBtn(top)),
    h('div', { class: 'reason' }, top.reason, top.path && top.path !== r.pattern ? h('span', {}, '. Labels ', h('code', {}, '/' + top.path)) : null),
    rest.length ? h('details', { class: 'more' }, h('summary', {}, `${rest.length} more`),
      rest.map((sg) => h('div', { class: 'alt' }, addBtn(sg, 'ghost'), h('span', { class: 'reason' }, sg.reason)))) : null);
}

// ---------- dialogs ----------

function openImport() {
  document.getElementById('import-result').textContent = '';
  document.getElementById('import-dialog').showModal();
}

document.getElementById('import-submit').addEventListener('click', async (e) => {
  e.preventDefault();
  const form = document.getElementById('import-form');
  if (!form.reportValidity()) return;
  const out = document.getElementById('import-result');
  out.className = 'muted'; out.textContent = 'Importing…';
  try {
    const r = await api('/api/import', { method: 'POST', body: new FormData(form) });
    out.textContent = `Read ${num(r.read)} URLs, ${num(r.added)} new. ${num(r.total)} URLs in history.`;
    await loadState(); route();
  } catch (err) { out.className = 'error'; out.textContent = err.message; }
});

// Feeds: status, keys (write-only) and fetching.

function ago(iso) {
  if (!iso) return 'never';
  const mins = Math.round((Date.now() - new Date(iso).getTime()) / 60000);
  if (mins < 60) return `${Math.max(mins, 1)} min ago`;
  if (mins < 48 * 60) return `${Math.round(mins / 60)} h ago`;
  return `${Math.round(mins / 1440)} days ago`;
}

function feedCard(f) {
  const state = f.configured ? (f.last_error ? ['fail', 'Error'] : ['ready', 'Ready']) : ['off', 'Needs key'];
  const inputs = {};
  const rows = f.fields.map((field) => {
    const input = h('input', {
      type: field.secret ? 'password' : 'text', autocomplete: 'off',
      placeholder: field.set ? (field.set === 'env' ? 'Set by environment variable' : 'Saved (enter a new value to replace)') : (field.required ? 'Required' : 'Optional'),
    });
    inputs[field.name] = input;
    return h('div', { class: 'key-row' }, h('span', { class: 'field-label', title: field.help }, field.label), input);
  });
  const msg = h('p', { class: 'muted' });
  const save = h('button', { type: 'button', class: 'small', onclick: async () => {
    const body = {};
    for (const [name, input] of Object.entries(inputs)) if (input.value.trim()) body[name] = input.value.trim();
    if (!Object.keys(body).length) { msg.textContent = 'Enter a value first.'; return; }
    try {
      const r = await api('/api/keys/' + encodeURIComponent(f.name), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      renderFeeds(r.feeds, `Saved key for ${f.title}.`);
    } catch (err) { msg.className = 'error'; msg.textContent = err.message; }
  } }, 'Save key');
  const forget = f.fields.some((x) => x.set === 'file')
    ? h('button', { type: 'button', class: 'small ghost', onclick: async () => {
      const r = await api('/api/keys/' + encodeURIComponent(f.name), { method: 'DELETE' });
      renderFeeds(r.feeds, `Removed saved key for ${f.title}.`);
    } }, 'Remove key') : null;
  const fetchBtn = h('button', { type: 'button', class: 'small', disabled: !f.configured, onclick: () => runIngest([f.name]) }, 'Fetch now');
  return h('div', { class: 'feed' },
    h('div', { class: 'feed-head' },
      h('h3', {}, f.title), h('span', { class: `chip ${state[0]}` }, h('span', { class: 'dot' }), state[1]),
      f.paid ? h('span', { class: 'chip kind' }, 'Paid') : null,
      f.threat_type === 'malware_download' ? h('span', { class: 'chip kind' }, 'Malware URLs') : null,
      h('span', { class: 'spacer' }), fetchBtn),
    h('p', { class: 'muted' }, f.description, ' ', safeHref(f.homepage) ? h('a', { href: f.homepage, target: '_blank', rel: 'noopener noreferrer' }, 'About') : null),
    h('p', { class: 'muted' }, `${num(f.stored)} URLs stored · last fetch ${ago(f.last_fetch)}` + (f.last_added != null && f.last_fetch ? ` (${num(f.last_added)} new)` : '') + ` · at most every ${f.min_interval_minutes >= 60 ? (f.min_interval_minutes / 60) + ' h' : f.min_interval_minutes + ' min'}`),
    f.last_error ? h('p', { class: 'error' }, f.last_error) : null,
    rows.length ? h('details', { open: !f.configured && f.fields.some((x) => x.required) ? true : null }, h('summary', {}, f.fields.some((x) => x.secret) ? 'Key' : 'Settings'), rows, h('div', { class: 'key-row' }, save, forget), msg) : null);
}

function renderFeeds(feeds, message) {
  document.getElementById('feeds-list').replaceChildren(...feeds.map(feedCard));
  if (message !== undefined) {
    const out = document.getElementById('feeds-result');
    out.className = 'muted'; out.textContent = message;
  }
}

function renderKevStatus() {
  const kev = app.state && app.state.kev;
  document.getElementById('kev-status').textContent = kev
    ? `Catalog ${kev.version}, ${num(kev.count)} CVEs, released ${day(kev.released)}${kev.stale ? ' (more than a week old)' : ''}.`
    : 'Not downloaded yet.';
}

document.getElementById('kev-update').addEventListener('click', async (e) => {
  const out = document.getElementById('kev-status');
  e.target.disabled = true; out.textContent = 'Downloading…';
  try {
    const r = await api('/api/kev/update', { method: 'POST' });
    toast(`CISA KEV ${r.kev.version}: ${num(r.kev.count)} known exploited CVEs.`);
    await loadState(); renderKevStatus(); route();
  } catch (err) { out.textContent = err.message; }
  finally { e.target.disabled = false; }
});

async function openFeeds(showKev) {
  document.getElementById('feeds-result').textContent = '';
  renderKevStatus();
  document.getElementById('kev-card').open = !!showKev || !(app.state && app.state.kev);
  document.getElementById('feeds-dialog').showModal();
  try { renderFeeds((await api('/api/feeds')).feeds); } catch (err) { renderFeeds([], err.message); }
}

async function runIngest(feeds) {
  const out = document.getElementById('feeds-result');
  const buttons = document.querySelectorAll('#feeds-dialog button');
  buttons.forEach((b) => { b.dataset.wasDisabled = b.disabled; b.disabled = true; });
  out.className = 'muted'; out.textContent = 'Fetching… large feeds can take a minute.';
  try {
    const r = await api('/api/ingest', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({
      feeds, force: document.getElementById('feeds-force').checked, resolve: document.getElementById('feeds-resolve').checked }) });
    renderFeeds(r.feeds);
    out.replaceChildren(...r.results.map((x) => h('div', { class: x.status === 'error' ? 'error' : 'muted' }, `${x.title}: ${x.status === 'ok' ? '' : x.status + '. '}${x.message}`)),
      h('div', {}, `${num(r.total)} URLs in history.`));
    await loadState(); route();
  } catch (err) { out.className = 'error'; out.textContent = err.message; }
  finally { document.querySelectorAll('#feeds-dialog button').forEach((b) => { b.disabled = b.dataset.wasDisabled === 'true'; }); }
}

document.getElementById('feeds-fetch-all').addEventListener('click', () => runIngest([]));
document.getElementById('ipinfo-save').addEventListener('click', async () => {
  const input = document.getElementById('ipinfo-token');
  if (!input.value.trim()) return;
  try {
    const r = await api('/api/keys/ipinfo', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token: input.value.trim() }) });
    input.value = '';
    renderFeeds(r.feeds, 'Saved IPinfo token. Run emthreat enrich --download to fetch the database.');
  } catch (err) { document.getElementById('feeds-result').textContent = err.message; }
});

function openStackEditor(stack) {
  const dlg = document.getElementById('stack-dialog');
  const form = document.getElementById('stack-form');
  form.dataset.original = stack ? stack.name : '';
  form.elements.name.value = stack ? stack.name : '';
  document.getElementById('stack-delete').hidden = !stack;
  document.getElementById('stack-filter').value = '';
  const chosen = new Set(stack ? stack.software : []);
  const holder = document.getElementById('stack-options');
  const items = app.state.catalog.filter((c) => c.kind !== 'noise' && c.kind !== 'kit');
  // Children seen in the data but not in the catalog can be picked too.
  for (const r of app.software.software) {
    if (r.parent && !items.some((c) => c.id === r.id)) items.push({ id: r.id, name: r.name, kind: r.kind, parent: r.parent, family: r.family });
  }
  const families = items.filter((c) => !c.parent).sort((a, b) => a.name.localeCompare(b.name));
  // Checking a platform checks all of its children (and covers ones not seen
  // yet); unchecking any child turns the platform into a partial pick.
  holder.replaceChildren(...families.map((f) => {
    const familyBox = h('input', { type: 'checkbox', value: f.id, dataset: { family: f.id }, checked: chosen.has(f.id) });
    const childBoxes = items.filter((c) => c.parent === f.id).sort((a, b) => a.name.localeCompare(b.name))
      .map((c) => h('input', { type: 'checkbox', value: c.id, dataset: { parent: f.id },
        checked: chosen.has(f.id) || chosen.has(c.id) }));
    const sync = () => {
      const on = childBoxes.filter((b) => b.checked).length;
      familyBox.indeterminate = on > 0 && on < childBoxes.length;
    };
    familyBox.addEventListener('change', () => {
      childBoxes.forEach((b) => { b.checked = familyBox.checked; });
      familyBox.indeterminate = false;
    });
    childBoxes.forEach((b) => b.addEventListener('change', () => {
      if (!b.checked) familyBox.checked = false;
      else if (childBoxes.every((x) => x.checked)) familyBox.checked = true;
      sync();
    }));
    sync();
    return [
      h('label', {}, familyBox, f.name, h('span', { class: 'chip kind' }, f.kind)),
      childBoxes.map((b) => h('label', { class: 'child' }, b, items.find((c) => c.id === b.value).name)),
    ];
  }).flat(2));
  dlg.showModal();
}

document.getElementById('stack-filter').addEventListener('input', (e) => {
  const q = e.target.value.toLowerCase();
  for (const label of document.querySelectorAll('#stack-options label')) {
    label.hidden = q && !label.textContent.toLowerCase().includes(q);
  }
});

document.getElementById('stack-save').addEventListener('click', async (e) => {
  e.preventDefault();
  const form = document.getElementById('stack-form');
  if (!form.reportValidity()) return;
  const name = form.elements.name.value.trim();
  // A checked platform is saved alone (it already includes every child);
  // otherwise the individually checked children are saved.
  const checked = [...document.querySelectorAll('#stack-options input:checked')];
  const fullFamilies = new Set(checked.filter((i) => i.dataset.family).map((i) => i.value));
  const software = checked.filter((i) => !fullFamilies.has(i.dataset.parent)).map((i) => i.value);
  const original = form.dataset.original || name;
  await api('/api/stacks/' + encodeURIComponent(original), {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name, software }) });
  app.stackName = name; localStorage.setItem('emthreat.stack', name);
  document.getElementById('stack-dialog').close();
  await loadState(); route();
});

document.getElementById('stack-delete').addEventListener('click', async () => {
  const name = document.getElementById('stack-form').dataset.original;
  if (!name) return;
  await api('/api/stacks/' + encodeURIComponent(name), { method: 'DELETE' });
  app.stackName = ''; localStorage.removeItem('emthreat.stack');
  document.getElementById('stack-dialog').close();
  await loadState(); route();
});

function openLabel(pattern) {
  const form = document.getElementById('label-form');
  form.reset();
  form.dataset.pattern = pattern;
  document.getElementById('label-pattern').textContent = '/' + pattern;
  document.getElementById('label-error').textContent = '';
  const families = app.state.catalog.filter((c) => !c.parent);
  document.getElementById('label-existing').replaceChildren(...families.map((c) => h('option', { value: c.id }, `${c.name} (${c.kind})`)));
  document.getElementById('label-kind').replaceChildren(...app.state.kinds.map((k) => h('option', { value: k, selected: k === 'application' }, k)));
  document.getElementById('label-dialog').showModal();
}

document.getElementById('label-save').addEventListener('click', async (e) => {
  e.preventDefault();
  const form = document.getElementById('label-form');
  const el = form.elements;
  const body = { pattern: form.dataset.pattern, confidence: el.confidence.value, note: el.note.value };
  if (el.mode.value === 'new') {
    if (!el.name.value.trim()) { document.getElementById('label-error').textContent = 'Give the new software a name.'; return; }
    Object.assign(body, { software_id: el.name.value.trim(), name: el.name.value.trim(), kind: el.kind.value });
  } else {
    body.software_id = el.software_id.value;
  }
  try {
    await api('/api/labels', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    document.getElementById('label-dialog').close();
    await loadState(); route();
  } catch (err) { document.getElementById('label-error').textContent = err.message; }
});

// ---------- top bar ----------

document.getElementById('import-button').addEventListener('click', openImport);
document.getElementById('feeds-button').addEventListener('click', openFeeds);
document.getElementById('edit-stack').addEventListener('click', () => openStackEditor(currentStack()));
document.getElementById('stack-select').addEventListener('change', (e) => {
  if (e.target.value === '__new__') { e.target.value = app.stackName; openStackEditor(null); return; }
  app.stackName = e.target.value; localStorage.setItem('emthreat.stack', app.stackName); route();
});
document.getElementById('window-select').addEventListener('change', async (e) => {
  app.window = e.target.value; localStorage.setItem('emthreat.window', app.window);
  await loadState(); route();
});
document.getElementById('threat-select').addEventListener('change', async (e) => {
  app.threat = e.target.value; localStorage.setItem('emthreat.threat', app.threat);
  await loadState(); route();
});
document.getElementById('source-select').addEventListener('change', async (e) => {
  app.source = e.target.value; localStorage.setItem('emthreat.source', app.source);
  await loadState(); route();
});

// ---------- search and pivots ----------

const FIELD_TEXT = { ip: 'IP or network', asn: 'network', host: 'host', url: 'URL text', country: 'country', brand: 'brand', software: 'software', text: 'text' };

function searchHelp() {
  const ex = (q, what) => h('li', {}, h('a', { href: '#/search/' + encodeURIComponent(q) }, h('code', {}, q)), ' ', h('span', { class: 'muted' }, what));
  return h('div', { class: 'card query-help' }, h('h2', { style: 'margin-top:0' }, 'What you can search'),
    h('ul', {}, ex('203.0.113.7', 'an IP; 203.0.113.0/24 for a whole network'), ex('AS64500', 'every URL hosted in that network'),
      ex('host:example.com', 'a host and its subdomains; plain text matches any host containing it'),
      ex('url:/wp-content/plugins/', 'URLs containing this text (any text with a / works too)'),
      ex('brand:PayPal', 'the targeted brand'), ex('country:US', 'hosting country'), ex('software:phpunit', 'URLs credited to a software id')),
    h('p', { class: 'muted' }, 'Defanged indicators such as hxxp://bad[.]example are read as the original.'));
}

async function viewSearch(q) {
  document.getElementById('search-input').value = q;
  if (!q) return h('div', {}, h('h1', {}, 'Search'), searchHelp());
  let r;
  try {
    r = await api('/api/search?' + params({ q, limit: 200 }));
  } catch (err) {
    return h('div', {}, h('h1', {}, 'Search'), h('p', { class: 'error' }, err.message), searchHelp());
  }
  const heading = h('h1', {}, `${FIELD_TEXT[r.field] || r.field}: `, h('span', { class: 'mono' }, r.value));
  if (!r.urls) {
    return h('div', {}, heading, h('p', { class: 'muted' }, 'Nothing in the history matches. The source, threat and window filters at the top apply to search too.'), searchHelp());
  }
  const f = r.facets;
  const facet = (title, items, render) => items.length ? h('div', {}, h('h2', {}, title),
    simpleTable([title, title === 'Networks' || title === 'Countries' || title === 'Software' ? 'Domains' : 'URLs'], items.map((x) => [render(x), x.count]))) : null;
  const huntIds = f.software.map((x) => x.id);
  const indicatorKey = ['ip', 'asn', 'host', 'url'].includes(r.field) ? `${r.field}:${r.field === 'host' ? r.value.toLowerCase() : r.value}` : null;
  app.pageHunt = huntIds.length ? () => openHunt({ software: huntIds, active: true }, `software behind ${r.value}`) : null;
  const rows = r.results;
  return h('div', {},
    heading,
    h('p', { class: 'muted' }, `${num(r.urls)} URLs on ${num(r.domains)} domains, first seen ${day(r.first_seen)}, last seen ${day(r.last_seen)}. Feeds: ${f.sources.map((x) => x.value).join(', ')}.`),
    h('div', { class: 'card' }, h('h2', { style: 'margin-top:0' }, 'Distinct domains per week'), weeklyChart(r.weekly, r.weeks)),
    indicatorKey ? triagePanel('indicator', indicatorKey, indicatorKey) : null,
    h('div', { class: 'facets' },
      facet('Software', f.software, (x) => h('a', { href: '#/software/' + encodeURIComponent(x.id) }, x.value)),
      facet('Networks', f.networks, (x) => pivot(x.value + (x.label ? ' ' + x.label : ''), x.query)),
      facet('IPs', f.ips, (x) => pivot(x.value, x.query)),
      facet('Hosts', f.hosts, (x) => pivot(x.value, x.query)),
      facet('Countries', f.countries, (x) => pivot(x.value, x.query)),
      facet('Brands', f.brands, (x) => pivot(x.value, x.query))),
    h('div', { class: 'toolbar' }, h('h2', { style: 'margin:0' }, 'Most recent URLs'), h('span', { class: 'spacer' }),
      r.truncated ? h('span', { class: 'muted' }, `Showing ${num(rows.length)} of ${num(r.urls)}`) : null,
      h('button', { class: 'ghost small', onclick: () => download('emthreat-search.csv', [['submitted_at', 'url_defanged', 'host', 'ip', 'asn', 'as_name', 'country', 'target', 'software', 'feeds'],
        ...rows.map((x) => [x.submitted_at, defang(x.url), x.domain, x.ip, x.asn, x.as_name, x.country, x.target, x.software.map((sw) => sw.id).join(' '), x.sources.join(' ')])]) }, 'Export CSV'),
      h('button', { class: 'small', disabled: !huntIds.length, onclick: () => openHunt({ software: huntIds, active: true }, `software behind ${r.value}`) }, 'Hunt on my servers')),
    h('p', { class: 'muted' }, 'Defanged for safety. Click any host, IP, network, country or brand to pivot to it.'),
    h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Submitted', 'URL', 'IP', 'ASN', 'Country', 'Target', 'Software', 'Feeds', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, rows.map((x) => h('tr', {},
        h('td', {}, day(x.submitted_at)),
        h('td', { class: 'url mono' }, pivot(defang(x.url), 'host:' + x.domain)),
        h('td', { class: 'mono' }, pivot(x.ip, 'ip:' + x.ip)),
        h('td', { class: 'mono' }, x.asn ? pivot('AS' + x.asn, 'asn:' + x.asn) : ''),
        h('td', {}, pivot(x.country, 'country:' + x.country)),
        h('td', {}, pivot(x.target, 'brand:' + x.target)),
        h('td', {}, x.software.flatMap((sw, i) => [i ? ', ' : '', h('a', { href: '#/software/' + encodeURIComponent(sw.id) }, sw.name)])),
        h('td', { class: 'muted' }, x.sources.join(', ')),
        h('td', {}, h('button', { class: 'ghost small', onclick: (e) => copy(x.url, e.target) }, 'Copy'))))))));
}

document.getElementById('search-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const q = document.getElementById('search-input').value.trim();
  location.hash = '#/search/' + encodeURIComponent(q);
});

// ---------- hunt ----------

const HUNT_FILES = { splunk: 'spl', sentinel: 'kql', 'sentinel-iis': 'kql', elastic: 'esql', sigma: 'yml', yara: 'yar', find: 'sh', regex: 'txt' };
const hunt = { request: null, data: null, tab: 'splunk' };

function huntQuery() {
  const p = new URLSearchParams(params());
  for (const id of hunt.request.software || []) p.append('software', id);
  if (hunt.request.stack) p.set('stack', hunt.request.stack);
  if (document.getElementById('hunt-active').checked) p.set('active', 'true');
  for (const [key, el] of [['web_root', 'hunt-webroot'], ['splunk_index', 'hunt-splunk'], ['elastic_index', 'hunt-elastic']]) {
    const v = document.getElementById(el).value.trim();
    if (v) p.set(key, v);
  }
  return p.toString();
}

async function loadHunt() {
  const err = document.getElementById('hunt-error');
  const out = document.getElementById('hunt-output');
  err.textContent = ''; out.textContent = 'Generating…';
  const qs = huntQuery();
  document.getElementById('hunt-markdown').href = '/api/hunt.md?' + qs;
  try {
    hunt.data = await api('/api/hunt?' + qs);
  } catch (e) {
    hunt.data = null; out.textContent = ''; err.textContent = e.message; return;
  }
  const targets = document.getElementById('hunt-targets');
  if (!hunt.data.targets.length) {
    targets.replaceChildren(h('p', { class: 'muted' }, 'Nothing to hunt for: no matching software is new or emerging with usable paths. Tick "Include software that is only active" to widen it.'));
    out.textContent = '';
  } else {
    targets.replaceChildren(...hunt.data.targets.map((t) => h('span', { class: `chip ${t.status || 'quiet'}`, title: t.needles.join('  ') },
      h('span', { class: 'dot' }), t.name, ' ', h('span', { class: 'muted mono' }, t.needles.join(' ')))));
  }
  renderHuntTabs();
}

function renderHuntTabs() {
  const tabs = document.getElementById('hunt-tabs');
  const formats = hunt.data ? hunt.data.formats : [];
  tabs.replaceChildren(...formats.map((f) => h('button', { type: 'button', role: 'tab', 'aria-selected': String(f.id === hunt.tab),
    onclick: () => { hunt.tab = f.id; renderHuntTabs(); } }, f.title)));
  document.getElementById('hunt-output').textContent = hunt.data && hunt.data.targets.length ? hunt.data.outputs[hunt.tab] : '';
}

function openHunt(request, label) {
  hunt.request = request;
  localStorage.setItem('emthreat.hunted', '1');
  document.getElementById('hunt-title').textContent = `Hunt on your own servers: ${label}`;
  document.getElementById('hunt-active').checked = !!request.active;
  document.getElementById('hunt-targets').replaceChildren();
  document.getElementById('hunt-dialog').showModal();
  loadHunt();
}

document.getElementById('hunt-refresh').addEventListener('click', loadHunt);
for (const id of ['hunt-webroot', 'hunt-splunk', 'hunt-elastic']) {
  document.getElementById(id).addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); loadHunt(); } });
}
document.getElementById('hunt-active').addEventListener('change', loadHunt);
document.getElementById('hunt-copy').addEventListener('click', (e) => {
  if (hunt.data) copy(hunt.data.outputs[hunt.tab], e.target);
});
document.getElementById('hunt-download').addEventListener('click', () => {
  if (!hunt.data) return;
  const blob = new Blob([hunt.data.outputs[hunt.tab]], { type: 'text/plain' });
  const a = h('a', { href: URL.createObjectURL(blob), download: `emthreat-hunt-${hunt.tab}.${HUNT_FILES[hunt.tab]}` });
  document.body.append(a); a.click(); a.remove();
});

// ---------- saved views ----------

function currentRoute() {
  return (location.hash || '#/stack').replace(/^#/, '');
}

function describeFilters(v) {
  return [`${v.window || 7} days`, v.source || 'all feeds', v.threat ? v.threat.replace('_', ' ') : 'all threats',
    v.stack ? `stack ${v.stack}` : null, v.route && v.route !== '/stack' ? `page ${v.route}` : null].filter(Boolean).join(', ');
}

function renderViews() {
  const sel = document.getElementById('view-select');
  const views = app.state.views || [];
  sel.replaceChildren(h('option', { value: '' }, views.length ? 'Choose…' : 'None saved'),
    ...views.map((v) => h('option', { value: v.name }, v.name)),
    h('option', { value: '__save__' }, '+ Save current view…'));
  sel.value = '';
}

async function applyView(v) {
  app.window = v.window || '7'; app.source = v.source || ''; app.threat = v.threat || '';
  if (v.stack) app.stackName = v.stack;
  for (const [k, val] of [['window', app.window], ['source', app.source], ['threat', app.threat], ['stack', app.stackName]]) localStorage.setItem('emthreat.' + k, val);
  await loadState();
  const target = '#' + (v.route || '/stack');
  if (location.hash !== target) location.hash = target; else route();
  toast(`View: ${v.name}`);
}

function renderViewsList() {
  const list = document.getElementById('views-list');
  const views = app.state.views || [];
  list.replaceChildren(...views.map((v) => h('div', { class: 'view-row' },
    h('strong', {}, v.name), h('span', { class: 'muted' }, describeFilters(v)), h('span', { class: 'spacer' }),
    h('button', { type: 'button', class: 'small ghost', onclick: () => { document.getElementById('views-dialog').close(); applyView(v); } }, 'Open'),
    h('button', { type: 'button', class: 'small ghost danger', onclick: async () => {
      const r = await api('/api/views/' + encodeURIComponent(v.name), { method: 'DELETE' });
      app.state.views = r.views; renderViews(); renderViewsList();
    } }, 'Delete'))));
}

function openViews() {
  const current = { window: app.window, source: app.source, threat: app.threat, stack: app.stackName, route: currentRoute() };
  document.getElementById('view-current').textContent = 'Saves: ' + describeFilters(current) + '.';
  document.getElementById('views-error').textContent = '';
  document.getElementById('view-name').value = '';
  renderViewsList();
  document.getElementById('views-dialog').showModal();
}

document.getElementById('view-select').addEventListener('change', (e) => {
  const name = e.target.value;
  e.target.value = '';
  if (name === '__save__') { openViews(); return; }
  const v = (app.state.views || []).find((x) => x.name === name);
  if (v) applyView(v);
});

document.getElementById('view-save').addEventListener('click', async (e) => {
  e.preventDefault();
  const name = document.getElementById('view-name').value.trim();
  if (!name) { document.getElementById('views-error').textContent = 'Give the view a name.'; return; }
  try {
    const r = await api('/api/views/' + encodeURIComponent(name), { method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, window: app.window, source: app.source, threat: app.threat, stack: app.stackName, route: currentRoute() }) });
    app.state.views = r.views; renderViews();
    document.getElementById('views-dialog').close();
    toast(`Saved view ${name}.`);
  } catch (err) { document.getElementById('views-error').textContent = err.message; }
});

// ---------- first-run guide ----------

function guideSteps() {
  const st = app.state;
  return [
    { done: st.total > 0, title: 'Get phishing data',
      text: st.total > 0 ? `${num(st.total)} URLs in your history.` : 'Fetch the free feeds (OpenPhish, PhishStats) or import a PhishTank or URLhaus file. Importing daily builds the history that trends need.',
      actions: [['Open feeds', () => openFeeds()], ['Import file', () => openImport()]] },
    { done: st.stacks.length > 0, title: 'Pick the software you run',
      text: st.stacks.length ? `Stack ${st.stacks[0].name} is set up.` : 'Choose your platforms and plugins. EmThreat puts trends that touch them first and alerts on them.',
      actions: [['Create a stack', () => openStackEditor(null)]] },
    { done: localStorage.getItem('emthreat.hunted') === '1', title: 'Run your first hunt',
      text: 'On My stack or any software page, Hunt on my servers gives Splunk, Sentinel and Elastic queries, Sigma and YARA rules for what is trending.',
      actions: [['Go to my stack', () => { location.hash = '#/stack'; }]] },
  ];
}

function openGuide() {
  const list = document.getElementById('guide-steps');
  list.replaceChildren(...guideSteps().map((step, i) => h('li', { class: step.done ? 'done' : '' },
    h('span', { class: 'mark', 'aria-hidden': 'true' }, step.done ? '✓' : String(i + 1)),
    h('div', { class: 'body' }, h('strong', {}, step.title), step.done ? h('span', { class: 'muted' }, ' · done') : null,
      h('p', { class: 'muted' }, step.text),
      step.done ? null : h('div', {}, step.actions.flatMap(([label, fn], j) => [j ? ' ' : '', h('button', { type: 'button', class: j ? 'small ghost' : 'small',
        onclick: () => { document.getElementById('guide-dialog').close(); fn(); } }, label)]))))));
  document.getElementById('guide-dialog').showModal();
}

function maybeShowGuide() {
  if (localStorage.getItem('emthreat.guide') === 'dismissed') return;
  if (guideSteps().every((s) => s.done)) return;
  if (sessionStorage.getItem('emthreat.guide.shown')) return;
  sessionStorage.setItem('emthreat.guide.shown', '1');
  openGuide();
}

document.getElementById('guide-button').addEventListener('click', openGuide);
document.getElementById('guide-dismiss').addEventListener('click', () => {
  localStorage.setItem('emthreat.guide', 'dismissed');
  document.getElementById('guide-dialog').close();
});

// ---------- keyboard ----------

document.getElementById('keys-button').addEventListener('click', () => document.getElementById('keys-dialog').showModal());
let pendingG = 0;
document.addEventListener('keydown', (e) => {
  const t = e.target;
  const typing = t && (t.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName));
  if (e.key === 'Escape' && t && t.id === 'search-input') { t.blur(); return; }
  if (typing || e.metaKey || e.ctrlKey || e.altKey || document.querySelector('dialog[open]')) return;
  const now = Date.now();
  if (pendingG && now - pendingG < 1200) {
    pendingG = 0;
    const to = { s: '#/stack', a: '#/software', u: '#/unmapped', t: '#/triage', d: '#/dashboard', k: '#/kits' }[e.key];
    if (to) { e.preventDefault(); location.hash = to; }
    return;
  }
  if (e.key === '/') { e.preventDefault(); const inp = document.getElementById('search-input'); inp.focus(); inp.select(); }
  else if (e.key === '?') { e.preventDefault(); document.getElementById('keys-dialog').showModal(); }
  else if (e.key === 'g') { pendingG = now; }
  else if (e.key === 'f') { e.preventDefault(); openFeeds(); }
  else if (e.key === 'v') { e.preventDefault(); openViews(); }
  else if (e.key === 'h' && app.pageHunt) { e.preventDefault(); app.pageHunt(); }
});

// ---------- leadership dashboard ----------

function dashQuery(extra) {
  const f = app.dash || (app.dash = { from: '', to: '', stack: app.stackName || '' });
  const p = new URLSearchParams();
  if (f.from) p.set('from', f.from);
  if (f.to) p.set('to', f.to);
  if (f.stack) p.set('stack', f.stack);
  if (app.source) p.set('source', app.source);
  if (app.threat) p.set('threat', app.threat);
  for (const [k, v] of Object.entries(extra || {})) p.set(k, v);
  return p.toString();
}

function chartCard(c) {
  const src = `/api/dashboard/${c.key}.png?` + dashQuery({ scale: 2 });
  const table = h('div', { class: 'table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, c.columns.map((x) => h('th', {}, x)))),
    h('tbody', {}, (c.rows || []).map((r) => h('tr', {}, r.map((v) => h('td', {}, v === true ? 'yes' : v === false ? '' : v === null ? '—' : typeof v === 'number' ? num(v) : v)))))));
  return h('div', { class: 'card chart-card' },
    h('img', { src, alt: c.title, loading: 'lazy', width: 880 }),
    h('div', { class: 'toolbar', style: 'margin:4px 0 0' },
      h('details', { class: 'chart-table' }, h('summary', { class: 'muted' }, 'Numbers behind this chart'), table),
      h('span', { class: 'spacer' }),
      h('a', { class: 'button ghost small', href: `/api/dashboard/${c.key}.png?` + dashQuery({ scale: 2 }), download: `emthreat-${c.key}.png` }, 'PNG')));
}

async function viewDashboard() {
  if (!app.state.summary.urls) return emptyData();
  const f = app.dash || (app.dash = { from: '', to: '', stack: app.stackName || '' });
  let b, rep;
  try { [b, rep] = await Promise.all([api('/api/dashboard?' + dashQuery()), api('/api/report')]); } catch (err) {
    return h('div', { class: 'empty error' }, err.message);
  }
  const set = (key) => (e) => { f[key] = e.target.value; route(); };
  const hd = b.headline;
  const to = h('input', { type: 'email', multiple: true, placeholder: 'name@example.com, …', value: (rep.to || []).join(', '), size: 32 });
  const sendMsg = h('span', { class: 'muted' });
  const send = h('button', { class: 'small', disabled: !canWrite() || !rep.smtp, title: rep.smtp ? '' : 'Set EMTHREAT_SMTP on the server to send mail', onclick: async () => {
    const list = to.value.split(/[,;\s]+/).filter(Boolean);
    if (!list.length) { sendMsg.className = 'error'; sendMsg.textContent = 'Add at least one address.'; return; }
    send.disabled = true; sendMsg.className = 'muted'; sendMsg.textContent = 'Sending…';
    try {
      await api('/api/report/send', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ to: list, from: f.from, to_date: f.to, stack: f.stack }) });
      sendMsg.textContent = `Sent to ${list.join(', ')}.`;
    } catch (err) { sendMsg.className = 'error'; sendMsg.textContent = err.message; }
    send.disabled = false;
  } }, 'Email now');
  const groups = [['What is being attacked', ['top_software', 'stack_trend', 'change', 'lag']],
    ['Where it is hosted', ['hosting_asn', 'hosting_country']],
    ['How fast we respond', ['triage_time', 'triage_outcomes', 'detection']],
    ['Data quality', ['feeds', 'mapping']]];
  const byKey = Object.fromEntries(b.charts.map((c) => [c.key, c]));
  return h('div', {},
    h('h1', {}, 'Dashboard'),
    h('p', { class: 'muted' }, 'What is being attacked, does it touch us, and how fast do we respond. Each chart title states its finding; feeds and dates are under each chart. Your stack is blue, everything else grey.'),
    h('div', { class: 'toolbar' },
      h('label', {}, 'From ', h('input', { type: 'date', value: f.from || b.from, onchange: set('from') })),
      h('label', {}, 'To ', h('input', { type: 'date', value: f.to || b.to, onchange: set('to') })),
      h('label', {}, 'Stack ', h('select', { onchange: set('stack') }, h('option', { value: '' }, 'None'),
        app.state.stacks.map((s) => h('option', { value: s.name, selected: s.name === f.stack }, s.name)))),
      h('span', { class: 'spacer' }),
      h('a', { class: 'button ghost small', href: '/api/dashboard.pdf?' + dashQuery(), download: 'emthreat-dashboard.pdf' }, 'PDF'),
      h('a', { class: 'button ghost small', href: '/api/dashboard.md?' + dashQuery(), download: 'emthreat-dashboard.md' }, 'Markdown')),
    h('div', { class: 'tiles' },
      tile(hd.domains, `compromised domains, ${day(b.from)} to ${day(b.to)}`),
      hd.stack_domains !== null ? tile(hd.stack_domains, `ran software in stack ${b.stack}`) : null,
      h('div', { class: 'tile' }, h('div', { class: 'value' }, hd.mapped_pct === null ? '—' : `${hd.mapped_pct}%`), h('div', { class: 'label' }, 'of URLs mapped to known software'))),
    h('div', { class: 'card' },
      h('div', { class: 'toolbar', style: 'margin:0' }, h('strong', {}, 'Weekly email'), h('span', { class: 'muted' },
        rep.schedule ? `Scheduled: ${rep.schedule}.` : 'Not scheduled. Add a [report] table to alerts.toml (day, time, to) and run emthreat watch.'),
        h('span', { class: 'spacer' }), to, send),
      sendMsg.textContent || !rep.smtp ? h('p', { class: 'muted', style: 'margin:6px 0 0' }, rep.smtp ? '' : 'Sending needs EMTHREAT_SMTP on the server. ', sendMsg) : sendMsg),
    groups.flatMap(([title, keys]) => {
      const cs = keys.map((k) => byKey[k]).filter(Boolean);
      return cs.length ? [h('h2', {}, title), h('div', { class: 'chart-grid' }, cs.map(chartCard))] : [];
    }));
}

// ---------- kit clusters ----------

async function viewKits() {
  if (!app.state.summary.urls) return emptyData();
  const r = await api('/api/kits?' + params());
  const host = (k) => k.hosting.length ? k.hosting.slice(0, 2).map((x) => x.name).join(', ') : h('span', { class: 'muted' }, 'no known software');
  return h('div', {},
    h('h1', {}, 'Phishing-kit clusters'),
    h('p', { class: 'muted' }, 'Sites grouped by the kit’s own folder tree (the path after the compromised software, with random parts as *) and by kit file hashes. Sites in one cluster likely run the same kit, which can point to one actor. Confirm a cluster by hand under Team decision.'),
    h('div', { class: 'toolbar' }, h('span', { class: 'muted' }, `${num(r.kits.length)} clusters, ${num(r.files)} kit file hash(es) recorded`)),
    r.kits.length ? h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Kit signature', 'Domains', `Last ${app.window} days`, 'First seen', 'Last seen', 'Runs on', 'Targets', 'Hashes', 'Triage'].map((x, i) => h('th', { class: [1, 2].includes(i) ? 'num' : '' }, x)))),
      h('tbody', {}, r.kits.map((k) => h('tr', {},
        h('td', { class: 'mono' }, h('a', { href: '#/kits/' + k.id }, '/' + k.signature), k.new ? [' ', statusChip('new')] : null),
        h('td', { class: 'num' }, num(k.domains)), h('td', { class: 'num' }, num(k.recent_domains)),
        h('td', {}, day(k.first_seen)), h('td', {}, day(k.last_seen)), h('td', {}, host(k)),
        h('td', {}, k.targets.slice(0, 2).map((t) => t.target).join(', ')),
        h('td', { class: 'num' }, k.hashes.length || ''), h('td', {}, triageChip(k.triage)))))))
      : h('div', { class: 'empty' }, h('p', {}, 'No kit clusters yet.'), h('p', { class: 'hint' }, 'A cluster needs the same kit path on at least 3 domains.')));
}

async function viewKit(id) {
  let k;
  try { k = await api(`/api/kits/${encodeURIComponent(id)}?` + params()); } catch (err) {
    return h('div', { class: 'empty' }, h('h1', {}, 'Cluster not found'), h('p', {}, err.message), h('p', {}, h('a', { href: '#/kits' }, '← All kits')));
  }
  const weeks = Object.keys(k.weekly);
  const form = h('form', { class: 'kit-file' },
    h('label', {}, 'Found at URL', h('input', { name: 'url', required: true, placeholder: 'http://…/kit.zip', size: 40 })),
    h('label', {}, 'Kit file', h('input', { type: 'file', name: 'file' })),
    h('label', {}, 'or MD5', h('input', { name: 'md5', size: 34, pattern: '[0-9a-fA-F]{32}' })),
    h('button', { type: 'submit', class: 'small' }, 'Add hash'));
  const msg = h('span', { class: 'muted' });
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const data = new FormData(form);
    if (!data.get('file') || !data.get('file').size) data.delete('file');
    try { const r = await api('/api/kits/files', { method: 'POST', body: data }); msg.className = 'muted'; msg.textContent = `Recorded MD5 ${r.md5 || '—'}.`; route(); }
    catch (err) { msg.className = 'error'; msg.textContent = err.message; }
  });
  return h('div', {},
    h('p', {}, h('a', { href: '#/kits' }, '← All kits')),
    h('h1', {}, h('span', { class: 'mono' }, '/' + k.signature), k.new ? [' ', statusChip('new')] : null),
    k.single_software ? h('p', { class: 'lag' }, `Nearly every URL in this cluster sits on ${catalogName(k.single_software)}. These may be that software's own files (an exploit target) rather than a kit dropped on it; check a sample before confirming.`) : null,
    h('div', { class: 'tiles' }, tile(k.domains, 'domains'), tile(k.urls, 'URLs'), tile(k.recent_domains, `domains in the last ${app.window} days`), tile(k.hashes.length, 'kit file hashes')),
    weeks.length > 1 ? h('div', { class: 'card' }, h('h2', { style: 'margin-top:0' }, 'Distinct domains per week'), weeklyChart(Object.values(k.weekly), weeks, [])) : null,
    triagePanel('kit', k.id, '/' + k.signature),
    h('div', { class: 'cols' },
      h('div', {}, h('h2', {}, 'Path variants'), simpleTable(['Signature', 'Domains'], k.signatures.map((x) => ['/' + x.signature, x.domains]))),
      h('div', {}, h('h2', {}, 'Runs on compromised software'), k.hosting.length
        ? simpleTable(['Software', 'URLs'], k.hosting.map((x) => [h('a', { href: '#/software/' + encodeURIComponent(x.id) }, x.name), x.urls]))
        : h('p', { class: 'muted' }, 'No catalog software in these URLs: the kit may sit on attacker-registered domains or free hosting.'))),
    h('div', { class: 'cols' },
      h('div', {}, h('h2', {}, 'Brands targeted'), k.targets.length ? simpleTable(['Target', 'URLs'], k.targets.map((x) => [pivot(x.target, 'brand:' + x.target), x.urls])) : h('p', { class: 'muted' }, 'The feeds did not include targets.')),
      h('div', {}, h('h2', {}, 'Hosting networks'), k.networks.length ? simpleTable(['Network', 'Domains'], k.networks.map((x) => [pivot('AS' + x.asn, 'asn:' + x.asn), x.domains])) : h('p', { class: 'muted' }, 'No ASN data.'))),
    h('h2', {}, 'Kit files'),
    k.hashes.length ? h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['MD5', 'SHA-256', 'File', 'Sites'].map((x) => h('th', {}, x)))),
      h('tbody', {}, k.hashes.map((x) => h('tr', {}, h('td', { class: 'mono' }, x.md5), h('td', { class: 'mono' }, x.sha256 ? x.sha256.slice(0, 16) + '…' : ''), h('td', {}, x.file_name), h('td', { class: 'num' }, x.sites)))))) :
      h('p', { class: 'muted' }, 'No kit files recorded. If you download the kit from one of these sites (in a sandbox), add its hash: sites with the same hash join this cluster.'),
    canWrite() ? h('div', { class: 'card' }, form, msg) : null,
    h('h2', {}, 'Recent URLs'), h('p', { class: 'muted' }, 'Defanged.'),
    h('ul', { class: 'mono samples' }, k.samples.map((u) => h('li', {}, defang(u)))),
    h('p', { class: 'muted' }, `Feeds: ${k.sources.join(', ')}.`));
}

// ---------- detections and lag on the software page ----------

function lagText(lag) {
  if (!lag) return null;
  const parts = [];
  if (lag.disclosure) {
    if (lag.lag_days !== null) parts.push(`First attack wave ${day(lag.first_wave)}, ${num(lag.lag_days)} days after disclosure (${day(lag.disclosure)}).`);
    else if (!lag.history_covers_disclosure) parts.push(`Disclosed ${day(lag.disclosure)}, before the history starts, so the lag to the first wave cannot be measured.`);
    else parts.push(`Disclosed ${day(lag.disclosure)}; no wave of 3+ domains within a year after.`);
  }
  if (lag.kev_added) {
    if (lag.lead_days !== null) parts.push(lag.lead_days >= 0 ? `The feeds showed a wave ${num(lag.lead_days)} days before CISA KEV listed ${lag.kev_cve}.` : `The wave came ${num(-lag.lead_days)} days after CISA KEV listed ${lag.kev_cve}.`);
    else parts.push(`No wave within 180 days of its KEV listing (${day(lag.kev_added)}) in the history.`);
  }
  return parts.length ? h('p', { class: 'lag' }, h('strong', {}, 'Disclosure to attack. '), parts.join(' ')) : null;
}

function detectionPanel(d) {
  const ro = !canWrite();
  const list = d.detections || [];
  const name = h('input', { placeholder: 'Rule or search name', required: true, size: 28 });
  const platform = h('select', {}, ['splunk', 'sentinel', 'elastic', 'sigma', 'yara', 'waf', 'ids', 'other'].map((p) => h('option', { value: p }, p)));
  const ref = h('input', { placeholder: 'Link or rule id (optional)', size: 24 });
  const children = h('input', { type: 'checkbox' });
  const msg = h('span', { class: 'muted' });
  const add = h('button', { type: 'button', class: 'small', onclick: async () => {
    if (!name.value.trim()) { msg.className = 'error'; msg.textContent = 'Give the rule a name.'; return; }
    try {
      await api('/api/detections', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ software_id: d.id, name: name.value, platform: platform.value, reference: ref.value, covers_children: children.checked }) });
      toast(`Detection recorded for ${d.name}.`); route();
    } catch (err) { msg.className = 'error'; msg.textContent = err.message; }
  } }, 'Record detection');
  return h('div', { class: 'card' },
    h('div', { class: 'toolbar', style: 'margin-top:0' }, h('h2', { style: 'margin:0' }, 'Detection coverage'),
      list.length ? h('span', { class: 'chip t-actioned' }, h('span', { class: 'dot' }), `${list.length} deployed`) : h('span', { class: 'chip t-investigating' }, h('span', { class: 'dot' }), 'No detection')),
    list.length ? h('ul', {}, list.map((x) => h('li', {}, h('strong', {}, x.name), ` · ${x.platform} · deployed ${day(x.deployed_at)}`,
      x.software_id !== d.id ? h('span', { class: 'muted' }, ` · from ${catalogName(x.software_id)}`) : null,
      x.reference ? (safeHref(x.reference) ? [' · ', h('a', { href: x.reference, target: '_blank', rel: 'noopener noreferrer' }, 'link')] : h('span', { class: 'muted mono' }, ` · ${x.reference}`)) : null,
      !ro && x.software_id === d.id ? h('button', { class: 'ghost small', onclick: async () => { await api(`/api/detections/${x.id}`, { method: 'DELETE' }); route(); } }, 'Remove') : null)))
      : h('p', { class: 'muted' }, 'Record the SIEM search, Sigma or YARA rule, or WAF rule you deployed for this software, so the Dashboard can show where detection gaps are.'),
    ro ? null : h('div', { class: 'row' }, name, platform, ref, d.parent ? null : h('label', { class: 'inline', title: 'A rule for the whole platform that also catches its plugins or components' }, children, ' covers plugins and components'), add, msg));
}

// ---------- community sharing ----------

async function openShare() {
  let dlg = document.getElementById('share-dialog');
  if (!dlg) { dlg = h('dialog', { id: 'share-dialog', class: 'wide' }); document.body.append(dlg); }
  const r = await api('/api/share/packs');
  const k = h('input', { type: 'number', min: 3, value: r.default_k, style: 'width:5em' });
  const days = h('input', { type: 'number', min: 1, value: 90, style: 'width:5em' });
  const producer = h('input', { placeholder: 'Optional team name', maxlength: 80 });
  const labels = h('input', { type: 'checkbox', checked: true });
  const kits = h('input', { type: 'checkbox', checked: true });
  const link = h('a', { class: 'button small' }, 'Download pack');
  const refresh = () => {
    const p = new URLSearchParams({ k: k.value, days: days.value, producer: producer.value, labels: labels.checked, kits: kits.checked });
    link.href = '/api/share/export?' + p.toString(); link.setAttribute('download', 'emthreat-pack.json');
  };
  [k, days, producer, labels, kits].forEach((x) => x.addEventListener('input', refresh)); refresh();
  const file = h('input', { type: 'file', accept: '.json,application/json' });
  const msg = h('p', { class: 'muted' });
  const imp = h('button', { type: 'button', class: 'small', disabled: !canWrite(), onclick: async () => {
    if (!file.files.length) { msg.className = 'error'; msg.textContent = 'Choose a pack file.'; return; }
    const fd = new FormData(); fd.append('file', file.files[0]);
    try { const x = await api('/api/share/import', { method: 'POST', body: fd }); msg.className = 'muted'; msg.textContent = `Imported ${x.pack.id}: ${x.pack.patterns} patterns, ${x.pack.labels} labels.`; openShare(); route(); }
    catch (err) { msg.className = 'error'; msg.textContent = err.message; }
  } }, 'Import');
  dlg.replaceChildren(h('form', { method: 'dialog' },
    h('h2', {}, 'Share with other teams'),
    h('p', { class: 'muted' }, 'Optional. A pack holds only path patterns seen on at least K domains, with weekly counts and their software, kit signatures, and your path labels. It never holds URLs, hosts, IPs, networks, brands, feed names or triage decisions. Nothing is uploaded: you download the file, read it, and pass it on yourself.'),
    h('div', { class: 'card' }, h('strong', {}, 'Export'),
      h('div', { class: 'row' }, h('label', { class: 'inline' }, 'K ', k), h('label', { class: 'inline' }, 'Last ', days, ' days'), producer,
        h('label', { class: 'inline' }, labels, ' my labels'), h('label', { class: 'inline' }, kits, ' kit signatures'), link)),
    h('div', { class: 'card' }, h('strong', {}, 'Import a pack'), h('div', { class: 'row' }, file, imp), msg,
      h('p', { class: 'muted' }, 'Labels from packs appear as suggestions on Unmapped paths; they are never applied on their own.')),
    r.packs.length ? h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Pack', 'From', 'Period', 'Patterns', 'Labels', 'K', ''].map((x) => h('th', {}, x)))),
      h('tbody', {}, r.packs.map((p) => h('tr', {}, h('td', { class: 'mono' }, p.id), h('td', {}, p.producer || h('span', { class: 'muted' }, 'anonymous')),
        h('td', {}, `${p.from || '?'} to ${p.to || '?'}`), h('td', { class: 'num' }, p.patterns), h('td', { class: 'num' }, p.labels), h('td', { class: 'num' }, p.k),
        h('td', {}, canWrite() ? h('button', { type: 'button', class: 'ghost small', onclick: async () => { await api(`/api/share/packs/${encodeURIComponent(p.id)}`, { method: 'DELETE' }); openShare(); route(); } }, 'Remove') : null))))))
      : h('p', { class: 'muted' }, 'No packs imported.'),
    h('div', { class: 'actions' }, h('button', { value: 'cancel', class: 'ghost' }, 'Close'))));
  if (!dlg.open) dlg.showModal();
}

// ---------- router ----------

async function route() {
  hideTip();
  const hash = location.hash || '#/stack';
  const [, page, ...rest] = hash.split('/');
  for (const a of document.querySelectorAll('nav a')) a.classList.toggle('active', a.dataset.nav === page || (page === 'software' && a.dataset.nav === 'software'));
  if (page !== 'search') document.getElementById('search-input').value = '';
  app.pageHunt = null;
  let el;
  try {
    if (page === 'software' && rest.length) el = await viewDetail(decodeURIComponent(rest.join('/')));
    else if (page === 'software') el = viewSoftware();
    else if (page === 'unmapped') el = await viewUnmapped();
    else if (page === 'triage') el = await viewTriage();
    else if (page === 'dashboard') el = await viewDashboard();
    else if (page === 'kits' && rest.length) el = await viewKit(decodeURIComponent(rest.join('/')));
    else if (page === 'kits') el = await viewKits();
    else if (page === 'search') el = await viewSearch(decodeURIComponent(rest.join('/')));
    else el = viewStack();
  } catch (err) {
    el = h('div', { class: 'empty error' }, `Something went wrong: ${err.message}`);
  }
  view.replaceChildren(el);
}

window.addEventListener('hashchange', () => { route(); window.scrollTo(0, 0); });
async function start() {
  await loadSession();
  if (app.session.auth && !app.session.user) { showLogin(); return; }
  await loadState();
  await route();
  maybeShowGuide();
}

start().catch((err) => {
  if (err.message === 'Sign in first') return;
  view.replaceChildren(h('div', { class: 'empty error' }, `Could not reach the EmThreat server: ${err.message}`));
});
