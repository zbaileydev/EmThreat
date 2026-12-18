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

function weeklyChart(values, weeks, windowDays) {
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
  return h('div', { class: 'empty' },
    h('p', {}, 'No phishing URLs imported yet.'),
    h('p', {}, 'Fetch free feeds such as OpenPhish and PhishStats now, add keys for PhishTank, URLhaus or paid feeds, or import a file you downloaded.'),
    h('p', {}, h('button', { onclick: () => openFeeds() }, 'Open feeds'), ' ', h('button', { class: 'ghost', onclick: () => openImport() }, 'Import file')));
}

function softwareTable(rows, weeks, { stack, showFamily = true, compact = false } = {}) {
  const sortState = app.sort.software;
  const cols = [
    { key: 'name', label: 'Software' },
    { key: 'status', label: 'Status' },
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
    const av = k === 'status' ? -order[a.status] : a[k], bv = k === 'status' ? -order[b.status] : b[k];
    if (av < bv) return -sortState.dir;
    if (av > bv) return sortState.dir;
    return b.domains - a.domains;
  });
  const thead = h('tr', {}, cols.map((c) => h('th', {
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
    h('td', { class: 'num' }, num(r.recent_domains)),
    h('td', { class: 'num' }, r.baseline_avg.toFixed(1)),
    h('td', { class: 'num', title: '(domains in window + 1) / (weekly average before + 1)' }, '×' + r.score.toFixed(1)),
    h('td', {}, sparkline(r.weekly, weeks)),
    h('td', { class: 'num' }, num(r.domains)),
    h('td', {}, day(r.last_seen))));
  return h('div', { class: 'table-wrap' }, h('table', {}, h('thead', {}, thead), h('tbody', {}, body)));
}

function exportRows(rows) {
  return [['id', 'name', 'kind', 'family', 'status', 'domains_in_window', 'weekly_avg_before', 'change', 'domains_all_time', 'urls_all_time', 'first_seen', 'last_seen'],
    ...rows.map((r) => [r.id, r.name, r.kind, r.family, r.status, r.recent_domains, r.baseline_avg, r.score, r.domains, r.urls, r.first_seen, r.last_seen])];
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
  return h('div', {},
    h('h1', {}, `Stack: ${stack.name}`),
    h('p', { class: 'muted' }, `${stack.software.map(catalogName).join(', ')}.`),
    h('div', { class: 'tiles' },
      tile(mine.filter((r) => r.recent_domains).length, 'stack items seen in the window'),
      tile(hot.length, 'new or emerging'),
      tile(newChildren.length, 'plugins or components first seen in the window'),
      tile(mine.reduce((a, r) => Math.max(a, r.recent_domains), 0), 'most domains for one item in the window')),
    h('div', { class: 'toolbar' }, h('h2', { style: 'margin:0' }, 'Your stack, most urgent first'), h('span', { class: 'spacer' }),
      h('button', { class: 'ghost small', onclick: () => download(`emthreat-${stack.name}.csv`, exportRows(mine)) }, 'Export CSV')),
    mine.length ? softwareTable(mine, weeks, { stack, compact: true })
      : h('p', { class: 'card muted' }, 'Nothing from this stack appears in the data.'),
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
    return h('div', { class: 'empty' }, h('p', {}, err.message), h('a', { href: '#/software' }, 'Back to software'));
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
  return h('div', {},
    h('p', {}, h('a', { href: '#/software' }, '← All software'), d.parent ? [' · ', h('a', { href: '#/software/' + encodeURIComponent(d.parent) }, catalogName(d.parent))] : null),
    h('h1', {}, d.name, ' ', statusChip(d.status), ' ', inStack(d, stack) ? h('span', { class: 'chip user' }, 'In your stack') : null),
    h('p', { class: 'muted' }, [d.kind, d.platform].filter(Boolean).join(' · '), d.known ? '' : ' · named automatically from its path'),
    d.description ? h('p', {}, d.description) : null,
    h('div', { class: 'tiles' },
      tile(d.recent_domains, `domains in the last ${app.window} days`),
      tile(d.baseline_avg, 'weekly average in the 8 weeks before'),
      tile(d.domains, 'domains, all time'),
      tile(d.urls, 'URLs, all time')),
    h('div', { class: 'card' }, h('h2', { style: 'margin-top:0' }, 'Distinct domains per week'),
      weeklyChart(d.weekly, d.weeks),
      h('p', { class: 'muted' }, `First seen ${day(d.first_seen)}, last seen ${day(d.last_seen)}.`)),
    refs.length ? [h('h2', {}, 'References'), h('ul', { class: 'refs' }, refs)] : null,
    d.children_rows.length ? [h('h2', {}, 'Plugins, themes and components'), softwareTable(d.children_rows, d.weeks, { stack, showFamily: false, compact: true })] : null,
    h('div', { class: 'toolbar' }, h('h2', { style: 'margin:0' }, 'Paths seen'), h('span', { class: 'spacer' }), btnRegex, btnList),
    h('p', { class: 'muted' }, 'Search your own web server logs for these paths to check whether attackers have probed you.'),
    h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Path'), h('th', { class: 'num' }, 'Domains'), h('th', { class: 'num' }, 'URLs'))),
      h('tbody', {}, d.paths.map((p) => h('tr', {}, h('td', { class: 'mono' }, '/' + p.pattern), h('td', { class: 'num' }, num(p.domains)), h('td', { class: 'num' }, num(p.urls))))))),
    h('details', { class: 'card' }, h('summary', {}, 'Matched by these fingerprints'),
      h('ul', {}, d.fingerprints.map((f) => h('li', {}, h('code', {}, f.path), ` ${f.confidence} confidence`, f.user_defined ? ' (your label)' : '', f.note ? h('span', { class: 'muted' }, ` · ${f.note}`) : null)))),
    h('div', { class: 'cols' },
      h('div', {}, h('h2', {}, 'Top domains'), simpleTable(['Domain', 'URLs'], d.top_domains.map((x) => [x.domain, x.urls]))),
      h('div', {}, h('h2', {}, 'Brands targeted'), d.targets.length ? simpleTable(['Target', 'URLs'], d.targets.map((x) => [x.target, x.urls])) : h('p', { class: 'muted' }, 'The feed did not include targets.'))),
    h('div', { class: 'cols' },
      h('div', {}, h('h2', {}, 'Hosting networks'), d.networks.length
        ? simpleTable(['Network', 'Domains'], d.networks.map((x) => [`AS${x.asn}${x.as_name ? ' ' + x.as_name : ''}`, x.domains]))
        : h('p', { class: 'muted' }, 'No ASN data yet. PhishTank and PhishStats include it; enrichment adds it for other feeds.')),
      h('div', {}, h('h2', {}, 'Hosting countries'), d.countries.length
        ? simpleTable(['Country', 'Domains'], d.countries.map((x) => [x.country, x.domains]))
        : h('p', { class: 'muted' }, 'No country data yet.'))),
    h('h2', {}, 'Most recent URLs'),
    h('p', { class: 'muted' }, 'Defanged for safety. Copy gives the original URL.'),
    h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Submitted'), h('th', {}, 'URL'), h('th', {}, 'IP'), h('th', {}, 'ASN'), h('th', {}, 'Country'), h('th', {}, 'Target'), h('th', {}, 'Feeds'), h('th', {}, ''))),
      h('tbody', {}, d.samples.map((x) => h('tr', {}, h('td', {}, day(x.submitted_at)), h('td', { class: 'url mono' }, defang(x.url)),
        h('td', { class: 'mono' }, x.ip || ''), h('td', { class: 'mono' }, x.asn ? 'AS' + x.asn : ''), h('td', {}, x.country || ''), h('td', {}, x.target),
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
  const rows = data.patterns;
  return h('div', {},
    h('h1', {}, 'Recurring paths with no known software'),
    h('p', { class: 'muted' }, 'These paths repeat across domains but match nothing in the catalog. Label one and every URL with it is mapped automatically from then on. Generic folders such as images/ are hidden.'),
    h('div', { class: 'toolbar' },
      h('label', {}, 'At least ', h('input', { type: 'number', min: 1, value: minDomains, style: 'width:64px',
        onchange: (e) => { app.unmappedMin = Math.max(1, parseInt(e.target.value, 10) || 1); route(); } }), ' domains'),
      h('span', { class: 'spacer' }), h('span', { class: 'muted' }, `${num(rows.length)} paths`),
      h('button', { class: 'ghost small', onclick: () => download('emthreat-unmapped.csv', [['pattern', 'domains', 'urls', 'urls_in_window'], ...rows.map((r) => [r.pattern, r.domains, r.urls, r.recent_urls])]) }, 'Export CSV')),
    rows.length ? h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, 'Path'), h('th', { class: 'num' }, 'Domains'), h('th', { class: 'num' }, 'URLs'), h('th', { class: 'num' }, 'URLs in window'), h('th', {}, 'Examples'), h('th', {}, ''))),
      h('tbody', {}, rows.map((r) => h('tr', {},
        h('td', { class: 'mono' }, '/' + r.pattern),
        h('td', { class: 'num' }, num(r.domains)),
        h('td', { class: 'num' }, num(r.urls)),
        h('td', { class: 'num' }, num(r.recent_urls)),
        h('td', { class: 'url' }, h('details', {}, h('summary', {}, `${r.samples.length} examples`), r.samples.map((u) => h('div', { class: 'mono' }, defang(u))))),
        h('td', {}, h('button', { class: 'small', onclick: () => openLabel(r.pattern) }, 'Label')))))))
      : h('p', { class: 'card muted' }, 'Every recurring path is mapped. Lower the domain threshold to see rarer paths.'));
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

async function openFeeds() {
  document.getElementById('feeds-result').textContent = '';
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

// ---------- router ----------

async function route() {
  hideTip();
  const hash = location.hash || '#/stack';
  const [, page, ...rest] = hash.split('/');
  for (const a of document.querySelectorAll('nav a')) a.classList.toggle('active', a.dataset.nav === page || (page === 'software' && a.dataset.nav === 'software'));
  let el;
  try {
    if (page === 'software' && rest.length) el = await viewDetail(decodeURIComponent(rest.join('/')));
    else if (page === 'software') el = viewSoftware();
    else if (page === 'unmapped') el = await viewUnmapped();
    else el = viewStack();
  } catch (err) {
    el = h('div', { class: 'empty error' }, `Something went wrong: ${err.message}`);
  }
  view.replaceChildren(el);
}

window.addEventListener('hashchange', () => { route(); window.scrollTo(0, 0); });
loadState().then(route).catch((err) => { view.replaceChildren(h('div', { class: 'empty error' }, `Could not reach the EmThreat server: ${err.message}`)); });
