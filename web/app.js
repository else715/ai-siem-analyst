'use strict';
const $ = id => document.getElementById(id);
const pct = n => (n * 100).toFixed(2) + '%';
const fmt = n => n.toLocaleString('en-US');
const names = {xgboost:'XGBoost', isolation_forest:'Isolation Forest', graphsage:'GraphSAGE', ensemble:'Ensemble'};
const keys = Object.keys(names);
let selected = null, evaluation = null, request = 0;
function add(parent, tag, value, className) {
  const e = document.createElement(tag);
  if (value !== undefined) e.textContent = value;
  if (className) e.className = className;
  parent.append(e);
  return e;
}
async function json(url, options) {
  const response = await fetch(url, options);
  if (!response.ok) throw new Error(response.status === 422 ?
    'Invalid flow data. See API docs for required fields. Each batch accepts 1 to 1,000 flows.' :
    'Server returned ' + response.status);
  return response.json();
}
function fail(error) {
  $('error').textContent = error.message;
  $('error').hidden = false;
}
function line(parent, left, right) {
  const row = add(parent, 'div', undefined, 'line');
  add(row, 'span', left);
  add(row, 'b', right);
}
function inspect(doc) {
  selected = doc.event_id;
  const box = $('detail');
  box.replaceChildren();
  add(box,'span',doc.alert ? 'Alert' : 'Below threshold',doc.alert ? 'flag' : 'normal');
  add(box,'h2','Risk ' + doc.risk.toFixed(3) + ' / 1');
  add(box,'p',doc.reason);
  for (const [key,v] of Object.entries(doc.evidence)) {
    const panel = add(box, 'section');
    line(panel, names[key], v.score.toFixed(3));
    const bar = add(panel, 'progress');
    bar.max = 1; bar.value = v.score; bar.setAttribute('aria-label', names[key]);
    add(panel, 'small', (v.fired ? 'Triggered' : 'Below threshold') + ' at ' + v.threshold.toFixed(3) +
        ' · Weight ' + pct(v.weight) + ' · Adds ' + v.contribution.toFixed(3));
  }
  const extra = add(box,'section');
  add(extra,'b',doc.srcip + ' → ' + doc.dstip);
  add(extra,'small',doc.proto.toUpperCase() + ' · ' + doc.service + ' · ' + doc.sbytes + ' B sent · ' + doc.dbytes + ' B received');
  add(extra,'small',doc.origin + ' · ' + new Date(doc.timestamp).toLocaleString());
  for (const key of ['user','host','process']) if(doc[key]) add(extra,'small',key + ' · ' + doc[key]);
  if (doc.imputed.length) add(extra, 'small', 'Median imputation · ' + doc.imputed.join(', '));
  add(extra, 'small', 'ID · ' + doc.event_id);
}
async function load() {
  const token = ++request;
  const params = new URLSearchParams({alerts:$('mode').value === 'alerts', ranked:$('sort').value === 'risk',
    q:$('search').value.trim(), limit:200});
  const [s, docs] = await Promise.all([json('/api/summary'), json('/api/events?' + params)]);
  if (token !== request) return;
  $('state').textContent = (s.elastic ? fmt(s.indexed) + ' indexed in Elasticsearch' : 'Local history') +
    '   /   Alert threshold ' + s.threshold.toFixed(3);
  $('total').textContent = fmt(s.total);
  $('alerts').textContent = fmt(s.alerts);
  $('peak').textContent = s.total ? s.peak.toFixed(3) : '—';
  $('bins').replaceChildren();
  s.histogram.forEach((n, i) => {
    const bar = add($('bins'), 'i', undefined, (i+.5)/10 >= s.threshold ? 'hot' : '');
    bar.style.height = (100*n/Math.max(1,...s.histogram)) + '%';
    bar.title = (i/10).toFixed(1) + '–' + ((i+1)/10).toFixed(1) + ' · ' + fmt(n);
  });
  $('rows').replaceChildren();
  $('empty').hidden = !!docs.length;
  $('empty').textContent = s.total ? 'No flows match these filters.' : 'Submit a flow or load the synthetic examples to inspect a decision.';
  $('count').textContent = 'Showing ' + docs.length + ' flows · Refreshes every 5 seconds';
  if (!docs.length) {
    selected = null;
    $('detail').replaceChildren();
    add($('detail'), 'h2', 'Decision evidence');
    add($('detail'), 'p', 'Select a flow to inspect its scores and explanation.');
    return;
  }
  inspect(docs.find(d => d.event_id === selected) || docs[0]);
  for (const doc of docs) {
    const row = add($('rows'),'tr');
    row.tabIndex = 0;
    if (doc.event_id === selected) row.className = 'selected';
    add(add(row,'td'), 'span', doc.risk.toFixed(3), doc.alert ? 'flag' : 'normal');
    add(row,'td',doc.srcip + ' → ' + doc.dstip);
    add(row,'td',doc.service);
    add(row,'td',doc.classification);
    row.onclick = () => {
      for (const other of $('rows').children) other.className = '';
      row.className = 'selected';
      inspect(doc);
    };
    row.onkeydown = ev => { if (ev.key === 'Enter') row.click(); };
  }
}
function table(id, labels, rows) {
  const parent = $(id);
  parent.replaceChildren();
  const head = add(add(parent, 'thead'), 'tr');
  labels.forEach(label => add(head, 'th', label));
  const body = add(parent,'tbody');
  for (const values of rows) {
    const row = add(body,'tr');
    values.forEach(value => add(row,'td',value));
  }
}
async function showTest() {
  evaluation = evaluation || await json('/api/evaluation');
  const r = evaluation, panel = r.metrics[$('test').value], t = r.inference;
  $('source').textContent = r.dataset + '  /  ' + fmt(r.data.retained) + ' cleaned flows';
  const x = panel.xgboost, e = panel.ensemble;
  $('compare').textContent = 'The ensemble caught ' + fmt(e.tp) + ' of ' + fmt(e.tp+e.fn) +
    ' attack flows and flagged ' + fmt(e.fp) + ' benign flows. XGBoost caught ' + fmt(x.tp) +
    ' attacks and flagged ' + fmt(x.fp) + ' benign flows.';
  table('metrics',['Model','Precision','Recall','F1','False positive rate','Average precision','Misses'],
    keys.map(k => [names[k],...['precision','recall','f1','fpr','ap'].map(m => pct(panel[k][m])),fmt(panel[k].fn)]));
  table('family',['Family','Flows',...Object.values(names)],Object.entries(r.families).map(([k,v]) =>
    [k + (r.held_out.includes(k) ? ' *' : ''),fmt(v.n),...keys.map(m => pct(v.detected[m]/v.n))]));
  const a = $('timing');
  a.replaceChildren();
  add(a,'h2','CPU benchmark');
  add(a,'p','Includes preprocessing and model scoring. Excludes HTTP and storage.');
  line(a,'Single flow, p50', t.single_p50_ms.toFixed(2) + ' ms');
  line(a,'Single flow, p95', t.single_p95_ms.toFixed(2) + ' ms');
  line(a,'Batch throughput',fmt(Math.round(t.events_per_s)) + ' / s');
  line(a,'Peak sampled memory',fmt(Math.round(r.resources.peak_sampled_rss_mib)) + ' MiB');
  add(a,'p','* Withheld during fitting and validation. An alert indicates detection, not identification of the withheld family.');
}
function tab(test) {
  $('live').hidden = test;
  $('results').hidden = !test;
  $('monitor').classList.toggle('active', !test);
  $('evaluation').classList.toggle('active', test);
  (test ? showTest() : load()).catch(fail);
}
async function submit(data) {
  $('error').hidden = true;
  const res = await json('/api/events',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
  $('notice').textContent = res.inserted + ' new flows · ' + res.duplicates + ' duplicate IDs skipped';
  // A submission can finish after the analyst starts a new search. Preserve filters.
  selected = null;
  await load();
}
$('demo').onclick = async () => {
  try { await submit(await json('/api/examples')); } catch (e) { fail(e); }
};
$('upload').onchange = async ev => {
  try {
    const file = ev.target.files[0];
    if (!file) return;
    if (file.size > 3000000) throw new Error('Use the collector for files over 3 MB.');
    const data = (await file.text()).trim();
    await submit(file.name.endsWith('.json') ? JSON.parse(data) : data.split(/\r?\n/).filter(Boolean).map(v=>JSON.parse(v)));
  } catch(e) { fail(e); } finally { ev.target.value = ''; }
};
document.querySelector('label[for=upload]').onkeydown = e => { if (e.key === 'Enter') $('upload').click(); };
$('monitor').onclick = () => tab(false);
$('evaluation').onclick = () => tab(true);
$('test').onchange = () => showTest().catch(fail);
for (const name of ['search','mode','sort']) $(name).oninput = () => load().catch(fail);
setInterval(() => { if (!$('live').hidden && !$('rows').contains(document.activeElement)) load().catch(fail); },5000);
tab(false);
