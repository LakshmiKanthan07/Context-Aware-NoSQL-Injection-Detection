'use strict';
// Dashboard. Every number shown comes from results/csv or the running detector.
const $ = (id) => document.getElementById(id);
const el = (tag, attrs = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
};
const svg = (tag, attrs = {}) => {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  return node;
};
const COLOURS = ['var(--s1)', 'var(--s2)', 'var(--s3)'];
const fmt = (v, d = 3) => (typeof v === 'number' ? (Number.isInteger(v) ? v.toLocaleString('en-IN') : v.toFixed(d)) : (v ?? '–'));

function tip(node, text) {
  node.addEventListener('mousemove', (e) => {
    const t = $('tip');
    t.hidden = false;
    t.textContent = text;
    t.style.left = `${Math.min(e.clientX + 12, window.innerWidth - 270)}px`;
    t.style.top = `${e.clientY + 12}px`;
  });
  node.addEventListener('mouseleave', () => { $('tip').hidden = true; });
}

function legend(series) {
  if (series.length < 2) return null;
  return el('div', { class: 'legend' }, ...series.map((s, i) => {
    const swatch = el('i');
    swatch.style.background = COLOURS[i];
    return el('span', {}, swatch, s.name);
  }));
}

// Horizontal grouped bars: readable with long category names.
function barCard(title, categories, series, { max, decimals = 3, note } = {}) {
  const card = el('div', { class: 'card' }, el('h3', {}, title), note ? el('p', { class: 'muted' }, note) : null, legend(series));
  if (!categories.length) {
    card.append(el('p', { class: 'muted' }, 'No data yet.'));
    return card;
  }
  const bar = 12;
  const group = series.length * (bar + 2) + 10;
  const left = 170;
  const width = 560;
  const top = max ?? Math.max(...series.flatMap((s) => s.values.filter((v) => v !== null)), 1e-9);
  const chart = svg('svg', { viewBox: `0 0 ${width} ${categories.length * group + 4}`, role: 'img', 'aria-label': title });
  categories.forEach((category, i) => {
    const y = i * group;
    const label = svg('text', { x: left - 8, y: y + (group - 10) / 2 + 4, 'text-anchor': 'end' });
    label.textContent = category;
    chart.append(label);
    series.forEach((s, j) => {
      const value = s.values[i];
      if (value === null || value === undefined) return;
      const w = Math.max(1, (value / top) * (width - left - 60));
      const rect = svg('rect', { x: left, y: y + j * (bar + 2), width: w, height: bar, rx: 3, fill: COLOURS[j] });
      tip(rect, `${category} · ${s.name}: ${fmt(value, decimals)}`);
      const text = svg('text', { x: left + w + 6, y: y + j * (bar + 2) + 10, class: 'value' });
      text.textContent = fmt(value, decimals);
      chart.append(rect, text);
    });
  });
  card.append(chart);
  return card;
}

function table(rows, columns) {
  if (!rows?.length) return el('p', { class: 'muted' }, 'No data yet.');
  return el('table', {},
    el('thead', {}, el('tr', {}, ...columns.map(([, name]) => el('th', {}, name)))),
    el('tbody', {}, ...rows.map((r) => el('tr', {}, ...columns.map(([key]) => el('td', {}, String(fmt(r[key]))))))));
}

const unique = (rows, key) => [...new Set(rows.map((r) => r[key]))];
const lookup = (rows, where, column) => {
  const row = rows.find((r) => Object.entries(where).every(([k, v]) => r[k] === v));
  return row ? row[column] : null;
};
const median = (values) => {
  const s = [...values].sort((a, b) => a - b);
  return s.length ? s[Math.floor(s.length / 2)] : null;
};

function drawResults(R) {
  const hybrid = R.exp05_hybrid_comparison_summary || [];
  const detection = $('detection-charts');
  const payload = R.exp02_payload_only_context_set_summary || [];
  const context = R.exp03_context_aware_summary || [];
  const models = unique(context, 'model');
  for (const [metric, name] of [['f1', 'F1'], ['fpr', 'False-positive rate'], ['precision', 'Precision'], ['recall', 'Recall']]) {
    detection.append(barCard(`${name} by model`, models, [
      { name: 'payload only', values: models.map((m) => lookup(payload, { model: m }, `${metric}_mean`)) },
      { name: 'context aware', values: models.map((m) => lookup(context, { model: m }, `${metric}_mean`)) },
    ], { max: metric === 'fpr' ? undefined : 1 }));
  }
  $('detector-table').append(table(hybrid, [['detector', 'Detector'], ['features', 'Features'], ['accuracy_mean', 'Accuracy'], ['precision_mean', 'Precision'], ['recall_mean', 'Recall'], ['f1_mean', 'F1'], ['f1_std', 'F1 sd'], ['fpr_mean', 'FPR'], ['fpr_std', 'FPR sd']]));
  $('endpoint-table').append(table(R.exp05_per_endpoint_summary, [['endpoint', 'Endpoint'], ['detector', 'Detector'], ['features', 'Features'], ['precision_mean', 'Precision'], ['recall_mean', 'Recall'], ['f1_mean', 'F1'], ['fpr_mean', 'FPR']]));

  const runs = R.exp05_hybrid_comparison || [];
  for (const features of ['payload', 'context']) {
    for (const detector of ['rules', 'ml', 'hybrid']) {
      const sel = runs.filter((r) => r.features === features && r.detector === detector);
      if (!sel.length) continue;
      const total = (k) => sel.reduce((a, r) => a + r[k], 0);
      const cell = (count, row) => {
        const share = count / row;
        const td = el('td', {}, `${fmt(count)} (${Math.round(share * 100)}%)`);
        td.style.background = `color-mix(in srgb, var(--s1) ${Math.round(share * 80)}%, transparent)`;
        return td;
      };
      const [tn, fp, fn, tp] = ['tn', 'fp', 'fn', 'tp'].map(total);
      $('confusion').append(el('div', {},
        el('table', {},
          el('caption', {}, `${detector}, ${features}`),
          el('tr', {}, el('th', {}, 'actual \\ predicted'), el('th', {}, 'benign'), el('th', {}, 'attack')),
          el('tr', {}, el('th', {}, 'benign'), cell(tn, tn + fp), cell(fp, tn + fp)),
          el('tr', {}, el('th', {}, 'attack'), cell(fn, fn + tp), cell(tp, fn + tp)))));
    }
  }

  const rob = $('robustness-charts');
  const augmented = R.exp07_augmentation_held_out_summary || [];
  const combos = [['ml', 'payload'], ['ml', 'context'], ['hybrid', 'payload'], ['hybrid', 'context']];
  rob.append(barCard('Recall on an attack type removed from training', combos.map((c) => c.join(', ')), ['original', 'augmented'].map((t) => ({
    name: `${t} training`, values: combos.map(([d, f]) => lookup(augmented, { training: t, detector: d, features: f }, 'recall_unseen_mean')),
  })), { max: 1 }));
  const held = (R.exp06_held_out_operator_types_summary || []).filter((r) => r.features === 'context');
  const types = unique(held, 'held_out_type');
  rob.append(barCard('Held-out attack type, context-aware', types, ['ml', 'hybrid', 'rules'].map((d) => ({
    name: d, values: types.map((t) => lookup(held, { held_out_type: t, detector: d }, 'recall_unseen_mean')),
  })), { max: 1 }));
  const transforms = (R.exp06_unseen_transforms_summary || []).filter((r) => r.features === 'context' && r.purpose === 'evaluation_only');
  const names = unique(transforms, 'transform');
  rob.append(barCard('Rewrites seen only at evaluation time', names, ['ml', 'hybrid', 'rules'].map((d) => ({
    name: d, values: names.map((t) => lookup(transforms, { transform: t, detector: d }, 'recall_mean')),
  })), { max: 1 }));
  const benign = (R.exp06_benign_under_transforms_summary || []).filter((r) => r.features === 'context');
  const changes = unique(benign, 'transform');
  rob.append(barCard('False alarms when benign requests are re-encoded', changes, ['ml', 'hybrid', 'rules'].map((d) => ({
    name: d, values: changes.map((t) => lookup(benign, { transform: t, detector: d }, 'fpr_mean')),
  })), { max: 1 }));
  const ablation = R.exp10_feature_ablation_summary || [];
  rob.append(barCard('Feature ablation: F1', ablation.map((r) => r.features), [{ name: 'F1', values: ablation.map((r) => r.f1_mean) }], { max: 1 }));

  const latency = $('latency-charts');
  for (const database of ['mock', 'mongodb']) {
    for (const [suffix, workers] of [['', '1 detector process'], ['_4workers', '4 detector processes']]) {
      const rows = R[`exp08_latency_${database}${suffix}`];
      if (!rows) continue;
      const levels = unique(rows, 'concurrency');
      for (const [column, name] of [['median_ms', 'Median'], ['p95_ms', 'P95']]) {
        latency.append(barCard(`${name} latency (ms), ${database}, ${workers}`, levels.map((c) => `${c} concurrent`), [
          { name: 'guard disabled', values: levels.map((c) => lookup(rows, { concurrency: c, detector: 'disabled' }, column)) },
          { name: 'guard enabled', values: levels.map((c) => lookup(rows, { concurrency: c, detector: 'enabled' }, column)) },
        ], { decimals: 2 }));
      }
    }
  }
  const mw = R.exp08_middleware_accuracy_mongodb || R.exp08_middleware_accuracy_mock || [];
  latency.append(el('div', { class: 'card' }, el('h3', {}, 'Running middleware on held-out requests'),
    el('div', { class: 'scroll' }, table(mw, [['endpoint', 'Endpoint'], ['benign', 'Benign'], ['benign_rejected', 'Rejected'], ['false_positive_rate', 'FPR'], ['attacks', 'Attacks'], ['attacks_rejected', 'Rejected'], ['detection_rate', 'Detected']]))));

  const spark = R.exp09_scalability || [];
  const sizes = unique(spark, 'records');
  const med = (size, key) => median(spark.filter((r) => r.records === size).map((r) => r[key]));
  const stages = ['ingestion_s', 'preprocessing_s', 'feature_extraction_s', 'sql_aggregation_s', 'train_random_forest_s', 'train_logistic_regression_s', 'total_s'];
  const big = $('bigdata-charts');
  const sizeNames = sizes.map((s) => `${fmt(s)} records`);
  big.append(barCard('Total pipeline time (s)', sizeNames, [{ name: 'seconds', values: sizes.map((s) => med(s, 'total_s')) }], { decimals: 1 }));
  big.append(barCard('Feature extraction time (s)', sizeNames, [{ name: 'seconds', values: sizes.map((s) => med(s, 'feature_extraction_s')) }], { decimals: 2 }));
  const dv = R.exp09_detection_vs_size || [];
  big.append(barCard('F1 on a fixed synthetic test log, by training size', sizeNames, ['random_forest', 'logistic_regression'].map((d) => ({
    name: d.replace('_', ' '), values: sizes.map((s) => lookup(dv, { train_records: s, detector: d }, 'f1')),
  })), { max: 1, note: 'Template data only: it checks the pipeline, not real-world accuracy.' }));
  const cores = R.exp09_core_scaling || [];
  const counts = unique(cores, 'cores');
  big.append(barCard('Cores vs time to extract 100k records (s)', counts.map((c) => `${c} core(s)`), [{ name: 'seconds', values: counts.map((c) => median(cores.filter((r) => r.cores === c).map((r) => r.ingest_preprocess_features_s))) }], { decimals: 2 }));
  $('bigdata-table').append(table(sizes.map((s) => Object.fromEntries([['records', s], ...stages.map((k) => [k, med(s, k)]), ['peak_memory_mb', med(s, 'peak_memory_mb')]])),
    [['records', 'Records'], ['ingestion_s', 'Ingest s'], ['preprocessing_s', 'Preprocess s'], ['feature_extraction_s', 'Features s'], ['sql_aggregation_s', 'SQL s'], ['train_random_forest_s', 'Train RF s'], ['train_logistic_regression_s', 'Train LR s'], ['total_s', 'Total s'], ['peak_memory_mb', 'Peak MB']]));

  const corpus = $('corpus-charts');
  const operators = (R.exp01_operator_counts || []).slice(0, 12);
  corpus.append(barCard('MongoDB operators in the 400 records', operators.map((r) => r.operator), [{ name: 'count', values: operators.map((r) => r.count) }]));
  const audit = R.exp01_audit_summary || [];
  corpus.append(barCard('Published labels by audited content', audit.map((r) => r.category), [
    { name: 'labelled benign', values: audit.map((r) => r.benign_label) },
    { name: 'labelled malicious', values: audit.map((r) => r.malicious_label) },
  ]));
  const leak = R.exp02_payload_only_corpus_summary || [];
  const leakModels = unique(leak, 'model');
  corpus.append(barCard('Payload-only F1 on the corpus', leakModels, ['grouped_by_family', 'random_rows_leaky'].map((s) => ({
    name: s.replaceAll('_', ' '), values: leakModels.map((m) => lookup(leak, { split: s, model: m }, 'f1_mean')),
  })), { max: 1 }));
}

async function refreshSession(results) {
  const status = await (await fetch('/dashboard/status')).json();
  const d = status.detector;
  $('status').textContent = d
    ? `Guard: ${status.guard} · database: ${status.database} · model: ${d.model} · hybrid policy: ${d.policy.policy} at ${d.policy.threshold}`
    : `Guard: ${status.guard} · database: ${status.database}`;
  const s = status.session;
  const ml = results.exp05_hybrid_comparison_summary || [];
  const tiles = [
    ['Requests this session', fmt(s.total)],
    ['Allowed / rejected', `${fmt(s.allowed)} / ${fmt(s.blocked)}`],
    ['Held-out F1, hybrid context', fmt(lookup(ml, { detector: 'hybrid', features: 'context' }, 'f1_mean'))],
    ['Held-out FPR, hybrid context', fmt(lookup(ml, { detector: 'hybrid', features: 'context' }, 'fpr_mean'))],
    ['Median inspection time (session)', s.medianMs === null ? '–' : `${s.medianMs.toFixed(2)} ms`],
  ];
  $('tiles').replaceChildren(...tiles.map(([name, value]) => el('div', { class: 'tile' }, el('span', {}, name), el('b', {}, value))));
  const endpoints = Object.keys(s.byEndpoint);
  const sorted = (object) => Object.entries(object).sort((a, b) => b[1] - a[1]);
  $('session-charts').replaceChildren(
    barCard('Requests by endpoint', endpoints, [
      { name: 'allowed', values: endpoints.map((e) => s.byEndpoint[e].total - s.byEndpoint[e].blocked) },
      { name: 'rejected', values: endpoints.map((e) => s.byEndpoint[e].blocked) },
    ]),
    barCard('Rules triggered', sorted(s.byRule).map((r) => r[0]), [{ name: 'hits', values: sorted(s.byRule).map((r) => r[1]) }]),
    barCard('Operators seen', sorted(s.operators).map((r) => r[0]), [{ name: 'count', values: sorted(s.operators).map((r) => r[1]) }]),
  );
}

const SAMPLES = [
  ['Normal login', '/api/login', '{"username": "alice", "password": "Alice@demo1"}'],
  ['Login with $ne', '/api/login', '{"username": "admin", "password": {"$ne": ""}}'],
  ['Login, form bracket notation', '/api/login', 'username=admin&password[$gt]='],
  ['Login, JavaScript break-out', '/api/login', '{"username": "\' || \'1\'==\'1", "password": "x"}'],
  ['Search with a price range (legitimate)', '/api/search', '{"q": "laptop", "price": {"$gt": 1000}}'],
  ['Search with operator as text', '/api/search', '{"q": "how to use $ne in mongodb"}'],
  ['Filter with $ne (legitimate)', '/api/filter', '{"filter": {"status": {"$ne": "archived"}}}'],
  ['Filter on a hidden field', '/api/filter', '{"filter": {"password": {"$ne": null}}}'],
  ['Profile update', '/api/profile', '{"name": "Alice", "age": 23}'],
  ['Profile with operator', '/api/profile', '{"email": {"$ne": null}}'],
  // More injection attempts
  ['Login with $gt on both fields', '/api/login', '{"username": {"$gt": ""}, "password": {"$gt": ""}}'],
  ['Login with match-all $regex', '/api/login', '{"username": {"$regex": "^adm"}, "password": {"$regex": ".*"}}'],
  ['Login with $in user list', '/api/login', '{"username": {"$in": ["admin", "root", "administrator"]}, "password": {"$ne": "x"}}'],
  ['Login with $exists', '/api/login', '{"username": "admin", "password": {"$exists": true}}'],
  ['Login with $where', '/api/login', '{"username": "admin", "$where": "this.password.length > 0"}'],
  ['Login with $or always true', '/api/login', '{"$or": [{"username": "admin"}, {"username": {"$ne": null}}], "password": {"$ne": ""}}'],
  ['Login, URL-encoded operator', '/api/login', 'username=admin&password%5B%24ne%5D=x'],
  ['Login, unicode-escaped operator', '/api/login', '{"username": "admin", "password": {"\\u0024ne": ""}}'],
  ['Login, duplicate keys', '/api/login', '{"username": "alice", "password": "wrong", "password": {"$ne": ""}}'],
  ['Login, $where sleep (timing)', '/api/login', '{"username": "admin", "password": {"$where": "sleep(5000) || true"}}'],
  ['Search with $where', '/api/search', '{"q": "phone", "$where": "function() { return true; }"}'],
  ['Search with catastrophic regex', '/api/search', '{"q": {"$regex": "(a+)+$"}}'],
  ['Search, JavaScript in text', '/api/search', '{"q": "\'; return db.users.find(); var x=\'"}'],
  ['Filter with $where', '/api/filter', '{"filter": {"$where": "this.role == \'admin\'"}}'],
  ['Filter, password regex probe', '/api/filter', '{"filter": {"password": {"$regex": "^a"}}}'],
  ['Filter, role field via $or', '/api/filter', '{"filter": {"$or": [{"status": "active"}, {"role": "admin"}]}}'],
  ['Filter, deeply nested', '/api/filter', '{"filter": {"$and": [{"$and": [{"$and": [{"$and": [{"$and": [{"$and": [{"status": {"$ne": null}}]}]}]}]}]}]}}'],
  ['Filter, $expr comparison', '/api/filter', '{"filter": {"$expr": {"$gt": ["$price", "$cost"]}}}'],
  ['Profile, role escalation', '/api/profile', '{"name": "Alice", "role": "admin"}'],
  ['Profile, $set injection', '/api/profile', '{"$set": {"role": "admin", "isAdmin": true}}'],
  ['Profile, $rename', '/api/profile', '{"$rename": {"password": "bio"}}'],
  // More legitimate look-alikes (should be allowed)
  ['Filter with $or and $regex (legitimate)', '/api/filter', '{"filter": {"$or": [{"name": {"$regex": "^lap", "$options": "i"}}, {"category": {"$in": ["laptops", "tablets"]}}]}}'],
  ['Search by category list (legitimate)', '/api/search', '{"q": "shoes", "category": {"$in": ["sports", "running"]}}'],
  ['Profile bio with code text (legitimate)', '/api/profile', '{"bio": "I write MongoDB queries like {$where: ...} for a living"}'],
  ['Password containing $ (legitimate)', '/api/login', '{"username": "bob", "password": "pa$$word{gt}"}'],
];

function showVerdict(r) {
  const blocked = r.decision.label === 1;
  $('verdict').replaceChildren(
    el('div', { class: `badge ${blocked ? 'block' : 'allow'}` }, blocked ? '✖ Rejected' : '✔ Allowed'),
    table([
      { stage: 'Rules', context: r.rules.label ? 'reject' : 'allow', payload: r.payload_only.rules_label ? 'reject' : 'allow' },
      { stage: `ML (${r.ml.model})`, context: `${r.ml.label ? 'reject' : 'allow'} (p=${r.ml.probability})`, payload: `${r.payload_only.ml_label ? 'reject' : 'allow'} (p=${r.payload_only.ml_probability})` },
      { stage: 'Hybrid', context: blocked ? 'reject' : 'allow', payload: r.payload_only.hybrid_label ? 'reject' : 'allow' },
    ], [['stage', 'Stage'], ['context', 'Context-aware'], ['payload', 'Payload only']]),
    el('h3', {}, 'Why'),
    el('ul', {}, ...r.decision.reasons.map((x) => el('li', {}, x))),
    el('p', { class: 'muted' }, `Detector time ${r.timings.total_ms} ms (parse ${r.timings.parse_ms}, features ${r.timings.features_ms}, rules ${r.timings.rules_ms}, model ${r.timings.ml_ms})`),
  );
  const block = (title, value) => el('div', { class: 'card' }, el('h3', {}, title), el('pre', {}, value));
  $('detail').replaceChildren(
    block('Parsed request', `endpoint: ${r.endpoint}\nformat: ${r.parse_status}\n${JSON.stringify(r.parsed, null, 2)}`),
    block('Context findings', r.context.length ? r.context.map((f) => `${f.kind}\n  at ${f.path}: ${f.detail}`).join('\n') : 'The request matches the endpoint contract.'),
    block('Non-zero features', Object.entries(r.features).map(([k, v]) => `${k} = ${Number(v.toFixed ? v.toFixed(3) : v)}`).join('\n')),
  );
}

async function main() {
  const sample = $('sample');
  SAMPLES.forEach(([name], i) => sample.append(el('option', { value: i }, name)));
  const load = () => { const [, path, body] = SAMPLES[sample.value]; $('path').value = path; $('body').value = body; };
  sample.addEventListener('change', load);
  load();
  const results = await (await fetch('/dashboard/results')).json();
  drawResults(results);
  await refreshSession(results);
  setInterval(() => refreshSession(results).catch(() => {}), 5000);
  $('run').addEventListener('click', async () => {
    const res = await fetch('/dashboard/analyse', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ path: $('path').value, body: $('body').value }),
    });
    const data = await res.json();
    if (!res.ok) $('verdict').replaceChildren(el('p', {}, data.error));
    else showVerdict(data);
  });
}

main().catch((error) => { $('status').textContent = `Could not load: ${error.message}`; });
