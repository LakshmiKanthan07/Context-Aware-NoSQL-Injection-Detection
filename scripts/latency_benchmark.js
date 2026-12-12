'use strict';
// Experiment 8: end-to-end latency with and without the guard, and the
// middleware's false-positive / detection rates on held-out requests.
//   node scripts/latency_benchmark.js            (mock database)
//   MONGO_URL=mongodb://127.0.0.1:27117 node scripts/latency_benchmark.js
//   DETECTOR_WORKERS=4 node scripts/latency_benchmark.js
const fs = require('node:fs');
const path = require('node:path');
const { createApp } = require('../app/server');
const { ROOT } = require('../app/middleware/detectorClient');

const config = require('../config/experiment.json').latency;
const CONCURRENCY = [1, 10, 50];
const WORKERS = Number(process.env.DETECTOR_WORKERS) || 1;

const requests = fs.readFileSync(path.join(ROOT, 'data', 'processed', 'deployed_test_requests.jsonl'), 'utf8')
  .trim().split('\n').map((line) => JSON.parse(line));
const benign = requests.filter((r) => r.label === 0);

const quantile = (sorted, q) => sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))];
const round = (n) => Number(n.toFixed(3));

function send(base, item) {
  return fetch(base + item.path, {
    method: item.method, headers: { 'content-type': item.content_type }, body: item.raw_body,
  }).then(async (res) => { await res.arrayBuffer(); return res; });
}

async function start(guard) {
  const instance = await createApp({ guard, logFile: path.join(ROOT, 'results', 'logs', 'benchmark.jsonl') });
  const server = instance.app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  instance.base = `http://127.0.0.1:${server.address().port}`;
  instance.stop = async () => { server.close(); server.closeAllConnections(); await instance.close(); };
  return instance;
}

async function timed(base, items, concurrency) {
  const times = [];
  let next = 0;
  const started = performance.now();
  await Promise.all(Array.from({ length: concurrency }, async () => {
    while (next < items.length) {
      const item = items[next++];
      const t0 = performance.now();
      await send(base, item);
      times.push(performance.now() - t0);
    }
  }));
  return { times, seconds: (performance.now() - started) / 1000 };
}

function csv(name, rows) {
  const columns = Object.keys(rows[0]);
  const text = [columns.join(','), ...rows.map((r) => columns.map((c) => r[c]).join(','))].join('\n');
  fs.writeFileSync(path.join(ROOT, 'results', 'csv', `${name}.csv`), `${text}\n`);
}

(async () => {
  const baseline = await start('off');
  const guarded = await start('block');
  const database = guarded.db.kind;
  const workload = Array.from({ length: config.requests }, (_, i) => benign[i % benign.length]);
  const warmup = workload.slice(0, config.warmup);
  const rows = [];
  for (const concurrency of CONCURRENCY) {
    await timed(baseline.base, warmup, concurrency);
    await timed(guarded.base, warmup, concurrency);
    // Alternate in blocks so slow drift on the machine affects both equally.
    const samples = { off: [], block: [] };
    const seconds = { off: 0, block: 0 };
    const blockSize = 500;
    for (let i = 0; i < workload.length; i += blockSize) {
      const part = workload.slice(i, i + blockSize);
      for (const [mode, instance] of [['off', baseline], ['block', guarded]]) {
        const run = await timed(instance.base, part, concurrency);
        samples[mode].push(...run.times);
        seconds[mode] += run.seconds;
      }
    }
    for (const mode of ['off', 'block']) {
      const sorted = samples[mode].sort((a, b) => a - b);
      rows.push({
        database, detector_workers: WORKERS, concurrency, detector: mode === 'off' ? 'disabled' : 'enabled', requests: sorted.length,
        median_ms: round(quantile(sorted, 0.5)), p95_ms: round(quantile(sorted, 0.95)), p99_ms: round(quantile(sorted, 0.99)),
        mean_ms: round(sorted.reduce((a, b) => a + b, 0) / sorted.length),
        throughput_rps: round(sorted.length / seconds[mode]),
      });
    }
    const [off, on] = rows.slice(-2);
    console.log(`concurrency ${concurrency}: median ${off.median_ms} -> ${on.median_ms} ms, p95 ${off.p95_ms} -> ${on.p95_ms} ms`);
  }
  const suffix = WORKERS > 1 ? `_${WORKERS}workers` : '';
  csv(`exp08_latency_${database}${suffix}`, rows);

  // Accuracy of the running middleware on every held-out request.
  const tally = {};
  for (const item of requests) {
    const res = await send(guarded.base, item);
    const t = (tally[item.endpoint] ||= { benign: 0, benign_rejected: 0, attacks: 0, attacks_rejected: 0 });
    const rejected = res.status === 403 ? 1 : 0;
    if (item.label === 0) { t.benign += 1; t.benign_rejected += rejected; }
    else { t.attacks += 1; t.attacks_rejected += rejected; }
  }
  const all = { benign: 0, benign_rejected: 0, attacks: 0, attacks_rejected: 0 };
  for (const t of Object.values(tally)) for (const k of Object.keys(all)) all[k] += t[k];
  const accuracy = Object.entries({ ...tally, all }).map(([endpoint, t]) => ({
    database, endpoint, ...t,
    false_positive_rate: round(t.benign_rejected / t.benign), detection_rate: round(t.attacks_rejected / t.attacks),
  }));
  csv(`exp08_middleware_accuracy_${database}`, accuracy);
  console.log(accuracy.at(-1));
  await baseline.stop();
  await guarded.stop();
})().catch((error) => { console.error(error); process.exit(1); });
