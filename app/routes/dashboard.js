'use strict';
// Serves the dashboard, the experiment results on disk and the live analyser.
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const { ROOT } = require('../middleware/detectorClient');

const CSV_DIR = path.join(ROOT, 'results', 'csv');

function parseCsv(text) {
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { cell += '"'; i += 1; }
      else if (c === '"') quoted = false;
      else cell += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; }
    else if (c !== '\r') cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  const [header, ...body] = rows;
  return body.map((r) => Object.fromEntries(header.map((h, i) => [h, r[i] !== '' && !Number.isNaN(Number(r[i])) ? Number(r[i]) : r[i]])));
}

function dashboardRouter({ client, stats, db, guard }) {
  const router = express.Router();
  router.use(express.static(path.join(ROOT, 'app', 'public')));

  router.get('/dashboard/results', (req, res) => {
    const results = {};
    if (fs.existsSync(CSV_DIR)) {
      for (const file of fs.readdirSync(CSV_DIR).filter((f) => f.endsWith('.csv'))) {
        results[file.slice(0, -4)] = parseCsv(fs.readFileSync(path.join(CSV_DIR, file), 'utf8'));
      }
    }
    res.json(results);
  });

  router.get('/dashboard/status', (req, res) => {
    const sorted = [...stats.latencyMs].sort((a, b) => a - b);
    const at = (q) => (sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))] : null);
    res.json({
      guard, database: db.kind, detector: client?.info || null,
      session: { ...stats, latencyMs: undefined, medianMs: at(0.5), p95Ms: at(0.95) },
    });
  });

  // Inspect only: nothing is sent to the database.
  router.post('/dashboard/analyse', express.json({ limit: '32kb' }), async (req, res) => {
    if (!client) return res.status(503).json({ error: 'guard is off' });
    const { path: target, body, query } = req.body || {};
    if (typeof target !== 'string' || typeof body !== 'string') {
      return res.status(400).json({ error: 'path and body must be strings' });
    }
    try {
      return res.json(await client.analyse({ path: target, raw_body: body, query: query || '', compare: true }));
    } catch (error) {
      return res.status(503).json({ error: error.message });
    }
  });

  return router;
}

module.exports = { dashboardRouter, parseCsv };
