'use strict';
// Express middleware that inspects a request before any database call.
// mode "block": reject suspicious requests. mode "monitor": log only.
const fs = require('node:fs');
const path = require('node:path');

const SECRET = /pass|token|secret|key/i;

// Keeps the shape (what matters for review) while hiding secret values.
function redact(value, key = '') {
  if (Array.isArray(value)) return value.map((v) => redact(v, key));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, redact(v, k.startsWith('$') ? key : k)]));
  }
  return typeof value === 'string' && SECRET.test(key) ? '[redacted]' : value;
}

function createStats() {
  return { total: 0, allowed: 0, blocked: 0, byEndpoint: {}, byRule: {}, operators: {}, latencyMs: [] };
}

function record(stats, endpoint, result, blocked, elapsed) {
  stats.total += 1;
  stats[blocked ? 'blocked' : 'allowed'] += 1;
  const bucket = (stats.byEndpoint[endpoint] ||= { total: 0, blocked: 0 });
  bucket.total += 1;
  if (blocked) bucket.blocked += 1;
  for (const rule of result.rules.rules) stats.byRule[rule.id] = (stats.byRule[rule.id] || 0) + 1;
  for (const op of JSON.stringify(result.parsed ?? '').match(/\$[A-Za-z]+/g) || []) {
    stats.operators[op] = (stats.operators[op] || 0) + 1;
  }
  stats.latencyMs.push(elapsed);
  if (stats.latencyMs.length > 5000) stats.latencyMs.shift();
}

function nosqlGuard({ client, mode = 'block', stats = createStats(), logFile = null }) {
  if (logFile) fs.mkdirSync(path.dirname(logFile), { recursive: true });
  const log = logFile ? fs.createWriteStream(logFile, { flags: 'a' }) : null;

  return async function guard(req, res, next) {
    const started = process.hrtime.bigint();
    const raw = Buffer.isBuffer(req.body) ? req.body.toString('utf8') : '';
    const [pathname, query = ''] = req.originalUrl.split('?');
    let result;
    try {
      result = await client.analyse({ path: pathname, raw_body: raw, query });
    } catch (error) {
      // Fail closed: an uninspected request must not reach the database.
      return res.status(503).json({ error: 'inspection unavailable', detail: error.message });
    }
    const elapsed = Number(process.hrtime.bigint() - started) / 1e6;
    const suspicious = result.decision.label === 1;
    const blocked = suspicious && mode === 'block';
    record(stats, result.endpoint, result, blocked, elapsed);
    log?.write(`${JSON.stringify({
      time: new Date().toISOString(), endpoint: result.endpoint, suspicious, blocked,
      probability: result.ml.probability, rules: result.rules.rules.map((r) => r.id),
      reasons: result.decision.reasons, body: redact(result.parsed), inspectMs: Number(elapsed.toFixed(3)),
    })}\n`);
    res.set('X-Inspection-Ms', elapsed.toFixed(3));
    if (blocked) {
      return res.status(403).json({
        error: 'request rejected', reasons: result.decision.reasons,
        rules: result.rules.rules.map((r) => r.id),
      });
    }
    // Hand the route the very object that was inspected (no parser differential).
    req.body = result.parsed ?? {};
    req.detection = result;
    return next();
  };
}

module.exports = { nosqlGuard, createStats, redact };
