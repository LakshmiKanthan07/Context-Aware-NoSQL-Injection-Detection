'use strict';
// Demo application. Environment: PORT (3044), GUARD (block|monitor|off),
// MONGO_URL (local only; unset = in-memory mock), PYTHON, DETECTOR_WORKERS.
const path = require('node:path');
const express = require('express');
const { DetectorPool, ROOT } = require('./middleware/detectorClient');
const { nosqlGuard, createStats } = require('./middleware/nosqlGuard');
const { apiRouter } = require('./routes/api');
const { dashboardRouter } = require('./routes/dashboard');
const { connect } = require('./db');

async function createApp({ guard = process.env.GUARD || 'block', mongoUrl, logFile } = {}) {
  const app = express();
  app.disable('x-powered-by');
  const db = await connect(mongoUrl);
  const stats = createStats();
  let client = null;
  let guards;
  if (guard === 'off') {
    // Baseline: ordinary body parsing and no inspection.
    guards = [express.json({ limit: '16kb' }), express.urlencoded({ extended: true, limit: '16kb' })];
  } else {
    client = new DetectorPool();
    await client.start();
    guards = [
      express.raw({ type: () => true, limit: '16kb' }),
      nosqlGuard({ client, mode: guard, stats, logFile: logFile ?? path.join(ROOT, 'results', 'logs', 'requests.jsonl') }),
    ];
  }
  app.use('/api', apiRouter(db, guards));
  app.use(dashboardRouter({ client, stats, db, guard }));
  app.use((error, req, res, next) => {
    res.status(error.status || 500).json({ error: error.type || 'server error' });
  });
  const close = async () => {
    client?.stop();
    await db.close();
  };
  return { app, close, stats, db, client };
}

if (require.main === module) {
  const port = Number(process.env.PORT) || 3044;
  createApp().then(({ app, db }) => {
    app.listen(port, '127.0.0.1', () => {
      console.log(`BD-44 demo on http://127.0.0.1:${port} (database: ${db.kind})`);
    });
  }).catch((error) => {
    console.error(error.message);
    process.exit(1);
  });
}

module.exports = { createApp };
