'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { createApp } = require('../../app/server');
const { matches } = require('../../app/db/mockDb');
const { redact } = require('../../app/middleware/nosqlGuard');
const { parseCsv } = require('../../app/routes/dashboard');

async function listen(options) {
  const instance = await createApp({ logFile: null, mongoUrl: '', ...options });
  const server = instance.app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const send = (path, body, method = 'POST', type = 'application/json') =>
    fetch(base + path, { method, headers: { 'content-type': type }, body });
  const stop = async () => { server.close(); server.closeAllConnections(); await instance.close(); };
  return { ...instance, send, stop };
}

const BYPASS = '{"username":"admin","password":{"$ne":""}}';

test('without the guard the demo login can be bypassed', async () => {
  const app = await listen({ guard: 'off' });
  try {
    const res = await app.send('/api/login', BYPASS);
    assert.equal(res.status, 200);
    assert.equal((await res.json()).user, 'admin');
  } finally { await app.stop(); }
});

test('guarded application', async (t) => {
  const app = await listen({ guard: 'block' });
  try {
    await t.test('accepts legitimate requests on all four endpoints', async () => {
      const cases = [
        ['/api/login', '{"username":"alice","password":"Alice@demo1"}', 'POST'],
        ['/api/search', '{"q":"lap","price":{"$gt":100}}', 'POST'],
        ['/api/profile', '{"name":"Alice","age":23}', 'PUT'],
        ['/api/filter', '{"filter":{"status":{"$ne":"archived"}}}', 'POST'],
      ];
      for (const [path, body, method] of cases) {
        const res = await app.send(path, body, method);
        assert.equal(res.status, 200, `${path} ${await res.text()}`);
      }
    });

    await t.test('rejects operator injection and explains why', async () => {
      const res = await app.send('/api/login', BYPASS);
      assert.equal(res.status, 403);
      const answer = await res.json();
      assert.ok(answer.rules.includes('R001'));
      assert.ok(answer.reasons.length > 0);
    });

    await t.test('rejects bracket-notation injection in a form body', async () => {
      const res = await app.send('/api/login', 'username=admin&password[$ne]=x', 'POST', 'application/x-www-form-urlencoded');
      assert.equal(res.status, 403);
    });

    await t.test('rejects invalid and oversized input', async () => {
      assert.equal((await app.send('/api/login', '{"username":')).status, 403);
      assert.equal((await app.send('/api/search', `{"q":"${'a'.repeat(20000)}"}`)).status, 413);
    });

    await t.test('reports its processing time', async () => {
      const res = await app.send('/api/search', '{"q":"lamp"}');
      assert.ok(Number(res.headers.get('x-inspection-ms')) > 0);
      assert.ok(app.stats.latencyMs.length > 0);
    });

    await t.test('fails closed when the detector is gone', async () => {
      app.client.stop();
      await new Promise((resolve) => setTimeout(resolve, 500));
      const res = await app.send('/api/login', '{"username":"alice","password":"Alice@demo1"}');
      assert.equal(res.status, 503);
    });
  } finally { await app.stop(); }
});

test('mock database matches the operators the demo relies on', () => {
  const doc = { a: 5, s: 'hello' };
  assert.ok(matches(doc, { a: { $gt: 1, $lt: 9 } }));
  assert.ok(matches(doc, { $or: [{ a: 1 }, { s: { $regex: '^he' } }] }));
  assert.ok(!matches(doc, { a: { $nin: [5] } }));
  assert.throws(() => matches(doc, { $where: '1' }));
});

test('logs hide secret values but keep the shape', () => {
  assert.deepEqual(redact({ username: 'a', password: { $ne: 'x' } }), { username: 'a', password: { $ne: '[redacted]' } });
});

test('csv reader handles quoted cells', () => {
  assert.deepEqual(parseCsv('a,b\n"x,""y""",2\n'), [{ a: 'x,"y"', b: 2 }]);
});

test('a non-local database address is refused', async () => {
  const { connect } = require('../../app/db');
  await assert.rejects(connect('mongodb://db.example.com:27017'), /non-local/);
});
