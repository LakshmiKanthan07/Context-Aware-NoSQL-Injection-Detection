'use strict';
// The four simulated endpoints. They build queries from the request body the way
// a careless application would, so that the guard is what stands between an
// operator object and the database. Never expose this beyond localhost.
const express = require('express');

const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function apiRouter(db, guards) {
  const router = express.Router();
  const handle = (fn) => async (req, res) => {
    try {
      await fn(req, res);
    } catch (error) {
      res.status(400).json({ error: 'query failed', detail: error.message });
    }
  };

  router.post('/login', ...guards, handle(async (req, res) => {
    const { username, password } = req.body || {};
    if (username === undefined || password === undefined) {
      return res.status(400).json({ error: 'username and password are required' });
    }
    const user = await db.users.findOne({ username, password });
    if (!user) return res.status(401).json({ ok: false });
    return res.json({ ok: true, user: user.username, role: user.role });
  }));

  router.post('/search', ...guards, handle(async (req, res) => {
    const { q, category, price } = req.body || {};
    const query = {};
    if (q !== undefined) query.name = typeof q === 'string' ? { $regex: escapeRegex(q), $options: 'i' } : q;
    if (category !== undefined) query.category = category;
    if (price !== undefined) query.price = price;
    const items = await db.products.find(query);
    res.json({ ok: true, count: items.length, items: items.map((p) => p.name) });
  }));

  router.put('/profile', ...guards, handle(async (req, res) => {
    const allowed = ['name', 'email', 'age', 'bio', 'address', 'interests'];
    const changes = Object.fromEntries(Object.entries(req.body || {}).filter(([k]) => allowed.includes(k)));
    if (!Object.keys(changes).length) return res.status(400).json({ error: 'nothing to update' });
    await db.users.updateOne({ username: 'alice' }, changes);
    return res.json({ ok: true, updated: Object.keys(changes) });
  }));

  router.post('/filter', ...guards, handle(async (req, res) => {
    const limit = Math.min(Number(req.body?.limit) || 20, 50);
    const items = await db.products.find(req.body?.filter || {}, limit);
    res.json({ ok: true, count: items.length, items: items.map((p) => p.name) });
  }));

  return router;
}

module.exports = { apiRouter };
