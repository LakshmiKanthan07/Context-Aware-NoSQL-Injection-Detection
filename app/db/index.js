'use strict';
// A local MongoDB when MONGO_URL is set, otherwise the in-memory mock.
const { Collection } = require('./mockDb');
const seed = require('./seed.json');

async function connect(url = process.env.MONGO_URL) {
  if (!url) {
    const users = new Collection(seed.users);
    const products = new Collection(seed.products);
    return { kind: 'mock', users, products, close: async () => {} };
  }
  const host = new URL(url).hostname;
  if (!['127.0.0.1', 'localhost', '[::1]'].includes(host)) {
    throw new Error(`refusing to use a non-local database (${host})`);
  }
  const { MongoClient } = require('mongodb');
  const client = new MongoClient(url, { serverSelectionTimeoutMS: 4000 });
  await client.connect();
  const db = client.db('bd44_demo');
  for (const name of ['users', 'products']) {
    await db.collection(name).deleteMany({});
    await db.collection(name).insertMany(seed[name].map((d) => ({ ...d })));
  }
  const wrap = (c) => ({
    findOne: (q) => c.findOne(q, { maxTimeMS: 1000 }),
    find: (q, limit = 20) => c.find(q, { maxTimeMS: 1000 }).limit(limit).toArray(),
    updateOne: (q, changes) => c.updateOne(q, { $set: changes }),
  });
  return { kind: 'mongodb', users: wrap(db.collection('users')), products: wrap(db.collection('products')), close: () => client.close() };
}

module.exports = { connect };
