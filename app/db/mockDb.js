'use strict';
// Small in-memory stand-in for the few MongoDB features the demo uses.
const isPlain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

function matchValue(actual, condition) {
  if (!isPlain(condition) || !Object.keys(condition).some((k) => k.startsWith('$'))) {
    return JSON.stringify(actual ?? null) === JSON.stringify(condition ?? null);
  }
  const values = Array.isArray(actual) ? actual : [actual];
  return Object.entries(condition).every(([op, operand]) => {
    switch (op) {
      case '$eq': return matchValue(actual, operand);
      case '$ne': return !matchValue(actual, operand);
      case '$gt': return values.some((v) => typeof v === typeof operand && v > operand);
      case '$gte': return values.some((v) => typeof v === typeof operand && v >= operand);
      case '$lt': return values.some((v) => typeof v === typeof operand && v < operand);
      case '$lte': return values.some((v) => typeof v === typeof operand && v <= operand);
      case '$in': return Array.isArray(operand) && operand.some((o) => values.includes(o));
      case '$nin': return Array.isArray(operand) && !operand.some((o) => values.includes(o));
      case '$exists': return Boolean(operand) === (actual !== undefined);
      case '$not': return !matchValue(actual, operand);
      case '$regex': {
        const re = new RegExp(operand, condition.$options || '');
        return values.some((v) => typeof v === 'string' && re.test(v));
      }
      case '$options': return true;
      default: throw new Error(`unsupported operator ${op}`);
    }
  });
}

function matches(doc, query) {
  return Object.entries(query || {}).every(([key, condition]) => {
    if (key === '$or') return condition.some((q) => matches(doc, q));
    if (key === '$and') return condition.every((q) => matches(doc, q));
    if (key === '$nor') return !condition.some((q) => matches(doc, q));
    if (key.startsWith('$')) throw new Error(`unsupported operator ${key}`);
    return matchValue(doc[key], condition);
  });
}

class Collection {
  constructor(docs) { this.docs = docs.map((d) => ({ ...d })); }
  async findOne(query) { return this.docs.find((d) => matches(d, query)) || null; }
  async find(query, limit = 20) { return this.docs.filter((d) => matches(d, query)).slice(0, limit); }
  async updateOne(query, changes) {
    const doc = await this.findOne(query);
    if (doc) Object.assign(doc, changes);
    return { matchedCount: doc ? 1 : 0 };
  }
}

module.exports = { Collection, matches };
