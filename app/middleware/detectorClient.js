'use strict';
// Keeps one Python detector process alive and matches answers to requests by id.
const { spawn } = require('node:child_process');
const readline = require('node:readline');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..', '..');

class DetectorClient {
  constructor({ python = process.env.PYTHON || 'python', timeoutMs = 2000 } = {}) {
    this.python = python;
    this.timeoutMs = timeoutMs;
    this.pending = new Map();
    this.nextId = 1;
    this.info = null;
  }

  start() {
    this.child = spawn(this.python, ['-m', 'src.middleware.sidecar'], {
      cwd: ROOT,
      env: { ...process.env, PYTHONIOENCODING: 'utf-8', PYTHONUTF8: '1' },
      stdio: ['pipe', 'pipe', 'inherit'],
    });
    return new Promise((resolve, reject) => {
      this.child.once('error', reject);
      this.child.once('exit', (code) => {
        this.info = null;
        for (const { fail } of this.pending.values()) fail(new Error('detector exited'));
        this.pending.clear();
        reject(new Error(`detector exited with code ${code}`));
      });
      readline.createInterface({ input: this.child.stdout }).on('line', (line) => {
        const message = JSON.parse(line);
        if (message.ready) {
          this.info = message;
          resolve(message);
          return;
        }
        const waiting = this.pending.get(message.id);
        if (!waiting) return;
        this.pending.delete(message.id);
        if (message.error) waiting.fail(new Error(message.error));
        else waiting.done(message.result);
      });
    });
  }

  analyse(request) {
    if (!this.info) return Promise.reject(new Error('detector is not running'));
    const id = this.nextId++;
    return new Promise((done, fail) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        fail(new Error('detector timed out'));
      }, this.timeoutMs);
      this.pending.set(id, {
        done: (value) => { clearTimeout(timer); done(value); },
        fail: (error) => { clearTimeout(timer); fail(error); },
      });
      this.child.stdin.write(`${JSON.stringify({ ...request, id })}\n`);
    });
  }

  stop() {
    if (this.child) this.child.kill();
  }
}

// Several detector processes behind one interface (DETECTOR_WORKERS, default 1).
// Each process answers one request at a time, so this raises throughput.
class DetectorPool {
  constructor({ size = Number(process.env.DETECTOR_WORKERS) || 1, ...options } = {}) {
    this.clients = Array.from({ length: Math.max(1, size) }, () => new DetectorClient(options));
    this.info = null;
  }

  async start() {
    const [first] = await Promise.all(this.clients.map((c) => c.start()));
    this.info = { ...first, workers: this.clients.length };
    return this.info;
  }

  analyse(request) {
    const live = this.clients.filter((c) => c.info);
    if (!live.length) return Promise.reject(new Error('detector is not running'));
    return live.reduce((a, b) => (b.pending.size < a.pending.size ? b : a)).analyse(request);
  }

  stop() {
    for (const client of this.clients) client.stop();
  }
}

module.exports = { DetectorClient, DetectorPool, ROOT };
