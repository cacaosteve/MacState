const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../Server/Sources/ServerApp/AlertMonitor.swift'), 'utf8');
const script = source.match(/static let script = #"""\n([\s\S]*?)\n"""#/)[1];
const flush = () => new Promise(resolve => setImmediate(resolve));
const summary = (count, fingerprint) => ({ok: true, status: 200, json: async () => ({count, fingerprint})});

function harness(responses, {secure = true, permission = 'granted'} = {}) {
  let click, timerID = 0;
  const timers = new Map();
  const button = {disabled: true, textContent: '', addEventListener: (_, callback) => { click = callback; }};
  const status = {textContent: ''};
  const shown = [], requests = [];
  class Notification {
    static permission = permission;
    static async requestPermission() { return this.permission; }
    constructor(title, options) { shown.push({title, options}); }
  }
  const window = {isSecureContext: secure, Notification, focus() {}, location: {assign() {}}};
  const context = {window, Notification, AbortController, document: {getElementById: id => id === 'alert-monitor-toggle' ? button : status},
    fetch: async (url, options) => { requests.push({url, options}); const result = responses.shift();
      if (result instanceof Error) throw result; return await (typeof result === 'function' ? result(options) : result); },
    setTimeout: (callback, ms) => { assert.ok([20000, 60000].includes(ms)); const id = ++timerID; timers.set(id, {callback, ms}); return id; },
    clearTimeout: id => { timers.delete(id); }};
  vm.runInNewContext(script, context);
  return {button, status, shown, requests, click: () => click(),
    tick: async (ms = 60000) => { const entry = [...timers].find(([, timer]) => timer.ms === ms);
      assert.ok(entry); timers.delete(entry[0]); entry[1].callback(); await flush(); },
    hasTimer: () => timers.size > 0};
}

test('monitor is opt-in, baselines silently, and detects a changed set even with the same count', async () => {
  const a = 'a'.repeat(64), b = 'b'.repeat(64);
  const h = harness([summary(2, a), summary(2, a), summary(2, b)]);
  assert.equal(h.requests.length, 0);
  await h.click(); await flush();
  assert.equal(h.requests.length, 1); assert.equal(h.shown.length, 0);
  assert.equal(h.requests[0].url, '/alerts/summary');
  assert.equal(h.requests[0].options.credentials, 'same-origin');
  await h.tick(); assert.equal(h.shown.length, 0);
  await h.tick(); assert.equal(h.shown.length, 1);
  assert.match(h.shown[0].options.body, /2 devices need attention/);
  assert.doesNotMatch(h.shown[0].options.body, /MacBook|device name/);
  await h.click(); assert.equal(h.hasTimer(), false); assert.match(h.status.textContent, /off/);
});

test('network failures retry and a revoked session stops monitoring', async () => {
  const h = harness([summary(1, 'a'.repeat(64)), new Error('offline'), {ok: false, status: 401}]);
  await h.click(); await flush(); await h.tick();
  assert.match(h.status.textContent, /failed/); assert.equal(h.shown.length, 0);
  await h.tick(); assert.match(h.status.textContent, /session has expired/);
  assert.equal(h.hasTimer(), false); assert.equal(h.shown.length, 0);
});

test('after a failed check, recovery compares against the last successful baseline', async () => {
  const h = harness([summary(1, 'a'.repeat(64)), new Error('offline'), summary(1, 'b'.repeat(64))]);
  await h.click(); await flush(); await h.tick();
  assert.equal(h.shown.length, 0);
  await h.tick(); assert.equal(h.shown.length, 1);
  assert.match(h.shown[0].options.body, /1 device needs attention/);
});

test('resolution generates a notification with a zero count', async () => {
  const h = harness([summary(1, 'a'.repeat(64)), summary(0, 'b'.repeat(64))]);
  await h.click(); await flush(); await h.tick();
  assert.equal(h.shown.length, 1); assert.match(h.shown[0].options.body, /0 devices need attention/);
});

test('stopping during a pending request ignores its later response', async () => {
  let resolve;
  const pending = new Promise(r => { resolve = r; });
  const h = harness([summary(1, 'a'.repeat(64)), pending]);
  await h.click(); await flush(); await h.tick();
  await h.click(); resolve(summary(2, 'b'.repeat(64))); await flush();
  assert.equal(h.shown.length, 0); assert.equal(h.hasTimer(), false);
  assert.match(h.status.textContent, /off/);
});

test('denied permission and insecure contexts never start a request', async () => {
  const denied = harness([], {permission: 'denied'});
  await denied.click(); await flush(); assert.equal(denied.requests.length, 0);
  assert.match(denied.status.textContent, /not granted/);
  const insecure = harness([], {secure: false});
  assert.equal(insecure.button.disabled, true); assert.equal(insecure.requests.length, 0);
});

test('a stuck request is aborted and retried without a spurious notification', async () => {
  const h = harness([options => new Promise((_, reject) => {
    options.signal.addEventListener('abort', () => reject(new Error('aborted')));
  }), summary(0, 'a'.repeat(64))]);
  await h.click(); await flush(); await h.tick(20000);
  assert.match(h.status.textContent, /failed/); assert.equal(h.shown.length, 0);
  await h.tick(); assert.match(h.status.textContent, /Monitoring/); assert.equal(h.shown.length, 0);
});

test('malformed summaries do not replace a successful baseline', async () => {
  const h = harness([summary(1, 'a'.repeat(64)), summary(-1, 'bad'), summary(1, 'b'.repeat(64))]);
  await h.click(); await flush(); await h.tick();
  assert.match(h.status.textContent, /failed/); assert.equal(h.shown.length, 0);
  await h.tick(); assert.equal(h.shown.length, 1);
});
