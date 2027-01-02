'use strict';

const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../../Shared/Web/transfer-monitor.js'), 'utf8');

// Control both fetch completion and elapsed time without a browser or a running service.
function monitor({hidden = false, interval} = {}) {
  const document = Object.assign(new EventTarget(), {hidden});
  const timers = new Map(), requests = [], updates = [], errors = [];
  let next = 0, now = 0;
  const watch = vm.runInNewContext(source + '\nwatchTransfers', {
    document, AbortController, performance: {now: () => now},
    setTimeout(fn, delay) { timers.set(++next, {fn, delay}); return next; },
    clearTimeout(id) { timers.delete(id); }
  });
  const stop = watch(signal => new Promise((resolve, reject) => {
    requests.push({signal, resolve, reject});
  }), data => updates.push(data), error => errors.push(error), interval);
  return {
    requests, updates, errors, timers, stop,
    visible(visible) {
      document.hidden = !visible;
      document.dispatchEvent(new Event('visibilitychange'));
    },
    elapse(ms) { now += ms; },
    tick() {
      assert.equal(timers.size, 1);
      const [id, {delay, fn}] = timers.entries().next().value;
      timers.delete(id);
      now += delay;
      fn();
      return delay;
    }
  };
}
const settled = () => new Promise(resolve => setImmediate(resolve));

test('resuming takes a fresh snapshot even when cancellation is late', async () => {
  const page = monitor({hidden: true});
  assert.equal(page.requests.length, 0);
  page.visible(true);
  page.visible(true);
  assert.equal(page.requests.length, 1);
  page.visible(false);
  assert.ok(page.requests[0].signal.aborted);
  page.visible(true);
  assert.equal(page.requests.length, 2);
  page.requests[1].resolve('current');
  page.requests[0].resolve('stale');
  await settled();
  assert.deepEqual(page.updates, ['current']);
  assert.equal(page.timers.size, 1);
  page.visible(false);
  assert.equal(page.timers.size, 0);
  page.stop();
});

test('disposal cancels requests and suppresses late errors and retries', async () => {
  const page = monitor();
  page.stop();
  assert.ok(page.requests[0].signal.aborted);
  page.requests[0].reject(new Error('cancelled'));
  await settled();
  page.visible(true);
  assert.equal(page.requests.length, 1);
  assert.deepEqual(page.errors, []);
  assert.equal(page.timers.size, 0);
});

test('polls compensate for request time, then back off after slow failures', async () => {
  const page = monitor();
  page.elapse(300);
  page.requests[0].resolve(1);
  await settled();
  assert.equal(page.tick(), 700);
  page.elapse(30000);
  page.requests[1].reject(new Error('request timeout'));
  await settled();
  assert.equal(page.errors.length, 1);
  assert.equal(page.tick(), 3000);
  page.requests[2].resolve(2);
  await settled();
  assert.deepEqual(page.updates, [1, 2]);
  assert.equal(page.tick(), 1000);
  page.stop();
});

test('retrying a slow settings poll never increases its frequency', async () => {
  const page = monitor({interval: 5000});
  page.requests[0].reject(new Error('unavailable'));
  await settled();
  assert.equal(page.tick(), 5000);
  page.stop();
});
