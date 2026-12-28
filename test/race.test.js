import test from 'node:test';
import assert from 'node:assert/strict';
import { runRace, summarizeRace } from '../src/race.js';

function fakeResponse(status, body) {
  return { status, text: async () => body };
}

test('identical 2xx responses within expected count -> no_race', async () => {
  const result = await runRace(
    { url: 'https://api.example.test/coupons', body: { code: 'SAVE10' }, count: 5, concurrency: 5, expectedSuccess: 5 },
    { fetchImpl: async () => fakeResponse(200, '{"ok":true}') },
  );
  assert.equal(result.url, 'https://api.example.test/coupons');
  assert.equal(result.method, 'POST');
  assert.equal(result.count, 5);
  assert.equal(result.expectedSuccess, 5);
  assert.equal(result.responses.length, 5);
  assert.deepEqual(result.responses.map((r) => r.index), [0, 1, 2, 3, 4]);
  assert.equal(result.summary.successCount, 5);
  assert.equal(result.summary.distinctBodies, 1);
  assert.deepEqual(result.summary.statusCounts, { 200: 5 });
  assert.equal(result.summary.anomaly, false);
  assert.deepEqual(result.summary.reasons, []);
  assert.equal(result.summary.verdict, 'no_race');
});

test('multiple 200 responses with different bodies when expectedSuccess=1 -> possible_race', async () => {
  const bodies = ['{"balance":90}', '{"balance":80}', '{"balance":70}'];
  const result = await runRace(
    { url: 'https://api.example.test/redeem', count: 3, concurrency: 3, expectedSuccess: 1 },
    {
      fetchImpl: async () => {
        const body = bodies.shift();
        return fakeResponse(200, body);
      },
    },
  );
  assert.equal(result.summary.successCount, 3);
  assert.equal(result.summary.distinctBodies, 3);
  assert.equal(result.summary.anomaly, true);
  assert.ok(result.summary.reasons.some((r) => r.includes('multiple successes: 3 > expected 1')));
  assert.ok(result.summary.reasons.some((r) => r.includes('different 2xx responses')));
  assert.equal(result.summary.verdict, 'possible_race');
  assert.equal(new Set(result.responses.map((r) => r.bodyHash)).size, 3);
});

test('one success and conflicts when expectedSuccess=1 -> no_race', async () => {
  let call = 0;
  const result = await runRace(
    { url: 'https://api.example.test/claim', count: 3, concurrency: 3, expectedSuccess: 1 },
    {
      fetchImpl: async () => {
        call += 1;
        return call === 1 ? fakeResponse(200, '{"claimed":true}') : fakeResponse(409, '{"claimed":false}');
      },
    },
  );
  assert.equal(result.summary.successCount, 1);
  assert.equal(result.summary.distinctBodies, 2);
  assert.equal(result.summary.anomaly, false);
  assert.deepEqual(result.summary.statusCounts, { 200: 1, 409: 2 });
  assert.equal(result.summary.verdict, 'no_race');
});

test('network errors are recorded per request and make the result inconclusive', async () => {
  let call = 0;
  const result = await runRace(
    { url: 'https://api.example.test/order', count: 3, concurrency: 2, expectedSuccess: 1 },
    {
      fetchImpl: async () => {
        call += 1;
        if (call === 1) throw new Error('ECONNREFUSED');
        return fakeResponse(409, 'conflict');
      },
    },
  );
  assert.equal(result.responses.length, 3);
  assert.equal(result.responses[0].index, 0);
  assert.equal(result.responses[0].status, 0);
  assert.equal(result.responses[0].error, 'ECONNREFUSED');
  assert.equal(result.responses[0].bodyText, '');
  assert.equal(result.summary.errorCount, 1);
  assert.equal(result.summary.successCount, 0);
  assert.equal(result.summary.anomaly, true);
  assert.ok(result.summary.reasons.some((r) => r.includes('request errors: 1 of 3')));
  assert.equal(result.summary.verdict, 'inconclusive');
});

test('all requests failing -> inconclusive', async () => {
  const result = await runRace(
    { url: 'https://api.example.test/order', count: 2, concurrency: 2, expectedSuccess: 1 },
    {
      fetchImpl: async () => {
        throw new Error('socket hang up');
      },
    },
  );
  assert.equal(result.responses.every((r) => r.error === 'socket hang up'), true);
  assert.equal(result.summary.verdict, 'inconclusive');
  assert.equal(result.summary.errorCount, 2);
});

test('respects concurrency cap while keeping requests parallel', async () => {
  let active = 0;
  let maxActive = 0;
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    active += 1;
    maxActive = Math.max(maxActive, active);
    await new Promise((resolve) => setTimeout(resolve, 10));
    active -= 1;
    return fakeResponse(200, 'ok');
  };
  const result = await runRace(
    { url: 'https://api.example.test/race', method: 'GET', count: 10, concurrency: 3, expectedSuccess: 10 },
    { fetchImpl },
  );
  assert.equal(calls, 10);
  assert.equal(result.responses.length, 10);
  assert.equal(maxActive, 3);
  assert.equal(active, 0);
  assert.equal(result.summary.verdict, 'no_race');
});

test('serializes object body once and defaults JSON headers', async () => {
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push({ url, opts });
    return fakeResponse(201, 'created');
  };
  const result = await runRace(
    { url: 'https://api.test/items', body: { name: 'widget', qty: 2 }, count: 2, concurrency: 2, expectedSuccess: 2 },
    { fetchImpl },
  );
  assert.equal(calls.length, 2);
  for (const { url, opts } of calls) {
    assert.equal(url, 'https://api.test/items');
    assert.equal(opts.method, 'POST');
    assert.equal(opts.body, '{"name":"widget","qty":2}');
    assert.equal(opts.headers['Content-Type'], 'application/json');
    assert.ok(opts.signal instanceof AbortSignal);
  }
  assert.equal(calls[0].opts.body, calls[1].opts.body);
  assert.equal(result.summary.verdict, 'no_race');
});

test('preserves caller headers, explicit content-type and string bodies', async () => {
  const calls = [];
  const fetchImpl = async (url, opts) => {
    calls.push(opts);
    return fakeResponse(200, '{"ok":true}');
  };
  await runRace(
    {
      url: 'https://api.test/items',
      headers: { 'Content-Type': 'application/json; charset=utf-8', 'X-Trace': 'abc' },
      body: '{"raw":true}',
      count: 2,
      concurrency: 1,
      expectedSuccess: 2,
    },
    { fetchImpl },
  );
  assert.equal(calls.length, 2);
  for (const opts of calls) {
    assert.equal(opts.body, '{"raw":true}');
    assert.equal(opts.headers['Content-Type'], 'application/json; charset=utf-8');
    assert.equal(opts.headers['X-Trace'], 'abc');
    assert.equal(Object.keys(opts.headers).filter((k) => k.toLowerCase() === 'content-type').length, 1);
  }
});

test('GET request without body sends undefined body and no content-type', async () => {
  let captured;
  await runRace(
    { url: 'https://api.test/check', method: 'get', count: 1, concurrency: 1, expectedSuccess: 1 },
    {
      fetchImpl: async (url, opts) => {
        captured = opts;
        return fakeResponse(204, '');
      },
    },
  );
  assert.equal(captured.method, 'GET');
  assert.equal(captured.body, undefined);
  assert.equal(captured.headers['Content-Type'], undefined);
});

test('truncates bodyText but hashes the full body', async () => {
  const big = 'x'.repeat(50);
  const result = await runRace(
    { url: 'https://api.test/big', count: 2, concurrency: 2, maxBodyBytes: 10, expectedSuccess: 2 },
    { fetchImpl: async () => fakeResponse(200, big) },
  );
  assert.equal(result.responses[0].bodyText, 'xxxxxxxxxx');
  assert.equal(result.responses[0].bodyHash, result.responses[1].bodyHash);
  assert.equal(result.summary.distinctBodies, 1);
});

test('summarizeRace flags race when successes exceed expected count', () => {
  const summary = summarizeRace(
    [
      { index: 0, status: 200, bodyText: 'ok', bodyHash: 'a' },
      { index: 1, status: 200, bodyText: 'ok', bodyHash: 'a' },
      { index: 2, status: 409, bodyText: 'no', bodyHash: 'b' },
    ],
    1,
  );
  assert.equal(summary.successCount, 2);
  assert.equal(summary.distinctBodies, 2);
  assert.equal(summary.anomaly, true);
  assert.equal(summary.verdict, 'possible_race');
  assert.deepEqual(summary.reasons, ['multiple successes: 2 > expected 1']);
});

test('race requests use redirect manual so 3xx responses are the raced result', async () => {
  const calls = [];
  const result = await runRace(
    { url: 'https://api.test/race', method: 'POST', count: 2, concurrency: 2, expectedSuccess: 2 },
    {
      fetchImpl: async (url, opts) => {
        calls.push(opts);
        return fakeResponse(302, '');
      },
    },
  );
  assert.equal(calls.length, 2);
  assert.ok(calls.every((opts) => opts.redirect === 'manual'));
  assert.deepEqual(result.summary.statusCounts, { 302: 2 });
  assert.equal(result.summary.successCount, 0);
  assert.equal(result.summary.verdict, 'inconclusive');
});

test('fewer successes than expected is inconclusive, not no_race', async () => {
  let call = 0;
  const result = await runRace(
    { url: 'https://api.test/claim', count: 3, concurrency: 3, expectedSuccess: 3 },
    {
      fetchImpl: async () => {
        call += 1;
        return call === 1 ? fakeResponse(200, '{"ok":true}') : fakeResponse(409, '{"ok":false}');
      },
    },
  );
  assert.equal(result.summary.successCount, 1);
  assert.equal(result.summary.errorCount, 0);
  assert.equal(result.summary.anomaly, true);
  assert.ok(result.summary.reasons.some((r) => r.includes('fewer successes: 1 < expected 3')));
  assert.equal(result.summary.verdict, 'inconclusive');
});

test('summarizeRace treats too few successes as inconclusive', () => {
  const summary = summarizeRace(
    [
      { index: 0, status: 200, bodyText: 'ok', bodyHash: 'a' },
      { index: 1, status: 409, bodyText: 'no', bodyHash: 'b' },
    ],
    3,
  );
  assert.equal(summary.successCount, 1);
  assert.equal(summary.errorCount, 0);
  assert.equal(summary.anomaly, true);
  assert.ok(summary.reasons.some((r) => r.includes('fewer successes: 1 < expected 3')));
  assert.equal(summary.verdict, 'inconclusive');
});

test('runRace requires a url', async () => {
  await assert.rejects(() => runRace({}, { fetchImpl: async () => fakeResponse(200, '') }), /url is required/);
});
