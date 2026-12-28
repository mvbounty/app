import test from 'node:test';
import assert from 'node:assert/strict';
import { checkOnline, checkOnlineKeenable } from '../src/dedupe.js';

test('checkOnlineKeenable returns normalized limited matches', async () => {
  const calls = [];
  const keenable = {
    async search(query, options) {
      calls.push({ query, options });
      return {
        query,
        results: [
          { title: 'First', url: 'https://one.test', snippet: 'first snippet', published_at: '2026-01-01' },
          { title: 'Second', url: 'https://two.test', description: 'second snippet' },
          { title: 'Third', url: 'https://three.test', snippet: 'third' },
          { foo: 'bar' },
        ],
      };
    },
  };

  const result = await checkOnlineKeenable({ query: 'ssrf', keenable, limit: 2 });
  assert.deepEqual(calls, [{ query: 'ssrf', options: { limit: 2 } }]);
  assert.deepEqual(result, {
    ok: true,
    matches: [
      { title: 'First', url: 'https://one.test', snippet: 'first snippet', published_at: '2026-01-01' },
      { title: 'Second', url: 'https://two.test', snippet: 'second snippet' },
    ],
  });
});

test('checkOnlineKeenable floors limits, forwards timeoutMs and skips empty matches', async () => {
  const calls = [];
  const keenable = {
    async search(query, options) {
      calls.push({ query, options });
      return {
        results: [
          { title: '', url: '', snippet: 'orphan' },
          { title: 'Only title' },
          { url: 'https://only-url.test' },
          { title: 'Later', url: 'https://later.test', snippet: 'later' },
        ],
      };
    },
  };

  const result = await checkOnlineKeenable({ query: 'ssrf', keenable, limit: 2.9, timeoutMs: 1234 });
  assert.deepEqual(calls[0], { query: 'ssrf', options: { limit: 2, timeoutMs: 1234 } });
  assert.deepEqual(result, {
    ok: true,
    matches: [
      { title: 'Only title', url: '', snippet: '' },
      { title: '', url: 'https://only-url.test', snippet: '' },
    ],
  });
});

test('checkOnlineKeenable falls back to limit 5 for invalid limits and handles empty results', async () => {
  for (const limit of [0, -1, 'abc', null, undefined]) {
    let seen;
    const result = await checkOnlineKeenable({
      query: 'ssrf',
      limit,
      keenable: {
        async search(_query, options) {
          seen = options;
          return { results: [] };
        },
      },
    });
    assert.equal(seen.limit, 5);
    assert.deepEqual(result, { ok: true, matches: [] });
  }

  const missing = await checkOnlineKeenable({
    query: 'ssrf',
    keenable: { async search() { return {}; } },
  });
  assert.deepEqual(missing, { ok: true, matches: [] });
});

test('checkOnlineKeenable fails open when search throws or rejects', async () => {
  const rejected = await checkOnlineKeenable({
    query: 'ssrf',
    keenable: {
      async search() {
        throw new Error('upstream boom');
      },
    },
  });
  assert.deepEqual(rejected, { ok: false, error: 'upstream boom', matches: [] });

  const syncThrow = await checkOnlineKeenable({
    query: 'ssrf',
    keenable: {
      search() {
        throw new Error('sync boom');
      },
    },
  });
  assert.deepEqual(syncThrow, { ok: false, error: 'sync boom', matches: [] });

  const nonError = await checkOnlineKeenable({
    query: 'ssrf',
    keenable: {
      async search() {
        throw 'plain failure';
      },
    },
  });
  assert.deepEqual(nonError, { ok: false, error: 'plain failure', matches: [] });
});

test('checkOnlineKeenable reports configuration errors without throwing', async () => {
  for (const keenable of [undefined, null, {}, { search: 'nope' }]) {
    const result = await checkOnlineKeenable({ query: 'ssrf', keenable });
    assert.deepEqual(result, { ok: false, error: 'Keenable is not configured', matches: [] });
  }
});

test('checkOnlineKeenable requires a non-empty query', async () => {
  let called = false;
  const keenable = {
    async search() {
      called = true;
      return { results: [] };
    },
  };
  for (const query of ['', '   ', null, undefined]) {
    const result = await checkOnlineKeenable({ query, keenable });
    assert.deepEqual(result, { ok: false, error: 'query is required', matches: [] });
  }
  assert.equal(called, false);
});

test('existing checkOnline remains unaffected', async () => {
  const result = await checkOnline({
    query: 'ssrf',
    fetchImpl: async () => new Response(JSON.stringify({
      data: {
        search: {
          edges: [{ node: { id: '1', title: 'SSRF', url: 'https://hackerone.com/reports/1' } }],
        },
      },
    }), { status: 200, headers: { 'content-type': 'application/json' } }),
  });
  assert.deepEqual(result, {
    ok: true,
    matches: [{ id: '1', title: 'SSRF', url: 'https://hackerone.com/reports/1' }],
  });
});
