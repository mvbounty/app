import test from 'node:test';
import assert from 'node:assert/strict';
import { createProviders, providerStatus } from '../src/providers/index.js';

test('providerStatus reports configured flags and env var names without values', () => {
  const status = providerStatus({
    FIRECRAWL_API_KEY: 'fc-supersecret-value',
    KEENABLE_API_KEY: '',
    E2B_API_KEY: 'e2b-supersecret-value',
  });
  assert.deepEqual(status, {
    firecrawl: { configured: true, envVar: 'FIRECRAWL_API_KEY' },
    keenable: { configured: false, envVar: 'KEENABLE_API_KEY' },
    e2b: { configured: true, envVar: 'E2B_API_KEY' },
  });
  const serialized = JSON.stringify(status);
  assert.ok(!serialized.includes('fc-supersecret-value'));
  assert.ok(!serialized.includes('e2b-supersecret-value'));

  assert.deepEqual(providerStatus({}), {
    firecrawl: { configured: false, envVar: 'FIRECRAWL_API_KEY' },
    keenable: { configured: false, envVar: 'KEENABLE_API_KEY' },
    e2b: { configured: false, envVar: 'E2B_API_KEY' },
  });
  const all = providerStatus({ FIRECRAWL_API_KEY: 'a', KEENABLE_API_KEY: 'b', E2B_API_KEY: 'c' });
  assert.equal(all.firecrawl.configured, true);
  assert.equal(all.keenable.configured, true);
  assert.equal(all.e2b.configured, true);
});

test('createProviders returns null for unconfigured providers and client objects for configured ones', () => {
  const none = createProviders({ env: {} });
  assert.deepEqual(none, { firecrawl: null, keenable: null, e2b: null });

  const fetchImpl = async () => {
    throw new Error('createProviders must not call fetch');
  };
  const onlyKeenable = createProviders({
    env: { KEENABLE_API_KEY: 'kn-key' },
    fetchImpl,
  });
  assert.equal(onlyKeenable.firecrawl, null);
  assert.equal(onlyKeenable.e2b, null);
  assert.equal(typeof onlyKeenable.keenable, 'object');
  assert.equal(typeof onlyKeenable.keenable.search, 'function');
  assert.equal(typeof onlyKeenable.keenable.createMonitor, 'function');

  const all = createProviders({
    env: {
      FIRECRAWL_API_KEY: 'fc-key',
      FIRECRAWL_API_URL: 'https://firecrawl.test',
      KEENABLE_API_KEY: 'kn-key',
      KEENABLE_API_URL: 'https://keenable.test',
      E2B_API_KEY: 'e2b-key',
      E2B_API_URL: 'https://e2b.test',
      E2B_TEMPLATE_ID: 'poc-template',
    },
    fetchImpl,
  });
  for (const name of ['firecrawl', 'keenable', 'e2b']) {
    assert.equal(typeof all[name], 'object');
  }
  assert.equal(typeof all.firecrawl.scrape, 'function');
  assert.equal(typeof all.firecrawl.crawl, 'function');
  assert.equal(typeof all.keenable.search, 'function');
  assert.equal(typeof all.e2b.createSandbox, 'function');
  assert.equal(typeof all.e2b.runPoC, 'function');
  assert.equal(typeof all.e2b.runCode, 'function');
  assert.equal(typeof all.e2b.killSandbox, 'function');
});

test('createProviders isolates supplied env from conflicting process.env values', async () => {
  const keys = [
    'FIRECRAWL_API_KEY',
    'FIRECRAWL_API_URL',
    'KEENABLE_API_KEY',
    'KEENABLE_API_URL',
    'E2B_API_KEY',
    'E2B_API_URL',
    'E2B_ENVD_URL',
    'E2B_TEMPLATE_ID',
  ];
  const saved = {};
  for (const key of keys) saved[key] = process.env[key];
  try {
    process.env.FIRECRAWL_API_KEY = 'process-fc-key';
    process.env.FIRECRAWL_API_URL = 'https://process.firecrawl.test';
    process.env.KEENABLE_API_KEY = 'process-kn-key';
    process.env.KEENABLE_API_URL = 'https://process.keenable.test';
    process.env.E2B_API_KEY = 'process-e2b-key';
    process.env.E2B_API_URL = 'https://process.e2b.test';
    process.env.E2B_ENVD_URL = 'https://process.envd.test';
    process.env.E2B_TEMPLATE_ID = 'process-template';

    const requests = [];
    const fetchImpl = async (url, init) => {
      const href = String(url);
      requests.push({ url: href, init });
      if (href.endsWith('/v2/sandboxes')) {
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({ sandboxID: 'sbx-1', envdAccessToken: 'tok' }),
        };
      }
      if (href.startsWith('https://sandbox.')) {
        return { ok: true, status: 200, text: async () => '' };
      }
      return { ok: true, status: 200, text: async () => JSON.stringify({ success: true, data: {}, results: [] }) };
    };

    const providers = createProviders({
      env: {
        FIRECRAWL_API_KEY: 'fc-key',
        KEENABLE_API_KEY: 'kn-key',
        E2B_API_KEY: 'e2b-key',
      },
      fetchImpl,
    });

    await providers.firecrawl.scrape('https://target.test/');
    await providers.keenable.search('example');
    await providers.e2b.createSandbox();
    await providers.e2b.runCode('sbx-1', { code: 'print(1)' });

    const urls = requests.map((request) => request.url);
    assert.equal(urls[0], 'https://api.firecrawl.dev/v2/scrape');
    assert.equal(urls[1], 'https://api.keenable.ai/v1/search');
    assert.equal(urls[2], 'https://api.e2b.app/v2/sandboxes');
    assert.ok(urls[3].startsWith('https://sandbox.e2b.app/'));
    assert.ok(urls.every((url) => !url.includes('process.firecrawl')
      && !url.includes('process.keenable')
      && !url.includes('process.e2b')
      && !url.includes('process.envd')));

    assert.equal(requests[0].init.headers.Authorization, 'Bearer fc-key');
    assert.equal(requests[1].init.headers['X-API-Key'], 'kn-key');
    assert.equal(requests[2].init.headers['X-API-Key'], 'e2b-key');
    assert.equal(JSON.parse(requests[2].init.body).templateID, 'base');
  } finally {
    for (const key of keys) {
      if (saved[key] === undefined) delete process.env[key];
      else process.env[key] = saved[key];
    }
  }
});
