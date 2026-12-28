import test from 'node:test';
import assert from 'node:assert/strict';
import {
  FirecrawlError,
  buildCrawlRequest,
  buildMapRequest,
  buildScrapeRequest,
  buildSearchRequest,
  createFirecrawlClient,
  isConfigured,
} from '../src/providers/firecrawl.js';

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

test('firecrawl request builders produce deterministic URL, auth headers and JSON bodies', () => {
  const scrape = buildScrapeRequest('fc-key', 'https://api.firecrawl.dev/', {
    url: 'https://example.com',
    formats: ['markdown'],
    onlyMainContent: false,
    waitFor: 100,
  });
  assert.equal(scrape.url, 'https://api.firecrawl.dev/v2/scrape');
  assert.equal(scrape.init.method, 'POST');
  assert.equal(scrape.init.headers.Authorization, 'Bearer fc-key');
  assert.equal(scrape.init.headers['Content-Type'], 'application/json');
  assert.ok(scrape.init.signal instanceof AbortSignal);
  assert.deepEqual(JSON.parse(scrape.init.body), {
    url: 'https://example.com',
    formats: ['markdown'],
    onlyMainContent: false,
    waitFor: 100,
  });

  const map = buildMapRequest('fc-key', 'https://api.firecrawl.dev', {
    url: 'https://example.com',
    limit: 10,
    search: 'blog',
  });
  assert.equal(map.url, 'https://api.firecrawl.dev/v2/map');
  assert.deepEqual(JSON.parse(map.init.body), {
    url: 'https://example.com',
    limit: 10,
    includeSubdomains: false,
    search: 'blog',
  });
  const mapDefault = buildMapRequest('k', 'https://api.firecrawl.dev', { url: 'https://example.com' });
  assert.deepEqual(JSON.parse(mapDefault.init.body), {
    url: 'https://example.com',
    includeSubdomains: false,
  });

  const crawl = buildCrawlRequest('fc-key', 'https://api.firecrawl.dev', {
    url: 'https://example.com',
    limit: 5,
    maxDepth: 2,
    scrapeOptions: { formats: ['markdown'] },
  });
  assert.equal(crawl.url, 'https://api.firecrawl.dev/v2/crawl');
  assert.deepEqual(JSON.parse(crawl.init.body), {
    url: 'https://example.com',
    limit: 5,
    maxDiscoveryDepth: 2,
    scrapeOptions: { formats: ['markdown'] },
  });
  const crawlDefault = buildCrawlRequest('k', 'https://api.firecrawl.dev', { url: 'https://example.com' });
  assert.equal(JSON.parse(crawlDefault.init.body).limit, 20);
  assert.equal(JSON.parse(crawlDefault.init.body).maxDiscoveryDepth, undefined);
  assert.equal(JSON.parse(crawlDefault.init.body).maxDepth, undefined);

  const crawlExplicit = buildCrawlRequest('k', 'https://api.firecrawl.dev', {
    url: 'https://example.com',
    maxDepth: 1,
    maxDiscoveryDepth: 3,
  });
  assert.equal(JSON.parse(crawlExplicit.init.body).maxDiscoveryDepth, 3);
  assert.equal(JSON.parse(crawlExplicit.init.body).maxDepth, undefined);

  const search = buildSearchRequest('fc-key', 'https://api.firecrawl.dev', { query: 'ssrf example' });
  assert.equal(search.url, 'https://api.firecrawl.dev/v2/search');
  assert.equal(search.init.method, 'POST');
  assert.equal(search.init.headers.Authorization, 'Bearer fc-key');
  assert.deepEqual(JSON.parse(search.init.body), { query: 'ssrf example', limit: 5 });
});

test('firecrawl scrape normalizes response and sends expected request', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return jsonResponse({
      success: true,
      data: {
        markdown: '# Hello',
        html: '<h1>Hello</h1>',
        links: ['https://a.test', { url: 'https://b.test' }],
        metadata: {
          title: ['Hello', 'World'],
          sourceURL: 'https://example.com/input',
          url: 'https://example.com/final',
          statusCode: 200,
        },
      },
    });
  };
  const client = createFirecrawlClient({ apiKey: 'fc-secret', fetchImpl });
  const result = await client.scrape('https://example.com/input', {
    formats: ['markdown', 'links'],
    onlyMainContent: true,
    timeoutMs: 5000,
    waitFor: 10,
  });

  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://api.firecrawl.dev/v2/scrape');
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(calls[0].init.headers.Authorization, 'Bearer fc-secret');
  assert.ok(calls[0].init.signal instanceof AbortSignal);
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    url: 'https://example.com/input',
    formats: ['markdown', 'links'],
    onlyMainContent: true,
    waitFor: 10,
  });
  assert.equal(result.url, 'https://example.com/input');
  assert.equal(result.finalUrl, 'https://example.com/final');
  assert.equal(result.title, 'Hello World');
  assert.equal(result.statusCode, 200);
  assert.equal(result.markdown, '# Hello');
  assert.equal(result.html, '<h1>Hello</h1>');
  assert.deepEqual(result.links, ['https://a.test', 'https://b.test']);
  assert.equal(result.raw.success, true);
});

test('firecrawl scrape falls back to rawHtml and tolerates minimal data', async () => {
  const fetchImpl = async () => jsonResponse({
    success: true,
    data: { rawHtml: '<p>fallback</p>', metadata: {} },
  });
  const client = createFirecrawlClient({ apiKey: 'k', fetchImpl });
  const result = await client.scrape('https://example.com/page');
  assert.equal(result.html, '<p>fallback</p>');
  assert.equal(result.markdown, '');
  assert.equal(result.url, 'https://example.com/page');
  assert.equal(result.finalUrl, 'https://example.com/page');
  assert.equal(result.title, '');
  assert.equal(result.statusCode, null);
  assert.deepEqual(result.links, []);
});

test('firecrawl map accepts top-level object links or wrapped string links', async () => {
  const first = createFirecrawlClient({
    apiKey: 'k',
    fetchImpl: async () => jsonResponse({
      success: true,
      links: [{ url: 'https://a.test/' }, { url: 'https://b.test/' }],
    }),
  });
  assert.deepEqual(await first.map('https://example.com', { limit: 2 }), {
    links: ['https://a.test/', 'https://b.test/'],
  });

  const second = createFirecrawlClient({
    apiKey: 'k',
    fetchImpl: async () => jsonResponse({ data: { links: ['https://c.test/', 'https://d.test/'] } }),
  });
  assert.deepEqual(await second.map('https://example.com'), {
    links: ['https://c.test/', 'https://d.test/'],
  });
});

test('firecrawl search normalizes data.web and falls back to a data array', async () => {
  const calls = [];
  const client = createFirecrawlClient({
    apiKey: 'k',
    baseUrl: 'https://firecrawl.test',
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return jsonResponse({
        success: true,
        data: {
          web: [
            { title: 'One', url: 'https://one.test', description: 'First result' },
            { title: 'Two', url: 'https://two.test', description: 'Second result', markdown: '# Two' },
          ],
        },
      });
    },
  });
  const result = await client.search('query', { limit: 3, timeoutMs: 2000 });
  assert.equal(calls[0].url, 'https://firecrawl.test/v2/search');
  assert.deepEqual(JSON.parse(calls[0].init.body), { query: 'query', limit: 3 });
  assert.deepEqual(result, {
    results: [
      { title: 'One', url: 'https://one.test', description: 'First result' },
      { title: 'Two', url: 'https://two.test', description: 'Second result', markdown: '# Two' },
    ],
  });

  const fallback = createFirecrawlClient({
    apiKey: 'k',
    fetchImpl: async () => jsonResponse({
      data: [{ title: 'A', url: 'https://a.test', description: 'desc' }],
    }),
  });
  assert.deepEqual(await fallback.search('q'), {
    results: [{ title: 'A', url: 'https://a.test', description: 'desc' }],
  });
});

test('firecrawl crawl polls until completed, follows next, and normalizes pages', async () => {
  const calls = [];
  const sleeps = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    if (init.method === 'POST') {
      return jsonResponse({ success: true, id: 'crawl_1' });
    }
    if (url.endsWith('?page=2')) {
      return jsonResponse({
        status: 'completed',
        data: [{
          markdown: 'page two',
          links: [],
          metadata: { sourceURL: 'https://site.test/2', url: 'https://site.test/2', title: 'Page Two', statusCode: 200 },
        }],
        next: null,
      });
    }
    if (calls.length === 2) {
      return jsonResponse({ status: 'scraping', data: [] });
    }
    return jsonResponse({
      status: 'completed',
      data: [{
        markdown: 'page one',
        links: ['https://site.test/link'],
        metadata: { sourceURL: 'https://site.test/1', url: 'https://site.test/1-final', title: 'Page One', statusCode: 200 },
      }],
      next: 'https://api.firecrawl.dev/v2/crawl/crawl_1?page=2',
    });
  };
  const client = createFirecrawlClient({
    apiKey: 'fc-secret',
    fetchImpl,
    sleep: async (ms) => { sleeps.push(ms); },
  });
  const result = await client.crawl('https://site.test', {
    limit: 10,
    maxDepth: 1,
    pollIntervalMs: 0,
    timeoutMs: 5000,
  });

  assert.equal(calls[0].url, 'https://api.firecrawl.dev/v2/crawl');
  assert.equal(calls[0].init.method, 'POST');
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    url: 'https://site.test',
    limit: 10,
    maxDiscoveryDepth: 1,
  });
  assert.equal(calls[1].url, 'https://api.firecrawl.dev/v2/crawl/crawl_1');
  assert.equal(calls[1].init.method, 'GET');
  assert.equal(calls[1].init.headers.Authorization, 'Bearer fc-secret');
  assert.equal(calls[2].url, 'https://api.firecrawl.dev/v2/crawl/crawl_1');
  assert.equal(calls[3].url, 'https://api.firecrawl.dev/v2/crawl/crawl_1?page=2');
  assert.equal(sleeps.length, 1);
  assert.equal(sleeps[0], 0);
  assert.deepEqual(result, {
    id: 'crawl_1',
    status: 'completed',
    pages: [
      {
        url: 'https://site.test/1',
        title: 'Page One',
        statusCode: 200,
        markdown: 'page one',
        links: ['https://site.test/link'],
      },
      {
        url: 'https://site.test/2',
        title: 'Page Two',
        statusCode: 200,
        markdown: 'page two',
        links: [],
      },
    ],
  });
});

test('firecrawl crawl resolves relative next URL against path-prefixed base URL', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    if (init.method === 'POST') return jsonResponse({ success: true, id: 'crawl_1' });
    if (url.endsWith('?page=2')) {
      return jsonResponse({
        status: 'completed',
        data: [{ markdown: 'page two', links: [], metadata: { sourceURL: 'https://site.test/2', statusCode: 200 } }],
        next: null,
      });
    }
    return jsonResponse({
      status: 'completed',
      data: [{ markdown: 'page one', links: [], metadata: { sourceURL: 'https://site.test/1', statusCode: 200 } }],
      next: '?page=2',
    });
  };
  const client = createFirecrawlClient({
    apiKey: 'fc-secret',
    baseUrl: 'https://proxy.test/firecrawl',
    fetchImpl,
    sleep: async () => {},
  });
  const result = await client.crawl('https://site.test', { pollIntervalMs: 0, timeoutMs: 5000 });
  assert.deepEqual(calls.map((call) => call.url), [
    'https://proxy.test/firecrawl/v2/crawl',
    'https://proxy.test/firecrawl/v2/crawl/crawl_1',
    'https://proxy.test/firecrawl/v2/crawl/crawl_1?page=2',
  ]);
  assert.deepEqual(result.pages.map((page) => page.url), ['https://site.test/1', 'https://site.test/2']);
});

test('firecrawl crawl rejects cross-origin next URL before sending API key', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    if (init.method === 'POST') return jsonResponse({ success: true, id: 'crawl_1' });
    return jsonResponse({
      status: 'completed',
      data: [],
      next: 'https://evil.test/v2/crawl/crawl_1?page=2',
    });
  };
  const client = createFirecrawlClient({
    apiKey: 'fc-secret',
    baseUrl: 'https://api.firecrawl.dev',
    fetchImpl,
    sleep: async () => {},
  });
  await assert.rejects(
    () => client.crawl('https://site.test', { pollIntervalMs: 0, timeoutMs: 5000 }),
    (err) => {
      assert.ok(err instanceof FirecrawlError);
      assert.match(err.message, /cross-origin/i);
      return true;
    },
  );
  assert.equal(calls.length, 2);
  assert.ok(calls.every((call) => new URL(call.url).origin === 'https://api.firecrawl.dev'));
});

test('firecrawl crawl rejects same-origin next URL outside base path', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    if (init.method === 'POST') return jsonResponse({ success: true, id: 'crawl_1' });
    return jsonResponse({
      status: 'completed',
      data: [],
      next: 'https://proxy.test/other?page=2',
    });
  };
  const client = createFirecrawlClient({
    apiKey: 'fc-secret',
    baseUrl: 'https://proxy.test/firecrawl',
    fetchImpl,
    sleep: async () => {},
  });
  await assert.rejects(
    () => client.crawl('https://site.test', { pollIntervalMs: 0, timeoutMs: 5000 }),
    (err) => {
      assert.ok(err instanceof FirecrawlError);
      assert.match(err.message, /outside-base-path|cross-origin/i);
      return true;
    },
  );
  assert.equal(calls.length, 2);
});

test('firecrawl crawl bounds pagination requests by remaining crawl deadline', async () => {
  const calls = [];
  let nextSignal = null;
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    if (init.method === 'POST') return jsonResponse({ success: true, id: 'crawl_1' });
    if (url.endsWith('?page=2')) {
      nextSignal = init.signal;
      return await new Promise((resolve, reject) => {
        const keepAlive = setTimeout(() => reject(new Error('mock fetch timed out')), 500);
        init.signal.addEventListener(
          'abort',
          () => {
            clearTimeout(keepAlive);
            reject(init.signal.reason ?? new Error('aborted'));
          },
          { once: true },
        );
      });
    }
    return jsonResponse({ status: 'completed', data: [], next: '?page=2' });
  };
  const client = createFirecrawlClient({
    apiKey: 'fc-secret',
    baseUrl: 'https://proxy.test/firecrawl',
    fetchImpl,
    sleep: async () => {},
  });
  await assert.rejects(
    () => client.crawl('https://site.test', { pollIntervalMs: 0, timeoutMs: 40 }),
    /abort|timed out/i,
  );
  assert.equal(calls.length, 3);
  assert.ok(nextSignal, 'pagination request should receive the crawl deadline signal');
});

test('firecrawl crawl throws on failed status and on timeout', async () => {
  const failed = createFirecrawlClient({
    apiKey: 'k',
    fetchImpl: async (url, init) => {
      if (init.method === 'POST') return jsonResponse({ success: true, id: 'job_fail' });
      return jsonResponse({ status: 'failed', error: 'robots blocked', data: [] });
    },
    sleep: async () => {},
  });
  await assert.rejects(
    () => failed.crawl('https://fail.test', { pollIntervalMs: 0, timeoutMs: 2000 }),
    (err) => {
      assert.ok(err instanceof FirecrawlError);
      assert.match(err.message, /failed/);
      assert.match(err.message, /robots blocked/);
      return true;
    },
  );

  const timedOut = createFirecrawlClient({
    apiKey: 'k',
    fetchImpl: async () => jsonResponse({ success: true, id: 'job_timeout' }),
    sleep: async () => {},
  });
  await assert.rejects(
    () => timedOut.crawl('https://slow.test', { pollIntervalMs: 0, timeoutMs: 0 }),
    /timed out/,
  );
});

test('firecrawl non-2xx responses throw FirecrawlError with status/body and no key leakage', async () => {
  const fetchImpl = async () => jsonResponse({ success: false, error: 'Unauthorized' }, 401);
  const client = createFirecrawlClient({ apiKey: 'fc-super-secret', fetchImpl });
  await assert.rejects(
    () => client.scrape('https://example.com'),
    (err) => {
      assert.ok(err instanceof FirecrawlError);
      assert.equal(err.name, 'FirecrawlError');
      assert.equal(err.status, 401);
      assert.deepEqual(err.body, { success: false, error: 'Unauthorized' });
      assert.match(err.message, /401/);
      assert.match(err.message, /Unauthorized/);
      assert.ok(!err.message.includes('fc-super-secret'));
      return true;
    },
  );
});

test('firecrawl methods throw a clear error when FIRECRAWL_API_KEY is missing', async () => {
  let called = false;
  const fetchImpl = async () => {
    called = true;
    return jsonResponse({});
  };
  const client = createFirecrawlClient({ apiKey: '', fetchImpl });
  await assert.rejects(() => client.scrape('https://example.com'), /FIRECRAWL_API_KEY is not set/);
  await assert.rejects(() => client.map('https://example.com'), /FIRECRAWL_API_KEY is not set/);
  await assert.rejects(() => client.search('q'), /FIRECRAWL_API_KEY is not set/);
  await assert.rejects(() => client.crawl('https://example.com'), /FIRECRAWL_API_KEY is not set/);
  assert.equal(called, false);
  assert.equal(isConfigured({ FIRECRAWL_API_KEY: 'x' }), true);
  assert.equal(isConfigured({}), false);
});
