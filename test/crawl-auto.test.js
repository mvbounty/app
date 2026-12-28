import test from 'node:test';
import assert from 'node:assert/strict';
import { crawlAuto, shouldFallback } from '../src/crawl-auto.js';

const EMPTY_STATIC = {
  startUrl: 'https://acme.test/',
  pages: [],
  links: [],
  scripts: [],
  forms: [],
  endpoints: [],
};

const THICK_STATIC = {
  startUrl: 'https://acme.test/',
  pages: [
    { url: 'https://acme.test/', status: 200, title: 'Home' },
    { url: 'https://acme.test/a', status: 200, title: 'A' },
    { url: 'https://acme.test/b', status: 301, title: 'B' },
  ],
  links: ['https://acme.test/a'],
  scripts: [],
  forms: [],
  endpoints: ['/a'],
};

test('shouldFallback flags missing and thin static results', () => {
  assert.equal(shouldFallback(null), true);
  assert.equal(shouldFallback(undefined), true);
  assert.equal(shouldFallback({}), true);
  assert.equal(shouldFallback(THICK_STATIC), false);

  assert.equal(shouldFallback({ pages: THICK_STATIC.pages.slice(0, 2), endpoints: ['/a'] }), true);
  assert.equal(shouldFallback({ pages: THICK_STATIC.pages, endpoints: [] }), true);
  assert.equal(shouldFallback({ pages: THICK_STATIC.pages, endpoints: [] }, { minEndpoints: 0 }), false);
});

test('shouldFallback only counts pages without errors and with 2xx/3xx or no status', () => {
  const mixed = {
    pages: [
      { url: '/ok', status: 200 },
      { url: '/missing', status: 404 },
      { url: '/err', status: 200, error: 'timeout' },
      { url: '/no-status' },
      { url: '/redirect', status: 302 },
    ],
    endpoints: ['/ok'],
  };
  // /ok, /no-status and /redirect count as usable (3).
  assert.equal(shouldFallback(mixed, { minPages: 3 }), false);
  assert.equal(shouldFallback(mixed, { minPages: 4 }), true);
  assert.equal(shouldFallback({ pages: [{ status: 302 }], endpoints: ['/r'] }, { minPages: 1 }), false);
  assert.equal(shouldFallback({ pages: [{ status: 302 }], endpoints: ['/r'] }), true);
});

test('shouldFallback dedupes endpoints and honours threshold overrides', () => {
  assert.equal(
    shouldFallback({ pages: THICK_STATIC.pages, endpoints: ['/a', '/a', '/b'] }, { minEndpoints: 2 }),
    false,
  );
  assert.equal(
    shouldFallback({ pages: THICK_STATIC.pages, endpoints: ['/a', '/a'] }, { minEndpoints: 2 }),
    true,
  );
  assert.equal(shouldFallback(THICK_STATIC, { minPages: 4 }), true);
  assert.equal(shouldFallback(THICK_STATIC, { minPages: 2, minEndpoints: 1 }), false);
});

test('crawlAuto returns static result and skips firecrawl when static crawl is thick', async () => {
  let firecrawlCalls = 0;
  const staticCalls = [];
  const crawlStatic = async (url, opts) => {
    staticCalls.push({ url, opts });
    return { ...THICK_STATIC };
  };
  const firecrawl = {
    async crawl() {
      firecrawlCalls += 1;
      return { pages: [] };
    },
  };

  const result = await crawlAuto('https://acme.test/', { crawlStatic, firecrawl });

  assert.equal(firecrawlCalls, 0);
  assert.equal(staticCalls.length, 1);
  assert.equal(staticCalls[0].url, 'https://acme.test/');
  assert.equal(staticCalls[0].opts.maxPages, 50);
  assert.equal(staticCalls[0].opts.maxDepth, 2);
  assert.equal(staticCalls[0].opts.program, undefined);
  assert.equal(result.provider, 'static');
  assert.equal(result.fallback, false);
  assert.deepEqual(result.pages, THICK_STATIC.pages);
});

test('crawlAuto falls back to firecrawl and filters pages/links/endpoints by program scope', async () => {
  const program = { scope: { in: ['*.acme.test'] } };
  const firecrawlCalls = [];
  const firecrawl = {
    async crawl(url, opts) {
      firecrawlCalls.push({ url, opts });
      return {
        pages: [
          {
            url: 'https://acme.test/',
            title: 'Home',
            markdown: '# Home',
            links: [
              'https://acme.test/api?x=1',
              'https://acme.test/app',
              'https://evil.test/leak',
              'https://sub.acme.test/sub',
              'https://acme.test/api?x=1',
            ],
          },
          {
            url: 'https://evil.test/',
            title: 'Evil',
            links: ['https://evil.test/more'],
          },
          {
            url: 'https://sub.acme.test/page',
            title: 'Sub',
            links: ['https://acme.test/login'],
          },
        ],
        links: ['https://acme.test/top-link', 'https://evil.test/top'],
      };
    },
  };
  const crawlStatic = async () => ({ ...EMPTY_STATIC });

  const result = await crawlAuto('https://acme.test/', {
    crawlStatic,
    firecrawl,
    program,
    maxPages: 10,
    maxDepth: 1,
  });

  assert.deepEqual(firecrawlCalls, [{ url: 'https://acme.test/', opts: { limit: 10, maxDepth: 1 } }]);
  assert.equal(result.provider, 'firecrawl');
  assert.equal(result.fallback, true);
  assert.equal(result.startUrl, 'https://acme.test/');
  assert.deepEqual(result.pages.map((p) => p.url), ['https://acme.test/', 'https://sub.acme.test/page']);
  assert.equal(result.pages[0].title, 'Home');
  assert.equal(result.pages[0].markdown, '# Home');
  assert.deepEqual(result.pages[0].links, [
    'https://acme.test/api?x=1',
    'https://acme.test/app',
    'https://sub.acme.test/sub',
  ]);
  assert.deepEqual(result.pages[1].links, ['https://acme.test/login']);
  assert.deepEqual(result.links, [
    'https://acme.test/api?x=1',
    'https://acme.test/app',
    'https://acme.test/login',
    'https://acme.test/top-link',
    'https://sub.acme.test/sub',
  ]);
  assert.deepEqual(result.endpoints, ['/', '/api?x=1', '/app', '/login', '/page', '/sub', '/top-link']);
  assert.deepEqual(result.scripts, []);
  assert.deepEqual(result.forms, []);
});

test('crawlAuto without program keeps all firecrawl pages, links, scripts and forms', async () => {
  const firecrawl = {
    async crawl() {
      return {
        pages: [
          { url: 'https://a.test/', links: ['https://b.test/x'] },
          { url: 'https://b.test/x', links: [] },
        ],
        scripts: [{ src: 'https://a.test/app.js' }],
        forms: [{ action: 'https://a.test/login' }],
      };
    },
  };
  const result = await crawlAuto('https://a.test/', {
    crawlStatic: async () => ({ ...EMPTY_STATIC, startUrl: 'https://a.test/' }),
    firecrawl,
  });
  assert.equal(result.provider, 'firecrawl');
  assert.equal(result.fallback, true);
  assert.deepEqual(result.pages.map((p) => p.url), ['https://a.test/', 'https://b.test/x']);
  assert.deepEqual(result.links, ['https://b.test/x']);
  assert.deepEqual(result.endpoints, ['/', '/x']);
  assert.deepEqual(result.scripts, [{ src: 'https://a.test/app.js' }]);
  assert.deepEqual(result.forms, [{ action: 'https://a.test/login' }]);
});

test('crawlAuto fails open to static result when firecrawl throws', async () => {
  const staticResult = { ...EMPTY_STATIC, links: ['https://acme.test/a'] };
  const result = await crawlAuto('https://acme.test/', {
    crawlStatic: async () => staticResult,
    firecrawl: {
      async crawl() {
        throw new Error('firecrawl down');
      },
    },
  });
  assert.equal(result.provider, 'static');
  assert.equal(result.fallback, false);
  assert.equal(result.firecrawlError, 'firecrawl down');
  assert.deepEqual(result.links, ['https://acme.test/a']);
  assert.deepEqual(result.pages, []);
});

test('crawlAuto returns static result when firecrawl is not configured', async () => {
  const result = await crawlAuto('https://acme.test/', {
    crawlStatic: async () => ({ ...EMPTY_STATIC }),
  });
  assert.equal(result.provider, 'static');
  assert.equal(result.fallback, false);
  assert.equal('firecrawlError' in result, false);

  const noCrawl = await crawlAuto('https://acme.test/', {
    crawlStatic: async () => ({ ...EMPTY_STATIC }),
    firecrawl: {},
  });
  assert.equal(noCrawl.provider, 'static');
  assert.equal(noCrawl.fallback, false);
});

test('crawlAuto returns static result when firecrawl returns no usable pages', async () => {
  let called = 0;
  const result = await crawlAuto('https://acme.test/', {
    crawlStatic: async () => ({ ...EMPTY_STATIC }),
    firecrawl: {
      async crawl() {
        called += 1;
        return { pages: [] };
      },
    },
  });
  assert.equal(called, 1);
  assert.equal(result.provider, 'static');
  assert.equal(result.fallback, false);
  assert.equal('firecrawlError' in result, false);

  const outOfScopeOnly = await crawlAuto('https://acme.test/', {
    crawlStatic: async () => ({ ...EMPTY_STATIC }),
    firecrawl: {
      async crawl() {
        return { pages: [{ url: 'https://evil.test/', links: [] }] };
      },
    },
    program: { scope: { in: ['*.acme.test'] } },
  });
  assert.equal(outOfScopeOnly.provider, 'static');
  assert.equal(outOfScopeOnly.fallback, false);
});

test('crawlAuto rejects an out-of-scope start URL when program is provided', async () => {
  let staticCalled = false;
  await assert.rejects(
    () => crawlAuto('https://evil.test/', {
      crawlStatic: async () => {
        staticCalled = true;
        return { ...EMPTY_STATIC };
      },
      program: { scope: { in: ['*.acme.test'] } },
    }),
    /start URL is out of scope/,
  );
  assert.equal(staticCalled, false);
});

test('crawlAuto respects custom minPages and minEndpoints thresholds', async () => {
  const onePage = {
    startUrl: 'https://acme.test/',
    pages: [{ url: 'https://acme.test/', status: 200 }],
    links: [],
    scripts: [],
    forms: [],
    endpoints: ['/'],
  };
  let firecrawlCalled = false;
  const result = await crawlAuto('https://acme.test/', {
    crawlStatic: async () => onePage,
    firecrawl: {
      async crawl() {
        firecrawlCalled = true;
        return { pages: [] };
      },
    },
    minPages: 1,
    minEndpoints: 1,
  });
  assert.equal(firecrawlCalled, false);
  assert.equal(result.provider, 'static');
  assert.equal(result.fallback, false);
});
