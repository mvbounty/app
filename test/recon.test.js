import test from 'node:test';
import assert from 'node:assert/strict';
import {
  crawlSite,
  enumerateSubdomains,
  extractEndpointsFromJs,
  isEndpointPath,
  parseOpenApi,
  parseYaml,
} from '../src/recon.js';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function jsonResponse(body, { status = 200 } = {}) {
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => text,
    json: async () => JSON.parse(text),
  };
}

function htmlResponse(body, { status = 200 } = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => body,
  };
}

function makeFetch(routes) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), init });
    const key = String(url);
    if (!Object.prototype.hasOwnProperty.call(routes, key)) {
      return htmlResponse('not found', { status: 404 });
    }
    const route = routes[key];
    if (route instanceof Error) throw route;
    return route;
  };
  return { fetchImpl, calls };
}

function redirectResponse(location, { status = 302 } = {}) {
  return {
    ok: false,
    status,
    headers: new Headers({ location }),
    text: async () => '',
  };
}

// ---------------------------------------------------------------------------
// 1) enumerateSubdomains
// ---------------------------------------------------------------------------

test('enumerateSubdomains parses crt.sh JSON, normalizes and filters hosts', async () => {
  const entries = [
    { name_value: '*.Example.com\napi.example.com', common_name: 'example.com' },
    { name_value: 'example.com' },
    { name_value: 'WWW.EXAMPLE.COM' },
    { name_value: 'evil-example.com' },
    { name_value: 'sub.example.com.' },
    { name_value: 'bad_host.example.com' },
    { name_value: 'a..example.com' },
    { name_value: '*.deep.api.example.com\n*.example.com' },
    { name_value: 'other.org' },
    { name_value: 'xexample.com' },
    { common_name: 'mail.example.com' },
  ];
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return jsonResponse(entries);
  };

  const result = await enumerateSubdomains('Example.COM', { fetchImpl });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://crt.sh/?q=%25.example.com&output=json');
  assert.ok(calls[0].init.signal instanceof AbortSignal);
  assert.equal(result.domain, 'example.com');
  assert.deepEqual(result.subdomains, [
    'api.example.com',
    'deep.api.example.com',
    'example.com',
    'mail.example.com',
    'sub.example.com',
    'www.example.com',
  ]);
  assert.deepEqual(result.sources, ['crt.sh']);

  const withoutApex = await enumerateSubdomains('example.com', { fetchImpl, includeApex: false });
  assert.deepEqual(withoutApex.subdomains, [
    'api.example.com',
    'deep.api.example.com',
    'mail.example.com',
    'sub.example.com',
    'www.example.com',
  ]);
});

test('enumerateSubdomains supports fetch mocks that only expose json()', async () => {
  const fetchImpl = async () => ({
    ok: true,
    status: 200,
    json: async () => [{ name_value: 'a.example.com' }],
  });
  const result = await enumerateSubdomains('example.com', { fetchImpl });
  assert.deepEqual(result.subdomains, ['a.example.com']);
});

test('enumerateSubdomains throws descriptive errors', async () => {
  await assert.rejects(() => enumerateSubdomains(''), /domain is required/);
  await assert.rejects(() => enumerateSubdomains('bad domain'), /invalid domain/);

  await assert.rejects(
    () => enumerateSubdomains('example.com', { fetchImpl: async () => ({ ok: false, status: 503, text: async () => '[]' }) }),
    /crt\.sh request failed.*503/,
  );
  await assert.rejects(
    () => enumerateSubdomains('example.com', { fetchImpl: async () => jsonResponse('not json') }),
    /crt\.sh returned invalid JSON/,
  );
  await assert.rejects(
    () => enumerateSubdomains('example.com', { fetchImpl: async () => jsonResponse({ message: 'nope' }) }),
    /expected an array/,
  );
  await assert.rejects(
    () => enumerateSubdomains('example.com', { fetchImpl: async () => { throw new Error('offline'); } }),
    /crt\.sh request failed.*offline/,
  );
});

// ---------------------------------------------------------------------------
// 2) crawlSite
// ---------------------------------------------------------------------------

test('crawlSite captures titles, links, scripts, forms and endpoints', async () => {
  const rootHtml = `<!doctype html>
<html>
<head>
  <title>Home &amp; Away</title>
  <link rel="stylesheet" href="/css/site.css">
  <script src="/js/app.js"></script>
  <script src="https://cdn.example.com/lib.js"></script>
</head>
<body>
  <a href="/about">About</a>
  <a href="details?tab=1#top">Details</a>
  <a href="mailto:test@example.com">Mail</a>
  <a href="javascript:void(0)">JS</a>
  <a href="tel:+15551234">Tel</a>
  <a href="data:text/plain;base64,aGk=">Data</a>
  <a href="https://external.example.org/page">External</a>
  <area href="/area">
  <form action="/login?next=/home" method="post">
    <input type="hidden" name="csrf" value="tok">
    <input name="email" type="email">
    <select name="role"><option value="admin">Admin</option></select>
    <textarea name="bio"></textarea>
    <input type="submit" value="Go">
  </form>
  <form>
    <input name="q">
  </form>
</body>
</html>`;
  const { fetchImpl, calls } = makeFetch({ 'https://example.com/': htmlResponse(rootHtml) });

  const result = await crawlSite('https://example.com/', { fetchImpl, maxDepth: 0 });

  assert.equal(calls.length, 1);
  assert.ok(calls[0].init.signal instanceof AbortSignal);
  assert.equal(result.startUrl, 'https://example.com/');
  assert.deepEqual(result.pages, [{ url: 'https://example.com/', status: 200, title: 'Home & Away' }]);

  const expectedLinks = [
    'https://cdn.example.com/lib.js',
    'https://example.com/',
    'https://example.com/about',
    'https://example.com/area',
    'https://example.com/css/site.css',
    'https://example.com/details?tab=1',
    'https://example.com/js/app.js',
    'https://example.com/login?next=/home',
    'https://external.example.org/page',
  ].sort((a, b) => a.localeCompare(b));
  assert.deepEqual(result.links, expectedLinks);

  assert.deepEqual(result.scripts, [
    { pageUrl: 'https://example.com/', src: 'https://example.com/js/app.js' },
    { pageUrl: 'https://example.com/', src: 'https://cdn.example.com/lib.js' },
  ]);

  assert.deepEqual(result.forms, [
    {
      pageUrl: 'https://example.com/',
      action: 'https://example.com/login?next=/home',
      method: 'POST',
      inputs: [
        { name: 'csrf', type: 'hidden' },
        { name: 'email', type: 'email' },
        { name: 'role', type: 'select' },
        { name: 'bio', type: 'textarea' },
      ],
    },
    {
      pageUrl: 'https://example.com/',
      action: 'https://example.com/',
      method: 'GET',
      inputs: [{ name: 'q', type: 'text' }],
    },
  ]);

  assert.deepEqual(result.endpoints, [
    '/',
    '/about',
    '/area',
    '/css/site.css',
    '/details?tab=1',
    '/js/app.js',
    '/login?next=/home',
  ]);
});

test('crawlSite respects maxDepth, maxPages and dedupes visits', async () => {
  const routes = {
    'https://example.com/': htmlResponse(
      '<a href="/a">a</a><a href="/b">b</a><a href="https://other.test/page">ext</a><a href="/a#again">a dup</a>',
    ),
    'https://example.com/a': htmlResponse('<title>A</title><a href="/c">c</a><a href="/b">b again</a>'),
    'https://example.com/b': htmlResponse('<title>B</title><a href="/d">d</a>'),
    'https://example.com/c': htmlResponse('<title>C</title><a href="/e">e</a>'),
    'https://example.com/d': htmlResponse('<title>D</title><a href="/f">f</a>'),
    'https://example.com/e': htmlResponse('<title>E</title>'),
    'https://example.com/f': htmlResponse('<title>F</title>'),
    'https://other.test/page': htmlResponse('<title>Other</title>'),
  };

  // depth 1: only root and its direct links.
  {
    const { fetchImpl, calls } = makeFetch(routes);
    const result = await crawlSite('https://example.com/', { fetchImpl, maxDepth: 1 });
    assert.deepEqual(result.pages.map((p) => p.url), [
      'https://example.com/',
      'https://example.com/a',
      'https://example.com/b',
    ]);
    assert.equal(calls.length, 3);
    assert.ok(result.links.includes('https://example.com/c'));
    assert.ok(result.links.includes('https://example.com/d'));
  }

  // depth 2: follows one more hop, not depth 3.
  {
    const { fetchImpl } = makeFetch(routes);
    const result = await crawlSite('https://example.com/', { fetchImpl, maxDepth: 2 });
    assert.deepEqual(result.pages.map((p) => p.url), [
      'https://example.com/',
      'https://example.com/a',
      'https://example.com/b',
      'https://example.com/c',
      'https://example.com/d',
    ]);
    assert.ok(result.links.includes('https://example.com/e'));
    assert.ok(result.links.includes('https://example.com/f'));
  }

  // maxPages caps the number of fetched pages.
  {
    const { fetchImpl, calls } = makeFetch(routes);
    const result = await crawlSite('https://example.com/', { fetchImpl, maxDepth: 5, maxPages: 2 });
    assert.equal(result.pages.length, 2);
    assert.equal(calls.length, 2);
    assert.deepEqual(result.pages.map((p) => p.url), ['https://example.com/', 'https://example.com/a']);
  }

  // the external link is fetched when sameOriginOnly is false.
  {
    const { fetchImpl } = makeFetch(routes);
    const result = await crawlSite('https://example.com/', { fetchImpl, maxDepth: 1, sameOriginOnly: false });
    const urls = result.pages.map((p) => p.url);
    assert.ok(urls.includes('https://other.test/page'));
    assert.equal(urls.filter((u) => u === 'https://example.com/a').length, 1);
    // endpoints remain same-origin only.
    assert.ok(!result.endpoints.includes('/page'));
  }
});

test('crawlSite filters cross-origin links when sameOriginOnly is true', async () => {
  const routes = {
    'https://example.com/': htmlResponse('<a href="https://other.test/page">ext</a><a href="/local">loc</a>'),
    'https://example.com/local': htmlResponse('<title>Local</title>'),
    'https://other.test/page': htmlResponse('<title>Other</title>'),
  };
  const { fetchImpl, calls } = makeFetch(routes);
  const result = await crawlSite('https://example.com/', { fetchImpl, maxDepth: 2 });
  assert.deepEqual(result.pages.map((p) => p.url), ['https://example.com/', 'https://example.com/local']);
  assert.equal(calls.length, 2);
  assert.deepEqual(result.endpoints, ['/local']);
  assert.ok(result.links.includes('https://other.test/page'));
});

test('crawlSite resolves relative URLs and drops fragments', async () => {
  const startUrl = 'https://example.com/docs/guide/page.html';
  const routes = {
    [startUrl]: htmlResponse(`
      <a href="child.html">child</a>
      <a href="../up?x=1#frag">up</a>
      <a href="/root/path">root</a>
      <a href="./same.html">same</a>
      <a href="?q=2">query</a>
    `),
    'https://example.com/docs/guide/child.html': htmlResponse('<title>Child</title>'),
    'https://example.com/docs/up?x=1': htmlResponse('<title>Up</title>'),
    'https://example.com/root/path': htmlResponse('<title>Root</title>'),
    'https://example.com/docs/guide/same.html': htmlResponse('<title>Same</title>'),
    'https://example.com/docs/guide/page.html?q=2': htmlResponse('<title>Query</title>'),
  };
  const { fetchImpl } = makeFetch(routes);
  const result = await crawlSite(startUrl, { fetchImpl, maxDepth: 1 });
  assert.deepEqual(
    result.pages.map((p) => p.url),
    [
      'https://example.com/docs/guide/page.html',
      'https://example.com/docs/guide/child.html',
      'https://example.com/docs/up?x=1',
      'https://example.com/root/path',
      'https://example.com/docs/guide/same.html',
      'https://example.com/docs/guide/page.html?q=2',
    ],
  );
  assert.ok(result.links.every((link) => !link.includes('#')));
  assert.deepEqual(result.endpoints, [
    '/docs/guide/child.html',
    '/docs/guide/page.html?q=2',
    '/docs/guide/same.html',
    '/docs/up?x=1',
    '/root/path',
  ]);
});

test('crawlSite tolerates fetch errors and does not parse non-2xx pages', async () => {
  const routes = {
    'https://example.com/': htmlResponse(
      '<a href="/broken">b</a><a href="/ok">ok</a><a href="/missing">missing</a>',
    ),
    'https://example.com/broken': new Error('network down'),
    'https://example.com/ok': htmlResponse('<title>OK Page</title><a href="/next">next</a>'),
    'https://example.com/next': htmlResponse('<title>Next</title>'),
    'https://example.com/missing': htmlResponse('<title>Missing</title><a href="/from-missing">x</a>', { status: 404 }),
  };
  const { fetchImpl } = makeFetch(routes);
  const result = await crawlSite('https://example.com/', { fetchImpl, maxDepth: 2 });

  assert.deepEqual(result.pages.map((p) => p.url), [
    'https://example.com/',
    'https://example.com/broken',
    'https://example.com/ok',
    'https://example.com/missing',
    'https://example.com/next',
  ]);

  const broken = result.pages[1];
  assert.equal(broken.status, 0);
  assert.equal(broken.title, '');
  assert.match(broken.error, /network down/);

  const missing = result.pages[3];
  assert.equal(missing.status, 404);
  assert.equal(missing.title, '');
  assert.ok(!('error' in missing));

  const ok = result.pages[2];
  assert.equal(ok.status, 200);
  assert.equal(ok.title, 'OK Page');

  assert.ok(result.links.includes('https://example.com/next'));
  assert.ok(!result.links.includes('https://example.com/from-missing'));
  assert.ok(result.endpoints.includes('/next'));
  assert.ok(!result.endpoints.includes('/from-missing'));
});

test('crawlSite rejects invalid or non-http start URLs', async () => {
  await assert.rejects(() => crawlSite('not a url', { fetchImpl: async () => htmlResponse('') }), /invalid start URL/);
  await assert.rejects(() => crawlSite('ftp://example.com/', { fetchImpl: async () => htmlResponse('') }), /http or https/);
});

test('crawlSite resolves relative links against the final response URL', async () => {
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(String(url));
    if (String(url) === 'https://acme.test/app') {
      return {
        ok: true,
        status: 200,
        url: 'https://acme.test/app/#section',
        text: async () => '<a href="login">login</a><form action="submit"><input name="u"></form>',
      };
    }
    return htmlResponse('<title>Other</title>');
  };

  const result = await crawlSite('https://acme.test/app', { fetchImpl, maxDepth: 0 });
  assert.equal(calls.length, 1);
  assert.ok(result.links.includes('https://acme.test/app/login'));
  assert.ok(result.links.includes('https://acme.test/app/submit'));
  assert.ok(!result.links.includes('https://acme.test/login'));
  assert.ok(!result.links.some((link) => link.includes('#')));
  assert.ok(result.endpoints.includes('/app/login'));
  assert.equal(result.forms[0].pageUrl, 'https://acme.test/app/');
});

test('crawlSite follows same-origin redirects manually with a timeout per hop', async () => {
  const routes = {
    'https://acme.test/start': redirectResponse('/app/'),
    'https://acme.test/app/': htmlResponse('<title>Final</title><a href="login">login</a>'),
  };
  const { fetchImpl, calls } = makeFetch(routes);
  const result = await crawlSite('https://acme.test/start', { fetchImpl, maxDepth: 0 });

  assert.deepEqual(calls.map((c) => c.url), ['https://acme.test/start', 'https://acme.test/app/']);
  assert.ok(calls.every((c) => c.init.redirect === 'manual'));
  assert.ok(calls.every((c) => c.init.signal instanceof AbortSignal));
  assert.deepEqual(result.pages, [{ url: 'https://acme.test/start', status: 200, title: 'Final' }]);
  assert.ok(result.links.includes('https://acme.test/app/login'));
  assert.ok(result.endpoints.includes('/app/login'));
});

test('crawlSite blocks cross-origin redirects when sameOriginOnly is true', async () => {
  const routes = {
    'https://acme.test/go': redirectResponse('http://169.254.169.254/latest/meta-data/'),
    'http://169.254.169.254/latest/meta-data/': htmlResponse('<title>Metadata</title>'),
  };
  const { fetchImpl, calls } = makeFetch(routes);
  const result = await crawlSite('https://acme.test/go', { fetchImpl, maxDepth: 1 });

  assert.deepEqual(calls.map((c) => c.url), ['https://acme.test/go']);
  assert.deepEqual(result.pages, [{ url: 'https://acme.test/go', status: 302, title: '' }]);
  assert.deepEqual(result.links, []);
  assert.deepEqual(result.endpoints, []);
});

test('crawlSite stops following redirects after the hop limit', async () => {
  const routes = {
    'https://acme.test/r0': redirectResponse('/r1'),
    'https://acme.test/r1': redirectResponse('/r2'),
    'https://acme.test/r2': redirectResponse('/r3'),
    'https://acme.test/r3': redirectResponse('/r4'),
    'https://acme.test/r4': redirectResponse('/r5'),
    'https://acme.test/r5': redirectResponse('/r6'),
    'https://acme.test/r6': htmlResponse('<title>Too Far</title>'),
  };
  const { fetchImpl, calls } = makeFetch(routes);
  const result = await crawlSite('https://acme.test/r0', { fetchImpl, maxDepth: 0 });

  assert.equal(calls.length, 6);
  assert.equal(calls[5].url, 'https://acme.test/r5');
  assert.deepEqual(result.pages, [{ url: 'https://acme.test/r0', status: 302, title: '' }]);
});

test('crawlSite restricts crawl and redirects to program scope', async () => {
  const program = {
    scope: {
      in: ['*.acme.test'],
      out: ['admin.acme.test'],
    },
  };
  const routes = {
    'https://app.acme.test/': htmlResponse(`
      <a href="/local">local</a>
      <a href="https://api.acme.test/v1">api</a>
      <a href="https://admin.acme.test/secret">admin</a>
      <a href="https://evil.test/out">evil</a>
    `),
    'https://app.acme.test/local': htmlResponse('<title>Local</title>'),
    'https://api.acme.test/v1': htmlResponse('<title>API</title>'),
    'https://admin.acme.test/secret': htmlResponse('<title>Admin</title>'),
    'https://evil.test/out': htmlResponse('<title>Evil</title>'),
    'https://app.acme.test/bounce': redirectResponse('https://admin.acme.test/secret'),
  };

  {
    const { fetchImpl, calls } = makeFetch(routes);
    const result = await crawlSite('https://app.acme.test/', { fetchImpl, maxDepth: 2, program });
    assert.deepEqual(result.pages.map((p) => p.url), [
      'https://app.acme.test/',
      'https://app.acme.test/local',
      'https://api.acme.test/v1',
    ]);
    assert.deepEqual(calls.map((c) => c.url), [
      'https://app.acme.test/',
      'https://app.acme.test/local',
      'https://api.acme.test/v1',
    ]);
    assert.ok(result.links.includes('https://admin.acme.test/secret'));
    assert.ok(result.links.includes('https://evil.test/out'));
    assert.ok(result.endpoints.includes('/local'));
  }

  {
    const { fetchImpl, calls } = makeFetch(routes);
    const result = await crawlSite('https://app.acme.test/bounce', { fetchImpl, maxDepth: 0, program });
    assert.deepEqual(calls.map((c) => c.url), ['https://app.acme.test/bounce']);
    assert.deepEqual(result.pages, [{ url: 'https://app.acme.test/bounce', status: 302, title: '' }]);
  }
});

test('crawlSite rejects out-of-scope start URLs and invalid program scopes', async () => {
  const program = {
    scope: {
      in: ['*.acme.test'],
      out: ['admin.acme.test'],
    },
  };
  const routes = {
    'https://admin.acme.test/': htmlResponse('<title>Admin</title>'),
    'https://evil.test/': htmlResponse('<title>Evil</title>'),
    'https://app.acme.test/': htmlResponse('<title>App</title>'),
  };

  {
    const { fetchImpl, calls } = makeFetch(routes);
    await assert.rejects(
      () => crawlSite('https://admin.acme.test/', { fetchImpl, program }),
      /start URL is out of scope/,
    );
    await assert.rejects(
      () => crawlSite('https://evil.test/', { fetchImpl, program }),
      /start URL is out of scope/,
    );
    assert.equal(calls.length, 0, 'out-of-scope start URL should be rejected before fetching');
  }

  {
    const { fetchImpl, calls } = makeFetch(routes);
    await assert.rejects(
      () => crawlSite('https://app.acme.test/', { fetchImpl, program: { scope: { in: ['bad host'] } } }),
      /invalid scope entry/,
    );
    assert.equal(calls.length, 0);
  }

  {
    const { fetchImpl, calls } = makeFetch(routes);
    await assert.rejects(
      () => crawlSite('https://evil.test/', { fetchImpl, scopeCheck: () => false }),
      /start URL is out of scope/,
    );
    assert.equal(calls.length, 0);
  }
});

// ---------------------------------------------------------------------------
// 3) extractEndpointsFromJs
// ---------------------------------------------------------------------------

test('isEndpointPath distinguishes endpoint paths from assets and noise', () => {
  assert.equal(isEndpointPath('/api/v1/users'), true);
  assert.equal(isEndpointPath('/auth/login?next=1'), true);
  assert.equal(isEndpointPath('/.well-known/openapi.json'), true);
  assert.equal(isEndpointPath('/users/:id'), true);
  assert.equal(isEndpointPath('/api/{id}'), true);

  assert.equal(isEndpointPath('/'), false);
  assert.equal(isEndpointPath('api/v1'), false);
  assert.equal(isEndpointPath('//cdn.example.com/x.js'), false);
  assert.equal(isEndpointPath('/static/app.js'), false);
  assert.equal(isEndpointPath('/styles/main.css?v=2'), false);
  assert.equal(isEndpointPath('/img/logo.png'), false);
  assert.equal(isEndpointPath('/not a path'), false);
  assert.equal(isEndpointPath('https://example.com/api'), false);
  assert.equal(isEndpointPath('/api/${id}'), false);
  assert.equal(isEndpointPath(''), false);
  assert.equal(isEndpointPath(null), false);
});

test('extractEndpointsFromJs extracts paths and external URLs from common patterns', () => {
  const js = `
    fetch('/api/v1/users');
    fetch("api/relative");
    axios.get('/api/v2/orders?limit=10');
    axios.post(\`/api/v2/items/\${id}\`);
    $.get('/legacy/list');
    $.post('/legacy/save');
    const apiUrl = '/v1/status';
    const xhr = new XMLHttpRequest();
    xhr.open('GET', '/api/xhr/data');
    const full = 'https://api.example.com/v1/things';
    const ext = "https://other.example.org/hook";
    const sameOrigin = 'https://app.example.com/console/api/same';
    const asset = '/static/app.js';
    const img = "/img/logo.png";
    const css = '/styles/main.css?v=2';
    const spaced = "/not a path";
    const proto = 'mailto:test@example.com';
    const local = '/about';
    const dup = '/api/v1/users';
  `;
  const result = extractEndpointsFromJs(js, { baseUrl: 'https://app.example.com/console/' });
  assert.deepEqual(result.paths, [
    '/about',
    '/api/v1/users',
    '/api/v2/items/:param',
    '/api/v2/orders?limit=10',
    '/api/xhr/data',
    '/console/api/relative',
    '/console/api/same',
    '/legacy/list',
    '/legacy/save',
    '/v1/status',
  ]);
  assert.deepEqual(result.urls, [
    'https://api.example.com/v1/things',
    'https://other.example.org/hook',
  ]);
});

test('extractEndpointsFromJs without baseUrl keeps absolute URLs in urls', () => {
  const js = `
    fetch('/api/v1/users');
    fetch('api/relative');
    const same = 'https://app.example.com/console/api/same';
  `;
  const result = extractEndpointsFromJs(js);
  assert.deepEqual(result.paths, ['/api/relative', '/api/v1/users']);
  assert.deepEqual(result.urls, ['https://app.example.com/console/api/same']);
});

// ---------------------------------------------------------------------------
// 4) parseOpenApi / YAML
// ---------------------------------------------------------------------------

test('parseYaml parses maps, lists, flow collections, scalars and block scalars', () => {
  const doc = parseYaml(`
# root comment
name: demo
count: 3
enabled: true
nothing: null
tags: [alpha, beta]
obj: { a: 1, b: "two" }
list:
  - first
  - second
  - name: nested
    value: 42
compact:
- one
- two
text: >
  hello
  world
literal: |-
  line1
  line2
quoted:
  single: 'it''s fine'
  double: "a\\tb"
`);
  assert.equal(doc.name, 'demo');
  assert.equal(doc.count, 3);
  assert.equal(doc.enabled, true);
  assert.equal(doc.nothing, null);
  assert.deepEqual(doc.tags, ['alpha', 'beta']);
  assert.deepEqual(doc.obj, { a: 1, b: 'two' });
  assert.deepEqual(doc.list, ['first', 'second', { name: 'nested', value: 42 }]);
  assert.deepEqual(doc.compact, ['one', 'two']);
  assert.equal(doc.text, 'hello world');
  assert.equal(doc.literal, 'line1\nline2');
  assert.deepEqual(doc.quoted, { single: "it's fine", double: 'a\tb' });
});

test('parseYaml supports multiline plain, quoted and flow values', () => {
  const doc = parseYaml(`
description: Returns the list of
  active users
notes:
  - first line
    continued line
  - second
quoted: "hello
  world"
single: 'alpha
  beta'
tags: [
  alpha,
  beta
]
obj: {
  a: 1,
  b: [
    two,
    three
  ]
}
after: ok
`);
  assert.equal(doc.description, 'Returns the list of active users');
  assert.deepEqual(doc.notes, ['first line continued line', 'second']);
  assert.equal(doc.quoted, 'hello world');
  assert.equal(doc.single, 'alpha beta');
  assert.deepEqual(doc.tags, ['alpha', 'beta']);
  assert.deepEqual(doc.obj, { a: 1, b: ['two', 'three'] });
  assert.equal(doc.after, 'ok');
});

test('parseYaml parses scalars and flow collections that start on the line after a key', () => {
  const doc = parseYaml(`
description:
  hello world
  second line
tags:
  [alpha, beta]
obj:
  { a: 1, b: [two, three] }
multilineFlow:
  [
    one,
    two
  ]
quoted:
  'line one
  line two'
dquoted:
  "hello
  world"
list:
  - first
  - second
compact:
- one
- two
nested:
  key: value
after: ok
`);
  assert.equal(doc.description, 'hello world second line');
  assert.deepEqual(doc.tags, ['alpha', 'beta']);
  assert.deepEqual(doc.obj, { a: 1, b: ['two', 'three'] });
  assert.deepEqual(doc.multilineFlow, ['one', 'two']);
  assert.equal(doc.quoted, 'line one line two');
  assert.equal(doc.dquoted, 'hello world');
  assert.deepEqual(doc.list, ['first', 'second']);
  assert.deepEqual(doc.compact, ['one', 'two']);
  assert.deepEqual(doc.nested, { key: 'value' });
  assert.equal(doc.after, 'ok');
});

test('parseOpenApi accepts next-line scalars, flow collections and sequences', () => {
  const spec = parseOpenApi(`openapi: 3.0.3
info:
  title: Next Line API
  version: 1.0.0
  description:
    Returns active
    users
paths:
  /users:
    get:
      operationId: listUsers
      tags:
        [users, read]
`);
  assert.equal(spec.title, 'Next Line API');
  assert.equal(spec.operations.length, 1);
  assert.deepEqual(spec.operations[0].tags, ['users', 'read']);
});

test('parseOpenApi parses wrapped YAML values and multiline flow sequences', () => {
  const yamlSpec = `openapi: 3.0.3
info:
  title: Wrapped API
  version: 1.0.0
  description: Returns the list of
    active users
servers:
  - url: https://api.wrapped.test
paths:
  /users:
    get:
      operationId: listUsers
      summary: "List all
        active users"
      description: Returns the list of
        active users
      tags: [
        users,
        read
      ]
`;
  const result = parseOpenApi(yamlSpec);
  assert.equal(result.title, 'Wrapped API');
  assert.equal(result.version, '1.0.0');
  assert.equal(result.specVersion, '3.0.3');
  assert.deepEqual(result.paths, ['/users']);
  assert.deepEqual(result.operations, [
    {
      method: 'GET',
      path: '/users',
      operationId: 'listUsers',
      summary: 'List all active users',
      tags: ['users', 'read'],
      security: false,
      parameters: [],
    },
  ]);
});

test('parseOpenApi parses an OpenAPI 3 object with servers, tags, security and refs', () => {
  const spec = {
    openapi: '3.0.3',
    info: { title: 'Pet API', version: '1.2.0' },
    servers: [{ url: 'https://api.example.com/v1' }, { url: 'https://staging.example.com/v1' }],
    security: [{ bearerAuth: [] }],
    paths: {
      '/pets': {
        get: {
          operationId: 'listPets',
          summary: 'List pets',
          tags: ['pets'],
          parameters: [{ name: 'limit', in: 'query' }],
        },
        post: {
          operationId: 'createPet',
          summary: 'Create a pet',
          tags: ['pets', 'write'],
          security: [],
          requestBody: { content: {} },
          parameters: [{ $ref: '#/components/parameters/TraceId' }],
        },
      },
      '/pets/{petId}': {
        parameters: [{ name: 'petId', in: 'path' }],
        get: { operationId: 'getPet', summary: 'Get pet', tags: ['pets'], security: [{ apiKey: [] }] },
        delete: { operationId: 'deletePet', summary: 'Delete pet', tags: ['pets'], parameters: [] },
      },
    },
    components: {
      parameters: { TraceId: { name: 'X-Trace-Id', in: 'header' } },
    },
  };

  const result = parseOpenApi(spec);
  assert.equal(result.title, 'Pet API');
  assert.equal(result.version, '1.2.0');
  assert.equal(result.specVersion, '3.0.3');
  assert.deepEqual(result.servers, ['https://api.example.com/v1', 'https://staging.example.com/v1']);
  assert.deepEqual(result.paths, ['/pets', '/pets/{petId}']);
  assert.deepEqual(result.operations, [
    {
      method: 'GET',
      path: '/pets',
      operationId: 'listPets',
      summary: 'List pets',
      tags: ['pets'],
      security: true,
      parameters: [{ name: 'limit', in: 'query' }],
    },
    {
      method: 'POST',
      path: '/pets',
      operationId: 'createPet',
      summary: 'Create a pet',
      tags: ['pets', 'write'],
      security: false,
      parameters: [{ name: 'X-Trace-Id', in: 'header' }],
    },
    {
      method: 'GET',
      path: '/pets/{petId}',
      operationId: 'getPet',
      summary: 'Get pet',
      tags: ['pets'],
      security: true,
      parameters: [{ name: 'petId', in: 'path' }],
    },
    {
      method: 'DELETE',
      path: '/pets/{petId}',
      operationId: 'deletePet',
      summary: 'Delete pet',
      tags: ['pets'],
      security: true,
      parameters: [{ name: 'petId', in: 'path' }],
    },
  ]);
});

test('parseOpenApi parses a YAML OpenAPI 3 fixture', () => {
  const yamlSpec = `# Pet store API
openapi: 3.0.3
info:
  title: 'Pet Store API'
  version: "2.0.0"
  description: >
    A sample API
    for testing
servers:
  - url: https://api.petstore.test/v2
    description: Production
  - url: 'https://staging.petstore.test/v2'
security:
  - apiKey: []
tags:
  - name: pets
    description: Pet operations
paths:
  /pets:
    get:
      operationId: listPets
      summary: List all pets
      tags: [pets]
      parameters:
        - name: limit
          in: query
        - name: status
          in: query
      security: []
    post:
      operationId: createPet
      summary: Create a pet
      tags:
        - pets
        - write
  /pets/{petId}:
    parameters:
      - name: petId
        in: path
    get:
      operationId: getPet
      summary: 'Get a pet by id'
      tags:
        - pets
      responses:
        '200':
          description: OK
`;
  const result = parseOpenApi(yamlSpec);
  assert.equal(result.title, 'Pet Store API');
  assert.equal(result.version, '2.0.0');
  assert.equal(result.specVersion, '3.0.3');
  assert.deepEqual(result.servers, [
    'https://api.petstore.test/v2',
    'https://staging.petstore.test/v2',
  ]);
  assert.deepEqual(result.paths, ['/pets', '/pets/{petId}']);
  assert.deepEqual(result.operations, [
    {
      method: 'GET',
      path: '/pets',
      operationId: 'listPets',
      summary: 'List all pets',
      tags: ['pets'],
      security: false,
      parameters: [
        { name: 'limit', in: 'query' },
        { name: 'status', in: 'query' },
      ],
    },
    {
      method: 'POST',
      path: '/pets',
      operationId: 'createPet',
      summary: 'Create a pet',
      tags: ['pets', 'write'],
      security: true,
      parameters: [],
    },
    {
      method: 'GET',
      path: '/pets/{petId}',
      operationId: 'getPet',
      summary: 'Get a pet by id',
      tags: ['pets'],
      security: true,
      parameters: [{ name: 'petId', in: 'path' }],
    },
  ]);
});

test('parseOpenApi parses Swagger 2.0 JSON strings and builds servers', () => {
  const swagger = JSON.stringify({
    swagger: '2.0',
    info: { title: 'Legacy API', version: '1.0' },
    host: 'legacy.example.com',
    basePath: '/api',
    schemes: ['https', 'http'],
    paths: {
      '/users': {
        get: {
          operationId: 'getUsers',
          summary: 'Get users',
          tags: ['users'],
          parameters: [
            { name: 'page', in: 'query' },
            { name: 'body', in: 'body', schema: { type: 'object' } },
          ],
        },
      },
      '/users/{id}': {
        parameters: [{ name: 'id', in: 'path' }],
        delete: {
          operationId: 'deleteUser',
          summary: 'Delete user',
          tags: ['users'],
          security: [{ key: [] }],
        },
      },
    },
  });

  const result = parseOpenApi(swagger);
  assert.equal(result.title, 'Legacy API');
  assert.equal(result.version, '1.0');
  assert.equal(result.specVersion, '2.0');
  assert.deepEqual(result.servers, ['https://legacy.example.com/api', 'http://legacy.example.com/api']);
  assert.deepEqual(result.paths, ['/users', '/users/{id}']);
  assert.deepEqual(result.operations, [
    {
      method: 'GET',
      path: '/users',
      operationId: 'getUsers',
      summary: 'Get users',
      tags: ['users'],
      security: false,
      parameters: [
        { name: 'page', in: 'query' },
        { name: 'body', in: 'body' },
      ],
    },
    {
      method: 'DELETE',
      path: '/users/{id}',
      operationId: 'deleteUser',
      summary: 'Delete user',
      tags: ['users'],
      security: true,
      parameters: [{ name: 'id', in: 'path' }],
    },
  ]);
});

test('parseOpenApi handles Swagger 2 defaults and empty host', () => {
  const defaultScheme = parseOpenApi({
    swagger: '2.0',
    info: { title: 'Hosted', version: '1' },
    host: 'api.hosted.test',
    basePath: '/v1',
    paths: { '/ping': { get: { operationId: 'ping' } } },
  });
  assert.deepEqual(defaultScheme.servers, ['https://api.hosted.test/v1']);

  const noHost = parseOpenApi({
    swagger: '2.0',
    info: { title: 'Relative', version: '1' },
    basePath: '/v2',
    paths: { '/ping': { get: { operationId: 'ping' } } },
  });
  assert.deepEqual(noHost.servers, ['/v2']);
  assert.equal(noHost.operations[0].security, false);
  assert.equal(noHost.operations[0].method, 'GET');
});

test('parseOpenApi parses tiny YAML Swagger 2 and keeps version strings', () => {
  const result = parseOpenApi(`swagger: '2.0'
info:
  title: Tiny API
  version: 1.0
basePath: /v1
paths:
  /ping:
    get:
      operationId: ping
`);
  assert.equal(result.specVersion, '2.0');
  assert.equal(result.version, '1.0');
  assert.deepEqual(result.servers, ['/v1']);
  assert.deepEqual(result.operations, [
    {
      method: 'GET',
      path: '/ping',
      operationId: 'ping',
      summary: '',
      tags: [],
      security: false,
      parameters: [],
    },
  ]);
});

test('parseOpenApi throws on invalid input and missing paths', () => {
  assert.throws(() => parseOpenApi(''), /OpenAPI spec is empty/);
  assert.throws(() => parseOpenApi('   '), /OpenAPI spec is empty/);
  assert.throws(() => parseOpenApi(42), /must be an object/);
  assert.throws(() => parseOpenApi(null), /must be an object/);
  assert.throws(() => parseOpenApi([]), /must be an object/);
  assert.throws(
    () => parseOpenApi({ openapi: '3.0.0', info: { title: 'X', version: '1' } }),
    /no paths found/,
  );
  assert.throws(
    () => parseOpenApi({ openapi: '3.0.0', info: { title: 'X', version: '1' }, paths: {} }),
    /no paths found/,
  );
  assert.throws(
    () => parseOpenApi({ openapi: '3.0.0', info: { title: 'X', version: '1' }, paths: { parameters: [] } }),
    /no paths found/,
  );
  assert.throws(
    () => parseOpenApi({ info: { title: 'X' }, paths: { '/a': { get: {} } } }),
    /missing "openapi" or "swagger"/,
  );
  assert.throws(() => parseOpenApi("openapi: '3.0.0\npaths: {}"), /failed to parse OpenAPI YAML/);
  assert.throws(() => parseOpenApi('openapi: 3.0.0\npaths: [unclosed'), /failed to parse OpenAPI YAML/);
  assert.throws(() => parseOpenApi('openapi: 3.0.0\npaths:\n  /a:\n   get: [broken'), /failed to parse OpenAPI YAML/);
  assert.throws(() => parseOpenApi('{not valid json'), /failed to parse OpenAPI YAML/);
});

test('parseOpenApi accepts a JSON string for OpenAPI 3 too', () => {
  const result = parseOpenApi(
    JSON.stringify({
      openapi: '3.1.0',
      info: { title: 'JSON API', version: '3.1' },
      servers: [{ url: 'https://json.example.com' }],
      paths: {
        '/items': {
          put: { operationId: 'putItem', summary: 'Put item', tags: ['items'], security: [{ oauth: ['write'] }] },
        },
      },
    }),
  );
  assert.equal(result.specVersion, '3.1.0');
  assert.equal(result.title, 'JSON API');
  assert.equal(result.operations.length, 1);
  assert.equal(result.operations[0].method, 'PUT');
  assert.equal(result.operations[0].security, true);
  assert.deepEqual(result.operations[0].tags, ['items']);
});
