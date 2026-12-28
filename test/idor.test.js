import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { buildAccountRequest, compareResponses, runIdorCheck } from '../src/idor.js';

function startServer(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        baseUrl: `http://127.0.0.1:${port}`,
        close: () => new Promise((done) => {
          server.close(done);
          server.closeAllConnections?.();
        }),
      });
    });
  });
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });
}

function cookieHeader(req) {
  return String(req.headers.cookie ?? '');
}

test('runIdorCheck flags possible IDOR when both accounts read identical JSON', async (t) => {
  const payload = JSON.stringify({ id: 42, owner: 'alice', email: 'alice@example.com', balance: 1000 });
  const hit = [];
  const { baseUrl, close } = await startServer((req, res) => {
    hit.push(cookieHeader(req));
    if (req.url === '/api/account/42') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(payload);
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found');
  });
  t.after(close);

  const result = await runIdorCheck({
    url: `${baseUrl}/api/account/42`,
    accountA: { cookies: { session: 'token-a' } },
    accountB: { cookies: { session: 'token-b' } },
  });

  assert.equal(result.verdict, 'possible_idor');
  assert.equal(result.confidence, 'high');
  assert.equal(result.bodySimilarity, 1);
  assert.equal(result.sameStatus, true);
  assert.equal(result.sameLengthBucket, true);
  assert.equal(result.a.status, 200);
  assert.equal(result.b.status, 200);
  assert.equal(result.a.truncated, false);
  assert.equal(result.b.truncated, false);
  assert.equal(result.a.bodyText, payload);
  assert.equal(result.b.bodyText, payload);
  assert.ok(result.a.headers['content-type'].includes('application/json'));
  assert.equal(result.a.bodyBytes, Buffer.byteLength(payload));
  assert.ok(typeof result.a.durationMs === 'number' && result.a.durationMs >= 0);
  assert.equal(result.urlA, `${baseUrl}/api/account/42`);
  assert.equal(result.urlB, `${baseUrl}/api/account/42`);
  assert.ok(result.reasons.length > 0);
  // requests were sent A then B, each with its own cookie
  assert.deepEqual(hit, ['session=token-a', 'session=token-b']);
});

test('runIdorCheck reports protected when account B is denied', async (t) => {
  const { baseUrl, close } = await startServer((req, res) => {
    if (cookieHeader(req).includes('session=token-a')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: 42, owner: 'alice', balance: 1000 }));
      return;
    }
    res.writeHead(403, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'forbidden' }));
  });
  t.after(close);

  const result = await runIdorCheck({
    url: `${baseUrl}/api/account/42`,
    accountA: { cookies: 'session=token-a' },
    accountB: { cookies: 'session=token-b' },
  });

  assert.equal(result.verdict, 'protected');
  assert.equal(result.confidence, 'high');
  assert.equal(result.a.status, 200);
  assert.equal(result.b.status, 403);
  assert.equal(result.sameStatus, false);
  assert.ok(result.bodySimilarity < 0.98);
  assert.ok(result.b.bodyText.includes('forbidden'));
  assert.match(result.reasons.join(' '), /403/);
});

test('runIdorCheck is inconclusive when account B gets a different object', async (t) => {
  const { baseUrl, close } = await startServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    if (cookieHeader(req).includes('session=token-a')) {
      res.end(JSON.stringify({ id: 1, owner: 'alice', email: 'alice@example.com', balance: 1000 }));
    } else {
      res.end(JSON.stringify({ id: 1, owner: 'bob', email: 'bob@example.com', balance: 50 }));
    }
  });
  t.after(close);

  const result = await runIdorCheck({
    url: `${baseUrl}/api/account/42`,
    accountA: { cookies: { session: 'token-a' } },
    accountB: { cookies: { session: 'token-b' } },
  });

  assert.equal(result.verdict, 'inconclusive');
  assert.equal(result.confidence, 'low');
  assert.equal(result.a.status, 200);
  assert.equal(result.b.status, 200);
  assert.ok(result.bodySimilarity > 0);
  assert.ok(result.bodySimilarity < 0.98);
  assert.match(result.reasons.join(' '), /differ/i);
});

test('runIdorCheck forwards account headers and merges cookies with base headers', async (t) => {
  const seen = [];
  const { baseUrl, close } = await startServer(async (req, res) => {
    const body = await readBody(req);
    seen.push({ method: req.method, url: req.url, headers: req.headers, body });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      account: req.headers['x-account'],
      path: req.url,
      note: req.headers['x-account'] === 'A' ? 'alpha response body' : 'bravo response body',
    }));
  });
  t.after(close);

  const result = await runIdorCheck({
    url: `${baseUrl}/items/1`,
    headers: { 'X-Api-Key': 'base-key', 'X-Trace': 'trace-1', Cookie: 'base=1' },
    accountA: { headers: { 'X-Account': 'A' }, cookies: 'a=1' },
    accountB: { headers: { 'X-Account': 'B', 'x-api-key': 'override-key' }, cookies: { b: '2' } },
  });

  assert.equal(seen.length, 2);
  assert.equal(seen[0].headers['x-account'], 'A');
  assert.equal(seen[0].headers['x-api-key'], 'base-key');
  assert.equal(seen[0].headers['x-trace'], 'trace-1');
  assert.equal(seen[0].headers.cookie, 'base=1; a=1');

  assert.equal(seen[1].headers['x-account'], 'B');
  assert.equal(seen[1].headers['x-api-key'], 'override-key');
  assert.equal(seen[1].headers['x-trace'], 'trace-1');
  assert.equal(seen[1].headers.cookie, 'base=1; b=2');

  assert.equal(result.verdict, 'inconclusive');
  assert.equal(result.urlA, `${baseUrl}/items/1`);
  assert.equal(result.urlB, `${baseUrl}/items/1`);
});

test('runIdorCheck supports accountBUrl/Method/Body overrides', async (t) => {
  const seen = [];
  const { baseUrl, close } = await startServer(async (req, res) => {
    const raw = await readBody(req);
    seen.push({ method: req.method, url: req.url, headers: req.headers, raw });
    if (req.method === 'GET' && req.url === '/items/1') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: 1, owner: 'alice', note: 'alpha' }));
      return;
    }
    if (req.method === 'POST' && req.url === '/items/2') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: 2, owner: 'bob', received: raw ? JSON.parse(raw) : null }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('missing');
  });
  t.after(close);

  const result = await runIdorCheck({
    url: `${baseUrl}/items/1`,
    accountA: { cookies: { session: 'a' } },
    accountB: { cookies: { session: 'b' } },
    accountBUrl: `${baseUrl}/items/2`,
    accountBMethod: 'POST',
    accountBBody: { action: 'view', from: 'b' },
  });

  assert.equal(result.urlA, `${baseUrl}/items/1`);
  assert.equal(result.urlB, `${baseUrl}/items/2`);
  assert.equal(seen[0].method, 'GET');
  assert.equal(seen[0].url, '/items/1');
  assert.equal(seen[0].raw, '');
  assert.equal(seen[0].headers.cookie, 'session=a');

  assert.equal(seen[1].method, 'POST');
  assert.equal(seen[1].url, '/items/2');
  assert.equal(seen[1].headers['content-type'], 'application/json');
  assert.equal(seen[1].headers.cookie, 'session=b');
  assert.deepEqual(JSON.parse(seen[1].raw), { action: 'view', from: 'b' });

  assert.equal(result.a.status, 200);
  assert.equal(result.b.status, 200);
  assert.equal(result.verdict, 'inconclusive');
});

test('runIdorCheck truncates long bodies and reports byte counts', async (t) => {
  const { baseUrl, close } = await startServer((req, res) => {
    if (cookieHeader(req).includes('session=a')) {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('A'.repeat(200));
      return;
    }
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    res.end('B'.repeat(200));
  });
  t.after(close);

  const result = await runIdorCheck({
    url: `${baseUrl}/long`,
    maxBodyBytes: 16,
    accountA: { cookies: { session: 'a' } },
    accountB: { cookies: { session: 'b' } },
  });

  assert.equal(result.verdict, 'protected');
  assert.equal(result.a.truncated, true);
  assert.equal(result.b.truncated, true);
  assert.equal(result.a.bodyText, 'A'.repeat(16));
  assert.equal(result.b.bodyText, 'B'.repeat(16));
  assert.equal(result.a.bodyBytes, 200);
  assert.equal(result.b.bodyBytes, 200);
});

test('runIdorCheck truncates bodies on UTF-8 character boundaries', async (t) => {
  const { baseUrl, close } = await startServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('ééé');
  });
  t.after(close);

  const result = await runIdorCheck({
    url: `${baseUrl}/utf8`,
    maxBodyBytes: 3,
    accountA: { cookies: { session: 'a' } },
    accountB: { cookies: { session: 'b' } },
  });

  assert.equal(result.a.truncated, true);
  assert.equal(result.b.truncated, true);
  assert.equal(result.a.bodyText, 'é');
  assert.equal(result.b.bodyText, 'é');
  assert.equal(result.a.bodyBytes, 6);
  assert.ok(!result.a.bodyText.includes('\uFFFD'));
});

test('runIdorCheck does not report protected when account A mutated the resource', async (t) => {
  const { baseUrl, close } = await startServer((req, res) => {
    if (cookieHeader(req).includes('session=token-a')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: 42, updated: true }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'not found' }));
  });
  t.after(close);

  const result = await runIdorCheck({
    url: `${baseUrl}/api/account/42`,
    method: 'POST',
    body: { action: 'update' },
    accountA: { cookies: { session: 'token-a' } },
    accountB: { cookies: { session: 'token-b' } },
  });

  assert.equal(result.a.status, 200);
  assert.equal(result.b.status, 404);
  assert.equal(result.verdict, 'inconclusive');
  assert.equal(result.confidence, 'low');
  assert.match(result.reasons.join(' '), /POST.*may have changed|may have changed.*resource/i);

  const direct = compareResponses(
    { status: 200, bodyText: '{"id":42}' },
    { status: 404, bodyText: '{}' },
    { aMethod: 'DELETE' },
  );
  assert.equal(direct.verdict, 'inconclusive');
  assert.equal(direct.confidence, 'low');

  const safe = compareResponses(
    { status: 200, bodyText: '{"id":42}', method: 'GET' },
    { status: 404, bodyText: '{}', method: 'GET' },
  );
  assert.equal(safe.verdict, 'protected');
  assert.equal(safe.confidence, 'high');
});

test('compareResponses does not treat truncated identical prefixes as high-confidence identical', () => {
  const samePrefix = compareResponses(
    { status: 200, bodyText: 'A'.repeat(16), bodyBytes: 200, truncated: true },
    { status: 200, bodyText: 'A'.repeat(16), bodyBytes: 200, truncated: true },
  );
  assert.equal(samePrefix.verdict, 'possible_idor');
  assert.notEqual(samePrefix.confidence, 'high');
  assert.equal(samePrefix.confidence, 'medium');
  assert.equal(samePrefix.bodySimilarity, 1);

  const capped = compareResponses(
    { status: 200, bodyText: 'BBBB', bodyBytes: 100 },
    { status: 200, bodyText: 'BBBB', bodyBytes: 100 },
    { maxBodyBytes: 4 },
  );
  assert.equal(capped.verdict, 'possible_idor');
  assert.equal(capped.confidence, 'medium');

  const matchingHashes = compareResponses(
    { status: 200, bodyText: 'CCCC', bodyBytes: 100, truncated: true, bodyHash: 'hash-1' },
    { status: 200, bodyText: 'CCCC', bodyBytes: 100, truncated: true, bodyHash: 'hash-1' },
  );
  assert.equal(matchingHashes.verdict, 'possible_idor');
  assert.equal(matchingHashes.confidence, 'medium');
  assert.match(matchingHashes.reasons.join(' '), /truncated|hashes/i);

  const differentHashes = compareResponses(
    { status: 200, bodyText: 'DDDD', bodyBytes: 100, truncated: true, bodyHash: 'hash-1' },
    { status: 200, bodyText: 'DDDD', bodyBytes: 100, truncated: true, bodyHash: 'hash-2' },
  );
  assert.equal(differentHashes.verdict, 'inconclusive');
  assert.equal(differentHashes.confidence, 'low');
});

test('runIdorCheck keeps truncated identical bodies at medium confidence', async (t) => {
  const body = 'Z'.repeat(200);
  const { baseUrl, close } = await startServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end(body);
  });
  t.after(close);

  const result = await runIdorCheck({
    url: `${baseUrl}/long`,
    maxBodyBytes: 16,
    accountA: { cookies: { session: 'a' } },
    accountB: { cookies: { session: 'b' } },
  });

  assert.equal(result.verdict, 'possible_idor');
  assert.equal(result.confidence, 'medium');
  assert.equal(result.a.truncated, true);
  assert.equal(result.b.truncated, true);
  assert.equal(result.a.bodyHash, result.b.bodyHash);
});

test('compareResponses covers JSON equivalence, empties, statuses and buckets', () => {
  const a = { status: 200, bodyText: '{"a":1,"b":[2,3]}', bodyBytes: 18, headers: {} };
  const b = { status: 200, bodyText: '{ "b": [2, 3], "a": 1 }', bodyBytes: 24, headers: {} };
  const same = compareResponses(a, b);
  assert.equal(same.verdict, 'possible_idor');
  assert.equal(same.confidence, 'high');
  assert.equal(same.bodySimilarity, 1);
  assert.equal(same.sameStatus, true);
  assert.equal(same.sameLengthBucket, true);
  assert.ok(same.reasons.length > 0);

  const near = compareResponses(
    { status: 200, bodyText: 'alpha beta gamma delta epsilon zeta', bodyBytes: 36 },
    { status: 200, bodyText: 'alpha, beta gamma delta epsilon zeta!', bodyBytes: 40 },
  );
  assert.equal(near.verdict, 'possible_idor');
  assert.equal(near.confidence, 'medium');
  assert.equal(near.bodySimilarity, 1);

  const bSeesSameBody = compareResponses(
    { status: 403, bodyText: '{"id":1}', bodyBytes: 8 },
    { status: 200, bodyText: '{"id":1}', bodyBytes: 8 },
  );
  assert.equal(bSeesSameBody.verdict, 'possible_idor');
  assert.equal(bSeesSameBody.confidence, 'medium');

  const emptyB = compareResponses(a, { status: 200, bodyText: '', bodyBytes: 0, headers: {} });
  assert.equal(emptyB.verdict, 'inconclusive');
  assert.equal(emptyB.confidence, 'low');
  assert.match(emptyB.reasons.join(' '), /empty/i);

  const protect = compareResponses(a, { status: 404, bodyText: '{}', bodyBytes: 2, headers: {} });
  assert.equal(protect.verdict, 'protected');
  assert.equal(protect.confidence, 'high');
  assert.equal(protect.sameStatus, false);
  assert.equal(protect.sameLengthBucket, false);

  const bothFail = compareResponses(
    { status: 500, bodyText: 'err', bodyBytes: 3 },
    { status: 500, bodyText: 'err', bodyBytes: 3 },
  );
  assert.equal(bothFail.verdict, 'inconclusive');
  assert.equal(bothFail.confidence, 'low');

  const aFails = compareResponses(
    { status: 500, bodyText: 'err', bodyBytes: 3 },
    { status: 403, bodyText: 'denied', bodyBytes: 6 },
  );
  assert.equal(aFails.verdict, 'inconclusive');
  assert.equal(aFails.confidence, 'low');
});

test('buildAccountRequest serializes bodies and merges headers/cookies without mutating config', () => {
  const config = {
    url: 'https://api.example.test/items/1?x=1',
    method: 'post',
    headers: { 'X-Api-Key': 'base', 'Content-Type': 'text/plain' },
    body: { hello: 'world' },
    accountA: { headers: { 'X-Account': 'A' }, cookies: { sid: 'a' } },
  };
  const req = buildAccountRequest(config, { headers: config.accountA.headers, cookies: config.accountA.cookies });
  assert.equal(req.url, config.url);
  assert.equal(req.method, 'POST');
  assert.equal(req.headers['x-api-key'], 'base');
  assert.equal(req.headers['x-account'], 'A');
  assert.equal(req.headers['content-type'], 'text/plain');
  assert.equal(req.headers.cookie, 'sid=a');
  assert.equal(req.body, '{"hello":"world"}');
  assert.deepEqual(config.headers, { 'X-Api-Key': 'base', 'Content-Type': 'text/plain' });
  assert.equal(config.headers.cookie, undefined);

  const jsonReq = buildAccountRequest({ url: 'https://api.example.test/items', method: 'PUT', body: { a: 1 } });
  assert.equal(jsonReq.headers['content-type'], 'application/json');
  assert.equal(jsonReq.body, '{"a":1}');

  const stringReq = buildAccountRequest({
    url: 'https://api.example.test/items',
    method: 'POST',
    body: 'raw=1',
    headers: { 'X-Test': '1' },
  });
  assert.equal(stringReq.body, 'raw=1');
  assert.equal(stringReq.headers['content-type'], undefined);

  const cookieReq = buildAccountRequest(
    { url: 'https://api.example.test/items', headers: { cookie: 'base=1' } },
    { cookies: { a: '1', b: '2' }, headers: { 'X-Override': 'yes' } },
  );
  assert.equal(cookieReq.headers.cookie, 'base=1; a=1; b=2');
  assert.equal(cookieReq.headers['x-override'], 'yes');
  assert.equal(cookieReq.method, 'GET');
  assert.equal(cookieReq.body, undefined);

  const cookieStringReq = buildAccountRequest(
    { url: 'https://api.example.test/items' },
    { cookies: 'a=1; b=2' },
  );
  assert.equal(cookieStringReq.headers.cookie, 'a=1; b=2');

  const override = buildAccountRequest(
    { url: 'https://api.example.test/items/1', body: { a: 1 } },
    { url: 'https://api.example.test/items/2', method: 'PATCH', body: { b: 2 } },
  );
  assert.equal(override.url, 'https://api.example.test/items/2');
  assert.equal(override.method, 'PATCH');
  assert.equal(override.body, '{"b":2}');

  assert.throws(() => buildAccountRequest({}), /url/);
  assert.throws(() => buildAccountRequest({ url: 'not a url' }), /invalid url/);
  assert.throws(() => buildAccountRequest({ url: 'ftp://example.test/x' }), /http/);
  assert.throws(() => buildAccountRequest(null), /config/);
});

test('runIdorCheck does not throw on HTTP error statuses', async () => {
  const responses = [
    { status: 500, headers: { 'Content-Type': 'text/plain' }, text: async () => 'server error' },
    { status: 502, headers: { 'Content-Type': 'text/plain' }, text: async () => 'bad gateway' },
  ];
  let index = 0;
  const result = await runIdorCheck(
    { url: 'https://api.example.test/x', accountA: { cookies: { s: 'a' } }, accountB: { cookies: { s: 'b' } } },
    { fetchImpl: async () => responses[index++] },
  );
  assert.equal(result.verdict, 'inconclusive');
  assert.equal(result.confidence, 'low');
  assert.equal(result.a.status, 500);
  assert.equal(result.b.status, 502);
  assert.equal(result.a.headers['content-type'], 'text/plain');
  assert.ok(result.reasons.length > 0);
  assert.equal(index, 2);
});

test('runIdorCheck throws descriptive errors for invalid config and network failures', async () => {
  await assert.rejects(runIdorCheck(), /config/);
  await assert.rejects(runIdorCheck({}), /url/);
  await assert.rejects(runIdorCheck({ url: 'nope' }), /invalid url/);
  await assert.rejects(runIdorCheck({ url: 'http://127.0.0.1:1/x', accountA: 'nope' }), /accountA/);
  await assert.rejects(runIdorCheck({ url: 'http://127.0.0.1:1/x', accountBUrl: '' }), /accountBUrl/);
  await assert.rejects(runIdorCheck({ url: 'http://127.0.0.1:1/x' }, { fetchImpl: 'nope' }), /fetchImpl/);
  await assert.rejects(
    runIdorCheck(
      {
        url: 'http://127.0.0.1:1/x',
        accountA: { cookies: { s: 'a' } },
        accountB: { cookies: { s: 'b' } },
      },
      {
        fetchImpl: async () => {
          throw new Error('boom');
        },
      },
    ),
    /IDOR request failed \(GET http:\/\/127\.0\.0\.1:1\/x\): boom/,
  );
});

test('runIdorCheck aborts slow requests with a descriptive timeout error', async () => {
  const fetchImpl = (url, { signal }) => new Promise((resolve, reject) => {
    signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
  });
  await assert.rejects(
    runIdorCheck({ url: 'http://example.test/x', timeoutMs: 10 }, { fetchImpl }),
    /timed out after 10ms/,
  );
});

test('runIdorCheck requires HTTPS for credentialed requests outside loopback unless allowInsecureHttp is set', async () => {
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    return {
      status: 200,
      headers: [['content-type', 'application/json']],
      text: async () => '{"ok":true}',
    };
  };

  await assert.rejects(
    runIdorCheck(
      {
        url: 'http://api.example.test/items/1',
        accountA: { cookies: { session: 'a' } },
        accountB: { cookies: { session: 'b' } },
      },
      { fetchImpl },
    ),
    (err) => {
      assert.match(err.message, /plaintext HTTP/);
      assert.match(err.message, /credentials|HTTPS/i);
      return true;
    },
  );
  assert.equal(calls, 0);

  await assert.rejects(
    runIdorCheck(
      { url: 'http://api.example.test/items/1', headers: { Authorization: 'Bearer x' } },
      { fetchImpl },
    ),
    /plaintext HTTP/,
  );
  assert.equal(calls, 0);

  const allowed = await runIdorCheck(
    {
      url: 'http://api.example.test/items/1',
      allowInsecureHttp: true,
      accountA: { cookies: { session: 'a' } },
      accountB: { cookies: { session: 'b' } },
    },
    { fetchImpl },
  );
  assert.equal(calls, 2);
  assert.equal(allowed.a.headers['content-type'], 'application/json');
  assert.equal(allowed.b.headers['content-type'], 'application/json');

  calls = 0;
  const localhost = await runIdorCheck(
    {
      url: 'http://localhost:8080/x',
      accountA: { cookies: { s: 'a' } },
      accountB: { cookies: { s: 'b' } },
    },
    { fetchImpl },
  );
  assert.equal(calls, 2);
  assert.equal(localhost.a.status, 200);

  calls = 0;
  const anonymous = await runIdorCheck({ url: 'http://api.example.test/items/1' }, { fetchImpl });
  assert.equal(calls, 2);
  assert.equal(anonymous.a.status, 200);
});

test('runIdorCheck normalizes array-of-pairs response headers', async () => {
  const fetchImpl = async () => ({
    status: 200,
    headers: [['content-type', 'application/json'], ['x-test', 'yes']],
    text: async () => '{"ok":true}',
  });
  const result = await runIdorCheck(
    {
      url: 'https://api.example.test/x',
      accountA: { cookies: { s: 'a' } },
      accountB: { cookies: { s: 'b' } },
    },
    { fetchImpl },
  );
  assert.deepEqual(result.a.headers, { 'content-type': 'application/json', 'x-test': 'yes' });
  assert.equal(result.a.headers['0'], undefined);
  assert.deepEqual(result.b.headers, { 'content-type': 'application/json', 'x-test': 'yes' });
});
