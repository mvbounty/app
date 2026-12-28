import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {
  formatEvidence,
  loadRequests,
  parseCurl,
  parseHar,
  replayRequest,
  saveEvidence,
} from '../src/http-replay.js';
import { ScopeError } from '../src/scope.js';

function startServer(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, port, base: `http://127.0.0.1:${port}` });
    });
  });
}

async function stopServer(server) {
  if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
}

function echoHandler(req, res) {
  const chunks = [];
  req.on('data', (chunk) => chunks.push(chunk));
  req.on('end', () => {
    const body = Buffer.concat(chunks).toString('utf8');
    const url = new URL(req.url, `http://${req.headers.host}`);

    if (url.pathname === '/redirect') {
      res.writeHead(302, { Location: '/echo?from=redirect' });
      res.end('redirecting');
      return;
    }
    if (url.pathname === '/relative') {
      res.writeHead(301, { Location: 'final' });
      res.end();
      return;
    }
    if (url.pathname === '/final') {
      res.writeHead(200, { 'Content-Type': 'text/plain', 'X-Final': 'yes' });
      res.end('final');
      return;
    }
    if (url.pathname === '/cross') {
      const port = req.headers.host.split(':')[1];
      res.writeHead(302, { Location: `http://localhost:${port}/echo` });
      res.end();
      return;
    }
    if (url.pathname === '/loop') {
      res.writeHead(302, { Location: '/loop' });
      res.end();
      return;
    }
    if (url.pathname === '/slow') {
      setTimeout(() => {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('slow');
      }, 250);
      return;
    }
    if (url.pathname === '/big') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('0123456789'.repeat(10));
      return;
    }
    if (url.pathname === '/missing') {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('nope');
      return;
    }
    if (url.pathname === '/multibyte') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('ééé');
      return;
    }

    res.writeHead(200, { 'Content-Type': 'application/json', 'X-Echo': 'true' });
    res.end(JSON.stringify({ method: req.method, url: req.url, headers: req.headers, body }));
  });
}

test('parseCurl parses method, headers, and body', () => {
  const req = parseCurl(`curl -X POST -H 'Content-Type: application/json' -d '{"a":1}' https://api.acme.test/v1/items`);
  assert.equal(req.method, 'POST');
  assert.equal(req.url, 'https://api.acme.test/v1/items');
  assert.deepEqual(req.headers, { 'Content-Type': 'application/json' });
  assert.equal(req.body, '{"a":1}');
});

test('parseCurl supports multi-line commands, line continuations, and quoting', () => {
  const command = `curl -X PUT \\
    -H 'Accept: application/json' \\
    -H "X-Note: say \\"hi\\"" \\
    -H 'X-Test: one' -H 'x-test: two' \\
    --data-raw 'first=1' \\
    --data-binary 'second=2' \\
    --compressed -k \\
    --url 'https://api.acme.test/items?a=1'`;

  const req = parseCurl(command);
  assert.equal(req.method, 'PUT');
  assert.equal(req.url, 'https://api.acme.test/items?a=1');
  assert.equal(req.headers.Accept, 'application/json');
  assert.equal(req.headers['X-Note'], 'say "hi"');
  assert.equal(req.headers['X-Test'], 'one, two');
  assert.equal(req.body, 'first=1&second=2');
});

test('parseCurl handles auth, cookies, user-agent, referer, -G, and defaults', () => {
  const auth = parseCurl(`curl -u 'user:pass' -b 'a=1' -b 'b=2' -A 'mvbounty/1.0' -e 'https://ref.test/' https://api.acme.test/x`);
  assert.equal(auth.method, 'GET');
  assert.equal(auth.body, null);
  assert.equal(auth.headers.Authorization, `Basic ${Buffer.from('user:pass').toString('base64')}`);
  assert.equal(auth.headers.Cookie, 'a=1; b=2');
  assert.equal(auth.headers['User-Agent'], 'mvbounty/1.0');
  assert.equal(auth.headers.Referer, 'https://ref.test/');

  const get = parseCurl(`curl -G -d 'a=1' -d 'b=2' 'https://api.acme.test/search?x=0'`);
  assert.equal(get.method, 'GET');
  assert.equal(get.url, 'https://api.acme.test/search?x=0&a=1&b=2');
  assert.equal(get.body, null);

  const post = parseCurl(`curl -d 'a=1' https://api.acme.test/x`);
  assert.equal(post.method, 'POST');
  assert.equal(post.body, 'a=1');
  assert.equal(post.headers['Content-Type'], 'application/x-www-form-urlencoded');

  const plain = parseCurl('curl https://api.acme.test/x');
  assert.equal(plain.method, 'GET');
  assert.equal(plain.body, null);
  assert.deepEqual(plain.headers, {});
});

test('parseCurl defaults form Content-Type and respects explicit Content-Type', () => {
  const form = parseCurl(`curl -d 'a=1' -d 'b=2' https://api.acme.test/x`);
  assert.equal(form.headers['Content-Type'], 'application/x-www-form-urlencoded');

  const binary = parseCurl(`curl --data-binary '{"a":1}' https://api.acme.test/x`);
  assert.equal(binary.headers['Content-Type'], 'application/x-www-form-urlencoded');

  const explicit = parseCurl(`curl -H 'content-type: application/json' -d '{"a":1}' https://api.acme.test/x`);
  assert.equal(explicit.headers['content-type'], 'application/json');
  assert.equal(explicit.headers['Content-Type'], undefined);

  const get = parseCurl(`curl -G -d 'a=1' https://api.acme.test/x`);
  assert.equal(get.headers['Content-Type'], undefined);
});

test('parseCurl skips values of unhandled curl options instead of treating them as the URL', () => {
  const maxTime = parseCurl('curl --max-time 10 https://api.example.test/x');
  assert.equal(maxTime.url, 'https://api.example.test/x');
  assert.equal(maxTime.method, 'GET');

  const inline = parseCurl('curl --max-time=10 --connect-timeout 5 https://api.example.test/y');
  assert.equal(inline.url, 'https://api.example.test/y');

  const options = parseCurl(
    'curl -s -m 5 -o /tmp/out.txt --retry 2 -x http://proxy.test:8080 --resolve api.example.test:443:127.0.0.1 --cacert /tmp/ca.pem -T /tmp/upload https://api.example.test/z',
  );
  assert.equal(options.url, 'https://api.example.test/z');

  const shortAttached = parseCurl('curl -m10 https://api.example.test/a');
  assert.equal(shortAttached.url, 'https://api.example.test/a');
});

test('parseCurl supports bash ANSI-C quoting and decodes escapes', () => {
  const newline = parseCurl(String.raw`curl -d $'{"a":1}\n' https://api.acme.test/x`);
  assert.equal(newline.body, '{"a":1}\n');
  assert.equal(newline.headers['Content-Type'], 'application/x-www-form-urlencoded');

  const escapes = parseCurl(String.raw`curl -d $'a\tb\nc\'d\\e\x41\u00e9' https://api.acme.test/x`);
  assert.equal(escapes.body, "a\tb\nc'd\\eA\u00e9");
});

test('parseCurl handles --data-urlencode forms and @file data', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-curl-data-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const payloadFile = path.join(dir, 'payload.txt');
  fs.writeFileSync(payloadFile, 'file body\n');
  const missingFile = path.join(dir, 'missing.txt');

  const named = parseCurl(`curl --data-urlencode 'name=hello world&x=1' https://api.acme.test/x`);
  assert.equal(named.body, 'name=hello%20world%26x%3D1');

  const valueOnly = parseCurl(`curl --data-urlencode '=a b' --data-urlencode 'q=a+b!()' --data-urlencode 'plain value' https://api.acme.test/x`);
  assert.equal(valueOnly.body, 'a%20b&q=a%2Bb%21%28%29&plain%20value');

  const atFile = parseCurl(`curl --data-urlencode '@${payloadFile}' https://api.acme.test/x`);
  assert.equal(atFile.body, 'file%20body%0A');

  const nameAtFile = parseCurl(`curl --data-urlencode 'field@${payloadFile}' https://api.acme.test/x`);
  assert.equal(nameAtFile.body, 'field=file%20body%0A');

  const missingUrlencode = parseCurl(`curl --data-urlencode '@${missingFile}' https://api.acme.test/x`);
  assert.equal(missingUrlencode.body, `@${missingFile}`);

  const dataFile = parseCurl(`curl -d '@${payloadFile}' https://api.acme.test/x`);
  assert.equal(dataFile.body, 'file body\n');

  const binaryFile = parseCurl(`curl --data-binary '@${payloadFile}' https://api.acme.test/x`);
  assert.equal(binaryFile.body, 'file body\n');

  const rawAt = parseCurl(`curl --data-raw '@${payloadFile}' https://api.acme.test/x`);
  assert.equal(rawAt.body, `@${payloadFile}`);

  const missingData = parseCurl(`curl -d '@${missingFile}' https://api.acme.test/x`);
  assert.equal(missingData.body, `@${missingFile}`);
});

test('parseCurl parses clustered short options and attached values', () => {
  const get = parseCurl('curl -sL https://api.acme.test/x');
  assert.equal(get.method, 'GET');
  assert.equal(get.url, 'https://api.acme.test/x');

  const combined = parseCurl(
    `curl -skS -L -XPOST -H'Content-Type: application/json' -d'{"a":1}' https://api.acme.test/items`,
  );
  assert.equal(combined.method, 'POST');
  assert.equal(combined.url, 'https://api.acme.test/items');
  assert.equal(combined.headers['Content-Type'], 'application/json');
  assert.equal(combined.body, '{"a":1}');

  const clusteredValue = parseCurl('curl -sLo /tmp/out.txt https://api.acme.test/file');
  assert.equal(clusteredValue.url, 'https://api.acme.test/file');

  const attachedHeader = parseCurl(`curl -H'X-Test: yes' https://api.acme.test/h`);
  assert.equal(attachedHeader.headers['X-Test'], 'yes');

  const splitValue = parseCurl('curl -sS -m 5 https://api.acme.test/slow');
  assert.equal(splitValue.url, 'https://api.acme.test/slow');
  assert.equal(splitValue.method, 'GET');
});

test('parseCurl applies -I, --oauth2-bearer, --json, -T, and -F semantics', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-curl-options-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const uploadFile = path.join(dir, 'upload.txt');
  fs.writeFileSync(uploadFile, 'upload body\n');

  const shortHead = parseCurl('curl -sI https://api.acme.test/x');
  assert.equal(shortHead.method, 'HEAD');
  assert.equal(shortHead.body, null);

  const longHead = parseCurl('curl --head https://api.acme.test/x');
  assert.equal(longHead.method, 'HEAD');

  const overrideHead = parseCurl('curl -X PATCH -I https://api.acme.test/x');
  assert.equal(overrideHead.method, 'PATCH');

  const bearer = parseCurl('curl --oauth2-bearer tok123 https://api.acme.test/x');
  assert.equal(bearer.headers.Authorization, 'Bearer tok123');

  const json = parseCurl(`curl --json '{"a":1}' https://api.acme.test/x`);
  assert.equal(json.method, 'POST');
  assert.equal(json.body, '{"a":1}');
  assert.equal(json.headers['Content-Type'], 'application/json');
  assert.equal(json.headers.Accept, 'application/json');

  const upload = parseCurl(`curl -T ${uploadFile} https://api.acme.test/upload`);
  assert.equal(upload.method, 'PUT');
  assert.equal(upload.body, 'upload body\n');

  const uploadAttached = parseCurl('curl -Tliteral-missing-file https://api.acme.test/upload');
  assert.equal(uploadAttached.method, 'PUT');
  assert.equal(uploadAttached.body, 'literal-missing-file');

  const uploadLong = parseCurl('curl --upload-file literal-missing-file https://api.acme.test/upload');
  assert.equal(uploadLong.method, 'PUT');
  assert.equal(uploadLong.body, 'literal-missing-file');

  const form = parseCurl(`curl -F 'name=alice' -F 'role=admin' https://api.acme.test/form`);
  assert.equal(form.method, 'POST');
  assert.equal(form.body, 'name=alice&role=admin');
  assert.equal(form.headers['Content-Type'], 'application/x-www-form-urlencoded');

  const formString = parseCurl(`curl --form-string 'note=hello world' https://api.acme.test/form`);
  assert.equal(formString.method, 'POST');
  assert.equal(formString.body, 'note=hello world');
});

test('parseCurl throws on missing URL or non-http scheme', () => {
  assert.throws(() => parseCurl(''), /empty/);
  assert.throws(() => parseCurl('curl -X GET -H "Accept: */*"'), /missing a URL/);
  assert.throws(() => parseCurl('curl ftp://example.test/file'), /unsupported URL scheme/);
  assert.throws(() => parseCurl("curl -H 'X: 1'"), /missing a URL/);
});

test('parseHar decodes base64 bodies and tolerates missing fields', () => {
  const har = {
    log: {
      entries: [
        {
          startedDateTime: '2026-01-01T00:00:00.000Z',
          request: {
            method: 'POST',
            url: 'https://api.acme.test/items',
            headers: [
              { name: 'Content-Type', value: 'application/json' },
              { name: 'X-Test', value: 'a' },
              { name: 'x-test', value: 'b' },
            ],
            postData: { text: '{"a":1}' },
          },
          response: {
            status: 201,
            headers: [
              { name: 'Content-Type', value: 'application/json' },
              { name: 'X-Resp', value: 'ok' },
            ],
            content: {
              text: Buffer.from('{"ok":true}').toString('base64'),
              encoding: 'base64',
            },
          },
        },
        { request: { method: 'GET' } },
        {
          request: { method: 'GET', url: 'https://api.acme.test/plain' },
          response: { status: 200, content: { text: 'hello' } },
        },
      ],
    },
  };

  const parsed = parseHar(JSON.stringify(har));
  assert.equal(parsed.length, 2);

  const [first, second] = parsed;
  assert.equal(first.method, 'POST');
  assert.equal(first.url, 'https://api.acme.test/items');
  assert.equal(first.headers['Content-Type'], 'application/json');
  assert.equal(first.headers['X-Test'], 'a, b');
  assert.equal(first.body, '{"a":1}');
  assert.equal(first.status, 201);
  assert.equal(first.responseHeaders['content-type'], 'application/json');
  assert.equal(first.responseHeaders['x-resp'], 'ok');
  assert.equal(first.responseBody, '{"ok":true}');
  assert.equal(first.startedAt, '2026-01-01T00:00:00.000Z');

  assert.equal(second.method, 'GET');
  assert.equal(second.body, null);
  assert.deepEqual(second.headers, {});
  assert.equal(second.responseBody, 'hello');

  const tolerant = parseHar({ log: { entries: [{ request: { url: 'https://api.acme.test/x' } }] } });
  assert.equal(tolerant.length, 1);
  assert.equal(tolerant[0].method, 'GET');
  assert.equal(tolerant[0].status, null);
  assert.equal(tolerant[0].responseBody, null);
  assert.equal(tolerant[0].startedAt, null);

  assert.deepEqual(parseHar({}), []);
  assert.throws(() => parseHar('{not json'), /invalid HAR JSON/);
});

test('parseHar drops HTTP/2 pseudo-headers from request and response headers', () => {
  const parsed = parseHar({
    log: {
      entries: [
        {
          request: {
            method: 'GET',
            url: 'https://api.acme.test/x',
            headers: [
              { name: ':method', value: 'GET' },
              { name: ':path', value: '/x' },
              { name: ':authority', value: 'api.acme.test' },
              { name: ':scheme', value: 'https' },
              { name: 'X-Test', value: '1' },
            ],
          },
          response: {
            status: 200,
            headers: [
              { name: ':status', value: '200' },
              { name: 'X-Resp', value: 'ok' },
            ],
            content: { text: 'ok' },
          },
        },
      ],
    },
  });

  assert.equal(parsed.length, 1);
  assert.deepEqual(parsed[0].headers, { 'X-Test': '1' });
  assert.deepEqual(parsed[0].responseHeaders, { 'x-resp': 'ok' });
});

test('loadRequests reads .json, .har, and .curl files', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-replay-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const singleJson = path.join(dir, 'one.json');
  fs.writeFileSync(
    singleJson,
    JSON.stringify({ method: 'post', url: 'https://api.acme.test/x', headers: { 'Content-Type': 'application/json' }, body: '{"a":1}' }),
  );
  const [single] = loadRequests(singleJson);
  assert.equal(single.method, 'POST');
  assert.equal(single.url, 'https://api.acme.test/x');
  assert.equal(single.headers['Content-Type'], 'application/json');
  assert.equal(single.body, '{"a":1}');

  const arrayJson = path.join(dir, 'many.json');
  fs.writeFileSync(
    arrayJson,
    JSON.stringify({ requests: [{ url: 'https://api.acme.test/a' }, { method: 'POST', url: 'https://api.acme.test/b', body: 'x' }] }),
  );
  const many = loadRequests(arrayJson);
  assert.equal(many.length, 2);
  assert.equal(many[0].method, 'GET');
  assert.equal(many[0].body, null);
  assert.equal(many[1].method, 'POST');
  assert.equal(many[1].body, 'x');

  const harFile = path.join(dir, 'traffic.har');
  fs.writeFileSync(
    harFile,
    JSON.stringify({
      log: {
        entries: [
          {
            request: { method: 'GET', url: 'https://api.acme.test/har', headers: [] },
            response: { status: 200, headers: [], content: { text: 'ok' } },
          },
        ],
      },
    }),
  );
  const harRequests = loadRequests(harFile);
  assert.equal(harRequests.length, 1);
  assert.equal(harRequests[0].url, 'https://api.acme.test/har');

  const curlFile = path.join(dir, 'commands.curl');
  fs.writeFileSync(
    curlFile,
    `# first request
curl -X GET https://api.acme.test/one

# second request
curl -X POST \\
  -H 'Content-Type: application/json' \\
  -d 'a=1' \\
  https://api.acme.test/two
`,
  );
  const curlRequests = loadRequests(curlFile);
  assert.equal(curlRequests.length, 2);
  assert.equal(curlRequests[0].method, 'GET');
  assert.equal(curlRequests[0].url, 'https://api.acme.test/one');
  assert.equal(curlRequests[1].method, 'POST');
  assert.equal(curlRequests[1].body, 'a=1');
  assert.equal(curlRequests[1].url, 'https://api.acme.test/two');

  const txtFile = path.join(dir, 'commands.txt');
  fs.writeFileSync(txtFile, 'curl https://api.acme.test/one\ncurl https://api.acme.test/two\n');
  assert.equal(loadRequests(txtFile).length, 2);

  const badExt = path.join(dir, 'requests.xml');
  fs.writeFileSync(badExt, '<xml/>');
  assert.throws(() => loadRequests(badExt), /unsupported request file type/);

  const badHar = path.join(dir, 'bad.har');
  fs.writeFileSync(badHar, '{}');
  assert.throws(() => loadRequests(badHar), /missing log\.entries/);
});

test('replayRequest forwards method, headers, and body and captures the response', async (t) => {
  const { server, base } = await startServer(echoHandler);
  t.after(() => stopServer(server));

  const res = await replayRequest(
    {
      method: 'POST',
      url: `${base}/echo?x=1`,
      headers: { 'Content-Type': 'application/json', 'X-Test': 'yes' },
      body: '{"a":1}',
    },
    { program: { in: ['127.0.0.1'], out: [] } },
  );

  assert.equal(res.ok, true);
  assert.equal(res.response.status, 200);
  assert.equal(res.response.statusText, 'OK');
  assert.equal(res.response.headers['content-type'], 'application/json');
  assert.equal(res.response.headers['x-echo'], 'true');
  assert.equal(res.response.truncated, false);
  assert.equal(typeof res.response.bodyBytes, 'number');
  assert.equal(typeof res.durationMs, 'number');
  assert.equal(res.request.method, 'POST');
  assert.equal(res.request.url, `${base}/echo?x=1`);
  assert.equal(res.request.headers['X-Test'], 'yes');
  assert.equal(res.request.body, '{"a":1}');
  assert.deepEqual(res.redirectedFrom, []);
  assert.equal(res.finalUrl, `${base}/echo?x=1`);
  assert.match(formatEvidence(res), /\{"a":1\}/);

  const echoed = JSON.parse(res.response.body);
  assert.equal(echoed.method, 'POST');
  assert.equal(echoed.url, '/echo?x=1');
  assert.equal(echoed.headers['x-test'], 'yes');
  assert.equal(echoed.headers['content-type'], 'application/json');
  assert.equal(echoed.body, '{"a":1}');
});

test('replayRequest follows same-origin redirects and rewrites POST to GET', async (t) => {
  const { server, base } = await startServer(echoHandler);
  t.after(() => stopServer(server));

  const res = await replayRequest(
    {
      method: 'POST',
      url: `${base}/redirect`,
      headers: { 'Content-Type': 'text/plain', 'X-Keep': '1' },
      body: 'hello',
    },
    { program: { in: ['127.0.0.1'], out: [] } },
  );

  assert.deepEqual(res.redirectedFrom, [`${base}/redirect`]);
  assert.equal(res.finalUrl, `${base}/echo?from=redirect`);
  assert.equal(res.request.method, 'POST');
  assert.equal(res.request.body, 'hello');
  assert.equal(res.response.status, 200);

  const echoed = JSON.parse(res.response.body);
  assert.equal(echoed.method, 'GET');
  assert.equal(echoed.body, '');
  assert.equal(echoed.headers['x-keep'], '1');
  assert.equal(echoed.headers['content-type'], undefined);
});

test('replayRequest resolves relative redirect locations', async (t) => {
  const { server, base } = await startServer(echoHandler);
  t.after(() => stopServer(server));

  const res = await replayRequest(
    { method: 'GET', url: `${base}/relative`, headers: {}, body: null },
    { program: { in: ['127.0.0.1'], out: [] } },
  );

  assert.deepEqual(res.redirectedFrom, [`${base}/relative`]);
  assert.equal(res.finalUrl, `${base}/final`);
  assert.equal(res.response.status, 200);
  assert.equal(res.response.headers['x-final'], 'yes');
  assert.equal(res.response.body, 'final');
});

test('replayRequest blocks redirects that leave the program scope', async (t) => {
  const { server, base } = await startServer(echoHandler);
  t.after(() => stopServer(server));

  await assert.rejects(
    replayRequest(
      { method: 'GET', url: `${base}/cross`, headers: {}, body: null },
      { program: { in: ['127.0.0.1'], out: [] } },
    ),
    (err) => {
      assert.ok(err instanceof ScopeError);
      assert.match(err.message, /localhost/);
      assert.equal(err.reason, 'not_in_scope');
      assert.equal(err.location, `http://localhost:${new URL(base).port}/echo`);
      return true;
    },
  );
});

test('replayRequest checks the initial URL against the program scope before fetching', async (t) => {
  const { server, base } = await startServer(echoHandler);
  t.after(() => stopServer(server));

  let called = false;
  const fetchImpl = async () => {
    called = true;
    return new Response('unexpected');
  };

  await assert.rejects(
    replayRequest(
      { method: 'GET', url: `${base}/echo`, headers: {}, body: null },
      { program: { in: ['example.test'], out: [] }, fetchImpl },
    ),
    (err) => err instanceof ScopeError && /127\.0\.0\.1/.test(err.message),
  );
  assert.equal(called, false);
});

test('replayRequest enforces maxRedirects', async (t) => {
  const { server, base } = await startServer(echoHandler);
  t.after(() => stopServer(server));

  await assert.rejects(
    replayRequest(
      { method: 'GET', url: `${base}/loop`, headers: {}, body: null },
      { program: { in: ['127.0.0.1'], out: [] }, maxRedirects: 2 },
    ),
    /too many redirects/,
  );
});

test('replayRequest truncates large response bodies', async (t) => {
  const { server, base } = await startServer(echoHandler);
  t.after(() => stopServer(server));

  const res = await replayRequest({ method: 'GET', url: `${base}/big`, headers: {}, body: null }, { maxBodyBytes: 15 });
  assert.equal(res.response.truncated, true);
  assert.equal(res.response.bodyBytes, 100);
  assert.equal(res.response.body, '012345678901234');
});

test('replayRequest truncates response bodies on UTF-8 character boundaries', async (t) => {
  const { server, base } = await startServer(echoHandler);
  t.after(() => stopServer(server));

  const mid = await replayRequest(
    { method: 'GET', url: `${base}/multibyte`, headers: {}, body: null },
    { maxBodyBytes: 3 },
  );
  assert.equal(mid.response.truncated, true);
  assert.equal(mid.response.bodyBytes, 6);
  assert.equal(mid.response.body, 'é');
  assert.ok(!mid.response.body.includes('\uFFFD'));

  const tooSmall = await replayRequest(
    { method: 'GET', url: `${base}/multibyte`, headers: {}, body: null },
    { maxBodyBytes: 1 },
  );
  assert.equal(tooSmall.response.truncated, true);
  assert.equal(tooSmall.response.body, '');
});

test('replayRequest returns non-2xx responses without throwing', async (t) => {
  const { server, base } = await startServer(echoHandler);
  t.after(() => stopServer(server));

  const res = await replayRequest({ method: 'GET', url: `${base}/missing`, headers: {}, body: null });
  assert.equal(res.ok, false);
  assert.equal(res.response.status, 404);
  assert.equal(res.response.body, 'nope');
});

test('replayRequest times out and wraps network errors', async (t) => {
  const { server, base } = await startServer(echoHandler);
  t.after(() => stopServer(server));

  await assert.rejects(
    replayRequest({ method: 'GET', url: `${base}/slow`, headers: {}, body: null }, { timeoutMs: 40 }),
    (err) => {
      assert.equal(err.code, 'REPLAY_NETWORK_ERROR');
      assert.match(err.message, /timed out|timeout|abort/i);
      return true;
    },
  );

  await assert.rejects(
    replayRequest(
      { method: 'GET', url: 'https://api.acme.test/x', headers: {}, body: null },
      {
        fetchImpl: async () => {
          throw new Error('boom');
        },
      },
    ),
    (err) => {
      assert.equal(err.code, 'REPLAY_NETWORK_ERROR');
      assert.match(err.message, /boom/);
      assert.match(err.message, /network error/i);
      return true;
    },
  );
});

test('replayRequest can leave redirects unfollowed and uses manual redirect mode', async () => {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, options });
    return new Response('moved', { status: 302, headers: { Location: 'https://other.test/x' } });
  };

  const res = await replayRequest(
    { method: 'GET', url: 'https://api.acme.test/x', headers: {}, body: null },
    { program: { in: ['api.acme.test'], out: [] }, followRedirects: false, fetchImpl },
  );

  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://api.acme.test/x');
  assert.equal(calls[0].options.redirect, 'manual');
  assert.equal(res.response.status, 302);
  assert.equal(res.response.body, 'moved');
  assert.equal(res.ok, false);
  assert.equal(res.finalUrl, 'https://api.acme.test/x');
  assert.deepEqual(res.redirectedFrom, []);
});

test('replayRequest validates request shape', async () => {
  await assert.rejects(replayRequest(null), /expected an object/);
  await assert.rejects(replayRequest({ method: 'GET' }), /url is required/);
  await assert.rejects(replayRequest({ url: 'https://api.acme.test/x' }), /method is required/);
  await assert.rejects(replayRequest({ method: 'GET', url: 'not a url' }), /invalid request URL/);
  await assert.rejects(replayRequest({ method: 'GET', url: 'ftp://api.acme.test/x' }), /unsupported URL scheme/);
});

test('formatEvidence renders request/response markdown and saveEvidence writes it', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-evidence-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const result = {
    request: {
      method: 'POST',
      url: 'https://api.acme.test/items',
      headers: { 'Content-Type': 'application/json' },
      body: '{"a":1}',
    },
    response: {
      status: 201,
      statusText: 'Created',
      headers: { 'content-type': 'application/json' },
      body: '{"id":7}',
      bodyBytes: 8,
      truncated: false,
    },
    redirectedFrom: ['https://api.acme.test/start'],
    durationMs: 42,
    finalUrl: 'https://api.acme.test/items',
    ok: true,
  };

  const md = formatEvidence(result);
  assert.match(md, /POST https:\/\/api\.acme\.test\/items HTTP\/1\.1/);
  assert.match(md, /Content-Type: application\/json/);
  assert.match(md, /\{"a":1\}/);
  assert.match(md, /HTTP\/1\.1 201 Created/);
  assert.match(md, /content-type: application\/json/);
  assert.match(md, /\{"id":7\}/);
  assert.match(md, /Duration: 42 ms/);
  assert.match(md, /Final URL: https:\/\/api\.acme\.test\/items/);
  assert.match(md, /Redirected from: https:\/\/api\.acme\.test\/start/);
  assert.doesNotMatch(md, /truncated/i);

  const truncated = formatEvidence({
    ...result,
    response: { ...result.response, body: 'abc', bodyBytes: 999, truncated: true },
  });
  assert.match(truncated, /truncated/i);

  const out = path.join(dir, 'nested', 'evidence.md');
  const saved = saveEvidence(out, result);
  assert.equal(saved, out);
  assert.equal(fs.readFileSync(out, 'utf8'), md);
});

test('formatEvidence redacts credential headers without mutating the raw result', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-evidence-redact-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const result = {
    request: {
      method: 'GET',
      url: 'https://api.acme.test/items',
      headers: {
        Authorization: 'Bearer secret-token',
        Cookie: 'sid=abc123',
        'X-Api-Key': 'key456',
        'X-Keep': 'yes',
      },
      body: null,
    },
    response: {
      status: 200,
      statusText: 'OK',
      headers: {
        'set-cookie': 'session=xyz789; HttpOnly',
        authorization: 'Basic dXNlcjpwYXNz',
        'content-type': 'text/plain',
      },
      body: 'ok',
      bodyBytes: 2,
      truncated: false,
    },
    redirectedFrom: [],
    durationMs: 5,
    finalUrl: 'https://api.acme.test/items',
    ok: true,
  };

  const md = formatEvidence(result);
  assert.match(md, /Authorization: Bearer \[REDACTED\]/);
  assert.match(md, /Cookie: \[REDACTED\]/);
  assert.match(md, /X-Api-Key: \[REDACTED\]/);
  assert.match(md, /X-Keep: yes/);
  assert.match(md, /set-cookie: \[REDACTED\]/i);
  assert.match(md, /authorization: Basic \[REDACTED\]/i);
  assert.match(md, /content-type: text\/plain/);
  assert.doesNotMatch(md, /secret-token|sid=abc123|key456|session=xyz789|dXNlcjpwYXNz/);

  assert.equal(result.request.headers.Authorization, 'Bearer secret-token');
  assert.equal(result.request.headers.Cookie, 'sid=abc123');
  assert.equal(result.response.headers['set-cookie'], 'session=xyz789; HttpOnly');

  const out = path.join(dir, 'evidence.md');
  saveEvidence(out, result);
  const saved = fs.readFileSync(out, 'utf8');
  assert.match(saved, /Authorization: Bearer \[REDACTED\]/);
  assert.doesNotMatch(saved, /secret-token/);
});

test('replayRequest strips origin-bound credentials when a redirect changes origin', async () => {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, headers: options.headers });
    if (calls.length === 1) {
      return new Response('moved', { status: 302, headers: { Location: 'https://other.test/echo' } });
    }
    return new Response('ok', { status: 200, headers: { 'Content-Type': 'text/plain' } });
  };

  const res = await replayRequest(
    {
      method: 'GET',
      url: 'https://api.acme.test/start',
      headers: {
        Authorization: 'Bearer secret',
        Cookie: 'sid=1',
        'Proxy-Authorization': 'Basic abc',
        'X-Keep': 'yes',
      },
      body: null,
    },
    { fetchImpl },
  );

  assert.equal(calls.length, 2);
  assert.equal(calls[0].headers.Authorization, 'Bearer secret');
  assert.equal(calls[0].headers.Cookie, 'sid=1');
  assert.equal(calls[1].url, 'https://other.test/echo');
  assert.equal(calls[1].headers.Authorization, undefined);
  assert.equal(calls[1].headers.Cookie, undefined);
  assert.equal(calls[1].headers['Proxy-Authorization'], undefined);
  assert.equal(calls[1].headers['X-Keep'], 'yes');
  assert.equal(res.ok, true);
  assert.equal(res.finalUrl, 'https://other.test/echo');
});

test('replayRequest allows cross-origin HTTPS to HTTP redirects after stripping origin-bound credentials', async () => {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, headers: options.headers });
    if (calls.length === 1) {
      return new Response('moved', { status: 302, headers: { Location: 'http://other.test/echo' } });
    }
    return new Response('ok', { status: 200, headers: { 'Content-Type': 'text/plain' } });
  };

  const res = await replayRequest(
    {
      method: 'GET',
      url: 'https://api.acme.test/start',
      headers: {
        Authorization: 'Bearer secret',
        Cookie: 'sid=1',
        'Proxy-Authorization': 'Basic abc',
        'X-Keep': 'yes',
      },
      body: null,
    },
    { fetchImpl },
  );

  assert.equal(calls.length, 2);
  assert.equal(calls[0].headers.Authorization, 'Bearer secret');
  assert.equal(calls[1].url, 'http://other.test/echo');
  assert.equal(calls[1].headers.Authorization, undefined);
  assert.equal(calls[1].headers.Cookie, undefined);
  assert.equal(calls[1].headers['Proxy-Authorization'], undefined);
  assert.equal(calls[1].headers['X-Keep'], 'yes');
  assert.equal(res.ok, true);
  assert.equal(res.finalUrl, 'http://other.test/echo');
});

test('replayRequest requires HTTPS for credentialed requests on non-loopback hosts', async () => {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, headers: options.headers });
    return new Response('ok', { status: 200 });
  };

  await assert.rejects(
    replayRequest(
      { method: 'GET', url: 'http://api.acme.test/x', headers: { Authorization: 'Bearer secret' }, body: null },
      { fetchImpl },
    ),
    (err) => {
      assert.equal(err.code, 'REPLAY_INSECURE_CREDENTIALS');
      assert.match(err.message, /HTTPS|credentials/i);
      return true;
    },
  );
  assert.equal(calls.length, 0);

  const allowed = await replayRequest(
    { method: 'GET', url: 'http://api.acme.test/x', headers: { Authorization: 'Bearer secret' }, body: null },
    { fetchImpl, allowInsecureCredentials: true },
  );
  assert.equal(allowed.ok, true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].headers.Authorization, 'Bearer secret');

  const loopback = await replayRequest(
    { method: 'GET', url: 'http://127.0.0.1:8080/x', headers: { Cookie: 'sid=1' }, body: null },
    { fetchImpl },
  );
  assert.equal(loopback.ok, true);

  const localhost = await replayRequest(
    { method: 'GET', url: 'http://localhost:8080/x', headers: { Authorization: 'Bearer secret' }, body: null },
    { fetchImpl },
  );
  assert.equal(localhost.ok, true);

  const anonymous = await replayRequest(
    { method: 'GET', url: 'http://api.acme.test/x', headers: {}, body: null },
    { fetchImpl },
  );
  assert.equal(anonymous.ok, true);
});

test('replayRequest strips credentials on HTTPS to HTTP redirect instead of rejecting', async () => {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, headers: options.headers });
    if (url === 'https://api.acme.test/start') {
      return new Response(null, { status: 302, headers: { Location: 'http://api.acme.test/next' } });
    }
    return new Response('ok', { status: 200 });
  };

  const res = await replayRequest(
    { method: 'GET', url: 'https://api.acme.test/start', headers: { Authorization: 'Bearer secret' }, body: null },
    { fetchImpl },
  );
  assert.equal(res.ok, true);
  assert.equal(calls.length, 2);
  assert.equal(calls[1].headers.Authorization, undefined);
});

test('replayRequest rejects HTTPS to HTTP redirects that retain a request body unless allowed', async () => {
  const makeFetch = (calls) => async (url, options) => {
    calls.push({ url, headers: options.headers, body: options.body });
    if (url === 'https://api.acme.test/start') {
      return new Response(null, { status: 307, headers: { Location: 'http://other.test/next' } });
    }
    return new Response('ok', { status: 200 });
  };

  const rejectingCalls = [];
  await assert.rejects(
    replayRequest(
      {
        method: 'POST',
        url: 'https://api.acme.test/start',
        headers: { Authorization: 'Bearer secret', 'Content-Type': 'text/plain' },
        body: 'refresh_token=secret',
      },
      { fetchImpl: makeFetch(rejectingCalls) },
    ),
    (err) => {
      assert.equal(err.code, 'REPLAY_INSECURE_CREDENTIALS');
      assert.match(err.message, /HTTPS|plaintext|credentials/i);
      return true;
    },
  );
  assert.equal(rejectingCalls.length, 1);

  const allowedCalls = [];
  const res = await replayRequest(
    {
      method: 'POST',
      url: 'https://api.acme.test/start',
      headers: { Authorization: 'Bearer secret', 'Content-Type': 'text/plain' },
      body: 'refresh_token=secret',
    },
    { fetchImpl: makeFetch(allowedCalls), allowInsecureCredentials: true },
  );
  assert.equal(res.ok, true);
  assert.equal(allowedCalls.length, 2);
  assert.equal(allowedCalls[1].url, 'http://other.test/next');
  assert.equal(allowedCalls[1].headers.Authorization, undefined);
  assert.equal(allowedCalls[1].body, 'refresh_token=secret');
});

test('replayRequest allows body-preserving redirect for GET/HEAD that send no body', async () => {
  for (const method of ['GET', 'HEAD']) {
    const calls = [];
    const fetchImpl = async (url, options) => {
      calls.push({ url, options });
      if (url === 'https://api.acme.test/start') {
        return new Response(null, { status: 307, headers: { Location: 'http://other.test/next' } });
      }
      return new Response('ok', { status: 200 });
    };
    const res = await replayRequest(
      { method, url: 'https://api.acme.test/start', headers: { Authorization: 'Bearer secret' }, body: 'ignored' },
      { fetchImpl },
    );
    assert.equal(res.ok, true);
    assert.equal(calls.length, 2);
    assert.equal(calls[1].options.body, undefined);
    assert.equal(calls[1].options.headers.Authorization, undefined);
  }
});

test('replayRequest treats API key headers as credentials for plaintext checks', async () => {
  const fetchImpl = async () => new Response('ok', { status: 200 });
  await assert.rejects(
    replayRequest(
      { method: 'GET', url: 'http://api.acme.test/x', headers: { 'X-API-Key': 'key123' }, body: null },
      { fetchImpl },
    ),
    (err) => {
      assert.equal(err.code, 'REPLAY_INSECURE_CREDENTIALS');
      return true;
    },
  );
});

test('replayRequest rejects plaintext redirect that retains a custom API key header', async () => {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, options });
    if (url === 'https://api.acme.test/start') {
      return new Response(null, { status: 302, headers: { Location: 'http://other.test/next' } });
    }
    return new Response('ok', { status: 200 });
  };
  await assert.rejects(
    replayRequest(
      {
        method: 'GET',
        url: 'https://api.acme.test/start',
        headers: { Authorization: 'Bearer secret', 'X-API-Key': 'key123' },
        body: null,
      },
      { fetchImpl },
    ),
    (err) => {
      assert.equal(err.code, 'REPLAY_INSECURE_CREDENTIALS');
      assert.match(err.message, /plaintext|HTTPS|credentials/i);
      return true;
    },
  );
  assert.equal(calls.length, 1);
});
