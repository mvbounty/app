import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  HACKERONE_GRAPHQL_URL,
  buildHackerOneSearchQuery,
  checkOnline,
  checkWithMergeVet,
  draftToText,
  findDuplicates,
  loadCorpus,
  normalizeEntry,
  similarity,
  tokens,
} from '../src/dedupe.js';

const SSRF_ENTRY = {
  id: 'h1-ssrf-webhook',
  title: 'SSRF via webhook URL allows fetching internal metadata',
  program: 'acme',
  asset: 'api.acme.test',
  summary: 'Attacker-controlled webhook URL is fetched server-side, exposing cloud metadata.',
  text: [
    '# SSRF via webhook URL allows fetching internal metadata',
    'The webhook URL parameter is fetched by the server without an allowlist.',
    'An attacker can point the webhook to internal addresses such as',
    'http://169.254.169.254/latest/meta-data/ and read internal services and cloud credentials.',
  ].join('\n'),
};

const SQLI_ENTRY = {
  id: 'h1-sqli-login',
  title: 'SQL injection in login endpoint bypasses authentication',
  text: 'The username parameter in /login is concatenated into a SQL query. A single quote and OR 1=1 bypasses authentication and dumps the users table.',
};

const XSS_ENTRY = {
  id: 'h1-xss-profile',
  title: 'Stored XSS in profile bio executes script for admins',
  text: 'The profile bio field renders raw HTML. A payload such as <img src=x onerror=alert(1)> executes when an administrator views the profile.',
};

const DRAFT = {
  title: 'SSRF via webhook URL allows fetching internal metadata',
  program: 'acme',
  asset: 'api.acme.test',
  summary: 'Attacker-controlled webhook URL is fetched server-side, exposing cloud metadata.',
  impact: 'Read internal services and cloud credentials.',
  root_cause: 'No allowlist or private IP validation on the webhook URL.',
  steps: ['Create a webhook pointing to http://169.254.169.254/latest/meta-data/', 'Receive the metadata response'],
  evidence: 'HTTP 200 returned cloud metadata',
  cwe: 'CWE-918',
};

test('tokens lowercases, drops stopwords and one-character tokens', () => {
  assert.deepEqual(tokens('The SSRF, fetch of a URL 1 to the server'), ['ssrf', 'fetch', 'url', 'server']);
  assert.deepEqual(tokens('x y a b'), []);
  assert.deepEqual(tokens(''), []);
  assert.deepEqual(tokens(null), []);
  assert.deepEqual(tokens('redirect_uri=HTTP://Example.COM'), ['redirect', 'uri', 'http', 'example', 'com']);
});

test('similarity combines jaccard and containment in 0..1', () => {
  assert.equal(similarity('webhook url internal metadata', 'webhook url internal metadata'), 1);
  assert.equal(similarity('webhook url', 'css margin padding'), 0);
  assert.equal(similarity('', 'anything'), 0);
  assert.equal(similarity('webhook url', ''), 0);

  // 2 shared tokens of 4 total: jaccard 0.5, containment 1 -> 0.75
  const score = similarity('webhook url internal metadata', 'webhook url');
  assert.ok(Math.abs(score - 0.75) < 1e-9);

  const a = 'ssrf webhook internal metadata fetch';
  const b = 'ssrf webhook metadata via server';
  assert.ok(Math.abs(similarity(a, b) - similarity(b, a)) < 1e-9);
  const near = similarity(a, 'ssrf webhook internal metadata fetch server');
  const far = similarity(a, 'css margin padding font');
  assert.ok(near > far);
  assert.ok(near > 0 && near <= 1);
});

test('draftToText passes strings through and duplicates title in object drafts', () => {
  assert.equal(draftToText('plain text'), 'plain text');
  assert.equal(draftToText(null), '');
  const text = draftToText(DRAFT);
  assert.equal(text.split('SSRF via webhook URL allows fetching internal metadata').length - 1, 2);
  for (const needle of ['acme', 'api.acme.test', 'cloud credentials', 'CWE-918', '169.254.169.254', 'HTTP 200 returned cloud metadata']) {
    assert.ok(text.includes(needle), `missing ${needle}`);
  }
  const sparse = draftToText({ title: 'Only title', summary: '', impact: null, steps: [] });
  assert.equal(sparse, 'Only title\nOnly title');
});

test('normalizeEntry fills defaults and optional fields', () => {
  assert.deepEqual(normalizeEntry({ text: 'body only' }, { id: 'fallback' }), {
    id: 'fallback',
    title: 'body only',
    text: 'body only',
  });
  const entry = normalizeEntry({ id: 'r1', title: 'T', program: 'p', asset: 'a', summary: 's', text: 'x', source: 'src' });
  assert.deepEqual(entry, { id: 'r1', title: 'T', text: 'x', program: 'p', asset: 'a', summary: 's', source: 'src' });
});

test('loadCorpus reads json, wrapped json, jsonl and markdown recursively and skips junk', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'mvbounty-dedupe-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, 'sub'));
  writeFileSync(join(dir, 'a.json'), JSON.stringify([
    { id: 'a1', title: 'Alpha one', text: 'first report body', program: 'acme' },
    { title: 'Alpha two', text: 'second report body' },
  ]));
  writeFileSync(join(dir, 'b.json'), JSON.stringify({ reports: [{ title: 'Beta wrapped', text: 'wrapped report', asset: 'web.test' }] }));
  writeFileSync(join(dir, 'c.jsonl'), [
    JSON.stringify({ id: 'l1', title: 'Line one', text: 'jsonl body one' }),
    '',
    '{not json',
    JSON.stringify({ title: 'Line two', text: 'jsonl body two' }),
  ].join('\n'));
  writeFileSync(join(dir, 'notes.md'), '# Markdown heading\n\nSome markdown body text.\n');
  writeFileSync(join(dir, 'plain.md'), 'First plain line\nSecond line\n');
  writeFileSync(join(dir, 'broken.json'), '{oops');
  writeFileSync(join(dir, 'ignored.txt'), 'ignored extension');
  writeFileSync(join(dir, 'sub', 'z.json'), JSON.stringify([{ id: 'z1', title: 'Nested', text: 'nested body' }]));

  const corpus = loadCorpus(dir);
  assert.deepEqual(corpus.map((entry) => entry.id), [
    'a1',
    'a.json#2',
    'b.json#1',
    'l1',
    'c.jsonl:4',
    'notes.md',
    'plain.md',
    'z1',
  ]);

  const alpha2 = corpus[1];
  assert.equal(alpha2.title, 'Alpha two');
  assert.equal(alpha2.program, undefined);

  const beta = corpus[2];
  assert.equal(beta.title, 'Beta wrapped');
  assert.equal(beta.asset, 'web.test');

  const md = corpus[5];
  assert.equal(md.title, 'Markdown heading');
  assert.ok(md.text.includes('Some markdown body text.'));
  assert.equal(md.source, 'notes.md');

  const plain = corpus[6];
  assert.equal(plain.title, 'First plain line');

  // single file, nonexistent path and array input
  assert.equal(loadCorpus(join(dir, 'b.json')).length, 1);
  assert.deepEqual(loadCorpus(join(dir, 'missing.json')), []);
  const fromArray = loadCorpus([{ title: 'T', text: 'B' }, { id: 'x', title: 'T2', text: 'B2', asset: 'a' }]);
  assert.equal(fromArray[0].id, 'report-1');
  assert.equal(fromArray[1].id, 'x');
  assert.equal(fromArray[1].asset, 'a');
  assert.deepEqual(loadCorpus(null), []);
});

test('findDuplicates ranks the closest report first and filters by threshold', () => {
  const corpus = [SQLI_ENTRY, XSS_ENTRY, SSRF_ENTRY];
  const results = findDuplicates(DRAFT, corpus);
  assert.ok(results.length >= 1);
  assert.equal(results[0].entry.id, 'h1-ssrf-webhook');
  assert.ok(results[0].score > 0.5);
  assert.ok(results[0].score <= 1);
  for (const item of results) {
    assert.equal(item.score, Math.round((item.score + Number.EPSILON) * 1e4) / 1e4);
    assert.ok(item.score >= 0.3);
  }
  for (let i = 1; i < results.length; i += 1) {
    assert.ok(results[i - 1].score >= results[i].score);
  }

  const strict = findDuplicates(DRAFT, corpus, { threshold: 0.99, top: 5 });
  assert.ok(strict.every((item) => item.score >= 0.99));
  assert.ok(!strict.some((item) => item.entry.id === 'h1-sqli-login'));

  const limited = findDuplicates(DRAFT, corpus, { top: 1, threshold: 0 });
  assert.equal(limited.length, 1);

  // string query uses full-text similarity without title weighting
  const stringResults = findDuplicates(DRAFT.title + ' ' + DRAFT.summary, corpus, { top: 3 });
  assert.equal(stringResults[0].entry.id, 'h1-ssrf-webhook');
});

test('findDuplicates breaks score ties by id ascending and ignores low scores', () => {
  const corpus = [
    { id: 'z-entry', title: 'Password reset token reuse', text: 'Password reset token reuse' },
    { id: 'a-entry', title: 'Password reset token reuse', text: 'Password reset token reuse' },
    { id: 'm-entry', title: 'CSS margin padding', text: 'CSS margin padding and font sizing issue.' },
  ];
  const results = findDuplicates('Password reset token reuse', corpus, { threshold: 0.3 });
  assert.equal(results.length, 2);
  assert.equal(results[0].entry.id, 'a-entry');
  assert.equal(results[1].entry.id, 'z-entry');
  assert.equal(results[0].score, results[1].score);
  assert.equal(results[0].score, 1);
  assert.deepEqual(findDuplicates('password reset', [{ id: 'x', title: 'something else entirely', text: 'unrelated words here' }], { threshold: 0.99 }), []);
  assert.deepEqual(findDuplicates(DRAFT, [], {}), []);
});

test('buildHackerOneSearchQuery builds a serializable GraphQL request body', () => {
  const body = buildHackerOneSearchQuery('ssrf webhook', 3);
  assert.equal(typeof body.query, 'string');
  assert.match(body.query, /search\(/);
  assert.match(body.query, /search\(index: CompleteHacktivityReportIndex, query_string: \$query, first: \$limit\)/);
  assert.match(body.query, /\.\.\. on HacktivityDocument/);
  assert.match(body.query, /\b_id\b/);
  assert.match(body.query, /\bid\b/);
  assert.match(body.query, /\btitle\b/);
  assert.match(body.query, /\burl\b/);
  assert.match(body.query, /\bseverity_rating\b/);
  assert.match(body.query, /\bdisclosed_at\b/);
  assert.match(body.query, /\breport\s*\{/);
  assert.match(body.query, /\bteam\s*\{/);
  assert.match(body.query, /\bhandle\b/);
  assert.match(body.query, /\bname\b/);
  assert.deepEqual(body.variables, { query: 'ssrf webhook', limit: 3 });
  const parsed = JSON.parse(JSON.stringify(body));
  assert.equal(parsed.variables.query, 'ssrf webhook');
  assert.deepEqual(buildHackerOneSearchQuery('x', 0).variables, { query: 'x', limit: 5 });
  assert.deepEqual(buildHackerOneSearchQuery('x', 'bad').variables, { query: 'x', limit: 5 });
});

test('checkOnline parses edges defensively and sends a POST GraphQL request', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return {
      ok: true,
      status: 200,
      json: async () => ({
        data: {
          search: {
            edges: [
              { node: { id: '10', title: 'SSRF in webhook', url: 'https://hackerone.com/reports/10', severity_rating: 'high', disclosed_at: '2024-01-01T00:00:00Z' } },
              { node: { _id: '11', title: 'XSS in profile', url_path: '/reports/11', severity: 'low' } },
              { node: null },
            ],
          },
        },
      }),
    };
  };
  const result = await checkOnline({ query: 'ssrf webhook', fetchImpl, limit: 5 });
  assert.equal(result.ok, true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, HACKERONE_GRAPHQL_URL);
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(calls[0].init.headers['Content-Type'], 'application/json');
  const sent = JSON.parse(calls[0].init.body);
  assert.equal(sent.variables.query, 'ssrf webhook');
  assert.equal(sent.variables.limit, 5);
  assert.deepEqual(result.matches, [
    { id: '10', title: 'SSRF in webhook', url: 'https://hackerone.com/reports/10', severity: 'high', disclosed_at: '2024-01-01T00:00:00Z' },
    { id: '11', title: 'XSS in profile', url: 'https://hackerone.com/reports/11', severity: 'low' },
  ]);
});

test('checkOnline parses HacktivityDocument nodes with nested report and team', async () => {
  const fetchImpl = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      data: {
        search: {
          edges: [
            {
              node: {
                id: '200',
                _id: '300',
                severity_rating: 'high',
                disclosed_at: '2024-02-02T00:00:00Z',
                report: { title: 'SSRF in image proxy', url: 'https://hackerone.com/reports/200' },
                team: { handle: 'acme', name: 'Acme Corp' },
              },
            },
            { node: { _id: '201', report: { title: 'No report id' } } },
          ],
        },
      },
    }),
  });
  const result = await checkOnline({ query: 'ssrf', fetchImpl, limit: 5 });
  assert.equal(result.ok, true);
  assert.deepEqual(result.matches, [
    {
      id: '200',
      title: 'SSRF in image proxy',
      url: 'https://hackerone.com/reports/200',
      severity: 'high',
      disclosed_at: '2024-02-02T00:00:00Z',
      team_handle: 'acme',
      team_name: 'Acme Corp',
    },
    { id: '201', title: 'No report id' },
  ]);
});

test('checkOnline accepts data.search.nodes and respects limit', async () => {
  const fetchImpl = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      data: {
        search: {
          nodes: [
            { id: '1', title: 'One' },
            { id: '2', title: 'Two' },
            { id: '3', title: 'Three' },
          ],
        },
      },
    }),
  });
  const result = await checkOnline({ query: 'ssrf', fetchImpl, limit: 2 });
  assert.equal(result.ok, true);
  assert.deepEqual(result.matches.map((m) => m.id), ['1', '2']);
  assert.deepEqual(Object.keys(result.matches[0]), ['id', 'title']);
});

test('checkOnline fails open on HTTP errors, network errors, bad JSON and odd shapes', async () => {
  const httpError = await checkOnline({
    query: 'ssrf',
    fetchImpl: async () => ({ ok: false, status: 503, text: async () => 'unavailable' }),
  });
  assert.equal(httpError.ok, false);
  assert.match(httpError.error, /503/);
  assert.deepEqual(httpError.matches, []);

  const networkError = await checkOnline({
    query: 'ssrf',
    fetchImpl: async () => {
      throw new Error('socket hang up');
    },
  });
  assert.equal(networkError.ok, false);
  assert.match(networkError.error, /socket hang up/);
  assert.deepEqual(networkError.matches, []);

  const badJson = await checkOnline({
    query: 'ssrf',
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => { throw new SyntaxError('bad json'); } }),
  });
  assert.equal(badJson.ok, false);
  assert.match(badJson.error, /bad json/);
  assert.deepEqual(badJson.matches, []);

  const oddShape = await checkOnline({
    query: 'ssrf',
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({ data: { search: null } }) }),
  });
  assert.equal(oddShape.ok, false);
  assert.equal(oddShape.error, 'unexpected response shape');
  assert.deepEqual(oddShape.matches, []);

  const graphqlError = await checkOnline({
    query: 'ssrf',
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({ errors: [{ message: 'rate limited' }] }) }),
  });
  assert.equal(graphqlError.ok, false);
  assert.equal(graphqlError.error, 'rate limited');
  assert.deepEqual(graphqlError.matches, []);

  const graphqlErrorWithNullSearch = await checkOnline({
    query: 'ssrf',
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ data: { search: null }, errors: [{ message: 'Field search is missing required arguments' }] }),
    }),
  });
  assert.equal(graphqlErrorWithNullSearch.ok, false);
  assert.match(graphqlErrorWithNullSearch.error, /missing required arguments/);
  assert.deepEqual(graphqlErrorWithNullSearch.matches, []);

  const nullResponse = await checkOnline({ query: 'ssrf', fetchImpl: async () => null });
  assert.equal(nullResponse.ok, false);
  assert.deepEqual(nullResponse.matches, []);
});

test('checkOnline times out without throwing', async () => {
  const fetchImpl = (url, { signal }) => new Promise((resolve, reject) => {
    signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
  });
  const result = await checkOnline({ query: 'ssrf', fetchImpl, timeoutMs: 10 });
  assert.equal(result.ok, false);
  assert.match(result.error, /timed out/);
  assert.deepEqual(result.matches, []);
});

test('checkWithMergeVet delegates to client.dedupeAdvisory', async () => {
  const calls = [];
  const client = {
    async dedupeAdvisory(payload) {
      calls.push(payload);
      return { duplicates: [{ id: 'x' }] };
    },
  };
  const payload = { title: 'SSRF via webhook', text: '...' };
  const result = await checkWithMergeVet(client, payload);
  assert.deepEqual(result, { duplicates: [{ id: 'x' }] });
  assert.equal(calls.length, 1);
  assert.equal(calls[0], payload);
  await assert.rejects(checkWithMergeVet({}, payload), /dedupeAdvisory/);
  await assert.rejects(checkWithMergeVet(null, payload), /dedupeAdvisory/);
});
