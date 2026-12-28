import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { addSubmission, loadLedger } from '../src/ledger.js';
import { renderReportFromDraft, validateDraft } from '../src/report.js';
import {
  buildTriageMessages,
  draftFromFinding,
  findingsFromAudit,
  ledgerInputFromDraft,
  mergeTriage,
  parseTriageResponse,
  selectFinding,
  triageFinding,
} from '../src/triage.js';

const VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H';

const FINDING = {
  finding_id: 'F-001',
  rank: 1,
  risk_score: 8.6,
  severity: 'High',
  exposure: 'external',
  file: 'src/api/invoices.js',
  line: 42,
  category: 'access-control',
  title: 'IDOR in invoice lookup',
  evidence: 'GET /api/invoices/42 returns another tenant invoice',
  evidence_ref: 'HTTP 200 OK',
  pattern_hint_ids: ['BUG-001', 'SEC-002'],
  surface_entry: 'GET /api/invoices/:id',
  source: 'mergevet',
  validated: true,
  citation_verified: true,
  cvss_vector: VECTOR,
};

function tempLedger() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-triage-'));
  return { dir, file: path.join(dir, 'ledger.json') };
}

test('findingsFromAudit accepts audit result, nested result, array and single finding', () => {
  const fromResult = findingsFromAudit({ findings: [FINDING] });
  assert.equal(fromResult.length, 1);
  assert.deepEqual(fromResult[0], FINDING);
  assert.notEqual(fromResult[0], FINDING);
  assert.notEqual(fromResult, [FINDING]);

  const nested = findingsFromAudit({ result: { findings: [FINDING] } });
  assert.equal(nested.length, 1);
  assert.deepEqual(nested[0], FINDING);

  const fromArray = findingsFromAudit([FINDING, null, 'nope', { title: 'Second', severity: 'low' }]);
  assert.equal(fromArray.length, 2);
  assert.equal(fromArray[1].title, 'Second');
  assert.notEqual(fromArray[0], FINDING);

  const single = findingsFromAudit(FINDING);
  assert.equal(single.length, 1);
  assert.deepEqual(single[0], FINDING);
  assert.notEqual(single[0], FINDING);
});

test('findingsFromAudit returns an empty array for null, undefined and invalid input', () => {
  assert.deepEqual(findingsFromAudit(null), []);
  assert.deepEqual(findingsFromAudit(undefined), []);
  assert.deepEqual(findingsFromAudit(42), []);
  assert.deepEqual(findingsFromAudit('finding'), []);
  assert.deepEqual(findingsFromAudit({}), []);
  assert.deepEqual(findingsFromAudit({ findings: 'not-an-array' }), []);
  assert.deepEqual(findingsFromAudit({ unrelated: true }), []);
});

test('selectFinding defaults to the first finding and supports index or finding_id selectors', () => {
  const first = { finding_id: 'F-001', title: 'First' };
  const second = { finding_id: 'F-002', title: 'Second' };
  const list = [first, second];

  assert.deepEqual(selectFinding(list), first);
  assert.deepEqual(selectFinding(list, ''), first);
  assert.deepEqual(selectFinding(list, null), first);
  assert.deepEqual(selectFinding(list, 0), first);
  assert.deepEqual(selectFinding(list, 1), second);
  assert.deepEqual(selectFinding(list, '1'), second);
  assert.deepEqual(selectFinding(list, 'F-002'), second);
});

test('selectFinding throws for empty lists, missing ids and out-of-range indexes', () => {
  const list = [{ finding_id: 'F-001', title: 'First' }];
  assert.throws(() => selectFinding([], undefined), /no findings/);
  assert.throws(() => selectFinding(null, '0'), /no findings/);
  assert.throws(() => selectFinding(list, 'F-404'), /finding not found: F-404/);
  assert.throws(() => selectFinding(list, '3'), /index out of range/);
  assert.throws(() => selectFinding(list, 3), /index out of range/);
  assert.throws(() => selectFinding(list, -1), /index out of range/);
  assert.throws(() => selectFinding(list, '-1'), /finding not found: -1/);
});

test('draftFromFinding builds a complete report-compatible draft that passes validateDraft', () => {
  const draft = draftFromFinding(FINDING, { program: 'acme', researcher: 'alice' });
  assert.deepEqual(validateDraft(draft), []);

  assert.equal(draft.slug, 'acme-f-001');
  assert.equal(draft.title, 'IDOR in invoice lookup');
  assert.equal(draft.program, 'acme');
  assert.equal(draft.asset, 'src/api/invoices.js:42');
  assert.equal(draft.severity, 'High');
  assert.equal(draft.cvss, '');
  assert.equal(draft.cvss_vector, VECTOR);
  assert.equal(draft.cwe, 'CWE-639');
  assert.equal(draft.status, 'draft');
  assert.match(draft.date, /^\d{4}-\d{2}-\d{2}$/);
  assert.equal(draft.date, new Date().toISOString().slice(0, 10));
  assert.equal(draft.researcher, 'alice');
  assert.equal(draft.references, '');
  assert.deepEqual(draft.pattern_ids, ['BUG-001', 'SEC-002']);
  assert.notEqual(draft.pattern_ids, FINDING.pattern_hint_ids);

  assert.match(draft.summary, /IDOR in invoice lookup/);
  assert.match(draft.summary, /Category: access-control/);
  assert.match(draft.summary, /Risk score: 8\.6/);
  assert.match(draft.summary, /Location: src\/api\/invoices\.js:42/);
  assert.match(draft.summary, /Evidence: GET \/api\/invoices\/42 returns another tenant invoice/);

  assert.ok(Array.isArray(draft.steps));
  assert.ok(draft.steps.length >= 3);
  assert.ok(draft.steps.every((step) => step.trim() !== ''));
  assert.ok(draft.steps[0].includes('src/api/invoices.js:42'));
  assert.ok(draft.steps[1].includes('GET /api/invoices/42 returns another tenant invoice'));
  assert.match(draft.steps[2], /expected result/i);

  assert.match(draft.evidence, /src\/api\/invoices\.js:42/);
  assert.match(draft.evidence, /Evidence reference: HTTP 200 OK/);
  assert.match(draft.evidence, /```text\nGET \/api\/invoices\/42 returns another tenant invoice\n```/);

  assert.match(draft.root_cause, /access-control/);
  assert.match(draft.root_cause, /src\/api\/invoices\.js:42/);
  assert.match(draft.impact, /resources belonging to other users or tenants/);
  assert.match(draft.remediation, /authorization checks/);
});

test('draftFromFinding honors options and normalizes severity, cvss and evidence fences', () => {
  const draft = draftFromFinding(
    {
      ...FINDING,
      severity: 'informational',
      cvss_vector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      evidence: 'body with ```fences``` inside',
      pattern_hint_ids: ['BUG-001'],
    },
    { program: 'Acme Corp', asset: 'api.acme.test', researcher: 'bob', slug: 'My Custom Slug' },
  );
  assert.equal(draft.slug, 'my-custom-slug');
  assert.equal(draft.asset, 'api.acme.test');
  assert.equal(draft.program, 'Acme Corp');
  assert.equal(draft.researcher, 'bob');
  assert.equal(draft.severity, 'Info');
  assert.equal(draft.cvss_vector, '');
  assert.match(draft.evidence, /````text/);

  const noLine = draftFromFinding({ ...FINDING, line: undefined }, { program: 'acme' });
  assert.equal(noLine.asset, 'src/api/invoices.js');

  const noFile = draftFromFinding({ ...FINDING, file: undefined, line: undefined }, { program: 'acme' });
  assert.equal(noFile.asset, '');

  const derived = draftFromFinding({ title: 'XSS in search' }, { program: 'acme' });
  assert.equal(derived.slug, 'acme-xss-in-search');
});

test('draftFromFinding handles missing fields without throwing and still emits steps', () => {
  const draft = draftFromFinding({});
  assert.equal(draft.slug, 'finding');
  assert.equal(draft.title, 'Untitled finding');
  assert.equal(draft.program, '');
  assert.equal(draft.asset, '');
  assert.equal(draft.severity, '');
  assert.equal(draft.cvss_vector, '');
  assert.equal(draft.cwe, '');
  assert.equal(draft.status, 'draft');
  assert.equal(draft.references, '');
  assert.deepEqual(draft.pattern_ids, []);
  assert.equal(draft.steps.length, 3);
  assert.ok(draft.steps.every((step) => step.trim() !== ''));
  assert.ok(!validateDraft({ ...draft, program: 'acme', asset: 'api.acme.test' }).includes('too few steps: provide at least 2 non-empty steps'));
});

test('draftFromFinding normalizes severity values', () => {
  const cases = [
    ['CRITICAL', 'Critical'],
    ['high', 'High'],
    ['Moderate', 'Medium'],
    ['medium', 'Medium'],
    ['low', 'Low'],
    ['informational', 'Info'],
    ['info', 'Info'],
    ['None', 'Info'],
    ['severe', ''],
    ['constructor', ''],
    ['__proto__', ''],
    ['', ''],
    [undefined, ''],
  ];
  for (const [input, expected] of cases) {
    assert.equal(draftFromFinding({ title: 'T', severity: input }).severity, expected, `severity ${input}`);
  }
});

test('draftFromFinding maps categories to CWEs and validates CVSS vectors', () => {
  const cweCases = {
    xss: 'CWE-79',
    injection: 'CWE-74',
    'access-control': 'CWE-639',
    auth: 'CWE-287',
    authorization: 'CWE-862',
    ssrf: 'CWE-918',
    'path-traversal': 'CWE-22',
    csrf: 'CWE-352',
    'info-leak': 'CWE-200',
    deserialization: 'CWE-502',
    secrets: 'CWE-798',
    redirect: 'CWE-601',
    'header-trust': 'CWE-644',
    tls: 'CWE-295',
    dos: 'CWE-400',
    concurrency: 'CWE-362',
    session: 'CWE-384',
    upload: 'CWE-434',
    crypto: 'CWE-327',
    'api-contract': 'CWE-20',
    'data-integrity': 'CWE-20',
    'error-handling': 'CWE-209',
    'resource-lifecycle': 'CWE-404',
    'supply-chain': 'CWE-1104',
    security: '',
    'totally-unknown': '',
  };
  for (const [category, expected] of Object.entries(cweCases)) {
    assert.equal(draftFromFinding({ title: 'T', category }).cwe, expected, `category ${category}`);
  }
  assert.equal(draftFromFinding({ title: 'T', category: 'XSS' }).cwe, 'CWE-79');
  assert.equal(draftFromFinding({ title: 'T', category: 'Broken Access Control' }).cwe, 'CWE-639');

  assert.equal(
    draftFromFinding({ cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }).cvss_vector,
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  );
  assert.equal(draftFromFinding({ cvss_vector: 'CVSS:3.1/AV:N/AC:L' }).cvss_vector, '');
  assert.equal(draftFromFinding({ cvss_vector: 'CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }).cvss_vector, '');
  assert.equal(draftFromFinding({ cvss_vector: 'not-a-vector' }).cvss_vector, '');
});

test('buildTriageMessages returns system schema prompt and JSON user payload with context', () => {
  const messages = buildTriageMessages(FINDING, {
    program: 'acme',
    asset: 'api.acme.test',
    file_snippet: 'const invoice = db.get(id);',
    pattern: { id: 'BUG-001' },
    ignored: true,
  });
  assert.equal(messages.length, 2);
  assert.equal(messages[0].role, 'system');
  assert.equal(messages[1].role, 'user');
  for (const key of [
    'verdict',
    'confidence',
    'severity',
    'cvss_vector',
    'cwe',
    'duplicate_query',
    'references',
    'false-positive',
    'needs-info',
    'CVSS:3.1/',
  ]) {
    assert.ok(messages[0].content.includes(key), `system prompt missing ${key}`);
  }
  const payload = JSON.parse(messages[1].content);
  assert.deepEqual(payload.finding, FINDING);
  assert.equal(payload.program, 'acme');
  assert.equal(payload.asset, 'api.acme.test');
  assert.equal(payload.file_snippet, 'const invoice = db.get(id);');
  assert.deepEqual(payload.pattern, { id: 'BUG-001' });
  assert.ok(!('ignored' in payload));

  const minimal = buildTriageMessages({ title: 'Only title' }, { program: 'acme' });
  const minimalPayload = JSON.parse(minimal[1].content);
  assert.equal(minimalPayload.program, 'acme');
  assert.equal(minimalPayload.asset, '');
  assert.ok(!('file_snippet' in minimalPayload));
  assert.ok(!('pattern' in minimalPayload));
});

test('parseTriageResponse parses plain JSON and normalizes fields', () => {
  const raw = {
    verdict: 'REAL',
    confidence: '0.86',
    severity: 'high',
    cvss_vector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cwe: 'cwe-79: Reflected XSS',
    title: '  XSS in search  ',
    summary: '  Reflected input  ',
    steps: [' 1. Visit /search?q=x ', '', ' 2. Observe alert ', 3],
    impact: ' Script execution ',
    root_cause: ' Unencoded output ',
    remediation: ' Encode output ',
    duplicate_query: ' reflected xss search ',
    references: [' https://a.test ', '', 'https://b.test'],
  };
  const parsed = parseTriageResponse(JSON.stringify(raw));
  assert.deepEqual(parsed, {
    verdict: 'real',
    confidence: 0.86,
    severity: 'High',
    cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cwe: 'CWE-79',
    title: 'XSS in search',
    summary: 'Reflected input',
    steps: ['1. Visit /search?q=x', '2. Observe alert', '3'],
    impact: 'Script execution',
    root_cause: 'Unencoded output',
    remediation: 'Encode output',
    duplicate_query: 'reflected xss search',
    references: ['https://a.test', 'https://b.test'],
  });
});

test('parseTriageResponse handles fenced JSON, surrounding prose and braces inside strings', () => {
  const response = {
    verdict: 'likely',
    confidence: 0.7,
    severity: 'Medium',
    title: 'XSS in {search} "box"',
    steps: ['1. Go to /search?q={x}', '2. Observe {alert(1)}'],
    references: ['https://example.test/ref'],
  };
  const fenced = parseTriageResponse(`\`\`\`json\n${JSON.stringify(response)}\n\`\`\``);
  assert.equal(fenced.verdict, 'likely');
  assert.equal(fenced.title, 'XSS in {search} "box"');
  assert.deepEqual(fenced.steps, ['1. Go to /search?q={x}', '2. Observe {alert(1)}']);

  const prose = parseTriageResponse(
    `Sure, here is my assessment (note {not json}):\n${JSON.stringify(response)}\nHope this helps {really}.`,
  );
  assert.equal(prose.verdict, 'likely');
  assert.equal(prose.confidence, 0.7);
  assert.equal(prose.severity, 'Medium');
  assert.deepEqual(prose.references, ['https://example.test/ref']);
});

test('parseTriageResponse clamps confidence, normalizes fallbacks and accepts string steps/references', () => {
  const fallback = parseTriageResponse(
    JSON.stringify({
      verdict: 'maybe',
      confidence: 5,
      severity: 'Severe',
      cwe: 'nope',
      cvss_vector: 'nope',
      steps: '1. one\n\n2. two\n',
      references: 'https://a.test\n\nhttps://b.test',
    }),
  );
  assert.equal(fallback.verdict, 'needs-info');
  assert.equal(fallback.confidence, 1);
  assert.equal(fallback.severity, '');
  assert.equal(fallback.cwe, '');
  assert.equal(fallback.cvss_vector, '');
  assert.deepEqual(fallback.steps, ['1. one', '2. two']);
  assert.deepEqual(fallback.references, ['https://a.test', 'https://b.test']);

  const low = parseTriageResponse('{"verdict":"FP","confidence":-2,"cwe":"79"}');
  assert.equal(low.verdict, 'false-positive');
  assert.equal(low.confidence, 0);
  assert.equal(low.cwe, 'CWE-79');
  assert.equal(low.severity, '');
  assert.deepEqual(low.steps, []);
  assert.deepEqual(low.references, []);
  assert.equal(low.duplicate_query, '');
});

test('parseTriageResponse throws on empty or unparseable responses', () => {
  for (const bad of ['', '   ', 'no json here', '{broken', '[1, 2, 3]', '{"a": 1', '{not json}']) {
    assert.throws(
      () => parseTriageResponse(bad),
      /parse JSON object|could not parse|empty or not a string/,
      `expected throw for ${JSON.stringify(bad)}`,
    );
  }
  assert.throws(() => parseTriageResponse(null), /empty or not a string/);
  assert.throws(() => parseTriageResponse(undefined), /empty or not a string/);
});

test('triageFinding calls llm.chat with the built messages and requested options', async () => {
  const calls = [];
  const llm = {
    async chat(messages, options) {
      calls.push({ messages, options });
      return {
        text: JSON.stringify({
          verdict: 'real',
          confidence: 0.9,
          severity: 'High',
          cvss_vector: VECTOR,
          cwe: 'CWE-639',
          title: 'IDOR confirmed',
          summary: 'Tenant check missing',
          steps: ['1. a', '2. b', '3. c'],
          impact: 'Cross-tenant read',
          root_cause: 'Missing check',
          remediation: 'Add check',
          duplicate_query: 'invoice idor',
          references: ['https://a.test'],
        }),
      };
    },
  };

  const triage = await triageFinding(FINDING, {
    llm,
    program: 'acme',
    asset: 'api.acme.test',
    context: { file_snippet: 'db.get(id)', pattern: 'BUG-001' },
    temperature: 0.2,
    maxTokens: 900,
  });
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].options, { temperature: 0.2, maxTokens: 900 });
  assert.equal(calls[0].messages.length, 2);
  assert.equal(calls[0].messages[0].role, 'system');
  const payload = JSON.parse(calls[0].messages[1].content);
  assert.equal(payload.finding.finding_id, 'F-001');
  assert.equal(payload.program, 'acme');
  assert.equal(payload.asset, 'api.acme.test');
  assert.equal(payload.file_snippet, 'db.get(id)');
  assert.equal(payload.pattern, 'BUG-001');
  assert.deepEqual(triage, {
    verdict: 'real',
    confidence: 0.9,
    severity: 'High',
    cvss_vector: VECTOR,
    cwe: 'CWE-639',
    title: 'IDOR confirmed',
    summary: 'Tenant check missing',
    steps: ['1. a', '2. b', '3. c'],
    impact: 'Cross-tenant read',
    root_cause: 'Missing check',
    remediation: 'Add check',
    duplicate_query: 'invoice idor',
    references: ['https://a.test'],
  });

  calls.length = 0;
  await triageFinding(FINDING, { llm });
  assert.deepEqual(calls[0].options, { temperature: 0.1, maxTokens: 1200 });
});

test('triageFinding validates llm, rejects empty responses and propagates chat errors', async () => {
  await assert.rejects(() => triageFinding(FINDING), /requires an llm client/);
  await assert.rejects(() => triageFinding(FINDING, { llm: {} }), /requires an llm client/);
  await assert.rejects(
    () => triageFinding(FINDING, { llm: { chat: async () => ({ text: '   ' }) } }),
    /empty triage response/,
  );
  await assert.rejects(
    () => triageFinding(FINDING, { llm: { chat: async () => ({}) } }),
    /empty triage response/,
  );
  await assert.rejects(
    () =>
      triageFinding(FINDING, {
        llm: {
          chat: async () => {
            throw new Error('boom');
          },
        },
      }),
    /boom/,
  );
});

test('mergeTriage merges non-empty fields without mutating the draft and preserves metadata', () => {
  const draft = draftFromFinding(FINDING, { program: 'acme', researcher: 'alice' });
  draft.references = 'https://old.example';
  const snapshot = structuredClone(draft);

  const triage = {
    verdict: 'likely',
    confidence: 0.75,
    severity: 'Critical',
    cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cwe: 'CWE-639',
    title: 'Updated IDOR title',
    summary: 'Updated summary',
    steps: ['1. One', '2. Two', '3. Three'],
    impact: 'Updated impact',
    root_cause: 'Updated root cause',
    remediation: 'Updated remediation',
    duplicate_query: 'invoice idor',
    references: ['https://a.test', 'https://b.test'],
  };
  const merged = mergeTriage(draft, triage);
  assert.notEqual(merged, draft);
  assert.deepEqual(draft, snapshot);

  assert.equal(merged.title, 'Updated IDOR title');
  assert.equal(merged.summary, 'Updated summary');
  assert.equal(merged.steps[0], '1. One');
  assert.deepEqual(merged.steps, ['1. One', '2. Two', '3. Three']);
  assert.equal(merged.impact, 'Updated impact');
  assert.equal(merged.root_cause, 'Updated root cause');
  assert.equal(merged.remediation, 'Updated remediation');
  assert.equal(merged.severity, 'Critical');
  assert.equal(merged.cvss_vector, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
  assert.equal(merged.cwe, 'CWE-639');
  assert.equal(merged.references, 'https://a.test\nhttps://b.test');

  assert.equal(merged.slug, draft.slug);
  assert.equal(merged.program, 'acme');
  assert.equal(merged.asset, 'src/api/invoices.js:42');
  assert.equal(merged.status, 'draft');
  assert.equal(merged.researcher, 'alice');
  assert.equal(merged.evidence, draft.evidence);
  assert.deepEqual(merged.pattern_ids, ['BUG-001', 'SEC-002']);
  assert.deepEqual(merged.triage, {
    verdict: 'likely',
    confidence: 0.75,
    duplicate_query: 'invoice idor',
  });
  assert.deepEqual(validateDraft(merged), []);

  const markdown = renderReportFromDraft(merged);
  assert.ok(!markdown.includes('{{'));
  assert.ok(markdown.includes('Updated IDOR title'));
});

test('mergeTriage keeps existing draft values when triage fields are empty', () => {
  const draft = draftFromFinding(FINDING, { program: 'acme' });
  draft.references = 'https://old.example';
  const merged = mergeTriage(draft, {
    verdict: 'needs-info',
    confidence: 0.2,
    severity: '',
    cvss_vector: 'bad-vector',
    cwe: '',
    title: '   ',
    summary: '',
    impact: '',
    root_cause: '',
    remediation: '',
    steps: [],
    references: [],
    duplicate_query: '  ',
  });
  assert.equal(merged.title, draft.title);
  assert.equal(merged.summary, draft.summary);
  assert.equal(merged.impact, draft.impact);
  assert.equal(merged.root_cause, draft.root_cause);
  assert.equal(merged.remediation, draft.remediation);
  assert.equal(merged.severity, draft.severity);
  assert.equal(merged.cvss_vector, draft.cvss_vector);
  assert.equal(merged.cwe, draft.cwe);
  assert.deepEqual(merged.steps, draft.steps);
  assert.equal(merged.references, 'https://old.example');
  assert.deepEqual(merged.pattern_ids, draft.pattern_ids);
  assert.deepEqual(merged.triage, {
    verdict: 'needs-info',
    confidence: 0.2,
    duplicate_query: '',
  });
});

test('ledgerInputFromDraft coerces values and appends short triage metadata to notes', () => {
  const draft = draftFromFinding(FINDING, { program: 'acme' });
  const input = ledgerInputFromDraft(draft, { report: 'reports/acme-f-001.md', notes: 'initial note' });
  assert.deepEqual(Object.keys(input).sort(), ['asset', 'notes', 'program', 'report', 'severity', 'status', 'title']);
  assert.equal(input.program, 'acme');
  assert.equal(input.title, 'IDOR in invoice lookup');
  assert.equal(input.asset, 'src/api/invoices.js:42');
  assert.equal(input.severity, 'High');
  assert.equal(input.status, 'draft');
  assert.equal(input.report, 'reports/acme-f-001.md');
  assert.match(input.notes, /^initial note\n/);
  assert.match(input.notes, /cvss_vector: CVSS:3\.1\/AV:N\/AC:L\/PR:L\/UI:N\/S:U\/C:H\/I:H\/A:H/);
  assert.match(input.notes, /cwe: CWE-639/);
  assert.match(input.notes, /pattern_ids: BUG-001, SEC-002/);

  const minimal = ledgerInputFromDraft({ program: 'acme', title: 'T', asset: 'a', severity: 'Low' });
  assert.deepEqual(minimal, {
    program: 'acme',
    title: 'T',
    asset: 'a',
    severity: 'Low',
    status: 'draft',
    report: '',
    notes: '',
  });

  const coerced = ledgerInputFromDraft(
    { program: 123, title: true, asset: null, severity: undefined, pattern_ids: 'BUG-9' },
    { report: 456, notes: 789 },
  );
  assert.equal(coerced.program, '123');
  assert.equal(coerced.title, 'true');
  assert.equal(coerced.asset, '');
  assert.equal(coerced.severity, '');
  assert.equal(coerced.report, '456');
  assert.match(coerced.notes, /^789\npattern_ids: BUG-9$/);

  assert.deepEqual(ledgerInputFromDraft(null), {
    program: '',
    title: '',
    asset: '',
    severity: '',
    status: 'draft',
    report: '',
    notes: '',
  });
});

test('ledgerInputFromDraft works with addSubmission and a temporary ledger file', () => {
  const { dir, file } = tempLedger();
  try {
    const draft = draftFromFinding(FINDING, { program: 'acme', researcher: 'alice' });
    const entry = addSubmission(
      ledgerInputFromDraft(draft, { report: 'reports/acme-f-001.md', notes: 'merged draft' }),
      { file },
    );
    assert.equal(entry.program, 'acme');
    assert.equal(entry.title, 'IDOR in invoice lookup');
    assert.equal(entry.asset, 'src/api/invoices.js:42');
    assert.equal(entry.severity, 'High');
    assert.equal(entry.status, 'draft');
    assert.equal(entry.bounty_usd, 0);
    assert.equal(entry.report, 'reports/acme-f-001.md');
    assert.match(entry.notes, /merged draft/);
    assert.match(entry.notes, /pattern_ids: BUG-001, SEC-002/);

    const ledger = loadLedger(file);
    assert.equal(ledger.version, 1);
    assert.equal(ledger.submissions.length, 1);
    assert.equal(ledger.submissions[0].id, entry.id);
    assert.equal(ledger.submissions[0].status, 'draft');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
