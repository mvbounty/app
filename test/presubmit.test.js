import test from 'node:test';
import assert from 'node:assert/strict';
import {
  checkDuplicateRisk,
  checkHackerOneEligibility,
  checkReportCleanliness,
  checkReportScope,
  formatPresubmitGate,
  runPresubmitGate,
} from '../src/presubmit.js';

const CLEAN_DRAFT = {
  slug: 'idor-demo',
  title: 'IDOR in invoice API',
  program: 'acme',
  asset: 'api.acme.test',
  severity: 'High',
  summary: 'Invoices can be read by changing the numeric invoice id.',
  steps: ['1. Log in as user A', '2. GET /api/invoices/42 with A session'],
  evidence: 'HTTP 200 returns user B invoice with email and billing address.',
  impact: 'Cross-tenant disclosure of billing details and customer PII.',
  remediation: 'Scope invoice lookup to the session tenant.',
  root_cause: 'Missing tenant check on invoice lookup.',
  references: 'https://example.test/id-docs',
  pattern_ids: [],
};

const SCOPE_PROGRAM = {
  slug: 'acme',
  platform: 'HackerOne',
  scope: {
    in: ['*.acme.test', 'acme.test'],
    out: ['admin.acme.test', 'blog.acme.test'],
  },
};

function jsonResponse(status, payload) {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => (typeof payload === 'string' ? payload : JSON.stringify(payload)),
  };
}

function openEligibilityPayload(overrides = {}) {
  return {
    data: {
      id: '54885',
      type: 'program',
      attributes: {
        handle: 'arc-bbp',
        state: 'public_mode',
        submission_state: 'open',
        submission_eligibility: {
          identity_verification_needed: false,
          subject_to_signal_requirement: true,
          remaining_trial_reports: 2,
        },
        submission_requirements: {
          signal_requirement: 3,
          asset_required: true,
          weakness_required: false,
        },
        ...overrides,
      },
    },
  };
}

function exhaustedEligibilityPayload() {
  return openEligibilityPayload({
    submission_eligibility: {
      identity_verification_needed: false,
      subject_to_signal_requirement: true,
      remaining_trial_reports: 0,
      trial_reports_exhausted_reason: 'platform_budget',
    },
  });
}

test('clean HackerOne draft passes cleanliness', () => {
  const res = checkReportCleanliness(CLEAN_DRAFT, { platform: 'hackerone', credentials: { teamHandle: 'acme' } });
  assert.equal(res.name, 'cleanliness');
  assert.equal(res.status, 'pass', JSON.stringify(res.issues));
  assert.deepEqual(res.issues.filter((i) => i.level === 'fail'), []);
});

test('cleanliness flags template artifacts, placeholders and missing impact', () => {
  const dirty = {
    ...CLEAN_DRAFT,
    body: [
      '# IDOR in invoice API',
      '',
      'Status: draft',
      'Bank patterns: BUG-001',
      '',
      '## Summary',
      'Short {{summary}}',
      '## Steps to Reproduce',
      '1. step',
      '## Impact',
      'A',
      '## Impact',
      'B',
    ].join('\n'),
    impact: '',
  };
  const res = checkReportCleanliness(dirty, { platform: 'hackerone' });
  assert.equal(res.status, 'fail');
  const codes = new Set(res.issues.map((i) => i.code));
  for (const code of [
    'artifact-status-draft',
    'artifact-bank-patterns',
    'placeholder',
    'impact-missing',
    'impact-empty',
    'impact-duplicate-source',
  ]) {
    assert.ok(codes.has(code), `missing ${code} in ${[...codes].join(',')}`);
  }
});

test('cleanliness rejects H1 titles over 150 chars and reports suggestions as warnings', () => {
  const res = checkReportCleanliness(
    {
      ...CLEAN_DRAFT,
      title: 'A'.repeat(151),
      severity: 'severe',
      asset: '',
      steps: [],
      summary: '',
    },
    { platform: 'hackerone' },
  );
  assert.equal(res.status, 'fail');
  assert.ok(res.issues.some((i) => i.code === 'title-too-long' && i.level === 'fail'));
  assert.ok(res.issues.some((i) => i.code === 'severity-invalid'));
  assert.ok(res.issues.some((i) => i.code === 'asset-missing'));
});

test('cleanliness validates the raw H1 title length and whitespace before trimming', () => {
  const res = checkReportCleanliness(
    { ...CLEAN_DRAFT, title: `${'A'.repeat(150)} ` },
    { platform: 'hackerone' },
  );
  assert.equal(res.status, 'fail');
  assert.ok(res.issues.some((i) => i.code === 'title-too-long' && i.level === 'fail'));
  assert.ok(res.issues.some((i) => i.code === 'title-whitespace' && i.level === 'warn'));
});

test('cleanliness handles malformed input without throwing', () => {
  const res = checkReportCleanliness(null, { platform: 'hackerone' });
  assert.equal(res.name, 'cleanliness');
  assert.equal(res.status, 'fail');
  assert.ok(res.issues.some((i) => i.code === 'title-missing'));
  assert.doesNotThrow(() => checkReportCleanliness('not-an-object'));
});

test('cleanliness checks non-H1 body for artifacts and Impact section', () => {
  const res = checkReportCleanliness(
    {
      ...CLEAN_DRAFT,
      body: '## Summary\n\nA report body long enough to pass the minimum length check with Bank patterns: x\n\nSome more detail about the invoice API IDOR for the reviewer to read.\n',
    },
    { platform: 'bugcrowd' },
  );
  assert.equal(res.status, 'fail');
  assert.ok(res.issues.some((i) => i.code === 'artifact-bank-patterns'));
  assert.ok(res.issues.some((i) => i.code === 'section-impact' || i.level === 'warn'));
});

test('scope passes for in-scope wildcard and fails out-of-scope / excluded hosts', () => {
  const pass = checkReportScope({ asset: 'api.acme.test' }, { program: SCOPE_PROGRAM, platform: 'hackerone' });
  assert.equal(pass.status, 'pass', JSON.stringify(pass.issues));

  const wildcard = checkReportScope({ asset: 'https://deep.api.acme.test/v1' }, { program: SCOPE_PROGRAM });
  assert.equal(wildcard.status, 'pass');

  const excluded = checkReportScope({ asset: 'admin.acme.test' }, { program: SCOPE_PROGRAM });
  assert.equal(excluded.status, 'fail');
  assert.ok(excluded.issues.some((i) => i.code === 'out-of-scope'));

  const outside = checkReportScope({ asset: 'evil.test' }, { program: SCOPE_PROGRAM });
  assert.equal(outside.status, 'fail');
});

test('scope skips without program and warns on missing asset', () => {
  assert.equal(checkReportScope({ asset: 'api.acme.test' }, {}).status, 'skip');
  const missing = checkReportScope({ asset: '' }, { program: SCOPE_PROGRAM });
  assert.equal(missing.status, 'warn');
  assert.ok(missing.issues.some((i) => i.code === 'asset-missing'));
});

test('scope checks multiple comma-separated assets and platform mismatch', () => {
  const res = checkReportScope(
    { asset: 'api.acme.test, admin.acme.test' },
    { program: SCOPE_PROGRAM, platform: 'bugcrowd' },
  );
  assert.equal(res.status, 'fail');
  assert.ok(res.issues.some((i) => i.code === 'platform-mismatch'));
  assert.ok(res.issues.some((i) => i.code === 'out-of-scope' && i.message.includes('admin.acme.test')));
});

test('scope splits comma-separated assets inside multi-line asset fields', () => {
  const res = checkReportScope(
    { asset: 'api.acme.test, admin.acme.test\napi.acme.test' },
    { program: SCOPE_PROGRAM },
  );
  assert.equal(res.status, 'fail');
  assert.ok(res.issues.some((i) => i.code === 'out-of-scope' && i.message.includes('admin.acme.test')));
});

test('cleanliness ignores Impact headings inside fenced code evidence', () => {
  const body = [
    '# Webhook SSRF',
    '',
    '## Summary',
    'The webhook preview fetches arbitrary URLs and leaks the response body.',
    '',
    '## Steps to Reproduce',
    '1. Create a webhook pointing to an internal URL',
    '2. Observe the preview response',
    '',
    '## Evidence',
    '```markdown',
    '## Impact',
    'quoted output from the target',
    '```',
    '',
    '## Impact',
    'Internal network access.',
  ].join('\n');
  const res = checkReportCleanliness({ ...CLEAN_DRAFT, body }, { platform: 'webhook' });
  assert.equal(res.status, 'pass', JSON.stringify(res.issues));
  assert.ok(!res.issues.some((i) => i.code === 'impact-duplicate-source' || i.code === 'impact-duplicate'));
});

test('scope tolerates path-scoped GitHub and annotated local program entries', () => {
  const malachite = {
    platform: 'HackerOne',
    scope: {
      in: ['https://github.com/circlefin/malachite (structured_scope_id 997011, SOURCE_CODE, partial scope: code/crates minus starknet and test folders)'],
      out: ['code/crates/starknet', 'code/crates/test', 'everything outside code/crates (out of scope)'],
    },
  };
  const pass = checkReportScope(
    { asset: 'https://github.com/circlefin/malachite (structured_scope_id 997011; code/crates)' },
    { program: malachite, platform: 'hackerone' },
  );
  assert.equal(pass.status, 'pass', JSON.stringify(pass.issues));

  const omarchy = { scope: { in: ['https://github.com/omacom/omarchy'], out: [] } };
  assert.equal(checkReportScope({ asset: 'https://github.com/omacom/omarchy' }, { program: omarchy }).status, 'pass');
  assert.equal(checkReportScope({ asset: 'https://github.com/other/omarchy' }, { program: omarchy }).status, 'fail');

  const pathOut = { scope: { in: ['github.com/org/repo'], out: ['src/admin'] } };
  const out = checkReportScope(
    { asset: 'https://github.com/org/repo/blob/main/src/admin/secret.js' },
    { program: pathOut },
  );
  assert.equal(out.status, 'fail');
  const sibling = checkReportScope(
    { asset: 'https://github.com/org/repo/blob/main/src/administrator/readme.md' },
    { program: pathOut },
  );
  assert.equal(sibling.status, 'pass', JSON.stringify(sibling.issues));

  // Path hinted in the asset annotation still triggers an out-of-scope match.
  const annotationOut = checkReportScope(
    { asset: 'https://github.com/circlefin/malachite (structured_scope_id 997011; code/crates/starknet)' },
    { program: malachite, platform: 'hackerone' },
  );
  assert.equal(annotationOut.status, 'fail');
});

test('cleanliness allows literal SSTI proof strings while rejecting template fields', () => {
  const literal = checkReportCleanliness(
    {
      ...CLEAN_DRAFT,
      evidence: 'Request payload `{{7*7}}` returned 49 in the response body.',
    },
    { platform: 'hackerone' },
  );
  assert.equal(literal.status, 'pass', JSON.stringify(literal.issues));

  const unresolved = checkReportCleanliness(
    { ...CLEAN_DRAFT, evidence: 'Response contained {{impact}} value.' },
    { platform: 'hackerone' },
  );
  assert.equal(unresolved.status, 'fail');
  assert.ok(unresolved.issues.some((i) => i.code === 'placeholder'));
});

test('duplicate risk is skipped when no corpus and online is off', async () => {
  const res = await checkDuplicateRisk(CLEAN_DRAFT, {});
  assert.equal(res.status, 'skip');
});

test('duplicate risk fails on high local similarity and passes on unrelated corpus', async () => {
  const dup = await checkDuplicateRisk(CLEAN_DRAFT, {
    corpus: [{ id: 'old-1', title: CLEAN_DRAFT.title, text: `${CLEAN_DRAFT.summary} ${CLEAN_DRAFT.impact}` }],
  });
  assert.equal(dup.status, 'fail');
  assert.equal(dup.details.local[0].id, 'old-1');

  const clean = await checkDuplicateRisk(CLEAN_DRAFT, {
    corpus: [{ id: 'other', title: 'Cache poisoning on marketing pages', text: 'cdn cache key' }],
    threshold: 0.6,
  });
  assert.equal(clean.status, 'pass');
});

test('duplicate risk warns for intermediate local scores', async () => {
  const res = await checkDuplicateRisk(CLEAN_DRAFT, {
    corpus: [{ id: 'weak', title: 'Invoice API documentation', text: 'invoice api documentation and fields' }],
    threshold: 0.01,
  });
  assert.equal(res.details.local.length, 1);
  assert.ok(res.details.local[0].score < 0.5, `expected intermediate score, got ${res.details.local[0].score}`);
  assert.equal(res.status, 'warn');
  assert.ok(res.issues.length > 0 && res.issues.every((i) => i.level === 'warn'));
});

test('duplicate risk online check uses HackerOne and fails or warns on matches', async () => {
  const exact = await checkDuplicateRisk(CLEAN_DRAFT, {
    online: true,
    provider: 'hackerone',
    fetchImpl: async () =>
      jsonResponse(200, {
        data: {
          search: {
            edges: [{ node: { id: '1', title: CLEAN_DRAFT.title, url: 'https://hackerone.com/reports/1' } }],
          },
        },
      }),
  });
  assert.equal(exact.status, 'fail');
  assert.equal(exact.details.online.ok, true);

  const fuzzy = await checkDuplicateRisk(CLEAN_DRAFT, {
    online: true,
    provider: 'hackerone',
    fetchImpl: async () =>
      jsonResponse(200, {
        data: { search: { edges: [{ node: { id: '2', title: 'SSRF in webhook preview', url: 'https://hackerone.com/reports/2' } }] } },
      }),
  });
  assert.equal(fuzzy.status, 'warn');

  const failure = await checkDuplicateRisk(CLEAN_DRAFT, {
    online: true,
    provider: 'hackerone',
    fetchImpl: async () => {
      throw new Error('network down');
    },
  });
  assert.equal(failure.status, 'warn');
  assert.ok(failure.issues.some((i) => i.code === 'online-check-failed'));
});

test('duplicate risk online Keenable search and unknown provider', async () => {
  const keenable = {
    search: async () => ({ results: [{ title: 'Invoice IDOR writeup', url: 'https://blog.example/idor' }] }),
  };
  const res = await checkDuplicateRisk(CLEAN_DRAFT, { online: true, provider: 'keenable', keenable });
  assert.equal(res.status, 'warn');
  assert.equal(res.details.onlineKeenable.ok, true);

  const missing = await checkDuplicateRisk(CLEAN_DRAFT, { online: true, provider: 'keenable' });
  assert.ok(missing.issues.some((i) => i.code === 'keenable-not-configured'));

  const bad = await checkDuplicateRisk(CLEAN_DRAFT, { online: true, provider: 'bogus' });
  assert.equal(bad.status, 'fail');
  assert.ok(bad.issues.some((i) => i.code === 'unknown-provider'));
});

test('H1 eligibility fails on exhausted trial quota and missing structured scope', async () => {
  let captured;
  const res = await checkHackerOneEligibility({
    username: 'sieralabs',
    token: 'secret-token',
    credentials: { teamHandle: 'arc-bbp' },
    fetchImpl: async (url, options) => {
      captured = { url, options };
      return jsonResponse(200, exhaustedEligibilityPayload());
    },
  });
  assert.equal(res.status, 'fail');
  const codes = res.issues.map((i) => i.code);
  assert.ok(codes.includes('trial-reports-exhausted'));
  assert.ok(codes.includes('asset-required'));
  assert.match(res.issues.find((i) => i.code === 'trial-reports-exhausted').message, /platform_budget/);
  assert.match(res.issues.find((i) => i.code === 'trial-reports-exhausted').message, /signal requirement 3/);
  assert.equal(captured.url, 'https://api.hackerone.com/v1/hackers/programs/arc-bbp');
  assert.equal(
    captured.options.headers.Authorization,
    `Basic ${Buffer.from('sieralabs:secret-token').toString('base64')}`,
  );
  assert.ok(!JSON.stringify(res).includes('secret-token'));
});

test('H1 eligibility passes when trial quota remains and structured scope is supplied', async () => {
  const res = await checkHackerOneEligibility({
    username: 'u',
    token: 't',
    credentials: { teamHandle: 'arc-bbp', structuredScopeId: '997011' },
    report: { program: 'arc-bbp' },
    fetchImpl: async () => jsonResponse(200, openEligibilityPayload()),
  });
  assert.equal(res.status, 'pass', JSON.stringify(res.issues));
  assert.equal(res.details.handle, 'arc-bbp');
  assert.ok(res.issues.some((i) => i.code === 'trial-reports-remaining' && i.level === 'info'));
});

test('H1 eligibility flags identity verification, paused state, and required weakness', async () => {
  const identity = await checkHackerOneEligibility({
    username: 'u',
    token: 't',
    teamHandle: 'arc-bbp',
    credentials: { structuredScopeId: '1' },
    fetchImpl: async () =>
      jsonResponse(
        200,
        openEligibilityPayload({
          submission_eligibility: {
            identity_verification_needed: true,
            subject_to_signal_requirement: false,
            remaining_trial_reports: 0,
          },
        }),
      ),
  });
  assert.ok(identity.issues.some((i) => i.code === 'identity-verification-needed'));
  // subject_to_signal_requirement false means 0 trial reports is not blocking.
  assert.ok(!identity.issues.some((i) => i.code === 'trial-reports-exhausted'));

  const paused = await checkHackerOneEligibility({
    username: 'u',
    token: 't',
    teamHandle: 'arc-bbp',
    credentials: { structuredScopeId: '1' },
    fetchImpl: async () => jsonResponse(200, openEligibilityPayload({ submission_state: 'paused', state: 'paused' })),
  });
  assert.ok(paused.issues.some((i) => i.code === 'submission-not-open'));
  assert.ok(paused.issues.some((i) => i.code === 'program-paused'));

  const weakness = await checkHackerOneEligibility({
    username: 'u',
    token: 't',
    teamHandle: 'arc-bbp',
    credentials: { structuredScopeId: '1' },
    fetchImpl: async () =>
      jsonResponse(
        200,
        openEligibilityPayload({
          submission_requirements: { signal_requirement: 3, asset_required: false, weakness_required: true },
        }),
      ),
  });
  assert.ok(weakness.issues.some((i) => i.code === 'weakness-required'));
});

test('H1 eligibility treats an exhaustion reason as blocking even when trial count is positive', async () => {
  const res = await checkHackerOneEligibility({
    username: 'u',
    token: 't',
    teamHandle: 'arc-bbp',
    credentials: { structuredScopeId: '1' },
    fetchImpl: async () =>
      jsonResponse(
        200,
        openEligibilityPayload({
          submission_eligibility: {
            identity_verification_needed: false,
            subject_to_signal_requirement: true,
            remaining_trial_reports: 2,
            trial_reports_exhausted_reason: 'program_budget',
          },
        }),
      ),
  });
  assert.equal(res.status, 'fail');
  assert.ok(res.issues.some((i) => i.code === 'trial-reports-exhausted'));
});

test('H1 eligibility warns when personal eligibility fields are null', async () => {
  const res = await checkHackerOneEligibility({
    username: 'u',
    token: 't',
    teamHandle: 'arc-bbp',
    credentials: { structuredScopeId: '1' },
    fetchImpl: async () =>
      jsonResponse(
        200,
        openEligibilityPayload({
          submission_eligibility: {
            identity_verification_needed: false,
            subject_to_signal_requirement: null,
            remaining_trial_reports: null,
            trial_reports_exhausted_reason: null,
          },
        }),
      ),
  });
  assert.equal(res.status, 'warn');
  assert.ok(res.issues.some((i) => i.code === 'trial-reports-unknown'));
});

test('H1 eligibility allows paused programs for critical reports when enabled', async () => {
  const pausedPayload = openEligibilityPayload({
    submission_state: 'paused',
    state: 'paused',
    critical_submissions_enabled: true,
  });
  const critical = await checkHackerOneEligibility({
    username: 'u',
    token: 't',
    teamHandle: 'arc-bbp',
    credentials: { structuredScopeId: '1' },
    report: { severity: 'Critical' },
    fetchImpl: async () => jsonResponse(200, pausedPayload),
  });
  assert.equal(critical.status, 'pass', JSON.stringify(critical.issues));

  const nonCritical = await checkHackerOneEligibility({
    username: 'u',
    token: 't',
    teamHandle: 'arc-bbp',
    credentials: { structuredScopeId: '1' },
    report: { severity: 'High' },
    fetchImpl: async () => jsonResponse(200, pausedPayload),
  });
  assert.equal(nonCritical.status, 'fail');

  const disabled = await checkHackerOneEligibility({
    username: 'u',
    token: 't',
    teamHandle: 'arc-bbp',
    credentials: { structuredScopeId: '1' },
    report: { severity: 'Critical' },
    fetchImpl: async () => jsonResponse(200, openEligibilityPayload({ submission_state: 'paused', state: 'paused' })),
  });
  assert.equal(disabled.status, 'fail');
});

test('H1 eligibility skips without credentials and handles HTTP/network/JSON failures', async () => {
  assert.equal((await checkHackerOneEligibility({ report: { program: 'arc-bbp' } })).status, 'skip');

  const unauthorized = await checkHackerOneEligibility({
    username: 'u',
    token: 't',
    teamHandle: 'arc-bbp',
    fetchImpl: async () => jsonResponse(401, { error: 'unauthorized' }),
  });
  assert.equal(unauthorized.status, 'fail');

  const serverError = await checkHackerOneEligibility({
    username: 'u',
    token: 't',
    teamHandle: 'arc-bbp',
    fetchImpl: async () => jsonResponse(500, 'oops'),
  });
  assert.equal(serverError.status, 'warn');

  const invalidJson = await checkHackerOneEligibility({
    username: 'u',
    token: 't',
    teamHandle: 'arc-bbp',
    fetchImpl: async () => jsonResponse(200, 'not-json'),
  });
  assert.equal(invalidJson.status, 'warn');

  const network = await checkHackerOneEligibility({
    username: 'u',
    token: 't',
    teamHandle: 'arc-bbp',
    fetchImpl: async () => {
      throw new Error('ECONNREFUSED');
    },
  });
  assert.equal(network.status, 'warn');
  assert.ok(network.issues.some((i) => i.code === 'eligibility-request-failed'));
});

test('H1 eligibility encodes handles and supports loopback base URLs', async () => {
  let capturedUrl;
  const res = await checkHackerOneEligibility({
    username: 'u',
    token: 't',
    teamHandle: 'arc bbp/x',
    baseUrl: 'http://127.0.0.1:9999/',
    fetchImpl: async (url) => {
      capturedUrl = url;
      return jsonResponse(200, openEligibilityPayload());
    },
  });
  assert.equal(capturedUrl, 'http://127.0.0.1:9999/v1/hackers/programs/arc%20bbp%2Fx');
  assert.ok(res);
  assert.equal((await checkHackerOneEligibility({ username: 'u', token: 't', teamHandle: 'a', baseUrl: 'ftp://x' })).status, 'warn');
});

test('runPresubmitGate passes credentials.baseUrl to the H1 eligibility lookup', async () => {
  let requestedUrl = '';
  const gate = await runPresubmitGate({
    platform: 'hackerone',
    report: CLEAN_DRAFT,
    credentials: {
      username: 'u',
      token: 't',
      teamHandle: 'acme',
      structuredScopeId: '997011',
      baseUrl: 'http://127.0.0.1:9999/',
    },
    program: SCOPE_PROGRAM,
    skip: ['cleanliness', 'scope', 'duplicates'],
    fetchImpl: async (url) => {
      requestedUrl = url;
      return jsonResponse(200, openEligibilityPayload());
    },
  });
  assert.equal(requestedUrl, 'http://127.0.0.1:9999/v1/hackers/programs/acme');
  assert.equal(gate.checks.find((c) => c.name === 'eligibility').status, 'pass');
});

test('runPresubmitGate composes checks, honors skip list and never throws', async () => {
  const gate = await runPresubmitGate({
    platform: 'hackerone',
    report: CLEAN_DRAFT,
    credentials: { username: 'u', token: 't', teamHandle: 'arc-bbp', structuredScopeId: '997011' },
    program: SCOPE_PROGRAM,
    fetchImpl: async () => jsonResponse(200, openEligibilityPayload()),
  });
  assert.equal(gate.ok, true);
  assert.equal(gate.summary.pass, 3);
  assert.equal(gate.summary.skip, 1);
  assert.deepEqual(gate.checks.map((c) => c.name), ['cleanliness', 'scope', 'duplicates', 'eligibility']);

  const skipped = await runPresubmitGate({
    platform: 'hackerone',
    report: CLEAN_DRAFT,
    credentials: { username: 'u', token: 't', teamHandle: 'arc-bbp' },
    program: SCOPE_PROGRAM,
    skip: ['cleanliness', 'eligibility', 'duplicates'],
  });
  assert.equal(skipped.ok, true);
  assert.deepEqual(
    skipped.checks.filter((c) => c.status === 'skip').map((c) => c.name),
    ['cleanliness', 'duplicates', 'eligibility'],
  );

  const bugcrowd = await runPresubmitGate({
    platform: 'bugcrowd',
    report: { ...CLEAN_DRAFT, body: undefined },
    program: SCOPE_PROGRAM,
  });
  assert.equal(bugcrowd.checks.find((c) => c.name === 'eligibility').status, 'skip');

  const safe = await runPresubmitGate({ platform: 'webhook', report: null });
  assert.equal(safe.ok, false);
  assert.equal(safe.summary.fail, 1);
});

test('formatPresubmitGate renders header, checks and issues', async () => {
  const gate = await runPresubmitGate({
    platform: 'hackerone',
    report: { ...CLEAN_DRAFT, impact: '' },
    credentials: { username: 'u', token: 't', teamHandle: 'arc-bbp', structuredScopeId: '997011' },
    program: SCOPE_PROGRAM,
    fetchImpl: async () => jsonResponse(200, exhaustedEligibilityPayload()),
  });
  const text = formatPresubmitGate(gate);
  assert.match(text, /^pre-submit gate \(hackerone\): FAIL/);
  assert.match(text, /\[FAIL\] cleanliness/);
  assert.match(text, /\[FAIL\] eligibility/);
  assert.match(text, /fail: HackerOne trial reports exhausted/);
});
