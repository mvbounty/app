import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PLATFORMS,
  mapSeverityToHackerOne,
  hackerOneReportBody,
  buildSubmissionPayload,
  parseCredentialText,
  submitReport,
} from '../src/submit.js';

const report = {
  title: 'IDOR in invoice API',
  program: 'acme',
  asset: 'https://api.acme.test/v1/invoices',
  severity: 'High',
  cvss: '7.5',
  cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
  cwe: 'CWE-639',
  summary: 'Any user can read other users invoices.',
  steps: ['1. Login as user A', '2. Request /v1/invoices/42'],
  impact: 'Full invoice disclosure.',
  evidence: 'Response contained another user invoice.',
  root_cause: 'Missing ownership check on invoice lookup.',
  remediation: 'Check ownership.',
  references: 'https://example.test/advisory',
  body: '# IDOR in invoice API\n\nFull markdown body.',
};

function mockFetch({ status = 200, body = {} } = {}) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return {
      ok: status >= 200 && status < 300,
      status,
      text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
    };
  };
  fetchImpl.calls = calls;
  return fetchImpl;
}

test('PLATFORMS lists supported platforms', () => {
  assert.deepEqual(PLATFORMS, ['hackerone', 'bugcrowd', 'webhook']);
});

test('mapSeverityToHackerOne normalizes to lowercase ratings with medium fallback', () => {
  assert.equal(mapSeverityToHackerOne('critical'), 'critical');
  assert.equal(mapSeverityToHackerOne('HIGH'), 'high');
  assert.equal(mapSeverityToHackerOne(' Medium '), 'medium');
  assert.equal(mapSeverityToHackerOne('moderate'), 'medium');
  assert.equal(mapSeverityToHackerOne('low'), 'low');
  assert.equal(mapSeverityToHackerOne('informational'), 'none');
  assert.equal(mapSeverityToHackerOne('info'), 'none');
  assert.equal(mapSeverityToHackerOne('none'), 'none');
  assert.equal(mapSeverityToHackerOne('unknown-value'), 'medium');
  assert.equal(mapSeverityToHackerOne(''), 'medium');
  assert.equal(mapSeverityToHackerOne(undefined), 'medium');
  assert.equal(mapSeverityToHackerOne(null), 'medium');
});

test('hackerOneReportBody builds H1 attributes with optional weakness_id and impact', () => {
  const withWeakness = hackerOneReportBody(report, {
    teamHandle: 'acme-h1',
    weaknessId: 639,
  });
  assert.equal(withWeakness.team_handle, 'acme-h1');
  assert.equal(withWeakness.title, report.title);
  assert.equal(withWeakness.vulnerability_information, report.body);
  assert.equal(withWeakness.severity_rating, 'high');
  assert.equal(withWeakness.impact, report.impact);
  assert.equal(withWeakness.weakness_id, 639);

  const fromReport = hackerOneReportBody({ ...report, weakness_id: '639' }, {});
  assert.equal(fromReport.weakness_id, 639);
  const fromReportCamel = hackerOneReportBody({ ...report, weaknessId: 79 }, {});
  assert.equal(fromReportCamel.weakness_id, 79);
  const noWeakness = hackerOneReportBody(report, {});
  assert.equal(noWeakness.team_handle, 'acme');
  assert.equal(noWeakness.impact, report.impact);
  assert.ok(!('weakness_id' in noWeakness));

  const noImpact = hackerOneReportBody({ ...report, impact: '', summary: '' }, {});
  assert.equal(noImpact.impact, 'Refer to the vulnerability information.');
  const summaryImpact = hackerOneReportBody({ ...report, impact: '' }, {});
  assert.equal(summaryImpact.impact, report.summary);
});

test('hackerOneReportBody composes fields when body is missing', () => {
  const { body: _ignored, ...withoutBody } = report;
  const built = hackerOneReportBody(withoutBody, { teamHandle: 'acme' });
  assert.match(built.vulnerability_information, /## Summary/);
  assert.match(built.vulnerability_information, /Any user can read/);
  assert.match(built.vulnerability_information, /## Asset/);
  assert.ok(built.vulnerability_information.includes(report.asset));
  assert.match(built.vulnerability_information, /## Steps to Reproduce/);
  assert.ok(!built.vulnerability_information.includes('## Impact'));
  assert.equal(built.impact, report.impact);
  assert.match(built.vulnerability_information, /## Evidence/);
  assert.ok(built.vulnerability_information.includes(report.evidence));
  assert.match(built.vulnerability_information, /## Root Cause/);
  assert.ok(built.vulnerability_information.includes(report.root_cause));
  assert.match(built.vulnerability_information, /## CVSS Vector/);
  assert.ok(built.vulnerability_information.includes(report.cvss_vector));
  assert.match(built.vulnerability_information, /## CWE/);
  assert.ok(built.vulnerability_information.includes(report.cwe));
  assert.match(built.vulnerability_information, /## Remediation/);
  assert.match(built.vulnerability_information, /## References/);
});

test('buildSubmissionPayload hackerone payload has basic auth and data/report envelope', () => {
  const credentials = { username: 'alice', token: 's3cret', teamHandle: 'acme-h1' };
  const payload = buildSubmissionPayload('hackerone', report, credentials);
  assert.equal(payload.url, 'https://api.hackerone.com/v1/hackers/reports');
  assert.equal(payload.method, 'POST');
  assert.equal(payload.headers['Content-Type'], 'application/json');
  assert.equal(payload.headers.Accept, 'application/json');
  assert.equal(
    payload.headers.Authorization,
    `Basic ${Buffer.from('alice:s3cret', 'utf8').toString('base64')}`,
  );
  assert.equal(payload.body.data.type, 'report');
  assert.equal(payload.body.data.attributes.team_handle, 'acme-h1');
  assert.equal(payload.body.data.attributes.title, report.title);
  assert.equal(payload.body.data.attributes.severity_rating, 'high');
  assert.equal(payload.body.data.attributes.vulnerability_information, report.body);
  assert.equal(payload.body.data.attributes.impact, report.impact);
  assert.ok(!('report' in payload.body));
});

test('buildSubmissionPayload hackerone falls back to report.program as team_handle', () => {
  const payload = buildSubmissionPayload('hackerone', report, { username: 'a', token: 'b' });
  assert.equal(payload.body.data.attributes.team_handle, 'acme');
});

test('buildSubmissionPayload bugcrowd uses JSON:API submission resource, program relationship, and omits target when only asset text is present', () => {
  const payload = buildSubmissionPayload('bugcrowd', report, {
    token: 'bc-token',
    programId: 'acme-program',
  });
  assert.equal(payload.url, 'https://api.bugcrowd.com/submissions');
  assert.equal(payload.method, 'POST');
  assert.equal(payload.headers['Content-Type'], 'application/vnd.bugcrowd.v4+json');
  assert.equal(payload.headers.Accept, 'application/vnd.bugcrowd+json');
  assert.equal(payload.headers.Authorization, 'Token bc-token');
  assert.deepEqual(payload.body, {
    data: {
      type: 'submission',
      attributes: {
        title: report.title,
        description: `${report.body}\n\n## Asset\n\n${report.asset}`,
        severity: 2,
        cvss_string: report.cvss_vector,
      },
      relationships: {
        program: {
          data: { type: 'program', id: 'acme-program' },
        },
      },
    },
  });
  assert.ok(!('target' in payload.body.data.relationships));
});

test('buildSubmissionPayload bugcrowd prefers targetId over target and report.target_id, and never uses asset text as target id', () => {
  const withTargetId = buildSubmissionPayload(
    'bugcrowd',
    { ...report, target_id: 'report-target-uuid' },
    { token: 't', programId: 'acme-program', target: 'cred-target-uuid', targetId: 'preferred-target-uuid' },
  );
  assert.equal(withTargetId.body.data.relationships.target.data.id, 'preferred-target-uuid');

  const withCredTarget = buildSubmissionPayload(
    'bugcrowd',
    { ...report, target_id: 'report-target-uuid' },
    { token: 't', programId: 'acme-program', target: 'cred-target-uuid' },
  );
  assert.equal(withCredTarget.body.data.relationships.target.data.id, 'cred-target-uuid');

  const withReportTarget = buildSubmissionPayload(
    'bugcrowd',
    { ...report, target_id: 'report-target-uuid' },
    { token: 't', programId: 'acme-program' },
  );
  assert.equal(withReportTarget.body.data.relationships.target.data.id, 'report-target-uuid');

  const assetOnly = buildSubmissionPayload('bugcrowd', report, { token: 't', programId: 'acme-program' });
  assert.ok(!('target' in assetOnly.body.data.relationships));
  assert.ok(assetOnly.body.data.attributes.description.includes(report.asset));
});

test('buildSubmissionPayload bugcrowd resolves program ID with credentials and report fallbacks', () => {
  const preferred = buildSubmissionPayload('bugcrowd', report, {
    token: 't',
    programId: 'cred-program',
    program_id: 'snake-program',
  });
  assert.equal(preferred.body.data.relationships.program.data.id, 'cred-program');

  const snake = buildSubmissionPayload('bugcrowd', report, {
    token: 't',
    program_id: 'snake-program',
  });
  assert.equal(snake.body.data.relationships.program.data.id, 'snake-program');

  const fromReport = buildSubmissionPayload('bugcrowd', report, { token: 't' });
  assert.equal(fromReport.body.data.relationships.program.data.id, 'acme');

  assert.throws(
    () =>
      buildSubmissionPayload(
        'bugcrowd',
        { ...report, program: '' },
        { token: 't' },
      ),
    /program ID/,
  );
});

test('buildSubmissionPayload bugcrowd supports baseUrl override, target fallback, and composed description', () => {
  const override = buildSubmissionPayload(
    'bugcrowd',
    { ...report, asset: '' },
    {
      token: 't',
      baseUrl: 'http://127.0.0.1:9999/',
      target: 'acme-web',
      programId: 'acme-program',
    },
  );
  assert.equal(override.url, 'http://127.0.0.1:9999/submissions');
  assert.ok(!('target' in override.body.data.attributes));
  assert.deepEqual(override.body.data.relationships.target, { data: { type: 'target', id: 'acme-web' } });
  assert.equal(override.body.data.relationships.program.data.id, 'acme-program');

  const noTarget = buildSubmissionPayload(
    'bugcrowd',
    { ...report, asset: '' },
    { token: 't', programId: 'acme-program' },
  );
  assert.ok(!('target' in noTarget.body.data.attributes));
  assert.ok(!('target' in noTarget.body.data.relationships));

  const { body: _ignored, ...withoutBody } = report;
  const composed = buildSubmissionPayload('bugcrowd', withoutBody, {
    token: 't',
    programId: 'acme-program',
  });
  const description = composed.body.data.attributes.description;
  assert.ok(description.includes(report.asset));
  assert.ok(description.includes(report.evidence));
  assert.ok(description.includes(report.root_cause));
  assert.ok(description.includes(report.cvss_vector));
  assert.ok(description.includes(report.cwe));
});

test('severity is derived from cvss_vector/cvss when report.severity is missing', () => {
  const { severity: _severity, ...withoutSeverity } = report;
  const criticalVector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';

  const h1 = hackerOneReportBody({ ...withoutSeverity, cvss_vector: criticalVector }, { teamHandle: 'acme' });
  assert.equal(h1.severity_rating, 'critical');

  const bc = buildSubmissionPayload(
    'bugcrowd',
    { ...withoutSeverity, cvss_vector: criticalVector },
    { token: 't', programId: 'acme-program' },
  );
  assert.equal(bc.body.data.attributes.severity, 1);

  const h1FromCvss = hackerOneReportBody(
    { ...withoutSeverity, cvss_vector: '', cvss: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N' },
    { teamHandle: 'acme' },
  );
  assert.equal(h1FromCvss.severity_rating, 'medium');

  const h1Numeric = hackerOneReportBody({ ...withoutSeverity, cvss_vector: '', cvss: '7.5' }, { teamHandle: 'acme' });
  assert.equal(h1Numeric.severity_rating, 'high');

  const h1NoCvss = hackerOneReportBody({ ...withoutSeverity, cvss_vector: '', cvss: '' }, { teamHandle: 'acme' });
  assert.equal(h1NoCvss.severity_rating, 'medium');

  const bcNoCvss = buildSubmissionPayload(
    'bugcrowd',
    { ...withoutSeverity, cvss_vector: '', cvss: '' },
    { token: 't', programId: 'acme-program' },
  );
  assert.equal(bcNoCvss.body.data.attributes.severity, 3);

  const bcInvalidVector = buildSubmissionPayload(
    'bugcrowd',
    { ...withoutSeverity, cvss_vector: 'not-a-vector', cvss: 'not-a-score' },
    { token: 't', programId: 'acme-program' },
  );
  assert.equal(bcInvalidVector.body.data.attributes.severity, 3);

  // Explicit severity still wins over the vector.
  const explicit = hackerOneReportBody(
    { ...report, severity: 'Low', cvss_vector: criticalVector },
    { teamHandle: 'acme' },
  );
  assert.equal(explicit.severity_rating, 'low');
});

test('buildSubmissionPayload webhook builds generic body with optional bearer token', () => {
  const payload = buildSubmissionPayload('webhook', report, {
    webhookUrl: 'https://hooks.example.test/abc',
    token: 'wh-token',
  });
  assert.equal(payload.url, 'https://hooks.example.test/abc');
  assert.equal(payload.method, 'POST');
  assert.equal(payload.headers['Content-Type'], 'application/json');
  assert.equal(payload.headers.Authorization, 'Bearer wh-token');
  assert.equal(payload.body.title, report.title);
  assert.equal(payload.body.program, report.program);
  assert.equal(payload.body.asset, report.asset);
  assert.equal(payload.body.severity, report.severity);
  assert.equal(payload.body.cvss, report.cvss);
  assert.equal(payload.body.cwe, report.cwe);
  assert.equal(payload.body.body, report.body);
  assert.ok(!Number.isNaN(Date.parse(payload.body.submitted_at)));

  const noToken = buildSubmissionPayload('webhook', report, { url: 'https://hooks.example.test/def' });
  assert.equal(noToken.url, 'https://hooks.example.test/def');
  assert.ok(!('Authorization' in noToken.headers));

  assert.throws(() => buildSubmissionPayload('webhook', report, {}), /webhookUrl/);
});

test('buildSubmissionPayload webhook uses resolved severity from cvss_vector when report.severity is missing', () => {
  const criticalVector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
  const { severity: _severity, ...withoutSeverity } = report;

  const derived = buildSubmissionPayload(
    'webhook',
    { ...withoutSeverity, severity: '', cvss_vector: criticalVector },
    { webhookUrl: 'https://hooks.example.test/abc' },
  );
  assert.equal(derived.body.severity, 'Critical');

  const omitted = buildSubmissionPayload(
    'webhook',
    { ...withoutSeverity, cvss_vector: criticalVector },
    { webhookUrl: 'https://hooks.example.test/abc' },
  );
  assert.equal(omitted.body.severity, 'Critical');

  const fallback = buildSubmissionPayload(
    'webhook',
    { ...withoutSeverity, severity: '', cvss_vector: '', cvss: '' },
    { webhookUrl: 'https://hooks.example.test/abc' },
  );
  assert.equal(fallback.body.severity, 'Medium');

  const explicit = buildSubmissionPayload(
    'webhook',
    { ...withoutSeverity, severity: 'Low', cvss_vector: criticalVector },
    { webhookUrl: 'https://hooks.example.test/abc' },
  );
  assert.equal(explicit.body.severity, 'Low');
});

test('buildSubmissionPayload rejects unknown platform and lists supported platforms', () => {
  assert.throws(
    () => buildSubmissionPayload('bughost', report, {}),
    /hackerone, bugcrowd, webhook/,
  );
});

test('submitReport dry-run returns request for all platforms without calling fetch', async () => {
  const cases = [
    {
      platform: 'hackerone',
      credentials: { username: 'alice', token: 'tok', teamHandle: 'acme' },
      url: 'https://api.hackerone.com/v1/hackers/reports',
    },
    {
      platform: 'bugcrowd',
      credentials: { token: 'bc-token', programId: 'acme-program' },
      url: 'https://api.bugcrowd.com/submissions',
    },
    {
      platform: 'webhook',
      credentials: { webhookUrl: 'https://hooks.example.test/x' },
      url: 'https://hooks.example.test/x',
    },
  ];

  for (const testCase of cases) {
    let fetchCalled = 0;
    const fetchImpl = async () => {
      fetchCalled += 1;
      throw new Error('fetch must not be called in dry-run');
    };
    const result = await submitReport({
      platform: testCase.platform,
      report,
      credentials: testCase.credentials,
      fetchImpl,
      dryRun: true,
    });
    assert.equal(fetchCalled, 0);
    assert.equal(result.platform, testCase.platform);
    assert.equal(result.dryRun, true);
    assert.equal(result.request.url, testCase.url);
    assert.equal(result.request.method, 'POST');
    assert.equal(result.request.body !== undefined, true);
  }
});

test('submitReport hackerone success calls fetch with request and extracts reportUrl', async () => {
  const fetchImpl = mockFetch({
    status: 201,
    body: { data: { attributes: { url: 'https://hackerone.com/reports/123' } } },
  });
  const credentials = { username: 'alice', token: 's3cret', teamHandle: 'acme' };
  const result = await submitReport({ platform: 'hackerone', report, credentials, fetchImpl });

  assert.equal(fetchImpl.calls.length, 1);
  const call = fetchImpl.calls[0];
  assert.equal(call.url, 'https://api.hackerone.com/v1/hackers/reports');
  assert.equal(call.init.method, 'POST');
  assert.equal(
    call.init.headers.Authorization,
    `Basic ${Buffer.from('alice:s3cret').toString('base64')}`,
  );
  const sentBody = JSON.parse(call.init.body);
  assert.equal(sentBody.data.type, 'report');
  assert.equal(sentBody.data.attributes.team_handle, 'acme');
  assert.equal(sentBody.data.attributes.severity_rating, 'high');

  assert.deepEqual(result, {
    platform: 'hackerone',
    dryRun: false,
    status: 201,
    response: { data: { attributes: { url: 'https://hackerone.com/reports/123' } } },
    reportUrl: 'https://hackerone.com/reports/123',
  });
});

test('submitReport hackerone falls back to data.links.self for reportUrl', async () => {
  const fetchImpl = mockFetch({
    status: 200,
    body: { data: { links: { self: 'https://hackerone.com/reports/456' } } },
  });
  const result = await submitReport({
    platform: 'hackerone',
    report,
    credentials: { username: 'a', token: 'b', teamHandle: 'acme' },
    fetchImpl,
  });
  assert.equal(result.reportUrl, 'https://hackerone.com/reports/456');
});

test('submitReport bugcrowd success parses JSON:API response and links.self', async () => {
  const fetchImpl = mockFetch({
    status: 201,
    body: { data: { id: 'sub-1', links: { self: 'https://bugcrowd.com/submissions/sub-1' } } },
  });
  const result = await submitReport({
    platform: 'bugcrowd',
    report,
    credentials: {
      token: 'bc-token',
      programId: 'acme-program',
      baseUrl: 'https://api.bugcrowd.test',
    },
    fetchImpl,
  });
  const call = fetchImpl.calls[0];
  assert.equal(call.url, 'https://api.bugcrowd.test/submissions');
  assert.equal(call.init.method, 'POST');
  assert.equal(call.init.headers.Authorization, 'Token bc-token');
  const sentBody = JSON.parse(call.init.body);
  assert.equal(sentBody.data.type, 'submission');
  assert.equal(sentBody.data.attributes.title, report.title);
  assert.equal(sentBody.data.relationships.program.data.id, 'acme-program');
  assert.equal(result.status, 201);
  assert.equal(result.reportUrl, 'https://bugcrowd.com/submissions/sub-1');
  assert.equal(result.response.data.id, 'sub-1');
});

test('submitReport webhook success returns null reportUrl and sends payload', async () => {
  const fetchImpl = mockFetch({ status: 200, body: { ok: true } });
  const result = await submitReport({
    platform: 'webhook',
    report,
    credentials: { webhookUrl: 'https://hooks.example.test/in', token: 'wh-token' },
    fetchImpl,
  });
  const call = fetchImpl.calls[0];
  assert.equal(call.url, 'https://hooks.example.test/in');
  assert.equal(call.init.headers.Authorization, 'Bearer wh-token');
  const sentBody = JSON.parse(call.init.body);
  assert.equal(sentBody.title, report.title);
  assert.ok(sentBody.submitted_at);
  assert.equal(result.dryRun, false);
  assert.equal(result.status, 200);
  assert.equal(result.reportUrl, null);
  assert.deepEqual(result.response, { ok: true });
});

test('submitReport throws with status and truncated body snippet on non-2xx', async () => {
  const errorBody = JSON.stringify({
    errors: [{ title: 'Invalid report', detail: 'x'.repeat(600) }],
  });
  const fetchImpl = mockFetch({ status: 422, body: errorBody });
  await assert.rejects(
    () =>
      submitReport({
        platform: 'hackerone',
        report,
        credentials: { username: 'alice', token: 'tok', teamHandle: 'acme' },
        fetchImpl,
      }),
    (err) => {
      assert.match(err.message, /status 422/);
      assert.match(err.message, /Invalid report/);
      assert.ok(err.message.length < 700, `message too long: ${err.message.length}`);
      assert.equal(err.status, 422);
      assert.equal(err.platform, 'hackerone');
      return true;
    },
  );
});

test('submitReport throws on unknown platform, missing credentials, and missing webhook URL', async () => {
  await assert.rejects(
    () => submitReport({ platform: 'bughost', report, credentials: {} }),
    /Supported platforms: hackerone, bugcrowd, webhook/,
  );
  await assert.rejects(
    () => submitReport({ platform: 'hackerone', report, credentials: { token: 't' } }),
    /credentials\.username/,
  );
  await assert.rejects(
    () => submitReport({ platform: 'hackerone', report, credentials: { username: 'u' } }),
    /credentials\.token/,
  );
  await assert.rejects(
    () =>
      submitReport({
        platform: 'hackerone',
        report: { ...report, program: '' },
        credentials: { username: 'u', token: 't' },
      }),
    /teamHandle/,
  );
  await assert.rejects(
    () => submitReport({ platform: 'bugcrowd', report, credentials: {} }),
    /credentials\.token/,
  );
  await assert.rejects(
    () =>
      submitReport({
        platform: 'bugcrowd',
        report: { ...report, program: '' },
        credentials: { token: 't' },
      }),
    /program ID/,
  );
  await assert.rejects(
    () => submitReport({ platform: 'webhook', report, credentials: {} }),
    /webhookUrl/,
  );
});

test('submitReport dry-run still validates credentials', async () => {
  await assert.rejects(
    () => submitReport({ platform: 'bugcrowd', report, credentials: {}, dryRun: true }),
    /credentials\.token/,
  );
  await assert.rejects(
    () =>
      submitReport({
        platform: 'bugcrowd',
        report: { ...report, program: '' },
        credentials: { token: 't' },
        dryRun: true,
      }),
    /program ID/,
  );
});

test('submitReport handles non-JSON success responses without crashing', async () => {
  const fetchImpl = mockFetch({ status: 200, body: 'accepted' });
  const result = await submitReport({
    platform: 'webhook',
    report,
    credentials: { webhookUrl: 'https://hooks.example.test/x' },
    fetchImpl,
  });
  assert.equal(result.status, 200);
  assert.equal(result.response, 'accepted');
  assert.equal(result.reportUrl, null);
});

test('parseCredentialText normalizes Bugcrowd and HackerOne credential files', () => {
  assert.deepEqual(parseCredentialText('bugcrowd', 'Token abc:def\n'), { token: 'abc:def' });
  assert.deepEqual(parseCredentialText('bugcrowd', 'Token abc:def'), { token: 'abc:def' });
  assert.deepEqual(parseCredentialText('bugcrowd', 'abc:def'), { token: 'abc:def' });
  assert.deepEqual(parseCredentialText('bugcrowd', ''), {});

  assert.deepEqual(parseCredentialText('hackerone', 'alice:s3cret'), { username: 'alice', token: 's3cret' });
  assert.deepEqual(parseCredentialText('hackerone', 'single-token'), { token: 'single-token' });
  assert.deepEqual(parseCredentialText('hackerone', '  alice:tok:with:colons  '), { username: 'alice', token: 'tok:with:colons' });

  assert.deepEqual(
    parseCredentialText('bugcrowd', JSON.stringify({ programId: 'p1', token: 'Token t:1', targetId: 'tgt', vrtId: 'xss' })),
    { token: 't:1', programId: 'p1', targetId: 'tgt', vrtId: 'xss' },
  );
  assert.deepEqual(
    parseCredentialText('hackerone', JSON.stringify({ api_username: 'alice', api_token: 'tok', team_handle: 'acme' })),
    { username: 'alice', token: 'tok', teamHandle: 'acme' },
  );
  assert.deepEqual(parseCredentialText('webhook', 'https://hooks.example.test/x'), { webhookUrl: 'https://hooks.example.test/x' });
});

test('Bugcrowd payload strips a duplicated Token prefix and maps severity to 1..5', () => {
  const payload = buildSubmissionPayload(
    'bugcrowd',
    { ...report, severity: 'critical', vrt_id: 'cross_site_scripting_xss' },
    { token: 'Token user:pass', programId: 'acme-program' },
  );
  assert.equal(payload.headers.Authorization, 'Token user:pass');
  assert.equal(payload.body.data.attributes.severity, 1);
  assert.equal(payload.body.data.attributes.vrt_id, 'cross_site_scripting_xss');

  const low = buildSubmissionPayload('bugcrowd', { ...report, severity: 'info' }, { token: 't', programId: 'p' });
  assert.equal(low.body.data.attributes.severity, 5);

  const unknown = buildSubmissionPayload('bugcrowd', { ...report, severity: 'weird' }, { token: 't', programId: 'p' });
  assert.ok(!('severity' in unknown.body.data.attributes));
});

test('hackerone payload supports baseUrl override and always includes impact', () => {
  const payload = buildSubmissionPayload(
    'hackerone',
    { ...report, impact: '', summary: '' },
    { username: 'a', token: 'b', baseUrl: 'http://127.0.0.1:9000/' },
  );
  assert.equal(payload.url, 'http://127.0.0.1:9000/v1/hackers/reports');
  assert.equal(payload.body.data.attributes.impact, 'Refer to the vulnerability information.');
  assert.throws(
    () => buildSubmissionPayload('hackerone', report, { username: 'a', token: 'b', baseUrl: 'http://api.example.test' }),
    /must be https/,
  );
});

test('Bugcrowd cvss_string falls back to report.cvss when it holds a vector', () => {
  const payload = buildSubmissionPayload(
    'bugcrowd',
    { ...report, cvss_vector: '', cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
    { token: 't', programId: 'acme-program' },
  );
  assert.equal(payload.body.data.attributes.cvss_string, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');

  const numeric = buildSubmissionPayload('bugcrowd', { ...report, cvss_vector: '', cvss: '7.5' }, { token: 't', programId: 'p' });
  assert.ok(!('cvss_string' in numeric.body.data.attributes));

  assert.throws(
    () => buildSubmissionPayload('bugcrowd', report, { token: 't', programId: 'p', baseUrl: 'http://api.example.test' }),
    /must be https/,
  );
  assert.throws(
    () => buildSubmissionPayload('webhook', report, { webhookUrl: 'ftp://hooks.example.test/x' }),
    /must be http/,
  );
});

test('hackerOneReportBody includes structured_scope_id when provided', () => {
  const body = hackerOneReportBody(report, { teamHandle: 'acme', structuredScopeId: '1041203' });
  assert.equal(body.structured_scope_id, 1041203);
  const fromReport = hackerOneReportBody({ ...report, structured_scope_id: 42 }, {});
  assert.equal(fromReport.structured_scope_id, 42);
  const absent = hackerOneReportBody(report, {});
  assert.ok(!('structured_scope_id' in absent));
});

test('hackerOneReportBody strips the ## Impact section from vulnerability_information', () => {
  const body = '# Title\n\n## Summary\n\nSum\n\n## Impact\n\nDistinct impact text.\n\n## References\n\nref';
  const attrs = hackerOneReportBody({ ...report, body, impact: 'Distinct impact text.' }, { teamHandle: 'acme' });
  assert.ok(!attrs.vulnerability_information.includes('## Impact'));
  assert.ok(attrs.vulnerability_information.includes('## Summary'));
  assert.ok(attrs.vulnerability_information.includes('## References'));
  assert.equal(attrs.impact, 'Distinct impact text.');
});
