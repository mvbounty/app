import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  REPORT_PLATFORMS,
  renderPlatformReport,
  renderReportFromDraft,
  skeletonDraft,
  templateForPlatform,
  validateDraft,
} from '../src/report.js';

const DRAFT = {
  slug: 'idor-demo',
  title: 'IDOR in invoice API',
  program: 'acme',
  asset: 'api.acme.test',
  severity: 'High',
  cvss: '',
  cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
  cwe: 'CWE-639',
  status: 'draft',
  date: '2026-12-28',
  researcher: 'alice',
  summary: 'Invoices can be read by changing the id.',
  root_cause: 'Missing tenant check on invoice lookup.',
  steps: ['1. Log in as user A', '2. Request /invoices/42'],
  evidence: 'HTTP 200 with user B invoice',
  impact: 'Cross-tenant data disclosure',
  remediation: 'Check invoice owner against session tenant.',
  references: 'https://owasp.org/Top10/A01_2021-Broken_Access_Control/',
  pattern_ids: ['BUG-001', 'SEC-002'],
};

test('REPORT_PLATFORMS and templateForPlatform resolve bundled templates', () => {
  assert.deepEqual(REPORT_PLATFORMS, ['markdown', 'hackerone', 'bugcrowd']);
  for (const platform of REPORT_PLATFORMS) {
    const templatePath = templateForPlatform(platform);
    assert.ok(fs.existsSync(templatePath), `${platform} template missing`);
    assert.match(templatePath, new RegExp(`report(-${platform})?\\.md$`));
  }
  assert.match(templateForPlatform('HackerOne'), /report-hackerone\.md$/);
  assert.throws(() => templateForPlatform('unknown'), /unsupported report platform/);
});

test('renderReportFromDraft computes cvss from cvss_vector and derives missing severity', () => {
  const draft = { ...DRAFT, severity: '' };
  const markdown = renderReportFromDraft(draft);
  assert.match(markdown, /\| \*\*CVSS\*\* \| 8\.8 \(High\) \|/);
  assert.match(markdown, /\| \*\*Severity\*\* \| High \|/);
  assert.ok(!markdown.includes('{{'));
  const platform = renderPlatformReport(draft, 'hackerone');
  assert.ok(platform.includes('AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H'));
});

test('renderReportFromDraft keeps explicit cvss and severity values', () => {
  const markdown = renderReportFromDraft({
    ...DRAFT,
    severity: 'Critical',
    cvss: '9.9 (Critical)',
  });
  assert.match(markdown, /\| \*\*CVSS\*\* \| 9\.9 \(Critical\) \|/);
  assert.match(markdown, /\| \*\*Severity\*\* \| Critical \|/);
});

test('renderPlatformReport renders hackerone and bugcrowd templates with all variables filled', () => {
  for (const platform of ['hackerone', 'bugcrowd']) {
    const markdown = renderPlatformReport(DRAFT, platform);
    assert.ok(!markdown.includes('{{'), `${platform} left placeholders`);
    assert.ok(markdown.includes('IDOR in invoice API'));
    assert.ok(markdown.includes('acme'));
    assert.ok(markdown.includes('api.acme.test'));
    assert.ok(markdown.includes('8.8 (High)'));
    assert.ok(markdown.includes('CWE-639'));
    assert.ok(!markdown.includes('Bank patterns'));
    assert.ok(!markdown.includes('Status:'));
    assert.ok(markdown.includes('Missing tenant check on invoice lookup.'));
    assert.ok(markdown.includes('1. Log in as user A'));
    assert.ok(markdown.includes('Cross-tenant data disclosure'));
    assert.ok(markdown.includes('Check invoice owner against session tenant.'));
  }
  const custom = renderPlatformReport(DRAFT, 'bugcrowd', { templatePath: templateForPlatform('hackerone') });
  assert.match(custom, /## Steps to Reproduce/);
  assert.throws(() => renderPlatformReport(DRAFT, 'bogus'), /unsupported report platform/);
});

test('skeletonDraft includes cvss_vector and cwe', () => {
  const draft = skeletonDraft({ slug: 'demo', program: 'acme' });
  assert.equal(draft.cvss_vector, '');
  assert.equal(draft.cwe, '');
  assert.equal(draft.cvss, '');
  assert.equal(draft.severity, '');
});

test('renderReport defaults severity to Medium when draft severity is missing', () => {
  const markdown = renderReportFromDraft({ ...skeletonDraft({ slug: 'demo' }), title: 'T' });
  assert.match(markdown, /\| \*\*Severity\*\* \| Medium \|/);
});

test('validateDraft warns about invalid severity, too few steps and invalid cvss_vector', () => {
  const valid = validateDraft(DRAFT);
  assert.deepEqual(valid, []);

  const badSeverity = validateDraft({ ...DRAFT, severity: 'Severe' });
  assert.ok(badSeverity.some((w) => w.includes('invalid severity')));

  const fewSteps = validateDraft({ ...DRAFT, steps: ['1. only one step'] });
  assert.ok(fewSteps.some((w) => w.includes('steps')));

  const emptySteps = validateDraft({ ...DRAFT, steps: ['', '   '] });
  assert.ok(emptySteps.some((w) => w.includes('steps')));

  const stringSteps = validateDraft({ ...DRAFT, steps: '1. one\n\n2. two' });
  assert.ok(!stringSteps.some((w) => w.includes('steps')));

  const badVector = validateDraft({ ...DRAFT, cvss_vector: 'AV:N/AC:L' });
  assert.ok(badVector.some((w) => w.includes('cvss_vector')));
});
