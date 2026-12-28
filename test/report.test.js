import test from 'node:test';
import assert from 'node:assert/strict';
import { renderReport, skeletonDraft, validateDraft } from '../src/report.js';

test('renderReport replaces placeholders and joins arrays', () => {
  const md = renderReport('# {{title}}\n\n{{steps}}\n\n{{missing}}', {
    title: 'IDOR in invoice API',
    steps: ['1. login', '2. change id'],
  });
  assert.match(md, /^# IDOR in invoice API/);
  assert.match(md, /1\. login\n2\. change id/);
  assert.ok(!md.includes('{{'));
});

test('skeleton draft and validation warn about empty fields', () => {
  const draft = skeletonDraft({ slug: 'demo', program: 'acme' });
  const warnings = validateDraft(draft);
  assert.equal(draft.severity, '');
  assert.ok(warnings.includes('missing field: title'));
  assert.ok(warnings.includes('missing field: asset'));
  assert.ok(warnings.includes('missing field: severity'));
  assert.ok(!warnings.includes('missing field: program'));
});
