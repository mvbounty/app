import test from 'node:test';
import assert from 'node:assert/strict';
import { cvss31BaseScore, parseCvssVector, scoreVector, severityFromScore } from '../src/cvss.js';

test('cvss31BaseScore matches official CVSS 3.1 examples', () => {
  const cases = [
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8, 'Critical'],
    ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 8.8, 'High'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1, 'Medium'],
    ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H', 9.9, 'Critical'],
    ['CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N', 1.8, 'Low'],
  ];
  for (const [vector, expected, severity] of cases) {
    const result = scoreVector(vector);
    assert.equal(result.baseScore, expected, vector);
    assert.equal(result.severity, severity, vector);
    assert.equal(cvss31BaseScore(vector), expected, vector);
    assert.equal(result.vector, vector);
  }
});

test('cvss31BaseScore returns 0 None when impact is zero', () => {
  const result = scoreVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N');
  assert.equal(result.baseScore, 0);
  assert.equal(result.severity, 'None');
});

test('parseCvssVector accepts 3.0 prefix, missing prefix, arbitrary order and case', () => {
  const withPrefix = parseCvssVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
  assert.equal(withPrefix.version, '3.1');
  assert.equal(withPrefix.AV, 'N');
  assert.equal(withPrefix.A, 'H');

  const legacy = parseCvssVector('CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H');
  assert.equal(legacy.version, '3.0');
  assert.equal(cvss31BaseScore('CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H'), 8.8);

  const bare = parseCvssVector('AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N');
  assert.equal(bare.version, '3.1');

  const reordered = parseCvssVector('A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N');
  assert.equal(cvss31BaseScore(reordered), 9.8);

  const lower = scoreVector('av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h');
  assert.equal(lower.baseScore, 9.8);
  assert.equal(lower.vector, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
});

test('parseCvssVector rejects invalid vectors with descriptive errors', () => {
  assert.throws(() => parseCvssVector(''), /non-empty/);
  assert.throws(() => parseCvssVector(null), /non-empty/);
  assert.throws(() => parseCvssVector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'), /unsupported CVSS version/);
  assert.throws(() => parseCvssVector('AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H'), /missing CVSS base metric/);
  assert.throws(() => parseCvssVector('AV:Q/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), /invalid value/);
  assert.throws(() => parseCvssVector('AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P'), /unknown CVSS metric/);
  assert.throws(() => parseCvssVector('AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), /duplicate CVSS metric/);
  assert.throws(() => parseCvssVector('CVSS:3.1/'), /missing base metrics/);
  assert.throws(() => parseCvssVector('not-a-vector'), /malformed/);
});

test('severityFromScore covers CVSS 3.1 ranges and boundaries', () => {
  assert.equal(severityFromScore(0), 'None');
  assert.equal(severityFromScore(0.1), 'Low');
  assert.equal(severityFromScore(3.9), 'Low');
  assert.equal(severityFromScore(4.0), 'Medium');
  assert.equal(severityFromScore(6.9), 'Medium');
  assert.equal(severityFromScore(7.0), 'High');
  assert.equal(severityFromScore(8.9), 'High');
  assert.equal(severityFromScore(9.0), 'Critical');
  assert.equal(severityFromScore(10), 'Critical');
  assert.throws(() => severityFromScore(-0.1), /invalid CVSS score/);
  assert.throws(() => severityFromScore(10.1), /invalid CVSS score/);
  assert.throws(() => severityFromScore('nope'), /invalid CVSS score/);
});
