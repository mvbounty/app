import test from 'node:test';
import assert from 'node:assert/strict';
import {
  NucleiError,
  buildNucleiArgs,
  isInstalled,
  parseNucleiJsonl,
  parseNucleiOutput,
  scanWithNuclei,
} from '../src/providers/nuclei.js';

const INSTALL_HINT = 'go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest';

const longResponse = `HTTP/1.1 200 OK\r\n${'A'.repeat(700)}`;

const sampleFindings = [
  {
    'template-id': 'reflected-xss',
    info: {
      name: 'Reflected XSS',
      severity: 'medium',
      tags: ['xss', 'http'],
      description: 'Reflected input is rendered without encoding.',
      reference: ['https://docs.example/xss'],
      classification: { 'cwe-id': ['CWE-79'], 'cvss-score': 6.1 },
    },
    host: 'https://app.example.com',
    'matched-at': 'https://app.example.com/search?q=1',
    type: 'http',
    'extracted-results': ['<script>alert(1)</script>'],
    'matcher-name': 'body',
    response: longResponse,
    timestamp: '2026-01-02T03:04:05Z',
  },
  {
    'template-id': 'log4j-rce',
    info: {
      name: 'Apache Log4j RCE',
      severity: 'CRITICAL',
      tags: 'rce,log4j',
      description: 'JNDI lookup in Log4j.',
      reference: 'https://example.com/log4j',
      classification: { 'cwe-id': 'CWE-502', 'cvss-score': '10.0' },
    },
    host: 'https://api.example.com',
    'matched-at': 'https://api.example.com/login',
    type: 'http',
    timestamp: '2026-01-02T03:04:06Z',
  },
  {
    'template-id': 'internal-ssrf',
    info: {
      name: 'SSRF',
      severity: 'high',
      classification: {},
    },
    host: 'https://api.example.com',
    'matched-at': 'https://api.example.com/fetch?url=x',
    type: 'http',
  },
  {
    'template-id': 'tech-detect',
    info: {
      name: 'Tech Detect',
      severity: 'Info',
      tags: ['tech'],
    },
    host: 'https://info.example.com',
    'matched-at': 'https://info.example.com/',
    type: 'http',
  },
];

const sampleJsonl = `${sampleFindings.map((obj) => JSON.stringify(obj)).join('\n')}\n`;

function withEnv(name, value, fn) {
  const prev = process.env[name];
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
  try {
    return fn();
  } finally {
    if (prev === undefined) delete process.env[name];
    else process.env[name] = prev;
  }
}

function runnerFor(scanResult, {
  versionResult = { status: 0, stdout: 'Nuclei Engine Version: 3.0.0\n', stderr: '' },
  scanError,
} = {}) {
  const calls = [];
  const runner = (bin, args, options) => {
    calls.push({ bin, args, options });
    if (args.length === 1 && args[0] === '-version') return versionResult;
    if (scanError) throw scanError;
    return typeof scanResult === 'function' ? scanResult(bin, args, options) : scanResult;
  };
  return { runner, calls };
}

// ----- buildNucleiArgs -----

test('buildNucleiArgs builds target flags with defaults for an array of URLs', () => {
  const args = buildNucleiArgs({ targets: ['https://a.example', 'https://b.example'] });
  assert.deepEqual(args, [
    '-jsonl',
    '-silent',
    '-target', 'https://a.example',
    '-target', 'https://b.example',
    '-rl', '5',
    '-timeout', '10',
    '-retries', '0',
  ]);
});

test('buildNucleiArgs uses -l for a target file path', () => {
  const args = buildNucleiArgs({ targets: '/tmp/targets.txt' });
  assert.deepEqual(args, [
    '-jsonl',
    '-silent',
    '-l', '/tmp/targets.txt',
    '-rl', '5',
    '-timeout', '10',
    '-retries', '0',
  ]);
  assert.ok(!args.includes('-target'));
});

test('buildNucleiArgs emits templates, filters, tuning, headers and extraArgs', () => {
  const args = buildNucleiArgs({
    targets: ['https://a.example'],
    templates: ['cves', 'vulnerabilities/generic'],
    severity: ['High', 'CRITICAL'],
    tags: ['cve', 'rce'],
    excludeTags: 'dos,bruteforce',
    rateLimit: 25,
    concurrency: 10,
    timeoutSec: 30,
    retries: 2,
    header: 'Authorization: Bearer abc',
    headers: ['X-Test: 1', { 'X-Obj': 'two' }, 'X-Test2: 3'],
    silent: false,
    extraArgs: ['-no-interactsh', '-proxy', 'http://127.0.0.1:8080'],
  });
  assert.deepEqual(args, [
    '-jsonl',
    '-target', 'https://a.example',
    '-severity', 'high,critical',
    '-tags', 'cve,rce',
    '-etags', 'dos,bruteforce',
    '-t', 'cves',
    '-t', 'vulnerabilities/generic',
    '-rl', '25',
    '-c', '10',
    '-timeout', '30',
    '-retries', '2',
    '-header', 'Authorization: Bearer abc',
    '-header', 'X-Test: 1',
    '-header', 'X-Obj: two',
    '-header', 'X-Test2: 3',
    '-no-interactsh',
    '-proxy',
    'http://127.0.0.1:8080',
  ]);
});

test('buildNucleiArgs accepts a single template, object header, timeoutMs alias and passes explicit zero retries', () => {
  const args = buildNucleiArgs({
    targets: 'targets.txt',
    templates: 'cves',
    timeoutMs: 1500,
    retries: 0,
    header: { 'X-Api-Key': 'secret' },
    jsonl: true,
  });
  assert.deepEqual(args, [
    '-jsonl',
    '-silent',
    '-l', 'targets.txt',
    '-t', 'cves',
    '-rl', '5',
    '-timeout', '2',
    '-retries', '0',
    '-header', 'X-Api-Key: secret',
  ]);
  assert.ok(args.includes('-retries'));
  assert.equal(args[args.indexOf('-retries') + 1], '0');
});

test('buildNucleiArgs throws when targets are missing or empty', () => {
  assert.throws(() => buildNucleiArgs(), /target/i);
  assert.throws(() => buildNucleiArgs({ targets: [] }), /target/i);
  assert.throws(() => buildNucleiArgs({ targets: ['', '   '] }), /target/i);
  assert.throws(() => buildNucleiArgs({ targets: '   ' }), /target/i);
  assert.throws(() => buildNucleiArgs({ targets: null }), /target/i);
});

// ----- parseNucleiJsonl / parseNucleiOutput -----

test('parseNucleiJsonl normalizes samples and sorts findings by severity', () => {
  const findings = parseNucleiJsonl(sampleJsonl);
  assert.equal(findings.length, 4);
  assert.deepEqual(findings.map((f) => f.severity), ['critical', 'high', 'medium', 'info']);
  assert.deepEqual(
    findings.map((f) => f.templateId),
    ['log4j-rce', 'internal-ssrf', 'reflected-xss', 'tech-detect'],
  );

  const xss = findings.find((f) => f.templateId === 'reflected-xss');
  assert.equal(xss.tool, 'nuclei');
  assert.equal(xss.name, 'Reflected XSS');
  assert.equal(xss.severity, 'medium');
  assert.equal(xss.host, 'https://app.example.com');
  assert.equal(xss.matchedAt, 'https://app.example.com/search?q=1');
  assert.equal(xss.type, 'http');
  assert.deepEqual(xss.tags, ['xss', 'http']);
  assert.equal(xss.description, 'Reflected input is rendered without encoding.');
  assert.deepEqual(xss.reference, ['https://docs.example/xss']);
  assert.deepEqual(xss.extractedResults, ['<script>alert(1)</script>']);
  assert.equal(xss.matcherName, 'body');
  assert.deepEqual(xss.cweId, ['CWE-79']);
  assert.equal(xss.cvssScore, 6.1);
  assert.equal(xss.timestamp, '2026-01-02T03:04:05Z');
  assert.equal(xss.snippet.length, 500);
  assert.equal(xss.snippet, longResponse.slice(0, 500));
  assert.deepEqual(xss.raw, sampleFindings[0]);

  const log4j = findings.find((f) => f.templateId === 'log4j-rce');
  assert.equal(log4j.name, 'Apache Log4j RCE');
  assert.equal(log4j.severity, 'critical');
  assert.deepEqual(log4j.tags, ['rce', 'log4j']);
  assert.deepEqual(log4j.reference, ['https://example.com/log4j']);
  assert.deepEqual(log4j.extractedResults, []);
  assert.equal(log4j.matcherName, '');
  assert.deepEqual(log4j.cweId, ['CWE-502']);
  assert.equal(log4j.cvssScore, 10);
  assert.equal(log4j.timestamp, '2026-01-02T03:04:06Z');
  assert.equal(log4j.snippet, '');

  const ssrf = findings.find((f) => f.templateId === 'internal-ssrf');
  assert.equal(ssrf.description, '');
  assert.deepEqual(ssrf.tags, []);
  assert.deepEqual(ssrf.reference, []);
  assert.deepEqual(ssrf.extractedResults, []);
  assert.deepEqual(ssrf.cweId, []);
  assert.equal(ssrf.cvssScore, null);
  assert.equal(ssrf.timestamp, '');
  assert.equal(ssrf.snippet, '');
  assert.equal(ssrf.matcherName, '');
});

test('parseNucleiJsonl tolerates missing fields and maps unknown severity', () => {
  const findings = parseNucleiJsonl([
    { host: 'https://bare.example' },
    { 'template-id': 'weird', info: { severity: 'banana' }, host: 'https://weird.example' },
  ]);
  const bare = findings.find((f) => f.host === 'https://bare.example');
  assert.deepEqual(bare, {
    tool: 'nuclei',
    templateId: '',
    name: '',
    severity: 'unknown',
    host: 'https://bare.example',
    matchedAt: '',
    type: '',
    tags: [],
    description: '',
    reference: [],
    extractedResults: [],
    matcherName: '',
    cweId: [],
    cvssScore: null,
    timestamp: '',
    snippet: '',
    raw: { host: 'https://bare.example' },
  });

  const weird = findings.find((f) => f.host === 'https://weird.example');
  assert.equal(weird.severity, 'unknown');
  assert.equal(weird.templateId, 'weird');
  // unknown ranks after info
  assert.equal(findings[findings.length - 1].host, 'https://weird.example');
});

test('parseNucleiOutput skips malformed lines and reports line numbers', () => {
  const input = [
    JSON.stringify(sampleFindings[3]),
    '',
    '{not json',
    '   ',
    '42',
    '[]',
    JSON.stringify(sampleFindings[2]),
  ].join('\n');
  const { findings, errors } = parseNucleiOutput(input);
  assert.equal(findings.length, 2);
  assert.deepEqual(findings.map((f) => f.templateId), ['internal-ssrf', 'tech-detect']);
  assert.deepEqual(errors.map((e) => e.line), [3, 5, 6]);
  assert.equal(errors[0].raw, '{not json');
  assert.equal(errors[1].raw, '42');
  assert.equal(errors[1].message, 'expected JSON object');
  assert.equal(errors[2].raw, '[]');
  assert.equal(errors[2].message, 'expected JSON object');
  assert.ok(errors[0].message.length > 0);

  assert.deepEqual(parseNucleiOutput(''), { findings: [], errors: [] });
  assert.deepEqual(parseNucleiOutput(null), { findings: [], errors: [] });
  const bom = `\uFEFF${JSON.stringify(sampleFindings[3])}\n`;
  assert.equal(parseNucleiJsonl(bom).length, 1);
});

test('parseNucleiOutput accepts an array of objects or lines', () => {
  const findings = parseNucleiJsonl([
    sampleFindings[3],
    sampleFindings[0],
    { info: { severity: 'nope' } },
  ]);
  assert.deepEqual(findings.map((f) => f.severity), ['medium', 'info', 'unknown']);

  const { findings: fromStrings, errors } = parseNucleiOutput([
    JSON.stringify(sampleFindings[2]),
    'not json',
  ]);
  assert.equal(fromStrings.length, 1);
  assert.equal(fromStrings[0].templateId, 'internal-ssrf');
  assert.equal(errors.length, 1);
  assert.equal(errors[0].line, 2);
  assert.equal(errors[0].raw, 'not json');
});

test('parseNucleiJsonl caps with maxFindings after sorting', () => {
  const capped = parseNucleiJsonl(sampleJsonl, { maxFindings: 2 });
  assert.deepEqual(capped.map((f) => f.templateId), ['log4j-rce', 'internal-ssrf']);
  assert.deepEqual(parseNucleiJsonl(sampleJsonl, { maxFindings: 0 }), []);
  assert.equal(parseNucleiJsonl(sampleJsonl, { maxFindings: 99 }).length, 4);
});

test('parseNucleiJsonl filters with program scope including wildcards and exclusions', () => {
  const program = { scope: { in: ['*.example.com'], out: ['info.example.com'] } };
  const findings = parseNucleiJsonl(sampleJsonl, { program });
  assert.deepEqual(
    findings.map((f) => f.templateId),
    ['log4j-rce', 'internal-ssrf', 'reflected-xss'],
  );

  assert.deepEqual(parseNucleiJsonl(sampleJsonl, { program: { scope: { in: ['other.test'] } } }), []);

  // Out-of-scope entries win, and matching uses matched-at before host.
  const outWins = parseNucleiJsonl(sampleJsonl, {
    program: { scope: { in: ['*.example.com'], out: ['api.example.com'] } },
  });
  assert.deepEqual(outWins.map((f) => f.templateId), ['reflected-xss', 'tech-detect']);

  const mismatched = parseNucleiJsonl(
    [{ ...sampleFindings[0], host: 'https://app.example.com', 'matched-at': 'https://other.test/x' }],
    { program: { scope: { in: ['app.example.com'] } } },
  );
  assert.deepEqual(mismatched, []);

  // Cap is applied after scope filtering.
  const filteredAndCapped = parseNucleiJsonl(sampleJsonl, {
    program: { scope: { in: ['*.example.com'], out: ['api.example.com'] } },
    maxFindings: 1,
  });
  assert.deepEqual(filteredAndCapped.map((f) => f.templateId), ['reflected-xss']);

  // Invalid program entries are caught and treated as out of scope.
  assert.deepEqual(
    parseNucleiJsonl(sampleJsonl, { program: { scope: { in: ['bad/*/path'] } } }),
    [],
  );
});

test('parseNucleiJsonl applies inScope predicate and combines it with program', () => {
  const seen = [];
  const findings = parseNucleiJsonl(sampleJsonl, {
    inScope: (finding) => {
      seen.push(finding.templateId);
      return finding.severity !== 'info' && finding.templateId !== 'internal-ssrf';
    },
  });
  assert.deepEqual(findings.map((f) => f.templateId), ['log4j-rce', 'reflected-xss']);
  assert.equal(seen.length, 4);

  const throwing = parseNucleiJsonl(sampleJsonl, {
    inScope: (finding) => {
      if (finding.templateId === 'log4j-rce') throw new Error('predicate failed');
      return true;
    },
  });
  assert.deepEqual(
    throwing.map((f) => f.templateId),
    ['internal-ssrf', 'reflected-xss', 'tech-detect'],
  );

  const combinedSeen = [];
  const combined = parseNucleiJsonl(sampleJsonl, {
    program: { scope: { in: ['*.example.com'], out: ['info.example.com'] } },
    inScope: (finding) => {
      combinedSeen.push(finding.templateId);
      return finding.severity !== 'high';
    },
  });
  assert.deepEqual(combined.map((f) => f.templateId), ['log4j-rce', 'reflected-xss']);
  // The predicate sees findings in input order, after program filtering.
  assert.deepEqual(combinedSeen, ['reflected-xss', 'log4j-rce', 'internal-ssrf']);
});

// ----- isInstalled -----

test('isInstalled probes -version and honours bin option, env and failures', () => {
  const calls = [];
  const runner = (bin, args, options) => {
    calls.push({ bin, args, options });
    return { status: 0, stdout: 'Nuclei Engine Version: 3.0.0\n', stderr: '' };
  };

  withEnv('NUCLEI_BIN', undefined, () => {
    assert.equal(isInstalled({ runner }), true);
    assert.equal(calls[0].bin, 'nuclei');
    assert.deepEqual(calls[0].args, ['-version']);
    assert.equal(calls[0].options.encoding, 'utf8');
  });

  assert.equal(isInstalled({ bin: '/opt/nuclei', runner }), true);
  assert.equal(calls[1].bin, '/opt/nuclei');

  withEnv('NUCLEI_BIN', '/custom/nuclei', () => {
    assert.equal(isInstalled({ runner }), true);
    assert.equal(calls[2].bin, '/custom/nuclei');
  });

  assert.equal(isInstalled({ bin: '', runner }), false);
  assert.equal(isInstalled({ runner: () => ({ status: 1, stdout: '', stderr: 'nope' }) }), false);
  assert.equal(
    isInstalled({
      runner: () => ({ status: null, error: Object.assign(new Error('spawn ENOENT'), { code: 'ENOENT' }) }),
    }),
    false,
  );
  assert.equal(
    isInstalled({
      runner: () => {
        throw new Error('boom');
      },
    }),
    false,
  );
  assert.equal(isInstalled({ runner: () => null }), false);
});

// ----- scanWithNuclei -----

test('scanWithNuclei runs the CLI, parses JSONL, filters scope and returns metadata', () => {
  const { runner, calls } = runnerFor({ status: 0, stdout: sampleJsonl, stderr: 'some warning' });
  const result = scanWithNuclei({
    targets: ['https://app.example.com', 'https://api.example.com'],
    bin: '/usr/local/bin/nuclei',
    templates: ['cves'],
    severity: ['medium', 'high'],
    tags: 'cve',
    excludeTags: ['dos'],
    rateLimit: 12,
    concurrency: 4,
    timeoutSec: 15,
    retries: 1,
    header: 'Authorization: Bearer t',
    headers: ['X-Env: test'],
    timeoutMs: 12345,
    maxBuffer: 2048,
    maxFindings: 10,
    extraArgs: ['-no-interactsh'],
    program: { scope: { in: ['*.example.com'], out: ['info.example.com'] } },
    runner,
  });

  assert.equal(calls.length, 2);
  assert.equal(calls[0].bin, '/usr/local/bin/nuclei');
  assert.deepEqual(calls[0].args, ['-version']);

  const scanCall = calls[1];
  assert.equal(scanCall.bin, '/usr/local/bin/nuclei');
  assert.deepEqual(scanCall.args, [
    '-jsonl',
    '-silent',
    '-target', 'https://app.example.com',
    '-target', 'https://api.example.com',
    '-severity', 'medium,high',
    '-tags', 'cve',
    '-etags', 'dos',
    '-t', 'cves',
    '-rl', '12',
    '-c', '4',
    '-timeout', '15',
    '-retries', '1',
    '-header', 'Authorization: Bearer t',
    '-header', 'X-Env: test',
    '-no-interactsh',
  ]);
  assert.equal(scanCall.options.encoding, 'utf8');
  assert.equal(scanCall.options.timeout, 12345);
  assert.equal(scanCall.options.maxBuffer, 2048);

  assert.deepEqual(
    result.findings.map((f) => f.templateId),
    ['log4j-rce', 'internal-ssrf', 'reflected-xss'],
  );
  assert.deepEqual(result.errors, []);
  assert.equal(typeof result.durationMs, 'number');
  assert.ok(result.durationMs >= 0);
  assert.equal(result.command, '/usr/local/bin/nuclei');
  assert.deepEqual(Object.keys(result).sort(), ['command', 'durationMs', 'errors', 'findings']);
});

test('scanWithNuclei keeps findings from non-zero exit when stdout has JSONL', () => {
  const stdout = `${JSON.stringify(sampleFindings[0])}\nnot json\n`;
  const { runner } = runnerFor({ status: 3, stdout, stderr: 'warn' });
  const result = scanWithNuclei({ targets: 'targets.txt', runner });
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].templateId, 'reflected-xss');
  assert.equal(result.errors.length, 2);
  assert.ok(result.errors.some((e) => e.raw === 'not json'));
  assert.ok(result.errors.some((e) => /exited with status 3/.test(e.message)));

  // Scope-filtered valid stdout is still parseable output, not a failure.
  const filtered = scanWithNuclei({
    targets: ['https://app.example.com'],
    runner: runnerFor({ status: 2, stdout: `${JSON.stringify(sampleFindings[0])}\n`, stderr: '' }).runner,
    program: { scope: { in: ['other.test'] } },
  });
  assert.deepEqual(filtered.findings, []);
  assert.equal(filtered.errors.length, 1);
  assert.match(filtered.errors[0].message, /exited with status 2/);
});

test('scanWithNuclei throws NucleiError on non-zero exit without parseable findings', () => {
  const longStderr = `${'x'.repeat(800)} fatal: bad template`;
  const { runner } = runnerFor({ status: 2, stdout: '', stderr: longStderr });
  assert.throws(
    () => scanWithNuclei({ targets: ['https://app.example.com'], bin: 'nuclei', runner }),
    (err) => {
      assert.ok(err instanceof NucleiError);
      assert.equal(err.name, 'NucleiError');
      assert.equal(err.status, 2);
      assert.equal(err.stderr, longStderr);
      assert.match(err.message, /status 2/);
      assert.match(err.message, /fatal: bad template/);
      assert.ok(err.message.length < 700, 'message should include only a tail of stderr');
      return true;
    },
  );

  const { runner: badStdout } = runnerFor({ status: 1, stdout: 'plain text\n', stderr: 'boom' });
  assert.throws(
    () => scanWithNuclei({ targets: ['https://app.example.com'], runner: badStdout }),
    (err) => {
      assert.ok(err instanceof NucleiError);
      assert.equal(err.status, 1);
      assert.match(err.message, /status 1/);
      assert.match(err.message, /boom/);
      assert.equal(err.stderr, 'boom');
      return true;
    },
  );
});

test('scanWithNuclei surfaces ENOENT, spawn errors and timeouts as NucleiError', () => {
  const enoent = Object.assign(new Error('spawnSync nuclei ENOENT'), { code: 'ENOENT' });

  // Probe fails, scan fails with ENOENT.
  let { runner } = runnerFor(
    { status: null, error: enoent, stdout: '', stderr: '' },
    { versionResult: { status: null, error: enoent, stdout: '', stderr: '' } },
  );
  assert.throws(
    () => scanWithNuclei({ targets: ['https://app.example.com'], bin: 'nuclei', runner }),
    (err) => {
      assert.ok(err instanceof NucleiError);
      assert.match(err.message, /not found/);
      assert.ok(err.message.includes(INSTALL_HINT));
      assert.equal(err.status, null);
      return true;
    },
  );

  // Probe succeeds, spawn fails with ENOENT.
  ({ runner } = runnerFor({ status: null, error: enoent, stdout: '', stderr: '' }));
  assert.throws(
    () => scanWithNuclei({ targets: ['https://app.example.com'], runner }),
    (err) => {
      assert.ok(err instanceof NucleiError);
      assert.ok(err.message.includes(INSTALL_HINT));
      assert.equal(err.status, null);
      return true;
    },
  );

  // Probe fails and a naive mock returns nonzero + non-JSON stdout: hint is included.
  ({ runner } = runnerFor({ status: 1, stdout: '', stderr: '' }, {
    versionResult: { status: 1, stdout: '', stderr: '' },
  }));
  assert.throws(
    () => scanWithNuclei({ targets: ['https://app.example.com'], runner }),
    (err) => {
      assert.ok(err instanceof NucleiError);
      assert.match(err.message, /status 1/);
      assert.ok(err.message.includes(INSTALL_HINT));
      return true;
    },
  );

  // Spawn timeout via error.code ETIMEDOUT.
  const etimedout = Object.assign(new Error('spawnSync nuclei ETIMEDOUT'), { code: 'ETIMEDOUT' });
  ({ runner } = runnerFor({ status: null, error: etimedout, stdout: '', stderr: '' }));
  assert.throws(
    () => scanWithNuclei({ targets: ['https://app.example.com'], timeoutMs: 250, runner }),
    (err) => {
      assert.ok(err instanceof NucleiError);
      assert.match(err.message, /timed out after 250ms/);
      assert.equal(err.status, null);
      return true;
    },
  );

  // Killed by signal without a spawn error.
  ({ runner } = runnerFor({ status: null, signal: 'SIGTERM', stdout: '', stderr: '' }));
  assert.throws(
    () => scanWithNuclei({ targets: ['https://app.example.com'], runner }),
    (err) => {
      assert.ok(err instanceof NucleiError);
      assert.match(err.message, /signal SIGTERM/);
      return true;
    },
  );

  // Generic spawn error object.
  const enobufs = Object.assign(new Error('maxBuffer length exceeded'), { code: 'ENOBUFS' });
  ({ runner } = runnerFor({ status: null, error: enobufs, stdout: '', stderr: '' }));
  assert.throws(
    () => scanWithNuclei({ targets: ['https://app.example.com'], runner }),
    (err) => {
      assert.ok(err instanceof NucleiError);
      assert.match(err.message, /maxBuffer length exceeded/);
      return true;
    },
  );

  // Runner throws synchronously.
  ({ runner } = runnerFor(null, { scanError: new Error('runner exploded') }));
  assert.throws(
    () => scanWithNuclei({ targets: ['https://app.example.com'], runner }),
    (err) => {
      assert.ok(err instanceof NucleiError);
      assert.match(err.message, /runner exploded/);
      return true;
    },
  );
});

test('scanWithNuclei resolves bin from options or NUCLEI_BIN env', () => {
  let capture = null;
  const runner = (bin, args, options) => {
    capture = { bin, args, options };
    return { status: 0, stdout: '', stderr: '' };
  };

  const explicit = scanWithNuclei({ targets: ['https://app.example.com'], bin: '/opt/nuclei', runner });
  assert.equal(explicit.command, '/opt/nuclei');
  assert.equal(capture.bin, '/opt/nuclei');
  assert.deepEqual(explicit.findings, []);
  assert.deepEqual(explicit.errors, []);

  withEnv('NUCLEI_BIN', '/env/nuclei', () => {
    const fromEnv = scanWithNuclei({ targets: ['https://app.example.com'], runner });
    assert.equal(fromEnv.command, '/env/nuclei');
    assert.equal(capture.bin, '/env/nuclei');
  });
});

test('scanWithNuclei validates targets before invoking the runner', () => {
  let called = false;
  const runner = () => {
    called = true;
    return { status: 0, stdout: '', stderr: '' };
  };
  assert.throws(
    () => scanWithNuclei({ targets: [], runner }),
    (err) => {
      assert.ok(err instanceof NucleiError);
      assert.match(err.message, /target/i);
      return true;
    },
  );
  assert.throws(() => scanWithNuclei({ runner }), /target/i);
  assert.throws(() => scanWithNuclei({ targets: [' '], runner }), /target/i);
  assert.equal(called, false);
});

test('scanWithNuclei forwards maxFindings and inScope to the parser', () => {
  const { runner } = runnerFor({ status: 0, stdout: sampleJsonl, stderr: '' });
  const result = scanWithNuclei({
    targets: ['https://app.example.com'],
    runner,
    maxFindings: 2,
    inScope: (finding) => finding.templateId !== 'log4j-rce',
  });
  assert.deepEqual(result.findings.map((f) => f.templateId), ['internal-ssrf', 'reflected-xss']);
});
