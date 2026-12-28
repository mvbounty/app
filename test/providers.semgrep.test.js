import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import semgrepDefault, {
  SemgrepError,
  buildSemgrepArgs,
  isInstalled,
  parseSemgrepJson,
  parseSemgrepOutput,
  scanWithSemgrep,
} from '../src/providers/semgrep.js';

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-semgrep-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const SAMPLE = {
  version: '1.90.0',
  errors: [
    { type: 'timeout', path: '/repo/src/slow.py', message: 'Semgrep timed out on file', code: 2, level: 'error' },
    { type: 'invalid_rule', message: 'Rule skipped' },
  ],
  results: [
    {
      check_id: 'python.lang.security.audit.eval-injection',
      path: '/repo/src/app.py',
      start: { line: 10, col: 5 },
      end: { line: 12, col: 1 },
      extra: {
        message: 'User input flows into eval()',
        severity: 'ERROR',
        metadata: {
          category: 'security',
          cwe: ['CWE-95: Eval Injection'],
          owasp: ['A03:2021 - Injection'],
          confidence: 'HIGH',
          references: ['https://owasp.org/Top10/A03_2021-Injection/'],
        },
        lines: '   eval(req.query.cmd)\n',
        fingerprint: 'fp-eval-1',
        fix: 'ast.literal_eval(req.query.cmd)',
      },
    },
    {
      check_id: 'javascript.lang.security.dom-xss',
      path: 'src\\util.js',
      start: { line: 5, col: 1 },
      end: { line: 5, col: 30 },
      extra: {
        message: 'DOM XSS',
        severity: 'WARNING',
        metadata: {
          category: ['injection', 'xss'],
          cwe: 'CWE-79: Cross-site Scripting',
          owasp: 'A03:2021 - Injection',
          references: 'https://example.com/xss',
        },
        lines: '  el.innerHTML = location.hash;\n',
      },
    },
    {
      check_id: 'python.lang.security.audit.debug',
      path: '/repo/src/deep/logger.py',
      start: { line: 2, col: 1 },
      end: { line: 2, col: 20 },
      extra: {
        message: 'Debug mode enabled',
        severity: 'INFO',
        metadata: {
          cwe: ['CWE-200: Exposure of Sensitive Information'],
        },
      },
    },
    {
      check_id: 'python.lang.security.hardcoded-secret',
      path: '/repo/src/a.py',
      start: { line: 2, col: 1 },
      end: { line: 2, col: 20 },
      extra: {
        message: 'Hardcoded secret',
        severity: 'WARNING',
        metadata: {
          severity: 'CRITICAL',
          owasp: ['A01:2021 - Broken Access Control'],
        },
        fingerprint: 'fp-secret-1',
      },
    },
  ],
};

test('buildSemgrepArgs builds default and custom argv with target last', () => {
  assert.deepEqual(buildSemgrepArgs({ target: 'src' }), [
    'scan', '--json', '--quiet', '--metrics', 'off', '--disable-version-check',
    '--config', 'p/security-audit', '--', 'src',
  ]);

  const args = buildSemgrepArgs({
    target: '/tmp/proj',
    configs: ['p/security-audit', 'rules/local.yml'],
    severity: ['ERROR', 'WARNING'],
    exclude: ['node_modules', '*.test.js'],
    maxTargetBytes: 1048576,
    metrics: 'on',
    extraArgs: ['--no-git-ignore', '--max-memory', '2048'],
  });
  assert.deepEqual(args, [
    'scan', '--json', '--quiet', '--metrics', 'on', '--disable-version-check',
    '--config', 'p/security-audit', '--config', 'rules/local.yml',
    '--severity', 'ERROR', '--severity', 'WARNING',
    '--exclude', 'node_modules', '--exclude', '*.test.js',
    '--max-target-bytes', '1048576',
    '--no-git-ignore', '--max-memory', '2048',
    '--', '/tmp/proj',
  ]);
  assert.equal(args.at(-1), '/tmp/proj');
  assert.equal(args.at(-2), '--');

  const scalar = buildSemgrepArgs({
    target: 'repo',
    configs: 'p/xss',
    severity: 'ERROR,WARNING',
    exclude: 'dist',
  });
  assert.deepEqual(scalar, [
    'scan', '--json', '--quiet', '--metrics', 'off', '--disable-version-check',
    '--config', 'p/xss',
    '--severity', 'ERROR,WARNING',
    '--exclude', 'dist',
    '--', 'repo',
  ]);

  // Empty config list falls back to the default registry config.
  assert.deepEqual(buildSemgrepArgs({ target: 'repo', configs: [] }), [
    'scan', '--json', '--quiet', '--metrics', 'off', '--disable-version-check',
    '--config', 'p/security-audit', '--', 'repo',
  ]);
});

test('buildSemgrepArgs terminates options with -- before a flag-like target', () => {
  const args = buildSemgrepArgs({
    target: '-weird-dir',
    extraArgs: ['--no-git-ignore'],
  });
  assert.deepEqual(args.slice(-2), ['--', '-weird-dir']);
  assert.equal(args.at(-1), '-weird-dir');
  assert.equal(args.at(-2), '--');
  assert.equal(args.indexOf('--'), args.length - 2);
  assert.equal(args.lastIndexOf('--no-git-ignore'), args.length - 3);
});

test('buildSemgrepArgs requires a target and SemgrepError carries status/command', () => {
  assert.throws(() => buildSemgrepArgs(), SemgrepError);
  assert.throws(() => buildSemgrepArgs({ target: '' }), SemgrepError);
  assert.throws(() => buildSemgrepArgs({ target: '   ' }), SemgrepError);

  const err = new SemgrepError('boom', { status: 2, command: 'semgrep' });
  assert.ok(err instanceof Error);
  assert.equal(err.name, 'SemgrepError');
  assert.equal(err.status, 2);
  assert.equal(err.command, 'semgrep');
});

test('parseSemgrepJson normalizes a realistic Semgrep JSON sample', () => {
  const { findings, errors } = parseSemgrepOutput(SAMPLE, { target: '/repo' });
  assert.equal(findings.length, 4);
  assert.deepEqual(findings.map((f) => `${f.severity}:${f.ruleId}`), [
    'critical:python.lang.security.hardcoded-secret',
    'high:python.lang.security.audit.eval-injection',
    'medium:javascript.lang.security.dom-xss',
    'low:python.lang.security.audit.debug',
  ]);

  const evalFinding = findings.find((f) => f.ruleId === 'python.lang.security.audit.eval-injection');
  assert.deepEqual(
    {
      tool: evalFinding.tool,
      file: evalFinding.file,
      line: evalFinding.line,
      endLine: evalFinding.endLine,
      severity: evalFinding.severity,
      message: evalFinding.message,
      category: evalFinding.category,
      cwe: evalFinding.cwe,
      owasp: evalFinding.owasp,
      confidence: evalFinding.confidence,
      fingerprint: evalFinding.fingerprint,
      snippet: evalFinding.snippet,
      fix: evalFinding.fix,
      references: evalFinding.references,
    },
    {
      tool: 'semgrep',
      file: 'src/app.py',
      line: 10,
      endLine: 12,
      severity: 'high',
      message: 'User input flows into eval()',
      category: 'security',
      cwe: ['CWE-95: Eval Injection'],
      owasp: ['A03:2021 - Injection'],
      confidence: 'HIGH',
      fingerprint: 'fp-eval-1',
      snippet: 'eval(req.query.cmd)',
      fix: 'ast.literal_eval(req.query.cmd)',
      references: ['https://owasp.org/Top10/A03_2021-Injection/'],
    },
  );
  assert.deepEqual(evalFinding.raw, SAMPLE.results[0]);

  const xss = findings.find((f) => f.ruleId === 'javascript.lang.security.dom-xss');
  assert.equal(xss.tool, 'semgrep');
  assert.equal(xss.file, 'src/util.js');
  assert.equal(xss.line, 5);
  assert.equal(xss.endLine, 5);
  assert.equal(xss.severity, 'medium');
  assert.equal(xss.message, 'DOM XSS');
  assert.equal(xss.category, 'injection');
  assert.deepEqual(xss.cwe, ['CWE-79: Cross-site Scripting']);
  assert.deepEqual(xss.owasp, ['A03:2021 - Injection']);
  assert.equal(xss.confidence, 'unknown');
  assert.equal(xss.fix, null);
  assert.deepEqual(xss.references, ['https://example.com/xss']);
  assert.match(xss.fingerprint, /^[0-9a-f]{32}$/);
  assert.equal(xss.snippet, 'el.innerHTML = location.hash;');

  const debug = findings.find((f) => f.ruleId === 'python.lang.security.audit.debug');
  assert.equal(debug.file, 'src/deep/logger.py');
  assert.equal(debug.severity, 'low');
  assert.equal(debug.category, 'CWE-200: Exposure of Sensitive Information');
  assert.deepEqual(debug.cwe, ['CWE-200: Exposure of Sensitive Information']);
  assert.deepEqual(debug.owasp, []);
  assert.equal(debug.confidence, 'unknown');
  assert.equal(debug.fix, null);
  assert.equal(debug.snippet, '');
  assert.equal(debug.endLine, 2);
  assert.match(debug.fingerprint, /^[0-9a-f]{32}$/);

  const secret = findings.find((f) => f.ruleId === 'python.lang.security.hardcoded-secret');
  assert.equal(secret.severity, 'critical');
  assert.equal(secret.category, 'A01:2021 - Broken Access Control');
  assert.deepEqual(secret.cwe, []);
  assert.equal(secret.fingerprint, 'fp-secret-1');

  assert.deepEqual(errors, [
    { type: 'timeout', message: 'Semgrep timed out on file', path: 'src/slow.py', level: 'error', code: 2 },
    { type: 'invalid_rule', message: 'Rule skipped', path: null, level: null },
  ]);
});

test('parseSemgrepJson accepts JSON strings and arrays; parseSemgrepOutput agrees', () => {
  const { findings } = parseSemgrepOutput(SAMPLE, { target: '/repo' });
  assert.deepEqual(parseSemgrepJson(JSON.stringify(SAMPLE), { target: '/repo' }), findings);
  assert.deepEqual(parseSemgrepOutput(JSON.stringify(SAMPLE), { target: '/repo' }).findings, findings);

  const fromArray = parseSemgrepJson([SAMPLE.results[0]], { target: '/repo' });
  assert.equal(fromArray.length, 1);
  assert.equal(fromArray[0].ruleId, 'python.lang.security.audit.eval-injection');

  assert.deepEqual(parseSemgrepOutput(null), { findings: [], errors: [] });
  assert.deepEqual(parseSemgrepOutput({ results: [] }), { findings: [], errors: [] });
});

test('parser tolerates missing fields and derives deterministic fingerprints', () => {
  const entries = [
    null,
    'not-an-object',
    42,
    {},
    { path: 'a.js', start: { line: 1 } },
    { check_id: 'rule.missing-path' },
    { check_id: 'rule.empty-path', path: '   ' },
    { check_id: 'rule.minimal', path: 'src/min.js' },
    { check_id: 'rule.full', path: 'src/full.js', start: { line: 3 }, end: { line: 4 }, extra: null },
    { check_id: 'rule.bad-end', path: 'src/end.js', start: { line: 5 }, end: { line: 2 } },
  ];
  const findings = parseSemgrepJson({ results: entries });
  assert.equal(findings.length, 3);

  const minimal = findings.find((f) => f.ruleId === 'rule.minimal');
  assert.equal(minimal.tool, 'semgrep');
  assert.equal(minimal.file, 'src/min.js');
  assert.equal(minimal.line, 0);
  assert.equal(minimal.endLine, null);
  assert.equal(minimal.severity, 'unknown');
  assert.equal(minimal.message, '');
  assert.equal(minimal.category, '');
  assert.deepEqual(minimal.cwe, []);
  assert.deepEqual(minimal.owasp, []);
  assert.equal(minimal.confidence, 'unknown');
  assert.equal(minimal.snippet, '');
  assert.equal(minimal.fix, null);
  assert.deepEqual(minimal.references, []);
  assert.match(minimal.fingerprint, /^[0-9a-f]{32}$/);
  assert.equal(minimal.raw, entries[7]);
  const again = parseSemgrepJson({ results: entries }).find((f) => f.ruleId === 'rule.minimal');
  assert.equal(minimal.fingerprint, again.fingerprint);

  const full = findings.find((f) => f.ruleId === 'rule.full');
  assert.equal(full.line, 3);
  assert.equal(full.endLine, 4);

  const badEnd = findings.find((f) => f.ruleId === 'rule.bad-end');
  assert.equal(badEnd.line, 5);
  assert.equal(badEnd.endLine, null);
});

test('parser sorts by severity rank then file and line', () => {
  const make = (ruleId, file, line, severity) => ({
    check_id: ruleId,
    path: file,
    start: { line },
    extra: { severity },
  });
  const findings = parseSemgrepJson([
    make('r-low', 'a.js', 1, 'LOW'),
    make('r-high-b', 'b.js', 5, 'ERROR'),
    make('r-high-a9', 'a.js', 9, 'ERROR'),
    make('r-high-a2', 'a.js', 2, 'ERROR'),
    make('r-crit', 'z.js', 1, 'CRITICAL'),
    make('r-unknown', 'a.js', 1, 'BOGUS'),
    make('r-medium', 'a.js', 3, 'WARNING'),
    make('r-info', 'a.js', 4, 'INFO'),
  ]);
  assert.deepEqual(findings.map((f) => f.ruleId), [
    'r-crit',
    'r-high-a2',
    'r-high-a9',
    'r-high-b',
    'r-medium',
    'r-low',
    'r-info',
    'r-unknown',
  ]);
});

test('parser caps findings at maxFindings and rejects invalid JSON strings', () => {
  const capped = parseSemgrepJson(SAMPLE, { target: '/repo', maxFindings: 2 });
  assert.deepEqual(capped.map((f) => f.ruleId), [
    'python.lang.security.hardcoded-secret',
    'python.lang.security.audit.eval-injection',
  ]);
  assert.deepEqual(parseSemgrepJson(SAMPLE, { target: '/repo', maxFindings: 0 }), []);
  assert.equal(parseSemgrepJson(SAMPLE, { target: '/repo', maxFindings: 999 }).length, 4);
  assert.equal(parseSemgrepOutput(SAMPLE, { target: '/repo', maxFindings: 1 }).findings.length, 1);

  assert.throws(() => parseSemgrepJson('{not json'), SemgrepError);
  assert.throws(() => parseSemgrepJson(''), SemgrepError);
  assert.throws(() => parseSemgrepOutput('   '), SemgrepError);
});

test('scanWithSemgrep runs the CLI with built args and returns normalized findings', () => {
  withTempDir((dir) => {
    const scanOutput = {
      version: '1.90.0',
      results: [
        {
          check_id: 'js.rule.one',
          path: path.join(dir, 'app.js'),
          start: { line: 4 },
          end: { line: 6 },
          extra: {
            message: 'found it',
            severity: 'ERROR',
            metadata: { category: 'security' },
            lines: 'eval(x)',
            fingerprint: 'fp1',
          },
        },
      ],
      errors: [],
    };
    const calls = [];
    const runner = (bin, args, opts) => {
      calls.push({ bin, args, opts });
      return { status: 0, stdout: JSON.stringify(scanOutput), stderr: '' };
    };
    const configs = ['p/security-audit', 'rules/local.yml'];
    const extraArgs = ['--no-git-ignore'];
    const result = scanWithSemgrep({
      target: dir,
      bin: 'semgrep-test',
      configs,
      severity: 'ERROR',
      exclude: ['node_modules'],
      maxTargetBytes: 500000,
      metrics: 'off',
      maxFindings: 5,
      timeoutMs: 5000,
      maxBuffer: 64 * 1024,
      extraArgs,
      runner,
    });

    assert.equal(calls.length, 1);
    assert.equal(calls[0].bin, 'semgrep-test');
    assert.deepEqual(calls[0].args, buildSemgrepArgs({
      target: dir,
      configs,
      severity: 'ERROR',
      exclude: ['node_modules'],
      maxTargetBytes: 500000,
      metrics: 'off',
      extraArgs,
    }));
    assert.equal(calls[0].args.at(-1), dir);
    assert.equal(calls[0].opts.encoding, 'utf8');
    assert.equal(calls[0].opts.timeout, 5000);
    assert.equal(calls[0].opts.maxBuffer, 64 * 1024);

    assert.equal(result.command, 'semgrep-test');
    assert.equal(typeof result.durationMs, 'number');
    assert.ok(result.durationMs >= 0);
    assert.deepEqual(result.errors, []);
    assert.equal(result.findings.length, 1);
    const [finding] = result.findings;
    assert.equal(finding.tool, 'semgrep');
    assert.equal(finding.ruleId, 'js.rule.one');
    assert.equal(finding.file, 'app.js');
    assert.equal(finding.line, 4);
    assert.equal(finding.endLine, 6);
    assert.equal(finding.severity, 'high');
    assert.equal(finding.category, 'security');
    assert.equal(finding.fingerprint, 'fp1');
    assert.deepEqual(finding.raw, scanOutput.results[0]);
  });
});

test('scanWithSemgrep accepts non-zero exit with valid JSON results', () => {
  withTempDir((dir) => {
    const runner = () => ({
      status: 1,
      stdout: JSON.stringify({
        results: [
          { check_id: 'py.a', path: 'a.py', start: { line: 1 }, extra: { severity: 'INFO', message: 'a' } },
          { check_id: 'py.b', path: 'b.py', start: { line: 2 }, extra: { severity: 'ERROR', message: 'b' } },
        ],
        errors: [{ type: 'parse_error', path: 'bad.py', message: 'could not parse' }],
      }),
      stderr: 'some warning',
    });
    const res = scanWithSemgrep({ target: dir, bin: 'semgrep-mock', runner });
    assert.equal(res.command, 'semgrep-mock');
    assert.deepEqual(res.findings.map((f) => f.ruleId), ['py.b', 'py.a']);
    assert.equal(res.errors.length, 1);
    assert.equal(res.errors[0].type, 'parse_error');
    assert.equal(res.errors[0].message, 'could not parse');
    assert.equal(res.errors[0].path, 'bad.py');

    // Non-zero with valid JSON but no results array is still a failure.
    assert.throws(
      () => scanWithSemgrep({
        target: dir,
        runner: () => ({ status: 1, stdout: JSON.stringify({ errors: [] }), stderr: 'rule config missing' }),
      }),
      (err) => {
        assert.ok(err instanceof SemgrepError);
        assert.equal(err.status, 1);
        assert.match(err.message, /exit 1/);
        assert.match(err.message, /rule config missing/);
        return true;
      },
    );
  });
});

test('scanWithSemgrep throws SemgrepError on non-zero exit with invalid JSON or stderr', () => {
  withTempDir((dir) => {
    assert.throws(
      () => scanWithSemgrep({
        target: dir,
        bin: 'semgrep-mock',
        runner: () => ({ status: 2, stdout: 'this is not json', stderr: 'Invalid rule schema: boom' }),
      }),
      (err) => {
        assert.ok(err instanceof SemgrepError);
        assert.equal(err.name, 'SemgrepError');
        assert.equal(err.status, 2);
        assert.equal(err.command, 'semgrep-mock');
        assert.match(err.message, /exit 2/);
        assert.match(err.message, /Invalid rule schema: boom/);
        assert.match(err.stderr, /Invalid rule schema/);
        return true;
      },
    );

    assert.throws(
      () => scanWithSemgrep({
        target: dir,
        runner: () => ({ status: 127, stdout: '', stderr: 'semgrep: command not found' }),
      }),
      (err) => err instanceof SemgrepError
        && /command not found/.test(err.message)
        && /pip install semgrep/.test(err.message),
    );

    // Exit 0 with invalid or missing JSON still throws.
    assert.throws(
      () => scanWithSemgrep({
        target: dir,
        runner: () => ({ status: 0, stdout: '{bad', stderr: 'noise' }),
      }),
      (err) => err instanceof SemgrepError && /invalid JSON/.test(err.message),
    );
    assert.throws(
      () => scanWithSemgrep({
        target: dir,
        runner: () => ({ status: 0, stdout: '', stderr: '' }),
      }),
      (err) => err instanceof SemgrepError && /no JSON output/.test(err.message),
    );
  });
});

test('scanWithSemgrep reports missing binary and timeout paths with install hints', () => {
  withTempDir((dir) => {
    const enoent = Object.assign(new Error('spawnSync semgrep-missing ENOENT'), { code: 'ENOENT' });
    assert.throws(
      () => scanWithSemgrep({
        target: dir,
        bin: 'semgrep-missing',
        runner: () => ({ status: null, stdout: '', stderr: '', error: enoent }),
      }),
      (err) => {
        assert.ok(err instanceof SemgrepError);
        assert.equal(err.code, 'ENOENT');
        assert.equal(err.command, 'semgrep-missing');
        assert.match(err.message, /pip install semgrep/);
        assert.match(err.message, /brew install semgrep/);
        return true;
      },
    );

    const thrown = Object.assign(new Error('no such file'), { code: 'ENOENT' });
    assert.throws(
      () => scanWithSemgrep({
        target: dir,
        bin: 'semgrep-throw',
        runner: () => { throw thrown; },
      }),
      (err) => err instanceof SemgrepError
        && err.command === 'semgrep-throw'
        && /pip install semgrep/.test(err.message),
    );

    const timedOut = Object.assign(new Error('spawnSync semgrep ETIMEDOUT'), { code: 'ETIMEDOUT' });
    assert.throws(
      () => scanWithSemgrep({
        target: dir,
        bin: 'semgrep-slow',
        timeoutMs: 1234,
        runner: () => ({ status: null, stdout: '', stderr: 'partial output', error: timedOut }),
      }),
      (err) => {
        assert.ok(err instanceof SemgrepError);
        assert.equal(err.code, 'ETIMEDOUT');
        assert.equal(err.command, 'semgrep-slow');
        assert.match(err.message, /timed out after 1234ms/);
        return true;
      },
    );
  });
});

test('scanWithSemgrep validates the target and resolves bin from option or env', () => {
  const missing = path.join(os.tmpdir(), `mvbounty-semgrep-missing-target-${process.pid}-${Date.now()}`);
  let called = false;
  const noopRunner = () => {
    called = true;
    return { status: 0, stdout: '{"results":[]}', stderr: '' };
  };
  assert.throws(
    () => scanWithSemgrep({ target: missing, runner: noopRunner }),
    (err) => err instanceof SemgrepError && /does not exist/.test(err.message),
  );
  assert.equal(called, false);
  assert.throws(() => scanWithSemgrep({ target: '', runner: noopRunner }), SemgrepError);
  assert.throws(() => scanWithSemgrep({ runner: noopRunner }), SemgrepError);
  assert.throws(() => scanWithSemgrep(), SemgrepError);

  const saved = process.env.SEMGREP_BIN;
  try {
    delete process.env.SEMGREP_BIN;
    withTempDir((dir) => {
      const seen = [];
      const mock = (bin, args, opts) => {
        seen.push({ bin, args, opts });
        return { status: 0, stdout: '{"results":[]}', stderr: '' };
      };

      const first = scanWithSemgrep({ target: dir, runner: mock });
      assert.equal(seen[0].bin, 'semgrep');
      assert.equal(first.command, 'semgrep');
      assert.deepEqual(first.findings, []);

      process.env.SEMGREP_BIN = 'env-semgrep';
      const second = scanWithSemgrep({ target: dir, runner: mock });
      assert.equal(seen[1].bin, 'env-semgrep');
      assert.equal(second.command, 'env-semgrep');

      const third = scanWithSemgrep({ target: dir, bin: 'opt-semgrep', runner: mock });
      assert.equal(seen[2].bin, 'opt-semgrep');
      assert.equal(third.command, 'opt-semgrep');

      // Empty string falls back to the env var.
      scanWithSemgrep({ target: dir, bin: '', runner: mock });
      assert.equal(seen[3].bin, 'env-semgrep');

      // cwd is forwarded and used for relative target resolution.
      const parent = path.dirname(dir);
      scanWithSemgrep({ target: path.basename(dir), cwd: parent, runner: mock });
      assert.equal(seen[4].opts.cwd, parent);
      assert.equal(seen[4].args.at(-1), path.basename(dir));
    });
  } finally {
    if (saved === undefined) delete process.env.SEMGREP_BIN;
    else process.env.SEMGREP_BIN = saved;
  }
});

test('isInstalled probes --version via injected runner and resolves bin from env', () => {
  const calls = [];
  const runner = (bin, args, opts) => {
    calls.push({ bin, args, opts });
    return { status: 0, stdout: '1.90.0\n', stderr: '' };
  };
  assert.equal(isInstalled({ bin: 'semgrep-test', runner }), true);
  assert.equal(calls[0].bin, 'semgrep-test');
  assert.deepEqual(calls[0].args, ['--version']);
  assert.equal(calls[0].opts.encoding, 'utf8');

  assert.equal(isInstalled({ bin: 'x', runner: () => ({ status: 1, stdout: '', stderr: 'nope' }) }), false);
  assert.equal(isInstalled({ bin: 'x', runner: () => ({ status: null, error: new Error('ENOENT') }) }), false);
  assert.equal(isInstalled({ bin: 'x', runner: () => null }), false);
  assert.equal(isInstalled({ bin: 'x', runner: () => { throw new Error('boom'); } }), false);

  const saved = process.env.SEMGREP_BIN;
  try {
    process.env.SEMGREP_BIN = 'env-semgrep';
    const seen = [];
    const envRunner = (bin) => {
      seen.push(bin);
      return { status: 0, stdout: '', stderr: '' };
    };
    assert.equal(isInstalled({ runner: envRunner }), true);
    assert.equal(seen[0], 'env-semgrep');
    assert.equal(isInstalled({ bin: 'opt-semgrep', runner: envRunner }), true);
    assert.equal(seen[1], 'opt-semgrep');
  } finally {
    if (saved === undefined) delete process.env.SEMGREP_BIN;
    else process.env.SEMGREP_BIN = saved;
  }

  // Real spawnSync path against a binary that cannot exist.
  assert.equal(isInstalled({ bin: 'mvbounty-no-such-semgrep-binary' }), false);
});

test('default export exposes the provider surface', () => {
  assert.equal(semgrepDefault.scanWithSemgrep, scanWithSemgrep);
  assert.equal(semgrepDefault.parseSemgrepJson, parseSemgrepJson);
  assert.equal(semgrepDefault.parseSemgrepOutput, parseSemgrepOutput);
  assert.equal(semgrepDefault.buildSemgrepArgs, buildSemgrepArgs);
  assert.equal(semgrepDefault.isInstalled, isInstalled);
  assert.equal(semgrepDefault.SemgrepError, SemgrepError);
});
