import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  domainsFromProgram,
  languageFromPath,
  runPoc,
  runPocFile,
} from '../src/poc.js';

test('domainsFromProgram normalizes wildcard, plain, punycode and skips invalid entries', () => {
  const program = {
    scope: {
      in: [
        '*.Example.COM',
        'api.example.com',
        'API.EXAMPLE.COM',
        '  *.Space.Example  ',
        'https://url.example.com',
        'path.example.com/api',
        'port.example.com:8443',
        '10.0.0.0/8',
        '*',
        '',
        'bad host.test',
        '*.sub.example.org',
        'xn--bcher-kva.example',
        'localhost',
        'api.*.example.com',
        'trailing-dot.example.com.',
        '-bad.example.com',
        'under_score.example.com',
      ],
    },
  };
  assert.deepEqual(domainsFromProgram(program), [
    '*.example.com',
    '*.space.example',
    '*.sub.example.org',
    'api.example.com',
    'localhost',
    'trailing-dot.example.com',
    'xn--bcher-kva.example',
  ]);
});

test('domainsFromProgram tolerates string scope entries and missing programs', () => {
  assert.deepEqual(
    domainsFromProgram({ scope: { in: '*.A.test, api.a.test\nhttps://b.test' } }),
    ['*.a.test', 'api.a.test'],
  );
  assert.deepEqual(domainsFromProgram({ scope: { in: [null, 42, 'ok.test'] } }), ['ok.test']);
  assert.deepEqual(domainsFromProgram({}), []);
  assert.deepEqual(domainsFromProgram(null), []);
  assert.deepEqual(domainsFromProgram({ scope: { in: 123 } }), []);
});

test('languageFromPath maps supported E2B languages and returns null otherwise', () => {
  assert.equal(languageFromPath('poc.py'), 'python');
  assert.equal(languageFromPath('/tmp/POC.PY'), 'python');
  assert.equal(languageFromPath('x.js'), 'javascript');
  assert.equal(languageFromPath('x.mjs'), 'javascript');
  assert.equal(languageFromPath('x.cjs'), 'javascript');
  assert.equal(languageFromPath('x.sh'), 'bash');
  assert.equal(languageFromPath('x.bash'), 'bash');
  assert.equal(languageFromPath('x.ts'), null);
  assert.equal(languageFromPath('x.rb'), null);
  assert.equal(languageFromPath('README'), null);
  assert.equal(languageFromPath(null), null);
});

test('runPoc merges program scope and allowedDomains into egress allowlist', async () => {
  const calls = [];
  const e2b = {
    async runPoC(options) {
      calls.push(options);
      return { sandboxId: 'sbx_1', stdout: 'ok\n', stderr: '', exitCode: 0 };
    },
  };
  const result = await runPoc({
    e2b,
    code: 'print(1)',
    language: 'python',
    program: { scope: { in: ['*.Example.com', 'api.example.com'] } },
    allowedDomains: [' CDN.Example.com ', '*.extra.test'],
    timeoutMs: 5000,
    templateId: 'poc-tpl',
    envVars: { FOO: 'bar' },
  });

  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0], {
    code: 'print(1)',
    language: 'python',
    allowInternet: false,
    allowedDomains: ['*.example.com', '*.extra.test', 'api.example.com', 'cdn.example.com'],
    timeoutMs: 5000,
    templateId: 'poc-tpl',
    envVars: { FOO: 'bar' },
  });
  assert.deepEqual(result, {
    sandboxId: 'sbx_1',
    stdout: 'ok\n',
    stderr: '',
    exitCode: 0,
    egress: {
      allowInternet: false,
      allowedDomains: ['*.example.com', '*.extra.test', 'api.example.com', 'cdn.example.com'],
    },
  });
});

test('runPoc omits undefined optional fields and defaults language', async () => {
  let captured;
  const e2b = {
    async runPoC(options) {
      captured = options;
      return { stdout: '' };
    },
  };
  const result = await runPoc({ e2b, code: 'print(1)' });
  assert.deepEqual(captured, {
    code: 'print(1)',
    language: 'python',
    allowInternet: false,
    allowedDomains: [],
  });
  assert.equal('timeoutMs' in captured, false);
  assert.equal('templateId' in captured, false);
  assert.equal('envVars' in captured, false);
  assert.deepEqual(result.egress, { allowInternet: false, allowedDomains: [] });
});

test('runPoc allowInternet true with empty domains reports internet egress', async () => {
  let captured;
  const e2b = {
    async runPoC(options) {
      captured = options;
      return { stdout: 'net' };
    },
  };
  const result = await runPoc({ e2b, code: 'print(1)', allowInternet: true });
  assert.equal(captured.allowInternet, true);
  assert.deepEqual(captured.allowedDomains, []);
  assert.deepEqual(result.egress, { allowInternet: true, allowedDomains: [] });
});

test('runPoc rejects invalid explicit allowedDomains and keeps wildcard scope entries', async () => {
  const e2b = { async runPoC() { return { stdout: '' }; } };
  await assert.rejects(
    () => runPoc({ e2b, code: 'print(1)', allowedDomains: ['bad host', 'https://x.test'] }),
    /invalid egress domain\(s\): bad host, https:\/\/x\.test/,
  );
  let captured;
  const capture = { async runPoC(options) { captured = options; return { stdout: '' }; } };
  const result = await runPoc({
    e2b: capture,
    code: 'print(1)',
    program: { scope: { in: ['*.acme.test', 'api.acme.test'] } },
  });
  assert.deepEqual(captured.allowedDomains, ['*.acme.test', 'api.acme.test']);
  assert.equal(result.egress.allowInternet, false);
});

test('runPoc requires an e2b client with runPoC()', async () => {
  await assert.rejects(() => runPoc({ code: 'print(1)' }), /runPoC/);
  await assert.rejects(() => runPoc({ e2b: {}, code: 'print(1)' }), /runPoC/);
});

test('runPoc propagates errors from the e2b client', async () => {
  const e2b = {
    async runPoC() {
      throw new Error('sandbox exploded');
    },
  };
  await assert.rejects(() => runPoc({ e2b, code: 'print(1)' }), /sandbox exploded/);
});

test('runPocFile reads code, infers language and delegates to runPoc', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'mvbounty-poc-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const pyFile = join(dir, 'check.py');
  writeFileSync(pyFile, 'print("poc")\n');

  const calls = [];
  const e2b = {
    async runPoC(options) {
      calls.push(options);
      return { sandboxId: 'sbx_file', stdout: 'poc\n', exitCode: 0 };
    },
  };

  const result = await runPocFile(pyFile, {
    e2b,
    program: { scope: { in: ['api.example.com'] } },
  });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].code, 'print("poc")\n');
  assert.equal(calls[0].language, 'python');
  assert.deepEqual(calls[0].allowedDomains, ['api.example.com']);
  assert.equal(result.sandboxId, 'sbx_file');
  assert.deepEqual(result.egress, { allowInternet: false, allowedDomains: ['api.example.com'] });
});

test('runPocFile honours explicit language and defaults unknown extensions to python', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'mvbounty-poc-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const jsFile = join(dir, 'check.mjs');
  writeFileSync(jsFile, 'console.log(1)\n');
  const unknownFile = join(dir, 'check.rb');
  writeFileSync(unknownFile, 'puts 1\n');

  const calls = [];
  const e2b = {
    async runPoC(options) {
      calls.push(options);
      return {};
    },
  };

  await runPocFile(jsFile, { e2b });
  assert.equal(calls[0].language, 'javascript');

  await runPocFile(jsFile, { e2b, language: 'bash' });
  assert.equal(calls[1].language, 'bash');

  await runPocFile(unknownFile, { e2b });
  assert.equal(calls[2].language, 'python');
});

test('runPocFile throws a clear error for missing or unreadable files', async () => {
  const e2b = {
    async runPoC() {
      return {};
    },
  };
  await assert.rejects(
    () => runPocFile('/nonexistent/path/poc.py', { e2b }),
    /failed to read PoC file/,
  );
  await assert.rejects(() => runPocFile('', { e2b }), /requires a file path/);
  await assert.rejects(() => runPocFile('/nonexistent/path/poc.py'), /failed to read PoC file/);
});
