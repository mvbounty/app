import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chunkLines, createScanner, formatScan, languageForFile, scanRepo } from '../src/scan.js';
import { loadBanks } from '../src/banks.js';

function writeJson(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(value, null, 2));
}

function makeFixture() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-scan-'));
  const dataDir = path.join(root, 'data');
  const packsDir = path.join(root, 'packs');
  const repoDir = path.join(root, 'repo');
  fs.mkdirSync(repoDir, { recursive: true });

  writeJson(path.join(dataDir, 'bug-bank', 'pb-exec-injection.json'), {
    id: 'pb-test-exec-injection',
    language: 'JavaScript',
    category: 'injection',
    class: 'command-injection',
    root_cause: 'User input interpolated into a shell command passed to child_process exec enables command injection.',
    trigger: 'Request query parameter concatenated into an exec template string.',
    guard_missing: 'Pass arguments as an array to execFile without shell interpolation.',
    fix_example: "execFile('ping', ['-c', '1', host])",
    example: 'exec(`ping -c 1 ${req.query.host}`)',
    trap: 'Not a bug when the host is validated against a fixed allowlist.',
  });
  writeJson(path.join(dataDir, 'bug-bank', 'pb-path-traversal.json'), {
    id: 'pb-test-path-traversal',
    language: 'JavaScript',
    category: 'path-traversal',
    class: 'path-traversal',
    root_cause: 'User controlled filename joined to a base directory without normalization allows path traversal and arbitrary file read.',
    trigger: 'Request query name passed to path.join then sendFile.',
    guard_missing: 'Resolve the path and verify it stays inside the allowed base directory.',
    fix_example: "const full = path.resolve(base, name); if (!full.startsWith(base + path.sep)) reject();",
    example: "res.sendFile(path.join('/var/data', req.query.name))",
    trap: 'Not a bug when the filename is whitelisted.',
  });
  writeJson(path.join(dataDir, 'bug-bank', 'pb-java-sql.json'), {
    id: 'pb-test-java-sql',
    language: 'Java',
    category: 'injection',
    class: 'sql-injection',
    root_cause: 'User input concatenated into a SQL query string enables SQL injection.',
    trigger: 'Request parameter concatenated into jdbcTemplate query string.',
    guard_missing: 'Use prepared statement parameters instead of string concatenation.',
    fix_example: 'jdbcTemplate.query("SELECT * FROM users WHERE name = ?", name)',
    example: 'String sql = "SELECT * FROM users WHERE name = \'" + q + "\'";',
    trap: 'Not a bug when the value is a trusted constant.',
  });
  writeJson(path.join(dataDir, 'sec-bank', 'data', 'patterns.jsonl'), '');
  fs.mkdirSync(path.join(dataDir, 'sec-bank', 'data'), { recursive: true });
  fs.writeFileSync(
    path.join(dataDir, 'sec-bank', 'data', 'patterns.jsonl'),
    `${JSON.stringify({
      id: 'sec-test-sql-injection',
      language: 'Unknown',
      category: 'injection',
      class: 'sql-injection',
      root_cause: 'Raw user input interpolated into an SQL query string causes SQL injection.',
      trigger: 'SQL query built by concatenating request parameter.',
      guard_missing: 'Use parameterized queries.',
      fix_example: 'SELECT * FROM users WHERE id = ?',
      example: "db.query('SELECT * FROM t WHERE id=' + req.query.id)",
      trap: 'Not a bug when input is cast to an integer.',
    })}\n`,
  );
  fs.writeFileSync(
    path.join(repoDir, 'app.js'),
    [
      "import { exec } from 'node:child_process';",
      'function ping(req, res) {',
      '  const host = req.query.host;',
      '  exec(`ping -c 1 ${req.query.host}`, (err, stdout) => {',
      '    res.send(stdout);',
      '  });',
      '}',
      'function download(req, res) {',
      "  const file = path.join('/var/data', req.query.name);",
      '  res.sendFile(file);',
      '}',
      '',
    ].join('\n'),
  );
  fs.writeFileSync(path.join(repoDir, 'notes.md'), '# not code\n');
  return { root, dataDir, packsDir, repoDir };
}

const fixture = makeFixture();
const banks = loadBanks({ dataDir: fixture.dataDir, packsDir: fixture.packsDir });

test('languageForFile maps known extensions and skips others', () => {
  assert.equal(languageForFile('src/app.js'), 'JavaScript');
  assert.equal(languageForFile('src/app.ts'), 'TypeScript');
  assert.equal(languageForFile('main.py'), 'Python');
  assert.equal(languageForFile('Service.java'), 'Java');
  assert.equal(languageForFile('README.md'), null);
  assert.equal(languageForFile('package.json'), null);
});

test('chunkLines returns overlapping windows with 1-based line numbers', () => {
  const text = Array.from({ length: 10 }, (_, i) => `line ${i + 1}`).join('\n');
  const chunks = chunkLines(text, { chunkLines: 4, stride: 2 });
  assert.ok(chunks.length > 1);
  assert.equal(chunks[0].startLine, 1);
  assert.equal(chunks[0].endLine, 4);
  assert.equal(chunks[1].startLine, 3);
  assert.equal(chunks[1].endLine, 6);
  assert.equal(chunks[0].lines[0].line, 1);
  assert.equal(chunks[0].lines[3].line, 4);
  assert.deepEqual(chunkLines('   \n\n').length, 0);
});

test('scanText finds the command injection pattern at the exec line', () => {
  const scanner = createScanner(banks);
  const source = fs.readFileSync(path.join(fixture.repoDir, 'app.js'), 'utf8');
  const hits = scanner.scanText(source, { file: 'app.js', minScore: 0.2, perFile: 5 });
  assert.ok(hits.length > 0);
  const execHit = hits.find((hit) => hit.pattern.id === 'pb-test-exec-injection');
  assert.ok(execHit, `expected exec pattern in ${hits.map((h) => h.pattern.id)}`);
  assert.equal(execHit.file, 'app.js');
  assert.equal(execHit.line, 4);
  assert.match(execHit.snippet, /exec\(/);
  assert.ok(execHit.score >= 0.2);
  // Java-only pattern must not be retrieved for a JavaScript file.
  assert.ok(!hits.some((hit) => hit.pattern.id === 'pb-test-java-sql'));
});

test('scanRepo scans code files, skips non-code, honors filters and top', () => {
  const result = scanRepo(fixture.repoDir, {
    dataDir: fixture.dataDir,
    packsDir: fixture.packsDir,
    banks,
    top: 5,
    perFile: 2,
    minScore: 0.2,
  });
  assert.equal(result.stats.files, 2);
  assert.equal(result.stats.scannedFiles, 1);
  assert.equal(result.stats.skippedFiles, 1);
  assert.ok(result.findings.length > 0);
  assert.ok(result.findings.length <= 5);
  assert.ok(result.findings.every((f) => f.file === 'app.js'));
  assert.ok(result.stats.durationMs >= 0);

  const injectionOnly = scanRepo(fixture.repoDir, {
    banks,
    category: 'injection',
    minScore: 0.2,
  });
  assert.ok(injectionOnly.findings.length > 0);
  assert.ok(injectionOnly.findings.every((f) => f.pattern.category === 'injection'));

  const nonCodeOnly = scanRepo(fixture.repoDir, { banks, language: 'java' });
  assert.equal(nonCodeOnly.stats.scannedFiles, 0);
  assert.equal(nonCodeOnly.findings.length, 0);
});

test('scanRepo handles a single file target and empty data', () => {
  const file = path.join(fixture.repoDir, 'app.js');
  const result = scanRepo(file, { banks, minScore: 0.2 });
  assert.equal(result.stats.files, 1);
  assert.ok(result.findings.length > 0);
  assert.equal(result.findings[0].file, 'app.js');

  const emptyRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-scan-empty-'));
  assert.throws(() => scanRepo(fixture.repoDir, { dataDir: emptyRoot, packsDir: path.join(emptyRoot, 'packs') }), /bank data not found/);
});

test('formatScan renders a summary and candidate rows', () => {
  const result = scanRepo(fixture.repoDir, { banks, minScore: 0.2, top: 2 });
  const text = formatScan(result);
  assert.match(text, /^scanned 1 files/);
  assert.match(text, /pb-test-/);
  const empty = formatScan({ findings: [], stats: { scannedFiles: 0, skippedFiles: 0, chunks: 0, candidates: 0, durationMs: 1 } });
  assert.match(empty, /No candidates\./);
});

test('TypeScript files also retrieve JavaScript bank patterns', () => {
  const scanner = createScanner(banks);
  const source = fs.readFileSync(path.join(fixture.repoDir, 'app.js'), 'utf8');
  const hits = scanner.scanText(source, { file: 'app.ts', minScore: 0.2, perFile: 5 });
  assert.ok(hits.some((hit) => hit.pattern.id === 'pb-test-exec-injection'));
});
