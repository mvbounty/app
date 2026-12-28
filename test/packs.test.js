import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DEFAULT_PACKS_DIR, loadPackEntries } from '../src/packs.js';

const ALLOWED_CATEGORIES = new Set([
  'injection',
  'access-control',
  'deserialization',
  'path-traversal',
  'ssrf',
  'xxe',
  'auth',
  'crypto',
  'redirect',
  'csrf',
  'xss',
  'secrets',
  'upload',
  'ssti',
  'session',
]);

function sampleEntry(overrides = {}) {
  return {
    id: 'pack-test-sample',
    language: 'Java',
    class: 'test-class',
    category: 'injection',
    root_cause: 'root cause',
    trigger: 'trigger',
    guard_missing: 'guard missing',
    fix_example: 'fix example',
    trap: 'trap',
    provenance: { source: 'curated', note: 'Original generalised pattern for mvbounty.' },
    ...overrides,
  };
}

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-packs-'));
}

test('loads the curated Java/.NET/Ruby pack with normalized entries', () => {
  const allEntries = loadPackEntries();
  const entries = allEntries.filter((entry) => entry.pack === 'java-dotnet-ruby.jsonl');
  assert.ok(entries.length >= 24, `expected >= 24 curated entries, got ${entries.length}`);
  assert.ok(
    allEntries.some((entry) => entry.pack === 'claude-bughunter.jsonl'),
    'expected the Claude-BugHunter pack to load alongside the curated pack',
  );
  assert.equal(DEFAULT_PACKS_DIR, path.resolve(DEFAULT_PACKS_DIR));

  const byLanguage = {};
  for (const entry of entries) {
    byLanguage[entry.language] = (byLanguage[entry.language] ?? 0) + 1;
  }
  assert.ok((byLanguage.Java ?? 0) >= 8, `Java count: ${byLanguage.Java}`);
  assert.ok((byLanguage['C#'] ?? 0) >= 8, `C# count: ${byLanguage['C#']}`);
  assert.ok((byLanguage.Ruby ?? 0) >= 8, `Ruby count: ${byLanguage.Ruby}`);

  const ids = new Set(entries.map((e) => e.id));
  assert.equal(ids.size, entries.length, 'ids must be unique');
  for (const entry of entries) {
    assert.equal(entry.bank, 'pack');
    assert.equal(entry.source, 'pack');
    assert.equal(entry.pack, 'java-dotnet-ruby.jsonl');
    assert.equal(entry.example, '');
    for (const field of ['id', 'language', 'category', 'class', 'rootCause', 'trigger', 'guardMissing', 'fixExample', 'trap']) {
      assert.equal(typeof entry[field], 'string', `${entry.id}.${field} must be a string`);
      assert.ok(entry[field].trim().length > 0, `${entry.id}.${field} must be non-empty`);
    }
    assert.ok(ALLOWED_CATEGORIES.has(entry.category), `${entry.id}: unexpected category ${entry.category}`);
    assert.equal(typeof entry.provenance, 'object');
    assert.equal(entry.provenance.source, 'curated');
    assert.ok(entry.provenance.note.length > 0);
  }

  const sortedIds = [...entries].map((e) => e.id).sort((a, b) => a.localeCompare(b));
  assert.deepEqual(entries.map((e) => e.id), sortedIds);
});

test('covers the expected Java, C# and Ruby pattern classes', () => {
  const entries = loadPackEntries().filter((entry) => entry.pack === 'java-dotnet-ruby.jsonl');
  const classes = new Set(entries.map((e) => `${e.language}:${e.class}`));
  for (const expected of [
    'Java:spring-spel-injection',
    'Java:spring-data-binding-rce',
    'Java:spring-sql-jpql-concat',
    'Java:spring-security-permitall',
    'Java:spring-file-download-traversal',
    'Java:spring-resttemplate-ssrf',
    'Java:objectinputstream-deserialization',
    'Java:log4j-jndi-lookup',
    'C#:efcore-raw-sql-concat',
    'C#:aspnet-staticfile-traversal',
    'C#:aspnet-viewstate-deserialization',
    'C#:binaryformatter-deserialization',
    'C#:razor-ssti',
    'C#:aspnet-html-raw-xss',
    'C#:aspnet-authorize-missing-idor',
    'C#:aspnet-xxe-dtdprocessing',
    'C#:dotnet-httpclient-ssrf',
    'Ruby:rails-erb-render-ssti',
    'Ruby:rails-find-by-sql-concat',
    'Ruby:rails-where-interpolation',
    'Ruby:rails-mass-assignment',
    'Ruby:rails-send-file-traversal',
    'Ruby:rails-yaml-load-deserialization',
    'Ruby:rails-open-redirect',
    'Ruby:rails-csrf-skip',
    'Ruby:ruby-symbol-dos',
  ]) {
    assert.ok(classes.has(expected), `missing pattern class ${expected}`);
  }
});

test('invalid JSON line throws with file:line', () => {
  const dir = tempDir();
  const file = path.join(dir, 'broken.jsonl');
  fs.writeFileSync(file, `${JSON.stringify(sampleEntry())}\n{not json}\n`);
  assert.throws(() => loadPackEntries(dir), /broken\.jsonl:2: invalid JSON/);
});

test('missing required field throws with file:line', () => {
  const dir = tempDir();
  const file = path.join(dir, 'missing.jsonl');
  const entry = sampleEntry();
  delete entry.trap;
  fs.writeFileSync(file, `${JSON.stringify(entry)}\n`);
  assert.throws(() => loadPackEntries(dir), /missing\.jsonl:1: missing required field "trap"/);
});

test('empty field and bad provenance are rejected', () => {
  const dir = tempDir();
  const file = path.join(dir, 'empty.jsonl');
  fs.writeFileSync(file, `${JSON.stringify(sampleEntry({ category: '  ' }))}\n`);
  assert.throws(() => loadPackEntries(dir), /empty\.jsonl:1: missing required field "category"/);

  fs.writeFileSync(file, `${JSON.stringify(sampleEntry({ provenance: {} }))}\n`);
  assert.throws(() => loadPackEntries(dir), /empty\.jsonl:1: missing required field "provenance"/);
});

test('duplicate ids across files throw', () => {
  const dir = tempDir();
  fs.writeFileSync(path.join(dir, 'a.jsonl'), `${JSON.stringify(sampleEntry({ id: 'pack-dup' }))}\n`);
  fs.writeFileSync(path.join(dir, 'b.jsonl'), `${JSON.stringify(sampleEntry({ id: 'pack-dup' }))}\n`);
  assert.throws(() => loadPackEntries(dir), /duplicate id "pack-dup"/);
});

test('blank lines are skipped, entries are normalized and sorted by id', () => {
  const dir = tempDir();
  fs.writeFileSync(
    path.join(dir, 'z.jsonl'),
    `\n${JSON.stringify(sampleEntry({ id: 'pack-b', language: 'Ruby' }))}\n\n`,
  );
  fs.writeFileSync(path.join(dir, 'a.jsonl'), `${JSON.stringify(sampleEntry({ id: 'pack-a', language: 'C#' }))}\n`);
  const entries = loadPackEntries(dir);
  assert.deepEqual(entries.map((e) => e.id), ['pack-a', 'pack-b']);
  assert.equal(entries[0].pack, 'a.jsonl');
  assert.equal(entries[0].bank, 'pack');
  assert.equal(entries[0].rootCause, 'root cause');
  assert.equal(entries[0].example, '');
  assert.equal(entries[1].pack, 'z.jsonl');
});

test('missing packs directory returns an empty list', () => {
  const dir = tempDir();
  assert.deepEqual(loadPackEntries(path.join(dir, 'does-not-exist')), []);
});
