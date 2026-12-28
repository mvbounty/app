import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { loadPackEntries } from '../src/packs.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PACK_FILE = 'claude-bughunter.jsonl';
const SOURCE_DIR = path.join(REPO_ROOT, 'imports', 'claude-bughunter');
const SCRIPT = path.join(REPO_ROOT, 'scripts', 'extract-claude-bughunter.mjs');

const ALLOWED_CATEGORIES = new Set([
  'access-control',
  'api-contract',
  'auth',
  'concurrency',
  'cors',
  'crypto',
  'csrf',
  'data-integrity',
  'deserialization',
  'dos',
  'error-handling',
  'header-trust',
  'info-leak',
  'injection',
  'path-traversal',
  'rate-limit',
  'redirect',
  'resource-lifecycle',
  'secrets',
  'security',
  'session',
  'ssrf',
  'ssti',
  'supply-chain',
  'tls',
  'ui-state',
  'upload',
  'xss',
  'xxe',
]);

const EXPECTED_CLASSES = [
  'aspnet',
  'ato',
  'auth-bypass',
  'brute-force',
  'business-logic',
  'cache-poison',
  'captcha-bypass',
  'cicd',
  'clickjacking',
  'cloud-misconfig',
  'cors',
  'csrf',
  'deserialization',
  'dom',
  'file-upload',
  'forgot-password',
  'graphql',
  'grpc',
  'host-header',
  'html-injection',
  'http-smuggling',
  'idor',
  'jwt-crypto',
  'k8s',
  'laravel',
  'ldap',
  'lfi',
  'llm-ai',
  'mfa-bypass',
  'nodejs',
  'nosqli',
  'oauth',
  'open-redirect',
  'race-condition',
  'rce',
  'saml',
  'session',
  'sharepoint',
  'source-leak',
  'springboot',
  'sqli',
  'ssrf',
  'ssti',
  'subdomain',
  'tls-network',
  'websocket',
  'xss',
  'xxe',
];

const EXPECTED_KINDS = new Set([
  'pattern-library',
  'cited-example',
  'anti-pattern',
  'pattern-n',
  'disclosed-report',
]);

const entries = loadPackEntries().filter((entry) => entry.pack === PACK_FILE);
const REQUIRED_FIELDS = ['id', 'language', 'class', 'category', 'rootCause', 'trigger', 'guardMissing', 'fixExample', 'trap'];

test('loads the Claude-BugHunter pack with unique, sorted, well-formed entries', () => {
  assert.ok(entries.length >= 500, `expected >= 500 entries, got ${entries.length}`);

  const ids = entries.map((entry) => entry.id);
  assert.equal(new Set(ids).size, ids.length, 'ids must be unique');
  assert.deepEqual(ids, [...ids].sort((a, b) => a.localeCompare(b)), 'entries must be sorted by id');

  for (const entry of entries) {
    assert.equal(entry.bank, 'pack');
    assert.equal(entry.source, 'pack');
    assert.equal(entry.id.startsWith('pack-cbh-'), true, `${entry.id}: id must start with pack-cbh-`);
    assert.match(entry.id, /^pack-cbh-[a-z0-9]+(?:-[a-z0-9]+)*$/, `${entry.id}: invalid id format`);
    assert.ok(entry.id.length <= 72, `${entry.id}: id too long`);
    assert.equal(entry.language, 'Unknown', `${entry.id}: language must be Unknown`);
    assert.equal(typeof entry.example, 'string', `${entry.id}.example must be a string`);

    for (const field of REQUIRED_FIELDS) {
      assert.equal(typeof entry[field], 'string', `${entry.id}.${field} must be a string`);
      assert.ok(entry[field].trim().length > 0, `${entry.id}.${field} must be non-empty`);
      assert.ok(!/TODO|TBD|\{\{/.test(entry[field]), `${entry.id}.${field} contains a placeholder`);
    }
    assert.ok(entry.example.length === 0 || !/TODO|TBD|\{\{/.test(entry.example), `${entry.id}.example contains a placeholder`);
    assert.ok(ALLOWED_CATEGORIES.has(entry.category), `${entry.id}: unexpected category ${entry.category}`);
    assert.ok(entry.class.length > 0, `${entry.id}: class must be non-empty`);

    const prov = entry.provenance;
    assert.equal(typeof prov, 'object', `${entry.id}: provenance must be an object`);
    assert.ok(typeof prov.source === 'string' && prov.source.trim().length > 0, `${entry.id}: provenance.source must be non-empty`);
    assert.ok(
      prov.source.startsWith(`Claude-BugHunter docs/disclosed-reports/hunt-${entry.class}.md#`),
      `${entry.id}: unexpected provenance.source ${prov.source}`,
    );
    assert.match(prov.commit, /^[0-9a-f]{40}$/i, `${entry.id}: commit must be a full git hash`);
    assert.equal(
      prov.url,
      `https://github.com/elementalsouls/Claude-BugHunter/blob/${prov.commit}/docs/disclosed-reports/hunt-${entry.class}.md`,
      `${entry.id}: unexpected provenance.url`,
    );
    assert.ok(EXPECTED_KINDS.has(prov.kind), `${entry.id}: unexpected provenance.kind ${prov.kind}`);
    assert.ok(typeof prov.heading === 'string' && prov.heading.trim().length > 0, `${entry.id}: provenance.heading must be non-empty`);
    assert.ok(!/TODO|TBD|\{\{/.test(prov.source), `${entry.id}: provenance.source contains a placeholder`);
    assert.ok(!/TODO|TBD|\{\{/.test(prov.heading), `${entry.id}: provenance.heading contains a placeholder`);
    assert.ok(Array.isArray(prov.reports), `${entry.id}: provenance.reports must be an array`);
    assert.equal(new Set(prov.reports).size, prov.reports.length, `${entry.id}: provenance.reports must be unique`);
    for (const report of prov.reports) {
      assert.match(report, /^https:\/\/hackerone\.com\/reports\/\d+$/, `${entry.id}: unexpected report URL ${report}`);
    }
  }
});

test('covers every hunt-<class>.md class and maps it to a bank category', () => {
  const classes = new Set(entries.map((entry) => entry.class));
  assert.equal(classes.size, EXPECTED_CLASSES.length, `expected ${EXPECTED_CLASSES.length} classes, got ${classes.size}`);
  for (const cls of EXPECTED_CLASSES) {
    assert.ok(classes.has(cls), `missing class ${cls}`);
  }
  for (const entry of entries) {
    assert.ok(ALLOWED_CATEGORIES.has(entry.category), `${entry.id}: category ${entry.category} not in bank vocabulary`);
  }
  // Representative mappings from the class -> category table.
  const categoryByClass = new Map(entries.map((entry) => [entry.class, entry.category]));
  assert.equal(categoryByClass.get('idor'), 'access-control');
  assert.equal(categoryByClass.get('xss'), 'xss');
  assert.equal(categoryByClass.get('sqli'), 'injection');
  assert.equal(categoryByClass.get('ssrf'), 'ssrf');
  assert.equal(categoryByClass.get('xxe'), 'xxe');
  assert.equal(categoryByClass.get('lfi'), 'path-traversal');
  assert.equal(categoryByClass.get('jwt-crypto'), 'crypto');
  assert.equal(categoryByClass.get('open-redirect'), 'redirect');
  assert.equal(categoryByClass.get('race-condition'), 'concurrency');
  assert.equal(categoryByClass.get('host-header'), 'header-trust');
});

test('extractor is deterministic and reproduces the committed pack byte-for-byte', (t) => {
  if (!fs.existsSync(SOURCE_DIR)) {
    t.skip(`source checkout missing at ${SOURCE_DIR}`);
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-cbh-'));
  const out = path.join(dir, 'claude-bughunter.jsonl');
  const stdout = execFileSync(process.execPath, [SCRIPT, '--source', SOURCE_DIR, '--out', out], {
    encoding: 'utf8',
    timeout: 30000,
  });
  assert.match(stdout, /Entries: \d+/);
  const produced = fs.readFileSync(out, 'utf8');
  const committed = fs.readFileSync(path.join(REPO_ROOT, 'packs', PACK_FILE), 'utf8');
  assert.equal(produced, committed, 'extractor output must be deterministic and match packs/claude-bughunter.jsonl');
});
