import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DEFAULT_DATA_DIR, loadBanks, searchBanks } from '../src/banks.js';
import { loadPackEntries } from '../src/packs.js';

const hasData = fs.existsSync(DEFAULT_DATA_DIR) && fs.existsSync(`${DEFAULT_DATA_DIR}/bug-bank`);
const packCount = loadPackEntries().length;

test('loads both curated banks plus pattern packs', { skip: !hasData && 'bank data not fetched' }, () => {
  const banks = loadBanks();
  assert.equal(banks.stats.banks.bug, 13223);
  assert.equal(banks.stats.banks.security, 22440);
  assert.equal(banks.stats.banks.pack, packCount);
  assert.equal(banks.stats.total, 35663 + packCount);
  assert.ok(banks.byId.has('pb-zipfile-extractall-allows-zip-slip'));
  assert.ok(banks.byId.has('sec-xss-stored-richtext-embed'));
  assert.ok(banks.byId.has('pack-java-spring-spel-injection'));
});

test('search finds path traversal patterns and applies filters', { skip: !hasData && 'bank data not fetched' }, () => {
  const banks = loadBanks();
  const results = searchBanks(banks, 'zip slip path traversal extractall untrusted archive', { top: 5 });
  assert.ok(results.length > 0);
  assert.equal(results[0].entry.category, 'path-traversal');
  assert.ok(results.some((r) => r.entry.id === 'pb-zipfile-extractall-allows-zip-slip'));

  const secOnly = searchBanks(banks, 'ssrf fetch user url', { bank: 'security', category: 'ssrf', top: 5, minScore: 0.2 });
  assert.ok(secOnly.length > 0);
  assert.ok(secOnly.every((r) => r.entry.bank === 'security' && r.entry.category === 'ssrf'));

  const goOnly = searchBanks(banks, 'nil pointer dereference', { language: 'go', top: 10 });
  assert.ok(goOnly.every((r) => r.entry.language === 'Go'));

  const packOnly = searchBanks(banks, 'spring spel expression injection request parameter', { bank: 'pack', language: 'java', top: 5 });
  assert.ok(packOnly.length > 0);
  assert.ok(packOnly.every((r) => r.entry.bank === 'pack' && r.entry.language === 'Java'));
});

test('empty query returns no matches', { skip: !hasData && 'bank data not fetched' }, () => {
  const banks = loadBanks();
  assert.deepEqual(searchBanks(banks, '   '), []);
});
