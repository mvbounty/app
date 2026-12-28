import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  diffAssets,
  emptySnapshot,
  loadSnapshot,
  monitorReport,
  normalizeAssets,
  saveSnapshot,
  updateMonitor,
} from '../src/monitor.js';

function tempFile() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-monitor-'));
  return { dir, file: path.join(dir, 'nested', 'assets.json') };
}

test('normalizeAssets accepts arrays and lowercases/dedupes subdomains', () => {
  assert.deepEqual(normalizeAssets(['A.example.com', 'b.example.com', 'a.example.com', '  ', null, '']), {
    subdomains: ['a.example.com', 'b.example.com'],
    endpoints: [],
    urls: [],
  });
  assert.deepEqual(normalizeAssets(['API.Example.COM']), {
    subdomains: ['api.example.com'],
    endpoints: [],
    urls: [],
  });
  assert.deepEqual(normalizeAssets(null), { subdomains: [], endpoints: [], urls: [] });
  assert.deepEqual(emptySnapshot(), { subdomains: [], endpoints: [], urls: [], updated_at: null });
});

test('normalizeAssets trims coerces and sorts all asset lists', () => {
  const normalized = normalizeAssets({
    subdomains: ['b.test', ' A.test ', 123, ''],
    endpoints: [' /login ', '/login', '/admin', ''],
    urls: ['https://b.test/z', 'https://a.test/x', 'https://a.test/x', '  '],
    updated_at: '2026-01-02T03:04:05.000Z',
  });
  assert.deepEqual(normalized, {
    subdomains: ['123', 'a.test', 'b.test'],
    endpoints: ['/admin', '/login'],
    urls: ['https://a.test/x', 'https://b.test/z'],
    updated_at: '2026-01-02T03:04:05.000Z',
  });
});

test('diffAssets reports added and removed assets per key', () => {
  const prev = {
    subdomains: ['a.test', 'b.test'],
    endpoints: ['/login', '/old'],
    urls: ['https://a.test/old'],
  };
  const next = {
    subdomains: ['a.test', 'b.test', 'c.test'],
    endpoints: ['/login', '/health'],
    urls: ['https://a.test/new'],
  };
  const diff = diffAssets(prev, next);
  assert.deepEqual(diff, {
    added: {
      subdomains: ['c.test'],
      endpoints: ['/health'],
      urls: ['https://a.test/new'],
    },
    removed: {
      subdomains: [],
      endpoints: ['/old'],
      urls: ['https://a.test/old'],
    },
    hasChanges: true,
  });
});

test('diffAssets treats missing keys as empty and detects no changes', () => {
  const diff = diffAssets({ subdomains: ['x.test'] }, {});
  assert.deepEqual(diff.added, { subdomains: [], endpoints: [], urls: [] });
  assert.deepEqual(diff.removed, { subdomains: ['x.test'], endpoints: [], urls: [] });
  assert.equal(diff.hasChanges, true);

  const same = diffAssets({ subdomains: ['A.test'], endpoints: ['/x'] }, { subdomains: ['a.test'], endpoints: ['/x'] });
  assert.deepEqual(same.added, { subdomains: [], endpoints: [], urls: [] });
  assert.deepEqual(same.removed, { subdomains: [], endpoints: [], urls: [] });
  assert.equal(same.hasChanges, false);

  const empty = diffAssets(undefined, undefined);
  assert.equal(empty.hasChanges, false);
});

test('loadSnapshot on a missing or empty file returns an empty snapshot', () => {
  const { dir, file } = tempFile();
  assert.deepEqual(loadSnapshot(file), { subdomains: [], endpoints: [], urls: [], updated_at: null });
  fs.mkdirSync(dir, { recursive: true });
  const blank = path.join(dir, 'blank.json');
  fs.writeFileSync(blank, '   \n');
  assert.deepEqual(loadSnapshot(blank), { subdomains: [], endpoints: [], urls: [], updated_at: null });
});

test('updateMonitor tracks added and removed assets across runs', () => {
  const { dir, file } = tempFile();

  const first = updateMonitor(file, { subdomains: ['A.test', 'b.test'], endpoints: ['/login'], urls: [] });
  assert.equal(first.hasChanges, true);
  assert.equal(first.previous_updated_at, null);
  assert.ok(first.updated_at);
  assert.deepEqual(first.added, { subdomains: ['a.test', 'b.test'], endpoints: ['/login'], urls: [] });
  assert.deepEqual(first.removed, { subdomains: [], endpoints: [], urls: [] });

  const stored = loadSnapshot(file);
  assert.deepEqual(stored.subdomains, ['a.test', 'b.test']);
  assert.deepEqual(stored.endpoints, ['/login']);
  assert.equal(stored.updated_at, first.updated_at);
  assert.deepEqual(fs.readdirSync(path.dirname(file)), ['assets.json']);

  const second = updateMonitor(file, {
    subdomains: ['a.test', 'b.test', 'new.test'],
    endpoints: ['/health'],
    urls: ['https://a.test/'],
  });
  assert.equal(second.hasChanges, true);
  assert.deepEqual(second.added, { subdomains: ['new.test'], endpoints: ['/health'], urls: ['https://a.test/'] });
  assert.deepEqual(second.removed, { subdomains: [], endpoints: ['/login'], urls: [] });
  assert.equal(second.previous_updated_at, first.updated_at);
  assert.ok(second.updated_at);

  const third = updateMonitor(file, {
    subdomains: ['a.test', 'b.test', 'new.test'],
    endpoints: ['/health'],
    urls: ['https://a.test/'],
  });
  assert.equal(third.hasChanges, false);
  assert.deepEqual(third.added, { subdomains: [], endpoints: [], urls: [] });
  assert.deepEqual(third.removed, { subdomains: [], endpoints: [], urls: [] });
  assert.equal(third.previous_updated_at, second.updated_at);
  const afterThird = loadSnapshot(file);
  assert.equal(afterThird.updated_at, third.updated_at);
  assert.deepEqual(afterThird.subdomains, ['a.test', 'b.test', 'new.test']);
  assert.equal(fs.existsSync(file), true);
  assert.deepEqual(fs.readdirSync(path.dirname(file)), ['assets.json']);
});

test('saveSnapshot writes normalized data with a fresh updated_at', () => {
  const { file } = tempFile();
  const saved = saveSnapshot(file, { subdomains: ['B.test', 'b.test'], endpoints: ['/a '], urls: [] });
  assert.deepEqual(saved.subdomains, ['b.test']);
  assert.deepEqual(saved.endpoints, ['/a']);
  assert.ok(saved.updated_at);
  assert.deepEqual(loadSnapshot(file), saved);
});

test('monitorReport renders changes and a no-changes message', () => {
  const diff = {
    added: { subdomains: ['new.test'], endpoints: [], urls: [] },
    removed: { subdomains: [], endpoints: ['/login'], urls: [] },
    hasChanges: true,
    previous_updated_at: '2026-01-01T00:00:00.000Z',
    updated_at: '2026-01-02T00:00:00.000Z',
  };
  const text = monitorReport(diff);
  assert.match(text, /Previous snapshot: 2026-01-01T00:00:00\.000Z/);
  assert.match(text, /Current snapshot: 2026-01-02T00:00:00\.000Z/);
  assert.match(text, /Added subdomains \(1\):/);
  assert.match(text, /\+ new\.test/);
  assert.match(text, /Removed endpoints \(1\):/);
  assert.match(text, /- \/login/);

  const quiet = monitorReport({
    added: { subdomains: [], endpoints: [], urls: [] },
    removed: { subdomains: [], endpoints: [], urls: [] },
    hasChanges: false,
  });
  assert.match(quiet, /no changes/i);
  assert.doesNotMatch(quiet, /Added|Removed/);
});
