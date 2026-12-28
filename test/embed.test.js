import test from 'node:test';
import assert from 'node:assert/strict';
import { DIM, cosineSparse, embedSparse, tokenSet, tokens } from '../src/embed.js';

test('tokens lowercases and keeps alphanumerics', () => {
  assert.deepEqual(tokens('SELECT * FROM users WHERE id = 1'), ['select', 'from', 'users', 'where', 'id', '1']);
  assert.deepEqual([...tokenSet('SSRF, fetch; URL')], ['ssrf', 'fetch', 'url']);
});

test('embedSparse is deterministic, normalized and sparse', () => {
  const a = embedSparse('ssrf fetch user controlled url');
  const b = embedSparse('ssrf fetch user controlled url');
  assert.deepEqual(a, b);
  assert.ok(a.length > 0);
  for (const [idx, value] of a) {
    assert.ok(idx >= 0 && idx < DIM);
    assert.ok(Number.isFinite(value));
  }
  const norm = Math.sqrt(a.reduce((sum, [, v]) => sum + v * v, 0));
  assert.ok(Math.abs(norm - 1) < 1e-9);
});

test('cosineSparse of a vector with itself is 1 and unrelated text is near 0', () => {
  const q = embedSparse('path traversal file read');
  assert.ok(Math.abs(cosineSparse(q, q) - 1) < 1e-9);
  const other = embedSparse('css margin padding');
  assert.ok(Math.abs(cosineSparse(q, other)) < 0.3);
});
