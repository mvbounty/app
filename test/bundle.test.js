import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { collectFiles } from '../src/bundle.js';

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-bundle-'));
}

test('collectFiles clips oversized files on UTF-8 boundaries without splitting surrogate pairs', () => {
  const dir = tempDir();
  try {
    fs.writeFileSync(path.join(dir, 'emoji.txt'), `a${'😀'.repeat(5)}`);
    const result = collectFiles(dir, { maxFileBytes: 5 });
    assert.equal(result.total, 1);
    const { content } = result.files[0];
    const clipped = content.split('\n/* mvbounty: clipped')[0];
    assert.equal(clipped, 'a😀');
    assert.ok(Buffer.byteLength(clipped, 'utf8') <= 5);
    assert.match(content, /clipped/);
    assert.equal(typeof content.isWellFormed === 'function' ? content.isWellFormed() : true, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('collectFiles treats maxFileBytes as UTF-8 bytes rather than UTF-16 code units', () => {
  const dir = tempDir();
  try {
    fs.writeFileSync(path.join(dir, 'latin.txt'), 'é'.repeat(10));
    const result = collectFiles(dir, { maxFileBytes: 5 });
    const { content } = result.files[0];
    const clipped = content.split('\n/* mvbounty: clipped')[0];
    assert.equal(clipped, 'éé');
    assert.ok(Buffer.byteLength(clipped, 'utf8') <= 5);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
