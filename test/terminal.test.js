import test from 'node:test';
import assert from 'node:assert/strict';
import { safeText, sanitizeConsoleArg } from '../src/terminal.js';

test('safeText strips ANSI CSI, OSC and C1 escape sequences', () => {
  assert.equal(safeText('\u001B[31mred\u001B[0m'), 'red');
  assert.equal(safeText('a\u001B]8;;https://evil.test\u0007link\u001B]8;;\u0007b'), 'alinkb');
  assert.equal(safeText('x\u001B]0;title\u001B\\y'), 'xy');
  assert.equal(safeText('c1\u009B2Jseq'), 'c1seq');
  assert.equal(safeText('two\u001B[1;32mcolor\u001B[0m!'), 'twocolor!');
});

test('safeText replaces C0/C1 controls but keeps newline and tab', () => {
  assert.equal(safeText('ok\nline\tcol'), 'ok\nline\tcol');
  assert.equal(safeText('crlf\r\nnext'), 'crlf\nnext');
  assert.equal(safeText('bare\roverwrite'), 'bare?overwrite');
  assert.equal(safeText('nul\u0000bel\u0007esc\u001Bend'), 'nul?bel?esc?end');
  assert.equal(safeText('del\u007Fc1\u0085csi\u009B'), 'del?c1?csi?');
  assert.equal(safeText('vertical\u000Bform\u000Cfeed'), 'vertical?form?feed');
});

test('safeText handles nullish and non-string values', () => {
  assert.equal(safeText(undefined), '');
  assert.equal(safeText(null), '');
  assert.equal(safeText(42), '42');
  assert.equal(safeText({ toString: () => 'obj\u001B[31m' }), 'obj');
});

test('sanitizeConsoleArg recursively sanitizes strings, arrays and plain objects', () => {
  const input = {
    title: '\u001B[31mhi\u001B[0m',
    nested: ['a\u0007b', { c: 'x\u0085z' }],
    count: 2,
  };
  assert.deepEqual(sanitizeConsoleArg(input), {
    title: 'hi',
    nested: ['a?b', { c: 'x?z' }],
    count: 2,
  });
  assert.equal(sanitizeConsoleArg('\u001B[1mx'), 'x');
  const err = new Error('keep-instance');
  assert.equal(sanitizeConsoleArg(err), err);
});
