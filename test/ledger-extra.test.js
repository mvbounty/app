import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import {
  addSubmission,
  exportSubmissions,
  listSubmissions,
  loadLedger,
  saveLedger,
  summarizeByProgram,
  updateSubmission,
} from '../src/ledger.js';

const ledgerModuleUrl = new URL('../src/ledger.js', import.meta.url).href;

function tempLedger() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-ledger-extra-'));
  return { dir, file: path.join(dir, 'ledger.json') };
}

test('summarizeByProgram aggregates per program', () => {
  const { dir, file } = tempLedger();
  try {
    assert.deepEqual(summarizeByProgram({ file }), {});

    addSubmission({ program: 'acme', title: 'Draft one', status: 'draft' }, { file });
    const paid = addSubmission({ program: 'acme', title: 'Paid IDOR', status: 'submitted' }, { file });
    updateSubmission(paid.id, { status: 'paid', bounty: 500 }, { file });
    addSubmission({ program: 'acme', title: 'Duplicate', status: 'duplicate' }, { file });
    const accepted = addSubmission({ program: 'beta', title: 'Accepted XSS', status: 'accepted', bounty: 125.5 }, { file });
    updateSubmission(accepted.id, { status: 'accepted' }, { file });

    const summary = summarizeByProgram({ file });
    assert.deepEqual(Object.keys(summary).sort(), ['acme', 'beta']);
    assert.deepEqual(summary.acme, {
      total: 3,
      submitted: 2,
      accepted: 1,
      duplicates: 1,
      bountyUsd: 500,
      byStatus: { draft: 1, paid: 1, duplicate: 1 },
    });
    assert.equal(summary.beta.total, 1);
    assert.equal(summary.beta.accepted, 1);
    assert.equal(summary.beta.bountyUsd, 125.5);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('exportSubmissions csv escapes fields and filters by status/program', () => {
  const { dir, file } = tempLedger();
  try {
    addSubmission(
      {
        program: 'acme',
        title: 'IDOR, invoice "v2"',
        asset: 'api.acme.test',
        severity: 'High',
        status: 'submitted',
        bounty: 0,
        report: 'reports/a.md',
        notes: 'line1\nline2',
      },
      { file },
    );
    const second = addSubmission({ program: 'beta', title: 'XSS', status: 'paid', bounty: 300 }, { file });
    updateSubmission(second.id, { notes: 'with "quotes"' }, { file });

    const csv = exportSubmissions({ file });
    const lines = csv.trim().split('\n');
    assert.equal(
      lines[0],
      'id,program,title,asset,severity,status,bounty_usd,submitted_at,updated_at,report,notes',
    );
    assert.equal(lines.length, 4, 'newline in notes keeps a quoted CSV record across lines');
    assert.ok(csv.includes('"IDOR, invoice ""v2"""'));
    assert.ok(csv.includes('"line1\nline2"'));
    assert.ok(csv.includes('"with ""quotes"""'));
    assert.ok(/^sub-/.test(lines[1]));

    const filtered = exportSubmissions({ file, status: 'paid' });
    const filteredLines = filtered.trim().split('\n');
    assert.equal(filteredLines.length, 2);
    assert.ok(filteredLines[1].includes(',beta,XSS,'));

    const byProgram = exportSubmissions({ file, program: 'acme' });
    assert.ok(byProgram.includes('IDOR, invoice'));
    assert.ok(!byProgram.includes('XSS'));

    assert.throws(() => exportSubmissions({ file, format: 'xml' }), /unsupported export format/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('exportSubmissions csv neutralizes formula-leading cells', () => {
  const { dir, file } = tempLedger();
  try {
    const cells = ['=1+1', '+cmd', '-2+3', '@SUM(A1)', '\ttab', '\rcr', ' =1+1', '  @SUM(A1)', ' -2+3', '\t=1+1'];
    for (const title of cells) {
      addSubmission({ program: 'acme', title, status: 'submitted' }, { file });
    }
    const csv = exportSubmissions({ file });
    for (const cell of cells) {
      assert.ok(csv.includes(`'${cell}`), `expected neutralized cell ${JSON.stringify(cell)}`);
    }
    assert.ok(!/(^|,)(=1\+1|\+cmd|-2\+3|@SUM)/.test(csv), 'formula cells must not start a field directly');
    assert.ok(!/(^|,)\s+[=+\-@]/.test(csv), 'whitespace-prefixed formulas must be neutralized');
    assert.ok(csv.includes("' =1+1"), 'leading space formula gets an apostrophe');
    assert.ok(csv.includes("'  @SUM(A1)"), 'multiple leading spaces formula gets an apostrophe');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('addSubmission and updateSubmission reject invalid bounty values', () => {
  const { dir, file } = tempLedger();
  try {
    const omitted = addSubmission({ program: 'acme', title: 'No bounty' }, { file });
    assert.equal(omitted.bounty_usd, 0);

    const stringBounty = addSubmission({ program: 'acme', title: 'String bounty', bounty: '250.5' }, { file });
    assert.equal(stringBounty.bounty_usd, 250.5);

    for (const bad of ['abc', NaN, -1, Infinity, -Infinity, '', '  ']) {
      assert.throws(
        () => addSubmission({ program: 'acme', title: 'Bad bounty', bounty: bad }, { file }),
        (err) => err instanceof Error && /invalid bounty/.test(err.message),
        `expected throw for bounty ${String(bad)}`,
      );
      assert.throws(
        () => addSubmission({ program: 'acme', title: 'Bad bounty_usd', bounty_usd: bad }, { file }),
        (err) => err instanceof Error && /invalid bounty_usd/.test(err.message),
        `expected throw for bounty_usd ${String(bad)}`,
      );
      assert.throws(
        () => updateSubmission(omitted.id, { bounty: bad }, { file }),
        (err) => err instanceof Error && /invalid bounty/.test(err.message),
      );
    }
    assert.equal(loadLedger(file).submissions.length, 2, 'invalid adds must not be persisted');
    assert.equal(updateSubmission(omitted.id, { bounty_usd: 75 }, { file }).bounty_usd, 75);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('exportSubmissions markdown renders a table and escapes pipes', () => {
  const { dir, file } = tempLedger();
  try {
    const entry = addSubmission({ program: 'acme', title: 'A | B', status: 'submitted' }, { file });
    const markdown = exportSubmissions({ file, format: 'markdown' });
    const lines = markdown.trim().split('\n');
    assert.equal(
      lines[0],
      '| id | program | title | asset | severity | status | bounty_usd | submitted_at | updated_at | report | notes |',
    );
    assert.equal(lines[1], '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |');
    assert.equal(lines.length, 3);
    assert.ok(lines[2].includes(entry.id));
    assert.ok(lines[2].includes('A \\| B'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('saveLedger replaces the ledger atomically and cleans up temp files', () => {
  const { dir, file } = tempLedger();
  try {
    addSubmission({ program: 'acme', title: 'Original', status: 'submitted' }, { file });
    assert.deepEqual(fs.readdirSync(dir), ['ledger.json']);

    assert.throws(() => saveLedger({ version: 1, submissions: [], bad: 1n }, file));
    assert.equal(loadLedger(file).submissions.length, 1, 'failed save must not truncate the ledger');
    assert.deepEqual(fs.readdirSync(dir), ['ledger.json'], 'no temp or lock files should remain');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('addSubmission recovers from a stale lock file', () => {
  const { dir, file } = tempLedger();
  try {
    const lockPath = `${file}.lock`;
    fs.writeFileSync(lockPath, '999999\n');
    const old = new Date(Date.now() - 60_000);
    fs.utimesSync(lockPath, old, old);

    addSubmission({ program: 'acme', title: 'After stale lock' }, { file });
    assert.equal(listSubmissions({ file }).length, 1);
    assert.equal(fs.existsSync(lockPath), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('loadLedger rejects invalid structures and normalizes top-level arrays', () => {
  const { dir, file } = tempLedger();
  try {
    assert.deepEqual(loadLedger(file), { version: 1, submissions: [] });

    fs.writeFileSync(file, '');
    assert.deepEqual(loadLedger(file), { version: 1, submissions: [] });

    const entries = [{ id: 'sub-1', program: 'acme', title: 'From array', status: 'draft' }];
    fs.writeFileSync(file, JSON.stringify(entries));
    assert.deepEqual(loadLedger(file), { version: 1, submissions: entries });

    const standard = { version: 1, submissions: entries, extra: true };
    fs.writeFileSync(file, JSON.stringify(standard));
    assert.deepEqual(loadLedger(file), { version: 1, submissions: entries });

    const invalidValues = [
      { version: 1, submissions: 'x' },
      { version: 1 },
      {},
      null,
      'a string',
      42,
    ];
    for (const value of invalidValues) {
      const raw = JSON.stringify(value);
      fs.writeFileSync(file, raw);
      assert.throws(
        () => loadLedger(file),
        (err) => err instanceof Error && /invalid ledger file/.test(err.message) && /submissions array/.test(err.message),
        `expected invalid shape error for ${raw}`,
      );
      assert.throws(
        () => addSubmission({ program: 'acme', title: 'Should not overwrite' }, { file }),
        /invalid ledger file/,
      );
      assert.equal(fs.readFileSync(file, 'utf8'), raw, 'invalid ledger must not be overwritten');
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('concurrent addSubmission calls across processes do not lose updates', async () => {  const { dir, file } = tempLedger();
  try {
    const script = `
      import { addSubmission } from ${JSON.stringify(ledgerModuleUrl)};
      const input = JSON.parse(process.env.MVBOUNTY_TEST_INPUT);
      addSubmission({ program: 'acme', title: input.title }, { file: input.file });
    `;
    const spawnAdd = (title) =>
      new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
          env: { ...process.env, MVBOUNTY_TEST_INPUT: JSON.stringify({ file, title }) },
          stdio: ['ignore', 'ignore', 'pipe'],
        });
        let stderr = '';
        child.stderr.on('data', (chunk) => {
          stderr += chunk;
        });
        child.on('error', reject);
        child.on('exit', (code) => {
          if (code === 0) resolve();
          else reject(new Error(`child process failed (${code}): ${stderr}`));
        });
      });

    const titles = Array.from({ length: 6 }, (_, i) => `concurrent-${i}`);
    await Promise.all(titles.map(spawnAdd));

    const submissions = listSubmissions({ file });
    assert.equal(submissions.length, titles.length);
    assert.deepEqual(submissions.map((s) => s.title).sort(), [...titles].sort());
    assert.equal(new Set(submissions.map((s) => s.id)).size, titles.length);
    assert.equal(fs.existsSync(`${file}.lock`), false);
    assert.deepEqual(fs.readdirSync(dir), ['ledger.json']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
