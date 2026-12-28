import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { REPO_ROOT } from './banks.js';

export const STATUSES = ['draft', 'submitted', 'triaged', 'duplicate', 'accepted', 'paid', 'rejected'];
const VALID_STATUS = new Set(STATUSES);

const LOCK_TIMEOUT_MS = 5000;
const LOCK_STALE_MS = 30_000;
const LOCK_RETRY_MS = 10;

function sleepSync(ms) {
  const buf = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(buf, 0, 0, ms);
}

function acquireLock(file) {
  const lockPath = `${file}.lock`;
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const deadline = Date.now() + LOCK_TIMEOUT_MS;
  for (;;) {
    try {
      const fd = fs.openSync(lockPath, 'wx');
      try {
        fs.writeSync(fd, `${process.pid}\n`);
      } finally {
        fs.closeSync(fd);
      }
      return lockPath;
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
      try {
        const stat = fs.statSync(lockPath);
        if (Date.now() - stat.mtimeMs > LOCK_STALE_MS) {
          try {
            fs.unlinkSync(lockPath);
          } catch {
            // Another process may have already removed or replaced it.
          }
          continue;
        }
      } catch (statErr) {
        if (statErr?.code === 'ENOENT') continue;
        throw statErr;
      }
      if (Date.now() >= deadline) {
        throw new Error(`timed out waiting for ledger lock: ${lockPath}`);
      }
      sleepSync(LOCK_RETRY_MS);
    }
  }
}

function releaseLock(lockPath) {
  try {
    fs.unlinkSync(lockPath);
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
}

export function ledgerPath(root = REPO_ROOT) {
  return process.env.MVBOUNTY_LEDGER || path.join(root, 'ledger.json');
}

export function loadLedger(file = ledgerPath()) {
  if (!fs.existsSync(file)) return { version: 1, submissions: [] };
  const raw = fs.readFileSync(file, 'utf8');
  if (!raw.trim()) return { version: 1, submissions: [] };
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`invalid ledger file ${file}: ${err.message}`);
  }
  // Friendly normalization: a bare array of submissions is accepted.
  if (Array.isArray(parsed)) {
    return { version: 1, submissions: parsed };
  }
  if (
    parsed === null ||
    typeof parsed !== 'object' ||
    !Array.isArray(parsed.submissions)
  ) {
    throw new Error(
      `invalid ledger file ${file}: expected an object with a submissions array (or a top-level array of submissions)`,
    );
  }
  return {
    version: Number.isInteger(parsed.version) ? parsed.version : 1,
    submissions: parsed.submissions,
  };
}

export function saveLedger(ledger, file = ledgerPath()) {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`);
  try {
    fs.writeFileSync(tmp, `${JSON.stringify(ledger, null, 2)}\n`);
    fs.renameSync(tmp, file);
  } catch (err) {
    try {
      fs.unlinkSync(tmp);
    } catch {
      // Best-effort cleanup.
    }
    throw err;
  }
}

function nextId(ledger) {
  const stamp = new Date().toISOString().replace(/[-:.TZ]/g, '').slice(0, 14);
  const n = ledger.submissions.length + 1;
  let id = `sub-${stamp}-${String(n).padStart(3, '0')}`;
  const existing = new Set(ledger.submissions.map((s) => s.id));
  while (existing.has(id)) id = `${id}x`;
  return id;
}

function parseBounty(value, field = 'bounty_usd') {
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value < 0) {
      throw new Error(`invalid ${field}: ${value} (expected a finite non-negative number)`);
    }
    return value;
  }
  if (typeof value === 'string' && value.trim() !== '') {
    const n = Number(value.trim());
    if (!Number.isFinite(n) || n < 0) {
      throw new Error(`invalid ${field}: ${JSON.stringify(value)} (expected a finite non-negative number)`);
    }
    return n;
  }
  throw new Error(`invalid ${field}: ${String(value)} (expected a finite non-negative number)`);
}

function resolveBounty(input) {
  const raw = input.bounty_usd ?? input.bounty;
  if (raw === undefined) return 0;
  return parseBounty(raw, input.bounty_usd !== undefined ? 'bounty_usd' : 'bounty');
}

export function addSubmission(input, { file = ledgerPath() } = {}) {
  if (!input.program) throw new Error('program is required');
  if (!input.title) throw new Error('title is required');
  const status = input.status ?? 'submitted';
  if (!VALID_STATUS.has(status)) throw new Error(`invalid status: ${status} (expected one of ${STATUSES.join(', ')})`);
  const bountyUsd = resolveBounty(input);
  const lockPath = acquireLock(file);
  try {
    const ledger = loadLedger(file);
    const now = new Date().toISOString();
    const entry = {
      id: input.id || nextId(ledger),
      program: input.program,
      title: input.title,
      asset: input.asset ?? '',
      severity: input.severity ?? '',
      status,
      bounty_usd: bountyUsd,
      submitted_at: input.submitted_at ?? now,
      updated_at: now,
      report: input.report ?? '',
      notes: input.notes ?? '',
    };
    ledger.submissions.push(entry);
    saveLedger(ledger, file);
    return entry;
  } finally {
    releaseLock(lockPath);
  }
}

export function updateSubmission(id, patch, { file = ledgerPath() } = {}) {
  const lockPath = acquireLock(file);
  try {
    const ledger = loadLedger(file);
    const entry = ledger.submissions.find((s) => s.id === id);
    if (!entry) throw new Error(`submission not found: ${id}`);
    if (patch.status !== undefined) {
      if (!VALID_STATUS.has(patch.status)) throw new Error(`invalid status: ${patch.status}`);
      entry.status = patch.status;
    }
    if (patch.bounty_usd !== undefined || patch.bounty !== undefined) {
      entry.bounty_usd = resolveBounty(patch);
    }
    if (patch.notes !== undefined) entry.notes = patch.notes;
    if (patch.report !== undefined) entry.report = patch.report;
    if (patch.severity !== undefined) entry.severity = patch.severity;
    if (patch.asset !== undefined) entry.asset = patch.asset;
    entry.updated_at = new Date().toISOString();
    saveLedger(ledger, file);
    return entry;
  } finally {
    releaseLock(lockPath);
  }
}

export function listSubmissions({ file = ledgerPath(), status, program } = {}) {
  const { submissions } = loadLedger(file);
  return submissions.filter((s) => (!status || s.status === status) && (!program || s.program === program));
}

export function summarizeByProgram({ file = ledgerPath() } = {}) {
  const { submissions } = loadLedger(file);
  const byProgram = {};
  for (const s of submissions) {
    const program = s.program || 'unknown';
    if (!byProgram[program]) {
      byProgram[program] = {
        total: 0,
        submitted: 0,
        accepted: 0,
        duplicates: 0,
        bountyUsd: 0,
        byStatus: {},
      };
    }
    const bucket = byProgram[program];
    bucket.total += 1;
    bucket.byStatus[s.status] = (bucket.byStatus[s.status] ?? 0) + 1;
    if (s.status !== 'draft') bucket.submitted += 1;
    if (s.status === 'accepted' || s.status === 'paid') bucket.accepted += 1;
    if (s.status === 'duplicate') bucket.duplicates += 1;
    bucket.bountyUsd += Number(s.bounty_usd) || 0;
  }
  for (const bucket of Object.values(byProgram)) {
    bucket.bountyUsd = Math.round(bucket.bountyUsd * 100) / 100;
  }
  return byProgram;
}

const EXPORT_COLUMNS = [
  'id',
  'program',
  'title',
  'asset',
  'severity',
  'status',
  'bounty_usd',
  'submitted_at',
  'updated_at',
  'report',
  'notes',
];

function csvCell(value) {
  let text = value === undefined || value === null ? '' : String(value);
  // Neutralize spreadsheet formula injection while leaving normal values unchanged.
  if (/^[\t\r]/.test(text) || /^\s*[=+\-@]/.test(text)) text = `'${text}`;
  if (/[",\r\n]/.test(text)) return `"${text.replace(/"/g, '""')}"`;
  return text;
}

function markdownCell(value) {
  const text = value === undefined || value === null ? '' : String(value);
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, '<br>');
}

/**
 * Export ledger submissions as a string. Supported formats: `csv` (with a
 * fixed header and RFC 4180-style escaping) and `markdown` (pipe table).
 */
export function exportSubmissions({ file = ledgerPath(), format = 'csv', status, program } = {}) {
  const rows = listSubmissions({ file, status, program });
  const fmt = String(format ?? 'csv').trim().toLowerCase();
  if (fmt === 'csv') {
    const lines = [EXPORT_COLUMNS.join(',')];
    for (const row of rows) {
      lines.push(EXPORT_COLUMNS.map((column) => csvCell(row[column])).join(','));
    }
    return `${lines.join('\n')}\n`;
  }
  if (fmt === 'markdown') {
    const lines = [
      `| ${EXPORT_COLUMNS.join(' | ')} |`,
      `| ${EXPORT_COLUMNS.map(() => '---').join(' | ')} |`,
    ];
    for (const row of rows) {
      lines.push(`| ${EXPORT_COLUMNS.map((column) => markdownCell(row[column])).join(' | ')} |`);
    }
    return `${lines.join('\n')}\n`;
  }
  throw new Error(`unsupported export format: ${format} (expected csv or markdown)`);
}

export function summarizeLedger({ file = ledgerPath() } = {}) {
  const { submissions } = loadLedger(file);
  const byStatus = {};
  let totalBountyUsd = 0;
  let submitted = 0;
  for (const s of submissions) {
    byStatus[s.status] = (byStatus[s.status] ?? 0) + 1;
    totalBountyUsd += Number(s.bounty_usd) || 0;
    if (s.status !== 'draft') submitted += 1;
  }
  const accepted = (byStatus.accepted ?? 0) + (byStatus.paid ?? 0);
  const duplicates = byStatus.duplicate ?? 0;
  return {
    total: submissions.length,
    submitted,
    accepted,
    duplicates,
    totalBountyUsd: Math.round(totalBountyUsd * 100) / 100,
    byStatus,
    acceptanceRate: submitted > 0 ? Math.round((accepted / submitted) * 1000) / 10 : null,
  };
}
