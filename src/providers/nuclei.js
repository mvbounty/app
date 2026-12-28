/**
 * Optional local Nuclei adapter (DAST / recon).
 *
 * Shells out to the `nuclei` CLI (ProjectDiscovery, v3) and parses its JSONL
 * output. No network calls and no runtime dependencies beyond Node >= 20.
 *
 * Assumptions / choices documented:
 * - Installation check: `nuclei -version` (exit 0 and no spawn error means ready).
 * - Targets: an array of URLs becomes repeatable `-target <url>` flags; a string
 *   is treated as a path to a target list and becomes `-l <path>`. At least one
 *   non-empty target is required.
 * - `-jsonl` is emitted by default (Nuclei's JSONL output is what the parser
 *   consumes); pass `jsonl: false` to omit it. `-silent` is on unless
 *   `silent: false`.
 * - `-timeout` is Nuclei's per-request timeout in whole seconds. The builder
 *   takes `timeoutSec` (default 10); `timeoutMs` is accepted as a convenience
 *   alias and rounded up to seconds. `scanWithNuclei`'s `timeoutMs` is the
 *   overall child-process timeout (spawnSync), not the per-request timeout.
 * - `-severity` is normalized to a lowercase comma-separated list; tags and
 *   exclude-tags may be strings/arrays and are joined with commas.
 * - Headers: `header` (string or object) plus `headers` (array of strings or
 *   objects) become repeated `-header "Key: Value"` flags. Values are passed
 *   through to the child process argv, never interpolated into a shell.
 * - Finding normalization follows Nuclei's JSONL shape: top-level `template-id`,
 *   `host`, `matched-at`, `type`, `timestamp`, `matcher-name`,
 *   `extracted-results`, `response`, and `info.{name,severity,tags,description,
 *   reference,classification.{cwe-id,cvss-score}}`. Missing fields degrade to
 *   `''`, `[]`, `null` or severity `'unknown'`. `snippet` is the first 500 chars
 *   of `response`. `raw` is the original parsed object.
 * - `parseNucleiOutput(input, opts)` accepts a JSONL string (or an array of
 *   objects / JSONL strings) and returns `{ findings, errors }`; malformed lines
 *   are skipped and recorded in `errors` as `{ line, message, raw }` (1-based
 *   physical line numbers). `parseNucleiJsonl(input, opts)` returns just the
 *   findings array.
 * - Scope filtering happens before sorting/capping: `program` uses
 *   `matchScope(program, finding.matchedAt || finding.host)` from `../scope.js`
 *   (invalid programs throw inside matchScope and the finding is skipped), and
 *   an `inScope(finding)` predicate is also supported (ANDed with `program`;
 *   exceptions are treated as out of scope).
 * - Findings are sorted by severity (critical > high > medium > low > info >
 *   unknown), then host, then templateId, then matchedAt; `maxFindings` caps the
 *   result after filtering and sorting.
 * - Non-zero exits: if stdout still contains at least one parseable JSONL
 *   finding, the findings are returned; otherwise a NucleiError is thrown with
 *   the exit status and a tail of stderr in the message (full stderr on
 *   `err.stderr`).
 * - `runner(bin, args, options)` is injectable for tests; it must behave like
 *   `spawnSync` (return `{ status, stdout, stderr, error?, signal? }`).
 */

import { spawnSync } from 'node:child_process';
import { matchScope } from '../scope.js';

const INSTALL_HINT = 'go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest';
const SNIPPET_MAX = 500;
const ERROR_TAIL_MAX = 500;

const SEVERITY_RANK = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
  unknown: 5,
};
const KNOWN_SEVERITIES = new Set(Object.keys(SEVERITY_RANK));

export class NucleiError extends Error {
  constructor(message, { status = null, stderr = '' } = {}) {
    super(message);
    this.name = 'NucleiError';
    this.status = status;
    this.stderr = stderr;
  }
}

function defaultRunner(bin, args, options) {
  return spawnSync(bin, args, options);
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function str(value) {
  if (typeof value === 'string') return value;
  if (value === undefined || value === null) return '';
  return String(value);
}

function tail(text, max = ERROR_TAIL_MAX) {
  const value = String(text ?? '').trim();
  if (value.length <= max) return value;
  return value.slice(value.length - max);
}

function countNonEmptyLines(text) {
  let count = 0;
  for (const line of String(text ?? '').split(/\r?\n/)) {
    if (line.trim()) count += 1;
  }
  return count;
}

// ----- Argument builder (pure) -----

function toArray(value) {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

function csvValues(value) {
  const out = [];
  for (const entry of toArray(value)) {
    if (entry === undefined || entry === null) continue;
    for (const piece of String(entry).split(',')) {
      const trimmed = piece.trim();
      if (trimmed) out.push(trimmed);
    }
  }
  return out;
}

function headerValues(header, headers) {
  const out = [];
  const add = (source) => {
    if (source === undefined || source === null) return;
    if (typeof source === 'string') {
      for (const line of source.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (trimmed) out.push(trimmed);
      }
      return;
    }
    if (Array.isArray(source)) {
      for (const item of source) add(item);
      return;
    }
    if (typeof source === 'object') {
      for (const [key, value] of Object.entries(source)) {
        if (value === undefined || value === null) continue;
        const name = String(key).trim();
        if (!name) continue;
        out.push(`${name}: ${value}`);
      }
    }
  };
  add(header);
  add(headers);
  return out;
}

function nonNegativeNumber(name, value) {
  if (value === undefined || value === null || value === '') return null;
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) {
    throw new Error(`Nuclei ${name} must be a non-negative number`);
  }
  return n;
}

/**
 * Build the argv for a Nuclei invocation.
 *
 * `targets` is either an array of URLs (one `-target` per entry) or a string
 * path to a target list (`-l <path>`). Throws when no non-empty target is given.
 */
export function buildNucleiArgs({
  targets,
  templates,
  severity,
  tags,
  excludeTags,
  rateLimit = 5,
  concurrency,
  timeoutSec,
  timeoutMs,
  retries = 0,
  header,
  headers = [],
  silent = true,
  jsonl = true,
  extraArgs = [],
} = {}) {
  const args = [];

  if (jsonl !== false) args.push('-jsonl');
  if (silent) args.push('-silent');

  if (typeof targets === 'string') {
    const path = targets.trim();
    if (!path) throw new Error('Nuclei requires at least one target');
    args.push('-l', path);
  } else if (Array.isArray(targets)) {
    const list = targets
      .map((target) => (typeof target === 'string' ? target.trim() : ''))
      .filter(Boolean);
    if (list.length === 0) throw new Error('Nuclei requires at least one target');
    for (const target of list) args.push('-target', target);
  } else {
    throw new Error('Nuclei requires at least one target');
  }

  const sevList = csvValues(severity).map((value) => value.toLowerCase());
  if (sevList.length > 0) args.push('-severity', sevList.join(','));

  const tagList = csvValues(tags);
  if (tagList.length > 0) args.push('-tags', tagList.join(','));

  const excludeList = csvValues(excludeTags);
  if (excludeList.length > 0) args.push('-etags', excludeList.join(','));

  for (const template of toArray(templates)) {
    if (template === undefined || template === null) continue;
    const value = String(template).trim();
    if (value) args.push('-t', value);
  }

  const rl = nonNegativeNumber('rateLimit', rateLimit);
  if (rl !== null) args.push('-rl', String(rl));

  if (concurrency !== undefined && concurrency !== null && concurrency !== '') {
    const c = Number(concurrency);
    if (!Number.isFinite(c) || c <= 0) throw new Error('Nuclei concurrency must be a positive number');
    args.push('-c', String(concurrency));
  }

  let effectiveTimeoutSec;
  if (timeoutSec !== undefined && timeoutSec !== null && timeoutSec !== '') {
    effectiveTimeoutSec = Math.ceil(Number(timeoutSec));
  } else if (timeoutMs !== undefined && timeoutMs !== null && timeoutMs !== '') {
    effectiveTimeoutSec = Math.ceil(Number(timeoutMs) / 1000);
  } else {
    effectiveTimeoutSec = 10;
  }
  if (!Number.isFinite(effectiveTimeoutSec) || effectiveTimeoutSec <= 0) {
    throw new Error('Nuclei timeoutSec must be a positive number');
  }
  effectiveTimeoutSec = Math.max(1, Math.round(effectiveTimeoutSec));
  args.push('-timeout', String(effectiveTimeoutSec));

  if (retries !== undefined && retries !== null && retries !== '') {
    const r = Number(retries);
    if (!Number.isFinite(r) || r < 0) throw new Error('Nuclei retries must be a non-negative number');
    args.push('-retries', String(r));
  }

  for (const value of headerValues(header, headers)) {
    args.push('-header', value);
  }

  if (!Array.isArray(extraArgs)) throw new Error('Nuclei extraArgs must be an array');
  for (const extra of extraArgs) {
    if (extra === undefined || extra === null) continue;
    args.push(String(extra));
  }

  return args;
}

// ----- Normalization / parsing -----

function normalizeSeverity(value) {
  const sev = str(value).trim().toLowerCase();
  return KNOWN_SEVERITIES.has(sev) ? sev : 'unknown';
}

function toTagList(value) {
  if (value === undefined || value === null) return [];
  const source = Array.isArray(value) ? value : String(value).split(/[,\s]+/);
  const out = [];
  for (const item of source) {
    if (item === undefined || item === null) continue;
    const trimmed = String(item).trim();
    if (trimmed) out.push(trimmed);
  }
  return out;
}

function toReferenceList(value) {
  if (value === undefined || value === null) return [];
  if (Array.isArray(value)) {
    const out = [];
    for (const item of value) {
      if (item === undefined || item === null) continue;
      const trimmed = String(item).trim();
      if (trimmed) out.push(trimmed);
    }
    return out;
  }
  return String(value)
    .split(/\r?\n/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function toCweList(value) {
  if (value === undefined || value === null) return [];
  if (Array.isArray(value)) {
    const out = [];
    for (const item of value) {
      if (item === undefined || item === null) continue;
      const trimmed = String(item).trim();
      if (trimmed) out.push(trimmed);
    }
    return out;
  }
  return String(value)
    .split(/[,\s]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function toExtractedList(value) {
  if (value === undefined || value === null) return [];
  if (Array.isArray(value)) {
    const out = [];
    for (const item of value) {
      if (item === undefined || item === null) continue;
      const text = String(item);
      if (text !== '') out.push(text);
    }
    return out;
  }
  const text = String(value);
  return text === '' ? [] : [text];
}

function toNumberOrNull(value) {
  if (value === undefined || value === null || value === '' || typeof value === 'boolean') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

function normalizeFinding(raw) {
  const info = isPlainObject(raw.info) ? raw.info : {};
  const classification = isPlainObject(info.classification) ? info.classification : {};
  const response = typeof raw.response === 'string' ? raw.response : '';

  return {
    tool: 'nuclei',
    templateId: str(raw['template-id'] ?? raw.templateID ?? raw.templateId),
    name: str(info.name ?? raw.name),
    severity: normalizeSeverity(info.severity ?? raw.severity),
    host: str(raw.host),
    matchedAt: str(raw['matched-at'] || raw.matchedAt || raw.url),
    type: str(raw.type),
    tags: toTagList(info.tags ?? raw.tags),
    description: str(info.description ?? raw.description),
    reference: toReferenceList(info.reference ?? raw.reference),
    extractedResults: toExtractedList(raw['extracted-results'] ?? raw.extractedResults ?? raw.extracted_results),
    matcherName: str(raw['matcher-name'] ?? raw.matcherName),
    cweId: toCweList(classification['cwe-id'] ?? classification.cwe_id),
    cvssScore: toNumberOrNull(classification['cvss-score'] ?? classification.cvss_score),
    timestamp: str(raw.timestamp),
    snippet: response ? response.slice(0, SNIPPET_MAX) : '',
    raw,
  };
}

function compareStrings(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function compareFindings(a, b) {
  const rank = (SEVERITY_RANK[a.severity] ?? 5) - (SEVERITY_RANK[b.severity] ?? 5);
  if (rank !== 0) return rank;
  return compareStrings(a.host, b.host)
    || compareStrings(a.templateId, b.templateId)
    || compareStrings(a.matchedAt, b.matchedAt);
}

function parseInput(input) {
  const items = [];
  const errors = [];

  const parseLine = (line, lineNumber) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      errors.push({ line: lineNumber, message: err?.message || 'invalid JSON', raw: line });
      return;
    }
    if (!isPlainObject(parsed)) {
      errors.push({ line: lineNumber, message: 'expected JSON object', raw: line });
      return;
    }
    items.push(parsed);
  };

  if (input === undefined || input === null) {
    return { items, errors };
  }
  if (typeof input === 'string') {
    const text = input.replace(/^\uFEFF/, '');
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      parseLine(lines[i], i + 1);
    }
    return { items, errors };
  }
  if (Array.isArray(input)) {
    for (let i = 0; i < input.length; i += 1) {
      const entry = input[i];
      if (typeof entry === 'string') {
        parseLine(entry, i + 1);
      } else if (isPlainObject(entry)) {
        items.push(entry);
      } else {
        errors.push({ line: i + 1, message: 'expected JSON object', raw: entry });
      }
    }
    return { items, errors };
  }
  if (isPlainObject(input)) {
    items.push(input);
    return { items, errors };
  }
  errors.push({ line: 1, message: 'expected JSONL string or array', raw: input });
  return { items, errors };
}

function matchesScope(finding, program, inScope) {
  if (program !== undefined && program !== null) {
    const target = finding.matchedAt || finding.host;
    if (!target) return false;
    try {
      if (!matchScope(program, target).inScope) return false;
    } catch {
      return false;
    }
  }
  if (typeof inScope === 'function') {
    try {
      if (!inScope(finding)) return false;
    } catch {
      return false;
    }
  }
  return true;
}

/**
 * Parse Nuclei JSONL (or an array of result objects) and return
 * `{ findings, errors }`. Malformed lines are skipped and reported in `errors`.
 * Scope filtering (`program` / `inScope`) is applied before sorting and the
 * `maxFindings` cap.
 */
export function parseNucleiOutput(input, { maxFindings, program, inScope } = {}) {
  const { items, errors } = parseInput(input);

  let findings = [];
  for (const raw of items) {
    const finding = normalizeFinding(raw);
    if (!matchesScope(finding, program, inScope)) continue;
    findings.push(finding);
  }

  findings.sort(compareFindings);

  if (maxFindings !== undefined && maxFindings !== null && maxFindings !== '') {
    const cap = Math.floor(Number(maxFindings));
    if (Number.isFinite(cap)) findings = findings.slice(0, Math.max(0, cap));
  }

  return { findings, errors };
}

/**
 * Parse Nuclei JSONL and return the normalized findings array (sorted and
 * optionally filtered/capped). Use `parseNucleiOutput` to also get malformed
 * line errors.
 */
export function parseNucleiJsonl(input, options = {}) {
  return parseNucleiOutput(input, options).findings;
}

// ----- Installation check / scan -----

/**
 * Check whether the Nuclei binary is runnable. `runner` is injectable for
 * tests and follows the spawnSync result shape.
 */
export function isInstalled({ bin = process.env.NUCLEI_BIN || 'nuclei', runner = defaultRunner } = {}) {
  if (!bin || typeof bin !== 'string') return false;
  try {
    const result = runner(bin, ['-version'], {
      encoding: 'utf8',
      timeout: 5000,
      maxBuffer: 1024 * 1024,
    });
    return Boolean(result && !result.error && result.status === 0);
  } catch {
    return false;
  }
}

/**
 * Run Nuclei against targets and return normalized findings.
 *
 * Returns `{ findings, errors, durationMs, command }`. `timeoutMs` is the
 * overall child-process timeout; `timeoutSec` is Nuclei's per-request timeout.
 */
export function scanWithNuclei({
  targets,
  bin = process.env.NUCLEI_BIN || 'nuclei',
  program,
  templates,
  severity,
  tags,
  excludeTags,
  rateLimit = 5,
  concurrency,
  timeoutSec = 10,
  retries = 0,
  header,
  headers,
  timeoutMs = 180000,
  maxBuffer = 64 * 1024 * 1024,
  maxFindings,
  extraArgs,
  inScope,
  runner = defaultRunner,
} = {}) {
  let args;
  try {
    args = buildNucleiArgs({
      targets,
      templates,
      severity,
      tags,
      excludeTags,
      rateLimit,
      concurrency,
      timeoutSec,
      retries,
      header,
      headers,
      extraArgs,
    });
  } catch (err) {
    throw new NucleiError(err?.message || 'Invalid Nuclei arguments', { status: null, stderr: '' });
  }

  // Probe availability for the install hint, but still attempt the scan: some
  // wrappers only implement the scan invocation and spawnSync will report a
  // missing binary with ENOENT below.
  let installed = false;
  try {
    installed = isInstalled({ bin, runner });
  } catch {
    installed = false;
  }

  const startedAt = Date.now();
  let result;
  try {
    result = runner(bin, args, { encoding: 'utf8', timeout: timeoutMs, maxBuffer });
  } catch (err) {
    const hint = installed ? '' : ` Install with: ${INSTALL_HINT}`;
    throw new NucleiError(`Nuclei failed to run: ${err?.message || err}.${hint}`, { status: null, stderr: '' });
  }
  const durationMs = Date.now() - startedAt;

  const res = result && typeof result === 'object' ? result : {};
  const stdout = res.stdout === undefined || res.stdout === null ? '' : String(res.stdout);
  const stderr = res.stderr === undefined || res.stderr === null ? '' : String(res.stderr);
  const status = res.status === undefined ? null : res.status;

  if (res.error) {
    const code = res.error.code;
    if (code === 'ENOENT') {
      throw new NucleiError(
        `Nuclei binary not found: ${bin}. Install with: ${INSTALL_HINT}`,
        { status, stderr },
      );
    }
    if (code === 'ETIMEDOUT') {
      throw new NucleiError(`Nuclei timed out after ${timeoutMs}ms`, { status, stderr });
    }
    const detail = tail(stderr);
    throw new NucleiError(
      `Nuclei failed: ${res.error.message || code || 'spawn error'}${detail ? `: ${detail}` : ''}`,
      { status, stderr },
    );
  }

  const { findings, errors } = parseNucleiOutput(stdout, { maxFindings, program, inScope });

  if (status !== 0) {
    const nonEmptyLines = countNonEmptyLines(stdout);
    const parseableStdout = nonEmptyLines > 0 && (findings.length > 0 || errors.length < nonEmptyLines);
    if (!parseableStdout) {
      const statusLabel = status === null
        ? (res.signal ? `signal ${res.signal}` : 'unknown')
        : status;
      const detail = tail(stderr);
      const hint = installed ? '' : ` Install with: ${INSTALL_HINT}`;
      throw new NucleiError(
        `Nuclei exited with status ${statusLabel}${detail ? `: ${detail}` : ''}${hint}`,
        { status, stderr },
      );
    }
  }

  if (status !== 0) {
    const statusLabel = status === null ? 'unknown' : status;
    const detail = tail(stderr);
    errors.push({ line: null, message: `nuclei exited with status ${statusLabel}${detail ? `: ${detail}` : ''}`, raw: stderr });
  }

  return { findings, errors, durationMs, command: bin };
}
