/**
 * Optional Semgrep SAST adapter (local CLI).
 *
 * Shells out to the `semgrep` binary and normalizes its JSON output into the
 * workbench finding shape. Zero runtime dependencies.
 *
 * CLI assumptions (semgrep >= 1.x):
 * - Args: `semgrep scan --json --quiet --metrics off --disable-version-check
 *   --config <cfg> [--severity <sev>] [--exclude <pat>] [--max-target-bytes <n>]
 *   [extraArgs...] -- <target>`.
 * - `--config` is repeated for every entry in `configs` (path or registry id,
 *   default `p/security-audit`).
 * - `--severity` is passed through verbatim when a string (e.g. "ERROR" or
 *   "ERROR,WARNING"); when an array is supplied the flag is repeated for each
 *   entry. The value is not validated or rewritten.
 * - `--exclude` is repeated for every pattern (string or array accepted).
 * - `--` terminates options immediately before the target so targets starting
 *   with '-' are never parsed as flags; `extraArgs` stay before the terminator.
 * - Semgrep writes findings to stdout as `{ results: [...], errors: [...] }`.
 *   Some versions exit non-zero when scan errors occur while still printing
 *   valid JSON; valid JSON containing a `results` array is therefore accepted
 *   even on non-zero exit.
 *
 * Normalization:
 * - Severity mapping from semgrep `extra.severity`:
 *   ERROR -> high, WARNING -> medium, INFO -> low, CRITICAL -> critical,
 *   HIGH -> high, MEDIUM -> medium, LOW -> low; anything else -> unknown.
 *   A recognized `extra.metadata.severity` overrides `extra.severity`.
 * - `category` is the first `metadata.category` (string or array), else
 *   `metadata.cwe[0]`, else `metadata.owasp[0]`, else ''.
 * - `fingerprint` is `extra.fingerprint`, else sha256(`ruleId:file:line`)
 *   truncated to 32 hex chars.
 * - `file` uses forward slashes; an absolute path under `target` is made
 *   relative to `target`.
 */
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';

const DEFAULT_BIN = 'semgrep';
const DEFAULT_CONFIG = 'p/security-audit';
const DEFAULT_TIMEOUT_MS = 120000;
const DEFAULT_MAX_BUFFER = 32 * 1024 * 1024;
const INSTALL_HINT = 'Install it with "pip install semgrep" or "brew install semgrep"';

const SEVERITY_ALIASES = new Map([
  ['critical', 'critical'],
  ['crit', 'critical'],
  ['blocker', 'critical'],
  ['high', 'high'],
  ['error', 'high'],
  ['err', 'high'],
  ['medium', 'medium'],
  ['moderate', 'medium'],
  ['warning', 'medium'],
  ['warn', 'medium'],
  ['low', 'low'],
  ['info', 'low'],
  ['informational', 'low'],
  ['note', 'low'],
]);

// Lower rank sorts first.
const SEVERITY_RANK = {
  critical: 0,
  high: 1,
  error: 1,
  medium: 2,
  warning: 2,
  low: 3,
  info: 3,
  unknown: 4,
};

export class SemgrepError extends Error {
  constructor(message, { status, command, stderr, stdout, code } = {}) {
    super(message);
    this.name = 'SemgrepError';
    this.status = status;
    this.command = command;
    this.stderr = stderr;
    this.stdout = stdout;
    this.code = code;
  }
}

function resolveBin(bin) {
  if (typeof bin === 'string' && bin.trim()) return bin.trim();
  const envBin = process.env.SEMGREP_BIN;
  if (typeof envBin === 'string' && envBin.trim()) return envBin.trim();
  return DEFAULT_BIN;
}

function defaultRunner(bin, args, opts = {}) {
  return spawnSync(bin, args, opts);
}

function asText(value) {
  if (typeof value === 'string') return value;
  if (Buffer.isBuffer(value)) return value.toString('utf8');
  if (value === undefined || value === null) return '';
  return String(value);
}

function tail(value, max = 500) {
  const text = asText(value).replace(/\s+/g, ' ').trim();
  return text.length > max ? text.slice(-max) : text;
}

// ----- Argument builder (pure; exported for deterministic tests) -----

/**
 * Build the argv passed to the semgrep binary (without the binary itself).
 * The target is always last, preceded by `--` to prevent option injection,
 * and is required.
 */
export function buildSemgrepArgs({
  target,
  configs = [DEFAULT_CONFIG],
  severity,
  exclude,
  maxTargetBytes,
  metrics = 'off',
  extraArgs = [],
} = {}) {
  if (typeof target !== 'string' || target.trim() === '') {
    throw new SemgrepError('Semgrep requires a target path');
  }

  const args = ['scan', '--json', '--quiet'];
  const metricsMode = metrics === undefined || metrics === null ? 'off' : String(metrics);
  if (metricsMode !== '') args.push('--metrics', metricsMode);
  args.push('--disable-version-check');

  const configList = (Array.isArray(configs) ? configs : (configs === undefined || configs === null ? [] : [configs]))
    .map((cfg) => (typeof cfg === 'string' ? cfg.trim() : ''))
    .filter(Boolean);
  if (configList.length === 0) configList.push(DEFAULT_CONFIG);
  for (const cfg of configList) args.push('--config', cfg);

  const severityList = Array.isArray(severity) ? severity : (severity === undefined || severity === null ? [] : [severity]);
  for (const level of severityList) {
    const value = typeof level === 'string' ? level.trim() : '';
    if (value) args.push('--severity', value);
  }

  const excludeList = Array.isArray(exclude) ? exclude : (exclude === undefined || exclude === null ? [] : [exclude]);
  for (const pattern of excludeList) {
    const value = typeof pattern === 'string' ? pattern.trim() : '';
    if (value) args.push('--exclude', value);
  }

  if (maxTargetBytes !== undefined && maxTargetBytes !== null && String(maxTargetBytes).trim() !== '') {
    args.push('--max-target-bytes', String(maxTargetBytes).trim());
  }

  const extras = Array.isArray(extraArgs)
    ? extraArgs
    : (extraArgs === undefined || extraArgs === null || extraArgs === '' ? [] : [extraArgs]);
  for (const extra of extras) {
    if (extra !== undefined && extra !== null) args.push(String(extra));
  }

  args.push('--', target);
  return args;
}

// ----- Output normalization -----

function mapSeverity(raw) {
  if (Array.isArray(raw)) return mapSeverity(raw[0]);
  const key = String(raw ?? '').trim().toLowerCase();
  if (!key) return 'unknown';
  if (SEVERITY_ALIASES.has(key)) return SEVERITY_ALIASES.get(key);
  const first = key.split(/[\s,/]+/)[0];
  return SEVERITY_ALIASES.has(first) ? SEVERITY_ALIASES.get(first) : 'unknown';
}

function normalizeSeverity(rawSeverity, metadata) {
  if (metadata && metadata.severity !== undefined && metadata.severity !== null) {
    const mapped = mapSeverity(metadata.severity);
    if (mapped !== 'unknown') return mapped;
  }
  return mapSeverity(rawSeverity);
}

function severityRank(severity) {
  return SEVERITY_RANK[severity] ?? SEVERITY_RANK.unknown;
}

function toStringList(value) {
  const out = [];
  const visit = (item) => {
    if (item === undefined || item === null) return;
    if (Array.isArray(item)) {
      for (const sub of item) visit(sub);
      return;
    }
    if (typeof item === 'string') {
      const trimmed = item.trim();
      if (trimmed) out.push(trimmed);
      return;
    }
    if (typeof item === 'number' || typeof item === 'boolean') out.push(String(item));
  };
  visit(value);
  return out;
}

function uniqueStrings(values) {
  return [...new Set(values)];
}

function pickCategory(metadata, cwe, owasp) {
  const categories = toStringList(metadata?.category);
  if (categories.length > 0) return categories[0];
  if (cwe.length > 0) return cwe[0];
  if (owasp.length > 0) return owasp[0];
  return '';
}

function normalizeSlashes(value) {
  return String(value).replace(/\\/g, '/');
}

function normalizeFilePath(rawPath, target) {
  let file = normalizeSlashes(rawPath).trim();
  if (file.startsWith('./')) file = file.slice(2);
  if (!file || typeof target !== 'string' || !target) return file;
  const targetNorm = normalizeSlashes(target).replace(/\/+$/, '');
  if (!targetNorm) return file;
  const targetAbsolute = targetNorm.startsWith('/') || /^[A-Za-z]:\//.test(targetNorm);
  if (!targetAbsolute) return file;
  if (file === targetNorm) return path.posix.basename(file);
  if (file.startsWith(`${targetNorm}/`)) return file.slice(targetNorm.length + 1);
  return file;
}

function toLineNumber(value, { nullable = false } = {}) {
  const num = typeof value === 'number'
    ? value
    : (typeof value === 'string' && value.trim() !== '' ? Number(value) : NaN);
  if (!Number.isFinite(num)) return nullable ? null : 0;
  const int = Math.trunc(num);
  if (nullable && int < 1) return null;
  return int;
}

function deriveFingerprint(ruleId, file, line) {
  return createHash('sha256').update(`${ruleId}:${file}:${line}`).digest('hex').slice(0, 32);
}

function normalizeResult(entry, { target = '' } = {}) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return null;
  const ruleIdRaw = entry.check_id ?? entry.rule_id ?? entry.ruleId;
  const pathRaw = entry.path ?? entry.file;
  if (typeof ruleIdRaw !== 'string' || ruleIdRaw.trim() === '') return null;
  if (typeof pathRaw !== 'string' || pathRaw.trim() === '') return null;

  const extra = entry.extra && typeof entry.extra === 'object' && !Array.isArray(entry.extra) ? entry.extra : {};
  const metadata = extra.metadata && typeof extra.metadata === 'object' && !Array.isArray(extra.metadata)
    ? extra.metadata
    : {};
  const start = entry.start && typeof entry.start === 'object' && !Array.isArray(entry.start) ? entry.start : {};
  const end = entry.end && typeof entry.end === 'object' && !Array.isArray(entry.end) ? entry.end : {};

  const ruleId = ruleIdRaw.trim();
  const file = normalizeFilePath(pathRaw, target);
  const line = toLineNumber(start.line);
  const endLineRaw = toLineNumber(end.line, { nullable: true });
  const endLine = endLineRaw !== null && endLineRaw >= line ? endLineRaw : null;
  const severity = normalizeSeverity(extra.severity, metadata);
  const cwe = uniqueStrings(toStringList(metadata.cwe));
  const owasp = uniqueStrings(toStringList(metadata.owasp));
  const category = pickCategory(metadata, cwe, owasp);

  const confidenceRaw = metadata.confidence;
  let confidence = 'unknown';
  if (Array.isArray(confidenceRaw)) {
    if (confidenceRaw.length > 0 && confidenceRaw[0] !== undefined && confidenceRaw[0] !== null && String(confidenceRaw[0]).trim() !== '') {
      confidence = String(confidenceRaw[0]).trim();
    }
  } else if (confidenceRaw !== undefined && confidenceRaw !== null && String(confidenceRaw).trim() !== '') {
    confidence = String(confidenceRaw).trim();
  }

  const message = typeof extra.message === 'string'
    ? extra.message
    : (typeof entry.message === 'string' ? entry.message : '');
  const snippet = typeof extra.lines === 'string' ? extra.lines.trim() : '';
  const fix = typeof extra.fix === 'string' && extra.fix.trim() !== '' ? extra.fix : null;
  const references = uniqueStrings(toStringList(metadata.references ?? metadata.reference));
  const fingerprint = typeof extra.fingerprint === 'string' && extra.fingerprint.trim() !== ''
    ? extra.fingerprint.trim()
    : deriveFingerprint(ruleId, file, line);

  return {
    tool: 'semgrep',
    ruleId,
    file,
    line,
    endLine,
    severity,
    message,
    category,
    cwe,
    owasp,
    confidence,
    fingerprint,
    snippet,
    fix,
    references,
    raw: entry,
  };
}

function compareFindings(a, b) {
  const rankDiff = severityRank(a.severity) - severityRank(b.severity);
  if (rankDiff !== 0) return rankDiff;
  if (a.file !== b.file) return a.file < b.file ? -1 : 1;
  if (a.line !== b.line) return a.line - b.line;
  if (a.ruleId !== b.ruleId) return a.ruleId < b.ruleId ? -1 : 1;
  return 0;
}

function capFindings(findings, maxFindings) {
  if (maxFindings === undefined || maxFindings === null) return findings;
  const limit = Number(maxFindings);
  if (!Number.isFinite(limit)) return findings;
  return findings.slice(0, Math.max(0, Math.floor(limit)));
}

function normalizeError(entry, target) {
  if (typeof entry === 'string') {
    return { type: 'error', message: entry, path: null, level: null };
  }
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
    return { type: 'error', message: String(entry ?? ''), path: null, level: null };
  }
  const out = {
    type: typeof entry.type === 'string' ? entry.type : 'error',
    message: typeof entry.message === 'string' ? entry.message : '',
    path: typeof entry.path === 'string' ? normalizeFilePath(entry.path, target) : null,
    level: typeof entry.level === 'string' ? entry.level : null,
  };
  if (entry.code !== undefined && entry.code !== null) out.code = entry.code;
  return out;
}

function parseJsonText(text) {
  const cleaned = text.replace(/^\uFEFF/, '').trim();
  if (!cleaned) throw new SemgrepError('Semgrep output is empty');
  try {
    return JSON.parse(cleaned);
  } catch (err) {
    throw new SemgrepError(`Semgrep returned invalid JSON: ${err.message}`);
  }
}

/**
 * Parse Semgrep JSON output into `{ findings, errors }`.
 * Accepts already-parsed objects or raw JSON strings. Malformed result
 * entries are skipped; `errors` are normalized from `json.errors`.
 */
export function parseSemgrepOutput(input, { target = '', maxFindings } = {}) {
  let json = input;
  if (typeof json === 'string') json = parseJsonText(json);
  if (json === null || json === undefined || typeof json !== 'object') {
    return { findings: [], errors: [] };
  }

  const isResultArray = Array.isArray(json);
  const rawResults = isResultArray
    ? json
    : (Array.isArray(json.results) ? json.results : []);
  const rawErrors = isResultArray
    ? []
    : (Array.isArray(json.errors) ? json.errors : []);

  const findings = [];
  for (const entry of rawResults) {
    const finding = normalizeResult(entry, { target });
    if (finding) findings.push(finding);
  }
  findings.sort(compareFindings);
  const errors = rawErrors.map((entry) => normalizeError(entry, target));

  return { findings: capFindings(findings, maxFindings), errors };
}

/**
 * Parse Semgrep JSON output and return only the normalized findings array.
 * Throws SemgrepError when a string input is not valid JSON.
 */
export function parseSemgrepJson(json, options = {}) {
  return parseSemgrepOutput(json, options).findings;
}

// ----- Binary detection / scan execution -----

/**
 * Return true when the semgrep binary answers `--version` with exit code 0.
 * Never throws. `runner` is injectable for tests.
 */
export function isInstalled({
  bin = process.env.SEMGREP_BIN || DEFAULT_BIN,
  runner = defaultRunner,
  timeoutMs = 5000,
} = {}) {
  const command = resolveBin(bin);
  try {
    const res = runner(command, ['--version'], { encoding: 'utf8', timeout: timeoutMs, maxBuffer: 1024 * 1024 });
    if (!res || res.error) return false;
    return res.status === 0;
  } catch {
    return false;
  }
}

function missingBinaryError(command, cause, { stderr = '' } = {}) {
  const err = new SemgrepError(
    `Semgrep binary not found: ${command}. ${INSTALL_HINT}.`,
    { status: null, command, stderr, code: 'ENOENT' },
  );
  if (cause) err.cause = cause;
  return err;
}

function timeoutError(command, timeoutMs, cause, { stderr = '' } = {}) {
  const err = new SemgrepError(
    `Semgrep timed out after ${timeoutMs}ms (${command})${stderr ? `: ${tail(stderr)}` : ''}`,
    { status: null, command, stderr, code: 'ETIMEDOUT' },
  );
  if (cause) err.cause = cause;
  return err;
}

/**
 * Run `semgrep scan --json` against `target` and return
 * `{ findings, errors, durationMs, command }`.
 *
 * Options are passed by property: `{ target, bin, configs, severity, exclude,
 * maxTargetBytes, metrics, maxFindings, timeoutMs, maxBuffer, extraArgs,
 * runner, cwd }`. A bare string target is also accepted for convenience.
 */
export function scanWithSemgrep(options = {}) {
  const opts = typeof options === 'string' ? { target: options } : (options ?? {});
  const {
    target,
    bin = process.env.SEMGREP_BIN || DEFAULT_BIN,
    configs,
    severity,
    exclude,
    maxTargetBytes,
    metrics = 'off',
    maxFindings,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxBuffer = DEFAULT_MAX_BUFFER,
    extraArgs,
    runner = defaultRunner,
    cwd,
  } = opts;

  if (typeof target !== 'string' || target.trim() === '') {
    throw new SemgrepError('Semgrep scan requires a target path', { command: resolveBin(bin) });
  }
  const command = resolveBin(bin);
  const resolvedTarget = cwd ? path.resolve(cwd, target) : path.resolve(target);
  if (!fs.existsSync(resolvedTarget)) {
    throw new SemgrepError(`Semgrep target does not exist: ${target}`, { command });
  }

  const args = buildSemgrepArgs({
    target,
    configs,
    severity,
    exclude,
    maxTargetBytes,
    metrics,
    extraArgs,
  });
  const runOpts = { encoding: 'utf8', timeout: timeoutMs, maxBuffer };
  if (cwd) runOpts.cwd = cwd;

  const startedAt = Date.now();
  let res;
  try {
    res = runner(command, args, runOpts);
  } catch (err) {
    if (err instanceof SemgrepError) throw err;
    const code = err?.code;
    if (code === 'ENOENT' || code === 'EACCES') throw missingBinaryError(command, err);
    if (code === 'ETIMEDOUT' || /timed?\s*out|timeout/i.test(String(err?.message ?? ''))) {
      throw timeoutError(command, timeoutMs, err);
    }
    throw new SemgrepError(
      `Semgrep failed to run (${command}): ${err?.message ?? err}`,
      { command, code },
    );
  }
  if (!res || typeof res !== 'object') {
    throw new SemgrepError('Semgrep runner returned no result', { command });
  }

  const stdout = asText(res.stdout);
  const stderr = asText(res.stderr);
  const status = typeof res.status === 'number' ? res.status : null;

  if (res.error) {
    const code = res.error.code;
    if (code === 'ENOENT' || code === 'EACCES') throw missingBinaryError(command, res.error, { stderr });
    if (code === 'ETIMEDOUT' || /timed?\s*out|timeout/i.test(String(res.error.message ?? ''))) {
      throw timeoutError(command, timeoutMs, res.error, { stderr });
    }
    throw new SemgrepError(
      `Semgrep failed to run (${command}): ${res.error.message ?? res.error}${stderr ? `: ${tail(stderr)}` : ''}`,
      { status, command, stderr, stdout, code },
    );
  }

  const cleaned = stdout.replace(/^\uFEFF/, '').trim();
  let parsed = null;
  let parseError = null;
  if (cleaned) {
    try {
      parsed = JSON.parse(cleaned);
    } catch (err) {
      parseError = err;
    }
  }

  const failed = status !== null && status !== 0;
  const hasResultsShape = parsed !== null
    && typeof parsed === 'object'
    && (Array.isArray(parsed) || Array.isArray(parsed.results));

  if (!cleaned) {
    const detail = tail(stderr);
    const missingBinary = failed && (status === 127 || /command not found|not found|ENOENT/i.test(stderr));
    throw new SemgrepError(
      `Semgrep produced no JSON output${failed ? ` (exit ${status})` : ''}${detail ? `: ${detail}` : ''}${missingBinary ? `. ${INSTALL_HINT}.` : ''}`,
      { status, command, stderr, stdout },
    );
  }

  if (parseError) {
    const detail = tail(stderr || stdout);
    const missingBinary = failed && (status === 127 || /command not found|not found|ENOENT/i.test(stderr));
    const message = failed
      ? `Semgrep failed (exit ${status})${detail ? `: ${detail}` : ''}${missingBinary ? `. ${INSTALL_HINT}.` : ''}`
      : `Semgrep returned invalid JSON: ${parseError.message}${detail ? ` (stderr: ${detail})` : ''}`;
    throw new SemgrepError(message, { status, command, stderr, stdout });
  }

  if (failed && !hasResultsShape) {
    const detail = tail(stderr || stdout);
    const missingBinary = status === 127 || /command not found|not found|ENOENT/i.test(stderr);
    throw new SemgrepError(
      `Semgrep failed (exit ${status})${detail ? `: ${detail}` : ''}${missingBinary ? `. ${INSTALL_HINT}.` : ''}`,
      { status, command, stderr, stdout },
    );
  }

  let parsedOutput;
  try {
    parsedOutput = parseSemgrepOutput(parsed, { target, maxFindings });
  } catch (err) {
    if (err instanceof SemgrepError) {
      throw new SemgrepError(err.message, { status, command, stderr, stdout });
    }
    throw err;
  }

  return {
    findings: parsedOutput.findings,
    errors: parsedOutput.errors,
    durationMs: Date.now() - startedAt,
    command,
  };
}

export default {
  SemgrepError,
  isInstalled,
  buildSemgrepArgs,
  parseSemgrepJson,
  parseSemgrepOutput,
  scanWithSemgrep,
};
