/**
 * E2B PoC runner with program-scoped egress allowlisting.
 *
 * The helpers here translate a bounty program's in-scope entries (which may use
 * wildcards, URLs, ports, CIDRs, etc.) into E2B `network.allowOut` entries,
 * run a PoC through an E2B client and attach the effective egress policy to the
 * result so callers can record exactly what network access the sandbox had.
 *
 * Zero runtime dependencies.
 */

import { readFileSync } from 'node:fs';

const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function normalizeEgressHost(value) {
  if (typeof value !== 'string') return null;
  let host = value.trim().toLowerCase();
  if (!host || host === '*') return null;
  let wildcard = false;
  if (host.startsWith('*.')) {
    wildcard = true;
    host = host.slice(2);
  }
  if (!host || host.includes('*')) return null;
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (!host || host.length > 253) return null;
  // Reject schemes, paths, ports, userinfo, CIDRs, IPv6, whitespace and any
  // other non-hostname character.
  if (/[^a-z0-9.-]/.test(host)) return null;
  const labels = host.split('.');
  if (labels.length === 0) return null;
  if (!labels.every((label) => HOST_LABEL_RE.test(label))) return null;
  return wildcard ? `*.${host}` : host;
}

function scopeInEntries(program) {
  const raw = program?.scope?.in;
  if (typeof raw === 'string') {
    return raw.split(/[\n,]+/).map((part) => part.trim()).filter(Boolean);
  }
  if (!Array.isArray(raw)) return [];
  const out = [];
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    for (const part of item.split(/[\n,]+/)) {
      const trimmed = part.trim();
      if (trimmed) out.push(trimmed);
    }
  }
  return out;
}

function sortUniqueHosts(hosts) {
  return [...new Set(hosts)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/**
 * Convert a program's in-scope entries into E2B egress allowlist entries:
 * sorted, unique, lowercase hosts. Wildcards (`*.example.com`) stay in E2B's
 * wildcard form (`*.example.com`); bare `*` and entries with a scheme, path,
 * port or CIDR are skipped.
 */
export function domainsFromProgram(program) {
  const hosts = [];
  for (const entry of scopeInEntries(program)) {
    const host = normalizeEgressHost(entry);
    if (host) hosts.push(host);
  }
  return sortUniqueHosts(hosts);
}

/**
 * Infer an E2B runCode language from a file path. Returns null for extensions
 * that E2B cannot run directly (callers may default to python).
 */
export function languageFromPath(file) {
  if (typeof file !== 'string') return null;
  const base = file.split(/[\\/]/).pop() ?? '';
  const dot = base.lastIndexOf('.');
  if (dot === -1) return null;
  const ext = base.slice(dot).toLowerCase();
  switch (ext) {
    case '.py':
      return 'python';
    case '.js':
    case '.mjs':
    case '.cjs':
      return 'javascript';
    case '.sh':
    case '.bash':
      return 'bash';
    default:
      return null;
  }
}

/**
 * Run a PoC in E2B with an egress allowlist derived from the program scope and
 * any explicit `allowedDomains`. Returns the E2B result plus
 * `egress: { allowInternet, allowedDomains }`.
 */
export async function runPoc({
  e2b,
  code,
  language = 'python',
  program,
  allowedDomains = [],
  allowInternet = false,
  timeoutMs,
  templateId,
  envVars,
} = {}) {
  if (!e2b || typeof e2b.runPoC !== 'function') {
    throw new Error('runPoc requires an e2b client with a runPoC() function');
  }

  const extraDomains = [];
  const rejected = [];
  const addExplicit = (entry) => {
    if (typeof entry !== 'string') {
      rejected.push(String(entry));
      return;
    }
    const trimmed = entry.trim();
    if (!trimmed) return;
    const host = normalizeEgressHost(trimmed);
    if (host) extraDomains.push(host);
    else rejected.push(trimmed);
  };
  if (Array.isArray(allowedDomains)) {
    for (const entry of allowedDomains) addExplicit(entry);
  } else if (typeof allowedDomains === 'string') {
    addExplicit(allowedDomains);
  }
  if (rejected.length > 0) {
    throw new Error(`invalid egress domain(s): ${rejected.join(', ')} (expected hostnames like api.example.com or *.example.com)`);
  }

  const domains = sortUniqueHosts([...domainsFromProgram(program), ...extraDomains]);

  const payload = {
    code,
    language,
    allowInternet: Boolean(allowInternet),
    allowedDomains: domains,
  };
  if (timeoutMs !== undefined) payload.timeoutMs = timeoutMs;
  if (templateId !== undefined) payload.templateId = templateId;
  if (envVars !== undefined) payload.envVars = envVars;

  const result = await e2b.runPoC(payload);
  return {
    ...(result && typeof result === 'object' ? result : {}),
    egress: {
      // General internet access requested; E2B also enables network access
      // (restricted to allowedDomains) whenever the allowlist is non-empty.
      allowInternet: Boolean(allowInternet),
      allowedDomains: domains,
    },
  };
}

/**
 * Read PoC source from `file`, infer its language when not supplied and run it
 * through `runPoc`. Unknown extensions default to python.
 */
export async function runPocFile(file, options = {}) {
  if (typeof file !== 'string' || !file.trim()) {
    throw new Error('runPocFile requires a file path');
  }
  let code;
  try {
    code = readFileSync(file, 'utf8');
  } catch (err) {
    throw new Error(`failed to read PoC file ${file}: ${err?.message || err}`);
  }
  const opts = options && typeof options === 'object' ? options : {};
  const language = opts.language || languageFromPath(file) || 'python';
  return runPoc({ ...opts, code, language });
}
