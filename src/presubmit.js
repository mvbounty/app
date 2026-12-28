/**
 * Pre-submit quality gate.
 *
 * Runs a small set of local/remote checks before a report is submitted:
 *   1. cleanliness  - final submitted body/title/impact are free of template
 *                     artifacts, placeholders and duplicate sections
 *   2. scope        - report asset is inside the saved program's scope
 *   3. duplicates   - local corpus similarity + optional online Hacktivity /
 *                     Keenable search
 *   4. eligibility  - HackerOne submission_eligibility (identity verification,
 *                     trial-report quota / signal requirement, required
 *                     asset/weakness)
 *
 * Zero runtime dependencies; network access only happens in the online
 * duplicate check and the HackerOne eligibility check (both injectable via
 * fetchImpl for tests). No function throws on malformed reports/inputs where
 * a warning result is more useful.
 */

import { checkOnline, checkOnlineKeenable, findDuplicates, loadCorpus, similarity } from './dedupe.js';
import { matchScope } from './scope.js';
import { hackerOneReportBody, mapSeverityToHackerOne } from './submit.js';
import { scoreVector, severityFromScore } from './cvss.js';

const H1_TITLE_MAX = 150;
const H1_IMPACT_FALLBACK = 'Refer to the vulnerability information.';
const VALID_SEVERITIES = new Set([
  'none',
  'info',
  'informational',
  'low',
  'medium',
  'moderate',
  'high',
  'critical',
]);
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
// Placeholders emitted by the bundled report templates. Restricting the check
// to these avoids flagging literal SSTI proof strings such as {{7*7}}.
const TEMPLATE_PLACEHOLDERS = new Set([
  'asset',
  'cvss',
  'cvss_vector',
  'cwe',
  'date',
  'evidence',
  'impact',
  'program',
  'references',
  'remediation',
  'researcher',
  'root_cause',
  'severity',
  'steps',
  'summary',
  'title',
]);

function hasTemplatePlaceholder(value) {
  const re = /\{\{\s*([a-z_][a-z0-9_]*)\s*\}\}/gi;
  let match;
  while ((match = re.exec(String(value ?? ''))) !== null) {
    if (TEMPLATE_PLACEHOLDERS.has(match[1].toLowerCase())) return true;
  }
  return false;
}

function reportSeverity(report) {
  const explicit = toText(report?.severity);
  if (explicit) return mapSeverityToHackerOne(explicit).toLowerCase();
  for (const value of [report?.cvss_vector, report?.cvss]) {
    const text = toText(value);
    if (!text) continue;
    try {
      return String(scoreVector(text).severity).toLowerCase();
    } catch {
      if (/^\d+(?:\.\d+)?$/.test(text)) {
        try {
          return String(severityFromScore(Number(text))).toLowerCase();
        } catch {
          // Try the next CVSS source.
        }
      }
    }
  }
  return 'medium';
}

function toText(value) {
  if (value === undefined || value === null) return '';
  if (Array.isArray(value)) return value.map((item) => String(item)).join('\n').trim();
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value).trim();
}

function issue(level, code, message) {
  return { level, code, message };
}

function result(name, issues, passMessage) {
  const list = Array.isArray(issues) ? issues : [];
  const fails = list.filter((item) => item.level === 'fail');
  const warns = list.filter((item) => item.level === 'warn');
  let status = 'pass';
  if (fails.length > 0) status = 'fail';
  else if (warns.length > 0) status = 'warn';
  let message = passMessage;
  if (status === 'fail') message = `${fails.length} issue(s): ${fails[0].message}`;
  else if (status === 'warn') message = `${warns.length} warning(s): ${warns[0].message}`;
  return { name, status, message: message ?? status, issues: list };
}

function markdownSection(title, value) {
  const text = toText(value);
  if (!text) return '';
  return `## ${title}\n\n${text}`;
}

function composeBody(report = {}) {
  if (typeof report.body === 'string' && report.body.trim()) return report.body;
  if (typeof report.vulnerability_information === 'string' && report.vulnerability_information.trim()) {
    return report.vulnerability_information;
  }
  return [
    markdownSection('Summary', report.summary),
    markdownSection('Asset', report.asset),
    markdownSection('Steps to Reproduce', report.steps),
    markdownSection('Impact', report.impact),
    markdownSection('Evidence', report.evidence),
    markdownSection('Root Cause', report.root_cause),
    markdownSection('CVSS Vector', report.cvss_vector || report.cvss),
    markdownSection('CWE', report.cwe),
    markdownSection('Remediation', report.remediation),
    markdownSection('References', report.references),
  ]
    .filter(Boolean)
    .join('\n\n');
}

function countImpactHeadings(markdown) {
  let fence = null;
  let count = 0;
  for (const line of String(markdown ?? '').split(/\r?\n/)) {
    const match = line.match(/^\s*(`{3,}|~{3,})/);
    if (!fence) {
      if (match) {
        fence = { char: match[1][0], length: match[1].length };
        continue;
      }
    } else {
      if (match && match[1][0] === fence.char && match[1].length >= fence.length && line.trim() === match[1]) {
        fence = null;
      }
      continue;
    }
    if (/^#{1,6}\s+impact\b/i.test(line)) count += 1;
  }
  return count;
}

function hasHeading(markdown, names) {
  for (const name of names) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`(?:^|\\n)\\s*(?:#{1,6}\\s+|\\*{1,2})?${escaped}\\b`, 'i');
    if (re.test(String(markdown ?? ''))) return true;
  }
  return false;
}

function finalReportView(report, platform, credentials) {
  const safeReport = report && typeof report === 'object' ? report : {};
  if (platform === 'hackerone') {
    const attrs = hackerOneReportBody(safeReport, credentials && typeof credentials === 'object' ? credentials : {});
    return {
      title: attrs.title === undefined || attrs.title === null ? '' : String(attrs.title),
      body: toText(attrs.vulnerability_information),
      impact: toText(attrs.impact),
      sourceBody: toText(safeReport.body || safeReport.vulnerability_information || composeBody(safeReport)),
      attributes: attrs,
    };
  }
  const body = composeBody(safeReport);
  return {
    title: safeReport.title === undefined || safeReport.title === null ? '' : String(safeReport.title),
    body,
    impact: toText(safeReport.impact) || toText(safeReport.summary),
    sourceBody: body,
    attributes: null,
  };
}

export function checkReportCleanliness(report = {}, { platform = 'hackerone', credentials = {} } = {}) {
  const name = String(platform ?? '').trim().toLowerCase() || 'hackerone';
  const view = finalReportView(report, name, credentials);
  const safeReport = report && typeof report === 'object' ? report : {};
  const issues = [];
  const combined = [view.title, view.body, view.impact].join('\n');

  if (!view.title.trim()) {
    issues.push(issue('fail', 'title-missing', 'report title is missing'));
  } else {
    if (name === 'hackerone' && view.title.length > H1_TITLE_MAX) {
      issues.push(issue('fail', 'title-too-long', `HackerOne title is ${view.title.length} chars (limit ${H1_TITLE_MAX})`));
    }
    if (view.title !== view.title.trim() || /[\r\n]/.test(view.title)) {
      issues.push(issue('warn', 'title-whitespace', 'title has leading/trailing whitespace or newlines'));
    }
  }

  if (!view.body) {
    issues.push(issue('fail', 'body-missing', 'report body is empty'));
  } else if (view.body.length < 80) {
    issues.push(issue('fail', 'body-too-short', `report body is only ${view.body.length} chars`));
  }

  if (hasTemplatePlaceholder(combined)) {
    issues.push(issue('fail', 'placeholder', 'unfilled template placeholder ({{...}}) remains in the report'));
  }
  if (/\bbank patterns\b/i.test(combined)) {
    issues.push(issue('fail', 'artifact-bank-patterns', 'internal "Bank patterns" artifact is present in the report'));
  }
  if (/(?:^|\n)\s*(?:[-*]\s*)?(?:\*\*|__)?status(?:\*\*|__)?\s*:\s*draft\b/i.test(combined)) {
    issues.push(issue('fail', 'artifact-status-draft', 'internal "Status: draft" artifact is present in the report'));
  } else if (/(?:^|\n)\s*(?:[-*]\s*)?(?:\*\*|__)?status(?:\*\*|__)?\s*:/i.test(combined)) {
    issues.push(issue('warn', 'artifact-status', 'a Status: line is present in the report'));
  }
  if (/\b(?:TODO|TBD|FIXME)\b/.test(combined)) {
    issues.push(issue('warn', 'todo-marker', 'TODO/TBD/FIXME marker remains in the report'));
  }

  if (name === 'hackerone') {
    if (!toText(safeReport.impact)) {
      issues.push(issue('fail', 'impact-missing', 'HackerOne report has no impact field'));
    }
    if (!view.impact || view.impact === H1_IMPACT_FALLBACK || !toText(safeReport.impact)) {
      issues.push(issue('fail', 'impact-empty', 'HackerOne impact attribute is empty, derived from summary, or the generic fallback'));
    }
    if (countImpactHeadings(view.body) > 0) {
      issues.push(issue('fail', 'impact-duplicate', 'HackerOne vulnerability_information still contains a ## Impact heading (would duplicate the impact attribute)'));
    }
    if (countImpactHeadings(view.sourceBody) > 1) {
      issues.push(issue('fail', 'impact-duplicate-source', 'source report body has more than one Impact heading'));
    }
  } else if (countImpactHeadings(view.body) > 1) {
    issues.push(issue('fail', 'impact-duplicate-source', 'report body has more than one Impact heading'));
  }

  if (!view.body || view.body.length < 80) {
    // Missing body already reported; avoid noisy section warnings.
  } else {
    if (!hasHeading(view.body, ['Summary'])) {
      issues.push(issue('warn', 'section-summary', 'missing Summary section'));
    }
    if (!hasHeading(view.body, ['Steps to Reproduce', 'Steps', 'Reproduction'])) {
      issues.push(issue('warn', 'section-steps', 'missing Steps to Reproduce section'));
    }
    if (!hasHeading(view.body, ['Evidence', 'Proof', 'PoC'])) {
      issues.push(issue('warn', 'section-evidence', 'missing Evidence section'));
    }
    if (name !== 'hackerone' && !hasHeading(view.body, ['Impact'])) {
      issues.push(issue('warn', 'section-impact', 'missing Impact section'));
    }
  }

  if (!toText(safeReport.asset)) {
    issues.push(issue('warn', 'asset-missing', 'asset field is empty; scope cannot be checked'));
  }
  const severity = toText(safeReport.severity).toLowerCase();
  if (!severity) {
    issues.push(issue('warn', 'severity-missing', 'severity is empty'));
  } else if (!VALID_SEVERITIES.has(severity) && !/^[1-5]$/.test(severity)) {
    issues.push(issue('warn', 'severity-invalid', `unrecognised severity: ${safeReport.severity}`));
  }

  return result('cleanliness', issues, 'report body is clean');
}

// --- tolerant scope matching -------------------------------------------------
// `matchScope` intentionally rejects path-scoped entries and throws on some
// annotated local program files. For the gate we first try matchScope and fall
// back to a small URL/host parser so GitHub source-code scopes still work.

function hostnameMatches(pattern, host) {
  const p = String(pattern ?? '').toLowerCase().replace(/:\d+$/, '');
  const h = String(host ?? '').toLowerCase().replace(/:\d+$/, '');
  if (!p || !h) return false;
  if (p === '*') return true;
  if (p.startsWith('*.')) {
    const base = p.slice(2);
    return h === base || h.endsWith(`.${base}`);
  }
  return h === p;
}

function pathMatches(patternPath, assetPath) {
  const p = String(patternPath ?? '').replace(/\/+$/, '');
  if (!p) return true;
  const a = String(assetPath ?? '').replace(/\/+$/, '');
  if (!a) return false;
  return a === p || a.startsWith(`${p}/`);
}

// True when needle occurs in container on path-segment boundaries (so
// /src/admin does not match /src/administrator).
function pathContains(container, needle) {
  const c = String(container ?? '');
  const n = String(needle ?? '');
  if (!n) return false;
  return c === n || c.startsWith(`${n}/`) || c.includes(`${n}/`) || c.endsWith(n);
}

function parseTargetSpec(value) {
  const raw = toText(value);
  if (!raw) return null;
  const urlMatch = raw.match(/[a-z][a-z0-9+.-]*:\/\/[^\s,()]+/i);
  const token = urlMatch ? urlMatch[0] : raw.split(/[\s,()]+/).find(Boolean) ?? '';
  if (!token) return null;
  let host = '';
  let path = '';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(token)) {
    try {
      const parsed = new URL(token);
      host = parsed.hostname.toLowerCase();
      path = parsed.pathname.replace(/\/+$/, '');
    } catch {
      return null;
    }
  } else {
    const slash = token.indexOf('/');
    const authority = slash === -1 ? token : token.slice(0, slash);
    const bareHost = authority.split(':')[0].toLowerCase();
    const hostLike =
      bareHost === '*' ||
      bareHost.startsWith('*.') ||
      bareHost === 'localhost' ||
      /^\d{1,3}(?:\.\d{1,3}){3}$/.test(bareHost) ||
      /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(bareHost);
    if (hostLike) {
      host = bareHost;
      path = slash === -1 ? '' : token.slice(slash).replace(/\/+$/, '');
    } else {
      path = `/${token.replace(/^\/+|\/+$/g, '')}`;
    }
  }
  if (host) host = host.replace(/:\d+$/, '');
  return { raw, token, host, path };
}

function splitAssetLine(line) {
  const trimmed = String(line ?? '').trim();
  if (!trimmed) return [];
  const parts = [];
  let depth = 0;
  let current = '';
  for (const char of trimmed) {
    if (char === '(') depth += 1;
    if (char === ')') depth = Math.max(0, depth - 1);
    if (char === ',' && depth === 0) {
      if (current.trim()) parts.push(current.trim());
      current = '';
      continue;
    }
    current += char;
  }
  if (current.trim()) parts.push(current.trim());
  return parts.length > 0 ? parts : [trimmed];
}

function splitAssets(value) {
  const raw = toText(value);
  if (!raw) return [];
  const out = [];
  for (const line of raw.split(/\r?\n/)) {
    for (const part of splitAssetLine(line)) out.push(part);
  }
  return out;
}

function extractPathLike(value) {
  const matches = String(value ?? '').match(/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+/g) ?? [];
  return matches.map((item) => `/${item.replace(/^\/+|\/+$/g, '')}`);
}

function tolerantScopeMatch(program, rawAsset) {
  const scopeIn = Array.isArray(program?.scope?.in) ? program.scope.in : [];
  const scopeOut = Array.isArray(program?.scope?.out) ? program.scope.out : [];
  const asset = parseTargetSpec(rawAsset);
  if (!asset) return { inScope: false, matchedIn: null, matchedOut: null, reason: 'invalid_asset', host: '' };
  const annotationPaths = extractPathLike(rawAsset);
  const matches = (entry) => {
    const pattern = parseTargetSpec(entry);
    if (!pattern) return false;
    if (pattern.host) {
      if (!asset.host || !hostnameMatches(pattern.host, asset.host)) return false;
      return pathMatches(pattern.path, asset.path);
    }
    if (!pattern.path) return false;
    if (asset.path && (asset.path === pattern.path || asset.path.startsWith(`${pattern.path}/`))) return true;
    if (annotationPaths.some((item) => item === pattern.path || item.startsWith(`${pattern.path}/`))) return true;
    return pattern.path.includes('/') && pathContains(asset.path, pattern.path);
  };
  const matchedOut = scopeOut.find(matches) ?? null;
  const matchedIn = scopeIn.find(matches) ?? null;
  if (matchedOut) {
    return { inScope: false, host: asset.host, matchedIn, matchedOut, reason: 'out_of_scope' };
  }
  if (scopeIn.length === 0) {
    return { inScope: false, host: asset.host, matchedIn: null, matchedOut: null, reason: 'no_in_scope' };
  }
  if (matchedIn) {
    return { inScope: true, host: asset.host, matchedIn, matchedOut: null, reason: 'in_scope' };
  }
  return { inScope: false, host: asset.host, matchedIn: null, matchedOut: null, reason: 'not_in_scope' };
}

function checkOneAsset(program, rawAsset) {
  const asset = parseTargetSpec(rawAsset);
  if (!asset) {
    return { inScope: false, host: '', matchedIn: null, matchedOut: null, reason: 'invalid_asset' };
  }
  try {
    const direct = matchScope(program, asset.token);
    if (direct && direct.inScope && !direct.matchedOut) {
      const tolerant = tolerantScopeMatch(program, rawAsset);
      return tolerant.matchedOut ? tolerant : direct;
    }
    if (direct && direct.matchedOut) return direct;
  } catch {
    // Fall through to tolerant matching for path-scoped / annotated entries.
  }
  return tolerantScopeMatch(program, rawAsset);
}

export function checkReportScope(report = {}, { program, platform } = {}) {
  if (!program || typeof program !== 'object') {
    return { name: 'scope', status: 'skip', message: 'program not provided', issues: [] };
  }
  const inScope = Array.isArray(program?.scope?.in) ? program.scope.in : [];
  if (inScope.length === 0) {
    return {
      name: 'scope',
      status: 'skip',
      message: 'program has no in-scope entries',
      issues: [],
    };
  }
  const issues = [];
  if (platform && program.platform && String(program.platform).toLowerCase() !== String(platform).toLowerCase()) {
    issues.push(issue('warn', 'platform-mismatch', `program platform is ${program.platform}, report platform is ${platform}`));
  }
  const assets = splitAssets(report?.asset);
  if (assets.length === 0) {
    issues.push(issue('warn', 'asset-missing', 'asset is empty; cannot verify scope'));
    return result('scope', issues, 'scope verified');
  }
  for (const rawAsset of assets) {
    const match = checkOneAsset(program, rawAsset);
    if (match.inScope) continue;
    const suffix = match.matchedOut ? ` (matched out-of-scope: ${toText(match.matchedOut)})` : '';
    issues.push(
      issue('fail', 'out-of-scope', `asset "${toText(rawAsset)}" is not in scope (host=${match.host || '?'}, reason=${match.reason}${suffix})`),
    );
  }
  return result('scope', issues, `all ${assets.length} asset(s) in scope`);
}

// --- duplicate risk ----------------------------------------------------------

function duplicateQuery(report) {
  const parts = [];
  for (const value of [report?.title, report?.summary, report?.impact]) {
    const text = toText(value);
    if (text) parts.push(text);
  }
  if (parts.length === 0 && typeof report?.body === 'string') parts.push(report.body.slice(0, 300));
  return parts.join(' ').slice(0, 300);
}

export async function checkDuplicateRisk(
  report = {},
  { corpus, online = false, provider = 'auto', keenable, fetchImpl = fetch, limit = 5, threshold = 0.3, timeoutMs } = {},
) {
  const corpusList = typeof corpus === 'string' ? loadCorpus(corpus) : Array.isArray(corpus) ? corpus : [];
  const details = {};
  const issues = [];
  let evaluated = false;

  if (corpusList.length > 0) {
    evaluated = true;
    const matches = findDuplicates(report, corpusList, { top: limit, threshold });
    details.local = matches.map((match) => ({
      score: match.score,
      id: match.entry.id,
      title: match.entry.title,
    }));
    for (const match of matches) {
      const level = match.score >= 0.5 ? 'fail' : 'warn';
      issues.push(
        issue(
          level,
          level === 'fail' ? 'duplicate-local' : 'duplicate-local-similar',
          `local corpus match ${match.score.toFixed(3)}: ${match.entry.title || match.entry.id} (${match.entry.id})`,
        ),
      );
    }
  }

  if (online) {
    evaluated = true;
    const name = String(provider ?? 'auto').toLowerCase();
    if (!['auto', 'hackerone', 'keenable'].includes(name)) {
      issues.push(issue('fail', 'unknown-provider', `unknown online provider: ${provider} (expected auto, hackerone, keenable)`));
    } else {
      const query = duplicateQuery(report);
      if (!query) {
        issues.push(issue('warn', 'duplicate-query-empty', 'report has no title/summary/impact text for online search'));
      } else {
        const options = { limit };
        if (timeoutMs !== undefined) options.timeoutMs = timeoutMs;
        if (name === 'hackerone' || name === 'auto') {
          const onlineResult = await checkOnline({ query, fetchImpl, ...options });
          details.online = onlineResult;
          if (!onlineResult.ok) {
            issues.push(issue('warn', 'online-check-failed', `HackerOne hacktivity search failed: ${onlineResult.error}`));
          } else {
            for (const match of onlineResult.matches) {
              const score = similarity(toText(report?.title), toText(match.title));
              const level = score >= 0.5 ? 'fail' : 'warn';
              issues.push(
                issue(
                  level,
                  level === 'fail' ? 'duplicate-online-similar' : 'duplicate-online-match',
                  `HackerOne match (title similarity ${score.toFixed(2)}): ${match.title}${match.url ? ` ${match.url}` : ''}`,
                ),
              );
            }
          }
        }
        if (name === 'keenable' || name === 'auto') {
          if (!keenable) {
            if (name === 'keenable') {
              issues.push(issue('warn', 'keenable-not-configured', 'Keenable is not configured; online search skipped'));
            }
          } else {
            const keenableResult = await checkOnlineKeenable({ query, keenable, ...options });
            details.onlineKeenable = keenableResult;
            if (!keenableResult.ok) {
              issues.push(issue('warn', 'online-keenable-failed', `Keenable search failed: ${keenableResult.error}`));
            } else {
              for (const match of keenableResult.matches) {
                issues.push(
                  issue(
                    'warn',
                    'duplicate-online-keenable',
                    `Keenable match: ${match.title || '(untitled)'}${match.url ? ` ${match.url}` : ''}`,
                  ),
                );
              }
            }
          }
        }
      }
    }
  }

  if (!evaluated) {
    return { name: 'duplicates', status: 'skip', message: 'no local corpus and online search is off', issues: [] };
  }
  const response = result('duplicates', issues, 'no duplicate risk detected');
  return { ...response, details };
}

// --- HackerOne eligibility ---------------------------------------------------

function normalizeHackerOneBaseUrl(raw) {
  const value = String(raw || 'https://api.hackerone.com').replace(/\/+$/, '');
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`HackerOne base URL is invalid: ${value}`);
  }
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase()))) {
    throw new Error(`HackerOne base URL must be https (or http on loopback): ${value}`);
  }
  return value;
}

function responseSnippet(raw) {
  const text = toText(raw).replace(/\s+/g, ' ');
  return text.length > 160 ? `${text.slice(0, 160)}...` : text;
}

export async function checkHackerOneEligibility({
  teamHandle,
  username,
  token,
  credentials = {},
  report = {},
  fetchImpl = fetch,
  baseUrl = 'https://api.hackerone.com',
  timeoutMs = 10000,
} = {}) {
  const creds = credentials && typeof credentials === 'object' ? credentials : {};
  const handle = toText(
    teamHandle ?? creds.teamHandle ?? creds.team_handle ?? report?.program ?? report?.team_handle,
  );
  if (!username || !token || !handle) {
    return {
      name: 'eligibility',
      status: 'skip',
      message: 'missing HackerOne credentials or team handle',
      issues: [],
      details: { handle },
    };
  }

  let base;
  try {
    base = normalizeHackerOneBaseUrl(baseUrl);
  } catch (err) {
    const message = err?.message ?? String(err);
    return {
      name: 'eligibility',
      status: 'warn',
      message,
      issues: [issue('warn', 'eligibility-bad-url', message)],
      details: { handle },
    };
  }

  const url = `${base}/v1/hackers/programs/${encodeURIComponent(handle)}`;
  const authorization = `Basic ${Buffer.from(`${username}:${token}`, 'utf8').toString('base64')}`;
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(),
    Number(timeoutMs) > 0 ? Number(timeoutMs) : 10000,
  );
  let res;
  let raw = '';
  let payload = null;
  try {
    try {
      res = await fetchImpl(url, {
        method: 'GET',
        headers: { Accept: 'application/json', Authorization: authorization },
        signal: controller.signal,
      });
    } catch (err) {
      const reason = err?.name === 'AbortError' ? `timed out after ${timeoutMs}ms` : (err?.message || String(err));
      const message = `eligibility check failed: ${reason}`;
      return {
        name: 'eligibility',
        status: 'warn',
        message,
        issues: [issue('warn', 'eligibility-request-failed', message)],
        details: { handle },
      };
    }
    try {
      if (typeof res?.text === 'function') {
        raw = await res.text();
        if (raw) {
          try {
            payload = JSON.parse(raw);
          } catch {
            payload = null;
          }
        }
      } else if (typeof res?.json === 'function') {
        payload = await res.json();
      }
    } catch {
      payload = null;
    }
  } finally {
    clearTimeout(timer);
  }
  const ok = typeof res?.ok === 'boolean' ? res.ok : Number(res?.status) >= 200 && Number(res?.status) < 300;
  if (!ok) {
    const status = Number(res?.status) || 0;
    const level = [401, 403, 404].includes(status) ? 'fail' : 'warn';
    const snippet = responseSnippet(raw);
    const message = `HackerOne program lookup failed with HTTP ${status}${snippet ? `: ${snippet}` : ''}`;
    return {
      name: 'eligibility',
      status: level,
      message,
      issues: [issue(level, 'eligibility-http-error', message)],
      details: { handle, status },
    };
  }
  if (!payload || typeof payload !== 'object') {
    const message = 'HackerOne program lookup returned invalid JSON';
    return {
      name: 'eligibility',
      status: 'warn',
      message,
      issues: [issue('warn', 'eligibility-invalid-json', message)],
      details: { handle },
    };
  }

  const attrs =
    payload?.data?.attributes && typeof payload.data.attributes === 'object'
      ? payload.data.attributes
      : payload?.attributes && typeof payload.attributes === 'object'
        ? payload.attributes
        : null;
  if (!attrs) {
    const message = 'HackerOne program response has no attributes';
    return {
      name: 'eligibility',
      status: 'warn',
      message,
      issues: [issue('warn', 'eligibility-unexpected-shape', message)],
      details: { handle },
    };
  }

  const eligibility =
    attrs.submission_eligibility && typeof attrs.submission_eligibility === 'object'
      ? attrs.submission_eligibility
      : null;
  const requirements =
    attrs.submission_requirements && typeof attrs.submission_requirements === 'object'
      ? attrs.submission_requirements
      : {};
  const submissionState = toText(attrs.submission_state);
  const state = toText(attrs.state);
  const criticalSubmissionsEnabled = attrs.critical_submissions_enabled === true;
  const pausedCritical =
    submissionState.toLowerCase() === 'paused' &&
    criticalSubmissionsEnabled &&
    reportSeverity(report) === 'critical';
  const details = {
    handle,
    submission_eligibility: eligibility,
    submission_requirements: requirements,
    submission_state: submissionState,
    state,
    critical_submissions_enabled: criticalSubmissionsEnabled,
  };
  const issues = [];

  if (!eligibility) {
    issues.push(issue('warn', 'eligibility-missing', 'response has no submission_eligibility block'));
  } else {
    if (eligibility.identity_verification_needed === true) {
      issues.push(issue('fail', 'identity-verification-needed', 'HackerOne identity verification is still needed'));
    }
    const subject = eligibility.subject_to_signal_requirement;
    const trials = eligibility.remaining_trial_reports;
    const reasonRaw = eligibility.trial_reports_exhausted_reason;
    const reasonPresent = reasonRaw !== undefined && reasonRaw !== null && String(reasonRaw).trim() !== '';
    const signal =
      requirements.signal_requirement !== undefined
        ? `; signal requirement ${requirements.signal_requirement}`
        : '';
    if (subject === false) {
      issues.push(issue('info', 'signal-requirement-exempt', 'program is not subject to the signal/trial requirement'));
    } else if (reasonPresent) {
      issues.push(
        issue('fail', 'trial-reports-exhausted', `HackerOne trial reports exhausted (${reasonRaw})${signal}`),
      );
    } else if (trials === 0) {
      issues.push(issue('fail', 'trial-reports-exhausted', `HackerOne trial reports exhausted${signal}`));
    } else if (subject === null || trials === null) {
      issues.push(
        issue('warn', 'trial-reports-unknown', 'personal eligibility unavailable (null response fields)'),
      );
    } else if (typeof trials === 'number' && trials > 0) {
      issues.push(issue('info', 'trial-reports-remaining', `${trials} HackerOne trial report(s) remaining`));
    } else if (trials === undefined) {
      issues.push(issue('warn', 'trial-reports-unknown', 'submission_eligibility has no remaining_trial_reports'));
    }
  }
  if (submissionState && submissionState.toLowerCase() !== 'open') {
    if (pausedCritical) {
      issues.push(
        issue('info', 'critical-paused-exception', 'program is paused but accepts critical submissions'),
      );
    } else {
      issues.push(
        issue('fail', 'submission-not-open', `program submission state is "${submissionState}", not "open"`),
      );
    }
  }
  if (/pause|closed/i.test(state)) {
    if (/pause/i.test(state) && pausedCritical) {
      // Critical reports are accepted while a paused program has critical_submissions_enabled.
    } else {
      issues.push(issue('fail', 'program-paused', `program state is "${state}"`));
    }
  }

  const structuredScopeId =
    creds.structuredScopeId ?? creds.structured_scope_id ?? report?.structured_scope_id ?? report?.structuredScopeId;
  const hasStructuredScope =
    structuredScopeId !== undefined && structuredScopeId !== null && String(structuredScopeId).trim() !== '';
  if (requirements.asset_required === true && !hasStructuredScope) {
    issues.push(
      issue(
        'fail',
        'asset-required',
        'program requires an asset (structured_scope_id); pass --structured-scope-id or set structuredScopeId in credentials',
      ),
    );
  }
  const weaknessId = creds.weaknessId ?? creds.weakness_id ?? report?.weakness_id ?? report?.weaknessId;
  const hasWeakness = weaknessId !== undefined && weaknessId !== null && String(weaknessId).trim() !== '';
  if (requirements.weakness_required === true && !hasWeakness) {
    issues.push(issue('fail', 'weakness-required', 'program requires a weakness/CWE id in credentials'));
  }

  const response = result('eligibility', issues, `eligible for ${handle} (HackerOne)`);
  return { ...response, details };
}

// --- gate runner / formatter -------------------------------------------------

export async function runPresubmitGate({
  platform = 'webhook',
  report = {},
  credentials = {},
  program,
  corpus,
  online = false,
  provider = 'auto',
  keenable,
  fetchImpl = fetch,
  limit = 5,
  threshold = 0.3,
  skip = [],
} = {}) {
  const name = String(platform ?? '').trim().toLowerCase() || 'webhook';
  const skipSet = new Set(
    (Array.isArray(skip) ? skip : [])
      .map((item) => String(item).trim().toLowerCase())
      .filter(Boolean),
  );
  const checks = [];
  const skipped = (checkName, message = 'skipped by request') => ({
    name: checkName,
    status: 'skip',
    message,
    issues: [],
  });
  const runCheck = async (checkName, fn) => {
    if (skipSet.has(checkName)) return skipped(checkName);
    try {
      return await fn();
    } catch (err) {
      const message = `${checkName} check failed: ${err?.message ?? err}`;
      return {
        name: checkName,
        status: 'warn',
        message,
        issues: [issue('warn', 'check-error', message)],
      };
    }
  };

  checks.push(
    await runCheck('cleanliness', () =>
      checkReportCleanliness(report, { platform: name, credentials }),
    ),
  );
  checks.push(
    await runCheck('scope', () => checkReportScope(report, { program, platform: name })),
  );
  checks.push(
    await runCheck('duplicates', () =>
      checkDuplicateRisk(report, { corpus, online, provider, keenable, fetchImpl, limit, threshold }),
    ),
  );
  if (name === 'hackerone') {
    checks.push(
      await runCheck('eligibility', () =>
        checkHackerOneEligibility({
          teamHandle: credentials?.teamHandle ?? credentials?.team_handle,
          username: credentials?.username,
          token: credentials?.token,
          credentials,
          report,
          fetchImpl,
          baseUrl: credentials?.baseUrl ?? credentials?.base_url,
        }),
      ),
    );
  } else {
    checks.push(skipped('eligibility', 'only applies to HackerOne'));
  }

  const summary = { pass: 0, warn: 0, fail: 0, skip: 0 };
  const issues = [];
  for (const check of checks) {
    const key = check.status in summary ? check.status : 'warn';
    summary[key] += 1;
    for (const item of check.issues ?? []) issues.push({ ...item, check: check.name });
  }
  return { ok: summary.fail === 0, platform: name, checks, summary, issues };
}

export function formatPresubmitGate(result) {
  const gate = result && typeof result === 'object' ? result : {};
  const summary = gate.summary ?? { pass: 0, warn: 0, fail: 0, skip: 0 };
  const lines = [
    `pre-submit gate (${gate.platform ?? 'unknown'}): ${gate.ok ? 'PASS' : 'FAIL'}  (pass ${summary.pass ?? 0}, warn ${summary.warn ?? 0}, fail ${summary.fail ?? 0}, skip ${summary.skip ?? 0})`,
  ];
  for (const check of gate.checks ?? []) {
    lines.push(`  [${String(check.status ?? 'skip').toUpperCase()}] ${check.name} — ${check.message ?? ''}`);
    for (const item of check.issues ?? []) {
      lines.push(`      ${item.level}: ${item.message}`);
    }
  }
  return lines.join('\n');
}
