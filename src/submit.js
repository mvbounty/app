import { scoreVector, severityFromScore } from './cvss.js';

export const PLATFORMS = ['hackerone', 'bugcrowd', 'webhook'];

const HACKERONE_SEVERITY_MAP = {
  none: 'none',
  info: 'none',
  informational: 'none',
  low: 'low',
  medium: 'medium',
  moderate: 'medium',
  high: 'high',
  critical: 'critical',
};

// Bugcrowd's submission API uses priority integers: 1 = P1 Critical through
// 5 = P5 Informational.
const BUGCROWD_SEVERITY_MAP = {
  critical: 1,
  high: 2,
  severe: 2,
  medium: 3,
  moderate: 3,
  low: 4,
  info: 5,
  informational: 5,
  none: 5,
};

/** Map a report severity (any case, CVSS-style names) to a HackerOne rating. */
export function mapSeverityToHackerOne(severity) {
  const key = String(severity ?? '').trim().toLowerCase();
  return HACKERONE_SEVERITY_MAP[key] || 'medium';
}

/** Map a report severity (any case, CVSS-style names, or 1-5) to a Bugcrowd priority integer. */
export function mapSeverityToBugcrowd(severity) {
  const key = String(severity ?? '').trim().toLowerCase();
  if (/^[1-5]$/.test(key)) return Number(key);
  return BUGCROWD_SEVERITY_MAP[key] || 3;
}

function stripLeadingTokenPrefix(value, { all = false } = {}) {
  let token = toText(value);
  const prefix = /^token\s+/i;
  if (all) {
    while (prefix.test(token)) token = token.replace(prefix, '').trim();
  } else if (prefix.test(token)) {
    token = token.replace(prefix, '').trim();
  }
  return token;
}

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

function isLoopbackHost(hostname) {
  return LOOPBACK_HOSTS.has(String(hostname ?? '').toLowerCase());
}

/**
 * Validate a credential-supplied service base URL: https, or http on loopback
 * (for local mocks). Prevents sending API credentials over cleartext HTTP.
 */
function normalizeServiceBaseUrl(raw, fallback, label) {
  const value = String(raw || fallback).replace(/\/+$/, '');
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`${label} base URL is invalid: ${value}`);
  }
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname))) {
    throw new Error(`${label} base URL must be https (or http on loopback): ${value}`);
  }
  return value;
}

function validateWebhookUrl(raw) {
  const value = String(raw ?? '').trim();
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`webhook URL is invalid: ${value}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`webhook URL must be http(s): ${value}`);
  }
  return value;
}

function firstText(...values) {
  for (const value of values) {
    const text = toText(value);
    if (text) return text;
  }
  return '';
}

function parseJsonCredentialObject(text) {
  let raw;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error('Invalid JSON credential text');
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Credential JSON must be an object');
  }
  return raw;
}

function normalizeJsonCredential(platform, raw) {
  if (platform === 'hackerone' || platform === 'bugcrowd') {
    const username = firstText(raw.username, raw.apiUsername, raw.api_username);
    const rawToken = firstText(raw.token, raw.apiToken, raw.api_token, raw.apiKey, raw.api_key);
    const token = platform === 'bugcrowd' ? stripLeadingTokenPrefix(rawToken) : rawToken;
    const teamHandle = firstText(raw.teamHandle, raw.team_handle);
    const programId = firstText(raw.programId, raw.program_id);
    const targetId = firstText(raw.targetId, raw.target_id);
    const weaknessId = firstText(raw.weaknessId, raw.weakness_id);
    const structuredScopeId = firstText(raw.structuredScopeId, raw.structured_scope_id);
    const vrtId = firstText(raw.vrtId, raw.vrt_id);
    const webhookUrl = firstText(raw.webhookUrl, raw.webhook_url);
    const baseUrl = firstText(raw.baseUrl, raw.base_url);
    const result = {};
    if (username) result.username = username;
    if (token) result.token = token;
    if (teamHandle) result.teamHandle = teamHandle;
    if (programId) result.programId = programId;
    if (targetId) result.targetId = targetId;
    if (weaknessId) result.weaknessId = weaknessId;
    if (structuredScopeId) result.structuredScopeId = structuredScopeId;
    if (vrtId) result.vrtId = vrtId;
    if (webhookUrl) result.webhookUrl = webhookUrl;
    if (baseUrl) result.baseUrl = baseUrl;
    return result;
  }
  const result = {};
  for (const [key, value] of Object.entries(raw)) {
    if (typeof value === 'string') result[key] = value.trim();
    else if (value !== undefined) result[key] = value;
  }
  return result;
}

/**
 * Parse a credential file's text into submission credentials.
 *
 * hackerone:
 *   - `username:token` -> `{ username, token }` (split on the first colon)
 *   - single value -> `{ token }` (pass username separately)
 * bugcrowd:
 *   - `Token <token>`, `Token <id>:<secret>`, or bare `<id>:<secret>`
 *     -> `{ token }` with the `Token ` prefix stripped (first non-empty line)
 * webhook/other:
 *   - JSON object -> trimmed key/value object
 *   - other text -> `{ token: <trimmed text> }`
 * Any platform: text beginning with `{` is parsed as JSON. Recognized aliases
 * are `username|apiUsername|api_username`, `token|apiToken|api_token`,
 * `teamHandle|team_handle`; bugcrowd also accepts `programId|program_id`.
 */
export function parseCredentialText(platform, text) {
  const name = String(platform ?? '').trim().toLowerCase();
  const raw = typeof text === 'string' ? text : text === undefined || text === null ? '' : String(text);
  const trimmed = raw.trim();
  if (trimmed.startsWith('{')) {
    return normalizeJsonCredential(name, parseJsonCredentialObject(trimmed));
  }
  const line = raw.split(/\r?\n/).map((item) => item.trim()).find(Boolean) || '';
  if (!line) return {};
  if (name === 'bugcrowd') {
    const token = stripLeadingTokenPrefix(line);
    return token ? { token } : {};
  }
  if (name === 'hackerone') {
    const separator = line.indexOf(':');
    if (separator > 0 && separator < line.length - 1) {
      return {
        username: line.slice(0, separator).trim(),
        token: line.slice(separator + 1).trim(),
      };
    }
    return { token: line };
  }
  if (name === 'webhook') return { webhookUrl: line };
  return { token: line };
}

function toText(value) {
  if (value === undefined || value === null) return '';
  if (Array.isArray(value)) return value.map((item) => String(item)).join('\n').trim();
  return String(value).trim();
}

function deriveSeverityFromCvss(report = {}) {
  for (const value of [report.cvss_vector, report.cvss]) {
    const text = toText(value);
    if (!text) continue;
    try {
      return scoreVector(text).severity;
    } catch {
      // Some drafts store a numeric base score in `cvss` instead of a vector.
      if (/^\d+(?:\.\d+)?$/.test(text)) {
        try {
          return severityFromScore(Number(text));
        } catch {
          // Invalid score; try the next source.
        }
      }
    }
  }
  return '';
}

function resolveReportSeverity(report = {}) {
  const explicit = toText(report.severity);
  if (explicit) return explicit;
  return deriveSeverityFromCvss(report);
}

function stripMarkdownSection(markdown, heading) {
  const re = new RegExp(`(?:^|\\n)##\\s+${heading}[ \\t]*\\n[\\s\\S]*?(?=\\n##\\s+|$)`, 'i');
  return String(markdown ?? '')
    .replace(re, '')
    .replace(/\n{3,}/g, '\n\n')
    .replace(/^\n+/, '');
}

function markdownSection(title, value) {
  if (value === undefined || value === null) return '';
  const text = Array.isArray(value)
    ? value.map((item) => String(item)).join('\n')
    : String(value).trim();
  if (!text) return '';
  return `## ${title}\n\n${text}`;
}

function composeReportBody(report = {}) {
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
    markdownSection('CVSS Vector', toText(report.cvss_vector) || report.cvss),
    markdownSection('CWE', report.cwe),
    markdownSection('Remediation', report.remediation),
    markdownSection('References', report.references),
  ]
    .filter(Boolean)
    .join('\n\n');
}

export function hackerOneReportBody(report = {}, credentials = {}) {
  const attributes = {
    team_handle: credentials.teamHandle || report.program || '',
    title: report.title || '',
    vulnerability_information: stripMarkdownSection(report.body || composeReportBody(report), 'Impact'),
    severity_rating: mapSeverityToHackerOne(resolveReportSeverity(report)),
  };
  const impact = toText(report.impact) || toText(report.summary) || 'Refer to the vulnerability information.';
  attributes.impact = impact;
  const weaknessRaw = credentials.weaknessId ?? credentials.weakness_id ?? report.weakness_id ?? report.weaknessId;
  if (weaknessRaw !== undefined && weaknessRaw !== null && String(weaknessRaw).trim() !== '') {
    const numericWeakness = Number(weaknessRaw);
    attributes.weakness_id = Number.isInteger(numericWeakness) ? numericWeakness : weaknessRaw;
  }
  const structuredScopeRaw = credentials.structuredScopeId ?? credentials.structured_scope_id ?? report.structured_scope_id ?? report.structuredScopeId;
  if (structuredScopeRaw !== undefined && structuredScopeRaw !== null && String(structuredScopeRaw).trim() !== '') {
    const numeric = Number(structuredScopeRaw);
    attributes.structured_scope_id = Number.isInteger(numeric) ? numeric : structuredScopeRaw;
  }
  return attributes;
}

function resolveBugcrowdProgramId(report = {}, credentials = {}) {
  return toText(credentials.programId) || toText(credentials.program_id) || toText(report.program);
}

function requireBugcrowdProgramId(report = {}, credentials = {}) {
  const programId = resolveBugcrowdProgramId(report, credentials);
  if (!programId) {
    throw new Error(
      'Bugcrowd submission requires a program ID: credentials.programId, credentials.program_id, or report.program',
    );
  }
  return programId;
}

export function buildSubmissionPayload(platform, report = {}, credentials = {}) {
  const name = String(platform ?? '').trim().toLowerCase();
  if (!PLATFORMS.includes(name)) {
    throw new Error(`Unknown platform: ${platform}. Supported platforms: ${PLATFORMS.join(', ')}`);
  }

  if (name === 'hackerone') {
    const username = credentials.username ?? '';
    const token = credentials.token ?? '';
    const authorization = `Basic ${Buffer.from(`${username}:${token}`, 'utf8').toString('base64')}`;
    const base = normalizeServiceBaseUrl(credentials.baseUrl, 'https://api.hackerone.com', 'HackerOne');
    const url = base.endsWith('/v1/hackers/reports') ? base : `${base}/v1/hackers/reports`;
    return {
      url,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        Authorization: authorization,
      },
      body: {
        data: {
          type: 'report',
          attributes: hackerOneReportBody(report, credentials),
        },
      },
    };
  }

  if (name === 'bugcrowd') {
    const base = normalizeServiceBaseUrl(credentials.baseUrl, 'https://api.bugcrowd.com', 'Bugcrowd');
    const url = base.endsWith('/submissions') ? base : `${base}/submissions`;
    const programId = requireBugcrowdProgramId(report, credentials);
    // Bugcrowd API 1.4.1 documents `target` as an optional JSON:API
    // relationship whose id is the target resource UUID. Free-form asset text
    // is not a valid target id, so only use explicit target identifiers.
    const target =
      toText(credentials.targetId) ||
      toText(credentials.target) ||
      toText(report.target_id);
    let description = report.body || composeReportBody(report);
    if (!target) {
      const asset = toText(report.asset);
      if (asset && !description.includes(asset)) {
        description = [description, markdownSection('Asset', asset)].filter(Boolean).join('\n\n');
      }
    }
    const attributes = {
      title: report.title || '',
      description,
    };
    const severityKey = String(resolveReportSeverity(report) || '').trim().toLowerCase();
    let severityCode;
    if (severityKey === '') severityCode = BUGCROWD_SEVERITY_MAP.medium;
    else if (/^[1-5]$/.test(severityKey)) severityCode = Number(severityKey);
    else if (Object.hasOwn(BUGCROWD_SEVERITY_MAP, severityKey)) severityCode = BUGCROWD_SEVERITY_MAP[severityKey];
    if (severityCode !== undefined) attributes.severity = severityCode;
    const cvssVector = toText(report.cvss_vector) || toText(report.cvss);
    if (/^CVSS:(3\.[01]|4\.0)\//.test(cvssVector)) attributes.cvss_string = cvssVector;
    const vrtId = toText(report.vrt_id) || toText(credentials.vrtId);
    if (vrtId) attributes.vrt_id = vrtId;
    const relationships = {
      program: {
        data: { type: 'program', id: programId },
      },
    };
    if (target) {
      relationships.target = {
        data: { type: 'target', id: target },
      };
    }
    return {
      url,
      method: 'POST',
      headers: {
        'Content-Type': 'application/vnd.bugcrowd.v4+json',
        Accept: 'application/vnd.bugcrowd+json',
        Authorization: `Token ${stripLeadingTokenPrefix(credentials.token)}`,
      },
      body: {
        data: {
          type: 'submission',
          attributes,
          relationships,
        },
      },
    };
  }

  // webhook
  const rawWebhookUrl = credentials.webhookUrl || credentials.url;
  if (!rawWebhookUrl) {
    throw new Error('webhook submission requires credentials.webhookUrl (or credentials.url)');
  }
  const webhookUrl = validateWebhookUrl(rawWebhookUrl);
  const headers = { 'Content-Type': 'application/json' };
  if (credentials.token) headers.Authorization = `Bearer ${credentials.token}`;
  return {
    url: webhookUrl,
    method: 'POST',
    headers,
    body: {
      title: report.title || '',
      program: report.program || '',
      asset: report.asset || '',
      severity: resolveReportSeverity(report) || 'Medium',
      cvss: report.cvss || '',
      cwe: report.cwe || '',
      body: report.body || composeReportBody(report),
      submitted_at: new Date().toISOString(),
    },
  };
}

function validateCredentials(platform, report, credentials) {
  if (platform === 'hackerone') {
    if (!credentials.username) throw new Error('HackerOne submission requires credentials.username');
    if (!credentials.token) throw new Error('HackerOne submission requires credentials.token');
    if (!credentials.teamHandle && !report.program) {
      throw new Error('HackerOne submission requires credentials.teamHandle or report.program');
    }
    return;
  }
  if (platform === 'bugcrowd') {
    if (!credentials.token) throw new Error('Bugcrowd submission requires credentials.token');
    requireBugcrowdProgramId(report, credentials);
    return;
  }
  if (platform === 'webhook') {
    if (!credentials.webhookUrl && !credentials.url) {
      throw new Error('webhook submission requires credentials.webhookUrl (or credentials.url)');
    }
  }
}

function extractReportUrl(platform, response) {
  if (!response || typeof response !== 'object') return null;
  if (platform === 'hackerone') {
    return response.data?.attributes?.url || response.data?.links?.self || null;
  }
  if (platform === 'bugcrowd') {
    return response.data?.links?.self || null;
  }
  return null;
}

export async function submitReport({
  platform,
  report = {},
  credentials = {},
  fetchImpl = fetch,
  dryRun = false,
} = {}) {
  const name = String(platform ?? '').trim().toLowerCase();
  if (!PLATFORMS.includes(name)) {
    throw new Error(`Unknown platform: ${platform}. Supported platforms: ${PLATFORMS.join(', ')}`);
  }
  validateCredentials(name, report, credentials);

  const request = buildSubmissionPayload(name, report, credentials);
  if (dryRun) {
    return { platform: name, dryRun: true, request };
  }

  const res = await fetchImpl(request.url, {
    method: request.method,
    headers: request.headers,
    body: JSON.stringify(request.body),
  });

  const raw = typeof res.text === 'function' ? await res.text() : '';
  let response = null;
  if (raw) {
    try {
      response = JSON.parse(raw);
    } catch {
      response = raw;
    }
  }

  const ok = typeof res.ok === 'boolean' ? res.ok : res.status >= 200 && res.status < 300;
  if (!ok) {
    const snippet = raw.length > 500 ? `${raw.slice(0, 500)}...` : raw;
    const error = new Error(
      `${name} submission failed with status ${res.status}${snippet ? `: ${snippet}` : ''}`,
    );
    error.platform = name;
    error.status = res.status;
    error.body = response;
    throw error;
  }

  return {
    platform: name,
    dryRun: false,
    status: res.status,
    response,
    reportUrl: extractReportUrl(name, response),
  };
}
