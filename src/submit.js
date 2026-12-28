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

/** Map a report severity (any case, CVSS-style names) to a HackerOne rating. */
export function mapSeverityToHackerOne(severity) {
  const key = String(severity ?? '').trim().toLowerCase();
  return HACKERONE_SEVERITY_MAP[key] || 'medium';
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
    vulnerability_information: report.body || composeReportBody(report),
    severity_rating: mapSeverityToHackerOne(resolveReportSeverity(report)),
  };
  const impact = toText(report.impact);
  if (impact) attributes.impact = impact;
  if (credentials.weaknessId !== undefined && credentials.weaknessId !== null && credentials.weaknessId !== '') {
    attributes.weakness_id = credentials.weaknessId;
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
    return {
      url: 'https://api.hackerone.com/v1/hackers/reports',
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
    const base = String(credentials.baseUrl || 'https://api.bugcrowd.com').replace(/\/+$/, '');
    const url = base.endsWith('/submissions') ? base : `${base}/submissions`;
    const programId = requireBugcrowdProgramId(report, credentials);
    const resolvedSeverity = resolveReportSeverity(report);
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
      severity: String(resolvedSeverity || 'medium').toLowerCase(),
    };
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
        'Content-Type': 'application/vnd.api+json',
        Accept: 'application/vnd.bugcrowd+json',
        Authorization: `Token ${credentials.token ?? ''}`,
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
  const webhookUrl = credentials.webhookUrl || credentials.url;
  if (!webhookUrl) {
    throw new Error('webhook submission requires credentials.webhookUrl (or credentials.url)');
  }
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
