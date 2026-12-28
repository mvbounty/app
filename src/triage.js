import { slugify } from './programs.js';
import { scoreVector } from './cvss.js';

const FINDING_KEYS = [
  'finding_id',
  'rank',
  'risk_score',
  'severity',
  'exposure',
  'file',
  'line',
  'category',
  'title',
  'evidence',
  'evidence_ref',
  'pattern_hint_ids',
  'surface_entry',
  'source',
  'validated',
  'citation_verified',
  'cvss_vector',
  'cwe',
];

const SEVERITY_MAP = {
  critical: 'Critical',
  crit: 'Critical',
  high: 'High',
  medium: 'Medium',
  med: 'Medium',
  moderate: 'Medium',
  low: 'Low',
  info: 'Info',
  informational: 'Info',
  informative: 'Info',
  none: 'Info',
};

const VERDICTS = ['real', 'likely', 'false-positive', 'needs-info'];

const CWE_BY_CATEGORY = {
  xss: 'CWE-79',
  'cross-site-scripting': 'CWE-79',
  injection: 'CWE-74',
  'access-control': 'CWE-639',
  auth: 'CWE-287',
  authentication: 'CWE-287',
  authorization: 'CWE-862',
  ssrf: 'CWE-918',
  'path-traversal': 'CWE-22',
  csrf: 'CWE-352',
  'cross-site-request-forgery': 'CWE-352',
  'info-leak': 'CWE-200',
  'information-disclosure': 'CWE-200',
  deserialization: 'CWE-502',
  secrets: 'CWE-798',
  redirect: 'CWE-601',
  'open-redirect': 'CWE-601',
  'header-trust': 'CWE-644',
  tls: 'CWE-295',
  dos: 'CWE-400',
  concurrency: 'CWE-362',
  session: 'CWE-384',
  upload: 'CWE-434',
  crypto: 'CWE-327',
  'api-contract': 'CWE-20',
  'data-integrity': 'CWE-20',
  'error-handling': 'CWE-209',
  'resource-lifecycle': 'CWE-404',
  'supply-chain': 'CWE-1104',
  security: '',
};

const IMPACT_BY_CATEGORY = {
  xss: "An attacker can execute arbitrary JavaScript in a victim's browser session.",
  injection: 'An attacker can alter backend queries or commands and potentially read or modify application data.',
  'access-control': 'An attacker can read or modify resources belonging to other users or tenants.',
  auth: 'An attacker can bypass authentication or impersonate another user.',
  ssrf: 'An attacker can make the server send requests to internal or otherwise unintended hosts.',
  'path-traversal': 'An attacker can read or write files outside the intended directory.',
  csrf: 'An attacker can cause a logged-in victim to perform unintended state-changing actions.',
  'info-leak': 'Sensitive application data can be disclosed to an unauthorized party.',
  deserialization: 'An attacker can control deserialized objects, potentially leading to code execution.',
  secrets: 'Exposed credentials or secret values can be used to access protected systems.',
  redirect: 'An attacker can redirect users to an attacker-controlled destination.',
  'header-trust': 'An attacker can spoof trusted headers and influence application behavior or access control.',
  tls: 'An attacker can intercept or tamper with traffic due to weak TLS validation.',
  dos: 'An attacker can exhaust resources and degrade or deny service availability.',
  concurrency: 'A race condition can corrupt state or bypass intended checks under concurrent requests.',
  session: 'An attacker can hijack or fixate a victim session.',
  upload: 'An attacker can upload unintended or executable files to the application.',
  crypto: 'Weak cryptography can expose or allow tampering with protected data.',
  'api-contract': 'Clients can send unexpected input that violates the intended API contract.',
  'data-integrity': 'An attacker can modify data in ways that violate integrity assumptions.',
  'error-handling': 'Detailed errors can leak implementation details or mask failures.',
  'resource-lifecycle': 'Improper resource cleanup can leak resources or leave stale state behind.',
  'supply-chain': 'A compromised or untrusted dependency can affect the application.',
};

const REMEDIATION_BY_CATEGORY = {
  xss: 'Encode output for the correct context and validate untrusted input before rendering.',
  injection: 'Use parameterized queries or safe command construction and validate untrusted input.',
  'access-control': 'Enforce authorization checks on the server for every object and action.',
  auth: 'Enforce authentication checks consistently on the server and reject unauthenticated requests.',
  ssrf: 'Validate and allowlist destination hosts, and block access to internal address ranges.',
  'path-traversal': 'Normalize and restrict file paths to an allowlisted base directory.',
  csrf: 'Require per-request anti-CSRF tokens for state-changing requests.',
  'info-leak': 'Return only the minimum necessary data and remove sensitive details from responses.',
  deserialization: 'Use safe serialization formats and validate types before deserializing untrusted input.',
  secrets: 'Remove secrets from source and rotate any exposed credentials.',
  redirect: 'Validate redirect targets against an allowlist of trusted destinations.',
  'header-trust': 'Only trust proxy headers from known intermediaries and strip client-supplied values.',
  tls: 'Enforce current TLS versions, strong ciphers and proper certificate validation.',
  dos: 'Apply rate limits, input bounds and resource quotas on expensive operations.',
  concurrency: 'Use atomic operations or locking and add concurrent regression tests.',
  session: 'Rotate session identifiers on login and enforce secure cookie attributes.',
  upload: 'Validate file type, content and size, and store uploads outside executable paths.',
  crypto: 'Use standard, current algorithms with secure parameters and key management.',
  'api-contract': 'Validate request payloads against the schema and reject unexpected fields.',
  'data-integrity': 'Validate input and enforce transactional integrity constraints.',
  'error-handling': 'Return generic error messages and log details server-side.',
  'resource-lifecycle': 'Release resources on all paths and ensure cleanup on error.',
  'supply-chain': 'Pin dependencies, review provenance and monitor advisories.',
};

const SYSTEM_PROMPT = `You are an expert bug-bounty triager. Assess whether the given MergeVet audit finding is a real, reportable security bug for the target program.

Return ONLY one strict JSON object with exactly these keys and no surrounding prose or markdown:
{
  "verdict": "real" | "likely" | "false-positive" | "needs-info",
  "confidence": number between 0 and 1,
  "severity": "Critical" | "High" | "Medium" | "Low" | "Info",
  "cvss_vector": "CVSS:3.1/..." or "",
  "cwe": "CWE-xxx" or "",
  "title": string,
  "summary": string,
  "steps": [string, ...],
  "impact": string,
  "root_cause": string,
  "remediation": string,
  "duplicate_query": string,
  "references": [string, ...]
}

Rules:
- Base every judgement on the supplied finding, file snippet and pattern context; do not invent evidence.
- If evidence is missing or inconclusive, prefer "needs-info" and a lower confidence.
- "steps" must contain at least 3 concrete reproduction steps when the verdict is "real" or "likely".
- "duplicate_query" must be a short search query suitable for checking known duplicate reports.
- Output valid JSON only.`;

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function asString(value) {
  if (value === undefined || value === null) return '';
  return String(value);
}

function cleanString(value) {
  if (typeof value === 'string') return value.trim();
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return '';
}

function normalizeSeverity(value) {
  const key = asString(value).trim().toLowerCase();
  if (!key) return '';
  return Object.hasOwn(SEVERITY_MAP, key) ? SEVERITY_MAP[key] : '';
}

function normalizeCvss(value, { requirePrefix = false } = {}) {
  const text = asString(value).trim();
  if (!text) return '';
  if (requirePrefix && !/^CVSS:3\.1\//i.test(text)) return '';
  try {
    const scored = scoreVector(text);
    return scored.vector.startsWith('CVSS:3.1/') ? scored.vector : '';
  } catch {
    return '';
  }
}

function normalizeCwe(value) {
  const text = cleanString(value);
  if (!text) return '';
  const match = text.match(/CWE[\s-]*(\d+)/i);
  if (match) return `CWE-${match[1]}`;
  if (/^\d+$/.test(text)) return `CWE-${text}`;
  return '';
}

function normalizeCategory(value) {
  return asString(value)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

function hasTokenSequence(tokens, needle) {
  if (needle.length === 0 || needle.length > tokens.length) return false;
  for (let i = 0; i <= tokens.length - needle.length; i += 1) {
    let match = true;
    for (let j = 0; j < needle.length; j += 1) {
      if (tokens[i + j] !== needle[j]) {
        match = false;
        break;
      }
    }
    if (match) return true;
  }
  return false;
}

function lookupByCategory(map, category) {
  const normalized = normalizeCategory(category);
  if (!normalized) return '';
  if (Object.prototype.hasOwnProperty.call(map, normalized)) return map[normalized];
  const tokens = normalized.split('-').filter(Boolean);
  for (const [key, value] of Object.entries(map)) {
    if (key === 'security') continue;
    if (hasTokenSequence(tokens, key.split('-').filter(Boolean))) return value;
  }
  return '';
}

function singleLine(value, maxLength = 200) {
  const text = asString(value).replace(/\s+/g, ' ').trim();
  if (!text) return '';
  if (text.length <= maxLength) return text;
  return `${text.slice(0, Math.max(0, maxLength - 3)).trimEnd()}...`;
}

function locationFromFinding(finding) {
  const file = asString(finding?.file).trim();
  if (!file) return '';
  const line = finding?.line;
  if (line === undefined || line === null || String(line).trim() === '') return file;
  return `${file}:${line}`;
}

function codeFenceFor(text) {
  const runs = String(text ?? '').match(/`+/g) ?? [];
  const longest = runs.reduce((max, run) => Math.max(max, run.length), 0);
  return '`'.repeat(Math.max(3, longest + 1));
}

function buildEvidenceBlock(finding, location) {
  const evidenceText = asString(finding?.evidence);
  const evidenceRef = asString(finding?.evidence_ref).trim();
  const fence = codeFenceFor(evidenceText || '(no evidence captured)');
  const lines = [`Location: ${location ? `\`${location}\`` : '(not provided)'}`];
  if (evidenceRef) lines.push(`Evidence reference: ${evidenceRef}`);
  lines.push('');
  lines.push(`${fence}text`);
  lines.push(evidenceText || '(no evidence captured)');
  lines.push(fence);
  return lines.join('\n');
}

function buildImpact(finding, severity, asset) {
  const categoryImpact = lookupByCategory(IMPACT_BY_CATEGORY, finding?.category);
  if (categoryImpact) return categoryImpact;
  const target = asset || 'the target';
  if (severity === 'Low' || severity === 'Info') {
    return `The weakness has limited security impact on ${target} but should still be fixed.`;
  }
  return `Successful exploitation could compromise the confidentiality, integrity or availability of ${target}.`;
}

function buildRemediation(finding, location, category) {
  const categoryRemediation = lookupByCategory(REMEDIATION_BY_CATEGORY, category);
  if (categoryRemediation) return categoryRemediation;
  const where = location || 'the affected code path';
  const subject = category || 'security';
  return `Add a regression test for ${where} and enforce the missing ${subject} check.`;
}

function buildRootCause(finding, location, category) {
  const subject = category || 'input handling';
  const where = location ? ` at ${location}` : '';
  const evidenceSnippet = singleLine(finding?.evidence, 120);
  if (evidenceSnippet) {
    return `The ${subject} logic${where} fails to enforce the expected security check for the input in the evidence (${evidenceSnippet}).`;
  }
  return `The ${subject} logic${where} fails to enforce the expected security check.`;
}

export function findingsFromAudit(input) {
  if (input === null || input === undefined) return [];
  let list;
  if (Array.isArray(input)) {
    list = input;
  } else if (isPlainObject(input)) {
    if (Array.isArray(input.findings)) {
      list = input.findings;
    } else if (isPlainObject(input.result) && Array.isArray(input.result.findings)) {
      list = input.result.findings;
    } else if (Array.isArray(input.result)) {
      list = input.result;
    } else if (Object.prototype.hasOwnProperty.call(input, 'findings')) {
      return [];
    } else if (FINDING_KEYS.some((key) => Object.prototype.hasOwnProperty.call(input, key))) {
      list = [input];
    } else {
      return [];
    }
  } else {
    return [];
  }
  return list.filter(isPlainObject).map((finding) => ({ ...finding }));
}

export function selectFinding(findings, selector) {
  const list = findingsFromAudit(findings);
  if (list.length === 0) throw new Error('no findings available to select from');
  if (selector === undefined || selector === null || String(selector).trim() === '') {
    return list[0];
  }
  if (typeof selector === 'number') {
    if (!Number.isInteger(selector) || selector < 0 || selector >= list.length) {
      throw new Error(`finding index out of range: ${selector} (have ${list.length} finding(s))`);
    }
    return list[selector];
  }
  const text = String(selector).trim();
  if (/^\d+$/.test(text)) {
    const index = Number(text);
    if (index < 0 || index >= list.length) {
      throw new Error(`finding index out of range: ${text} (have ${list.length} finding(s))`);
    }
    return list[index];
  }
  const found = list.find((finding) => asString(finding.finding_id) === text);
  if (!found) {
    throw new Error(`finding not found: ${text} (have ${list.length} finding(s))`);
  }
  return found;
}

export function draftFromFinding(
  finding,
  { program = '', asset = '', researcher = '', slug = '' } = {},
) {
  const source = isPlainObject(finding) ? finding : {};
  const programText = asString(program).trim();
  const researcherText = asString(researcher).trim();
  const title = asString(source.title).trim() || 'Untitled finding';
  const findingId = asString(source.finding_id).trim();
  const category = asString(source.category).trim();
  const location = locationFromFinding(source);
  const resolvedAsset =
    asString(asset).trim() || location;
  const severity = normalizeSeverity(source.severity);
  const cvssVector = normalizeCvss(source.cvss_vector, { requirePrefix: true });
  const cwe = normalizeCwe(source.cwe) || lookupByCategory(CWE_BY_CATEGORY, category);
  const patternIds = Array.isArray(source.pattern_hint_ids)
    ? source.pattern_hint_ids.map((id) => asString(id).trim()).filter(Boolean)
    : [];

  let draftSlug = asString(slug).trim() ? slugify(slug) : '';
  if (!draftSlug) {
    const slugBase = findingId || asString(source.title).trim();
    draftSlug = slugify(`${programText || 'finding'}-${slugBase}`);
  }
  if (!draftSlug) draftSlug = 'finding';

  const evidenceSnippet = singleLine(source.evidence, 200);
  const summaryParts = [`${title}.`];
  if (category) summaryParts.push(`Category: ${category}.`);
  if (source.risk_score !== undefined && source.risk_score !== null && String(source.risk_score).trim() !== '') {
    summaryParts.push(`Risk score: ${source.risk_score}.`);
  }
  if (location) summaryParts.push(`Location: ${location}.`);
  if (evidenceSnippet) summaryParts.push(`Evidence: ${evidenceSnippet}`);

  const stepEvidence = singleLine(source.evidence, 160);
  const locationText = location || 'the target';
  const subject = category || 'vulnerable';
  const expected = category
    ? `the ${category} check is bypassed`
    : 'the application behaves insecurely instead of enforcing the expected check';
  const steps = [
    `1. Inspect ${locationText} and locate the ${subject} code path for "${title}".`,
    stepEvidence
      ? `2. Provide the input or trigger captured in the evidence: ${stepEvidence}`
      : `2. Send a crafted request or input that reaches the ${subject} code path in ${locationText}.`,
    `3. Confirm the expected result: ${locationText} exhibits "${title}" (${expected}) and record the response as proof.`,
  ];

  return {
    slug: draftSlug,
    title,
    program: programText,
    asset: resolvedAsset,
    severity,
    cvss: '',
    cvss_vector: cvssVector,
    cwe,
    status: 'draft',
    date: new Date().toISOString().slice(0, 10),
    researcher: researcherText,
    summary: summaryParts.join(' '),
    steps,
    evidence: buildEvidenceBlock(source, location),
    impact: buildImpact(source, severity, resolvedAsset),
    root_cause: buildRootCause(source, location, category),
    remediation: buildRemediation(source, location, category),
    references: '',
    pattern_ids: patternIds,
  };
}

export function buildTriageMessages(finding, context = {}) {
  const source = isPlainObject(finding) ? { ...finding } : {};
  const ctx = isPlainObject(context) ? context : {};
  const payload = {
    finding: source,
    program: cleanString(ctx.program),
    asset: cleanString(ctx.asset),
  };
  if (ctx.file_snippet !== undefined && ctx.file_snippet !== null && String(ctx.file_snippet).trim() !== '') {
    payload.file_snippet = ctx.file_snippet;
  }
  if (ctx.pattern !== undefined && ctx.pattern !== null) {
    const hasPattern = typeof ctx.pattern === 'string' ? ctx.pattern.trim() !== '' : true;
    if (hasPattern) payload.pattern = ctx.pattern;
  }
  return [
    { role: 'system', content: SYSTEM_PROMPT },
    { role: 'user', content: JSON.stringify(payload, null, 2) },
  ];
}

function extractFirstJsonObject(text) {
  for (let start = 0; start < text.length; start += 1) {
    if (text[start] !== '{') continue;
    let depth = 0;
    let inString = false;
    let escape = false;
    for (let i = start; i < text.length; i += 1) {
      const ch = text[i];
      if (inString) {
        if (escape) {
          escape = false;
        } else if (ch === '\\') {
          escape = true;
        } else if (ch === '"') {
          inString = false;
        }
        continue;
      }
      if (ch === '"') {
        inString = true;
      } else if (ch === '{') {
        depth += 1;
      } else if (ch === '}') {
        depth -= 1;
        if (depth === 0) {
          const candidate = text.slice(start, i + 1);
          try {
            const parsed = JSON.parse(candidate);
            if (isPlainObject(parsed)) return parsed;
          } catch {
            // Not valid JSON; keep scanning for a later object.
          }
          break;
        }
      }
    }
  }
  return null;
}

function normalizeVerdict(value) {
  const key = cleanString(value).toLowerCase().replace(/[\s_]+/g, '-');
  if (['false-positive', 'falsepositive', 'fp'].includes(key)) return 'false-positive';
  if (['needs-info', 'needsinfo', 'needs-more-info', 'unknown', 'insufficient-info'].includes(key)) {
    return 'needs-info';
  }
  if (['true-positive', 'confirmed'].includes(key)) return 'real';
  return VERDICTS.includes(key) ? key : 'needs-info';
}

function normalizeConfidence(value) {
  if (value === undefined || value === null || value === '' || typeof value === 'boolean') return 0.5;
  const n = Number(value);
  if (!Number.isFinite(n)) return 0.5;
  if (n < 0) return 0;
  if (n > 1) return 1;
  return n;
}

function normalizeSteps(value) {
  if (Array.isArray(value)) {
    return value.map((item) => cleanString(item)).filter(Boolean);
  }
  if (typeof value === 'string') {
    return value
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
  }
  return [];
}

function normalizeReferences(value) {
  if (Array.isArray(value)) {
    return value.map((item) => cleanString(item)).filter(Boolean);
  }
  if (typeof value === 'string') {
    return value
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
  }
  return [];
}

export function parseTriageResponse(text) {
  if (typeof text !== 'string' || text.trim() === '') {
    throw new Error('triage response is empty or not a string');
  }
  const parsed = extractFirstJsonObject(text);
  if (!parsed) {
    throw new Error(`could not parse JSON object from triage response: ${singleLine(text, 160) || text.slice(0, 160)}`);
  }
  return {
    verdict: normalizeVerdict(parsed.verdict),
    confidence: normalizeConfidence(parsed.confidence),
    severity: normalizeSeverity(parsed.severity),
    cvss_vector: normalizeCvss(parsed.cvss_vector),
    cwe: normalizeCwe(parsed.cwe),
    title: cleanString(parsed.title),
    summary: cleanString(parsed.summary),
    steps: normalizeSteps(parsed.steps),
    impact: cleanString(parsed.impact),
    root_cause: cleanString(parsed.root_cause),
    remediation: cleanString(parsed.remediation),
    duplicate_query: cleanString(parsed.duplicate_query),
    references: normalizeReferences(parsed.references),
  };
}

export function mergeTriage(draft, triage) {
  const base = { ...(isPlainObject(draft) ? draft : {}) };
  if (Array.isArray(base.steps)) base.steps = [...base.steps];
  if (Array.isArray(base.pattern_ids)) base.pattern_ids = [...base.pattern_ids];
  const t = isPlainObject(triage) ? triage : {};

  for (const field of ['title', 'summary', 'impact', 'root_cause', 'remediation']) {
    const value = cleanString(t[field]);
    if (value) base[field] = value;
  }

  const severity = normalizeSeverity(t.severity);
  if (severity) base.severity = severity;
  const cvssVector = normalizeCvss(t.cvss_vector);
  if (cvssVector) base.cvss_vector = cvssVector;
  const cwe = normalizeCwe(t.cwe);
  if (cwe) base.cwe = cwe;

  if (Array.isArray(t.steps)) {
    const steps = t.steps.map((item) => cleanString(item)).filter(Boolean);
    if (steps.length > 0) base.steps = steps;
  }
  const references = normalizeReferences(t.references);
  if (references.length > 0) base.references = references.join('\n');

  const prior = isPlainObject(base.triage) ? base.triage : {};
  base.triage = {
    verdict: normalizeVerdict(t.verdict ?? prior.verdict),
    confidence: normalizeConfidence(t.confidence ?? prior.confidence),
    duplicate_query: cleanString(t.duplicate_query ?? prior.duplicate_query),
  };
  return base;
}

export async function triageFinding(
  finding,
  { llm, program = '', asset = '', context = {}, temperature = 0.1, maxTokens = 1200 } = {},
) {
  if (!llm || typeof llm.chat !== 'function') {
    throw new Error('triageFinding requires an llm client with a chat() method');
  }
  const ctx = isPlainObject(context) ? context : {};
  const messages = buildTriageMessages(finding, { program, asset, ...ctx });
  const result = await llm.chat(messages, { temperature, maxTokens });
  const text = result && typeof result.text === 'string' ? result.text : '';
  if (!text.trim()) throw new Error('LLM returned an empty triage response');
  return parseTriageResponse(text);
}

export function ledgerInputFromDraft(draft, { report = '', notes = '' } = {}) {
  const d = isPlainObject(draft) ? draft : {};
  const baseNotes = cleanString(notes);
  const extras = [];
  const cvssVector = cleanString(d.cvss_vector);
  if (cvssVector) extras.push(`cvss_vector: ${cvssVector}`);
  const cwe = cleanString(d.cwe);
  if (cwe) extras.push(`cwe: ${cwe}`);
  const patterns = Array.isArray(d.pattern_ids)
    ? d.pattern_ids.map((item) => cleanString(item)).filter(Boolean)
    : cleanString(d.pattern_ids)
      ? [cleanString(d.pattern_ids)]
      : [];
  if (patterns.length > 0) {
    extras.push(`pattern_ids: ${patterns.slice(0, 12).join(', ')}`);
  }
  let noteText = [baseNotes, extras.join('\n')].filter(Boolean).join('\n');
  if (noteText.length > 1000) noteText = `${noteText.slice(0, 997)}...`;

  return {
    program: cleanString(d.program),
    title: cleanString(d.title),
    asset: cleanString(d.asset),
    severity: cleanString(d.severity),
    status: 'draft',
    report: asString(report).trim(),
    notes: noteText,
  };
}
