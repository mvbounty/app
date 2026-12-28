/**
 * CVSS v3.1 base score calculator (FIRST specification).
 * Supports base vectors with a `CVSS:3.1/` prefix, a legacy `CVSS:3.0/`
 * prefix, or no prefix at all.
 */

const METRIC_ORDER = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];

const METRIC_VALUES = {
  AV: new Set(['N', 'A', 'L', 'P']),
  AC: new Set(['L', 'H']),
  PR: new Set(['N', 'L', 'H']),
  UI: new Set(['N', 'R']),
  S: new Set(['U', 'C']),
  C: new Set(['H', 'L', 'N']),
  I: new Set(['H', 'L', 'N']),
  A: new Set(['H', 'L', 'N']),
};

const AV_WEIGHT = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC_WEIGHT = { L: 0.77, H: 0.44 };
const PR_WEIGHT_UNCHANGED = { N: 0.85, L: 0.62, H: 0.27 };
const PR_WEIGHT_CHANGED = { N: 0.85, L: 0.68, H: 0.5 };
const UI_WEIGHT = { N: 0.85, R: 0.62 };
const CIA_WEIGHT = { H: 0.56, L: 0.22, N: 0 };

export const SEVERITIES = ['None', 'Low', 'Medium', 'High', 'Critical'];

function roundup(input) {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

/**
 * Parse and validate a CVSS 3.1 base vector.
 * Returns `{ version, AV, AC, PR, UI, S, C, I, A }` or throws a descriptive Error.
 */
export function parseCvssVector(vector) {
  if (typeof vector !== 'string' || vector.trim() === '') {
    throw new Error('CVSS vector must be a non-empty string');
  }
  const input = vector.trim();
  const parts = input.split('/').map((part) => part.trim());
  while (parts.length > 1 && parts[parts.length - 1] === '') parts.pop();
  let version = '3.1';
  let index = 0;

  if (/^CVSS:/i.test(parts[0])) {
    const match = parts[0].match(/^CVSS:(3\.[01])$/i);
    if (!match) {
      throw new Error(`unsupported CVSS version "${parts[0]}" in "${input}" (expected CVSS:3.1 or CVSS:3.0)`);
    }
    version = match[1];
    index = 1;
  }

  if (index >= parts.length) {
    throw new Error(`CVSS vector is missing base metrics: "${input}"`);
  }

  const metrics = {};
  Object.defineProperty(metrics, 'version', { value: version, enumerable: false, writable: true, configurable: true });
  for (; index < parts.length; index += 1) {
    const part = parts[index];
    if (!part) {
      throw new Error(`malformed CVSS vector "${input}": empty segment`);
    }
    const match = part.match(/^([A-Za-z]{1,3}):([A-Za-z0-9]+)$/);
    if (!match) {
      throw new Error(`malformed CVSS metric "${part}" in "${input}"`);
    }
    const key = match[1].toUpperCase();
    const value = match[2].toUpperCase();
    const allowed = METRIC_VALUES[key];
    if (!allowed) {
      throw new Error(`unknown CVSS metric "${match[1]}" in "${input}"`);
    }
    if (metrics[key] !== undefined) {
      throw new Error(`duplicate CVSS metric "${key}" in "${input}"`);
    }
    if (!allowed.has(value)) {
      throw new Error(
        `invalid value "${match[2]}" for CVSS metric ${key} in "${input}" (expected ${[...allowed].join('/')})`,
      );
    }
    metrics[key] = value;
  }

  const missing = METRIC_ORDER.filter((key) => metrics[key] === undefined);
  if (missing.length > 0) {
    throw new Error(`missing CVSS base metric(s) ${missing.join(', ')} in "${input}"`);
  }
  return metrics;
}

function serializeVector(metrics) {
  return `CVSS:${metrics.version || '3.1'}/${METRIC_ORDER.map((key) => `${key}:${metrics[key]}`).join('/')}`;
}

/** Compute the CVSS 3.1 base score, rounded up to one decimal per the FIRST spec. */
export function cvss31BaseScore(vector) {
  const metrics = typeof vector === 'string' ? parseCvssVector(vector) : vector;
  if (!metrics || typeof metrics !== 'object') {
    throw new Error('CVSS vector must be a string or a parsed metric object');
  }
  const scopeChanged = metrics.S === 'C';
  const confidentiality = CIA_WEIGHT[metrics.C];
  const integrity = CIA_WEIGHT[metrics.I];
  const availability = CIA_WEIGHT[metrics.A];
  if (confidentiality === undefined || integrity === undefined || availability === undefined) {
    throw new Error('CVSS metric object is missing C, I or A values');
  }
  const prTable = scopeChanged ? PR_WEIGHT_CHANGED : PR_WEIGHT_UNCHANGED;
  const av = AV_WEIGHT[metrics.AV];
  const ac = AC_WEIGHT[metrics.AC];
  const pr = prTable[metrics.PR];
  const ui = UI_WEIGHT[metrics.UI];
  if (av === undefined || ac === undefined || pr === undefined || ui === undefined) {
    throw new Error('CVSS metric object is missing AV, AC, PR or UI values');
  }

  const iss = 1 - (1 - confidentiality) * (1 - integrity) * (1 - availability);
  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    : 6.42 * iss;
  const exploitability = 8.22 * av * ac * pr * ui;

  if (impact <= 0) return 0;
  const raw = scopeChanged ? 1.08 * (impact + exploitability) : impact + exploitability;
  return roundup(Math.min(raw, 10));
}

/** Map a numeric CVSS 3.1 base score to its qualitative severity rating. */
export function severityFromScore(score) {
  if (score === null || score === undefined || score === '' || typeof score === 'boolean') {
    throw new Error(`invalid CVSS score: ${score} (expected a number between 0 and 10)`);
  }
  const value = typeof score === 'number' ? score : Number(score);
  if (!Number.isFinite(value) || value < 0 || value > 10) {
    throw new Error(`invalid CVSS score: ${score} (expected a number between 0 and 10)`);
  }
  if (value === 0) return 'None';
  if (value < 4.0) return 'Low';
  if (value < 7.0) return 'Medium';
  if (value < 9.0) return 'High';
  return 'Critical';
}

/** Parse, score and classify a CVSS 3.1 base vector. */
export function scoreVector(vector) {
  const metrics = parseCvssVector(vector);
  const baseScore = cvss31BaseScore(metrics);
  return {
    vector: serializeVector(metrics),
    baseScore,
    severity: severityFromScore(baseScore),
  };
}
