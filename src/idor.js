import { createHash } from 'node:crypto';
import { similarity as textSimilarity } from './dedupe.js';

const DEFAULT_MAX_BODY_BYTES = 50000;
const DEFAULT_TIMEOUT_MS = 15000;
const PROTECTED_STATUSES = new Set([401, 403, 404, 410]);

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function is2xx(status) {
  return Number(status) >= 200 && Number(status) < 300;
}

function sha256Hex(text) {
  return createHash('sha256').update(String(text ?? '')).digest('hex');
}

function isSafeMethod(method) {
  const upper = String(method ?? 'GET').toUpperCase();
  return upper === 'GET' || upper === 'HEAD';
}

function round4(value) {
  return Math.round((value + Number.EPSILON) * 1e4) / 1e4;
}

/** Turn a cookie string, array of pairs, or { name: value } object into a Cookie header value. */
function cookieString(cookies) {
  if (cookies === undefined || cookies === null || cookies === '') return '';
  if (typeof cookies === 'string') return cookies.trim();
  if (Array.isArray(cookies)) {
    return cookies
      .map((item) => {
        if (typeof item === 'string') return item.trim();
        if (item && typeof item === 'object' && item.name !== undefined) return `${item.name}=${item.value ?? ''}`;
        return '';
      })
      .filter(Boolean)
      .join('; ');
  }
  if (typeof cookies === 'object') {
    return Object.entries(cookies)
      .filter(([, value]) => value !== undefined && value !== null)
      .map(([name, value]) => `${name}=${value}`)
      .join('; ');
  }
  return String(cookies);
}

/** Merge header objects case-insensitively; later overrides win. Keys are lowercased. */
function mergeHeaders(base, overrides) {
  const out = {};
  for (const source of [base, overrides]) {
    if (!source || typeof source !== 'object') continue;
    for (const [key, value] of Object.entries(source)) {
      if (value === undefined || value === null) continue;
      out[String(key).toLowerCase()] = String(value);
    }
  }
  return out;
}

/**
 * Build the concrete request for one account.
 *
 * account may carry { headers?, cookies?, url?, method?, body? } where url,
 * method and body override the base config (used for accountBUrl /
 * accountBMethod / accountBBody). Plain-object/array bodies are JSON encoded
 * with a default Content-Type of application/json; string bodies pass
 * through unchanged. Cookies become / merge into the Cookie header.
 */
export function buildAccountRequest(config, account = {}) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    throw new Error('IDOR config must be an object');
  }
  if (account !== undefined && account !== null && (typeof account !== 'object' || Array.isArray(account))) {
    throw new Error('IDOR account must be an object with headers/cookies');
  }
  const acct = account ?? {};
  const url = acct.url !== undefined ? acct.url : config.url;
  if (typeof url !== 'string' || !url.trim()) throw new Error('IDOR config requires a non-empty url');
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`invalid url: ${url}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`url must use http or https: ${url}`);
  }
  const method = String(acct.method !== undefined ? acct.method : (config.method ?? 'GET')).toUpperCase();
  if (!/^[A-Z]+$/.test(method)) throw new Error(`invalid HTTP method: ${method}`);

  const headers = mergeHeaders(config.headers, acct.headers);
  const accountCookie = cookieString(acct.cookies);
  if (accountCookie) {
    headers.cookie = headers.cookie ? `${headers.cookie}; ${accountCookie}` : accountCookie;
  }

  const body = acct.body !== undefined ? acct.body : config.body;
  let bodyText;
  if (body === undefined || body === null) {
    bodyText = undefined;
  } else if (typeof body === 'string') {
    bodyText = body;
  } else if (body instanceof Uint8Array || body instanceof ArrayBuffer) {
    bodyText = body;
  } else if (isPlainObject(body) || Array.isArray(body)) {
    bodyText = JSON.stringify(body);
    if (!headers['content-type']) headers['content-type'] = 'application/json';
  } else {
    bodyText = String(body);
  }
  // fetch() rejects a body on GET/HEAD; omit it there.
  if (method === 'GET' || method === 'HEAD') bodyText = undefined;

  return { url, method, headers, body: bodyText };
}

function headersToObject(headers) {
  const out = {};
  if (!headers) return out;
  if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (Array.isArray(pair) && pair.length >= 2) {
        out[String(pair[0]).toLowerCase()] = String(pair[1]);
      } else if (pair && typeof pair === 'object' && pair.name !== undefined) {
        out[String(pair.name).toLowerCase()] = String(pair.value ?? '');
      }
    }
    return out;
  }
  if (typeof headers.forEach === 'function') {
    headers.forEach((value, key) => {
      out[String(key).toLowerCase()] = String(value);
    });
    return out;
  }
  if (typeof headers === 'object') {
    for (const [key, value] of Object.entries(headers)) {
      if (value === undefined || value === null) continue;
      out[String(key).toLowerCase()] = Array.isArray(value) ? value.join(', ') : String(value);
    }
  }
  return out;
}

function parseJsonSafe(text) {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return { ok: false, value: null };
  }
}

function deepEqual(a, b) {
  if (a === b) return true;
  if (typeof a !== typeof b || a === null || b === null || typeof a !== 'object') return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) return a.length === b.length && a.every((value, index) => deepEqual(value, b[index]));
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  if (keysA.length !== keysB.length) return false;
  return keysA.every((key) => Object.prototype.hasOwnProperty.call(b, key) && deepEqual(a[key], b[key]));
}

function byteLength(text) {
  return Buffer.byteLength(String(text ?? ''), 'utf8');
}

function bodyHashOf(response) {
  return typeof response?.bodyHash === 'string' && response.bodyHash ? response.bodyHash : '';
}

function responseTruncated(response, text, maxBodyBytes) {
  if (response?.truncated === true) return true;
  if (maxBodyBytes !== undefined) {
    const limit = Number(maxBodyBytes);
    if (Number.isFinite(limit) && limit >= 0) {
      const capturedBytes = byteLength(text);
      const declaredBytes = Number(response?.bodyBytes);
      if (Number.isFinite(declaredBytes) && declaredBytes > limit) return true;
      if (response?.truncated !== false && capturedBytes >= limit) return true;
    }
  }
  return false;
}

function rawBodiesEqual(textA, textB) {
  if (!textA || !textB) return false;
  if (textA === textB) return true;
  const jsonA = parseJsonSafe(textA);
  const jsonB = parseJsonSafe(textB);
  return jsonA.ok && jsonB.ok && deepEqual(jsonA.value, jsonB.value);
}

/**
 * Same body when raw text matches, or both parse as JSON and are deeply equal.
 * Non-empty only. When either side was truncated, identical prefixes are not
 * proof of identical full bodies: only equal full-body hashes count.
 */
function bodiesIdentical(a, b, { truncatedA = false, truncatedB = false } = {}) {
  const textA = String(a?.bodyText ?? '');
  const textB = String(b?.bodyText ?? '');
  if (!textA || !textB) return false;
  if (truncatedA || truncatedB) {
    const hashA = bodyHashOf(a);
    const hashB = bodyHashOf(b);
    return Boolean(hashA && hashB && hashA === hashB);
  }
  return rawBodiesEqual(textA, textB);
}

/** Coarse log2 length bucket, used to flag suspiciously similar response sizes. */
function lengthBucket(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.floor(Math.log2(n));
}

/**
 * Compare two captured responses.
 *
 * Verdicts:
 * - possible_idor: B got 2xx with a non-empty body and the bodies are
 *   identical (exact text or deep-equal JSON), or have token similarity
 *   >= 0.98 (B can read the same data as A). Confidence is high only when
 *   both accounts got the same 2xx status and the captured bodies are exactly
 *   identical and not truncated; similarity alone (or truncated bodies) is
 *   medium.
 * - protected: B got 401/403/404/410 while A got a 2xx response using a safe
 *   method (GET/HEAD). Confidence high. If A used a mutating method, B's
 *   denial/absence may be due to the state change, so the verdict is
 *   inconclusive.
 * - inconclusive: anything else (both non-2xx, B 2xx with a different body,
 *   empty B body, A failed, ...). Confidence low; reasons explains why.
 *
 * options.aMethod / options.aMutating describe account A's request;
 * options.maxBodyBytes lets callers flag bodies that hit the capture limit.
 * Truncated responses are only considered identical when both carry equal
 * full-body bodyHash values, and never get high confidence.
 *
 * Returns { bodySimilarity, sameStatus, sameLengthBucket, verdict, confidence, reasons }.
 */
export function compareResponses(a, b, options = {}) {
  const statusA = Number(a?.status ?? 0);
  const statusB = Number(b?.status ?? 0);
  const bodyA = String(a?.bodyText ?? '');
  const bodyB = String(b?.bodyText ?? '');
  const truncatedA = responseTruncated(a, bodyA, options.maxBodyBytes);
  const truncatedB = responseTruncated(b, bodyB, options.maxBodyBytes);
  const anyTruncated = truncatedA || truncatedB;
  const identical = bodiesIdentical(a, b, { truncatedA, truncatedB });
  const hashA = bodyHashOf(a);
  const hashB = bodyHashOf(b);
  const hashesEqual = Boolean(hashA && hashB && hashA === hashB);
  const truncatedHashesDiffer = anyTruncated && Boolean(hashA && hashB) && !hashesEqual;
  const bodySimilarity = round4(identical ? 1 : textSimilarity(bodyA, bodyB));
  const sameStatus = statusA === statusB;
  const aBytes = a?.bodyBytes !== undefined ? a.bodyBytes : byteLength(bodyA);
  const bBytes = b?.bodyBytes !== undefined ? b.bodyBytes : byteLength(bodyB);
  const sameLengthBucket = lengthBucket(aBytes) === lengthBucket(bBytes);

  const aMethodRaw = options.aMethod ?? a?.method;
  const aMethod = aMethodRaw !== undefined && aMethodRaw !== null
    ? String(aMethodRaw).toUpperCase()
    : undefined;
  const aMutating = options.aMutating === true || (aMethod !== undefined && !isSafeMethod(aMethod));

  const aOk = is2xx(statusA);
  const bOk = is2xx(statusB);
  const bHasBody = bodyB.trim().length > 0;
  const reasons = [];
  let verdict = 'inconclusive';
  let confidence = 'low';

  if (bOk && bHasBody && identical) {
    verdict = 'possible_idor';
    if (aOk && sameStatus && !anyTruncated) {
      confidence = 'high';
      reasons.push(`both accounts received HTTP ${statusA} with identical${parseJsonSafe(bodyA).ok ? ' JSON' : ''} bodies (similarity ${bodySimilarity})`);
    } else {
      confidence = 'medium';
      if (anyTruncated) {
        reasons.push(hashesEqual
          ? `both accounts received HTTP ${statusB} with matching full-body hashes, but the captured bodies were truncated (similarity ${bodySimilarity})`
          : `both accounts received matching truncated response bodies (similarity ${bodySimilarity})`);
      } else {
        reasons.push(`account B received HTTP ${statusB} with the same body as account A's HTTP ${statusA} response (similarity ${bodySimilarity})`);
      }
    }
  } else if (bOk && bHasBody && bodySimilarity >= 0.98 && !truncatedHashesDiffer) {
    verdict = 'possible_idor';
    confidence = 'medium';
    reasons.push(
      anyTruncated
        ? `account B received HTTP ${statusB} with a truncated body similar to account A's response; full bodies could differ (similarity ${bodySimilarity})`
        : `account B received HTTP ${statusB} with a body similar to account A's response (similarity ${bodySimilarity}; not an exact match)`,
    );
  } else if (!bOk && PROTECTED_STATUSES.has(statusB) && aOk) {
    if (aMutating) {
      verdict = 'inconclusive';
      confidence = 'low';
      reasons.push(`account B got HTTP ${statusB} while account A got HTTP ${statusA}, but account A's ${aMethod} request may have changed the resource before account B's request`);
    } else {
      verdict = 'protected';
      confidence = 'high';
      reasons.push(`account B got HTTP ${statusB} while account A got HTTP ${statusA} (access denied)`);
    }
  } else if (aOk && bOk) {
    verdict = 'inconclusive';
    if (!bHasBody) reasons.push(`account B got HTTP ${statusB} with an empty body`);
    else if (truncatedHashesDiffer) {
      reasons.push(`both accounts got 2xx but the full-body hashes of the truncated responses differ (similarity ${bodySimilarity})`);
    } else reasons.push(`both accounts got 2xx but the bodies differ (similarity ${bodySimilarity})`);
  } else if (aOk && PROTECTED_STATUSES.has(statusB)) {
    verdict = 'inconclusive';
    reasons.push(`account B got HTTP ${statusB} but account A got HTTP ${statusA}`);
  } else if (!aOk && !bOk) {
    verdict = 'inconclusive';
    reasons.push(`both accounts received non-2xx responses (A ${statusA}, B ${statusB})`);
  } else {
    verdict = 'inconclusive';
    reasons.push(`account A got HTTP ${statusA} but account B got HTTP ${statusB}`);
  }

  return { bodySimilarity, sameStatus, sameLengthBucket, verdict, confidence, reasons };
}

function normalizeConfig(config) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    throw new Error('IDOR config must be an object');
  }
  if (typeof config.url !== 'string' || !config.url.trim()) {
    throw new Error('IDOR config requires a non-empty url');
  }
  try {
    const parsed = new URL(config.url);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new Error('protocol');
  } catch {
    throw new Error(`invalid url: ${config.url}`);
  }
  for (const key of ['accountA', 'accountB']) {
    const value = config[key];
    if (value === undefined || value === null) continue;
    if (typeof value !== 'object' || Array.isArray(value)) {
      throw new Error(`${key} must be an object with optional headers and cookies`);
    }
  }
  if (config.accountBUrl !== undefined) {
    if (typeof config.accountBUrl !== 'string' || !config.accountBUrl.trim()) {
      throw new Error('accountBUrl must be a non-empty string when provided');
    }
    try {
      const parsed = new URL(config.accountBUrl);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new Error('protocol');
    } catch {
      throw new Error(`invalid accountBUrl: ${config.accountBUrl}`);
    }
  }
  if (config.accountBMethod !== undefined && (typeof config.accountBMethod !== 'string' || !config.accountBMethod.trim())) {
    throw new Error('accountBMethod must be a non-empty string when provided');
  }
  const maxRaw = Number(config.maxBodyBytes);
  const timeoutRaw = Number(config.timeoutMs);
  return {
    ...config,
    accountA: config.accountA ?? {},
    accountB: config.accountB ?? {},
    maxBodyBytes: Number.isFinite(maxRaw) && maxRaw >= 0 ? Math.floor(maxRaw) : DEFAULT_MAX_BODY_BYTES,
    timeoutMs: Number.isFinite(timeoutRaw) && timeoutRaw > 0 ? Math.floor(timeoutRaw) : DEFAULT_TIMEOUT_MS,
  };
}

function sliceUtf8(text, maxBytes) {
  if (maxBytes <= 0) return '';
  const buf = Buffer.from(text, 'utf8');
  if (buf.length <= maxBytes) return text;
  let end = maxBytes;
  // Back off to a UTF-8 character boundary so we do not emit a partial rune.
  while (end > 0 && (buf[end] & 0xc0) === 0x80) end -= 1;
  return buf.subarray(0, end).toString('utf8');
}

function hasCredentialHeaders(headers) {
  return Object.keys(headers ?? {}).some((key) => {
    const lower = String(key).toLowerCase();
    return lower === 'cookie' || lower === 'authorization';
  });
}

function isLoopbackHost(hostname) {
  const host = String(hostname ?? '').toLowerCase().replace(/^\[|\]$/g, '');
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

function assertSecureTransport(req, allowInsecureHttp) {
  if (!hasCredentialHeaders(req?.headers)) return;
  let parsed;
  try {
    parsed = new URL(req.url);
  } catch {
    return;
  }
  if (parsed.protocol !== 'http:') return;
  if (allowInsecureHttp === true || isLoopbackHost(parsed.hostname)) return;
  const err = new Error(
    `refusing to send credentials over plaintext HTTP to ${parsed.host}; use HTTPS or set allowInsecureHttp: true`,
  );
  err.code = 'IDOR_INSECURE_HTTP';
  throw err;
}

async function sendRequest(req, { fetchImpl, maxBodyBytes, timeoutMs, allowInsecureHttp = false }) {
  assertSecureTransport(req, allowInsecureHttp);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const started = performance.now();
  let res;
  try {
    res = await fetchImpl(req.url, {
      method: req.method,
      headers: req.headers,
      body: req.body,
      signal: controller.signal,
      redirect: 'manual',
    });
  } catch (err) {
    clearTimeout(timer);
    const reason = err?.name === 'AbortError' ? `timed out after ${timeoutMs}ms` : (err?.message || String(err));
    throw new Error(`IDOR request failed (${req.method} ${req.url}): ${reason}`);
  }
  try {
    let text;
    if (res && typeof res.text === 'function') text = await res.text();
    else if (res && res.body !== undefined && res.body !== null) text = String(res.body);
    else text = '';
    const fullBytes = byteLength(text);
    const truncated = fullBytes > maxBodyBytes;
    const bodyText = truncated ? sliceUtf8(text, maxBodyBytes) : text;
    return {
      status: Number(res?.status ?? 0),
      bodyText,
      truncated,
      headers: headersToObject(res?.headers),
      bodyBytes: fullBytes,
      bodyHash: sha256Hex(text),
      method: req.method,
      durationMs: Math.round(performance.now() - started),
    };
  } catch (err) {
    throw new Error(`IDOR request failed reading body (${req.method} ${req.url}): ${err?.message || String(err)}`);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Run a two-account IDOR/BOLA check: request the resource as account A, then
 * as account B (accountB* overrides allow targeting B's own object id), and
 * compare the responses. Never throws on HTTP error statuses; throws
 * descriptive errors only for invalid config or network failures.
 *
 * Returns { verdict, confidence, reasons, a, b, bodySimilarity, sameStatus,
 * sameLengthBucket, urlA, urlB }, where a/b are
 * { status, bodyText, truncated, headers, bodyBytes, durationMs }.
 */
export async function runIdorCheck(config, { fetchImpl = fetch } = {}) {
  if (typeof fetchImpl !== 'function') throw new Error('fetchImpl must be a function');
  const cfg = normalizeConfig(config);
  const reqA = buildAccountRequest(cfg, { headers: cfg.accountA.headers, cookies: cfg.accountA.cookies });
  const reqB = buildAccountRequest(cfg, {
    headers: cfg.accountB.headers,
    cookies: cfg.accountB.cookies,
    url: cfg.accountBUrl !== undefined ? cfg.accountBUrl : cfg.url,
    method: cfg.accountBMethod !== undefined ? cfg.accountBMethod : cfg.method,
    body: cfg.accountBBody !== undefined ? cfg.accountBBody : cfg.body,
  });
  const a = await sendRequest(reqA, {
    fetchImpl,
    maxBodyBytes: cfg.maxBodyBytes,
    timeoutMs: cfg.timeoutMs,
    allowInsecureHttp: cfg.allowInsecureHttp === true,
  });
  const b = await sendRequest(reqB, {
    fetchImpl,
    maxBodyBytes: cfg.maxBodyBytes,
    timeoutMs: cfg.timeoutMs,
    allowInsecureHttp: cfg.allowInsecureHttp === true,
  });
  const comparison = compareResponses(a, b, {
    maxBodyBytes: cfg.maxBodyBytes,
    aMethod: reqA.method,
  });
  return {
    verdict: comparison.verdict,
    confidence: comparison.confidence,
    reasons: comparison.reasons,
    a,
    b,
    bodySimilarity: comparison.bodySimilarity,
    sameStatus: comparison.sameStatus,
    sameLengthBucket: comparison.sameLengthBucket,
    urlA: reqA.url,
    urlB: reqB.url,
  };
}
