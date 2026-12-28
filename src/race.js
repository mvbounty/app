import { createHash } from 'node:crypto';

const DEFAULTS = {
  method: 'POST',
  count: 10,
  concurrency: 10,
  timeoutMs: 15000,
  maxBodyBytes: 20000,
  expectedSuccess: 1,
};

function sha256Hex(text) {
  return createHash('sha256').update(text).digest('hex');
}

function isJsonBody(body) {
  if (body === null || typeof body !== 'object') return false;
  if (ArrayBuffer.isView(body) || body instanceof ArrayBuffer) return false;
  if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) return false;
  if (typeof FormData !== 'undefined' && body instanceof FormData) return false;
  if (typeof Blob !== 'undefined' && body instanceof Blob) return false;
  return true;
}

function buildRequest(config) {
  if (!config || typeof config !== 'object') throw new Error('race config is required');
  if (!config.url) throw new Error('url is required');
  const method = String(config.method ?? DEFAULTS.method).toUpperCase();
  const headers = { ...(config.headers ?? {}) };
  let body;
  if (config.body === null || config.body === undefined) {
    body = undefined;
  } else if (isJsonBody(config.body)) {
    body = JSON.stringify(config.body);
    const hasContentType = Object.keys(headers).some((key) => key.toLowerCase() === 'content-type');
    if (!hasContentType) headers['Content-Type'] = 'application/json';
  } else {
    body = config.body;
  }
  return { url: String(config.url), method, headers, body };
}

function positiveInt(value, fallback) {
  const n = Math.floor(Number(value));
  return Number.isFinite(n) && n >= 1 ? n : fallback;
}

function positiveNumber(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function roundMs(ms) {
  return Math.round(ms * 100) / 100;
}

function isSuccess(status) {
  return status >= 200 && status < 300;
}

/**
 * Summarize race responses. `expectedSuccess` is how many 2xx responses a
 * correct (guarded) server should produce for the batch.
 */
export function summarizeRace(responses, expectedSuccess = DEFAULTS.expectedSuccess) {
  const list = Array.isArray(responses) ? responses : [];
  const expected = Number.isFinite(Number(expectedSuccess))
    ? Number(expectedSuccess)
    : DEFAULTS.expectedSuccess;
  const statusCounts = {};
  let successCount = 0;
  let errorCount = 0;
  const bodyHashes = new Set();
  const successHashes = new Set();

  for (const response of list) {
    if (response.error) {
      errorCount += 1;
      continue;
    }
    const status = Number(response.status) || 0;
    statusCounts[status] = (statusCounts[status] ?? 0) + 1;
    bodyHashes.add(response.bodyHash);
    if (isSuccess(status)) {
      successCount += 1;
      successHashes.add(response.bodyHash);
    }
  }

  const distinctBodies = bodyHashes.size;
  const distinctSuccessBodies = successHashes.size;
  const reasons = [];
  if (successCount > expected) {
    reasons.push(`multiple successes: ${successCount} > expected ${expected}`);
  }
  if (successCount < expected) {
    reasons.push(`fewer successes: ${successCount} < expected ${expected}`);
  }
  if (successCount > 1 && distinctSuccessBodies > 1) {
    reasons.push(`different 2xx responses: ${distinctSuccessBodies} distinct bodies across ${successCount} successes`);
  }
  if (errorCount > 0) {
    reasons.push(`request errors: ${errorCount} of ${list.length}`);
  }

  const possibleRace =
    successCount > expected || (successCount > 1 && distinctSuccessBodies > 1 && expected === 1);
  let verdict;
  if (possibleRace) verdict = 'possible_race';
  else if (errorCount > 0 || successCount < expected) verdict = 'inconclusive';
  else verdict = 'no_race';

  return {
    statusCounts,
    successCount,
    distinctBodies,
    distinctSuccessBodies,
    errorCount,
    anomaly: reasons.length > 0,
    reasons,
    verdict,
  };
}

/**
 * Fire `count` near-simultaneous requests for TOCTOU / double-spend / coupon
 * reuse testing, capped at `concurrency` in flight.
 */
export async function runRace(config = {}, { fetchImpl = fetch } = {}) {
  const request = buildRequest(config);
  const count = positiveInt(config.count, DEFAULTS.count);
  const concurrency = positiveInt(config.concurrency, DEFAULTS.concurrency);
  const timeoutMs = positiveNumber(config.timeoutMs, DEFAULTS.timeoutMs);
  const maxBodyBytes = positiveInt(config.maxBodyBytes, DEFAULTS.maxBodyBytes);
  const expectedSuccess = Number.isFinite(Number(config.expectedSuccess))
    ? Number(config.expectedSuccess)
    : DEFAULTS.expectedSuccess;

  const responses = new Array(count);
  let nextIndex = 0;

  async function fire(index) {
    const startedAt = performance.now();
    try {
      const res = await fetchImpl(request.url, {
        method: request.method,
        headers: { ...request.headers },
        body: request.body,
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
      });
      const raw = typeof res?.text === 'function' ? await res.text() : '';
      const fullBody = String(raw ?? '');
      return {
        index,
        status: Number(res?.status) || 0,
        bodyText: fullBody.slice(0, maxBodyBytes),
        bodyHash: sha256Hex(fullBody),
        durationMs: roundMs(performance.now() - startedAt),
      };
    } catch (err) {
      return {
        index,
        status: 0,
        bodyText: '',
        bodyHash: sha256Hex(''),
        durationMs: roundMs(performance.now() - startedAt),
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async function worker() {
    while (nextIndex < count) {
      const index = nextIndex;
      nextIndex += 1;
      responses[index] = await fire(index);
    }
  }

  const workerCount = Math.min(concurrency, count);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  const ordered = responses.slice().sort((a, b) => a.index - b.index);
  const summary = summarizeRace(ordered, expectedSuccess);
  return { url: request.url, method: request.method, count, expectedSuccess, summary, responses: ordered };
}
