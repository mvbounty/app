/**
 * Optional Keenable adapter (web search + Live Monitors).
 *
 * Verified against https://docs.keenable.ai/api-reference/openapi.json and the
 * docs at https://docs.keenable.ai/api-reference/search.md:
 *   Base URL: https://api.keenable.ai
 *   Auth:     X-API-Key: <KEENABLE_API_KEY>
 *   Search:   POST /v1/search
 *             body { query, max_results (1-50), site?, published_after?, ... }
 *             response { id?, query, mode, results: [{ title, url, snippet, published_at?, acquired_at? }] }
 *   Monitors: POST   /v2/monitors
 *             GET    /v2/monitors
 *             GET    /v2/monitors/{id}/deliveries
 *             POST   /v2/monitors/{id}/trigger
 *
 * Notes:
 * - Keenable calls its recency filter `published_after` (e.g. "7d", "24h", "2026-01-01").
 *   `freshness` is accepted as a convenience alias and sent as `published_after`;
 *   day/week/month/year map to 1d/7d/30d/1y.
 * - `site` is passed as the documented `site` parameter (not folded into query).
 * - Monitors v2 `search` only accepts query/objective/exclude_domains/moderation;
 *   max_results, schedule, etc. are top-level fields on the create payload.
 * Zero runtime dependencies.
 */

const DEFAULT_BASE_URL = 'https://api.keenable.ai';
const DEFAULT_TIMEOUT_MS = 15000;

const FRESHNESS_ALIASES = {
  day: '1d',
  week: '7d',
  month: '30d',
  year: '1y',
};

export class KeenableError extends Error {
  constructor(message, { status, body } = {}) {
    super(message);
    this.name = 'KeenableError';
    this.status = status;
    this.body = body;
  }
}

export function isConfigured(env = process.env) {
  return Boolean(env.KEENABLE_API_KEY);
}

function normalizeBaseUrl(raw) {
  return String(raw || DEFAULT_BASE_URL).replace(/\/+$/, '');
}

function authHeaders(apiKey) {
  return {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    'X-API-Key': apiKey,
  };
}

function parseBody(text) {
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function detailOf(parsed, text) {
  const detail = typeof parsed === 'string'
    ? parsed
    : parsed?.message ?? parsed?.error ?? (parsed ? JSON.stringify(parsed) : text);
  return String(detail ?? '').replace(/\s+/g, ' ').trim().slice(0, 300);
}

// ----- Request builders -----

export function buildSearchRequest(apiKey, baseUrl, body = {}) {
  return {
    url: `${normalizeBaseUrl(baseUrl)}/v1/search`,
    init: {
      method: 'POST',
      headers: authHeaders(apiKey),
      body: JSON.stringify(body),
    },
  };
}

// ----- Body/response helpers -----

function toSearchBody(query, {
  limit = 10,
  site,
  freshness,
  publishedAfter,
  publishedBefore,
  acquiredAfter,
  acquiredBefore,
  excludeDomains,
  snippetMaxLength,
  mode,
  ...extra
} = {}) {
  if (typeof query !== 'string' || !query.trim()) {
    throw new Error('Keenable search requires a non-empty query');
  }
  const body = { query };
  if (limit !== undefined && limit !== null) body.max_results = limit;
  if (site) body.site = site;

  let recency = publishedAfter;
  if (!recency && freshness) {
    const raw = String(freshness);
    recency = FRESHNESS_ALIASES[raw.toLowerCase()] || raw;
  }
  if (recency) body.published_after = recency;
  if (publishedBefore) body.published_before = publishedBefore;
  if (acquiredAfter) body.acquired_after = acquiredAfter;
  if (acquiredBefore) body.acquired_before = acquiredBefore;
  if (Array.isArray(excludeDomains) && excludeDomains.length > 0) body.exclude_domains = excludeDomains;
  if (snippetMaxLength !== undefined && snippetMaxLength !== null) body.snippet_max_length = snippetMaxLength;
  if (mode) body.mode = mode;
  for (const [key, value] of Object.entries(extra)) {
    if (value !== undefined) body[key] = value;
  }
  return body;
}

function pickResultList(body) {
  if (Array.isArray(body)) return body;
  const root = body?.data && typeof body.data === 'object' ? body.data : body;
  if (Array.isArray(root)) return root;
  if (Array.isArray(root?.results)) return root.results;
  if (Array.isArray(root?.items)) return root.items;
  if (Array.isArray(root?.web)) return root.web;
  if (Array.isArray(root?.web?.results)) return root.web.results;
  if (Array.isArray(body?.results)) return body.results;
  return [];
}

function normalizeResult(item, { withImportance = false } = {}) {
  const out = {
    title: typeof item?.title === 'string' ? item.title : '',
    url: typeof item?.url === 'string' ? item.url : '',
    snippet: typeof item?.snippet === 'string'
      ? item.snippet
      : (typeof item?.description === 'string' ? item.description : ''),
  };
  const publishedAt = item?.published_at ?? item?.publishedAt;
  if (publishedAt) out.publishedAt = publishedAt;
  if (withImportance && item?.importance) out.importance = item.importance;
  return out;
}

function normalizeSearchResponse(body, query) {
  const root = body?.data && typeof body.data === 'object' && !Array.isArray(body.data) ? body.data : body;
  return {
    query: typeof body?.query === 'string' ? body.query : (typeof root?.query === 'string' ? root.query : query),
    results: pickResultList(body).map((item) => normalizeResult(item)),
  };
}

function toMonitorPayload(query, {
  limit = 10,
  name,
  live = false,
  schedule,
  minImportance,
  webhook,
  excludeDomains,
  objective,
  snippetMaxLength,
} = {}) {
  if (typeof query !== 'string' || !query.trim()) {
    throw new Error('Keenable monitor requires a non-empty query');
  }
  const search = { query };
  if (objective) search.objective = objective;
  if (Array.isArray(excludeDomains) && excludeDomains.length > 0) search.exclude_domains = excludeDomains;

  const payload = { search };
  if (name) payload.name = name;
  if (live) payload.schedule = 'live';
  else if (schedule) payload.schedule = schedule;
  // Omitted limit defaults to 10; explicit null is forwarded as null (= unlimited).
  if (limit !== undefined) payload.max_results = limit;
  if (minImportance) payload.min_importance = minImportance;
  if (webhook) payload.webhook = webhook;
  if (snippetMaxLength !== undefined && snippetMaxLength !== null) payload.snippet_max_length = snippetMaxLength;
  return payload;
}

/**
 * Create a Keenable client. Credentials are read when the client is created
 * (defaults to process.env.KEENABLE_API_KEY at call time); methods throw a clear
 * error if the key is missing.
 */
export function createKeenableClient({
  apiKey = process.env.KEENABLE_API_KEY,
  baseUrl = process.env.KEENABLE_API_URL || DEFAULT_BASE_URL,
  fetchImpl = fetch,
} = {}) {
  const base = normalizeBaseUrl(baseUrl);

  function requireKey() {
    if (!apiKey) throw new Error('KEENABLE_API_KEY is not set');
    return apiKey;
  }

  async function sendJson(req, method, path) {
    const res = await fetchImpl(req.url, req.init);
    const text = typeof res.text === 'function' ? await res.text() : '';
    const parsed = parseBody(text);
    if (!res.ok) {
      const detail = detailOf(parsed, text);
      throw new KeenableError(
        `Keenable ${method} ${path} failed: ${res.status}${detail ? ` ${detail}` : ''}`,
        { status: res.status, body: parsed },
      );
    }
    return parsed;
  }

  async function getJson(path, { timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    const key = requireKey();
    const req = {
      url: `${base}${path}`,
      init: {
        method: 'GET',
        headers: { Accept: 'application/json', 'X-API-Key': key },
        signal: AbortSignal.timeout(timeoutMs),
      },
    };
    return sendJson(req, 'GET', path);
  }

  async function search(query, options = {}) {
    const key = requireKey();
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const { timeoutMs: _timeoutMs, ...searchOptions } = options;
    const body = toSearchBody(query, searchOptions);
    const req = buildSearchRequest(key, base, body);
    req.init.signal = AbortSignal.timeout(timeoutMs);
    const parsed = await sendJson(req, 'POST', '/v1/search');
    return normalizeSearchResponse(parsed, query);
  }

  async function createMonitor(queryOrQueries, options = {}) {
    const key = requireKey();
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const many = Array.isArray(queryOrQueries);
    const queries = many ? queryOrQueries : [queryOrQueries];
    if (queries.length === 0) throw new Error('Keenable createMonitor requires at least one query');
    const payloads = queries.map((query) => toMonitorPayload(query, options));
    const body = many ? { monitors: payloads } : payloads[0];
    const req = {
      url: `${base}/v2/monitors`,
      init: {
        method: 'POST',
        headers: authHeaders(key),
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
      },
    };
    return sendJson(req, 'POST', '/v2/monitors');
  }

  function liveMonitor(queryOrQueries, options = {}) {
    return createMonitor(queryOrQueries, { ...options, live: true });
  }

  function monitor(queryOrQueries, options = {}) {
    return createMonitor(queryOrQueries, options);
  }

  async function listMonitors({ status, limit, cursor, name, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    const params = new URLSearchParams();
    if (status) params.set('status', status);
    if (limit !== undefined && limit !== null) params.set('limit', String(limit));
    if (cursor) params.set('cursor', cursor);
    if (name) params.set('name', name);
    const qs = params.toString();
    const path = `/v2/monitors${qs ? `?${qs}` : ''}`;
    const res = await getJson(path, { timeoutMs });
    return {
      monitors: Array.isArray(res?.data) ? res.data : [],
      hasMore: Boolean(res?.has_more),
      nextCursor: res?.next_cursor ?? null,
      raw: res,
    };
  }

  async function checkMonitor(id, { limit, order, after, before, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    if (!id) throw new Error('Keenable checkMonitor requires a monitor id');
    const params = new URLSearchParams();
    if (limit !== undefined && limit !== null) params.set('limit', String(limit));
    if (order) params.set('order', order);
    if (after) params.set('after', after);
    if (before) params.set('before', before);
    const qs = params.toString();
    const path = `/v2/monitors/${encodeURIComponent(id)}/deliveries${qs ? `?${qs}` : ''}`;
    const res = await getJson(path, { timeoutMs });
    const deliveries = (Array.isArray(res?.data) ? res.data : []).map((delivery) => ({
      id: delivery?.id ?? null,
      deliveredAt: delivery?.delivered_at ?? null,
      results: (Array.isArray(delivery?.results) ? delivery.results : [])
        .map((result) => normalizeResult(result, { withImportance: true })),
    }));
    return {
      monitorId: id,
      deliveries,
      hasMore: Boolean(res?.has_more),
      raw: res,
    };
  }

  async function triggerMonitor(id, { timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    if (!id) throw new Error('Keenable triggerMonitor requires a monitor id');
    const key = requireKey();
    const path = `/v2/monitors/${encodeURIComponent(id)}/trigger`;
    const req = {
      url: `${base}${path}`,
      init: {
        method: 'POST',
        headers: { Accept: 'application/json', 'X-API-Key': key },
        signal: AbortSignal.timeout(timeoutMs),
      },
    };
    return sendJson(req, 'POST', path);
  }

  return {
    search,
    createMonitor,
    liveMonitor,
    monitor,
    listMonitors,
    checkMonitor,
    triggerMonitor,
  };
}
