/**
 * Optional Firecrawl adapter (v2 REST API).
 *
 * Endpoints verified against https://docs.firecrawl.dev/api-reference/v2-openapi.json:
 *   POST {baseUrl}/v2/scrape
 *   POST {baseUrl}/v2/map
 *   POST {baseUrl}/v2/crawl        -> { id }
 *   GET  {baseUrl}/v2/crawl/{id}   -> { status, data?, next? }
 *   POST {baseUrl}/v2/search       -> { data: { web: [...] } }
 *
 * Auth: Authorization: Bearer <FIRECRAWL_API_KEY>.
 * Zero runtime dependencies.
 */

const DEFAULT_BASE_URL = 'https://api.firecrawl.dev';
const DEFAULT_TIMEOUT_MS = 30000;
const CRAWL_TIMEOUT_MS = 180000;

export class FirecrawlError extends Error {
  constructor(message, { status, body } = {}) {
    super(message);
    this.name = 'FirecrawlError';
    this.status = status;
    this.body = body;
  }
}

export function isConfigured(env = process.env) {
  return Boolean(env.FIRECRAWL_API_KEY);
}

function normalizeBaseUrl(raw) {
  return String(raw || DEFAULT_BASE_URL).replace(/\/+$/, '');
}

function jsonHeaders(apiKey) {
  return {
    Authorization: `Bearer ${apiKey}`,
    'Content-Type': 'application/json',
    Accept: 'application/json',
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
    : parsed?.error ?? parsed?.message ?? (parsed ? JSON.stringify(parsed) : text);
  return String(detail ?? '').replace(/\s+/g, ' ').trim().slice(0, 300);
}

function normalizeLinks(links) {
  if (!Array.isArray(links)) return [];
  const out = [];
  for (const link of links) {
    if (typeof link === 'string') out.push(link);
    else if (link && typeof link.url === 'string') out.push(link.url);
  }
  return out;
}

function normalizeTitle(title) {
  if (Array.isArray(title)) return title.filter((part) => typeof part === 'string' && part).join(' ').trim();
  return typeof title === 'string' ? title : '';
}

function nonEmptyString(value) {
  return typeof value === 'string' && value ? value : '';
}

// ----- Request builders (pure; exported for deterministic tests) -----

export function buildScrapeRequest(apiKey, baseUrl, {
  url,
  formats = ['markdown', 'links'],
  onlyMainContent = true,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  ...extra
} = {}) {
  if (!url) throw new Error('Firecrawl scrape requires a url');
  const body = { url, formats, onlyMainContent, ...extra };
  return {
    url: `${normalizeBaseUrl(baseUrl)}/v2/scrape`,
    init: {
      method: 'POST',
      headers: jsonHeaders(apiKey),
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs ?? DEFAULT_TIMEOUT_MS),
    },
  };
}

export function buildMapRequest(apiKey, baseUrl, {
  url,
  limit,
  includeSubdomains = false,
  search,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  ...extra
} = {}) {
  if (!url) throw new Error('Firecrawl map requires a url');
  const body = {
    url,
    ...(limit !== undefined ? { limit } : {}),
    includeSubdomains,
    ...(search ? { search } : {}),
    ...extra,
  };
  return {
    url: `${normalizeBaseUrl(baseUrl)}/v2/map`,
    init: {
      method: 'POST',
      headers: jsonHeaders(apiKey),
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs ?? DEFAULT_TIMEOUT_MS),
    },
  };
}

export function buildCrawlRequest(apiKey, baseUrl, {
  url,
  limit = 20,
  maxDepth,
  maxDiscoveryDepth,
  scrapeOptions,
  timeoutMs = CRAWL_TIMEOUT_MS,
  ...extra
} = {}) {
  if (!url) throw new Error('Firecrawl crawl requires a url');
  // Firecrawl v2 calls this `maxDiscoveryDepth`; `maxDepth` is a convenience alias.
  const discoveryDepth = maxDiscoveryDepth !== undefined ? maxDiscoveryDepth : maxDepth;
  const body = {
    url,
    limit,
    ...(discoveryDepth !== undefined ? { maxDiscoveryDepth: discoveryDepth } : {}),
    ...(scrapeOptions ? { scrapeOptions } : {}),
    ...extra,
  };
  return {
    url: `${normalizeBaseUrl(baseUrl)}/v2/crawl`,
    init: {
      method: 'POST',
      headers: jsonHeaders(apiKey),
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs ?? CRAWL_TIMEOUT_MS),
    },
  };
}

export function buildSearchRequest(apiKey, baseUrl, {
  query,
  limit = 5,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  ...extra
} = {}) {
  if (!query) throw new Error('Firecrawl search requires a query');
  const body = { query, limit, ...extra };
  return {
    url: `${normalizeBaseUrl(baseUrl)}/v2/search`,
    init: {
      method: 'POST',
      headers: jsonHeaders(apiKey),
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs ?? DEFAULT_TIMEOUT_MS),
    },
  };
}

// ----- Response normalizers -----

function normalizeScrape(body, requestedUrl) {
  const data = body?.data && typeof body.data === 'object' && !Array.isArray(body.data)
    ? body.data
    : (body && typeof body === 'object' && !Array.isArray(body) ? body : {});
  const meta = data.metadata && typeof data.metadata === 'object' ? data.metadata : {};
  const finalUrl = nonEmptyString(meta.url) || nonEmptyString(data.url) || requestedUrl;
  const url = nonEmptyString(meta.sourceURL) || finalUrl;
  return {
    url,
    finalUrl,
    title: normalizeTitle(meta.title ?? data.title),
    statusCode: meta.statusCode ?? data.statusCode ?? null,
    markdown: typeof data.markdown === 'string' ? data.markdown : '',
    html: typeof data.html === 'string' ? data.html : (typeof data.rawHtml === 'string' ? data.rawHtml : ''),
    links: normalizeLinks(data.links),
    raw: body,
  };
}

function normalizeMap(body) {
  const root = body?.data ?? body;
  const rawLinks = Array.isArray(root?.links) ? root.links : (Array.isArray(root) ? root : []);
  return { links: normalizeLinks(rawLinks) };
}

function normalizeCrawlPage(item) {
  const meta = item?.metadata && typeof item.metadata === 'object' ? item.metadata : {};
  const finalUrl = nonEmptyString(meta.url) || nonEmptyString(item?.url);
  return {
    url: nonEmptyString(meta.sourceURL) || finalUrl,
    title: normalizeTitle(meta.title ?? item?.title),
    statusCode: meta.statusCode ?? item?.statusCode ?? null,
    markdown: typeof item?.markdown === 'string' ? item.markdown : '',
    links: normalizeLinks(item?.links),
  };
}

function readCrawlBody(body) {
  const wrapped = body?.data && !Array.isArray(body.data) && typeof body.data === 'object';
  const root = wrapped ? body.data : (body && typeof body === 'object' ? body : {});
  const status = String(root?.status ?? body?.status ?? '').toLowerCase();
  let data = null;
  if (Array.isArray(root?.data)) data = root.data;
  else if (Array.isArray(body?.data)) data = body.data;
  else if (Array.isArray(body?.pages)) data = body.pages;
  const next = root?.next ?? body?.next ?? null;
  return { root, status, data, next };
}

function normalizeSearch(body) {
  const root = body?.data ?? body ?? {};
  let items = [];
  if (Array.isArray(root)) items = root;
  else if (Array.isArray(root.web)) items = root.web;
  else if (Array.isArray(root.results)) items = root.results;
  else if (Array.isArray(root.items)) items = root.items;
  const results = items.map((item) => {
    const out = {
      title: typeof item?.title === 'string' ? item.title : (typeof item?.name === 'string' ? item.name : ''),
      url: typeof item?.url === 'string' ? item.url : '',
      description: typeof item?.description === 'string'
        ? item.description
        : (typeof item?.snippet === 'string' ? item.snippet : ''),
    };
    if (item?.markdown != null) out.markdown = item.markdown;
    return out;
  });
  return { results };
}

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Create a Firecrawl client. Credentials are read when the client is created
 * (defaults to process.env.FIRECRAWL_API_KEY at call time) and a clear error is
 * thrown when a method is called without a key.
 */
export function createFirecrawlClient({
  apiKey = process.env.FIRECRAWL_API_KEY,
  baseUrl = process.env.FIRECRAWL_API_URL || DEFAULT_BASE_URL,
  fetchImpl = fetch,
  sleep: sleepImpl = defaultSleep,
} = {}) {
  const base = normalizeBaseUrl(baseUrl);

  function requireKey() {
    if (!apiKey) throw new Error('FIRECRAWL_API_KEY is not set');
    return apiKey;
  }

  async function send(req, method, path) {
    const res = await fetchImpl(req.url, req.init);
    const text = typeof res.text === 'function' ? await res.text() : '';
    const parsed = parseBody(text);
    if (!res.ok) {
      const detail = detailOf(parsed, text);
      throw new FirecrawlError(
        `Firecrawl ${method} ${path} failed: ${res.status}${detail ? ` ${detail}` : ''}`,
        { status: res.status, body: parsed },
      );
    }
    if (parsed && typeof parsed === 'object' && parsed.success === false) {
      const detail = detailOf(parsed, text);
      throw new FirecrawlError(
        `Firecrawl ${method} ${path} failed: ${detail || 'success=false'}`,
        { status: res.status, body: parsed },
      );
    }
    return parsed;
  }

  async function scrape(url, { formats = ['markdown', 'links'], onlyMainContent = true, timeoutMs = DEFAULT_TIMEOUT_MS, ...extra } = {}) {
    const key = requireKey();
    const req = buildScrapeRequest(key, base, { url, formats, onlyMainContent, timeoutMs, ...extra });
    const body = await send(req, 'POST', '/v2/scrape');
    return normalizeScrape(body, url);
  }

  async function map(url, { limit, includeSubdomains = false, search, timeoutMs = DEFAULT_TIMEOUT_MS, ...extra } = {}) {
    const key = requireKey();
    const req = buildMapRequest(key, base, { url, limit, includeSubdomains, search, timeoutMs, ...extra });
    const body = await send(req, 'POST', '/v2/map');
    return normalizeMap(body);
  }

  async function search(query, { limit = 5, timeoutMs = DEFAULT_TIMEOUT_MS, ...extra } = {}) {
    const key = requireKey();
    const req = buildSearchRequest(key, base, { query, limit, timeoutMs, ...extra });
    const body = await send(req, 'POST', '/v2/search');
    return normalizeSearch(body);
  }

  async function crawl(url, {
    limit = 20,
    maxDepth,
    maxDiscoveryDepth,
    scrapeOptions,
    pollIntervalMs = 1000,
    timeoutMs = CRAWL_TIMEOUT_MS,
  } = {}) {
    const key = requireKey();
    const req = buildCrawlRequest(key, base, {
      url,
      limit,
      maxDepth,
      maxDiscoveryDepth,
      scrapeOptions,
      timeoutMs,
    });
    const startBody = await send(req, 'POST', '/v2/crawl');
    const start = readCrawlBody(startBody);
    const id = start.root?.id ?? startBody?.id ?? startBody?.data?.id;

    if (!id) {
      if (start.data) {
        return { id: null, status: start.status || 'completed', pages: start.data.map(normalizeCrawlPage) };
      }
      throw new FirecrawlError('Firecrawl POST /v2/crawl returned no crawl id', { status: 200, body: startBody });
    }

    const deadline = Date.now() + timeoutMs;
    const authHeaders = { Authorization: `Bearer ${key}`, Accept: 'application/json' };
    const baseParsed = new URL(base);
    const baseOrigin = baseParsed.origin;
    const basePath = baseParsed.pathname.replace(/\/+$/, '');
    let lastBody = null;

    let currentUrl = `${base}/v2/crawl/${encodeURIComponent(id)}`;
    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new FirecrawlError(`Firecrawl crawl ${id} timed out after ${timeoutMs}ms`, { status: undefined, body: lastBody });
      }
      const pollReq = {
        url: currentUrl,
        init: {
          method: 'GET',
          headers: authHeaders,
          signal: AbortSignal.timeout(Math.min(remaining, 30000)),
        },
      };
      const body = await send(pollReq, 'GET', `/v2/crawl/${id}`);
      lastBody = body;
      const parsed = readCrawlBody(body);

      if (parsed.status === 'failed' || parsed.status === 'cancelled' || parsed.status === 'canceled') {
        const detail = detailOf(parsed.root?.error ?? parsed.root?.status ?? 'failed', '');
        throw new FirecrawlError(`Firecrawl crawl ${id} ${parsed.status}: ${detail}`, { status: 200, body });
      }

      const done = parsed.status === 'completed' || (!parsed.status && parsed.data !== null);
      if (done) {
        let pages = (parsed.data || []).map(normalizeCrawlPage);
        let nextUrl = parsed.next;
        const seenNext = new Set([currentUrl]);
        for (let guard = 0; nextUrl && guard < 50; guard += 1) {
          let resolvedNext;
          try {
            // Resolve relative pagination links against the current crawl URL
            // so path-prefixed base URLs (e.g. https://proxy.test/firecrawl)
            // keep their prefix.
            resolvedNext = new URL(String(nextUrl), currentUrl);
          } catch {
            throw new FirecrawlError(
              `Firecrawl crawl ${id} returned invalid next URL: ${nextUrl}`,
              { status: 200, body },
            );
          }
          const outsideBasePath =
            basePath !== '' && resolvedNext.pathname !== basePath && !resolvedNext.pathname.startsWith(`${basePath}/`);
          if (resolvedNext.origin !== baseOrigin || outsideBasePath) {
            throw new FirecrawlError(
              `Firecrawl crawl ${id} returned cross-origin or outside-base-path next URL: ${resolvedNext.href}`,
              { status: 200, body },
            );
          }
          if (seenNext.has(resolvedNext.href)) break;
          seenNext.add(resolvedNext.href);
          const remainingNext = deadline - Date.now();
          if (remainingNext <= 0) {
            throw new FirecrawlError(`Firecrawl crawl ${id} timed out after ${timeoutMs}ms`, { status: undefined, body: lastBody });
          }
          currentUrl = resolvedNext.href;
          const nextReq = {
            url: resolvedNext.href,
            init: {
              method: 'GET',
              headers: authHeaders,
              signal: AbortSignal.timeout(Math.min(remainingNext, 30000)),
            },
          };
          const nextBody = await send(nextReq, 'GET', `/v2/crawl/${id}`);
          const nextParsed = readCrawlBody(nextBody);
          if (nextParsed.data) pages = pages.concat(nextParsed.data.map(normalizeCrawlPage));
          nextUrl = nextParsed.next;
        }
        return { id, status: parsed.status || 'completed', pages };
      }

      await sleepImpl(pollIntervalMs);
    }
  }

  return { scrape, map, search, crawl };
}
