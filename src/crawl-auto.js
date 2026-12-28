/**
 * Automatic crawl: try the dependency-free static crawler first and fall back
 * to Firecrawl when the static result is too thin (e.g. SPA / JS-rendered
 * sites). Firecrawl failures are fail-open: the static result is returned with
 * `firecrawlError` attached.
 *
 * Zero runtime dependencies.
 */

import { crawlSite } from './recon.js';
import { matchScope } from './scope.js';

const DEFAULT_MIN_PAGES = 3;
const DEFAULT_MIN_ENDPOINTS = 1;

function pageThreshold(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

/**
 * True when a crawl result is thin enough to warrant the Firecrawl fallback:
 * missing result, fewer usable pages than `minPages`, or fewer unique
 * endpoints than `minEndpoints`.
 *
 * A page is "usable" when it has no `error` and either has no `status` or a
 * 2xx/3xx status.
 */
export function shouldFallback(result, { minPages = DEFAULT_MIN_PAGES, minEndpoints = DEFAULT_MIN_ENDPOINTS } = {}) {
  if (!result || typeof result !== 'object') return true;
  const pageLimit = pageThreshold(minPages, DEFAULT_MIN_PAGES);
  const endpointLimit = pageThreshold(minEndpoints, DEFAULT_MIN_ENDPOINTS);

  const pages = Array.isArray(result.pages) ? result.pages : [];
  let okPages = 0;
  for (const page of pages) {
    if (!page || typeof page !== 'object') continue;
    if (page.error) continue;
    const status = page.status;
    if (status === undefined || (Number(status) >= 200 && Number(status) < 400)) okPages += 1;
  }

  const rawEndpoints = Array.isArray(result.endpoints) ? result.endpoints : [];
  const uniqueEndpoints = new Set();
  for (const entry of rawEndpoints) {
    if (typeof entry === 'string' && entry) uniqueEndpoints.add(entry);
  }

  return okPages < pageLimit || uniqueEndpoints.size < endpointLimit;
}

function normalizeLinks(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  for (const item of list) {
    if (typeof item === 'string') {
      const value = item.trim();
      if (value) out.push(value);
    } else if (item && typeof item === 'object' && typeof item.url === 'string') {
      const value = item.url.trim();
      if (value) out.push(value);
    }
  }
  return out;
}

function makeScopePredicate(program) {
  if (program == null) return () => true;
  return (url) => {
    try {
      return Boolean(matchScope(program, url)?.inScope);
    } catch {
      return false;
    }
  };
}

function addEndpoint(endpoints, url) {
  try {
    const parsed = new URL(url);
    endpoints.add(`${parsed.pathname}${parsed.search}`);
  } catch {
    // Ignore malformed URLs.
  }
}

function sortStrings(values) {
  return [...values].sort((a, b) => a.localeCompare(b));
}

function normalizeFirecrawlCrawl(crawlResult, { startUrl, program }) {
  const inScope = makeScopePredicate(program);
  const links = new Set();
  const endpoints = new Set();
  const pages = [];

  const rawPages = Array.isArray(crawlResult?.pages) ? crawlResult.pages : [];
  for (const rawPage of rawPages) {
    if (!rawPage || typeof rawPage !== 'object') continue;
    const pageUrl = typeof rawPage.url === 'string' ? rawPage.url.trim() : '';
    if (!pageUrl || !inScope(pageUrl)) continue;
    addEndpoint(endpoints, pageUrl);
    const inScopeLinks = [...new Set(normalizeLinks(rawPage.links).filter((link) => inScope(link)))];
    for (const link of inScopeLinks) {
      links.add(link);
      addEndpoint(endpoints, link);
    }
    pages.push({ ...rawPage, url: pageUrl, links: inScopeLinks });
  }

  for (const link of normalizeLinks(crawlResult?.links)) {
    if (!inScope(link)) continue;
    links.add(link);
    addEndpoint(endpoints, link);
  }

  // Tolerate upstream-supplied path endpoints (already path+search form), but
  // only without a program scope: path-only entries carry no host to check.
  if (!program && Array.isArray(crawlResult?.endpoints)) {
    for (const entry of crawlResult.endpoints) {
      if (typeof entry === 'string' && entry.startsWith('/')) endpoints.add(entry);
    }
  }

  return {
    startUrl,
    pages,
    links: sortStrings(links),
    endpoints: sortStrings(endpoints),
    scripts: Array.isArray(crawlResult?.scripts) ? crawlResult.scripts : [],
    forms: Array.isArray(crawlResult?.forms) ? crawlResult.forms : [],
    provider: 'firecrawl',
    fallback: true,
  };
}

/**
 * Crawl `startUrl` with the static crawler, falling back to Firecrawl when the
 * static result is thin. Always resolves to a crawl-shaped result with
 * `provider` (`'static'` | `'firecrawl'`) and `fallback` flags.
 *
 * When `program` is supplied, the start URL must be in scope (checked up front
 * with `matchScope`, matching the CLI); an out-of-scope start URL throws before
 * any network work. Firecrawl results are filtered to the program scope as
 * well.
 */
export async function crawlAuto(
  startUrl,
  {
    crawlStatic,
    firecrawl,
    program,
    maxPages = 50,
    maxDepth = 2,
    minPages,
    minEndpoints,
  } = {},
) {
  if (program != null) {
    // Validate up front (like `recon crawl --provider firecrawl`): an
    // out-of-scope start URL must fail clearly instead of silently falling
    // back or returning pages for the wrong host.
    const startMatch = matchScope(program, startUrl);
    if (!startMatch.inScope) {
      throw new Error(`start URL is out of scope: ${startMatch.host} (${startMatch.reason})`);
    }
  }

  const crawlStaticFn = typeof crawlStatic === 'function' ? crawlStatic : crawlSite;
  const staticResult = await crawlStaticFn(startUrl, { maxPages, maxDepth, program });
  const staticBase = staticResult && typeof staticResult === 'object' ? staticResult : {};

  const thresholdOptions = { minPages, minEndpoints };
  if (!shouldFallback(staticResult, thresholdOptions)) {
    return { ...staticBase, provider: 'static', fallback: false };
  }

  if (!firecrawl || typeof firecrawl.crawl !== 'function') {
    return { ...staticBase, provider: 'static', fallback: false };
  }

  let firecrawlResult;
  try {
    firecrawlResult = await firecrawl.crawl(startUrl, { limit: maxPages, maxDepth });
  } catch (err) {
    return {
      ...staticBase,
      provider: 'static',
      fallback: false,
      firecrawlError: err?.message || String(err),
    };
  }

  const normalized = normalizeFirecrawlCrawl(firecrawlResult, { startUrl, program });
  if (normalized.pages.length === 0) {
    return { ...staticBase, provider: 'static', fallback: false };
  }
  return normalized;
}
