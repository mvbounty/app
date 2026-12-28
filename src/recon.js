// Passive / live recon toolkit for bug bounty targets. Dependency-free (Node >= 20).

import { matchScope } from './scope.js';

const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const STATIC_ASSET_RE = /\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|map|webp)(?:[?#].*)?$/i;
const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace']);
const SPEC_VERSION_KEYS = new Set(['version', 'openapi', 'swagger']);

function isResponseOk(res) {
  if (typeof res.ok === 'boolean') return res.ok;
  const status = Number(res.status);
  return status >= 200 && status < 300;
}

function validateHostname(host) {
  if (!host || host.length > 253) return false;
  const labels = host.split('.');
  if (labels.length === 0) return false;
  return labels.every((label) => HOST_LABEL_RE.test(label));
}

// ---------------------------------------------------------------------------
// 1) Subdomain enumeration via crt.sh
// ---------------------------------------------------------------------------

/**
 * Enumerate subdomains of `domain` using certificate transparency logs (crt.sh).
 * Returns { domain, subdomains, sources }.
 */
export async function enumerateSubdomains(domain, { fetchImpl = fetch, timeoutMs = 15000, includeApex = true } = {}) {
  const normalizedDomain = String(domain ?? '')
    .trim()
    .toLowerCase()
    .replace(/\.$/, '')
    .replace(/^(?:\*\.)+/, '');
  if (!normalizedDomain) throw new Error('domain is required');
  if (!validateHostname(normalizedDomain)) throw new Error(`invalid domain: ${domain}`);

  const query = encodeURIComponent(`%.${normalizedDomain}`);
  const url = `https://crt.sh/?q=${query}&output=json`;

  let res;
  try {
    res = await fetchImpl(url, {
      signal: AbortSignal.timeout(timeoutMs),
      headers: { Accept: 'application/json' },
    });
  } catch (err) {
    throw new Error(`crt.sh request failed for ${normalizedDomain}: ${err?.message || err}`);
  }
  if (!isResponseOk(res)) {
    throw new Error(`crt.sh request failed for ${normalizedDomain}: HTTP ${res.status ?? 'unknown'}`);
  }

  let data;
  try {
    if (typeof res.text === 'function') {
      const text = await res.text();
      try {
        data = JSON.parse(text);
      } catch {
        throw new Error(`crt.sh returned invalid JSON for ${normalizedDomain}`);
      }
    } else if (typeof res.json === 'function') {
      try {
        data = await res.json();
      } catch {
        throw new Error(`crt.sh returned invalid JSON for ${normalizedDomain}`);
      }
    } else {
      throw new Error(`crt.sh response for ${normalizedDomain} has no body`);
    }
  } catch (err) {
    if (err instanceof Error && /crt\.sh/.test(err.message)) throw err;
    throw new Error(`crt.sh request failed for ${normalizedDomain}: ${err?.message || err}`);
  }

  if (!Array.isArray(data)) {
    throw new Error(`crt.sh returned unexpected JSON for ${normalizedDomain}: expected an array`);
  }

  const hosts = new Set();
  for (const entry of data) {
    if (!entry || typeof entry !== 'object') continue;
    for (const field of ['name_value', 'common_name']) {
      const raw = entry[field];
      if (typeof raw !== 'string') continue;
      for (const line of raw.split(/\r?\n/)) {
        let host = line.trim().toLowerCase();
        if (!host) continue;
        host = host.replace(/^(?:\*\.)+/, '');
        if (host.endsWith('.')) host = host.slice(0, -1);
        if (host !== normalizedDomain && !host.endsWith(`.${normalizedDomain}`)) continue;
        if (!validateHostname(host)) continue;
        hosts.add(host);
      }
    }
  }
  if (!includeApex) hosts.delete(normalizedDomain);

  const subdomains = [...hosts].sort((a, b) => a.localeCompare(b));
  return { domain: normalizedDomain, subdomains, sources: ['crt.sh'] };
}

// ---------------------------------------------------------------------------
// 2) HTML crawling
// ---------------------------------------------------------------------------

const HTML_ENTITIES = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
};

function decodeEntities(text) {
  return String(text ?? '').replace(/&(#x?[0-9a-fA-F]+|[a-zA-Z]+);/g, (match, code) => {
    if (code[0] === '#') {
      const hex = code[1] === 'x' || code[1] === 'X';
      const num = hex ? parseInt(code.slice(2), 16) : parseInt(code.slice(1), 10);
      if (!Number.isFinite(num) || num < 0 || num > 0x10ffff) return match;
      try {
        return String.fromCodePoint(num);
      } catch {
        return match;
      }
    }
    return HTML_ENTITIES[code.toLowerCase()] ?? match;
  });
}

function parseAttributes(source) {
  const attrs = {};
  const re = /([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let match;
  while ((match = re.exec(source)) !== null) {
    const name = match[1].toLowerCase();
    const value = match[2] ?? match[3] ?? match[4] ?? '';
    if (!(name in attrs)) attrs[name] = decodeEntities(value);
  }
  return attrs;
}

function resolveUrl(raw, baseUrl) {
  if (raw === undefined || raw === null) return null;
  const value = String(raw).trim();
  if (!value) return null;
  if (/^(?:mailto|javascript|tel|data):/i.test(value)) return null;
  let url;
  try {
    url = new URL(value, baseUrl);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  url.hash = '';
  return url.toString();
}

function parseHtmlPage(html, pageUrl) {
  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  const title = titleMatch ? decodeEntities(titleMatch[1]).replace(/\s+/g, ' ').trim() : '';
  const links = [];
  const scripts = [];
  const forms = [];

  const addLink = (href) => {
    const resolved = resolveUrl(href, pageUrl);
    if (resolved) links.push(resolved);
  };

  for (const tagRe of [/<a\b([^>]*)>/gi, /<area\b([^>]*)>/gi, /<link\b([^>]*)>/gi]) {
    let match;
    while ((match = tagRe.exec(html)) !== null) {
      const attrs = parseAttributes(match[1]);
      if (attrs.href !== undefined) addLink(attrs.href);
    }
  }

  {
    const scriptRe = /<script\b([^>]*)>/gi;
    let match;
    while ((match = scriptRe.exec(html)) !== null) {
      const attrs = parseAttributes(match[1]);
      if (!attrs.src) continue;
      const src = resolveUrl(attrs.src, pageUrl);
      if (!src) continue;
      links.push(src);
      scripts.push({ pageUrl, src });
    }
  }

  {
    const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
    let match;
    while ((match = formRe.exec(html)) !== null) {
      const attrs = parseAttributes(match[1]);
      const actionRaw = attrs.action;
      let action;
      if (actionRaw === undefined || actionRaw.trim() === '') action = resolveUrl(pageUrl, pageUrl);
      else action = resolveUrl(actionRaw, pageUrl);
      if (!action) continue;
      links.push(action);

      const method = (attrs.method || 'GET').trim().toUpperCase() || 'GET';
      const inputs = [];
      const fieldRe = /<(input|select|textarea)\b([^>]*)>/gi;
      let fieldMatch;
      while ((fieldMatch = fieldRe.exec(match[2])) !== null) {
        const fieldAttrs = parseAttributes(fieldMatch[2]);
        const name = (fieldAttrs.name ?? '').trim();
        if (!name) continue;
        const tag = fieldMatch[1].toLowerCase();
        let type;
        if (tag === 'input') {
          type = (fieldAttrs.type || 'text').trim().toLowerCase() || 'text';
        } else {
          type = tag;
        }
        inputs.push({ name, type });
      }
      forms.push({ pageUrl, action, method, inputs });
    }
  }

  return { title, links, scripts, forms };
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function getResponseHeader(res, name) {
  const headers = res?.headers;
  if (!headers) return null;
  if (typeof headers.get === 'function') {
    return headers.get(name) ?? headers.get('Location') ?? headers.get('location') ?? null;
  }
  if (typeof headers === 'object') {
    const target = name.toLowerCase();
    for (const key of Object.keys(headers)) {
      if (key.toLowerCase() === target) return headers[key];
    }
  }
  return null;
}

function normalizeResponseBaseUrl(responseUrl, fallbackUrl) {
  for (const candidate of [responseUrl, fallbackUrl]) {
    if (!candidate) continue;
    try {
      const u = new URL(String(candidate));
      if (u.protocol !== 'http:' && u.protocol !== 'https:') continue;
      u.hash = '';
      return u.toString();
    } catch {
      // Try the next candidate.
    }
  }
  return fallbackUrl;
}

/**
 * Breadth-first same-origin crawl of a site. Follows <a href>, <area href>,
 * <form action>, <script src>, and <link href>. Captures titles, forms and
 * scripts, and derives unique endpoint paths from same-origin URLs.
 *
 * When `program` (or a `scopeCheck(url) => boolean` function) is provided,
 * links/forms and redirect targets are restricted to the program scope instead
 * of the same-origin check. `matchScope` is used to validate the start URL as
 * well: an out-of-scope start URL (or an invalid program scope) throws before
 * any network request is made.
 */
export async function crawlSite(
  startUrl,
  {
    fetchImpl = fetch,
    maxPages = 50,
    maxDepth = 2,
    sameOriginOnly = true,
    timeoutMs = 15000,
    maxRedirects = 5,
    program = null,
    scopeCheck = null,
  } = {},
) {
  let start;
  try {
    start = new URL(String(startUrl));
  } catch {
    throw new Error(`invalid start URL: ${startUrl}`);
  }
  if (start.protocol !== 'http:' && start.protocol !== 'https:') {
    throw new Error(`start URL must use http or https: ${startUrl}`);
  }
  start.hash = '';
  const origin = start.origin;
  const startHref = start.toString();

  // Scope errors (e.g. an invalid program scope) are intentionally propagated
  // instead of being swallowed as "out of scope".
  const inScopeFn = typeof scopeCheck === 'function'
    ? (url) => {
        const result = scopeCheck(url);
        if (result && typeof result === 'object' && 'inScope' in result) return Boolean(result.inScope);
        return Boolean(result);
      }
    : program != null
      ? (url) => Boolean(matchScope(program, url)?.inScope)
      : null;

  const isUrlAllowed = (url) => {
    if (inScopeFn) return inScopeFn(url);
    if (!sameOriginOnly) return true;
    try {
      return new URL(url).origin === origin;
    } catch {
      return false;
    }
  };

  if (inScopeFn && !isUrlAllowed(startHref)) {
    throw new Error(`start URL is out of scope: ${startHref}`);
  }

  const fetchWithRedirects = async (requestUrl) => {
    let currentUrl = requestUrl;
    let res;
    for (let hop = 0; hop <= maxRedirects; hop++) {
      res = await fetchImpl(currentUrl, {
        signal: AbortSignal.timeout(timeoutMs),
        redirect: 'manual',
      });
      const status = Number(res?.status) || 0;
      if (!REDIRECT_STATUSES.has(status)) return { res, finalUrl: currentUrl };
      const location = getResponseHeader(res, 'location');
      if (!location) return { res, finalUrl: currentUrl };
      let nextUrl;
      try {
        nextUrl = new URL(String(location).trim(), currentUrl);
      } catch {
        return { res, finalUrl: currentUrl };
      }
      if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
        return { res, finalUrl: currentUrl };
      }
      nextUrl.hash = '';
      const nextHref = nextUrl.toString();
      if (!isUrlAllowed(nextHref)) {
        return { res, finalUrl: currentUrl, blockedRedirect: nextHref };
      }
      if (hop >= maxRedirects) {
        return { res, finalUrl: currentUrl, tooManyRedirects: true };
      }
      currentUrl = nextHref;
    }
    return { res, finalUrl: currentUrl };
  };

  const pages = [];
  const allLinks = new Set();
  const scriptKeys = new Set();
  const scripts = [];
  const forms = [];
  const endpoints = new Set();
  const visited = new Set([startHref]);
  const queue = [{ url: startHref, depth: 0 }];

  const recordEndpoint = (url) => {
    try {
      const u = new URL(url);
      if (u.origin === origin) endpoints.add(`${u.pathname}${u.search}`);
    } catch {
      // Ignore malformed URLs.
    }
  };

  while (queue.length > 0 && pages.length < maxPages) {
    const { url, depth } = queue.shift();
    let res;
    let status = 0;
    let error;
    let html = '';
    let finalUrl = url;

    try {
      const fetched = await fetchWithRedirects(url);
      res = fetched.res;
      finalUrl = fetched.finalUrl || url;
      status = Number(res?.status) || 0;
      if (isResponseOk(res)) {
        if (typeof res.text !== 'function') throw new Error('response has no text() method');
        html = await res.text();
      }
    } catch (err) {
      if (res && !status) status = Number(res.status) || 0;
      error = err?.message || String(err);
    }

    if (error !== undefined) {
      pages.push({ url, status, title: '', error });
      continue;
    }
    if (!isResponseOk(res)) {
      pages.push({ url, status, title: '' });
      continue;
    }

    const baseUrl = normalizeResponseBaseUrl(res?.url, finalUrl);

    let parsed;
    try {
      parsed = parseHtmlPage(html, baseUrl);
    } catch (err) {
      pages.push({ url, status, title: '', error: err?.message || String(err) });
      continue;
    }
    pages.push({ url, status, title: parsed.title });

    for (const link of parsed.links) {
      allLinks.add(link);
      recordEndpoint(link);
    }
    for (const script of parsed.scripts) {
      const key = `${script.pageUrl}\n${script.src}`;
      if (scriptKeys.has(key)) continue;
      scriptKeys.add(key);
      scripts.push(script);
    }
    forms.push(...parsed.forms);

    if (depth < maxDepth) {
      for (const link of parsed.links) {
        if (!isUrlAllowed(link)) continue;
        if (visited.has(link)) continue;
        visited.add(link);
        queue.push({ url: link, depth: depth + 1 });
      }
    }
  }

  return {
    startUrl: startHref,
    pages,
    links: [...allLinks].sort((a, b) => a.localeCompare(b)),
    scripts,
    forms,
    endpoints: [...endpoints].sort((a, b) => a.localeCompare(b)),
  };
}

// ---------------------------------------------------------------------------
// 3) Endpoint extraction from JavaScript
// ---------------------------------------------------------------------------

/**
 * True if `value` looks like a root-relative endpoint path (not a static asset,
 * not a protocol-relative URL, no whitespace).
 */
export function isEndpointPath(value) {
  if (typeof value !== 'string') return false;
  const s = value.trim();
  if (s.length < 2) return false;
  if (!s.startsWith('/') || s.startsWith('//')) return false;
  if (/[\s"'`<>\\]/.test(s)) return false;
  if (s.includes('${')) return false;
  if (!/^\/[A-Za-z0-9._~%{}:?@+-]/.test(s)) return false;
  if (STATIC_ASSET_RE.test(s)) return false;
  return true;
}

function unescapeJsString(raw) {
  return raw.replace(/\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[\s\S])/g, (match, seq) => {
    if (seq.startsWith('u{')) {
      const code = parseInt(seq.slice(2, -1), 16);
      return Number.isFinite(code) ? String.fromCodePoint(code) : match;
    }
    if (seq[0] === 'u' && seq.length === 5) return String.fromCharCode(parseInt(seq.slice(1), 16));
    if (seq[0] === 'x' && seq.length === 3) return String.fromCharCode(parseInt(seq.slice(1), 16));
    switch (seq) {
      case 'n':
        return '\n';
      case 'r':
        return '\r';
      case 't':
        return '\t';
      case 'b':
        return '\b';
      case 'f':
        return '\f';
      case 'v':
        return '\v';
      case '0':
        return '\0';
      case '\\':
        return '\\';
      case '/':
        return '/';
      case "'":
        return "'";
      case '"':
        return '"';
      case '`':
        return '`';
      default:
        return seq;
    }
  });
}

const STRING_LITERAL_RE = /'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\]|\\.)*)`/g;
const RAW_URL_RE = /https?:\/\/[^\s'"`<>()\\]+/g;
const CALL_PATTERNS = [
  { re: /\bfetch\s*\(\s*(['"`])([^'"`\n]+?)\1/g, group: 2 },
  { re: /\baxios(?:\s*\.\s*(?:get|post|put|patch|delete|head|options|request))?\s*\(\s*(['"`])([^'"`\n]+?)\1/g, group: 2 },
  { re: /\$\.(?:get|post|getJSON|ajax)\s*\(\s*(['"`])([^'"`\n]+?)\1/g, group: 2 },
  { re: /\.open\s*\(\s*(['"`])(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\1\s*,\s*(['"`])([^'"`\n]+?)\2/gi, group: 3 },
  { re: /\bapiUrl\s*=\s*(['"`])([^'"`\n]+?)\1/gi, group: 2 },
];

/**
 * Extract likely API endpoints from JavaScript source.
 * Returns { paths, urls } (both sorted unique). Same-origin absolute URLs are
 * reduced to pathname+search when `baseUrl` is supplied; external URLs go to `urls`.
 */
export function extractEndpointsFromJs(jsText, { baseUrl } = {}) {
  const text = String(jsText ?? '');
  const paths = new Set();
  const urls = new Set();

  let base = null;
  let baseOrigin = null;
  if (baseUrl) {
    try {
      base = new URL(String(baseUrl));
      baseOrigin = base.origin;
    } catch {
      base = null;
    }
  }

  const addRootPath = (raw) => {
    const value = String(raw).trim().replace(/\$\{[^}]*\}/g, ':param').split('#')[0];
    if (isEndpointPath(value)) paths.add(value);
  };

  const addUrl = (raw) => {
    const value = String(raw).trim();
    if (!value) return;
    let u;
    try {
      u = new URL(value);
    } catch {
      return;
    }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return;
    u.hash = '';
    if (STATIC_ASSET_RE.test(u.pathname)) return;
    if (base && u.origin === baseOrigin) {
      if (u.pathname === '/' && !u.search) return;
      paths.add(`${u.pathname}${u.search}`);
    } else {
      urls.add(u.toString());
    }
  };

  const addRelative = (raw) => {
    const value = String(raw).trim();
    if (!value) return;
    if (/^https?:\/\//i.test(value)) {
      addUrl(value);
      return;
    }
    if (value.startsWith('/')) {
      if (!value.startsWith('//')) addRootPath(value);
      return;
    }
    if (/^(?:mailto|javascript|tel|data):/i.test(value) || value.startsWith('#')) return;
    if (/\s/.test(value)) return;
    if (base) {
      try {
        const u = new URL(value.replace(/\$\{[^}]*\}/g, ':param'), base);
        if (u.origin === baseOrigin) {
          if (u.pathname !== '/' || u.search) paths.add(`${u.pathname}${u.search}`);
        } else {
          urls.add(u.toString());
        }
      } catch {
        // Ignore unresolvable values.
      }
      return;
    }
    addRootPath(`/${value.replace(/^\.?\//, '')}`);
  };

  // Quoted string literals (covers fetch/axios/$/XHR arguments and plain paths).
  let match;
  STRING_LITERAL_RE.lastIndex = 0;
  while ((match = STRING_LITERAL_RE.exec(text)) !== null) {
    const raw = match[1] ?? match[2] ?? match[3] ?? '';
    const isTemplate = match[3] !== undefined;
    let value = unescapeJsString(raw);
    if (isTemplate) value = value.replace(/\$\{[^}]*\}/g, ':param');
    const trimmed = value.trim();
    if (!trimmed || /\s/.test(trimmed)) continue;
    if (/^https?:\/\//i.test(trimmed)) {
      addUrl(trimmed);
    } else if (trimmed.startsWith('/') && !trimmed.startsWith('//')) {
      addRootPath(trimmed);
    } else if (trimmed.startsWith('//')) {
      // Protocol-relative URL: treat as https URL for the urls list.
      addUrl(`https:${trimmed}`);
    }
  }

  // Unquoted / raw URLs anywhere in the source.
  RAW_URL_RE.lastIndex = 0;
  while ((match = RAW_URL_RE.exec(text)) !== null) {
    addUrl(match[0]);
  }

  // Explicit HTTP client call literals, including relative paths without leading '/'.
  for (const { re, group } of CALL_PATTERNS) {
    re.lastIndex = 0;
    while ((match = re.exec(text)) !== null) {
      const value = match[group];
      if (!value) continue;
      const cleaned = unescapeJsString(value).replace(/\$\{[^}]*\}/g, ':param');
      addRelative(cleaned);
    }
  }

  return {
    paths: [...paths].sort((a, b) => a.localeCompare(b)),
    urls: [...urls].sort((a, b) => a.localeCompare(b)),
  };
}

// ---------------------------------------------------------------------------
// 4) OpenAPI / Swagger import (with a tiny YAML parser)
// ---------------------------------------------------------------------------

function stripYamlComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === '\\' && quote === '"') {
        i++;
        continue;
      }
      if (ch === quote) {
        if (quote === "'" && line[i + 1] === "'") {
          i++;
          continue;
        }
        quote = null;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function tokenizeYaml(text) {
  const lines = [];
  const rawLines = String(text).replace(/\r\n?/g, '\n').split('\n');
  for (let idx = 0; idx < rawLines.length; idx++) {
    const raw = rawLines[idx];
    const withoutComment = stripYamlComment(raw);
    if (!withoutComment.trim()) continue;
    const trimmed = withoutComment.trim();
    if (trimmed === '---' || trimmed === '...') continue;
    const indentMatch = /^[ \t]*/.exec(withoutComment)[0];
    const indent = indentMatch.replace(/\t/g, '  ').length;
    const content = withoutComment.slice(indentMatch.length).replace(/\s+$/, '');
    if (!content) continue;
    lines.push({ indent, content, lineNo: idx + 1 });
  }
  return lines;
}

function splitYamlKeyValue(content) {
  let quote = null;
  for (let i = 0; i < content.length; i++) {
    const ch = content[i];
    if (quote) {
      if (ch === '\\' && quote === '"') {
        i++;
        continue;
      }
      if (ch === quote) {
        if (quote === "'" && content[i + 1] === "'") {
          i++;
          continue;
        }
        quote = null;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === ':' && (i + 1 === content.length || /\s/.test(content[i + 1]))) {
      return { key: content.slice(0, i).trim(), value: content.slice(i + 1).trim() };
    }
  }
  return null;
}

function parseYamlScalar(raw, asString = false) {
  const s = raw.trim();
  if (!s) return '';
  if (s[0] === "'") {
    if (s.length < 2 || s[s.length - 1] !== "'") throw new Error(`unterminated single-quoted string: ${s}`);
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s[0] === '"') {
    if (s.length < 2 || s[s.length - 1] !== '"') throw new Error(`unterminated double-quoted string: ${s}`);
    const inner = s.slice(1, -1);
    try {
      return JSON.parse(`"${inner}"`);
    } catch {
      return inner.replace(/\\(["\\/bfnrt])/g, (_m, code) => {
        switch (code) {
          case 'b':
            return '\b';
          case 'f':
            return '\f';
          case 'n':
            return '\n';
          case 'r':
            return '\r';
          case 't':
            return '\t';
          default:
            return code;
        }
      });
    }
  }
  if (asString) return s;
  if (s === 'null' || s === 'Null' || s === 'NULL' || s === '~') return null;
  if (/^(?:true|True|TRUE)$/.test(s)) return true;
  if (/^(?:false|False|FALSE)$/.test(s)) return false;
  if (/^[-+]?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?$/.test(s)) return Number(s);
  return s;
}

function unquoteYamlKey(raw) {
  return String(parseYamlScalar(raw.trim(), true));
}

function splitFlowItems(text) {
  const items = [];
  let depth = 0;
  let quote = null;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\' && quote === '"') {
        i++;
        continue;
      }
      if (ch === quote) {
        if (quote === "'" && text[i + 1] === "'") {
          i++;
          continue;
        }
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '[' || ch === '{') depth++;
    else if (ch === ']' || ch === '}') depth--;
    else if (ch === ',' && depth === 0) {
      items.push(text.slice(start, i));
      start = i + 1;
    }
  }
  items.push(text.slice(start));
  return items;
}

function parseYamlFlow(raw) {
  const s = raw.trim();
  if (s.startsWith('[')) {
    if (!s.endsWith(']')) throw new Error(`unterminated flow sequence: ${s}`);
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitFlowItems(inner).map((item) => parseYamlInline(item));
  }
  if (s.startsWith('{')) {
    if (!s.endsWith('}')) throw new Error(`unterminated flow mapping: ${s}`);
    const inner = s.slice(1, -1).trim();
    if (!inner) return {};
    const obj = {};
    for (const part of splitFlowItems(inner)) {
      const entry = part.trim();
      if (!entry) continue;
      let kv = splitYamlKeyValue(entry);
      if (!kv) {
        const colon = entry.indexOf(':');
        if (colon === -1) throw new Error(`invalid flow mapping entry: ${entry}`);
        kv = { key: entry.slice(0, colon).trim(), value: entry.slice(colon + 1).trim() };
      }
      const key = unquoteYamlKey(kv.key);
      obj[key] = kv.value === '' ? null : parseYamlInline(kv.value, SPEC_VERSION_KEYS.has(key));
    }
    return obj;
  }
  return parseYamlScalar(s);
}

function parseYamlInline(raw, asString = false) {
  const s = raw.trim();
  if (!s) return '';
  if (s.startsWith('[') || s.startsWith('{')) return parseYamlFlow(s);
  return parseYamlScalar(s, asString);
}

function readYamlBlockScalar(lines, startIndex, parentIndent, indicator) {
  const collected = [];
  let i = startIndex;
  let contentIndent = null;
  while (i < lines.length && lines[i].indent > parentIndent) {
    const line = lines[i];
    if (contentIndent === null) contentIndent = line.indent;
    const extra = Math.max(0, line.indent - contentIndent);
    collected.push(' '.repeat(extra) + line.content);
    i++;
  }
  const folded = indicator.startsWith('>');
  return { value: folded ? collected.join(' ') : collected.join('\n'), next: i };
}

function analyzeInlineYaml(text) {
  let quote = null;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\' && quote === '"') {
        i++;
        continue;
      }
      if (ch === quote) {
        if (quote === "'" && text[i + 1] === "'") {
          i++;
          continue;
        }
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '[' || ch === '{') depth++;
    else if (ch === ']' || ch === '}') depth--;
  }
  return { quote, depth, complete: quote === null && depth <= 0 };
}

/**
 * Collect continuation lines for a YAML inline value:
 * - plain scalars fold more-indented following lines (joined with a space);
 * - quoted scalars and flow collections continue until their closing delimiter.
 */
function readYamlMultilineValue(lines, startIndex, ownerIndent, initial) {
  let text = initial.trim();
  let i = startIndex;
  if (!text) return { text: '', next: i };

  const startsQuoted = text.startsWith('"') || text.startsWith("'");
  const startsFlow = text.startsWith('[') || text.startsWith('{');
  if (startsQuoted || startsFlow) {
    let state = analyzeInlineYaml(text);
    while (!state.complete && i < lines.length && lines[i].indent >= ownerIndent) {
      const piece = lines[i].content.trim();
      i++;
      if (!piece) continue;
      text = `${text} ${piece}`;
      state = analyzeInlineYaml(text);
    }
    return { text, next: i };
  }

  while (i < lines.length && lines[i].indent > ownerIndent) {
    const piece = lines[i].content.trim();
    i++;
    if (!piece) continue;
    text = `${text} ${piece}`;
  }
  return { text, next: i };
}

function parseYamlMapping(lines, start, indent) {
  const obj = {};
  let i = start;
  while (i < lines.length) {
    const line = lines[i];
    if (line.indent < indent) break;
    if (line.indent > indent) throw new Error(`unexpected indentation at line ${line.lineNo}`);
    if (/^-(?:\s|$)/.test(line.content)) break;

    const kv = splitYamlKeyValue(line.content);
    if (!kv) {
      throw new Error(`expected "key: value" at line ${line.lineNo}, got "${line.content}"`);
    }
    const key = unquoteYamlKey(kv.key);
    const rawValue = kv.value;
    i++;

    if (rawValue === '') {
      if (i < lines.length && lines[i].indent > indent) {
        const childLine = lines[i];
        const childIndent = childLine.indent;
        const content = childLine.content;
        if (/^-(?:\s|$)/.test(content)) {
          const [child, next] = parseYamlBlockAt(lines, i, childIndent);
          obj[key] = child;
          i = next;
        } else if (/^[|>][+-]?$/.test(content)) {
          const { value, next } = readYamlBlockScalar(lines, i + 1, childIndent, content);
          obj[key] = value;
          i = next;
        } else if (content.startsWith('[') || content.startsWith('{')) {
          const { text, next } = readYamlMultilineValue(lines, i + 1, indent, content);
          obj[key] = parseYamlFlow(text);
          i = next;
        } else if (splitYamlKeyValue(content)) {
          const [child, next] = parseYamlBlockAt(lines, i, childIndent);
          obj[key] = child;
          i = next;
        } else {
          // Plain or quoted scalar starting on the line after the key.
          const { text, next } = readYamlMultilineValue(lines, i + 1, indent, content);
          obj[key] = parseYamlInline(text, SPEC_VERSION_KEYS.has(key));
          i = next;
        }
      } else if (i < lines.length && lines[i].indent === indent && /^-(?:\s|$)/.test(lines[i].content)) {
        const [child, next] = parseYamlSequence(lines, i, indent);
        obj[key] = child;
        i = next;
      } else {
        obj[key] = null;
      }
    } else if (/^[|>][+-]?$/.test(rawValue)) {
      const { value, next } = readYamlBlockScalar(lines, i, indent, rawValue);
      obj[key] = value;
      i = next;
    } else {
      const { text, next } = readYamlMultilineValue(lines, i, indent, rawValue);
      obj[key] = parseYamlInline(text, SPEC_VERSION_KEYS.has(key));
      i = next;
    }
  }
  return [obj, i];
}

function parseYamlSequence(lines, start, indent) {
  const arr = [];
  let i = start;
  while (i < lines.length) {
    const line = lines[i];
    if (line.indent < indent) break;
    if (line.indent > indent) throw new Error(`unexpected indentation at line ${line.lineNo}`);
    if (!/^-(?:\s|$)/.test(line.content)) break;

    const rest = line.content.slice(1).trimStart();
    i++;
    if (rest === '') {
      if (i < lines.length && lines[i].indent > indent) {
        const [child, next] = parseYamlBlockAt(lines, i, lines[i].indent);
        arr.push(child);
        i = next;
      } else {
        arr.push(null);
      }
      continue;
    }
    if (/^[|>][+-]?$/.test(rest)) {
      const { value, next } = readYamlBlockScalar(lines, i, indent, rest);
      arr.push(value);
      i = next;
      continue;
    }
    if (rest.startsWith('[') || rest.startsWith('{')) {
      const { text, next } = readYamlMultilineValue(lines, i, indent, rest);
      arr.push(parseYamlFlow(text));
      i = next;
      continue;
    }
    const kv = splitYamlKeyValue(rest);
    if (kv) {
      const itemIndent = indent + (line.content.length - rest.length);
      lines[i - 1] = { ...line, indent: itemIndent, content: rest };
      const [child, next] = parseYamlMapping(lines, i - 1, itemIndent);
      arr.push(child);
      i = next;
      continue;
    }
    const { text, next } = readYamlMultilineValue(lines, i, indent, rest);
    arr.push(parseYamlScalar(text));
    i = next;
  }
  return [arr, i];
}

function parseYamlBlockAt(lines, start, indent) {
  const content = lines[start].content;
  if (/^-(?:\s|$)/.test(content)) return parseYamlSequence(lines, start, indent);
  if (content.startsWith('[') || content.startsWith('{')) {
    const { text, next } = readYamlMultilineValue(lines, start + 1, indent - 1, content);
    return [parseYamlFlow(text), next];
  }
  if (splitYamlKeyValue(content)) return parseYamlMapping(lines, start, indent);
  const { text, next } = readYamlMultilineValue(lines, start + 1, indent - 1, content);
  return [parseYamlScalar(text), next];
}

/**
 * Minimal indentation-based YAML parser sufficient for OpenAPI documents
 * (maps, sequences, inline flow collections, quoted/plain scalars, comments,
 * and literal/folded block scalars).
 */
export function parseYaml(text) {
  const lines = tokenizeYaml(text);
  if (lines.length === 0) return null;
  const baseIndent = lines[0].indent;
  for (const line of lines) {
    if (line.indent < baseIndent) {
      throw new Error(`unexpected indentation at line ${line.lineNo}`);
    }
  }
  const [value, next] = parseYamlBlockAt(lines, 0, baseIndent);
  if (next < lines.length) {
    throw new Error(`unexpected content at line ${lines[next].lineNo}: "${lines[next].content}"`);
  }
  return value;
}

function normalizeOpenApiDoc(spec) {
  if (typeof spec === 'string') {
    const trimmed = spec.trim();
    if (!trimmed) throw new Error('OpenAPI spec is empty');
    try {
      return JSON.parse(trimmed);
    } catch {
      // Not JSON; try YAML.
    }
    try {
      const parsed = parseYaml(trimmed);
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('document root is not a mapping');
      }
      return parsed;
    } catch (err) {
      throw new Error(`failed to parse OpenAPI YAML: ${err?.message || err}`);
    }
  }
  if (spec && typeof spec === 'object' && !Array.isArray(spec)) return spec;
  throw new Error('OpenAPI spec must be an object, JSON string, or YAML string');
}

function resolveLocalRef(ref, doc) {
  if (typeof ref !== 'string' || !ref.startsWith('#/')) return null;
  let current = doc;
  for (const rawPart of ref.slice(2).split('/')) {
    const part = rawPart.replace(/~1/g, '/').replace(/~0/g, '~');
    if (current && typeof current === 'object' && part in current) current = current[part];
    else return null;
  }
  return current;
}

function normalizeParameters(parameters, doc) {
  if (!Array.isArray(parameters)) return [];
  const out = [];
  for (const rawParam of parameters) {
    let param = rawParam;
    if (param && typeof param === 'object' && typeof param.$ref === 'string') {
      param = resolveLocalRef(param.$ref, doc);
    }
    if (!param || typeof param !== 'object') continue;
    const name = typeof param.name === 'string' ? param.name : '';
    if (!name) continue;
    out.push({ name, in: typeof param.in === 'string' ? param.in : '' });
  }
  return out;
}

function mergeParameters(...lists) {
  const map = new Map();
  for (const list of lists) {
    for (const param of list) {
      map.set(`${param.in}\u0000${param.name}`, param);
    }
  }
  return [...map.values()];
}

function extractServers(doc) {
  const servers = [];
  if (Array.isArray(doc.servers)) {
    for (const server of doc.servers) {
      if (typeof server === 'string' && server) servers.push(server);
      else if (server && typeof server === 'object' && typeof server.url === 'string' && server.url) {
        servers.push(server.url);
      }
    }
  }
  if (servers.length > 0) return [...new Set(servers)];

  // Swagger 2.0
  if (doc.swagger !== undefined && doc.openapi === undefined) {
    const host = typeof doc.host === 'string' ? doc.host.trim() : '';
    let basePath = typeof doc.basePath === 'string' ? doc.basePath.trim() : '';
    if (basePath && !basePath.startsWith('/')) basePath = `/${basePath}`;
    if (host) {
      const schemes = Array.isArray(doc.schemes) && doc.schemes.length > 0
        ? doc.schemes.map((scheme) => String(scheme).toLowerCase())
        : ['https'];
      return [...new Set(schemes.map((scheme) => `${scheme}://${host}${basePath}`))];
    }
    return [basePath || '/'];
  }
  return servers;
}

/**
 * Parse an OpenAPI 3.x or Swagger 2.0 document (object, JSON string, or YAML string).
 * Returns { title, version, specVersion, servers, operations, paths }.
 */
export function parseOpenApi(spec) {
  const doc = normalizeOpenApiDoc(spec);
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw new Error('invalid OpenAPI spec: expected an object');
  }

  let specVersion = '';
  if (doc.openapi !== undefined && doc.openapi !== null) {
    specVersion = String(doc.openapi);
  } else if (doc.swagger !== undefined && doc.swagger !== null) {
    specVersion = typeof doc.swagger === 'number' ? doc.swagger.toFixed(1) : String(doc.swagger);
  }
  if (!specVersion) {
    throw new Error('unsupported OpenAPI spec: missing "openapi" or "swagger" version');
  }

  const info = doc.info && typeof doc.info === 'object' && !Array.isArray(doc.info) ? doc.info : {};
  const title = typeof info.title === 'string' ? info.title : '';
  const version = info.version !== undefined && info.version !== null ? String(info.version) : '';

  const pathsObj = doc.paths && typeof doc.paths === 'object' && !Array.isArray(doc.paths) ? doc.paths : null;
  const pathKeys = pathsObj ? Object.keys(pathsObj).filter((key) => key.startsWith('/')) : [];
  if (pathKeys.length === 0) throw new Error('no paths found');

  const servers = extractServers(doc);
  const globalSecurity = Array.isArray(doc.security) && doc.security.length > 0;
  const operations = [];

  for (const path of pathKeys) {
    const pathItem = pathsObj[path];
    if (!pathItem || typeof pathItem !== 'object' || Array.isArray(pathItem)) continue;
    const pathParams = normalizeParameters(pathItem.parameters, doc);

    for (const [rawMethod, operation] of Object.entries(pathItem)) {
      const method = rawMethod.toLowerCase();
      if (!HTTP_METHODS.has(method)) continue;
      if (!operation || typeof operation !== 'object' || Array.isArray(operation)) continue;

      const operationParams = normalizeParameters(operation.parameters, doc);
      const parameters = mergeParameters(pathParams, operationParams);
      const security = Array.isArray(operation.security)
        ? operation.security.length > 0
        : globalSecurity;

      operations.push({
        method: method.toUpperCase(),
        path,
        operationId: typeof operation.operationId === 'string' ? operation.operationId : '',
        summary: typeof operation.summary === 'string' ? operation.summary : '',
        tags: Array.isArray(operation.tags) ? operation.tags.map((tag) => String(tag)) : [],
        security,
        parameters,
      });
    }
  }

  return {
    title,
    version,
    specVersion,
    servers,
    operations,
    paths: pathKeys,
  };
}
