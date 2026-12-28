/**
 * Bug bounty scope matching and egress allowlist helpers.
 *
 * Supported scope patterns:
 *   api.acme.test        exact host
 *   *.acme.test          wildcard: matches subdomains at any depth
 *                        (a.b.acme.test) AND the apex (acme.test)
 *   *                    bare wildcard: matches any host
 *   192.168.1.10         IPv4 literal (exact)
 *   10.0.0.0/8           IPv4 CIDR
 *   api.acme.test:8443   optional port; a pattern without a port matches any port
 *
 * Entries may also be written as URLs (https://api.acme.test) or with a single
 * trailing slash (admin.acme.test/). Path-scoped entries are not supported and
 * throw ScopeError. Hostnames are canonicalized to lowercase ASCII/punycode.
 * A wildcard `*` is only valid as a bare `*` or as the leading label `*.domain`;
 * wildcards in any other position (api.*.acme.test, *.acme.*) throw ScopeError.
 *
 * Matching is case-insensitive and ignores a trailing dot on hostnames.
 */

export class ScopeError extends Error {
  constructor(message, { host, reason, matchedOut, matchedIn, location } = {}) {
    super(message);
    this.name = 'ScopeError';
    this.host = host ?? '';
    this.reason = reason ?? '';
    this.matchedOut = matchedOut ?? null;
    this.matchedIn = matchedIn ?? null;
    this.location = location ?? null;
  }
}

function stripTrailingDot(host) {
  let value = String(host ?? '').trim();
  while (value.endsWith('.')) value = value.slice(0, -1);
  return value;
}

function splitHostPort(raw) {
  const value = String(raw ?? '').trim();
  if (!value) return { host: '', port: '' };
  if (value.startsWith('[')) {
    const end = value.indexOf(']');
    if (end !== -1) {
      const host = value.slice(1, end);
      const rest = value.slice(end + 1);
      const port = rest.startsWith(':') ? rest.slice(1) : '';
      return { host: stripTrailingDot(host), port };
    }
  }
  const first = value.indexOf(':');
  const last = value.lastIndexOf(':');
  if (first !== -1 && first === last) {
    const port = value.slice(last + 1);
    if (/^\d+$/.test(port)) return { host: stripTrailingDot(value.slice(0, last)), port };
  }
  return { host: stripTrailingDot(value), port: '' };
}

function ipv4ToInt(ip) {
  const parts = String(ip).trim().split('.');
  if (parts.length !== 4) return null;
  let out = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    out = ((out << 8) | n) >>> 0;
  }
  return out >>> 0;
}

function ipv4FromInt(value) {
  const n = value >>> 0;
  return `${(n >>> 24) & 255}.${(n >>> 16) & 255}.${(n >>> 8) & 255}.${n & 255}`;
}

function extractAuthority(raw, hasScheme) {
  let rest = String(raw);
  if (hasScheme) rest = rest.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  const end = rest.search(/[/?#]/);
  return end === -1 ? rest : rest.slice(0, end);
}

function explicitPortFromAuthority(authority) {
  const value = String(authority ?? '');
  if (value.startsWith('[')) {
    const end = value.indexOf(']');
    if (end === -1) return null;
    const rest = value.slice(end + 1);
    if (rest === '') return '';
    if (!rest.startsWith(':')) return null;
    return rest.slice(1);
  }
  const colon = value.indexOf(':');
  if (colon === -1) return '';
  if (colon !== value.lastIndexOf(':')) return null;
  return value.slice(colon + 1);
}

function canonicalizeScopePattern(raw) {
  const value = String(raw ?? '').trim();
  if (!value) return '';
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(value);

  if (!hasScheme) {
    if (value.includes('/')) {
      const withoutTrailingSlash = value.endsWith('/') ? value.slice(0, -1) : value;
      if (withoutTrailingSlash.includes('/')) {
        const slash = withoutTrailingSlash.indexOf('/');
        const base = withoutTrailingSlash.slice(0, slash);
        const prefixPart = withoutTrailingSlash.slice(slash + 1);
        const baseInt = ipv4ToInt(base);
        if (baseInt !== null) {
          if (!/^\d{1,2}$/.test(prefixPart) || Number(prefixPart) > 32) {
            throw new ScopeError(`invalid CIDR in scope entry: ${value}`);
          }
          return `${ipv4FromInt(baseInt)}/${Number(prefixPart)}`;
        }
        throw new ScopeError(`scope entry has an unsupported path (path-scoped entries are not supported): ${value}`);
      }
    }
  }

  let url;
  try {
    url = hasScheme ? new URL(value) : new URL(`https://${value}`);
  } catch {
    throw new ScopeError(`invalid scope entry: ${value}`);
  }
  if (hasScheme && url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new ScopeError(`invalid scope entry scheme: ${value}`);
  }
  if (url.username || url.password) {
    throw new ScopeError(`invalid scope entry (userinfo is not supported): ${value}`);
  }
  if (url.search || url.hash || (url.pathname !== '/' && url.pathname !== '')) {
    throw new ScopeError(`scope entry has an unsupported path (path-scoped entries are not supported): ${value}`);
  }
  const host = stripTrailingDot(url.hostname).toLowerCase();
  if (!host) throw new ScopeError(`invalid scope entry: ${value}`);
  if (host.includes('*') && host !== '*' && !(host.startsWith('*.') && host.length > 2 && !host.slice(2).includes('*'))) {
    throw new ScopeError(`invalid wildcard in scope entry (only leading '*.' or bare '*' is supported): ${value}`);
  }

  const authority = extractAuthority(value, hasScheme);
  if (authority.endsWith(':')) {
    throw new ScopeError(`invalid port in scope entry: ${value}`);
  }
  const rawPort = explicitPortFromAuthority(authority);
  if (rawPort === null) throw new ScopeError(`invalid port in scope entry: ${value}`);
  let port = '';
  if (rawPort !== '') {
    if (!/^\d+$/.test(rawPort) || Number(rawPort) > 65535) {
      throw new ScopeError(`invalid port in scope entry: ${value}`);
    }
    port = String(Number(rawPort));
  } else if (url.port) {
    port = url.port;
  }
  return port ? `${host}:${port}` : host;
}

function normalizeTargetHost(raw) {
  const value = String(raw ?? '').trim();
  if (!value) return null;
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(value);
  let url;
  try {
    url = hasScheme ? new URL(value) : new URL(`https://${value}`);
  } catch {
    return null;
  }
  const host = stripTrailingDot(url.hostname).toLowerCase();
  if (!host) return null;
  const authority = extractAuthority(value, hasScheme);
  const rawPort = explicitPortFromAuthority(authority);
  if (rawPort === null || (rawPort !== '' && !/^\d+$/.test(rawPort))) return null;
  let port = rawPort !== '' ? String(Number(rawPort)) : url.port;
  if (!port && url.protocol === 'https:') port = '443';
  else if (!port && url.protocol === 'http:') port = '80';
  return { host, port };
}

function parseCidr(pattern) {
  const match = /^([^/]+)\/(\d{1,2})$/.exec(pattern);
  if (!match) return null;
  const base = ipv4ToInt(match[1]);
  const prefix = Number(match[2]);
  if (base === null || prefix < 0 || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return { base: base >>> 0, mask };
}

function matchHostOnly(patternHost, host) {
  if (patternHost === '*') return true;
  if (patternHost.startsWith('*.')) {
    const base = patternHost.slice(2);
    if (!base) return false;
    // Wildcards match subdomains at any depth as well as the apex domain.
    return host === base || host.endsWith(`.${base}`);
  }
  return host === patternHost;
}

/**
 * Test whether a host (optionally host:port) matches a scope pattern.
 *
 * @param {string} pattern
 * @param {string} host
 * @returns {boolean}
 */
export function hostMatches(pattern, host) {
  const rawPattern = String(pattern ?? '').trim();
  if (!rawPattern) return false;
  const canonicalPattern = canonicalizeScopePattern(rawPattern);
  if (!canonicalPattern) return false;

  const target = normalizeTargetHost(host);
  if (!target) return false;

  const cidr = parseCidr(canonicalPattern);
  if (cidr) {
    const ip = ipv4ToInt(target.host);
    if (ip === null) return false;
    return ((ip & cidr.mask) >>> 0) === ((cidr.base & cidr.mask) >>> 0);
  }

  const parsedPattern = splitHostPort(canonicalPattern);
  const patternHost = parsedPattern.host.toLowerCase();
  if (!patternHost) return false;
  if (parsedPattern.port && parsedPattern.port !== target.port) return false;
  return matchHostOnly(patternHost, target.host);
}

function splitScopeList(value) {
  const raw = Array.isArray(value) ? value : [value];
  const out = [];
  for (const item of raw) {
    if (item === null || item === undefined) continue;
    for (const part of String(item).split(/[\n,]+/)) {
      const trimmed = part.trim();
      if (trimmed) out.push(trimmed);
    }
  }
  return out;
}

function dedupe(list) {
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const key = item.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out;
}

/**
 * Normalize a program object, scope object, or array into `{ in, out }`.
 *
 * @param {{ scope?: { in?: string[], out?: string[] } } | { in?: string[], out?: string[] } | string[]} programOrScope
 * @returns {{ in: string[], out: string[] }}
 */
export function normalizeScope(programOrScope) {
  let source = programOrScope;
  if (source && !Array.isArray(source) && typeof source === 'object' && source.scope != null) {
    source = source.scope;
  }
  if (Array.isArray(source)) {
    return { in: dedupe(splitScopeList(source).map(canonicalizeScopePattern)), out: [] };
  }
  if (!source || typeof source !== 'object') {
    return { in: [], out: [] };
  }
  return {
    in: dedupe(splitScopeList(source.in ?? source.in_scope ?? source.scope_in ?? []).map(canonicalizeScopePattern)),
    out: dedupe(splitScopeList(source.out ?? source.out_scope ?? source.scope_out ?? []).map(canonicalizeScopePattern)),
  };
}

function parseTarget(urlOrHost) {
  const raw = String(urlOrHost ?? '').trim();
  if (!raw) throw new ScopeError('invalid URL: empty value');
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw);
  let url;
  try {
    url = hasScheme ? new URL(raw) : new URL(`https://${raw}`);
  } catch {
    throw new ScopeError(`invalid URL: ${raw}`);
  }
  if (!url.hostname) throw new ScopeError(`invalid URL: ${raw}`);
  const host = stripTrailingDot(url.hostname);
  let port = url.port;
  if (!port && url.protocol === 'https:') port = '443';
  else if (!port && url.protocol === 'http:') port = '80';
  return { url, host, port };
}

/**
 * Match a URL or bare host against a program/scope.
 *
 * Out-of-scope entries always win over in-scope entries. When there are no
 * in-scope entries at all, the host is not in scope (`reason: 'no_in_scope'`).
 *
 * @returns {{ inScope: boolean, host: string, port: string, matchedIn: string|null, matchedOut: string|null, reason: string }}
 */
export function matchScope(programOrScope, urlOrHost) {
  const scope = normalizeScope(programOrScope);
  const { host, port } = parseTarget(urlOrHost);
  const target = port ? `${host}:${port}` : host;

  const matchedIn = scope.in.find((pattern) => hostMatches(pattern, target)) ?? null;
  const matchedOut = scope.out.find((pattern) => hostMatches(pattern, target)) ?? null;

  let inScope = false;
  let reason;
  if (matchedOut) {
    reason = 'out_of_scope';
  } else if (scope.in.length === 0) {
    reason = 'no_in_scope';
  } else if (matchedIn) {
    inScope = true;
    reason = 'in_scope';
  } else {
    reason = 'not_in_scope';
  }

  return { inScope, host, port, matchedIn, matchedOut, reason };
}

/**
 * Assert a URL or bare host is in scope, throwing ScopeError otherwise.
 */
export function assertInScope(programOrScope, urlOrHost) {
  const match = matchScope(programOrScope, urlOrHost);
  if (!match.inScope) {
    throw new ScopeError(`host out of scope: ${match.host} (${match.reason})`, match);
  }
  return match;
}

/**
 * Build an egress guard bound to a program/scope.
 */
export function createEgressGuard(programOrScope) {
  const scope = normalizeScope(programOrScope);
  return {
    check(urlOrHost) {
      return matchScope(scope, urlOrHost);
    },
    assert(urlOrHost) {
      return assertInScope(scope, urlOrHost);
    },
  };
}
