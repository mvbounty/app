const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

export class MergeVetApiError extends Error {
  constructor(message, { status, body, path } = {}) {
    super(message);
    this.name = 'MergeVetApiError';
    this.status = status;
    this.body = body;
    this.path = path;
  }
}

export function normalizeBaseUrl(raw) {
  if (!raw) return 'https://mergevet.com/';
  const url = new URL(raw);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname))) {
    throw new Error(`BASE_URL must be https (or http on loopback), got: ${raw}`);
  }
  if (!url.pathname.endsWith('/')) url.pathname += '/';
  return url.toString();
}

/**
 * Thin REST client for the MergeVet API (the same endpoints used by the
 * dashboard, CLI, SDK and MCP server). No runtime dependencies.
 */
export class MergeVetClient {
  constructor({ baseUrl = process.env.MERGEVET_BASE_URL || 'https://mergevet.com', apiKey = process.env.MERGEVET_API_KEY || '', tenant = process.env.MERGEVET_TENANT || '' } = {}) {
    this.baseUrl = normalizeBaseUrl(baseUrl);
    this.apiKey = apiKey;
    this.tenant = tenant;
  }

  async request(method, path, body, { apiKey = this.apiKey, tenant = this.tenant } = {}) {
    const headers = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
    if (tenant) headers['X-MergeVet-Tenant'] = tenant;
    const url = new URL(String(path).replace(/^\/+/, ''), this.baseUrl);
    const res = await fetch(url, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let parsed = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (!res.ok) {
      const detail = typeof parsed === 'string' ? parsed : parsed?.error || parsed?.message || JSON.stringify(parsed);
      throw new MergeVetApiError(`MergeVet ${method} ${url.pathname} failed: ${res.status} ${detail ?? ''}`.trim(), {
        status: res.status,
        body: parsed,
        path: url.pathname,
      });
    }
    return parsed;
  }

  health() {
    return this.request('GET', '/healthz');
  }

  bankStats() {
    return this.request('GET', '/v1/open/bank-stats');
  }

  // ----- Open bug reports (no account required): report missed bugs / false positives -----
  reportBug(payload) {
    return this.request('POST', '/v1/open/bug-reports', payload, { apiKey: '' });
  }

  getBugReport(id) {
    return this.request('GET', `/v1/open/bug-reports/${encodeURIComponent(id)}`, undefined, { apiKey: '' });
  }

  // ----- Open review (no account required) -----
  submitPullRequestReview(pullRequestUrl, extra = {}) {
    return this.request('POST', '/v1/open/reviews', { pull_request_url: pullRequestUrl, ...extra });
  }

  submitDiffReview(diff, extra = {}) {
    return this.request('POST', '/v1/open/reviews', { diff, ...extra });
  }

  getOpenReview(jobId) {
    return this.request('GET', `/v1/open/reviews/${encodeURIComponent(jobId)}`);
  }

  async waitForOpenReview(jobId, { timeoutMs = 600000, intervalMs = 3000 } = {}) {
    const deadline = Date.now() + timeoutMs;
    let last = null;
    while (Date.now() < deadline) {
      last = await this.getOpenReview(jobId);
      const status = String(last?.status ?? '').toLowerCase();
      if (!['queued', 'running', 'pending', 'preparing'].includes(status)) return last;
      await sleep(intervalMs);
    }
    throw new Error(`open review ${jobId} still ${last?.status ?? 'unknown'} after ${timeoutMs}ms`);
  }

  // ----- Authenticated endpoints (API key) -----
  submitAudit({ repository, files, ref, ecosystem, wait = false, wait_seconds, check_external_links } = {}) {
    const body = { repository, files };
    if (ref) body.ref = ref;
    if (ecosystem) body.ecosystem = ecosystem;
    if (wait !== undefined) body.wait = wait;
    if (wait_seconds !== undefined) body.wait_seconds = wait_seconds;
    if (check_external_links !== undefined) body.check_external_links = check_external_links;
    return this.request('POST', '/v1/audits', body);
  }

  getAudit(jobId) {
    return this.request('GET', `/v1/audits/${encodeURIComponent(jobId)}`);
  }

  async waitForAudit(jobId, { timeoutMs = 900000, intervalMs = 3000 } = {}) {
    const deadline = Date.now() + timeoutMs;
    let last = null;
    while (Date.now() < deadline) {
      last = await this.getAudit(jobId);
      const status = String(last?.status ?? '').toLowerCase();
      if (!['queued', 'running', 'pending', 'preparing'].includes(status)) return last;
      await sleep(intervalMs);
    }
    throw new Error(`audit ${jobId} still ${last?.status ?? 'unknown'} after ${timeoutMs}ms`);
  }

  proveFinding(jobId, findingId, extra = {}) {
    return this.request('POST', `/v1/audits/${encodeURIComponent(jobId)}/prove`, { finding_id: findingId, ...extra });
  }

  provePatchLoop(jobId, findingId, extra = {}) {
    return this.request('POST', `/v1/audits/${encodeURIComponent(jobId)}/patch-prove`, { finding_id: findingId, ...extra });
  }

  dedupeAdvisory(payload) {
    return this.request('POST', '/v1/audits/dedupe', payload);
  }
}

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
