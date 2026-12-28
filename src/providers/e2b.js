/**
 * Optional E2B adapter (cloud sandbox for live PoC execution).
 *
 * Verified against https://docs.e2b.dev/openapi-public.yaml (E2B API 0.1.0):
 *   Platform API: https://api.e2b.app (configurable via E2B_API_URL)
 *     Auth: X-API-Key: <E2B_API_KEY>
 *     POST   /v2/sandboxes               body { templateID, timeout (seconds TTL),
 *                                              allow_internet_access, network: { allowOut },
 *                                              envVars }
 *                                        -> { sandboxID, envdAccessToken, ... }
 *     GET    /sandboxes/{sandboxID}      -> sandbox details incl. envdAccessToken
 *     DELETE /sandboxes/{sandboxID}      -> kill sandbox
 *   Sandbox envd API: https://sandbox.e2b.app (configurable via E2B_ENVD_URL)
 *     Auth: X-Access-Token: <envdAccessToken> plus routing headers
 *           E2b-Sandbox-Id and E2b-Sandbox-Port (default 49983)
 *     POST /process.Process/Start        Connect server-streaming RPC,
 *                                        Content-Type: application/connect+json,
 *                                        Connect-Protocol-Version: 1,
 *                                        Connect-Timeout-Ms: <ms>.
 *                                        Request/response are Connect-framed JSON
 *                                        (1 flags byte + 4-byte BE length + payload).
 *
 * Assumptions / choices documented:
 * - The API default is https://api.e2b.app (the documented origin; api.e2b.dev also
 *   answers with the same JSON 401 shape). Override with E2B_API_URL if needed.
 * - `createSandbox({ timeoutMs })` treats timeoutMs as the sandbox TTL (converted to
 *   the API's seconds field `timeout`). The HTTP request abort timeout is separate
 *   (`requestTimeoutMs`, default 30s).
 * - `runCode` and `runCommand` execute via envd Process/Start. Python runs
 *   `python3 -c <code>`, JavaScript runs `node -e <code>`, bash runs `bash -lc`,
 *   and `runCommand` runs `bash -lc <command>`.
 * - `runCode` resolves the sandbox access token from createSandbox's response cache,
 *   or from GET /sandboxes/{id} when the sandbox was not created by this client
 *   (or pass `{ token }`).
 * - In `runPoC`, non-empty `allowedDomains` implies internet access and is sent as
 *   `network.allowOut` with `denyOut: ['0.0.0.0/0']` (E2B requires ALL_TRAFFIC in
 *   denyOut whenever allowOut is used) and `allow_internet_access: true` (the caller
 *   does not have to set allowInternet: true manually; the resulting allowInternet
 *   value is returned).
 * Zero runtime dependencies.
 */

const DEFAULT_BASE_URL = 'https://api.e2b.app';
const DEFAULT_ENVD_URL = 'https://sandbox.e2b.app';
const DEFAULT_TIMEOUT_MS = 30000;
const ENVD_PORT = 49983;

export class E2bError extends Error {
  constructor(message, { status, body } = {}) {
    super(message);
    this.name = 'E2bError';
    this.status = status;
    this.body = body;
  }
}

export function isConfigured(env = process.env) {
  return Boolean(env.E2B_API_KEY);
}

function normalizeBaseUrl(raw) {
  return String(raw || DEFAULT_BASE_URL).replace(/\/+$/, '');
}

function normalizeDomains(domains) {
  if (!Array.isArray(domains)) return [];
  const out = [];
  for (const domain of domains) {
    if (typeof domain === 'string' && domain.trim()) out.push(domain.trim());
  }
  return out;
}

function normalizeEnvVars(envVars) {
  if (!envVars || typeof envVars !== 'object') return {};
  const out = {};
  for (const [key, value] of Object.entries(envVars)) {
    if (value !== undefined && value !== null) out[key] = String(value);
  }
  return out;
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

function encodeConnectFrame(payload) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8');
  const frame = Buffer.alloc(5 + body.length);
  frame[0] = 0; // compression flag: uncompressed
  frame.writeUInt32BE(body.length, 1);
  body.copy(frame, 5);
  return frame;
}

function decodeConnectFrames(buffer) {
  const frames = [];
  let offset = 0;
  while (offset + 5 <= buffer.length) {
    const flags = buffer[offset];
    const length = buffer.readUInt32BE(offset + 1);
    if (offset + 5 + length > buffer.length) break;
    const text = buffer.subarray(offset + 5, offset + 5 + length).toString('utf8');
    let payload = null;
    if (text) {
      try {
        payload = JSON.parse(text);
      } catch {
        payload = text;
      }
    }
    frames.push({ flags, payload });
    offset += 5 + length;
  }
  return frames;
}

function interpreterFor(language, code) {
  const lang = String(language || 'python').toLowerCase();
  const source = String(code ?? '');
  if (lang === 'python' || lang === 'python3' || lang === 'py') {
    return { cmd: 'python3', args: ['-c', source] };
  }
  if (lang === 'javascript' || lang === 'js' || lang === 'node') {
    return { cmd: 'node', args: ['-e', source] };
  }
  if (lang === 'bash' || lang === 'sh' || lang === 'shell') {
    return { cmd: 'bash', args: ['-lc', source] };
  }
  throw new Error(`Unsupported E2B runCode language: ${language}`);
}

// ----- Request builders (pure; exported for deterministic tests) -----

export function buildCreateSandboxRequest(apiKey, baseUrl, {
  templateId = process.env.E2B_TEMPLATE_ID || 'base',
  timeoutMs = 60000,
  allowInternet = false,
  allowedDomains = [],
  envVars = {},
  requestTimeoutMs = DEFAULT_TIMEOUT_MS,
  ...extra
} = {}) {
  const domains = normalizeDomains(allowedDomains);
  const body = {
    templateID: templateId,
    // E2B's `timeout` is the sandbox TTL in seconds.
    timeout: Math.max(1, Math.ceil(Number(timeoutMs) / 1000)),
    allow_internet_access: Boolean(allowInternet || domains.length > 0),
  };
  if (domains.length > 0) {
    // E2B requires ALL_TRAFFIC in denyOut whenever allowOut is set, then allows
    // the listed domains through (otherwise the request fails with HTTP 400).
    body.network = { allowOut: domains, denyOut: ['0.0.0.0/0'] };
  }
  const vars = normalizeEnvVars(envVars);
  if (Object.keys(vars).length > 0) body.envVars = vars;

  if (extra.network && typeof extra.network === 'object') {
    body.network = { ...(body.network || {}), ...extra.network };
  }
  const { network: _network, ...rest } = extra;
  Object.assign(body, rest);

  return {
    url: `${normalizeBaseUrl(baseUrl)}/v2/sandboxes`,
    init: {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'X-API-Key': apiKey,
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(requestTimeoutMs ?? DEFAULT_TIMEOUT_MS),
    },
  };
}

export function buildRunCodeRequest(apiKey, baseUrl, sandboxId, {
  code,
  language = 'python',
  command,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  cwd,
  envs = {},
  accessToken = apiKey,
  envdBaseUrl,
  port = ENVD_PORT,
} = {}) {
  if (!sandboxId) throw new Error('E2B runCode requires a sandboxId');
  let cmd;
  let args;
  if (command !== undefined) {
    cmd = 'bash';
    args = ['-lc', String(command)];
  } else {
    if (code === undefined) throw new Error('E2B runCode requires code');
    ({ cmd, args } = interpreterFor(language, code));
  }

  const processConfig = { cmd, args };
  if (cwd) processConfig.cwd = cwd;
  const envVars = normalizeEnvVars(envs);
  if (Object.keys(envVars).length > 0) processConfig.envs = envVars;

  const payload = { process: processConfig, stdin: false };
  const base = normalizeBaseUrl(envdBaseUrl || process.env.E2B_ENVD_URL || DEFAULT_ENVD_URL);
  const headers = {
    'Content-Type': 'application/connect+json',
    Accept: 'application/connect+json',
    'Connect-Protocol-Version': '1',
    'Connect-Timeout-Ms': String(timeoutMs),
    'E2b-Sandbox-Id': sandboxId,
    'E2b-Sandbox-Port': String(port),
    'X-Access-Token': accessToken,
  };
  // The sandbox proxy authenticates envd with X-Access-Token; also include the
  // project key header when available for proxies that expect it.
  if (apiKey) headers['X-API-Key'] = apiKey;

  return {
    url: `${base}/process.Process/Start`,
    init: {
      method: 'POST',
      headers,
      body: encodeConnectFrame(payload),
      signal: AbortSignal.timeout(timeoutMs + 5000),
    },
  };
}

export function buildKillSandboxRequest(apiKey, baseUrl, sandboxId, { timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  if (!sandboxId) throw new Error('E2B killSandbox requires a sandboxId');
  return {
    url: `${normalizeBaseUrl(baseUrl)}/sandboxes/${encodeURIComponent(sandboxId)}`,
    init: {
      method: 'DELETE',
      headers: { Accept: 'application/json', 'X-API-Key': apiKey },
      signal: AbortSignal.timeout(timeoutMs ?? DEFAULT_TIMEOUT_MS),
    },
  };
}

async function readResponseBytes(res) {
  if (typeof res.arrayBuffer === 'function') {
    const buf = await res.arrayBuffer();
    return Buffer.from(buf);
  }
  if (typeof res.text === 'function') {
    return Buffer.from(await res.text(), 'utf8');
  }
  return Buffer.alloc(0);
}

function decodeProcessOutput(frames) {
  const stdoutChunks = [];
  const stderrChunks = [];
  let exitCode = null;
  let error;
  const rawFrames = [];

  for (const frame of frames) {
    const payload = frame.payload;
    rawFrames.push(payload);
    if (frame.flags === 2) {
      if (payload && typeof payload === 'object' && payload.error) {
        const err = payload.error;
        const message = typeof err === 'string' ? err : (err.message ?? err.code ?? 'unknown error');
        throw new E2bError(`E2B process stream failed: ${message}`, { status: 200, body: payload });
      }
      continue;
    }
    const events = Array.isArray(payload?.events) ? payload.events : [payload];
    for (const evt of events) {
      const event = evt?.event ?? evt;
      if (!event || typeof event !== 'object') continue;
      if (event.data && typeof event.data === 'object') {
        if (typeof event.data.stdout === 'string') stdoutChunks.push(Buffer.from(event.data.stdout, 'base64'));
        if (typeof event.data.stderr === 'string') stderrChunks.push(Buffer.from(event.data.stderr, 'base64'));
      }
      if (event.end && typeof event.end === 'object') {
        exitCode = event.end.exitCode ?? event.end.exit_code ?? null;
        if (event.end.error) error = event.end.error;
      }
    }
  }

  const out = {
    stdout: Buffer.concat(stdoutChunks).toString('utf8'),
    stderr: Buffer.concat(stderrChunks).toString('utf8'),
    exitCode,
  };
  if (error !== undefined) out.error = error;
  out.raw = { frames: rawFrames };
  return out;
}

/**
 * Create an E2B client. Credentials are read when the client is created
 * (defaults to process.env.E2B_API_KEY at call time); methods throw a clear
 * error when a key is missing.
 */
export function createE2bClient({
  apiKey = process.env.E2B_API_KEY,
  baseUrl = process.env.E2B_API_URL || DEFAULT_BASE_URL,
  envdBaseUrl = process.env.E2B_ENVD_URL || DEFAULT_ENVD_URL,
  fetchImpl = fetch,
  templateId: defaultTemplateId = process.env.E2B_TEMPLATE_ID || 'base',
} = {}) {
  const base = normalizeBaseUrl(baseUrl);
  const envdBase = normalizeBaseUrl(envdBaseUrl);
  const sandboxes = new Map();

  function requireKey() {
    if (!apiKey) throw new Error('E2B_API_KEY is not set');
    return apiKey;
  }

  async function readJson(res, method, path) {
    const text = typeof res.text === 'function' ? await res.text() : '';
    const parsed = parseBody(text);
    if (!res.ok) {
      const detail = detailOf(parsed, text);
      throw new E2bError(
        `E2B ${method} ${path} failed: ${res.status}${detail ? ` ${detail}` : ''}`,
        { status: res.status, body: parsed },
      );
    }
    return parsed;
  }

  async function platformRequest(method, path, body, timeoutMs = DEFAULT_TIMEOUT_MS) {
    const key = requireKey();
    const headers = { Accept: 'application/json', 'X-API-Key': key };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetchImpl(`${base}${path}`, {
      method,
      headers,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    return readJson(res, method, path);
  }

  async function createSandbox(options = {}) {
    const key = requireKey();
    const createOptions = {
      templateId: defaultTemplateId,
      timeoutMs: 60000,
      allowInternet: false,
      allowedDomains: [],
      envVars: {},
      requestTimeoutMs: DEFAULT_TIMEOUT_MS,
    };
    for (const [name, value] of Object.entries(options)) {
      if (value !== undefined) createOptions[name] = value;
    }
    const req = buildCreateSandboxRequest(key, base, createOptions);
    const res = await fetchImpl(req.url, req.init);
    const parsed = await readJson(res, 'POST', '/v2/sandboxes');
    const sandboxId = parsed?.sandboxID ?? parsed?.sandboxId ?? parsed?.data?.sandboxID;
    if (!sandboxId) {
      throw new E2bError('E2B createSandbox response missing sandboxID', { status: res.status, body: parsed });
    }
    const envdAccessToken = parsed?.envdAccessToken ?? parsed?.data?.envdAccessToken;
    if (envdAccessToken) sandboxes.set(sandboxId, { envdAccessToken });
    return { sandboxId, raw: parsed };
  }

  async function resolveAccessToken(sandboxId, token) {
    if (token) return token;
    const cached = sandboxes.get(sandboxId);
    if (cached?.envdAccessToken) return cached.envdAccessToken;
    const parsed = await platformRequest('GET', `/sandboxes/${encodeURIComponent(sandboxId)}`);
    const found = parsed?.envdAccessToken ?? parsed?.data?.envdAccessToken;
    if (!found) {
      throw new E2bError(
        `E2B sandbox ${sandboxId} has no envdAccessToken; pass { token } to runCode`,
        { status: 200, body: parsed },
      );
    }
    sandboxes.set(sandboxId, { envdAccessToken: found });
    return found;
  }

  async function executeProcess(sandboxId, { code, language, command, timeoutMs, cwd, envs, token, envdBaseUrl: envdOverride, port }) {
    const key = requireKey();
    const accessToken = await resolveAccessToken(sandboxId, token);
    const req = buildRunCodeRequest(key, base, sandboxId, {
      code,
      language,
      command,
      timeoutMs,
      cwd,
      envs,
      accessToken,
      envdBaseUrl: envdOverride ?? envdBase,
      port,
    });
    const res = await fetchImpl(req.url, req.init);
    if (!res.ok) {
      const bytes = await readResponseBytes(res);
      const text = bytes.toString('utf8');
      const parsed = parseBody(text);
      const detail = detailOf(parsed, text);
      throw new E2bError(
        `E2B runCode in sandbox ${sandboxId} failed: ${res.status}${detail ? ` ${detail}` : ''}`,
        { status: res.status, body: parsed },
      );
    }
    const bytes = await readResponseBytes(res);
    const contentType = typeof res.headers?.get === 'function'
      ? String(res.headers.get('content-type') || '')
      : '';
    let frames;
    if (contentType.toLowerCase().startsWith('application/json')) {
      const parsed = parseBody(bytes.toString('utf8'));
      if (Array.isArray(parsed)) frames = parsed.map((payload) => ({ flags: 0, payload }));
      else if (Array.isArray(parsed?.events)) frames = parsed.events.map((payload) => ({ flags: 0, payload }));
      else frames = [{ flags: 0, payload: parsed }];
    } else {
      frames = decodeConnectFrames(bytes);
      if (frames.length === 0 && bytes.length > 0) {
        const parsed = parseBody(bytes.toString('utf8'));
        if (parsed && typeof parsed === 'object') frames = [{ flags: 0, payload: parsed }];
      }
    }
    return decodeProcessOutput(frames);
  }

  async function runCode(sandboxId, { code, language = 'python', timeoutMs = DEFAULT_TIMEOUT_MS, cwd, envs, token, envdBaseUrl: envdOverride, port } = {}) {
    if (code === undefined) throw new Error('E2B runCode requires code');
    return executeProcess(sandboxId, { code, language, timeoutMs, cwd, envs, token, envdBaseUrl: envdOverride, port });
  }

  async function runCommand(sandboxId, command, { timeoutMs = DEFAULT_TIMEOUT_MS, cwd, envs, token, envdBaseUrl: envdOverride, port } = {}) {
    if (command === undefined) throw new Error('E2B runCommand requires a command');
    return executeProcess(sandboxId, { command, timeoutMs, cwd, envs, token, envdBaseUrl: envdOverride, port });
  }

  async function killSandbox(sandboxId, { timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    try {
      const key = apiKey || process.env.E2B_API_KEY;
      if (!key) return false;
      const req = buildKillSandboxRequest(key, base, sandboxId, { timeoutMs });
      const res = await fetchImpl(req.url, req.init);
      if (typeof res.text === 'function') {
        try {
          await res.text();
        } catch {
          // best-effort drain
        }
      }
      return typeof res.ok === 'boolean' ? res.ok : Boolean(res.status && res.status < 300);
    } catch {
      return false;
    } finally {
      sandboxes.delete(sandboxId);
    }
  }

  async function runPoC({
    code,
    language = 'python',
    timeoutMs = DEFAULT_TIMEOUT_MS,
    allowInternet = false,
    allowedDomains = [],
    templateId,
    envVars = {},
    cwd,
    token,
    requestTimeoutMs,
  } = {}) {
    if (code === undefined) throw new Error('E2B runPoC requires code');
    const domains = normalizeDomains(allowedDomains);
    // Egress allowlists are only meaningful with internet access; non-empty
    // allowedDomains therefore enables internet access automatically.
    const internet = Boolean(allowInternet || domains.length > 0);
    const startedAt = Date.now();
    // Sandbox TTL (ms) is derived once from timeoutMs and covers create/run
    // HTTP overhead plus the execution timeout. The run request is explicitly
    // bounded so it can never outlive the sandbox TTL.
    const sandboxTtlMs = Math.max(timeoutMs + 30000, 60000);
    const runTimeoutMs = Math.max(1, Math.min(timeoutMs, sandboxTtlMs - 5000));
    const createOptions = {
      templateId: templateId ?? defaultTemplateId,
      timeoutMs: sandboxTtlMs,
      allowInternet: internet,
      allowedDomains: domains,
      envVars,
    };
    if (requestTimeoutMs !== undefined) createOptions.requestTimeoutMs = requestTimeoutMs;

    const { sandboxId } = await createSandbox(createOptions);
    try {
      const run = await runCode(sandboxId, { code, language, timeoutMs: runTimeoutMs, cwd, token });
      const out = {
        sandboxId,
        stdout: run.stdout,
        stderr: run.stderr,
        exitCode: run.exitCode,
      };
      if (run.error !== undefined) out.error = run.error;
      out.durationMs = Date.now() - startedAt;
      out.allowInternet = internet;
      out.allowedDomains = domains;
      return out;
    } finally {
      await killSandbox(sandboxId);
    }
  }

  return {
    createSandbox,
    runCode,
    runCommand,
    killSandbox,
    runPoC,
  };
}
