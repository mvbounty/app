export class LlmError extends Error {
  constructor(message, { status, body } = {}) {
    super(message);
    this.name = 'LlmError';
    this.status = status;
    this.body = body;
  }
}

/**
 * OpenAI-compatible LLM config (0G router by default).
 * Accepts LLM_* vars first, then MergeVet's VERIFORGE_AI_MODEL_* names.
 */
export function resolveLlmConfig(env = process.env) {
  return {
    baseUrl: env.LLM_BASE_URL || env.VERIFORGE_AI_MODEL_BASE_URL || 'https://router-api.0g.ai/v1',
    model: env.LLM_MODEL || env.VERIFORGE_AI_MODEL_NAME || 'deepseek-v4.1-flash-1214-abliterated',
    apiKey: env.LLM_API_KEY || env.VERIFORGE_AI_MODEL_API_KEY || '',
  };
}

export function isLlmConfigured(env = process.env) {
  return Boolean(resolveLlmConfig(env).apiKey);
}

function isLoopbackHost(hostname) {
  const host = String(hostname ?? '').replace(/^\[|\]$/g, '').toLowerCase();
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

export function buildChatRequest({ baseUrl, apiKey, model }, messages = [], { temperature = 0.2, maxTokens = 2048 } = {}) {
  const base = String(baseUrl || '').replace(/\/+$/, '');
  if (apiKey) {
    let parsed;
    try {
      parsed = new URL(base);
    } catch {
      parsed = null;
    }
    if (parsed && parsed.protocol === 'http:' && !isLoopbackHost(parsed.hostname)) {
      throw new LlmError(
        `LLM baseUrl uses cleartext http for non-loopback host ${parsed.hostname}; use https to avoid sending LLM_API_KEY in cleartext`,
      );
    }
  }
  const url = `${base}/chat/completions`;
  const normalized = (typeof messages === 'string' ? [{ role: 'user', content: messages }] : messages).map((m) => ({
    role: m.role ?? 'user',
    content: String(m.content ?? ''),
  }));
  const body = {
    model: model || 'deepseek-v4.1-flash-1214-abliterated',
    messages: normalized,
    temperature,
    max_tokens: maxTokens,
  };
  return {
    url,
    init: {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
      },
      body: JSON.stringify(body),
    },
  };
}

export function extractChatText(payload) {
  const choice = payload?.choices?.[0];
  const content = choice?.message?.content ?? choice?.text ?? '';
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content
      .map((part) => (typeof part === 'string' ? part : part?.text ?? part?.content ?? ''))
      .join('');
  }
  return content == null ? '' : String(content);
}

export function createLlmClient(options = {}) {
  const config = { ...resolveLlmConfig(options.env ?? process.env), ...pick(options) };
  const fetchImpl = options.fetchImpl ?? fetch;
  const defaultTimeoutMs = options.timeoutMs ?? 120000;

  async function chat(messages, { temperature = 0.2, maxTokens = 2048, timeoutMs = defaultTimeoutMs } = {}) {
    if (!config.apiKey) throw new LlmError('LLM_API_KEY is not set');
    const { url, init } = buildChatRequest(config, messages, { temperature, maxTokens });
    let res;
    try {
      res = await fetchImpl(url, { ...init, signal: AbortSignal.timeout ? AbortSignal.timeout(timeoutMs) : undefined });
    } catch (err) {
      throw new LlmError(`LLM request failed: ${err.message}`);
    }
    const text = await res.text();
    let payload = null;
    try {
      payload = text ? JSON.parse(text) : null;
    } catch {
      payload = text;
    }
    if (!res.ok) {
      const snippet = typeof payload === 'string' ? payload.slice(0, 500) : JSON.stringify(payload).slice(0, 500);
      throw new LlmError(`LLM request failed: HTTP ${res.status} ${snippet}`, { status: res.status, body: payload });
    }
    return {
      text: extractChatText(payload),
      model: payload?.model ?? config.model,
      usage: payload?.usage ?? null,
      raw: payload,
    };
  }

  return { chat, config: { baseUrl: config.baseUrl, model: config.model, hasApiKey: Boolean(config.apiKey) } };
}

function pick(options) {
  const out = {};
  for (const key of ['baseUrl', 'model', 'apiKey']) {
    if (options[key] !== undefined) out[key] = options[key];
  }
  return out;
}
