import test from 'node:test';
import assert from 'node:assert/strict';
import { LlmError, buildChatRequest, createLlmClient, extractChatText, isLlmConfigured, resolveLlmConfig } from '../src/llm.js';

test('resolveLlmConfig prefers LLM_* then VERIFORGE_AI_MODEL_*', () => {
  const a = resolveLlmConfig({ LLM_API_KEY: 'k1', LLM_MODEL: 'm1', LLM_BASE_URL: 'https://x/v1' });
  assert.equal(a.apiKey, 'k1');
  assert.equal(a.model, 'm1');
  assert.equal(a.baseUrl, 'https://x/v1');
  const b = resolveLlmConfig({ VERIFORGE_AI_MODEL_API_KEY: 'k2', VERIFORGE_AI_MODEL_NAME: 'm2', VERIFORGE_AI_MODEL_BASE_URL: 'https://y/v1' });
  assert.equal(b.apiKey, 'k2');
  assert.equal(b.model, 'm2');
  assert.equal(isLlmConfigured({ VERIFORGE_AI_MODEL_API_KEY: 'k2' }), true);
  assert.equal(isLlmConfigured({}), false);
});

test('buildChatRequest builds OpenAI-compatible request', () => {
  const { url, init } = buildChatRequest({ baseUrl: 'https://router.example/v1/', apiKey: 'secret', model: 'deepseek-test' }, 'hello');
  assert.equal(url, 'https://router.example/v1/chat/completions');
  assert.equal(init.method, 'POST');
  assert.equal(init.headers.Authorization, 'Bearer secret');
  const body = JSON.parse(init.body);
  assert.equal(body.model, 'deepseek-test');
  assert.deepEqual(body.messages, [{ role: 'user', content: 'hello' }]);
});

test('buildChatRequest rejects cleartext http for non-loopback hosts when apiKey is set', async () => {
  assert.throws(
    () => buildChatRequest({ baseUrl: 'http://router.example/v1', apiKey: 'secret', model: 'm' }, 'hi'),
    (err) => err instanceof LlmError && /cleartext|https/i.test(err.message),
  );
  assert.doesNotThrow(() => buildChatRequest({ baseUrl: 'http://localhost:8080/v1', apiKey: 'secret', model: 'm' }, 'hi'));
  assert.doesNotThrow(() => buildChatRequest({ baseUrl: 'http://127.0.0.1:8080/v1', apiKey: 'secret', model: 'm' }, 'hi'));
  assert.doesNotThrow(() => buildChatRequest({ baseUrl: 'http://[::1]:8080/v1', apiKey: 'secret', model: 'm' }, 'hi'));
  assert.doesNotThrow(() => buildChatRequest({ baseUrl: 'https://router.example/v1', apiKey: 'secret', model: 'm' }, 'hi'));
  assert.doesNotThrow(() => buildChatRequest({ baseUrl: 'http://router.example/v1', apiKey: '', model: 'm' }, 'hi'));

  let called = 0;
  const client = createLlmClient({
    env: {},
    apiKey: 'secret',
    baseUrl: 'http://router.example/v1',
    model: 'm',
    fetchImpl: async () => {
      called += 1;
      return new Response('{}', { status: 200 });
    },
  });
  await assert.rejects(() => client.chat('hi'), (err) => err instanceof LlmError && /cleartext|https/i.test(err.message));
  assert.equal(called, 0, 'must reject before calling fetch');
});

test('chat sends messages, parses string and array content, and errors on non-2xx', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return new Response(JSON.stringify({ model: 'deepseek-test', choices: [{ message: { content: 'pong' } }], usage: { total_tokens: 3 } }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  const client = createLlmClient({ env: {}, apiKey: 'k', baseUrl: 'https://router.example/v1', model: 'deepseek-test', fetchImpl });
  const result = await client.chat([{ role: 'system', content: 'be brief' }, { role: 'user', content: 'ping' }]);
  assert.equal(result.text, 'pong');
  assert.equal(result.model, 'deepseek-test');
  assert.equal(calls[0].url, 'https://router.example/v1/chat/completions');

  assert.equal(extractChatText({ choices: [{ message: { content: [{ type: 'text', text: 'a' }, { text: 'b' }] } }] }), 'ab');

  const failing = createLlmClient({ env: {}, apiKey: 'k', baseUrl: 'https://router.example/v1', model: 'm', fetchImpl: async () => new Response('bad key', { status: 401 }) });
  await assert.rejects(() => failing.chat('hi'), (err) => err instanceof LlmError && err.status === 401 && /bad key/.test(err.message));

  const noKey = createLlmClient({ env: {} });
  await assert.rejects(() => noKey.chat('hi'), /LLM_API_KEY is not set/);
});
