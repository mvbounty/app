/**
 * Optional cloud provider registry. Never exposes API key values.
 */

import { createFirecrawlClient } from './firecrawl.js';
import { createKeenableClient } from './keenable.js';
import { createE2bClient } from './e2b.js';

// Keep defaults explicit here so createProviders({ env }) never lets the
// client factories fall back to process.env when a variable is absent from the
// supplied env object.
const DEFAULT_FIRECRAWL_URL = 'https://api.firecrawl.dev';
const DEFAULT_KEENABLE_URL = 'https://api.keenable.ai';
const DEFAULT_E2B_URL = 'https://api.e2b.app';
const DEFAULT_E2B_ENVD_URL = 'https://sandbox.e2b.app';
const DEFAULT_E2B_TEMPLATE_ID = 'base';

export function providerStatus(env = process.env) {
  return {
    firecrawl: { configured: Boolean(env.FIRECRAWL_API_KEY), envVar: 'FIRECRAWL_API_KEY' },
    keenable: { configured: Boolean(env.KEENABLE_API_KEY), envVar: 'KEENABLE_API_KEY' },
    e2b: { configured: Boolean(env.E2B_API_KEY), envVar: 'E2B_API_KEY' },
  };
}

export function createProviders({ env = process.env, fetchImpl = fetch } = {}) {
  const sourceEnv = env ?? {};
  const firecrawl = sourceEnv.FIRECRAWL_API_KEY
    ? createFirecrawlClient({
      apiKey: sourceEnv.FIRECRAWL_API_KEY,
      baseUrl: sourceEnv.FIRECRAWL_API_URL || DEFAULT_FIRECRAWL_URL,
      fetchImpl,
    })
    : null;
  const keenable = sourceEnv.KEENABLE_API_KEY
    ? createKeenableClient({
      apiKey: sourceEnv.KEENABLE_API_KEY,
      baseUrl: sourceEnv.KEENABLE_API_URL || DEFAULT_KEENABLE_URL,
      fetchImpl,
    })
    : null;
  const e2b = sourceEnv.E2B_API_KEY
    ? createE2bClient({
      apiKey: sourceEnv.E2B_API_KEY,
      baseUrl: sourceEnv.E2B_API_URL || DEFAULT_E2B_URL,
      envdBaseUrl: sourceEnv.E2B_ENVD_URL || DEFAULT_E2B_ENVD_URL,
      templateId: sourceEnv.E2B_TEMPLATE_ID || DEFAULT_E2B_TEMPLATE_ID,
      fetchImpl,
    })
    : null;
  return { firecrawl, keenable, e2b };
}
