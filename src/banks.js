import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { cosineSparse, embedSparse, tokenSet, tokens } from './embed.js';
import { loadPackEntries, DEFAULT_PACKS_DIR } from './packs.js';

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const DEFAULT_DATA_DIR = path.join(REPO_ROOT, 'data');

const MAX_HINT_FIELDS = ['rootCause', 'trigger', 'guardMissing', 'fixExample', 'example', 'trap'];

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function normalizeBugEntry(raw) {
  return {
    id: raw.id,
    bank: 'bug',
    source: 'bug-bank',
    language: raw.language ?? 'Unknown',
    category: raw.category ?? 'uncategorized',
    class: raw.class ?? '',
    rootCause: raw.root_cause ?? '',
    trigger: raw.trigger ?? '',
    guardMissing: raw.guard_missing ?? '',
    fixExample: raw.fix_example ?? '',
    example: raw.example ?? '',
    trap: raw.trap ?? '',
    provenance: raw.provenance ?? null,
  };
}

function normalizeSecEntry(raw) {
  return {
    id: raw.id,
    bank: 'security',
    source: 'security-bank',
    language: raw.language ?? 'Unknown',
    category: raw.category ?? 'uncategorized',
    class: raw.class ?? '',
    rootCause: raw.root_cause ?? '',
    trigger: raw.trigger ?? '',
    guardMissing: raw.guard_missing ?? '',
    fixExample: raw.fix_example ?? '',
    example: raw.example ?? '',
    trap: raw.trap ?? '',
    provenance: raw.provenance ?? null,
  };
}

function loadBugBank(dataDir) {
  const dir = path.join(dataDir, 'bug-bank');
  if (!fs.existsSync(dir)) return [];
  const entries = [];
  for (const name of fs.readdirSync(dir)) {
    if (!name.endsWith('.json')) continue;
    try {
      entries.push(normalizeBugEntry(readJson(path.join(dir, name))));
    } catch {
      // A single malformed seed file must not break the whole bank.
    }
  }
  entries.sort((a, b) => a.id.localeCompare(b.id));
  return entries;
}

function loadSecBank(dataDir) {
  const file = path.join(dataDir, 'sec-bank', 'data', 'patterns.jsonl');
  if (!fs.existsSync(file)) return [];
  const entries = [];
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    try {
      entries.push(normalizeSecEntry(JSON.parse(line)));
    } catch {
      // Skip malformed lines instead of failing the whole bank.
    }
  }
  entries.sort((a, b) => a.id.localeCompare(b.id));
  return entries;
}

/** Text used to embed an entry. Security Bank mirrors its upstream formula. */
export function entryText(entry) {
  const base = [entry.id, entry.category, entry.rootCause, entry.trigger, entry.guardMissing];
  if (entry.bank === 'bug' || entry.bank === 'pack') base.push(entry.class, entry.language);
  return base.filter(Boolean).join(' ');
}

/** Text used for keyword coverage; weighted fields are scored separately. */
function coverageFields(entry) {
  const idCat = tokenSet(`${entry.id} ${entry.category} ${entry.bank === 'bug' || entry.bank === 'pack' ? entry.class : ''}`);
  const cause = tokenSet(`${entry.rootCause} ${entry.trigger} ${entry.example}`);
  const guard = tokenSet(entry.guardMissing);
  return [
    [3, idCat],
    [2, cause],
    [1, guard],
  ];
}

function coverage(entry, queryTokens) {
  if (queryTokens.size === 0) return 0;
  const fields = coverageFields(entry);
  let total = 0;
  for (const tok of queryTokens) {
    let best = 0;
    for (const [weight, set] of fields) {
      if (set.has(tok)) {
        best = Math.max(best, weight);
      }
    }
    total += best / 3;
  }
  return total / queryTokens.size;
}

function vectorCachePath(dataDir) {
  return path.join(dataDir, '.cache', 'bug-bank-vectors.json');
}

function loadBugVectors(entries, dataDir) {
  const cacheFile = vectorCachePath(dataDir);
  let cached = null;
  try {
    cached = JSON.parse(fs.readFileSync(cacheFile, 'utf8'));
  } catch {
    cached = null;
  }
  const signature = entries.map((e) => `${e.id}:${entryText(e).length}`).join('|');
  const byId = new Map();
  if (cached && cached.count === entries.length && cached.signature === signature) {
    for (const [id, pairs] of Object.entries(cached.vectors)) byId.set(id, pairs);
    if (byId.size === entries.length) return byId;
  }
  for (const entry of entries) {
    byId.set(entry.id, embedSparse(entryText(entry)));
  }
  try {
    fs.mkdirSync(path.dirname(cacheFile), { recursive: true });
    fs.writeFileSync(
      cacheFile,
      JSON.stringify({ count: entries.length, signature, vectors: Object.fromEntries(byId) }),
    );
  } catch {
    // Cache is an optimization; failing to write it is harmless.
  }
  return byId;
}

/**
 * Load Security Bank vectors from its upstream `data/index.json` when it
 * matches the patterns we loaded (fast path), otherwise embed on the fly.
 */
function loadSecVectors(entries, dataDir) {
  const indexFile = path.join(dataDir, 'sec-bank', 'data', 'index.json');
  const byId = new Map();
  try {
    const idx = JSON.parse(fs.readFileSync(indexFile, 'utf8'));
    if (Array.isArray(idx.entries) && idx.entries.length === entries.length) {
      const known = new Set(entries.map((e) => e.id));
      const pairs = [];
      for (const item of idx.entries) {
        if (!known.has(item.id) || !Array.isArray(item.vector)) continue;
        const sparse = [];
        for (let i = 0; i < item.vector.length; i += 1) {
          const v = item.vector[i];
          if (v !== 0) sparse.push([i, v]);
        }
        byId.set(item.id, sparse);
      }
      if (byId.size === entries.length) return byId;
    }
  } catch {
    // Missing/stale index falls back to on-the-fly embeddings below.
  }
  for (const entry of entries) {
    byId.set(entry.id, embedSparse(entryText(entry)));
  }
  return byId;
}

function loadPackSafe(packsDir) {
  try {
    return loadPackEntries(packsDir);
  } catch {
    return [];
  }
}

export function loadBanks(options = {}) {
  const dataDir = options.dataDir ?? DEFAULT_DATA_DIR;
  const packsDir = options.packsDir ?? DEFAULT_PACKS_DIR;
  const bugEntries = loadBugBank(dataDir);
  const secEntries = loadSecBank(dataDir);
  const packEntries = loadPackSafe(packsDir);
  const entries = [...bugEntries, ...secEntries, ...packEntries];
  const byId = new Map(entries.map((e) => [e.id, e]));
  const vectors = new Map();
  if (bugEntries.length > 0) {
    for (const [id, pairs] of loadBugVectors(bugEntries, dataDir)) vectors.set(id, pairs);
  }
  if (secEntries.length > 0) {
    for (const [id, pairs] of loadSecVectors(secEntries, dataDir)) vectors.set(id, pairs);
  }
  for (const entry of packEntries) {
    vectors.set(entry.id, embedSparse(entryText(entry)));
  }
  return { dataDir, entries, byId, vectors, stats: buildStats(entries) };
}

export function buildStats(entries) {
  const stats = {
    total: entries.length,
    banks: { bug: 0, security: 0 },
    byCategory: {},
    byLanguage: {},
  };
  for (const entry of entries) {
    stats.banks[entry.bank] = (stats.banks[entry.bank] ?? 0) + 1;
    stats.byCategory[entry.category] = (stats.byCategory[entry.category] ?? 0) + 1;
    stats.byLanguage[entry.language] = (stats.byLanguage[entry.language] ?? 0) + 1;
  }
  return stats;
}

const LANGUAGE_ALIASES = {
  ts: 'TypeScript',
  tsx: 'TypeScript',
  typescript: 'TypeScript',
  js: 'JavaScript',
  jsx: 'JavaScript',
  javascript: 'JavaScript',
  py: 'Python',
  python: 'Python',
  go: 'Go',
  golang: 'Go',
  rs: 'Rust',
  rust: 'Rust',
  php: 'PHP',
  java: 'Java',
  ruby: 'Ruby',
  rb: 'Ruby',
  yml: 'YAML',
  yaml: 'YAML',
  md: 'Markdown',
  markdown: 'Markdown',
};

export function normalizeLanguage(language) {
  if (!language) return null;
  return LANGUAGE_ALIASES[String(language).toLowerCase()] ?? language;
}

/**
 * Hybrid retrieval over both banks: 0.45 * cosine + 0.55 * keyword coverage,
 * minus a trap-aware penalty (a query matching the correct-code trap is
 * evidence against a pattern). Mirrors sec-bank's query scoring.
 */
export function searchBanks(banks, query, options = {}) {
  const queryTokens = tokenSet(query);
  if (queryTokens.size === 0) return [];
  const topK = options.top ?? options.topK ?? 10;
  const minScore = options.minScore ?? 0.3;
  const bank = options.bank ?? 'all';
  const language = normalizeLanguage(options.language ?? options.lang ?? null);
  const category = options.category ? String(options.category).toLowerCase() : null;
  const queryVector = embedSparse(query);

  const scored = [];
  for (const entry of banks.entries) {
    if (bank !== 'all' && entry.bank !== bank) continue;
    if (language && entry.language.toLowerCase() !== language.toLowerCase()) continue;
    if (category && entry.category.toLowerCase() !== category) continue;
    const vector = banks.vectors.get(entry.id);
    const cosine = cosineSparse(queryVector, vector);
    const cov = coverage(entry, queryTokens);
    const trapTokens = tokenSet(entry.trap);
    let trapOverlap = 0;
    for (const tok of queryTokens) if (trapTokens.has(tok)) trapOverlap += 1;
    const trapPenalty = 0.6 * (trapOverlap / queryTokens.size);
    const score = 0.45 * cosine + 0.55 * cov - trapPenalty;
    if (score >= minScore) {
      scored.push({ score: round4(score), cosine: round4(cosine), coverage: round4(cov), entry });
    }
  }
  scored.sort((a, b) => b.score - a.score || a.entry.id.localeCompare(b.entry.id));
  return scored.slice(0, topK);
}

export function getEntry(banks, id) {
  return banks.byId.get(id) ?? null;
}

export function listCategories(banks) {
  return Object.entries(banks.stats.byCategory)
    .sort((a, b) => b[1] - a[1])
    .map(([category, count]) => ({ category, count }));
}

export function hintFields(entry) {
  return MAX_HINT_FIELDS.filter((field) => entry[field]);
}

export { tokens };

function round4(n) {
  return Math.round(n * 10000) / 10000;
}
