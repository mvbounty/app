import { createHash } from 'node:crypto';

export const DIM = 512;
const TOKEN_RE = /[a-z0-9]+/g;

/** Lowercase alphanumeric tokens, same tokenization as sec-bank. */
export function tokens(text) {
  return String(text ?? '').toLowerCase().match(TOKEN_RE) ?? [];
}

export function tokenSet(text) {
  return new Set(tokens(text));
}

/**
 * Deterministic hashing embedding (DIM=512), same formula as sec-bank's
 * `embed()`: sha256(token)[:8] -> bucket sign. Returned as a sparse
 * [[index, value], ...] list (L2-normalized) because most buckets are zero.
 */
export function embedSparse(text) {
  const vec = new Map();
  for (const tok of tokens(text)) {
    const h = createHash('sha256').update(tok).digest().readUInt32BE(0);
    const idx = h % DIM;
    const sign = ((h >>> 8) & 1) === 0 ? 1 : -1;
    vec.set(idx, (vec.get(idx) ?? 0) + sign);
  }
  let normSq = 0;
  for (const v of vec.values()) normSq += v * v;
  const norm = Math.sqrt(normSq) || 1;
  const pairs = [];
  for (const [idx, v] of vec) {
    if (v !== 0) pairs.push([idx, v / norm]);
  }
  pairs.sort((a, b) => a[0] - b[0]);
  return pairs;
}

/** Cosine similarity between a sparse query vector and a sparse entry vector. */
export function cosineSparse(queryPairs, entryPairs) {
  if (!entryPairs || entryPairs.length === 0) return 0;
  const entry = entryPairs instanceof Map ? entryPairs : new Map(entryPairs);
  let dot = 0;
  for (const [idx, v] of queryPairs) {
    const ev = entry.get(idx);
    if (ev !== undefined) dot += v * ev;
  }
  return dot;
}
