import fs from 'node:fs';
import path from 'node:path';

const ASSET_KEYS = ['subdomains', 'endpoints', 'urls'];

function cleanList(value, { lower = false } = {}) {
  const list = Array.isArray(value) ? value : typeof value === 'string' ? [value] : [];
  const set = new Set();
  for (const item of list) {
    if (item === null || item === undefined) continue;
    let text = String(item).trim();
    if (!text) continue;
    if (lower) text = text.toLowerCase();
    set.add(text);
  }
  return [...set].sort();
}

export function emptySnapshot() {
  return { subdomains: [], endpoints: [], urls: [], updated_at: null };
}

/**
 * Accepts an array of subdomains or an object `{ subdomains, endpoints, urls }`
 * and returns sorted, unique, trimmed lists (subdomains lowercased).
 */
export function normalizeAssets(input) {
  let raw;
  if (Array.isArray(input)) raw = { subdomains: input };
  else if (input && typeof input === 'object') raw = input;
  else raw = {};

  const result = {
    subdomains: cleanList(raw.subdomains, { lower: true }),
    endpoints: cleanList(raw.endpoints),
    urls: cleanList(raw.urls),
  };
  if (typeof raw.updated_at === 'string' && raw.updated_at) result.updated_at = raw.updated_at;
  return result;
}

function assetSet(snapshot, key) {
  const value = snapshot?.[key];
  const list = Array.isArray(value) ? value : [];
  return new Set(cleanList(list, { lower: key === 'subdomains' }));
}

export function diffAssets(prev, next) {
  const added = {};
  const removed = {};
  let hasChanges = false;
  for (const key of ASSET_KEYS) {
    const before = assetSet(prev, key);
    const after = assetSet(next, key);
    added[key] = [...after].filter((item) => !before.has(item)).sort();
    removed[key] = [...before].filter((item) => !after.has(item)).sort();
    if (added[key].length > 0 || removed[key].length > 0) hasChanges = true;
  }
  return { added, removed, hasChanges };
}

export function loadSnapshot(file) {
  if (!file) throw new Error('file is required');
  if (!fs.existsSync(file)) return emptySnapshot();
  const text = fs.readFileSync(file, 'utf8');
  if (!text.trim()) return emptySnapshot();
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new Error(`invalid snapshot JSON in ${file}: ${err.message}`);
  }
  const normalized = normalizeAssets(parsed);
  return {
    subdomains: normalized.subdomains,
    endpoints: normalized.endpoints,
    urls: normalized.urls,
    updated_at: normalized.updated_at ?? null,
  };
}

export function saveSnapshot(file, snapshot) {
  if (!file) throw new Error('file is required');
  const normalized = normalizeAssets(snapshot ?? {});
  const saved = {
    subdomains: normalized.subdomains,
    endpoints: normalized.endpoints,
    urls: normalized.urls,
    updated_at: new Date().toISOString(),
  };
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(saved, null, 2)}\n`);
  fs.renameSync(tmp, file);
  return saved;
}

/**
 * Load the previous snapshot, diff normalized `nextInput` against it, then
 * always persist the new snapshot (refreshing `updated_at`).
 */
export function updateMonitor(file, nextInput) {
  const previous = loadSnapshot(file);
  const normalizedNext = normalizeAssets(nextInput ?? {});
  const nextSnapshot = {
    subdomains: normalizedNext.subdomains,
    endpoints: normalizedNext.endpoints,
    urls: normalizedNext.urls,
  };
  const diff = diffAssets(previous, nextSnapshot);
  const saved = saveSnapshot(file, nextSnapshot);
  return {
    ...diff,
    previous_updated_at: previous.updated_at ?? null,
    updated_at: saved.updated_at,
  };
}

export function monitorReport(diff) {
  const added = diff?.added ?? {};
  const removed = diff?.removed ?? {};
  const lines = [];
  const hasTimestamps =
    diff && typeof diff === 'object' && ('previous_updated_at' in diff || 'updated_at' in diff);
  if (hasTimestamps) {
    lines.push(`Previous snapshot: ${diff.previous_updated_at ?? 'none'}`);
    lines.push(`Current snapshot: ${diff.updated_at ?? 'none'}`);
  }

  const addedLines = [];
  const removedLines = [];
  for (const key of ASSET_KEYS) {
    const items = Array.isArray(added[key]) ? added[key] : [];
    if (items.length === 0) continue;
    addedLines.push(`Added ${key} (${items.length}):`);
    for (const item of items) addedLines.push(`  + ${item}`);
  }
  for (const key of ASSET_KEYS) {
    const items = Array.isArray(removed[key]) ? removed[key] : [];
    if (items.length === 0) continue;
    removedLines.push(`Removed ${key} (${items.length}):`);
    for (const item of items) removedLines.push(`  - ${item}`);
  }

  if (addedLines.length === 0 && removedLines.length === 0) {
    lines.push('No changes detected.');
  } else {
    lines.push(...addedLines, ...removedLines);
  }
  return lines.join('\n');
}
