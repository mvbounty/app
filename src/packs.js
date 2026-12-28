import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const DEFAULT_PACKS_DIR = path.join(REPO_ROOT, 'packs');

export const REQUIRED_PACK_FIELDS = [
  'id',
  'language',
  'class',
  'category',
  'root_cause',
  'trigger',
  'guard_missing',
  'fix_example',
  'trap',
  'provenance',
];

function validatePackEntry(raw, file, line) {
  for (const field of REQUIRED_PACK_FIELDS) {
    const value = raw[field];
    if (field === 'provenance') {
      if (
        !value ||
        typeof value !== 'object' ||
        Array.isArray(value) ||
        typeof value.source !== 'string' ||
        !value.source.trim()
      ) {
        throw new Error(`${file}:${line}: missing required field "provenance" (expected object with a source)`);
      }
      continue;
    }
    if (typeof value !== 'string' || value.trim() === '') {
      throw new Error(`${file}:${line}: missing required field "${field}"`);
    }
  }
}

function normalizePackEntry(raw, pack) {
  return {
    id: raw.id,
    bank: 'pack',
    source: 'pack',
    pack,
    language: raw.language,
    category: raw.category,
    class: raw.class,
    rootCause: raw.root_cause,
    trigger: raw.trigger,
    guardMissing: raw.guard_missing,
    fixExample: raw.fix_example,
    example: raw.example ?? '',
    trap: raw.trap,
    provenance: raw.provenance,
  };
}

/**
 * Load every `*.jsonl` file in `dir` (default: repo `packs/`) and return
 * normalized entries sorted by id. Throws with `file:line` on malformed lines
 * or missing fields, and on duplicate ids across files.
 */
export function loadPackEntries(dir = DEFAULT_PACKS_DIR) {
  const packsDir = dir ?? DEFAULT_PACKS_DIR;
  if (!fs.existsSync(packsDir)) return [];
  const files = fs
    .readdirSync(packsDir)
    .filter((name) => name.endsWith('.jsonl'))
    .sort();

  const entries = [];
  const seen = new Map();
  for (const name of files) {
    const file = path.join(packsDir, name);
    const text = fs.readFileSync(file, 'utf8');
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i].trim();
      if (!line) continue;
      const lineNo = i + 1;
      let raw;
      try {
        raw = JSON.parse(line);
      } catch (err) {
        throw new Error(`${file}:${lineNo}: invalid JSON: ${err.message}`);
      }
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        throw new Error(`${file}:${lineNo}: expected a JSON object`);
      }
      validatePackEntry(raw, file, lineNo);
      if (seen.has(raw.id)) {
        throw new Error(`${file}:${lineNo}: duplicate id "${raw.id}" (first seen at ${seen.get(raw.id)})`);
      }
      seen.set(raw.id, `${file}:${lineNo}`);
      entries.push(normalizePackEntry(raw, name));
    }
  }
  entries.sort((a, b) => a.id.localeCompare(b.id));
  return entries;
}
