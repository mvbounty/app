import fs from 'node:fs';
import path from 'node:path';
import { REPO_ROOT } from './banks.js';

export function programsDir(root = REPO_ROOT) {
  return process.env.MVBOUNTY_PROGRAMS_DIR || path.join(root, 'programs');
}

export function slugify(input) {
  return String(input ?? '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

function splitList(value) {
  if (Array.isArray(value)) return value.map((v) => String(v).trim()).filter(Boolean);
  if (!value) return [];
  return String(value)
    .split(/[\n,]+/)
    .map((v) => v.trim())
    .filter(Boolean);
}

export function addProgram(slug, input = {}, { root = REPO_ROOT, force = false } = {}) {
  const id = slugify(slug || input.name);
  if (!id) throw new Error('program slug is required');
  const dir = programsDir(root);
  const file = path.join(dir, `${id}.json`);
  if (fs.existsSync(file) && !force) throw new Error(`program already exists: ${id} (use --force to overwrite)`);
  const raw = fs.existsSync(file) && force ? JSON.parse(fs.readFileSync(file, 'utf8')) : {};
  const now = new Date().toISOString();
  const program = {
    slug: id,
    name: input.name ?? raw.name ?? id,
    platform: input.platform ?? raw.platform ?? '',
    url: input.url ?? raw.url ?? '',
    scope: {
      in: input.scope_in !== undefined ? splitList(input.scope_in) : raw.scope?.in ?? [],
      out: input.scope_out !== undefined ? splitList(input.scope_out) : raw.scope?.out ?? [],
    },
    rules: input.rules ?? raw.rules ?? '',
    notes: input.notes ?? raw.notes ?? '',
    created_at: raw.created_at ?? now,
    updated_at: now,
  };
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(file, `${JSON.stringify(program, null, 2)}\n`);
  return program;
}

export function listPrograms({ root = REPO_ROOT } = {}) {
  const dir = programsDir(root);
  if (!fs.existsSync(dir)) return [];
  const programs = [];
  for (const name of fs.readdirSync(dir)) {
    if (!name.endsWith('.json')) continue;
    try {
      programs.push(JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8')));
    } catch {
      // Skip malformed program files.
    }
  }
  return programs.sort((a, b) => a.slug.localeCompare(b.slug));
}

export function getProgram(slug, { root = REPO_ROOT } = {}) {
  const file = path.join(programsDir(root), `${slugify(slug)}.json`);
  if (!fs.existsSync(file)) return null;
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}
