import fs from 'node:fs';
import path from 'node:path';

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  '.next',
  '.cache',
  'coverage',
  'vendor',
  'target',
  '.venv',
  'venv',
  '__pycache__',
]);

const SKIP_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.zip', '.gz', '.tar',
  '.jar', '.wasm', '.woff', '.woff2', '.ttf', '.eot', '.mp4', '.mp3', '.lock',
]);

/**
 * Clip a string to at most `maxBytes` UTF-8 bytes without splitting a
 * multi-byte character (or a UTF-16 surrogate pair).
 */
function clipUtf8(text, maxBytes) {
  if (maxBytes <= 0) return '';
  const buf = Buffer.from(text, 'utf8');
  if (buf.length <= maxBytes) return text;
  let end = maxBytes;
  while (end > 0 && (buf[end] & 0xc0) === 0x80) end -= 1;
  return buf.subarray(0, end).toString('utf8');
}

/**
 * Pack a directory into the `files: [{path, content}]` shape expected by
 * `POST /v1/audits` (max 500 files / 8 MiB body). Binary and build directories
 * are skipped; oversized single files are clipped with a marker.
 */
export function collectFiles(dir, options = {}) {
  const maxFiles = options.maxFiles ?? 500;
  const maxFileBytes = options.maxFileBytes ?? 200_000;
  const excludeDirs = new Set((options.excludeDirs ?? []).map((d) => String(d).trim().toLowerCase()).filter(Boolean));
  const files = [];
  let skipped = 0;

  function walk(current, prefix = '') {
    if (files.length >= maxFiles) return;
    const entries = fs.readdirSync(current, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (files.length >= maxFiles) return;
      const full = path.join(current, entry.name);
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name) || excludeDirs.has(entry.name.toLowerCase())) continue;
        walk(full, rel);
      } else if (entry.isFile()) {
        if (entry.name === '.env' || (entry.name.startsWith('.env.') && entry.name !== '.env.example')) continue;
        const ext = path.extname(entry.name).toLowerCase();
        if (SKIP_EXTENSIONS.has(ext)) continue;
        let content;
        try {
          content = fs.readFileSync(full, 'utf8');
        } catch {
          skipped += 1;
          continue;
        }
        if (content.includes('\u0000')) {
          skipped += 1;
          continue;
        }
        if (Buffer.byteLength(content) > maxFileBytes) {
          content = `${clipUtf8(content, maxFileBytes)}\n/* mvbounty: clipped at ${maxFileBytes} bytes */`;
        }
        files.push({ path: rel, content });
      }
    }
  }

  walk(dir);
  return {
    files,
    total: files.length,
    truncated: files.length >= maxFiles,
    skipped,
  };
}
