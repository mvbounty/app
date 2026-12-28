/**
 * Deterministic fast repository scan against the curated Bug / Security banks.
 *
 * No LLM involved: every file is chunked into small overlapping line windows,
 * each window is scored against the bank patterns with the same hybrid signal
 * as `searchBanks` (hashing-embedding cosine + weighted keyword coverage minus
 * a trap-text penalty), and the best pattern hits per file are returned with
 * file:line references for later `audit` / `prove` / LLM triage.
 *
 * Differences from `searchBanks` (query -> patterns):
 * - Coverage is pattern-side: the share of a pattern's weighted key tokens
 *   that actually appear in the code window (so a whole file is never
 *   drowned out by its own vocabulary).
 * - Retrieval uses inverted indexes (cosine buckets + pattern tokens) so a
 *   scan stays fast over ~35k patterns per language.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { loadBanks, normalizeLanguage } from './banks.js';
import { collectFiles } from './bundle.js';
import { DIM, tokens } from './embed.js';

export const SCAN_EXTENSIONS = {
  '.js': 'JavaScript',
  '.mjs': 'JavaScript',
  '.cjs': 'JavaScript',
  '.jsx': 'JavaScript',
  '.ts': 'TypeScript',
  '.tsx': 'TypeScript',
  '.mts': 'TypeScript',
  '.cts': 'TypeScript',
  '.py': 'Python',
  '.go': 'Go',
  '.rs': 'Rust',
  '.java': 'Java',
  '.cs': 'C#',
  '.rb': 'Ruby',
  '.php': 'PHP',
  '.yml': 'YAML',
  '.yaml': 'YAML',
};

// Languages whose patterns also apply to the file's language.
const LANGUAGE_FAMILY = {
  JavaScript: ['JavaScript', 'TypeScript'],
  TypeScript: ['TypeScript', 'JavaScript'],
  Python: ['Python'],
  Go: ['Go'],
  Rust: ['Rust'],
  Java: ['Java'],
  'C#': ['C#'],
  Ruby: ['Ruby'],
  PHP: ['PHP'],
  YAML: ['YAML'],
};

const DEFAULTS = {
  top: 25,
  perFile: 3,
  minScore: 0.35,
  bank: 'all',
  chunkLines: 30,
  stride: 20,
  maxFiles: 300,
  maxFileBytes: 200_000,
  maxChunksPerFile: 250,
};

const COSINE_WEIGHT = 0.45;
const COVERAGE_WEIGHT = 0.55;
const TRAP_FACTOR = 0.4;
// Tokens present in more patterns than this are too generic to be a signal.
const MAX_TOKEN_POSTINGS = 6000;

// English function words: they appear in every pattern prose and in code
// identifiers, so they dilute pattern-side coverage without adding signal.
const STOPWORDS = new Set([
  'a', 'an', 'and', 'are', 'as', 'at', 'be', 'because', 'been', 'before', 'but', 'by',
  'can', 'could', 'do', 'does', 'for', 'from', 'has', 'have', 'if', 'in', 'into', 'is',
  'it', 'its', 'may', 'more', 'no', 'not', 'of', 'on', 'only', 'or', 'other', 'should',
  'so', 'some', 'than', 'that', 'the', 'their', 'then', 'there', 'these', 'this',
  'those', 'to', 'too', 'up', 'use', 'when', 'where', 'which', 'while', 'with',
  'without', 'would',
]);

/** Canonical language for a file path, or null when it is not scannable code. */
export function languageForFile(file) {
  const ext = path.extname(String(file ?? '')).toLowerCase();
  return SCAN_EXTENSIONS[ext] ?? null;
}

/**
 * Slice text into overlapping line windows. Each chunk carries its 1-based
 * start/end line numbers and per-line records for later line attribution.
 */
export function chunkLines(text, { chunkLines = DEFAULTS.chunkLines, stride = DEFAULTS.stride } = {}) {
  const lines = String(text ?? '').split(/\r?\n/);
  const chunks = [];
  const step = Math.max(1, Math.min(stride, chunkLines));
  for (let start = 0; start < lines.length; start += step) {
    const end = Math.min(start + chunkLines, lines.length);
    const slice = lines.slice(start, end);
    const body = slice.join('\n');
    if (body.trim()) {
      chunks.push({
        startLine: start + 1,
        endLine: end,
        text: body,
        lines: slice.map((lineText, i) => ({ line: start + 1 + i, text: lineText })),
      });
    }
    if (end >= lines.length) break;
  }
  return chunks;
}

function round4(n) {
  return Math.round(n * 10000) / 10000;
}

/**
 * Build a scanner over already-loaded banks. Language indexes are built lazily
 * and cached per file language.
 */
export function createScanner(banks, options = {}) {
  const bank = options.bank ?? DEFAULTS.bank;
  const category = options.category ? String(options.category).toLowerCase() : null;
  const chunkCharLimit = options.chunkCharLimit ?? 0; // 0 = no per-chunk clipping
  const hashCache = new Map();
  const indexCache = new Map();

  function tokenHash(tok) {
    let h = hashCache.get(tok);
    if (!h) {
      const digest = createHash('sha256').update(tok).digest();
      const value = digest.readUInt32BE(0);
      h = [value % DIM, ((value >>> 8) & 1) === 0 ? 1 : -1];
      hashCache.set(tok, h);
    }
    return h;
  }

  function tokenVector(toks) {
    const acc = new Map();
    for (const tok of toks) {
      const [bucket, sign] = tokenHash(tok);
      acc.set(bucket, (acc.get(bucket) ?? 0) + sign);
    }
    let normSq = 0;
    for (const value of acc.values()) normSq += value * value;
    const norm = Math.sqrt(normSq) || 1;
    const pairs = [];
    for (const [bucket, value] of acc) {
      if (value !== 0) pairs.push([bucket, value / norm]);
    }
    return pairs;
  }

  function buildIndex(fileLanguage) {
    const family = new Set(LANGUAGE_FAMILY[fileLanguage] ?? [fileLanguage]);
    const entries = [];
    for (const entry of banks.entries) {
      if (bank !== 'all' && entry.bank !== bank) continue;
      if (category && entry.category.toLowerCase() !== category) continue;
      if (entry.language !== 'Unknown' && !family.has(entry.language)) continue;
      entries.push(entry);
    }
    const n = entries.length;
    const patternTokens = new Array(n);
    const totalWeight = new Float32Array(n);
    const traps = new Array(n);
    const cosPostings = new Map();
    const tokPostings = new Map();

    const pushPosting = (map, key, ei, value) => {
      const posting = map.get(key);
      if (posting) {
        posting.eis.push(ei);
        posting.vals.push(value);
      } else {
        map.set(key, { eis: [ei], vals: [value] });
      }
    };

    entries.forEach((entry, ei) => {
      const weights = new Map();
      const addField = (value, weight) => {
        for (const tok of tokens(value ?? '')) {
          if (tok.length < 2 || STOPWORDS.has(tok)) continue;
          if ((weights.get(tok) ?? 0) < weight) weights.set(tok, weight);
        }
      };
      addField(`${entry.id} ${entry.category} ${entry.class ?? ''}`, 3);
      addField(`${entry.rootCause} ${entry.trigger} ${entry.example ?? ''}`, 2);
      addField(entry.guardMissing ?? '', 1);
      let total = 0;
      const toks = [];
      for (const [tok, weight] of weights) {
        total += weight;
        toks.push([tok, weight]);
        pushPosting(tokPostings, tok, ei, weight);
      }
      patternTokens[ei] = toks;
      totalWeight[ei] = total || 1;
      traps[ei] = [...new Set(tokens(entry.trap ?? ''))];
      const vector = banks.vectors.get(entry.id) ?? [];
      for (const [bucket, value] of vector) pushPosting(cosPostings, bucket, ei, value);
    });

    return { entries, n, patternTokens, totalWeight, traps, cosPostings, tokPostings };
  }

  function getIndex(fileLanguage) {
    let index = indexCache.get(fileLanguage);
    if (!index) {
      index = buildIndex(fileLanguage);
      indexCache.set(fileLanguage, index);
    }
    return index;
  }

  function locateLine(chunk, patternTokens) {
    let bestLine = chunk.startLine;
    let bestScore = 0;
    for (const { line, text } of chunk.lines) {
      const toks = new Set(tokens(text));
      if (toks.size === 0) continue;
      let score = 0;
      for (const [tok, weight] of patternTokens) {
        if (toks.has(tok)) score += weight;
      }
      if (score > bestScore) {
        bestScore = score;
        bestLine = line;
      }
    }
    return bestLine;
  }

  /**
   * Scan a single text blob. Returns up to `perFile` candidates sorted by
   * score, each with file/line/snippet and the matched pattern.
   */
  function scanText(text, { file = '<stdin>', language, minScore = DEFAULTS.minScore, perFile = DEFAULTS.perFile, chunkLines: windowLines = DEFAULTS.chunkLines, stride = DEFAULTS.stride, maxChunksPerFile = DEFAULTS.maxChunksPerFile } = {}) {
    const fileLanguage = normalizeLanguage(language) ?? languageForFile(file);
    if (!fileLanguage) return [];
    const index = getIndex(fileLanguage);
    if (index.n === 0) return [];
    const chunks = chunkLines(text, { chunkLines: windowLines, stride });
    const byPattern = new Map();

    for (const chunk of chunks.slice(0, maxChunksPerFile)) {
      const chunkToks = tokens(chunkCharLimit > 0 ? chunk.text.slice(0, chunkCharLimit) : chunk.text);
      if (chunkToks.length === 0) continue;
      const chunkTokenSet = new Set(chunkToks);
      const qvec = tokenVector(chunkToks);
      const cosine = new Float32Array(index.n);
      const keyword = new Float32Array(index.n);

      for (const [bucket, qv] of qvec) {
        const posting = index.cosPostings.get(bucket);
        if (!posting) continue;
        const { eis, vals } = posting;
        for (let i = 0; i < eis.length; i += 1) cosine[eis[i]] += qv * vals[i];
      }
      for (const tok of chunkTokenSet) {
        const posting = index.tokPostings.get(tok);
        if (!posting || posting.eis.length > MAX_TOKEN_POSTINGS) continue;
        const { eis, vals } = posting;
        for (let i = 0; i < eis.length; i += 1) keyword[eis[i]] += vals[i];
      }

      for (let ei = 0; ei < index.n; ei += 1) {
        const cos = cosine[ei];
        const kw = keyword[ei];
        if (cos === 0 && kw === 0) continue;
        const coverage = kw / index.totalWeight[ei];
        let score = COSINE_WEIGHT * cos + COVERAGE_WEIGHT * coverage;
        if (score < minScore) continue;
        const trapTokens = index.traps[ei];
        if (trapTokens.length > 0) {
          let hit = 0;
          for (const tok of trapTokens) if (chunkTokenSet.has(tok)) hit += 1;
          if (hit > 0) score -= TRAP_FACTOR * (hit / trapTokens.length);
        }
        if (score < minScore) continue;
        const entry = index.entries[ei];
        const previous = byPattern.get(entry.id);
        if (!previous || score > previous.score) {
          byPattern.set(entry.id, { ei, entry, score, cosine: cos, coverage, chunk });
        }
      }
    }

    const ranked = [...byPattern.values()].sort((a, b) => b.score - a.score || a.entry.id.localeCompare(b.entry.id));
    return ranked.slice(0, perFile).map((cand) => {
      const line = locateLine(cand.chunk, index.patternTokens[cand.ei]);
      const sourceLine = cand.chunk.lines.find((item) => item.line === line)?.text ?? '';
      return {
        file,
        line,
        endLine: cand.chunk.endLine,
        score: round4(cand.score),
        cosine: round4(cand.cosine),
        coverage: round4(cand.coverage),
        pattern: {
          id: cand.entry.id,
          bank: cand.entry.bank,
          category: cand.entry.category,
          language: cand.entry.language,
          class: cand.entry.class ?? '',
          rootCause: cand.entry.rootCause,
          trigger: cand.entry.trigger,
          guardMissing: cand.entry.guardMissing,
          fixExample: cand.entry.fixExample ?? '',
        },
        snippet: sourceLine.trim().slice(0, 240),
      };
    });
  }

  return { scanText, languageForFile };
}

/**
 * Scan a repository (or a single file). Returns `{ findings, stats }`.
 */
export function scanRepo(target, options = {}) {
  const opts = { ...DEFAULTS, ...options };
  const startedAt = Date.now();
  const banks = options.banks ?? loadBanks({ dataDir: options.dataDir, packsDir: options.packsDir });
  if (!banks.entries || banks.entries.length === 0) {
    throw new Error('bank data not found in data/. Run: npm run fetch-data');
  }
  const scanner = createScanner(banks, { bank: opts.bank, category: opts.category });
  const onlyLanguages = opts.language ? new Set(LANGUAGE_FAMILY[normalizeLanguage(opts.language) ?? opts.language] ?? [normalizeLanguage(opts.language) ?? opts.language]) : null;
  const findings = [];
  const stats = { files: 0, scannedFiles: 0, skippedFiles: 0, chunks: 0, candidates: 0, durationMs: 0 };

  let files;
  if (fs.existsSync(target) && fs.statSync(target).isFile()) {
    files = [{ path: path.basename(target), content: fs.readFileSync(target, 'utf8') }];
    stats.files = 1;
  } else {
    const excludeDirs = Array.isArray(opts.excludeDirs)
      ? opts.excludeDirs
      : String(opts.excludeDirs ?? '').split(',').map((d) => d.trim()).filter(Boolean);
    const collected = collectFiles(target, {
      maxFiles: opts.maxFiles,
      maxFileBytes: opts.maxFileBytes,
      excludeDirs,
    });
    files = collected.files;
    stats.files = collected.total;
  }

  for (const file of files) {
    const language = scanner.languageForFile(file.path);
    if (!language) {
      stats.skippedFiles += 1;
      continue;
    }
    if (onlyLanguages && !onlyLanguages.has(language)) {
      stats.skippedFiles += 1;
      continue;
    }
    stats.scannedFiles += 1;
    stats.chunks += chunkLines(file.content, { chunkLines: opts.chunkLines, stride: opts.stride }).length;
    const hits = scanner.scanText(file.content, {
      file: file.path,
      language,
      minScore: opts.minScore,
      perFile: opts.perFile,
      chunkLines: opts.chunkLines,
      stride: opts.stride,
      maxChunksPerFile: opts.maxChunksPerFile,
    });
    stats.candidates += hits.length;
    findings.push(...hits);
  }

  findings.sort((a, b) => b.score - a.score || a.file.localeCompare(b.file) || a.line - b.line);
  stats.durationMs = Date.now() - startedAt;
  return { findings: findings.slice(0, opts.top), stats };
}

/** Human-readable scan output. */
export function formatScan(result) {
  const { findings, stats } = result;
  const lines = [];
  lines.push(`scanned ${stats.scannedFiles} files (${stats.skippedFiles} skipped, ${stats.chunks} chunks) in ${stats.durationMs}ms — ${stats.candidates} candidates${stats.candidates > findings.length ? `, showing top ${findings.length}` : ''}`);
  findings.forEach((f, i) => {
    lines.push(`${i + 1}. ${f.score.toFixed(3)}  ${f.file}:${f.line}  [${f.pattern.bank}/${f.pattern.category}] ${f.pattern.id}`);
    lines.push(`   root cause: ${f.pattern.rootCause}`);
    lines.push(`   guard     : ${f.pattern.guardMissing}`);
    if (f.snippet) lines.push(`   line      : ${f.snippet}`);
  });
  if (findings.length === 0) lines.push('No candidates.');
  return `${lines.join('\n')}\n`;
}
