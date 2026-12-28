#!/usr/bin/env node
/**
 * Extract disclosed-report pattern blocks from Claude-BugHunter's
 * docs/disclosed-reports/hunt-*.md into the mvbounty pack JSONL format.
 *
 * Source: https://github.com/elementalsouls/Claude-BugHunter
 * Default source checkout: imports/claude-bughunter (gitignored)
 * Default output: packs/claude-bughunter.jsonl
 *
 * Zero dependencies. Re-runnable and deterministic: every `###` block and every
 * `## Pattern N:` section is extracted in sorted file/line order, ids are
 * deterministic, and output entries are sorted by id.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DEFAULT_SOURCE = path.join(REPO_ROOT, 'imports', 'claude-bughunter');
const DEFAULT_OUT = path.join(REPO_ROOT, 'packs', 'claude-bughunter.jsonl');

const REPO_SLUG = 'elementalsouls/Claude-BugHunter';
const DOCS_SUBDIR = 'docs/disclosed-reports';
const MAX_FIELD_CHARS = 2000;
const MAX_ID_CHARS = 70;

// Existing mvbounty bank category vocabulary (see `mvbounty stats --categories`).
// One explicit mapping per hunt-<class>.md file.
export const CLASS_CATEGORY = {
  aspnet: 'info-leak',
  ato: 'auth',
  'auth-bypass': 'auth',
  'brute-force': 'auth',
  'business-logic': 'data-integrity',
  'cache-poison': 'access-control',
  'captcha-bypass': 'auth',
  cicd: 'supply-chain',
  clickjacking: 'csrf',
  'cloud-misconfig': 'access-control',
  cors: 'cors',
  csrf: 'csrf',
  deserialization: 'deserialization',
  dom: 'xss',
  'file-upload': 'upload',
  'forgot-password': 'auth',
  graphql: 'access-control',
  grpc: 'access-control',
  'host-header': 'header-trust',
  'html-injection': 'xss',
  'http-smuggling': 'header-trust',
  idor: 'access-control',
  'jwt-crypto': 'crypto',
  k8s: 'access-control',
  laravel: 'info-leak',
  ldap: 'injection',
  lfi: 'path-traversal',
  'llm-ai': 'injection',
  'mfa-bypass': 'auth',
  nodejs: 'injection',
  nosqli: 'injection',
  oauth: 'auth',
  'open-redirect': 'redirect',
  'race-condition': 'concurrency',
  rce: 'injection',
  saml: 'auth',
  session: 'session',
  sharepoint: 'access-control',
  'source-leak': 'secrets',
  springboot: 'info-leak',
  sqli: 'injection',
  ssrf: 'ssrf',
  ssti: 'injection',
  subdomain: 'access-control',
  'tls-network': 'tls',
  websocket: 'access-control',
  xss: 'xss',
  xxe: 'xxe',
};

// H2 sections that are auxiliary material, not standalone pattern blocks.
// They are noted in the run summary instead of becoming pack entries.
const AUXILIARY_SECTIONS = [
  'Bypass Table',
  'Bypass Variants',
  'Sensitive File Quick List',
  'Using this file',
  'Count convention',
];

const FALLBACK = {
  guard_missing: 'Confirm the finding with concrete request/response evidence and a second account.',
  fix_example: 'Re-test the exact request from a clean baseline with a second account.',
  trap: 'A 200 response or public data alone is not proof; confirm impact with cross-account evidence.',
};

function parseArgs(argv) {
  const args = { source: DEFAULT_SOURCE, out: DEFAULT_OUT };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--source' || arg === '--out') {
      const value = argv[i + 1];
      if (!value) throw new Error(`${arg} requires a value`);
      args[arg.slice(2)] = path.resolve(value);
      i += 1;
    } else if (arg === '--help' || arg === '-h') {
      args.help = true;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return args;
}

function resolveCommit(sourceDir) {
  try {
    const commit = execFileSync('git', ['-C', sourceDir, 'rev-parse', 'HEAD'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (/^[0-9a-f]{40}$/i.test(commit)) return commit;
  } catch {
    // Fall through to the explicit error below.
  }
  throw new Error(`Could not resolve git commit for ${sourceDir} (expected a git checkout)`);
}

function assertDocsClean(sourceDir, commit) {
  let dirty = '';
  try {
    dirty = execFileSync('git', ['-C', sourceDir, 'status', '--porcelain', '--', DOCS_SUBDIR], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return;
  }
  if (dirty) {
    throw new Error(
      `Source docs have uncommitted changes (${dirty.split(/\r?\n/)[0]}); commit or stash so extracted content matches ${commit}`,
    );
  }
}

// --- text cleaning ---------------------------------------------------------

/**
 * Strip markdown noise, collapse whitespace and cap at a word boundary.
 * Source SSTI payloads contain `{{...}}`; double braces are spaced (`{ {`) so
 * pack entries contain no mustache-style placeholder tokens.
 */
export function cleanText(raw, max = MAX_FIELD_CHARS) {
  let s = String(raw ?? '').replace(/\r\n?/g, '\n');
  s = s.replace(/<!--[\s\S]*?-->/g, ' ');
  s = s.replace(/^\s*[-*_]{3,}\s*$/gm, ' ');
  s = s.replace(/^\s*(?:```|~~~)[^\n]*$/gm, ' ');
  // [text](url) -> text (url)
  s = s.replace(/\[([^\]\n]+)\]\((https?:\/\/[^)\s]+)\)/g, '$1 ($2)');
  // <https://...> autolinks -> https://...
  s = s.replace(/<(https?:\/\/[^>\s]+)>/g, '$1');
  // Emphasis and inline code markers.
  s = s.replace(/\*\*/g, '').replace(/__/g, '').replace(/`/g, '');
  // Leading list / heading markers per line.
  s = s.replace(/^\s*[-*+]\s+/gm, ' ');
  s = s.replace(/^\s*#{1,6}\s+/gm, ' ');
  s = s.replace(/\s+/g, ' ').trim();
  // No mustache placeholders / placeholder words in pack text.
  s = s.replace(/\{\{/g, '{ {').replace(/\}\}/g, '} }');
  s = s.replace(/\bTODO\b/g, 'to-do').replace(/\bTBD\b/g, 'to be determined');
  return clampText(s, max);
}

function clampText(s, max) {
  const text = String(s ?? '').trim();
  if (text.length <= max) return text;
  let cut = text.slice(0, max);
  const space = cut.lastIndexOf(' ');
  if (space > max * 0.6) cut = cut.slice(0, space);
  return cut.trim();
}

function finalizeField(s) {
  return clampText(
    String(s ?? '')
      .replace(/\{\{/g, '{ {')
      .replace(/\}\}/g, '} }')
      .replace(/\bTODO\b/g, 'to-do')
      .replace(/\bTBD\b/g, 'to be determined')
      .replace(/\s+/g, ' ')
      .trim(),
    MAX_FIELD_CHARS,
  );
}

function slugify(value) {
  return String(value ?? '')
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

// --- markdown parsing ------------------------------------------------------

// Track CommonMark-style code fences: a fence closes only with the same
// character and at least the same length as the opener (four backticks can
// contain a three-backtick line).
function createFenceState() {
  let active = null;
  return {
    process(line) {
      const match = String(line).match(/^\s*(`{3,}|~{3,})/);
      if (!active) {
        if (!match) return false;
        active = { char: match[1][0], length: match[1].length };
        return true;
      }
      if (
        match &&
        match[1][0] === active.char &&
        match[1].length >= active.length &&
        String(line).trim() === match[1]
      ) {
        active = null;
      }
      return true;
    },
  };
}

/**
 * Split one hunt-*.md file into blocks:
 * - every `### <title>` section (H3)
 * - every `## Pattern N: <title>` section (H2)
 * Headings inside fenced code blocks are ignored.
 */
export function parseFileBlocks(file, text) {
  const lines = text.split(/\r?\n/);
  const blocks = [];
  const fence = createFenceState();
  let section = '';
  let current = null;

  const finish = () => {
    if (!current) return;
    current.rawBody = current.body.join('\n');
    blocks.push(current);
    current = null;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (fence.process(line)) {
      if (current) current.body.push(line);
      continue;
    }
    const h2 = line.match(/^##\s+(.+?)\s*$/);
    if (h2) {
      finish();
      const heading = h2[1].trim();
      const pattern = heading.match(/^Pattern\s+(\d+):\s*(.+)$/);
      section = heading;
      if (pattern) {
        current = {
          file,
          section,
          kindHint: 'pattern-n',
          heading,
          title: pattern[2].trim(),
          line: i + 1,
          body: [],
        };
      }
      continue;
    }
    const h3 = line.match(/^###\s+(.+?)\s*$/);
    if (h3) {
      finish();
      const heading = h3[1].trim();
      current = {
        file,
        section,
        kindHint: null,
        heading,
        title: heading,
        line: i + 1,
        body: [],
      };
      continue;
    }
    if (current) current.body.push(line);
  }
  finish();
  return blocks;
}

/**
 * Parse top-level bold labels from a block body.
 * H3 blocks use `- **Label:** text`; Pattern N blocks use `**Label:** text`.
 * Indented sub-bullets (e.g. `  - **MSSQL:** ...`) stay part of the parent
 * label's value.
 */
export function parseLabels(rawBody) {
  const lines = String(rawBody ?? '').split(/\r?\n/);
  const labels = new Map();
  const ordered = [];
  const preamble = [];
  const fence = createFenceState();
  let current = null;

  for (const line of lines) {
    if (fence.process(line)) {
      if (current) current.raw += `\n${line}`;
      else preamble.push(line);
      continue;
    }
    if (!/^\s/.test(line)) {
      const match = line.match(/^(?:[-*]\s+)?\*\*([^*\n]+?)\*\*\s*:?\s*(.*)$/);
      if (match) {
        const label = match[1].replace(/\*\*/g, '').replace(/:+$/, '').trim();
        if (label) {
          if (labels.has(label)) {
            current = labels.get(label);
            current.raw += `\n${match[2] ?? ''}`;
          } else {
            current = { label, raw: match[2] ?? '' };
            labels.set(label, current);
            ordered.push(current);
          }
          continue;
        }
      }
    }
    if (current) current.raw += `\n${line}`;
    else preamble.push(line);
  }

  return {
    labels,
    ordered,
    preamble: preamble.join('\n'),
  };
}

function pickExact(labels, names) {
  for (const name of names) {
    const item = labels.get(name);
    if (item && item.raw.trim()) return item.raw;
  }
  return '';
}

function pickByLabel(ordered, patterns) {
  for (const pattern of patterns) {
    for (const item of ordered) {
      if (pattern.test(item.label) && item.raw.trim()) return `${item.label}: ${item.raw}`;
    }
  }
  return '';
}

function firstNonMetaLabel(ordered) {
  for (const item of ordered) {
    if (!item.raw.trim()) continue;
    if (/^(program|endpoint|stack|impact|fix|remediation|root\s*cause|cause|cve?s?|conditions?)$/i.test(item.label)) continue;
    return `${item.label}: ${item.raw}`;
  }
  const first = ordered.find((item) => item.raw.trim());
  return first ? `${first.label}: ${first.raw}` : '';
}

function extractFencedBlocks(raw) {
  const lines = String(raw ?? '').split(/\r?\n/);
  const blocks = [];
  let fence = null;
  let current = [];
  for (const line of lines) {
    if (!fence) {
      const open = line.match(/^\s*(`{3,}|~{3,})[^\n]*$/);
      if (open) {
        fence = { char: open[1][0], length: open[1].length };
        current = [];
      }
      continue;
    }
    const close = line.match(/^\s*(`{3,}|~{3,})\s*$/);
    if (close && close[1][0] === fence.char && close[1].length >= fence.length) {
      blocks.push(current.join('\n'));
      fence = null;
      current = [];
      continue;
    }
    current.push(line);
  }
  if (fence && current.length > 0) blocks.push(current.join('\n'));
  return blocks;
}

function extractExample(rawValues, max = 900) {
  const snippets = [];
  for (const raw of rawValues) {
    if (!raw) continue;
    const fenced = extractFencedBlocks(raw);
    if (fenced.length > 0) {
      for (const block of fenced) {
        const snippet = cleanText(block, 500);
        if (snippet) snippets.push(snippet);
      }
      continue;
    }
    const tickRe = /`([^`\n]{2,240})`/g;
    let match;
    while ((match = tickRe.exec(raw))) {
      const snippet = cleanText(match[1], 240);
      if (snippet) snippets.push(snippet);
    }
  }
  const unique = [...new Set(snippets)];
  if (unique.length === 0) return '';
  return clampText(unique.join(' ; '), max);
}

function extractHackerOneReports(rawBody) {
  const urls = [];
  const seen = new Set();
  const re = /https?:\/\/hackerone\.com\/reports\/\d+/gi;
  let match;
  while ((match = re.exec(String(rawBody ?? '')))) {
    const url = match[0].replace(/\/+$/, '');
    if (!seen.has(url)) {
      seen.add(url);
      urls.push(url);
    }
  }
  return urls;
}

function determineKind(block, labels) {
  if (/^Further disclosed reports/i.test(block.title)) return 'disclosed-report';
  if (block.kindHint === 'pattern-n') return 'pattern-n';
  if (/^Anti-Patterns/i.test(block.section)) return 'anti-pattern';
  if (/^(Cited Public Examples|Disclosed HackerOne Reports|Notable Disclosed)/i.test(block.section)) {
    return 'cited-example';
  }
  if (/^Pattern Library/i.test(block.section)) return 'pattern-library';
  // A handful of blocks sit under a misplaced `## Tool Reference` heading;
  // classify them by their actual labels instead of the heading.
  if (pickExact(labels, ['Looks like', 'Actually is', 'How to disprove'])) return 'anti-pattern';
  if (pickExact(labels, ['When to suspect', 'Test', 'Validation'])) return 'pattern-library';
  if (pickExact(labels, ['Source', 'Pattern shape', 'Key trick'])) return 'cited-example';
  return 'pattern-library';
}

function makeId(cls, title, usedIds) {
  const prefix = `pack-cbh-${cls}-`;
  const maxSlug = Math.max(12, MAX_ID_CHARS - prefix.length);
  let slug = slugify(title);
  if (!slug) slug = 'pattern';
  if (slug.length > maxSlug) slug = slug.slice(0, maxSlug).replace(/-+$/g, '');
  let id = `${prefix}${slug}`;
  let suffix = 2;
  while (usedIds.has(id)) {
    id = `${prefix}${slug}-${suffix}`;
    suffix += 1;
  }
  usedIds.add(id);
  return id;
}

function buildFields(kind, title, parsed) {
  const { labels, ordered, preamble } = parsed;
  const titleClean = cleanText(title);
  const allRaw = ordered.map((item) => `${item.label}: ${item.raw}`).join('\n');
  let rootRaw = '';
  let triggerRaw = '';
  let guardRaw = '';
  let fixRaw = '';
  let trapRaw = '';
  let exampleRaw = [];

  if (kind === 'pattern-library') {
    const when = pickExact(labels, ['When to suspect']);
    const test = pickExact(labels, ['Test']);
    const validation = pickExact(labels, ['Validation']);
    const pay = pickExact(labels, ['Pay-grade rationale']);
    rootRaw = when || test || pay || preamble || title;
    triggerRaw = when || test || title;
    guardRaw = validation || pickExact(labels, ['FP guard', 'How to disprove', 'Key trick']) || test;
    fixRaw = test || pickExact(labels, ['Exploit', 'Detection', 'Validation']) || validation;
    trapRaw = pay || pickExact(labels, ['Why it matters', 'FP guard', 'How to disprove']);
    exampleRaw = [test, pickExact(labels, ['Exploit', 'Detection']), validation];
  } else if (kind === 'cited-example') {
    const shape = pickExact(labels, ['Pattern shape', 'Root Cause']);
    const key = pickExact(labels, ['Key trick']);
    const why = pickExact(labels, ['Why it matters']);
    rootRaw = shape || why || preamble || title;
    triggerRaw = key || pickExact(labels, ['When to suspect', 'Detection', 'Test', 'Exploit', 'Looks like']) || shape;
    guardRaw = pickExact(labels, ['Validation', 'FP guard', 'How to disprove', 'Key trick']) || key;
    fixRaw = pickExact(labels, ['Test', 'Exploit', 'Detection', 'Validation']) || key;
    trapRaw = why || pickExact(labels, ['FP guard', 'How to disprove', 'Pay-grade rationale']);
    exampleRaw = [key, pickExact(labels, ['Test', 'Exploit', 'Detection'])];
  } else if (kind === 'anti-pattern') {
    const looks = pickExact(labels, ['Looks like']);
    const actually = pickExact(labels, ['Actually is']);
    const disprove = pickExact(labels, ['How to disprove']);
    rootRaw = actually || looks || disprove || title;
    triggerRaw = looks || actually || title;
    guardRaw = pickExact(labels, ['Validation', 'FP guard', 'How to disprove', 'Key trick']) || disprove;
    fixRaw = pickExact(labels, ['Test', 'Exploit', 'Detection', 'Validation']) || disprove;
    trapRaw = pickExact(labels, ['Why it matters', 'FP guard', 'How to disprove', 'Pay-grade rationale']) || disprove;
    exampleRaw = [disprove];
  } else if (kind === 'pattern-n') {
    const rootPriority = [
      /^root\s*cause$/i,
      /^cause$/i,
      /^conditions?$/i,
      /misconfig/i,
      /^vulnerable/i,
      /^stack$/i,
      /^cve?s?$/i,
      /^scenario$/i,
      /^setup$/i,
      /^normal\s/i,
      /^rate limit implemented$/i,
      /^server regex$/i,
      /^observation$/i,
    ];
    const triggerPriority = [
      /^detection$/i,
      /^test$/i,
      /^test request$/i,
      /^request$/i,
      /^attack$/i,
      /^attack request$/i,
      /^attack sequence$/i,
      /^bypass$/i,
      /^injection$/i,
      /^payload$/i,
      /^poisoning request$/i,
      /^exploit/i,
      /^commands?\s+via/i,
      /^chain$/i,
      /^full chain$/i,
      /^step\s+\d+/i,
    ];
    const guardPriority = [
      /^fix$/i,
      /^remediation$/i,
      /^root\s*cause$/i,
      /^cause$/i,
      /^missing$/i,
      /^note$/i,
      /^still relevant$/i,
      /^requires$/i,
      /^conditions?$/i,
    ];
    const fixPriority = [
      /^exploit/i,
      /^poc/i,
      /^payload$/i,
      /^attack$/i,
      /^attack sequence$/i,
      /^attack request$/i,
      /^request$/i,
      /^test$/i,
      /^test request$/i,
      /^commands?\s+via/i,
      /^injection$/i,
      /^bypass$/i,
      /^detection$/i,
    ];
    const trapPriority = [
      /^impact$/i,
      /^note$/i,
      /^still relevant$/i,
      /^requires$/i,
      /^effect$/i,
      /^result$/i,
      /^response$/i,
    ];
    rootRaw = pickByLabel(ordered, rootPriority);
    triggerRaw = pickByLabel(ordered, triggerPriority);
    guardRaw = pickByLabel(ordered, guardPriority);
    fixRaw = pickByLabel(ordered, fixPriority);
    trapRaw = pickByLabel(ordered, trapPriority);
    // Pattern-N labels are ad hoc per file; fall back to the whole block or
    // the first substantive label rather than dropping the concrete proof.
    if (!rootRaw) rootRaw = allRaw || preamble || title;
    if (!triggerRaw) triggerRaw = firstNonMetaLabel(ordered) || allRaw || title;
    if (!guardRaw) guardRaw = rootRaw;
    if (!fixRaw) fixRaw = triggerRaw || rootRaw;
    exampleRaw = ordered.map((item) => item.raw);
  }

  let root_cause = finalizeField(`${titleClean}: ${cleanText(rootRaw || allRaw || titleClean)}`);
  let trigger = finalizeField(cleanText(triggerRaw || rootRaw || titleClean));
  let guard_missing = finalizeField(cleanText(guardRaw || rootRaw || FALLBACK.guard_missing));
  let fix_example = finalizeField(cleanText(fixRaw || FALLBACK.fix_example));
  let trap = finalizeField(cleanText(trapRaw || FALLBACK.trap));
  const example = finalizeField(extractExample(exampleRaw));
  return { root_cause, trigger, guard_missing, fix_example, trap, example };
}

function buildDisclosedFields(cls, title, rawBody, reports) {
  const titleClean = cleanText(title);
  const label = cls.replace(/-/g, ' ');
  const count = reports.length;
  const preview = reports.slice(0, 5).join(', ');
  const more = count > 5 ? ', ...' : '';
  const list = count > 0 ? `${preview}${more}` : 'no report URLs in source block';
  const root_cause = finalizeField(
    `${titleClean} for ${label}: ${count} additional disclosed HackerOne report${count === 1 ? '' : 's'} cited (${list}).`,
  );
  const trigger = finalizeField(
    `Review the ${count} cited HackerOne ${label} disclosure${count === 1 ? '' : 's'} for real-world exploitation details and bounty evidence.`,
  );
  return {
    root_cause,
    trigger,
    guard_missing: FALLBACK.guard_missing,
    fix_example: FALLBACK.fix_example,
    trap: FALLBACK.trap,
    example: '',
  };
}

export function extract(sourceDir = DEFAULT_SOURCE) {
  const docsDir = path.join(sourceDir, ...DOCS_SUBDIR.split('/'));
  if (!fs.existsSync(docsDir)) {
    throw new Error(`Disclosed reports directory not found: ${docsDir}`);
  }
  const commit = resolveCommit(sourceDir);
  assertDocsClean(sourceDir, commit);
  const files = fs
    .readdirSync(docsDir)
    .filter((name) => /^hunt-.*\.md$/.test(name))
    .sort();

  const usedIds = new Set();
  const entries = [];
  const counts = {
    files: files.length,
    blocks: 0,
    skipped: 0,
    byKind: {},
    byClass: {},
    excludedSections: {},
    unknownClasses: new Set(),
  };

  for (const file of files) {
    const cls = file.replace(/^hunt-/, '').replace(/\.md$/, '');
    const category = CLASS_CATEGORY[cls] ?? 'security';
    if (!CLASS_CATEGORY[cls]) counts.unknownClasses.add(cls);
    const text = fs.readFileSync(path.join(docsDir, file), 'utf8');
    const blocks = parseFileBlocks(file, text);
    counts.byClass[cls] = (counts.byClass[cls] ?? 0) + blocks.length;

    // Record auxiliary H2 sections that are deliberately not turned into
    // standalone entries (their prose/tables still enrich neighbouring blocks).
    const lines = text.split(/\r?\n/);
    const fence = createFenceState();
    for (const line of lines) {
      if (fence.process(line)) continue;
      const h2 = line.match(/^##\s+(.+?)\s*$/);
      if (h2 && AUXILIARY_SECTIONS.includes(h2[1].trim())) {
        const key = h2[1].trim();
        counts.excludedSections[key] = (counts.excludedSections[key] ?? 0) + 1;
      }
    }

    for (const block of blocks) {
      if (!block.title || !block.rawBody.trim()) {
        counts.skipped += 1;
        continue;
      }
      const parsed = parseLabels(block.rawBody);
      const kind = determineKind(block, parsed.labels);
      const reports = extractHackerOneReports(block.rawBody);
      const fields =
        kind === 'disclosed-report'
          ? buildDisclosedFields(cls, block.title, block.rawBody, reports)
          : buildFields(kind, block.title, parsed);
      const id = makeId(cls, block.title, usedIds);
      const url = `https://github.com/${REPO_SLUG}/blob/${commit}/${DOCS_SUBDIR}/${file}`;
      const heading = cleanText(block.heading);
      const entry = {
        id,
        language: 'Unknown',
        class: cls,
        category,
        root_cause: fields.root_cause,
        trigger: fields.trigger,
        guard_missing: fields.guard_missing,
        fix_example: fields.fix_example,
        example: fields.example,
        trap: fields.trap,
        provenance: {
          source: `Claude-BugHunter ${DOCS_SUBDIR}/${file}#${heading}`,
          url,
          commit,
          kind,
          heading,
          reports,
        },
      };
      // Defensive: required fields must be non-empty strings.
      const required = ['id', 'language', 'class', 'category', 'root_cause', 'trigger', 'guard_missing', 'fix_example', 'trap'];
      const missing = required.filter((key) => typeof entry[key] !== 'string' || entry[key].trim() === '');
      if (missing.length > 0) {
        throw new Error(`${file}:${block.line}: empty field(s) ${missing.join(', ')} for "${block.heading}"`);
      }
      entries.push(entry);
      counts.blocks += 1;
      counts.byKind[kind] = (counts.byKind[kind] ?? 0) + 1;
    }
  }

  entries.sort((a, b) => a.id.localeCompare(b.id));
  counts.unknownClasses = [...counts.unknownClasses].sort();
  return { entries, commit, counts };
}

function printSummary(commit, counts, outPath) {
  console.log(`Claude-BugHunter commit: ${commit}`);
  console.log(`Files parsed: ${counts.files}`);
  console.log(`Entries: ${counts.blocks}`);
  console.log('By kind:');
  for (const kind of ['pattern-library', 'cited-example', 'pattern-n', 'anti-pattern', 'disclosed-report']) {
    console.log(`  ${kind}: ${counts.byKind[kind] ?? 0}`);
  }
  console.log('By class:');
  for (const cls of Object.keys(counts.byClass).sort()) {
    console.log(`  ${cls}: ${counts.byClass[cls]}`);
  }
  console.log(`Skipped blocks: ${counts.skipped}`);
  console.log('Excluded auxiliary sections:');
  for (const [name, n] of Object.entries(counts.excludedSections).sort()) {
    console.log(`  ${name}: ${n}`);
  }
  if (counts.unknownClasses.length > 0) {
    console.log(`Unknown classes (fallback category security): ${counts.unknownClasses.join(', ')}`);
  }
  if (outPath) console.log(`Wrote ${outPath}`);
}

export function main(argv = process.argv.slice(2)) {
  const args = parseArgs(argv);
  if (args.help) {
    console.log('Usage: node scripts/extract-claude-bughunter.mjs [--source <dir>] [--out <file>]');
    return;
  }
  const { entries, commit, counts } = extract(args.source);
  fs.mkdirSync(path.dirname(args.out), { recursive: true });
  const text = entries.map((entry) => JSON.stringify(entry)).join('\n');
  fs.writeFileSync(args.out, text ? `${text}\n` : '');
  printSummary(commit, counts, args.out);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
