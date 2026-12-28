#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { REPO_ROOT, getEntry, listCategories, loadBanks, searchBanks } from './banks.js';
import { MergeVetClient } from './client.js';
import { collectFiles } from './bundle.js';
import { addProgram, getProgram, listPrograms, slugify } from './programs.js';
import { addSubmission, exportSubmissions, listSubmissions, summarizeByProgram, summarizeLedger, updateSubmission } from './ledger.js';
import { DEFAULT_TEMPLATE, renderPlatformReport, renderReportFromDraft, skeletonDraft, validateDraft } from './report.js';
import { scoreVector } from './cvss.js';
import { importRepo } from './repo-import.js';
import { loadProgramArg } from './runtime.js';
import { formatEvidence, loadRequests, redactEvidenceHeaders, replayRequest, saveEvidence } from './http-replay.js';
import { matchScope } from './scope.js';
import { crawlSite, enumerateSubdomains, extractEndpointsFromJs, parseOpenApi } from './recon.js';
import { checkOnline, checkOnlineKeenable, findDuplicates, loadCorpus } from './dedupe.js';
import { runIdorCheck } from './idor.js';
import { runRace } from './race.js';
import { monitorReport, updateMonitor } from './monitor.js';
import { PLATFORMS, parseCredentialText, submitReport } from './submit.js';
import { formatPresubmitGate, runPresubmitGate } from './presubmit.js';
import { isChromeAvailable, visitPage } from './browser.js';
import { createProviders, providerStatus } from './providers/index.js';
import { isInstalled as semgrepInstalled, scanWithSemgrep } from './providers/semgrep.js';
import { isInstalled as nucleiInstalled, scanWithNuclei } from './providers/nuclei.js';
import { createLlmClient, isLlmConfigured, resolveLlmConfig } from './llm.js';
import { formatScan, scanRepo } from './scan.js';
import { draftFromFinding, findingsFromAudit, ledgerInputFromDraft, mergeTriage, selectFinding, triageFinding } from './triage.js';
import { runPoc, runPocFile } from './poc.js';
import { crawlAuto } from './crawl-auto.js';

const ENV_FILE = path.join(REPO_ROOT, '.env');
try {
  if (typeof process.loadEnvFile === 'function' && fs.existsSync(ENV_FILE)) process.loadEnvFile(ENV_FILE);
} catch {
  // A malformed .env must not break the CLI; real env vars still work.
}

// Remote data (audit findings, crawled pages, API responses) is printed to a
// terminal: strip C0 control characters except newline/tab so untrusted text
// cannot inject ANSI escapes or overwrite lines.
const CONTROL_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;
function safeText(value) {
  return String(value ?? '').replace(CONTROL_CHARS, '?');
}
function sanitizeConsoleArg(arg) {
  if (typeof arg === 'string') return safeText(arg);
  if (Array.isArray(arg)) return arg.map(sanitizeConsoleArg);
  if (arg && typeof arg === 'object' && Object.getPrototypeOf(arg) === Object.prototype) {
    return Object.fromEntries(Object.entries(arg).map(([key, value]) => [key, sanitizeConsoleArg(value)]));
  }
  return arg;
}
const rawConsoleLog = console.log.bind(console);
const rawConsoleError = console.error.bind(console);
console.log = (...args) => rawConsoleLog(...args.map(sanitizeConsoleArg));
console.error = (...args) => rawConsoleError(...args.map(sanitizeConsoleArg));

const OPTIONS = {
  bank: { type: 'string' },
  lang: { type: 'string' },
  language: { type: 'string' },
  category: { type: 'string' },
  top: { type: 'string' },
  'min-score': { type: 'string' },
  'per-file': { type: 'string' },
  categories: { type: 'boolean', default: false },
  json: { type: 'boolean', default: false },
  // programs
  name: { type: 'string' },
  platform: { type: 'string' },
  url: { type: 'string' },
  'scope-in': { type: 'string' },
  'scope-out': { type: 'string' },
  rules: { type: 'string' },
  notes: { type: 'string' },
  force: { type: 'boolean', default: false },
  // reports
  out: { type: 'string' },
  template: { type: 'string' },
  program: { type: 'string' },
  // recon / import / replay
  depth: { type: 'string' },
  'max-pages': { type: 'string' },
  provider: { type: 'string' },
  ref: { type: 'string' },
  dest: { type: 'string' },
  token: { type: 'string' },
  'keep-clone': { type: 'boolean', default: false },
  'max-body': { type: 'string' },
  // dedupe / monitor
  corpus: { type: 'string' },
  online: { type: 'boolean', default: false },
  threshold: { type: 'string' },
  input: { type: 'string' },
  // triage / poc / submit credentials
  finding: { type: 'string' },
  job: { type: 'string' },
  ai: { type: 'boolean', default: false },
  ledger: { type: 'boolean', default: false },
  researcher: { type: 'string' },
  slug: { type: 'string' },
  'from-report': { type: 'string' },
  domain: { type: 'string' },
  'allow-internet': { type: 'boolean', default: false },
  'credentials-file': { type: 'string' },
  // ledger
  title: { type: 'string' },
  asset: { type: 'string' },
  severity: { type: 'string' },
  status: { type: 'string' },
  bounty: { type: 'string' },
  report: { type: 'string' },
  format: { type: 'string' },
  'by-program': { type: 'boolean', default: false },
  // submit / browser
  'team-handle': { type: 'string' },
  'structured-scope-id': { type: 'string' },
  username: { type: 'string' },
  'webhook-url': { type: 'string' },
  'dry-run': { type: 'boolean', default: false },
  'skip-gate': { type: 'boolean', default: false },
  'skip-checks': { type: 'string' },
  env: { type: 'string', multiple: true },
  'env-file': { type: 'string', multiple: true },
  screenshot: { type: 'string' },
  system: { type: 'string' },
  'max-tokens': { type: 'string' },
  temperature: { type: 'string' },
  description: { type: 'string' },
  'review-id': { type: 'string' },
  contact: { type: 'string' },
  get: { type: 'string' },
  // api / pr / audit
  'no-wait': { type: 'boolean', default: false },
  timeout: { type: 'string' },
  interval: { type: 'string' },
  repo: { type: 'string' },
  ecosystem: { type: 'string' },
  'max-files': { type: 'string' },
  exclude: { type: 'string' },
  config: { type: 'string' },
  templates: { type: 'string' },
  tags: { type: 'string' },
  'exclude-tags': { type: 'string' },
  header: { type: 'string' },
  rate: { type: 'string' },
  concurrency: { type: 'string' },
  retries: { type: 'string' },
  'timeout-sec': { type: 'string' },
  'max-findings': { type: 'string' },
  'max-target-bytes': { type: 'string' },
  bin: { type: 'string' },
  baseUrl: { type: 'string' },
  'base-url': { type: 'string' },
  'api-key': { type: 'string' },
  help: { type: 'boolean', short: 'h', default: false },
};

const HELP = `mvbounty — MergeVet bug bounty workbench

Banks
  mvbounty search <query...> [--bank bug|security|pack] [--lang go] [--category xss]
                             [--top 10] [--min-score 0.3] [--json]
  mvbounty show <pattern-id> [--json]
  mvbounty stats [--categories] [--json]
  mvbounty scan <dir|file> [--lang go] [--category xss] [--bank bug|security|pack]
                           [--top 25] [--per-file 3] [--min-score 0.25]
                           [--max-files 300] [--exclude data,runbooks] [--out scan.json] [--json]
  mvbounty cvss <CVSS:3.1/AV:N/...> [--json]

Programs (programs/<slug>.json)
  mvbounty program add <slug> [--name ..] [--platform ..] [--url ..]
                             [--scope-in a.com,b.com] [--scope-out ..] [--force]
  mvbounty program list [--json]
  mvbounty program show <slug>

Reports (templates/report*.md)
  mvbounty report init <slug> [--program <slug>] [--out reports/<slug>.json]
  mvbounty report render <draft.json> [--platform markdown|hackerone|bugcrowd]
                             [--out reports/<slug>.md] [--template file]

Ledger (ledger.json)
  mvbounty ledger add --program <slug> --title ".." [--asset ..] [--severity High]
                      [--status submitted] [--bounty 0] [--report path] [--notes ..]
  mvbounty ledger add --from-report <draft.json> [--status draft] [--report path]
  mvbounty ledger list [--status ..] [--program ..] [--json]
  mvbounty ledger set <id> [--status paid] [--bounty 500] [--notes ..]
  mvbounty ledger summary [--by-program] [--json]
  mvbounty ledger export [--format csv|markdown] [--out file] [--status ..] [--program ..]

Triage (MergeVet finding -> report draft -> ledger)
  mvbounty triage <audit.json|findings.json|audit-job-id> [--job <audit-job-id>] [--finding <id|index>]
                  [--program slug] [--asset ..] [--researcher ..] [--slug ..]
                  [--out reports/<slug>.json] [--ai] [--ledger] [--json]
  mvbounty report from-audit <audit-job-id|audit.json> [--finding ..] [--program ..]
                             [--out reports/<slug>.json] [--ai] [--ledger]
  mvbounty ai triage <audit.json|findings.json> [--finding ..] [--program ..] [--out ..] [--ledger]

Import & live validation
  mvbounty import <github-url|dir> [--ref main] [--dest dir] [--out bundle.json] [--json]
  mvbounty scope <program> <url> [--json]
  mvbounty replay <file.har|curl.sh|request.json> [--program <slug>] [--out evidence.md] [--json]
  mvbounty recon subs <domain> [--json]
  mvbounty recon crawl <url> [--program <slug>] [--depth 2] [--max-pages 50]
                          [--provider static|firecrawl|auto] [--out file] [--json]
  mvbounty recon js <file|url> [--json]
  mvbounty recon openapi <file> [--json]
  mvbounty recon search <query> [--provider keenable|firecrawl] [--top 10] [--json]
  mvbounty dedupe <draft.json|query...> [--corpus dir] [--top 5] [--threshold 0.3]
                      [--online] [--provider auto|hackerone|keenable] [--json]
  mvbounty idor <config.json> [--json]
  mvbounty race <config.json> [--json]
  mvbounty poc <script-file|code> [--lang python] [--program <slug>] [--domain a.com,b.com]
                    [--allow-internet] [--timeout 30000] [--env KEY=VALUE ..] [--env-file path ..]
                    [--out result.json] [--json]
  mvbounty monitor <snapshot.json> <assets.json> [--json]
  mvbounty monitor watch <query...> [--name ..] [--top 10] [--json]   (Keenable live monitor)
  mvbounty monitor list [--status active] [--top 50] [--json]
  mvbounty monitor check <monitor-id> [--top 10] [--json]
  mvbounty monitor trigger <monitor-id> [--json]
  mvbounty preflight <report.md|draft.json> --platform hackerone|bugcrowd|webhook
                     [--program slug] [--team-handle ..] [--credentials-file path]
                     [--structured-scope-id ..] [--online] [--provider auto|hackerone|keenable]
                     [--corpus dir] [--top 5] [--threshold 0.3] [--skip-checks name,...] [--json]
  mvbounty submit <report.md|draft.json> --platform hackerone|bugcrowd|webhook
                  [--program slug] [--team-handle ..] [--username ..] [--token ..]
                  [--credentials-file path] [--webhook-url ..] [--dry-run] [--force] [--skip-gate] [--json]
                  (runs pre-submit gate: cleanliness, scope, dedupe, H1 eligibility)
  mvbounty browser <url> [--screenshot shot.png] [--json]
  mvbounty providers [--json]
  mvbounty semgrep <dir> [--config p/security-audit,path] [--severity high] [--exclude pat]
                         [--max-findings 100] [--max-target-bytes 1000000] [--timeout 120000]
                         [--bin path] [--out file] [--json]
  mvbounty nuclei <url...|targets.txt> [--program slug] [--templates path,...] [--severity high,critical]
                  [--tags ..] [--exclude-tags ..] [--rate 5] [--concurrency 25] [--timeout-sec 10]
                  [--timeout 180000] [--retries 0] [--header "X-Bug-Bounty: sierabl"] [--max-findings 100]
                  [--bin path] [--out file] [--json]
  mvbounty ai <prompt...> [--system ".."] [--max-tokens 2048] [--temperature 0.2] [--json]

MergeVet API (MERGEVET_BASE_URL, MERGEVET_API_KEY)
  mvbounty api health|banks [--json]
  mvbounty pr <github-pr-url | diff-file> [--no-wait] [--timeout ms] [--json]
  mvbounty audit <dir|github-url> [--repo name] [--ecosystem auto] [--ref ..] [--exclude data,runbooks] [--json]
  mvbounty prove <audit-job-id> <finding-id> [--json]
  mvbounty bug-report --title ".." --description ".." [--category missed-bug|false-positive|product-bug|other]
                       [--repo owner/repo] [--url ..] [--review-id ..] [--contact ..] [--json]
  mvbounty bug-report --get <bug-report-id>
  mvbounty missed --title ".." --description ".." [--repo owner/repo] [--url ..] [--json]

Data lives in data/ (gitignored); refresh with: npm run fetch-data
.env is loaded automatically when present.
`;

function fail(message) {
  const err = new Error(message);
  err.userFacing = true;
  throw err;
}

function parseNumber(value, fallback, name) {
  if (value === undefined) return fallback;
  const n = Number(value);
  if (!Number.isFinite(n)) fail(`${name} must be a number, got: ${value}`);
  return n;
}

function isTerminal(status) {
  return !['queued', 'running', 'pending', 'preparing'].includes(String(status ?? '').toLowerCase());
}

function readJsonFile(file) {
  if (!file) fail('file path is required');
  if (!fs.existsSync(file)) fail(`file not found: ${file}`);
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    fail(`invalid JSON in ${file}: ${err.message}`);
  }
}

function printSearchResults(results) {
  if (results.length === 0) {
    console.log('No matches.');
    return;
  }
  results.forEach((hit, index) => {
    const e = hit.entry;
    const lang = e.language && e.language !== 'Unknown' ? ` · ${e.language}` : '';
    console.log(`${index + 1}. ${e.id}  [${e.bank}/${e.category}${lang}]  score=${hit.score.toFixed(3)}`);
    console.log(`   root cause : ${e.rootCause}`);
    console.log(`   trigger    : ${e.trigger}`);
    console.log(`   guard      : ${e.guardMissing}`);
    if (e.fixExample) console.log(`   fix        : ${e.fixExample}`);
    if (e.trap) console.log(`   trap       : ${e.trap}`);
    console.log('');
  });
}

function cmdScan(positionals, values) {
  const target = positionals[1];
  if (!target) fail('usage: mvbounty scan <dir|file> [--lang go] [--category xss] [--bank bug|security|pack] [--top 25] [--min-score 0.25]');
  if (!fs.existsSync(target)) fail(`path not found: ${target}`);
  const excludeDirs = String(values.exclude ?? '').split(',').map((d) => d.trim()).filter(Boolean);
  const result = scanRepo(target, {
    bank: values.bank ?? 'all',
    category: values.category,
    language: values.lang ?? values.language,
    top: parseNumber(values.top, 25, '--top'),
    perFile: parseNumber(values['per-file'], 3, '--per-file'),
    minScore: parseNumber(values['min-score'], 0.25, '--min-score'),
    maxFiles: parseNumber(values['max-files'], 300, '--max-files'),
    excludeDirs,
  });
  if (values.out) {
    fs.mkdirSync(path.dirname(path.resolve(values.out)), { recursive: true });
    fs.writeFileSync(values.out, JSON.stringify(result, null, 2));
  }
  if (values.json) console.log(JSON.stringify(result, null, 2));
  else process.stdout.write(safeText(formatScan(result)));
  if (values.out && !values.json) console.log(`written: ${values.out}`);
}

function printEntry(entry) {
  console.log(`id        : ${entry.id}`);
  console.log(`bank      : ${entry.bank} (${entry.source})`);
  console.log(`category  : ${entry.category}`);
  console.log(`language  : ${entry.language}`);
  if (entry.class) console.log(`class     : ${entry.class}`);
  console.log(`root cause: ${entry.rootCause}`);
  console.log(`trigger   : ${entry.trigger}`);
  console.log(`guard     : ${entry.guardMissing}`);
  console.log(`fix       : ${entry.fixExample}`);
  if (entry.example) console.log(`example   : ${entry.example}`);
  console.log(`trap      : ${entry.trap}`);
  if (entry.provenance) console.log(`provenance: ${JSON.stringify(entry.provenance)}`);
}

function cmdSearch(positionals, values) {
  const query = positionals.slice(1).join(' ').trim();
  if (!query) fail('usage: mvbounty search <query...> [--bank .] [--lang .] [--category .] [--top 10]');
  const banks = loadBanks();
  if (banks.entries.length === 0) fail('bank data not found in data/. Run: npm run fetch-data');
  const results = searchBanks(banks, query, {
    bank: values.bank ?? 'all',
    language: values.lang ?? values.language,
    category: values.category,
    top: parseNumber(values.top, 10, '--top'),
    minScore: parseNumber(values['min-score'], 0.3, '--min-score'),
  });
  if (values.json) {
    console.log(JSON.stringify(results.map((r) => ({ score: r.score, cosine: r.cosine, coverage: r.coverage, ...r.entry })), null, 2));
  } else {
    printSearchResults(results);
  }
}

function cmdShow(positionals, values) {
  const id = positionals[1];
  if (!id) fail('usage: mvbounty show <pattern-id>');
  const banks = loadBanks();
  const entry = getEntry(banks, id);
  if (!entry) fail(`pattern not found: ${id}`);
  if (values.json) console.log(JSON.stringify(entry, null, 2));
  else printEntry(entry);
}

function cmdStats(values) {
  const banks = loadBanks();
  if (banks.entries.length === 0) fail('bank data not found in data/. Run: npm run fetch-data');
  const categories = listCategories(banks);
  if (values.json) {
    console.log(JSON.stringify({ ...banks.stats, categories }, null, 2));
    return;
  }
  console.log(`total patterns: ${banks.stats.total}`);
  console.log(`  bug bank     : ${banks.stats.banks.bug ?? 0}`);
  console.log(`  security bank: ${banks.stats.banks.security ?? 0}`);
  console.log(`  packs        : ${banks.stats.banks.pack ?? 0}`);
  console.log('by language:');
  for (const [language, count] of Object.entries(banks.stats.byLanguage).sort((a, b) => b[1] - a[1])) {
    console.log(`  ${language.padEnd(12)} ${count}`);
  }
  console.log('top categories:');
  const shown = values.categories ? categories : categories.slice(0, 12);
  for (const { category, count } of shown) {
    console.log(`  ${category.padEnd(20)} ${count}`);
  }
  if (!values.categories && categories.length > shown.length) {
    console.log(`  ... ${categories.length - shown.length} more (use --categories)`);
  }
}

function cmdCvss(positionals, values) {
  const vector = positionals.slice(1).join(' ').trim();
  if (!vector) fail('usage: mvbounty cvss <CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H>');
  const result = scoreVector(vector);
  if (values.json) console.log(JSON.stringify(result, null, 2));
  else console.log(`${result.baseScore} ${result.severity}  (${result.vector})`);
}

function cmdProgram(positionals, values) {
  const sub = positionals[1];
  if (sub === 'add') {
    const slug = positionals[2];
    if (!slug) fail('usage: mvbounty program add <slug> [--name ..] [--platform ..] [--url ..] [--scope-in ..] [--scope-out ..]');
    const program = addProgram(slug, {
      name: values.name,
      platform: values.platform,
      url: values.url,
      scope_in: values['scope-in'],
      scope_out: values['scope-out'],
      rules: values.rules,
      notes: values.notes,
    }, { force: values.force });
    console.log(`saved program: ${program.slug} (${program.scope.in.length} in-scope, ${program.scope.out.length} out-of-scope)`);
  } else if (sub === 'list') {
    const programs = listPrograms();
    if (values.json) {
      console.log(JSON.stringify(programs, null, 2));
      return;
    }
    if (programs.length === 0) {
      console.log('No programs yet. Add one: mvbounty program add <slug> --name ".." --url ..');
      return;
    }
    for (const p of programs) {
      console.log(`${p.slug.padEnd(24)} ${(p.platform || '-').padEnd(12)} in=${p.scope.in.length} out=${p.scope.out.length}  ${p.name}`);
    }
  } else if (sub === 'show') {
    const slug = positionals[2];
    if (!slug) fail('usage: mvbounty program show <slug>');
    const program = getProgram(slug);
    if (!program) fail(`program not found: ${slug}`);
    console.log(JSON.stringify(program, null, 2));
  } else {
    fail('usage: mvbounty program add|list|show ...');
  }
}

function cmdReport(positionals, values) {
  const sub = positionals[1];
  if (sub === 'from-audit') {
    const target = positionals[2] ?? values.job;
    if (!target) fail('usage: mvbounty report from-audit <audit-job-id|audit.json> [--finding <id|index>] [--program slug] [--out reports/<slug>.json] [--ai] [--ledger]');
    return runTriage(target, values);
  }
  if (sub === 'init') {
    const rawSlug = positionals[2];
    if (!rawSlug) fail('usage: mvbounty report init <slug> [--program <slug>] [--out reports/<slug>.json]');
    const slug = slugify(rawSlug) || 'report-slug';
    const out = values.out ?? path.join(REPO_ROOT, 'reports', `${slug}.json`);
    if (fs.existsSync(out) && !values.force) fail(`draft already exists: ${out} (use --force to overwrite)`);
    const draft = skeletonDraft({ slug, program: values.program ?? '' });
    fs.mkdirSync(path.dirname(out), { recursive: true });
    fs.writeFileSync(out, `${JSON.stringify(draft, null, 2)}\n`);
    console.log(`created: ${out}`);
  } else if (sub === 'render') {
    const draftFile = positionals[2];
    if (!draftFile) fail('usage: mvbounty report render <draft.json> [--platform markdown|hackerone|bugcrowd] [--out report.md] [--template file]');
    const draft = readJsonFile(draftFile);
    const warnings = validateDraft(draft);
    for (const warning of warnings) console.error(`warning: ${warning}`);
    const platform = values.platform ?? 'markdown';
    const markdown = values.template
      ? renderReportFromDraft(draft, { templatePath: values.template })
      : renderPlatformReport(draft, platform);
    if (values.out) {
      fs.mkdirSync(path.dirname(path.resolve(values.out)), { recursive: true });
      fs.writeFileSync(values.out, markdown);
      console.log(`rendered: ${values.out}`);
    } else {
      process.stdout.write(safeText(markdown));
    }
  } else {
    fail('usage: mvbounty report init|render ...');
  }
}

function cmdLedger(positionals, values) {
  const sub = positionals[1];
  if (sub === 'add') {
    let input;
    if (values['from-report']) {
      const draft = readJsonFile(values['from-report']);
      input = ledgerInputFromDraft(draft, { report: values.report ?? values['from-report'], notes: values.notes });
    } else {
      input = {};
    }
    for (const key of ['program', 'title', 'asset', 'severity', 'status', 'bounty', 'report', 'notes']) {
      if (values[key] !== undefined) input[key] = values[key];
    }
    const entry = addSubmission(input);
    console.log(`added ${entry.id} (${entry.program} · ${entry.status})`);
  } else if (sub === 'list') {
    const rows = listSubmissions({ status: values.status, program: values.program });
    if (values.json) {
      console.log(JSON.stringify(rows, null, 2));
      return;
    }
    if (rows.length === 0) {
      console.log('No submissions.');
      return;
    }
    for (const s of rows) {
      console.log(`${s.id}  ${(s.status || '').padEnd(10)} ${(s.severity || '-').padEnd(8)} $${String(s.bounty_usd ?? 0).padEnd(6)} ${s.program.padEnd(16)} ${s.title}`);
    }
  } else if (sub === 'set') {
    const id = positionals[2];
    if (!id) fail('usage: mvbounty ledger set <id> [--status ..] [--bounty ..] [--notes ..]');
    const patch = {};
    for (const key of ['status', 'bounty', 'notes', 'report', 'severity', 'asset']) {
      if (values[key] !== undefined) patch[key] = values[key];
    }
    const entry = updateSubmission(id, patch);
    console.log(`updated ${entry.id} (${entry.status}, $${entry.bounty_usd})`);
  } else if (sub === 'summary') {
    const summary = values['by-program'] ? summarizeByProgram() : summarizeLedger();
    console.log(JSON.stringify(summary, null, 2));
  } else if (sub === 'export') {
    const text = exportSubmissions({ format: values.format ?? 'csv', status: values.status, program: values.program });
    if (values.out) {
      fs.mkdirSync(path.dirname(path.resolve(values.out)), { recursive: true });
      fs.writeFileSync(values.out, text);
      console.log(`exported: ${values.out}`);
    } else {
      const outputText = safeText(text);
      process.stdout.write(outputText.endsWith('\n') ? outputText : `${outputText}\n`);
    }
  } else {
    fail('usage: mvbounty ledger add|list|set|summary|export ...');
  }
}

async function cmdImport(positionals, values) {
  const target = positionals[1];
  if (!target) fail('usage: mvbounty import <github-url|dir> [--ref main] [--dest dir] [--out bundle.json]');
  const result = await importRepo(target, {
    ref: values.ref,
    dest: values.dest,
    token: values.token ?? process.env.GITHUB_TOKEN,
    keepClone: values['keep-clone'],
    maxFiles: parseNumber(values['max-files'], 500, '--max-files'),
  });
  if (values.out) {
    fs.mkdirSync(path.dirname(path.resolve(values.out)), { recursive: true });
    fs.writeFileSync(values.out, JSON.stringify({ repository: result.repository, ref: result.refUsed, commitSha: result.commitSha, files: result.files }, null, 2));
  }
  if (values.json) {
    console.log(JSON.stringify({ repository: result.repository, ref: result.refUsed, commitSha: result.commitSha, dir: result.dir, total: result.total, truncated: result.truncated, skipped: result.skipped }, null, 2));
  } else {
    console.log(`repository: ${result.repository}${result.refUsed ? `@${result.refUsed}` : ''}${result.commitSha ? ` (${result.commitSha.slice(0, 12)})` : ''}`);
    console.log(`files: ${result.total}${result.truncated ? ' (truncated at max files)' : ''}, skipped: ${result.skipped}`);
    if (values.out) console.log(`bundle: ${values.out}`);
  }
}

function cmdScope(positionals, values) {
  const programArg = positionals[1];
  const url = positionals[2];
  if (!programArg || !url) fail('usage: mvbounty scope <program-slug|program.json> <url>');
  const program = loadProgramArg(programArg);
  const match = matchScope(program, url);
  if (values.json) console.log(JSON.stringify(match, null, 2));
  else {
    console.log(`${match.inScope ? 'IN SCOPE' : 'OUT OF SCOPE'}  host=${match.host}  reason=${match.reason}`);
    if (match.matchedIn) console.log(`matched in : ${match.matchedIn}`);
    if (match.matchedOut) console.log(`matched out: ${match.matchedOut}`);
  }
  if (!match.inScope) process.exitCode = 1;
}

function formatReplayError(result) {
  const req = result.request ?? {};
  const lines = ['# HTTP Evidence', '', '## Request', '', '```http'];
  lines.push(`${req.method ?? 'GET'} ${req.url ?? ''} HTTP/1.1`);
  for (const [key, value] of Object.entries(redactEvidenceHeaders(req.headers ?? {}))) {
    lines.push(`${key}: ${value}`);
  }
  lines.push('');
  lines.push(req.body === undefined || req.body === null ? '' : String(req.body));
  lines.push('```', '', '## Error', '', String(result.error ?? 'request failed'));
  return `${lines.join('\n')}\n`;
}

async function cmdReplay(positionals, values) {
  const file = positionals[1];
  if (!file) fail('usage: mvbounty replay <file.har|curl.sh|request.json> [--program <slug>] [--out evidence.md]');
  const program = values.program ? loadProgramArg(values.program) : null;
  const requests = loadRequests(file);
  if (requests.length === 0) fail(`no requests found in ${file}`);
  const timeoutMs = parseNumber(values.timeout, 15000, '--timeout');
  const maxBodyBytes = parseNumber(values['max-body'], 100000, '--max-body');
  const results = [];
  let failed = 0;
  for (const request of requests) {
    try {
      const result = await replayRequest(request, { program, timeoutMs, maxBodyBytes });
      results.push(result);
      if (!values.json) console.log(`${result.request.method} ${result.finalUrl} -> ${result.response.status} (${result.response.bodyBytes} bytes, ${result.durationMs}ms)`);
    } catch (err) {
      failed += 1;
      const message = err?.message ?? String(err);
      // Keep completed results: record the failure and continue with remaining requests.
      results.push({ error: message, request });
      if (!values.json) console.log(`${request.method ?? 'GET'} ${request.url ?? ''} -> ERROR ${message}`);
    }
  }
  if (values.out) {
    const markdown = results.map((r) => (r.error ? formatReplayError(r) : formatEvidence(r))).join('\n---\n\n');
    fs.mkdirSync(path.dirname(path.resolve(values.out)), { recursive: true });
    fs.writeFileSync(values.out, markdown);
    if (!values.json) console.log(`evidence: ${values.out}`);
  }
  if (values.json) console.log(JSON.stringify(results, null, 2));
  if (failed > 0) process.exitCode = 1;
}

// Restrict a Firecrawl crawl result to the program's in-scope hosts and derive
// endpoints from the surviving page/link URLs.
function scopeFirecrawlCrawl(result, program) {
  const inScope = (url) => {
    try {
      return matchScope(program, url).inScope;
    } catch {
      return false;
    }
  };
  const recordEndpoint = (url, endpoints) => {
    try {
      const u = new URL(url);
      endpoints.add(`${u.pathname}${u.search}`);
    } catch {
      // Ignore malformed URLs.
    }
  };
  const links = new Set();
  const endpoints = new Set();
  const pages = [];
  for (const page of result?.pages ?? []) {
    const pageUrl = page?.url;
    if (pageUrl) {
      if (!inScope(pageUrl)) continue;
      recordEndpoint(pageUrl, endpoints);
    }
    const pageLinks = (Array.isArray(page?.links) ? page.links : []).filter((link) => inScope(link));
    for (const link of pageLinks) {
      links.add(link);
      recordEndpoint(link, endpoints);
    }
    pages.push({ ...page, links: pageLinks });
  }
  return {
    ...result,
    pages,
    links: [...links].sort((a, b) => a.localeCompare(b)),
    endpoints: [...endpoints].sort((a, b) => a.localeCompare(b)),
  };
}

function loadProviders(values) {
  return createProviders({ env: process.env });
}

async function cmdRecon(positionals, values) {
  const sub = positionals[1];
  const target = positionals[2];
  if (sub === 'subs') {
    if (!target) fail('usage: mvbounty recon subs <domain> [--json]');
    const result = await enumerateSubdomains(target);
    if (values.json) console.log(JSON.stringify(result, null, 2));
    else console.log(result.subdomains.join('\n') || '(no subdomains found)');
    return;
  }
  if (sub === 'crawl') {
    if (!target) fail('usage: mvbounty recon crawl <url> [--program <slug>] [--depth 2] [--max-pages 50] [--provider static|firecrawl]');
    const maxPages = parseNumber(values['max-pages'], 50, '--max-pages');
    const maxDepth = parseNumber(values.depth, 2, '--depth');
    const provider = values.provider ?? 'static';
    const program = values.program ? loadProgramArg(values.program) : undefined;
    let result;
    if (provider === 'firecrawl') {
      const providers = loadProviders(values);
      if (!providers.firecrawl) fail('Firecrawl is not configured (FIRECRAWL_API_KEY)');
      if (program) {
        const startMatch = matchScope(program, target);
        if (!startMatch.inScope) fail(`start URL is out of scope: ${startMatch.host} (${startMatch.reason})`);
      }
      result = await providers.firecrawl.crawl(target, { limit: maxPages, maxDepth });
      if (program) result = scopeFirecrawlCrawl(result, program);
    } else if (provider === 'auto') {
      const providers = loadProviders(values);
      result = await crawlAuto(target, {
        crawlStatic: (url, options) => crawlSite(url, options),
        firecrawl: providers.firecrawl,
        program,
        maxPages,
        maxDepth,
      });
    } else {
      result = await crawlSite(target, { maxPages, maxDepth, program });
    }
    if (values.out) {
      fs.mkdirSync(path.dirname(path.resolve(values.out)), { recursive: true });
      fs.writeFileSync(values.out, JSON.stringify(result, null, 2));
    }
    if (values.json) console.log(JSON.stringify(result, null, 2));
    else if (provider === 'firecrawl' || result.provider === 'firecrawl') {
      console.log(`provider: ${result.provider ?? provider}${result.fallback ? ' (fallback from static)' : ''}`);
      console.log(`pages: ${result.pages?.length ?? 0}`);
      for (const page of result.pages ?? []) console.log(`  ${page.url ?? page.finalUrl ?? ''}`);
      if (program) {
        console.log(`endpoints: ${result.endpoints?.length ?? 0}`);
        for (const ep of (result.endpoints ?? []).slice(0, 50)) console.log(`  ${ep}`);
      }
    } else {
      if (result.provider) console.log(`provider: ${result.provider}${result.firecrawlError ? ` (firecrawl error: ${result.firecrawlError})` : ''}`);
      console.log(`pages: ${result.pages.length}, scripts: ${result.scripts.length}, forms: ${result.forms.length}, endpoints: ${result.endpoints.length}`);
      for (const ep of result.endpoints.slice(0, 50)) console.log(`  ${ep}`);
    }
    return;
  }
  if (sub === 'js') {
    if (!target) fail('usage: mvbounty recon js <file|url> [--json]');
    let text;
    if (/^https?:\/\//i.test(target)) {
      const res = await fetch(target);
      if (!res.ok) fail(`fetch failed: ${res.status} ${target}`);
      text = await res.text();
    } else {
      if (!fs.existsSync(target)) fail(`file not found: ${target}`);
      text = fs.readFileSync(target, 'utf8');
    }
    const result = extractEndpointsFromJs(text, { baseUrl: /^https?:\/\//i.test(target) ? target : undefined });
    if (values.json) console.log(JSON.stringify(result, null, 2));
    else {
      for (const p of result.paths) console.log(p);
      for (const u of result.urls) console.log(u);
    }
    return;
  }
  if (sub === 'openapi') {
    if (!target) fail('usage: mvbounty recon openapi <file> [--json]');
    const result = parseOpenApi(readJsonFileOrText(target));
    if (values.json) console.log(JSON.stringify(result, null, 2));
    else {
      console.log(`${result.title ?? 'OpenAPI'} ${result.version ?? ''} — ${result.operations.length} operations`);
      for (const op of result.operations) console.log(`  ${op.method.padEnd(7)} ${op.path}${op.summary ? `  # ${op.summary}` : ''}`);
    }
    return;
  }
  if (sub === 'search') {
    const query = positionals.slice(2).join(' ').trim();
    if (!query) fail('usage: mvbounty recon search <query> [--provider keenable|firecrawl] [--top 10]');
    const providers = loadProviders(values);
    const limit = parseNumber(values.top, 10, '--top');
    const provider = values.provider ?? (providers.keenable ? 'keenable' : 'firecrawl');
    let result;
    if (provider === 'keenable' && providers.keenable) result = await providers.keenable.search(query, { limit });
    else if (provider === 'firecrawl' && providers.firecrawl) result = await providers.firecrawl.search(query, { limit });
    else fail(`search provider not configured: ${provider}`);
    if (values.json) console.log(JSON.stringify(result, null, 2));
    else {
      for (const item of result.results ?? []) {
        console.log(`${item.title ?? ''}\n  ${item.url ?? ''}\n  ${item.snippet ?? item.description ?? ''}\n`);
      }
    }
    return;
  }
  fail('usage: mvbounty recon subs|crawl|js|openapi|search ...');
}

function readJsonFileOrText(file) {
  const raw = fs.readFileSync(file, 'utf8');
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}

async function cmdDedupe(positionals, values) {
  const input = positionals[1];
  if (!input) fail('usage: mvbounty dedupe <draft.json|query...> [--corpus dir] [--online] [--top 5] [--threshold 0.3]');
  let query;
  if (fs.existsSync(input) && !fs.statSync(input).isDirectory()) {
    if (input.endsWith('.json')) query = readJsonFile(input);
    else query = fs.readFileSync(input, 'utf8');
  } else {
    query = positionals.slice(1).join(' ');
  }
  let corpus = [];
  if (values.corpus) {
    corpus = loadCorpus(values.corpus);
  } else {
    for (const dir of ['reports', 'disclosures', 'corpus']) {
      const full = path.join(REPO_ROOT, dir);
      if (fs.existsSync(full)) corpus = corpus.concat(loadCorpus(full));
    }
  }
  const matches = findDuplicates(query, corpus, {
    top: parseNumber(values.top, 5, '--top'),
    threshold: parseNumber(values.threshold, 0.3, '--threshold'),
  });
  const output = { matches: matches.map((m) => ({ score: m.score, id: m.entry.id, title: m.entry.title, program: m.entry.program ?? null, asset: m.entry.asset ?? null })) };
  if (values.online) {
    const text = typeof query === 'string' ? query : [query.title, query.summary, query.impact].filter(Boolean).join(' ');
    const provider = values.provider ?? 'auto';
    if (!['auto', 'hackerone', 'keenable'].includes(provider)) fail(`unknown online provider: ${provider} (expected auto, hackerone, keenable)`);
    const limit = parseNumber(values.top, 5, '--top');
    if (provider === 'hackerone' || provider === 'auto') {
      output.online = await checkOnline({ query: text, limit });
    }
    if (provider === 'keenable' || provider === 'auto') {
      const providers = loadProviders(values);
      output.onlineKeenable = await checkOnlineKeenable({ query: text, keenable: providers.keenable, limit });
    }
  }
  if (values.json) console.log(JSON.stringify(output, null, 2));
  else {
    if (matches.length === 0) console.log('No duplicate candidates in local corpus.');
    for (const m of matches) console.log(`${m.score.toFixed(3)}  ${m.entry.id}  ${m.entry.title}`);
    if (output.online) {
      if (output.online.ok) {
        console.log(`online matches (hackerone): ${output.online.matches.length}`);
        for (const m of output.online.matches) console.log(`  ${m.title ?? ''} ${m.url ?? ''}`);
      } else {
        console.log(`online check (hackerone) unavailable: ${output.online.error ?? 'unknown error'}`);
      }
    }
    if (output.onlineKeenable) {
      if (output.onlineKeenable.ok) {
        console.log(`online matches (keenable): ${output.onlineKeenable.matches.length}`);
        for (const m of output.onlineKeenable.matches) console.log(`  ${m.title ?? ''} ${m.url ?? ''}`);
      } else {
        console.log(`online check (keenable) unavailable: ${output.onlineKeenable.error ?? 'unknown error'}`);
      }
    }
  }
}

async function cmdIdor(positionals, values) {
  const file = positionals[1];
  if (!file) fail('usage: mvbounty idor <config.json>');
  const config = readJsonFile(file);
  const result = await runIdorCheck(config);
  if (values.json) console.log(JSON.stringify(result, null, 2));
  else {
    console.log(`verdict: ${result.verdict} (${result.confidence})`);
    console.log(`A: ${result.a.status}  B: ${result.b.status}  similarity: ${result.bodySimilarity}`);
    for (const reason of result.reasons) console.log(`  - ${reason}`);
  }
}

async function cmdRace(positionals, values) {
  const file = positionals[1];
  if (!file) fail('usage: mvbounty race <config.json>');
  const config = readJsonFile(file);
  const result = await runRace(config);
  if (values.json) console.log(JSON.stringify(result, null, 2));
  else {
    console.log(`verdict: ${result.summary.verdict}  successes=${result.summary.successCount}/${result.count}  distinctBodies=${result.summary.distinctBodies}`);
    for (const reason of result.summary.reasons) console.log(`  - ${reason}`);
  }
}

async function cmdMonitor(positionals, values) {
  const sub = positionals[1];
  if (['watch', 'list', 'check', 'trigger'].includes(sub)) {
    const providers = loadProviders(values);
    if (!providers.keenable) fail('Keenable is not configured (KEENABLE_API_KEY)');
    if (sub === 'watch') {
      const query = positionals.slice(2).join(' ').trim();
      if (!query) fail('usage: mvbounty monitor watch <query...> [--name ..] [--top 10]');
      const result = await providers.keenable.liveMonitor(query, {
        name: values.name,
        limit: values.top !== undefined ? parseNumber(values.top, 10, '--top') : undefined,
      });
      if (values.json) console.log(JSON.stringify(result, null, 2));
      else console.log(`watch created: ${JSON.stringify(result)}`);
      return;
    }
    if (sub === 'list') {
      const result = await providers.keenable.listMonitors({
        status: values.status,
        limit: values.top !== undefined ? parseNumber(values.top, 10, '--top') : undefined,
      });
      if (values.json) console.log(JSON.stringify(result, null, 2));
      else {
        if (result.monitors.length === 0) console.log('No monitors.');
        for (const m of result.monitors) {
          console.log(`${String(m.id ?? '-').padEnd(24)} ${String(m.status ?? '-').padEnd(10)} ${m.name ?? ''} ${m.search?.query ?? m.query ?? ''}`);
        }
      }
      return;
    }
    if (sub === 'check') {
      const id = positionals[2];
      if (!id) fail('usage: mvbounty monitor check <monitor-id> [--top 10]');
      const result = await providers.keenable.checkMonitor(id, {
        limit: values.top !== undefined ? parseNumber(values.top, 10, '--top') : undefined,
      });
      if (values.json) console.log(JSON.stringify(result, null, 2));
      else {
        console.log(`monitor ${result.monitorId}: ${result.deliveries.length} deliveries`);
        for (const delivery of result.deliveries) {
          console.log(`  ${delivery.deliveredAt ?? ''}`);
          for (const item of delivery.results) console.log(`    ${item.title ?? ''}  ${item.url ?? ''}`);
        }
      }
      return;
    }
    if (sub === 'trigger') {
      const id = positionals[2];
      if (!id) fail('usage: mvbounty monitor trigger <monitor-id>');
      const result = await providers.keenable.triggerMonitor(id);
      console.log(JSON.stringify(result, null, 2));
      return;
    }
  }
  const snapshotFile = positionals[1];
  const assetsFile = values.input ?? positionals[2];
  if (!snapshotFile || !assetsFile) fail('usage: mvbounty monitor <snapshot.json> <assets.json> | watch|list|check|trigger ...');
  const next = readJsonFile(assetsFile);
  const diff = updateMonitor(snapshotFile, next);
  if (values.json) console.log(JSON.stringify(diff, null, 2));
  else console.log(monitorReport(diff));
}
function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function extractMarkdownAsset(markdown) {
  const section = extractMarkdownSection(markdown, 'Asset');
  if (section) {
    const firstLine = section.split(/\r?\n/).map((line) => line.trim()).find(Boolean);
    if (firstLine) return firstLine;
  }
  const table = markdown.match(/^\|\s*\*\*Asset\*\*\s*\|\s*([^|]+?)\s*\|/im);
  if (table) return table[1].trim();
  const inline = markdown.match(/^(?:\s*[-*]\s*)?(?:\*\*Asset:?\*\*|Asset:)\s*(.+?)\s*$/im);
  if (inline) return inline[1].trim();
  return '';
}

function extractMarkdownSection(markdown, heading) {
  const re = new RegExp('^##\\s+' + escapeRegExp(heading) + '\\s*$', 'im');
  const match = re.exec(markdown);
  if (!match) return '';
  const rest = markdown.slice(match.index + match[0].length);
  const next = rest.search(/^##\s+/m);
  return (next === -1 ? rest : rest.slice(0, next)).trim();
}

function firstHeading(markdown) {
  const match = markdown.match(/^#\s+(.+)$/m);
  return match ? match[1].trim() : '';
}

function parsePocEnvFile(file) {
  if (!fs.existsSync(file)) fail(`env file not found: ${file}`);
  const out = {};
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    let value = trimmed.slice(eq + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    if (key) out[key] = value;
  }
  return out;
}

function resolvePocEnv(values) {
  const env = {};
  for (const file of values['env-file'] ?? []) Object.assign(env, parsePocEnvFile(file));
  for (const pair of values.env ?? []) {
    const eq = String(pair).indexOf('=');
    if (eq <= 0) fail(`invalid --env value (expected KEY=VALUE): ${pair}`);
    const key = String(pair).slice(0, eq).trim();
    if (!key) fail(`invalid --env value (expected KEY=VALUE): ${pair}`);
    env[key] = String(pair).slice(eq + 1);
  }
  return env;
}

function resolveSubmitCredentials(platform, values) {
  let parsed = {};
  if (values['credentials-file']) {
    if (!fs.existsSync(values['credentials-file'])) fail(`credentials file not found: ${values['credentials-file']}`);
    parsed = parseCredentialText(platform, fs.readFileSync(values['credentials-file'], 'utf8')) ?? {};
  }
  if (platform === 'hackerone') {
    return {
      ...parsed,
      username: values.username ?? parsed.username ?? process.env.HACKERONE_API_USERNAME,
      token: values.token ?? parsed.token ?? process.env.HACKERONE_API_TOKEN,
      teamHandle: values['team-handle'] ?? parsed.teamHandle ?? process.env.HACKERONE_TEAM_HANDLE,
      structuredScopeId: values['structured-scope-id'] ?? parsed.structuredScopeId,
    };
  }
  if (platform === 'bugcrowd') {
    return {
      ...parsed,
      token: values.token ?? parsed.token ?? process.env.BUGCROWD_API_TOKEN,
    };
  }
  if (platform === 'webhook') {
    return {
      ...parsed,
      webhookUrl: values['webhook-url'] ?? parsed.webhookUrl ?? process.env.MVBOUNTY_WEBHOOK_URL,
      token: values.token ?? parsed.token ?? process.env.MVBOUNTY_WEBHOOK_TOKEN,
    };
  }
  return {};
}

function loadReportForPlatform(file, platform, values = {}) {
  const raw = fs.readFileSync(file, 'utf8');
  if (file.endsWith('.json')) {
    let draft;
    try {
      draft = JSON.parse(raw);
    } catch (err) {
      fail(`invalid JSON in ${file}: ${err.message}`);
    }
    if (!draft || typeof draft !== 'object' || Array.isArray(draft)) fail(`invalid JSON report in ${file}: expected an object`);
    const program = values.program ?? draft.program ?? '';
    return {
      ...draft,
      program,
      body: renderPlatformReport({ ...draft, program }, platform === 'webhook' ? 'markdown' : platform),
    };
  }
  const impact = extractMarkdownSection(raw, 'Impact');
  return {
    title: values.title || firstHeading(raw) || path.basename(file),
    program: values.program ?? '',
    asset: values.asset || extractMarkdownAsset(raw) || '',
    severity: values.severity ?? 'Medium',
    ...(impact ? { impact } : {}),
    body: raw,
  };
}

function loadProgramForGate(values, report) {
  const ref = values.program || report.program;
  if (!ref) return undefined;
  try {
    return loadProgramArg(ref);
  } catch {
    // Submit also accepts an unsaved program handle (the team handle string).
    return undefined;
  }
}

function withHackerOneTeamHandle(credentials, program) {
  if (credentials.teamHandle || !program?.url) return credentials;
  try {
    const parsed = new URL(program.url);
    if (!/(^|\.)hackerone\.com$/i.test(parsed.hostname)) return credentials;
    const handle = parsed.pathname.split('/').filter(Boolean)[0];
    if (handle) return { ...credentials, teamHandle: handle };
  } catch {
    // Ignore malformed program URLs; the caller can still pass --team-handle.
  }
  return credentials;
}

function prepareSubmitContext(file, platform, values) {
  const report = loadReportForPlatform(file, platform, values);
  const program = loadProgramForGate(values, report);
  let credentials = resolveSubmitCredentials(platform, values);
  if (platform === 'hackerone') credentials = withHackerOneTeamHandle(credentials, program);
  return { report, program, credentials };
}

function splitCheckNames(value) {
  if (!value) return [];
  return String(value).split(',').map((name) => name.trim()).filter(Boolean);
}

function loadCorpusWithPaths(target) {
  const entries = [];
  const loadFile = (file) => {
    for (const entry of loadCorpus(file)) entries.push({ ...entry, sourcePath: path.resolve(file) });
  };
  const walk = (dir) => {
    let items;
    try {
      items = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    items.sort((a, b) => a.name.localeCompare(b.name));
    for (const item of items) {
      const full = path.join(dir, item.name);
      if (item.isDirectory()) walk(full);
      else if (item.isFile() && /\.(?:json|jsonl|md|markdown)$/i.test(item.name)) loadFile(full);
    }
  };
  let stats;
  try {
    stats = fs.statSync(target);
  } catch {
    return entries;
  }
  if (stats.isDirectory()) walk(target);
  else if (stats.isFile()) loadFile(target);
  return entries;
}

function loadGateCorpus(values, reportFile, report) {
  let corpus = [];
  if (values.corpus) {
    corpus = loadCorpusWithPaths(values.corpus);
  } else {
    for (const dir of ['reports', 'disclosures', 'corpus']) {
      const full = path.join(REPO_ROOT, dir);
      if (fs.existsSync(full)) corpus = corpus.concat(loadCorpusWithPaths(full));
    }
  }
  const reportAbs = reportFile ? path.resolve(reportFile) : '';
  const reportDir = reportAbs ? path.dirname(reportAbs) : '';
  const reportBase = reportAbs ? path.basename(reportAbs).replace(/\.[^.]+$/, '') : '';
  const reportTitle = report?.title ? String(report.title).trim() : '';
  return corpus.filter((entry) => {
    const entryPath = entry?.sourcePath ? path.resolve(String(entry.sourcePath)) : '';
    if (entryPath && reportAbs && entryPath === reportAbs) return false;
    // Also skip the rendered sibling (.md/.json) of the report being checked.
    if (entryPath && reportDir && path.dirname(entryPath) === reportDir) {
      const entryBase = path.basename(entryPath).replace(/\.[^.]+$/, '');
      if (entryBase === reportBase) {
        const entryTitle = entry?.title ? String(entry.title).trim() : '';
        const entryId = entry?.id ? String(entry.id) : '';
        const sameTitle = Boolean(reportTitle && entryTitle && entryTitle === reportTitle);
        const sameId =
          entryId === reportBase ||
          entryId === `${reportBase}.md` ||
          (report?.slug && (entryId === report.slug || entryId === `${report.slug}.md`));
        if (sameTitle || sameId) return false;
      }
    }
    return true;
  });
}

async function evaluatePresubmitGate({ file, report, platform, values, credentials, program }) {
  const skip = splitCheckNames(values['skip-checks']);
  const providers = values.online ? loadProviders(values) : {};
  return runPresubmitGate({
    platform,
    report,
    credentials,
    program,
    corpus: skip.includes('duplicates') ? [] : loadGateCorpus(values, file, report),
    online: Boolean(values.online) && !skip.includes('duplicates'),
    provider: values.provider ?? 'auto',
    keenable: providers.keenable,
    limit: parseNumber(values.top, 5, '--top'),
    threshold: parseNumber(values.threshold, 0.3, '--threshold'),
    skip,
  });
}

function printGateSummary(gate, { forced = false } = {}) {
  const header = `pre-submit gate: ${gate.ok ? 'PASS' : forced ? 'PASS (forced)' : 'FAIL'} (${gate.summary.pass} pass, ${gate.summary.warn} warn, ${gate.summary.fail} fail, ${gate.summary.skip} skip)`;
  if (!gate.ok || gate.summary.warn > 0) {
    const lines = formatPresubmitGate(gate).split('\n');
    lines[0] = header;
    console.log(lines.join('\n'));
    return;
  }
  console.log(header);
}

async function cmdPoc(positionals, values) {
  const target = positionals[1];
  if (!target) fail('usage: mvbounty poc <script-file|code> [--lang python] [--program <slug>] [--domain a.com,b.com] [--allow-internet] [--timeout 30000] [--env KEY=VALUE ..] [--env-file path ..] [--out result.json] [--json]');
  const providers = loadProviders(values);
  if (!providers.e2b) fail('E2B is not configured (E2B_API_KEY)');
  const program = values.program ? loadProgramArg(values.program) : undefined;
  const allowedDomains = String(values.domain ?? '').split(',').map((d) => d.trim()).filter(Boolean);
  const envVars = resolvePocEnv(values);
  const options = {
    e2b: providers.e2b,
    language: values.lang ?? values.language,
    program,
    allowedDomains,
    allowInternet: values['allow-internet'],
    timeoutMs: parseNumber(values.timeout, 30000, '--timeout'),
    ...(Object.keys(envVars).length > 0 ? { envVars } : {}),
  };
  const result = fs.existsSync(target)
    ? await runPocFile(target, options)
    : await runPoc({ ...options, language: options.language ?? 'python', code: target });
  if (values.out) {
    fs.mkdirSync(path.dirname(path.resolve(values.out)), { recursive: true });
    fs.writeFileSync(values.out, JSON.stringify(result, null, 2));
  }
  if (values.json) console.log(JSON.stringify(result, null, 2));
  else {
    const egress = result.egress ?? { allowInternet: false, allowedDomains: [] };
    const domains = egress.allowedDomains ?? [];
    const mode = egress.allowInternet ? 'internet' : domains.length > 0 ? 'domains' : 'offline';
    console.log(`sandbox: ${result.sandboxId ?? '-'}  exit=${result.exitCode ?? '-'}  egress=${mode} (${domains.join(', ') || 'no domains'})  ${result.durationMs ?? 0}ms`);
    if (result.stdout) {
      const text = safeText(result.stdout);
      process.stdout.write(text.endsWith('\n') ? text : `${text}\n`);
    }
    if (result.stderr) {
      const text = safeText(result.stderr);
      process.stderr.write(text.endsWith('\n') ? text : `${text}\n`);
    }
  }
  if (result.exitCode !== undefined && result.exitCode !== null && result.exitCode !== 0) process.exitCode = 1;
}

async function cmdSubmit(positionals, values) {
  const file = positionals[1];
  const platform = values.platform;
  if (!file || !platform) fail('usage: mvbounty submit <report.md|draft.json> --platform hackerone|bugcrowd|webhook');
  if (!PLATFORMS.includes(platform)) fail(`unknown platform: ${platform} (expected ${PLATFORMS.join(', ')})`);
  if (!fs.existsSync(file)) fail(`file not found: ${file}`);
  const { report, program, credentials } = prepareSubmitContext(file, platform, values);
  let gate = null;
  if (!values['skip-gate']) {
    gate = await evaluatePresubmitGate({ file, report, platform, values, credentials, program });
    if (!gate.ok && !values.force && !values['dry-run']) {
      if (values.json) console.log(JSON.stringify({ ok: false, gate }, null, 2));
      else console.log(formatPresubmitGate(gate));
      fail(`pre-submit gate failed (${gate.summary.fail} fail); fix the report or pass --force / --skip-gate`);
    }
    if (!gate.ok && values['dry-run'] && !values.force) process.exitCode = 1;
  }
  const result = await submitReport({
    platform,
    report,
    credentials,
    dryRun: values['dry-run'],
  });
  if (values.json) {
    console.log(JSON.stringify(gate ? { ...result, gate } : result, null, 2));
    return;
  }
  if (gate) printGateSummary(gate, { forced: values.force });
  if (result.dryRun) {
    console.log(`dry-run ${platform}: ${result.request.method} ${result.request.url}`);
    console.log(JSON.stringify(result.request.body, null, 2));
  } else {
    console.log(`submitted to ${platform}: HTTP ${result.status}${result.reportUrl ? `  ${result.reportUrl}` : ''}`);
  }
}

async function cmdPreflight(positionals, values) {
  const file = positionals[1];
  const platform = values.platform ?? 'hackerone';
  if (!file) fail('usage: mvbounty preflight <report.md|draft.json> --platform hackerone|bugcrowd|webhook [--program slug] [--online] [--json]');
  if (!PLATFORMS.includes(platform)) fail(`unknown platform: ${platform} (expected ${PLATFORMS.join(', ')})`);
  if (!fs.existsSync(file)) fail(`file not found: ${file}`);
  const { report, program, credentials } = prepareSubmitContext(file, platform, values);
  const gate = await evaluatePresubmitGate({ file, report, platform, values, credentials, program });
  if (values.json) console.log(JSON.stringify(gate, null, 2));
  else console.log(formatPresubmitGate(gate));
  if (!gate.ok) process.exitCode = 1;
}

async function cmdBrowser(positionals, values) {
  const url = positionals[1];
  if (!url) fail('usage: mvbounty browser <url> [--screenshot shot.png] [--json]');
  if (!isChromeAvailable()) fail('Chrome/Chromium not found (set CHROME_PATH)');
  const result = await visitPage(url, { screenshotPath: values.screenshot, timeoutMs: parseNumber(values.timeout, 20000, '--timeout') });
  if (values.json) {
    console.log(JSON.stringify({ ...result, screenshot: undefined, screenshotBytes: result.screenshot?.length ?? 0 }, null, 2));
  } else {
    console.log(`${result.finalUrl}  "${result.title ?? ''}"  requests=${result.networkRequests.length}  console=${result.consoleMessages.length}  screenshot=${result.screenshot?.length ?? 0}B`);
    for (const m of result.consoleMessages) console.log(`  [${m.level}] ${m.text}`);
  }
}

function splitList(value) {
  if (value === undefined || value === null) return undefined;
  const list = String(value).split(',').map((item) => item.trim()).filter(Boolean);
  return list.length > 0 ? list : undefined;
}

const SEMGREP_SEVERITY_MAP = {
  critical: 'ERROR',
  high: 'ERROR',
  error: 'ERROR',
  medium: 'WARNING',
  moderate: 'WARNING',
  warning: 'WARNING',
  low: 'INFO',
  info: 'INFO',
  informational: 'INFO',
};

// Semgrep only accepts INFO/WARNING/ERROR; translate CLI-friendly names.
function mapSemgrepSeverityList(value) {
  const list = splitList(value);
  if (!list) return undefined;
  return list.map((item) => SEMGREP_SEVERITY_MAP[item.toLowerCase()] ?? item);
}

function cmdProviders(values) {
  const status = providerStatus(process.env);
  const binaries = {
    semgrep: semgrepInstalled({ bin: process.env.SEMGREP_BIN || 'semgrep' }),
    nuclei: nucleiInstalled({ bin: process.env.NUCLEI_BIN || 'nuclei' }),
  };
  if (values.json) {
    console.log(JSON.stringify({ ...status, binaries, llm: { configured: isLlmConfigured(process.env), envVar: 'LLM_API_KEY', model: resolveLlmConfig(process.env).model } }, null, 2));
  } else {
    for (const [name, info] of Object.entries(status)) {
      console.log(`${name.padEnd(10)} ${info.configured ? 'configured' : 'not configured'} (${info.envVar})`);
    }
    const llm = resolveLlmConfig(process.env);
    console.log(`${'llm'.padEnd(10)} ${isLlmConfigured(process.env) ? 'configured' : 'not configured'} (LLM_API_KEY, model=${llm.model})`);
    console.log(`${'semgrep'.padEnd(10)} ${binaries.semgrep ? 'installed' : 'not installed'} (binary)`);
    console.log(`${'nuclei'.padEnd(10)} ${binaries.nuclei ? 'installed' : 'not installed'} (binary)`);
  }
}

function cmdSemgrep(positionals, values) {
  const target = positionals[1];
  if (!target) fail('usage: mvbounty semgrep <dir> [--config p/security-audit,path] [--severity high] [--exclude pat] [--out file] [--json]');
  const result = scanWithSemgrep({
    target,
    bin: values.bin,
    configs: splitList(values.config),
    severity: mapSemgrepSeverityList(values.severity),
    exclude: splitList(values.exclude),
    maxTargetBytes: parseNumber(values['max-target-bytes'], undefined, '--max-target-bytes'),
    maxFindings: parseNumber(values['max-findings'], undefined, '--max-findings'),
    timeoutMs: parseNumber(values.timeout, 120000, '--timeout'),
  });
  if (values.out) {
    fs.mkdirSync(path.dirname(path.resolve(values.out)), { recursive: true });
    fs.writeFileSync(values.out, JSON.stringify(result, null, 2));
  }
  if (values.json) console.log(JSON.stringify(result, null, 2));
  else {
    console.log(`semgrep: ${result.findings.length} findings, ${result.errors.length} errors (${result.durationMs}ms)`);
    for (const f of result.findings) {
      console.log(`  [${f.severity}] ${f.ruleId}  ${f.file}:${f.line}${f.endLine && f.endLine !== f.line ? `-${f.endLine}` : ''}`);
      if (f.message) console.log(`    ${String(f.message).replace(/\s+/g, ' ').slice(0, 200)}`);
    }
    for (const e of result.errors.slice(0, 10)) console.log(`  error: ${typeof e === 'string' ? e : JSON.stringify(e).slice(0, 200)}`);
  }
}

function cmdNuclei(positionals, values) {
  const rawTargets = positionals.slice(1);
  if (rawTargets.length === 0) fail('usage: mvbounty nuclei <url...|targets.txt> [--program slug] [--templates path] [--severity high,critical] [--header "X-Bug-Bounty: sierabl"] [--json]');
  const program = values.program ? loadProgramArg(values.program) : undefined;
  let targets = rawTargets;
  let singleFile = rawTargets.length === 1 && fs.existsSync(rawTargets[0]) && !/^[a-z][a-z0-9+.-]*:\/\//i.test(rawTargets[0]);
  const inScope = (url) => {
    try {
      return matchScope(program, url).inScope;
    } catch {
      return false;
    }
  };
  if (singleFile && program) {
    targets = fs
      .readFileSync(rawTargets[0], 'utf8')
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line && !line.startsWith('#') && inScope(line));
    if (targets.length === 0) fail('no targets in scope for program ' + values.program);
    singleFile = false;
  } else if (!singleFile && program) {
    targets = rawTargets.filter(inScope);
    if (targets.length === 0) fail('no targets in scope for program ' + values.program);
  }
  const result = scanWithNuclei({
    targets: singleFile ? rawTargets[0] : targets,
    bin: values.bin,
    program,
    templates: splitList(values.templates),
    severity: values.severity,
    tags: splitList(values.tags),
    excludeTags: splitList(values['exclude-tags']),
    rateLimit: parseNumber(values.rate, 5, '--rate'),
    concurrency: parseNumber(values.concurrency, undefined, '--concurrency'),
    timeoutSec: parseNumber(values['timeout-sec'], 10, '--timeout-sec'),
    retries: parseNumber(values.retries, 0, '--retries'),
    header: values.header,
    maxFindings: parseNumber(values['max-findings'], undefined, '--max-findings'),
    timeoutMs: parseNumber(values.timeout, 180000, '--timeout'),
  });
  if (values.out) {
    fs.mkdirSync(path.dirname(path.resolve(values.out)), { recursive: true });
    fs.writeFileSync(values.out, JSON.stringify(result, null, 2));
  }
  if (values.json) console.log(JSON.stringify(result, null, 2));
  else {
    console.log(`nuclei: ${result.findings.length} findings, ${result.errors.length} errors (${result.durationMs}ms)`);
    for (const f of result.findings) {
      console.log(`  [${f.severity}] ${f.templateId}  ${f.matchedAt || f.host}${f.name ? `  — ${f.name}` : ''}`);
    }
    for (const e of result.errors.slice(0, 10)) console.log(`  error: ${typeof e === 'string' ? e : JSON.stringify(e).slice(0, 200)}`);
  }
}

async function cmdAi(positionals, values) {
  if (positionals[1] === 'triage') {
    const target = positionals[2];
    if (!target) fail('usage: mvbounty ai triage <audit.json|findings.json|audit-job-id> [--finding <id|index>] [--program slug] [--out reports/<slug>.json] [--ledger]');
    return runTriage(target, { ...values, ai: true });
  }
  const prompt = positionals.slice(1).join(' ').trim();
  if (!prompt) fail('usage: mvbounty ai <prompt...> [--system ".."] [--max-tokens 2048] [--temperature 0.2]');
  const client = createLlmClient();
  const messages = [];
  if (values.system) messages.push({ role: 'system', content: values.system });
  messages.push({ role: 'user', content: prompt });
  const result = await client.chat(messages, {
    maxTokens: parseNumber(values['max-tokens'], 2048, '--max-tokens'),
    temperature: parseNumber(values.temperature, 0.2, '--temperature'),
  });
  if (values.json) console.log(JSON.stringify(result, null, 2));
  else console.log(result.text);
}

async function resolveAuditInput(target, values) {
  if (target && fs.existsSync(target) && !fs.statSync(target).isDirectory()) return readJsonFile(target);
  const looksLikeJob = target && (/^audit-[0-9a-z]+$/i.test(target) || Boolean(values.job));
  if (looksLikeJob) {
    const client = makeClient(values);
    if (!client.apiKey) fail('MERGEVET_API_KEY is required to fetch an audit job (or pass --api-key)');
    return await client.getAudit(target);
  }
  fail('usage: mvbounty triage <audit.json|findings.json|audit-job-id> [--finding <id|index>] [--program slug] [--out reports/<slug>.json] [--ai] [--ledger]');
}

async function runTriage(target, values) {
  const input = await resolveAuditInput(target, values);
  const findings = findingsFromAudit(input);
  if (findings.length === 0) fail('no findings in input');
  const finding = selectFinding(findings, values.finding);
  const program = values.program ?? '';
  const asset = values.asset ?? '';
  let draft = draftFromFinding(finding, {
    program,
    asset,
    researcher: values.researcher ?? '',
    slug: values.slug ?? '',
  });
  if (values.ai) {
    try {
      const llm = createLlmClient();
      const triage = await triageFinding(finding, { llm, program, asset });
      draft = mergeTriage(draft, triage);
    } catch (err) {
      console.error(`warning: AI triage failed: ${err?.message ?? err}`);
    }
  }
  for (const warning of validateDraft(draft)) console.error(`warning: ${warning}`);
  let outPath = values.out ?? '';
  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(outPath, `${JSON.stringify(draft, null, 2)}\n`);
  }
  if (values.json || !outPath) console.log(JSON.stringify(draft, null, 2));
  else console.log(`draft: ${outPath} (${draft.title})`);
  if (values.ledger) {
    const entry = addSubmission(ledgerInputFromDraft(draft, { report: outPath }));
    if (values.json) console.error(`ledger: ${entry.id} (${entry.program || '-'} · ${entry.status})`);
    else console.log(`ledger: ${entry.id} (${entry.program || '-'} · ${entry.status})`);
  }
}

async function cmdTriage(positionals, values) {
  const target = positionals[1] ?? values.job;
  if (!target) fail('usage: mvbounty triage <audit.json|findings.json|audit-job-id> [--job <audit-job-id>] [--finding <id|index>] [--program slug] [--out reports/<slug>.json] [--ai] [--ledger]');
  await runTriage(target, values);
}

function makeClient(values) {
  return new MergeVetClient({
    baseUrl: values['base-url'] ?? values.baseUrl,
    apiKey: values['api-key'],
  });
}

function printReview(result) {
  const title = `${result.repository ?? 'unknown'}${result.pull_request ? `#${result.pull_request}` : ''}`;
  console.log(`${title}  status=${result.status}  model=${result.model_status ?? '-'}  files=${result.files_reviewed ?? '-'}`);
  if (result.truncation?.partial) {
    console.log(`PARTIAL REVIEW: ${result.truncation.summary ?? 'input was truncated'}`);
  }
  const findings = result.findings ?? [];
  console.log(`findings: ${findings.length}`);
  findings.forEach((f, i) => {
    const loc = f.file ? `  ${f.file}${f.line ? `:${f.line}` : ''}` : '';
    console.log(`  ${i + 1}. [${f.severity ?? '?'}] ${f.title ?? ''}${loc}`);
    if (f.evidence) console.log(`     ${f.evidence}`);
  });
}

function printAudit(result) {
  const summary = result.surface_map?.summary ?? {};
  console.log(`${result.repository ?? 'unknown'}  status=${result.status}  files=${summary.files_scanned ?? result.surface_map?.files_scanned ?? '-'}  findings=${(result.findings ?? []).length}`);
  if (result.truncation?.partial) console.log(`PARTIAL REVIEW: ${result.truncation.summary ?? 'input was truncated'}`);
  (result.findings ?? []).forEach((f, i) => {
    const loc = f.file ? `  ${f.file}${f.line ? `:${f.line}` : ''}` : '';
    console.log(`  ${i + 1}. [${f.severity ?? '?'}] ${f.title ?? ''}${loc}  (risk=${f.risk_score ?? '-'})`);
    if (f.evidence) console.log(`     ${f.evidence}`);
  });
}

async function cmdApi(positionals, values) {
  const sub = positionals[1];
  const client = makeClient(values);
  if (sub === 'health') {
    console.log(JSON.stringify(await client.health(), null, 2));
  } else if (sub === 'banks') {
    console.log(JSON.stringify(await client.bankStats(), null, 2));
  } else {
    fail('usage: mvbounty api health|banks');
  }
}

async function cmdPr(positionals, values) {
  const target = positionals[1];
  if (!target) fail('usage: mvbounty pr <github-pr-url | diff-file> [--no-wait]');
  const client = makeClient(values);
  let submitted;
  if (/^https?:\/\//i.test(target)) {
    submitted = await client.submitPullRequestReview(target);
  } else {
    if (!fs.existsSync(target)) fail(`diff file not found: ${target}`);
    submitted = await client.submitDiffReview(fs.readFileSync(target, 'utf8'));
  }
  let result = submitted;
  if (!values['no-wait'] && submitted?.job_id && !isTerminal(submitted.status)) {
    const timeoutMs = parseNumber(values.timeout, 600000, '--timeout');
    const intervalMs = parseNumber(values.interval, 3000, '--interval');
    result = await client.waitForOpenReview(submitted.job_id, { timeoutMs, intervalMs });
  }
  if (values.json) console.log(JSON.stringify(result, null, 2));
  else if (values['no-wait'] && !isTerminal(result?.status)) console.log(`submitted job: ${result.job_id} (status=${result.status})`);
  else printReview(result);
}

async function cmdAudit(positionals, values) {
  const target = positionals[1];
  if (!target) fail('usage: mvbounty audit <dir|github-url> [--repo name] [--ecosystem auto]');
  const client = makeClient(values);
  if (!client.apiKey) fail('MERGEVET_API_KEY is required for audits (or pass --api-key)');
  let files;
  let repository = values.repo;
  const excludeDirs = String(values.exclude ?? '').split(',').map((d) => d.trim()).filter(Boolean);
  if (fs.existsSync(target) && fs.statSync(target).isDirectory()) {
    const collected = collectFiles(target, { maxFiles: parseNumber(values['max-files'], 500, '--max-files'), excludeDirs });
    files = collected.files;
    repository = repository ?? path.basename(path.resolve(target));
    console.error(`collected ${collected.total} files${collected.truncated ? ' (truncated at max files)' : ''}, skipped ${collected.skipped}`);
  } else {
    const source = /^[\w.-]+\/[\w.-]+$/.test(target) ? `https://github.com/${target}` : target;
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(source) && !/^(https?|ssh):\/\/(?:[^@/]+@)?(?:www\.)?github\.com\//i.test(source) && !/^git@github\.com:/i.test(source)) {
      fail(`unsupported repository URL (only GitHub is supported): ${target}`);
    }
    const imported = await importRepo(source, {
      ref: values.ref,
      token: values.token ?? process.env.GITHUB_TOKEN,
      maxFiles: parseNumber(values['max-files'], 500, '--max-files'),
      excludeDirs,
    });
    files = imported.files;
    repository = repository ?? imported.repository;
    console.error(`imported ${imported.repository}: ${imported.total} files${imported.truncated ? ' (truncated)' : ''}`);
  }
  if (!files || files.length === 0) fail(`no reviewable files in ${target}`);
  const submitted = await client.submitAudit({
    repository,
    files,
    ref: values.ref,
    ecosystem: values.ecosystem,
    wait: false,
  });
  let result = submitted;
  if (!values['no-wait'] && submitted?.job_id && !isTerminal(submitted.status)) {
    const timeoutMs = parseNumber(values.timeout, 900000, '--timeout');
    const intervalMs = parseNumber(values.interval, 3000, '--interval');
    result = await client.waitForAudit(submitted.job_id, { timeoutMs, intervalMs });
  }
  if (values.json) console.log(JSON.stringify(result, null, 2));
  else if (!isTerminal(result?.status)) console.log(`submitted audit job: ${result.job_id} (status=${result.status})`);
  else printAudit(result);
}

async function cmdProve(positionals, values) {
  const jobId = positionals[1];
  const findingId = positionals[2];
  if (!jobId || !findingId) fail('usage: mvbounty prove <audit-job-id> <finding-id>');
  const client = makeClient(values);
  if (!client.apiKey) fail('MERGEVET_API_KEY is required for prove (or pass --api-key)');
  const result = await client.proveFinding(jobId, findingId);
  console.log(JSON.stringify(result, null, 2));
}

async function cmdBugReport(positionals, values, { forceCategory } = {}) {
  const client = makeClient(values);
  if (values.get) {
    console.log(JSON.stringify(await client.getBugReport(values.get), null, 2));
    return;
  }
  const payload = {
    title: values.title,
    description: values.description ?? positionals.slice(1).join(' ').trim(),
    category: forceCategory ?? values.category ?? 'other',
    ...(values['review-id'] ? { review_id: values['review-id'] } : {}),
    ...(values.repo ? { repo: values.repo } : {}),
    ...(values.url ? { url: values.url } : {}),
    ...(values.contact ? { contact: values.contact } : {}),
  };
  const report = await client.reportBug(payload);
  if (values.json) console.log(JSON.stringify(report, null, 2));
  else console.log(`reported ${report.id} (${report.category}) — ${report.title}`);
}

async function main(argv) {
  let positionals;
  let values;
  try {
    ({ positionals, values } = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true }));
  } catch (err) {
    fail(err?.message ?? String(err));
  }
  if (values.help) {
    process.stdout.write(HELP);
    return;
  }
  const command = positionals[0];
  switch (command) {
    case undefined:
      process.stdout.write(HELP);
      return;
    case 'search':
      return cmdSearch(positionals, values);
    case 'show':
      return cmdShow(positionals, values);
    case 'stats':
      return cmdStats(values);
    case 'scan':
      return cmdScan(positionals, values);
    case 'cvss':
      return cmdCvss(positionals, values);
    case 'program':
      return cmdProgram(positionals, values);
    case 'report':
      return cmdReport(positionals, values);
    case 'triage':
      return cmdTriage(positionals, values);
    case 'poc':
      return cmdPoc(positionals, values);
    case 'ledger':
      return cmdLedger(positionals, values);
    case 'import':
      return cmdImport(positionals, values);
    case 'scope':
      return cmdScope(positionals, values);
    case 'replay':
      return cmdReplay(positionals, values);
    case 'recon':
      return cmdRecon(positionals, values);
    case 'dedupe':
      return cmdDedupe(positionals, values);
    case 'idor':
      return cmdIdor(positionals, values);
    case 'race':
      return cmdRace(positionals, values);
    case 'monitor':
      return cmdMonitor(positionals, values);
    case 'submit':
      return cmdSubmit(positionals, values);
    case 'preflight':
      return cmdPreflight(positionals, values);
    case 'browser':
      return cmdBrowser(positionals, values);
    case 'providers':
      return cmdProviders(values);
    case 'semgrep':
      return cmdSemgrep(positionals, values);
    case 'nuclei':
      return cmdNuclei(positionals, values);
    case 'ai':
      return cmdAi(positionals, values);
    case 'api':
      return cmdApi(positionals, values);
    case 'pr':
      return cmdPr(positionals, values);
    case 'audit':
      return cmdAudit(positionals, values);
    case 'prove':
      return cmdProve(positionals, values);
    case 'bug-report':
      return cmdBugReport(positionals, values);
    case 'missed':
      return cmdBugReport(positionals, values, { forceCategory: 'missed-bug' });
    default:
      fail(`unknown command: ${command}\n\n${HELP}`);
  }
}

try {
  await main(process.argv.slice(2));
} catch (err) {
  console.error(`error: ${safeText(err?.message ?? err)}`);
  process.exit(1);
}
