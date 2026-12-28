import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { collectFiles } from './bundle.js';

const GITHUB_HOSTS = new Set(['github.com', 'www.github.com']);

function validateOwnerRepo(owner, repo, raw) {
  if (!owner || !repo) {
    throw new Error(`invalid GitHub repository: ${raw} (expected https://github.com/owner/repo)`);
  }
  const ok = /^[A-Za-z0-9_.-]+$/;
  if (!ok.test(owner) || !ok.test(repo) || owner === '.' || owner === '..' || repo === '.' || repo === '..') {
    throw new Error(`invalid GitHub repository: ${raw} (expected https://github.com/owner/repo)`);
  }
}

/**
 * Parse a repository reference into `{ kind, owner?, repo?, ref?, refType?, url, name }`.
 * Supports GitHub HTTPS/SSH URLs (with optional `/tree/<ref>` or `/commit/<sha>`)
 * and local directories. Throws a descriptive Error for unsupported hosts or paths.
 */
export function parseRepoUrl(input) {
  if (typeof input !== 'string' || input.trim() === '') {
    throw new Error('repository URL or path is required');
  }
  const raw = input.trim();

  const sshMatch = raw.match(/^git@([^:/\s]+):(.+)$/);
  if (sshMatch) {
    const host = sshMatch[1].toLowerCase();
    if (host !== 'github.com') {
      throw new Error(`unsupported repository host: ${sshMatch[1]} (only github.com is supported)`);
    }
    const rest = sshMatch[2].replace(/^\/+/, '').replace(/\/+$/, '');
    const segments = rest.split('/');
    if (segments.length !== 2) {
      throw new Error(`invalid GitHub SSH URL: ${raw} (expected git@github.com:owner/repo.git)`);
    }
    const owner = segments[0];
    const repo = segments[1].replace(/\.git$/i, '');
    validateOwnerRepo(owner, repo, raw);
    return {
      kind: 'github',
      owner,
      repo,
      url: `https://github.com/${owner}/${repo}`,
      name: `${owner}/${repo}`,
    };
  }

  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(raw)) {
    let parsed;
    try {
      parsed = new URL(raw);
    } catch {
      throw new Error(`invalid repository URL: ${raw}`);
    }
    const host = parsed.hostname.toLowerCase();
    if (!GITHUB_HOSTS.has(host)) {
      throw new Error(`unsupported repository host: ${parsed.hostname} (only github.com is supported)`);
    }
    if (!['http:', 'https:', 'ssh:'].includes(parsed.protocol.toLowerCase())) {
      throw new Error(`unsupported repository URL scheme: ${parsed.protocol} (expected https, http or ssh)`);
    }
    const segments = parsed.pathname
      .split('/')
      .filter(Boolean)
      .map((segment) => {
        try {
          return decodeURIComponent(segment);
        } catch {
          return segment;
        }
      });
    if (segments.length < 2) {
      throw new Error(`invalid GitHub repository URL: ${raw} (expected https://github.com/owner/repo)`);
    }
    const owner = segments[0];
    const repo = segments[1].replace(/\.git$/i, '');
    validateOwnerRepo(owner, repo, raw);
    let ref;
    let refType;
    if (segments.length > 2) {
      if (segments[2] !== 'tree' && segments[2] !== 'commit') {
        throw new Error(`unsupported GitHub URL path: ${raw} (expected /owner/repo or /owner/repo/tree/<ref>)`);
      }
      if (segments.length < 4) {
        throw new Error(`missing ref in GitHub URL: ${raw}`);
      }
      ref = segments.slice(3).join('/');
      refType = segments[2] === 'commit' ? 'commit' : 'ref';
    }
    const result = {
      kind: 'github',
      owner,
      repo,
      url: `https://github.com/${owner}/${repo}`,
      name: `${owner}/${repo}`,
    };
    if (ref) {
      result.ref = ref;
      result.refType = refType;
    }
    return result;
  }

  const resolved = path.resolve(raw);
  return {
    kind: 'local',
    url: resolved,
    name: path.basename(resolved),
  };
}

/** Build the HTTPS clone URL, optionally with the GitHub Actions token form. */
export function githubCloneUrl(owner, repo, token) {
  if (!owner || !repo) {
    throw new Error('githubCloneUrl requires owner and repo');
  }
  if (token === undefined || token === null || String(token) === '') {
    return `https://github.com/${owner}/${repo}.git`;
  }
  return `https://x-access-token:${encodeURIComponent(String(token))}@github.com/${owner}/${repo}.git`;
}

function redactToken(message, token) {
  let text = String(message ?? '');
  if (token === undefined || token === null || String(token) === '') return text;
  const raw = String(token);
  const needles = new Set([raw, encodeURIComponent(raw)]);
  for (const needle of needles) {
    if (needle) text = text.split(needle).join('***');
  }
  return text;
}

function defaultRunner(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, { encoding: 'utf8', maxBuffer: 10 * 1024 * 1024, ...opts });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    const detail = String(res.stderr || res.stdout || '').trim();
    throw new Error(`${cmd} ${args.join(' ')} failed (exit ${res.status})${detail ? `: ${detail}` : ''}`);
  }
  return { stdout: res.stdout ?? '', stderr: res.stderr ?? '', status: res.status ?? 0 };
}

function runGit(runner, args, opts = {}) {
  const result = runner('git', args, { encoding: 'utf8', ...opts });
  if (result && typeof result === 'object') {
    if (result.error) throw result.error;
    if (typeof result.status === 'number' && result.status !== 0) {
      const detail = String(result.stderr || result.stdout || '').trim();
      throw new Error(`git ${args.join(' ')} failed (exit ${result.status})${detail ? `: ${detail}` : ''}`);
    }
  }
  return result;
}

function stdoutOf(result) {
  if (typeof result === 'string') return result;
  if (result && typeof result.stdout === 'string') return result.stdout;
  if (result && Buffer.isBuffer(result.stdout)) return result.stdout.toString('utf8');
  return '';
}

function isShortCommitSha(ref) {
  return /^[0-9a-f]{7,39}$/i.test(ref);
}

/**
 * Resolve an abbreviated commit SHA to a full 40-character SHA using
 * `git ls-remote origin` and prefix-matching the advertised refs.
 */
function resolveShortCommitSha(runner, prefix, { cwd }) {
  let out;
  try {
    out = stdoutOf(runGit(runner, ['ls-remote', 'origin'], { cwd }));
  } catch (err) {
    throw new Error(`failed to resolve commit ${prefix}: ${err?.message || err}`);
  }
  const needle = prefix.toLowerCase();
  const matches = new Set();
  for (const line of String(out).split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const sha = trimmed.split(/\s+/)[0]?.toLowerCase() ?? '';
    if (/^[0-9a-f]{40}$/.test(sha) && sha.startsWith(needle)) matches.add(sha);
  }
  if (matches.size === 0) {
    throw new Error(`failed to resolve commit ${prefix}: no matching commit found`);
  }
  if (matches.size > 1) {
    throw new Error(`failed to resolve commit ${prefix}: ambiguous prefix matches ${[...matches].sort().join(', ')}`);
  }
  return [...matches][0];
}

/**
 * Import a repository for auditing: local directories are read via
 * `collectFiles`; GitHub URLs are shallow-cloned (optionally with a token)
 * into `dest` or a temporary directory, then collected.
 */
export function importRepo(input, options = {}) {
  const {
    ref,
    refType,
    dest,
    token,
    maxFiles = 500,
    maxFileBytes = 200_000,
    excludeDirs = [],
    keepClone = false,
    runner,
  } = options;
  const parsed = parseRepoUrl(input);

  if (parsed.kind === 'local') {
    if (!fs.existsSync(parsed.url)) {
      throw new Error(`local repository path not found: ${input}`);
    }
    if (!fs.statSync(parsed.url).isDirectory()) {
      throw new Error(`local repository path is not a directory: ${input}`);
    }
    const collected = collectFiles(parsed.url, { maxFiles, maxFileBytes, excludeDirs });
    return {
      repository: parsed.name,
      refUsed: ref ?? parsed.ref ?? null,
      dir: parsed.url,
      files: collected.files,
      total: collected.total,
      truncated: collected.truncated,
      skipped: collected.skipped,
    };
  }

  const optionRef = typeof ref === 'string' && ref.trim() ? ref.trim() : null;
  const effectiveRef = optionRef || parsed.ref || null;
  const effectiveRefType = optionRef ? refType : parsed.refType;
  const isCommitRef = Boolean(effectiveRef) && (
    effectiveRefType === 'commit' || /^[0-9a-f]{7,40}$/i.test(effectiveRef)
  );
  const runnerFn = typeof runner === 'function' ? runner : defaultRunner;
  const hasToken = token !== undefined && token !== null && String(token) !== '';
  const cloneUrl = githubCloneUrl(parsed.owner, parsed.repo, hasToken ? String(token) : undefined);
  const plainUrl = githubCloneUrl(parsed.owner, parsed.repo);
  const destProvided = dest !== undefined && dest !== null && String(dest).trim() !== '';

  let tempRoot = null;
  let cloneDir = null;
  let destExisted = false;

  try {
    if (destProvided) {
      cloneDir = path.resolve(String(dest));
      if (fs.existsSync(cloneDir)) {
        destExisted = true;
        if (!fs.statSync(cloneDir).isDirectory()) {
          throw new Error(`destination is not a directory: ${cloneDir}`);
        }
        if (fs.readdirSync(cloneDir).length > 0) {
          throw new Error(`destination already exists and is not empty: ${cloneDir}`);
        }
      } else {
        fs.mkdirSync(path.dirname(cloneDir), { recursive: true });
      }
    } else {
      tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-repo-'));
      cloneDir = path.join(tempRoot, parsed.repo || 'repo');
    }

    if (isCommitRef) {
      fs.mkdirSync(cloneDir, { recursive: true });
      runGit(runnerFn, ['init', '-q'], { cwd: cloneDir });
      runGit(runnerFn, ['remote', 'add', 'origin', cloneUrl], { cwd: cloneDir });
      let fetchRef = effectiveRef;
      if (isShortCommitSha(fetchRef)) {
        fetchRef = resolveShortCommitSha(runnerFn, fetchRef, { cwd: cloneDir });
      }
      runGit(runnerFn, ['fetch', '--depth', '1', 'origin', fetchRef], { cwd: cloneDir });
      runGit(runnerFn, ['checkout', '-q', 'FETCH_HEAD'], { cwd: cloneDir });
    } else {
      const cloneArgs = ['clone', '--depth', '1'];
      if (effectiveRef) cloneArgs.push('--branch', effectiveRef);
      cloneArgs.push(cloneUrl, cloneDir);
      runGit(runnerFn, cloneArgs);
    }

    if (hasToken) {
      runGit(runnerFn, ['remote', 'set-url', 'origin', plainUrl], { cwd: cloneDir });
    }

    let commitSha = null;
    try {
      const out = stdoutOf(runGit(runnerFn, ['rev-parse', 'HEAD'], { cwd: cloneDir }));
      const sha = out.trim().split(/\s+/)[0] ?? '';
      if (sha) commitSha = sha;
    } catch {
      commitSha = null;
    }

    const collected = collectFiles(cloneDir, { maxFiles, maxFileBytes, excludeDirs });

    if (tempRoot && !keepClone) {
      fs.rmSync(tempRoot, { recursive: true, force: true });
      tempRoot = null;
    }

    const result = {
      repository: parsed.name,
      refUsed: effectiveRef,
      refType: isCommitRef ? 'commit' : effectiveRef ? 'ref' : null,
      files: collected.files,
      total: collected.total,
      truncated: collected.truncated,
      skipped: collected.skipped,
      commitSha,
    };
    if (destProvided || keepClone) result.dir = cloneDir;
    return result;
  } catch (err) {
    if (tempRoot) {
      try {
        fs.rmSync(tempRoot, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup.
      }
    } else if (destProvided && cloneDir) {
      if (destExisted) {
        // The destination directory pre-existed (empty): remove only the
        // partial clone contents we created, preserving the directory itself.
        try {
          for (const entry of fs.readdirSync(cloneDir)) {
            fs.rmSync(path.join(cloneDir, entry), { recursive: true, force: true });
          }
        } catch {
          // Best-effort cleanup.
        }
      } else {
        try {
          fs.rmSync(cloneDir, { recursive: true, force: true });
        } catch {
          // Best-effort cleanup.
        }
      }
    }
    const detail = redactToken(err?.message ?? String(err), token);
    throw new Error(`failed to import ${parsed.name}: ${detail}`);
  }
}
