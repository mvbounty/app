import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { githubCloneUrl, importRepo, parseRepoUrl } from '../src/repo-import.js';

const GIT_AVAILABLE = spawnSync('git', ['--version'], { encoding: 'utf8' }).status === 0;

function git(args, cwd) {
  const res = spawnSync(
    'git',
    ['-C', cwd, '-c', 'user.email=test@example.com', '-c', 'user.name=Test User', '-c', 'init.defaultBranch=main', ...args],
    { encoding: 'utf8' },
  );
  if (res.status !== 0) {
    throw new Error(`git ${args.join(' ')} failed: ${res.stderr || res.stdout}`);
  }
  return res;
}

function makeLocalRepo() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-repo-import-'));
  const repoDir = path.join(root, 'sample-repo');
  fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
  fs.writeFileSync(path.join(repoDir, 'README.md'), '# Sample\n');
  fs.writeFileSync(path.join(repoDir, 'src', 'app.js'), 'export const answer = 42;\n');
  fs.writeFileSync(path.join(repoDir, 'logo.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47]));
  git(['init', '-q'], repoDir);
  git(['add', '.'], repoDir);
  git(['commit', '-q', '-m', 'initial commit'], repoDir);
  return { root, repoDir };
}

function makeFakeRunner(calls = [], opts = {}) {
  const { commit = 'abcdef1234567890abcdef1234567890abcdef12', failWith } = opts;
  const runner = (cmd, args, runOpts) => {
    calls.push({ cmd, args: [...args], opts: runOpts });
    if (failWith && args[0] === 'clone') {
      throw new Error(failWith(args));
    }
    if (args[0] === 'clone') {
      const dir = args[args.length - 1];
      fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'README.md'), '# Cloned\n');
      fs.writeFileSync(path.join(dir, 'src', 'index.js'), 'export const cloned = true;\n');
      return { stdout: '', stderr: '', status: 0 };
    }
    if (args[0] === 'remote') return { stdout: '', stderr: '', status: 0 };
    if (args[0] === 'ls-remote') {
      return { stdout: `${commit}\tHEAD\n${commit}\trefs/heads/main\n`, stderr: '', status: 0 };
    }
    if (args[0] === 'rev-parse') return { stdout: `${commit}\n`, stderr: '', status: 0 };
    return { stdout: '', stderr: '', status: 0 };
  };
  return runner;
}

test('parseRepoUrl supports GitHub URL variants and local directories', () => {
  const https = parseRepoUrl('https://github.com/acme/app');
  assert.deepEqual(https, {
    kind: 'github',
    owner: 'acme',
    repo: 'app',
    url: 'https://github.com/acme/app',
    name: 'acme/app',
  });

  const withGit = parseRepoUrl('https://github.com/acme/app.git');
  assert.equal(withGit.owner, 'acme');
  assert.equal(withGit.repo, 'app');
  assert.equal(withGit.name, 'acme/app');

  const withTree = parseRepoUrl('https://github.com/acme/app/tree/main');
  assert.equal(withTree.kind, 'github');
  assert.equal(withTree.ref, 'main');
  assert.equal(withTree.refType, 'ref');
  assert.equal(withTree.name, 'acme/app');

  const nestedRef = parseRepoUrl('https://github.com/acme/app/tree/feature/login');
  assert.equal(nestedRef.ref, 'feature/login');
  assert.equal(nestedRef.refType, 'ref');

  const commitSha = 'abcdef1234567890abcdef1234567890abcdef12';
  const withCommit = parseRepoUrl(`https://github.com/acme/app/commit/${commitSha}`);
  assert.equal(withCommit.kind, 'github');
  assert.equal(withCommit.ref, commitSha);
  assert.equal(withCommit.refType, 'commit');
  assert.equal(withCommit.name, 'acme/app');

  const ssh = parseRepoUrl('git@github.com:acme/app.git');
  assert.deepEqual(ssh, {
    kind: 'github',
    owner: 'acme',
    repo: 'app',
    url: 'https://github.com/acme/app',
    name: 'acme/app',
  });
  assert.equal('refType' in ssh, false);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-parse-local-'));
  try {
    const local = parseRepoUrl(dir);
    assert.equal(local.kind, 'local');
    assert.equal(local.name, path.basename(dir));
    assert.equal(local.url, dir);

    const filePath = path.join(dir, 'not-a-dir.txt');
    fs.writeFileSync(filePath, 'x');
    assert.throws(() => importRepo(filePath), /not a directory/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  assert.throws(() => parseRepoUrl('https://gitlab.com/acme/app'), /unsupported repository host/);
  assert.throws(() => parseRepoUrl('git@gitlab.com:acme/app.git'), /unsupported repository host/);
  assert.throws(() => parseRepoUrl('https://github.com/acme'), /invalid GitHub/);
  assert.throws(() => parseRepoUrl('https://github.com/acme/app/tree/'), /missing ref/);
  assert.throws(() => parseRepoUrl('https://github.com/acme/app/issues/1'), /unsupported GitHub URL path/);
  assert.throws(
    () => importRepo(path.join(os.tmpdir(), 'mvbounty-does-not-exist-xyz')),
    /not found/,
  );
  assert.throws(() => parseRepoUrl(''), /required/);
});

test('githubCloneUrl builds plain and token URLs', () => {
  assert.equal(githubCloneUrl('acme', 'app'), 'https://github.com/acme/app.git');
  assert.equal(
    githubCloneUrl('acme', 'app', 'tok123'),
    'https://x-access-token:tok123@github.com/acme/app.git',
  );
  assert.equal(githubCloneUrl('acme', 'app', ''), 'https://github.com/acme/app.git');
});

test('importRepo imports a local directory read-only', { skip: !GIT_AVAILABLE }, () => {
  const { root, repoDir } = makeLocalRepo();
  try {
    const result = importRepo(repoDir);
    assert.equal(result.repository, 'sample-repo');
    assert.equal(result.refUsed, null);
    assert.equal(result.dir, repoDir);
    assert.equal(result.total, 2);
    assert.equal(result.truncated, false);
    assert.equal(result.skipped, 0);
    assert.equal(result.commitSha, undefined);
    const paths = result.files.map((file) => file.path).sort();
    assert.deepEqual(paths, ['README.md', 'src/app.js']);
    assert.match(result.files.find((file) => file.path === 'src/app.js').content, /answer = 42/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('importRepo collects files from a local non-git directory too', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-local-plain-'));
  try {
    fs.writeFileSync(path.join(dir, 'notes.txt'), 'hello\n');
    const result = importRepo(dir, { maxFiles: 10 });
    assert.equal(result.repository, path.basename(dir));
    assert.deepEqual(result.files.map((file) => file.path), ['notes.txt']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('importRepo applies excludeDirs to local and cloned repositories', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-exclude-'));
  try {
    fs.mkdirSync(path.join(dir, 'src'));
    fs.mkdirSync(path.join(dir, 'docs'));
    fs.writeFileSync(path.join(dir, 'README.md'), '# Local\n');
    fs.writeFileSync(path.join(dir, 'src', 'app.js'), 'export const app = 1;\n');
    fs.writeFileSync(path.join(dir, 'docs', 'guide.md'), '# Guide\n');

    const local = importRepo(dir, { excludeDirs: ['src', 'docs'] });
    assert.deepEqual(local.files.map((file) => file.path), ['README.md']);

    const cloned = importRepo('https://github.com/acme/app', {
      runner: makeFakeRunner([]),
      excludeDirs: ['src'],
    });
    assert.deepEqual(cloned.files.map((file) => file.path), ['README.md']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('importRepo clones github repos via runner, resets token origin and cleans up temp dir', () => {
  const calls = [];
  const token = 'ghs_secret_token_123';
  const result = importRepo('https://github.com/acme/app/tree/main', {
    token,
    runner: makeFakeRunner(calls),
  });

  assert.equal(result.repository, 'acme/app');
  assert.equal(result.refUsed, 'main');
  assert.equal(result.total, 2);
  assert.equal(result.commitSha, 'abcdef1234567890abcdef1234567890abcdef12');
  assert.equal(result.dir, undefined);
  assert.deepEqual(result.files.map((file) => file.path).sort(), ['README.md', 'src/index.js']);

  const cloneCall = calls.find((call) => call.args[0] === 'clone');
  assert.equal(cloneCall.cmd, 'git');
  assert.ok(cloneCall.args.includes('--depth'));
  assert.ok(cloneCall.args.includes('--branch'));
  assert.equal(cloneCall.args[cloneCall.args.indexOf('--branch') + 1], 'main');
  assert.equal(
    cloneCall.args[cloneCall.args.length - 2],
    `https://x-access-token:${token}@github.com/acme/app.git`,
  );
  const cloneDir = cloneCall.args[cloneCall.args.length - 1];
  assert.equal(fs.existsSync(cloneDir), false, 'temp clone should be removed');

  const remoteCall = calls.find((call) => call.args[0] === 'remote');
  assert.deepEqual(remoteCall.args, ['remote', 'set-url', 'origin', 'https://github.com/acme/app.git']);
  assert.equal(remoteCall.opts.cwd, cloneDir);

  const revCall = calls.find((call) => call.args[0] === 'rev-parse');
  assert.deepEqual(revCall.args, ['rev-parse', 'HEAD']);
  assert.equal(revCall.opts.cwd, cloneDir);
});

test('importRepo clones into dest, keeps it, and rejects a non-empty dest', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-dest-'));
  try {
    const dest = path.join(root, 'cloned', 'repo');
    const calls = [];
    const result = importRepo('https://github.com/acme/app', {
      dest,
      ref: 'develop',
      runner: makeFakeRunner(calls),
    });
    assert.equal(result.dir, dest);
    assert.equal(result.refUsed, 'develop');
    assert.ok(fs.existsSync(path.join(dest, 'src', 'index.js')));
    assert.ok(fs.existsSync(path.join(dest, 'README.md')));
    const cloneCall = calls.find((call) => call.args[0] === 'clone');
    assert.equal(cloneCall.args[cloneCall.args.indexOf('--branch') + 1], 'develop');
    assert.ok(!cloneCall.args.some((arg) => arg.includes('x-access-token')));
    assert.ok(!calls.some((call) => call.args[0] === 'remote'));

    assert.throws(
      () => importRepo('https://github.com/acme/app', { dest, runner: makeFakeRunner([]) }),
      /not empty/,
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('importRepo keepClone retains the temp clone', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-keep-'));
  let cloneDir;
  try {
    const result = importRepo('https://github.com/acme/app', {
      keepClone: true,
      runner: makeFakeRunner([], {}),
    });
    cloneDir = result.dir;
    assert.ok(cloneDir);
    assert.ok(fs.existsSync(cloneDir));
    assert.ok(fs.existsSync(path.join(cloneDir, 'README.md')));
    assert.ok(cloneDir.startsWith(os.tmpdir()));
    const cloneParent = path.dirname(cloneDir);
    assert.notEqual(path.resolve(cloneParent), path.resolve(os.tmpdir()));
    assert.match(path.basename(cloneParent), /^mvbounty-repo-/);
  } finally {
    if (cloneDir) {
      const cloneParent = path.dirname(cloneDir);
      if (path.basename(cloneParent).startsWith('mvbounty-repo-')) {
        fs.rmSync(cloneParent, { recursive: true, force: true });
      }
    }
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('importRepo fetches commit URLs and SHA refs without --branch', () => {
  const sha = 'abcdef1234567890abcdef1234567890abcdef12';
  const makesCommitRunner = (calls, lsRemoteOutput = `${sha}\tHEAD\n${sha}\trefs/heads/main\n`) => (cmd, args, runOpts) => {
    calls.push({ cmd, args: [...args], opts: runOpts });
    if (args[0] === 'ls-remote') return { stdout: lsRemoteOutput, stderr: '', status: 0 };
    if (args[0] === 'rev-parse') return { stdout: `${sha}\n`, stderr: '', status: 0 };
    if (args[0] === 'checkout') {
      fs.mkdirSync(path.join(runOpts.cwd, 'src'), { recursive: true });
      fs.writeFileSync(path.join(runOpts.cwd, 'README.md'), '# Commit\n');
      fs.writeFileSync(path.join(runOpts.cwd, 'src', 'index.js'), 'export const commit = true;\n');
    }
    return { stdout: '', stderr: '', status: 0 };
  };

  const calls = [];
  const result = importRepo(`https://github.com/acme/app/commit/${sha}`, {
    runner: makesCommitRunner(calls),
  });
  assert.equal(result.repository, 'acme/app');
  assert.equal(result.refUsed, sha);
  assert.equal(result.refType, 'commit');
  assert.equal(result.commitSha, sha);
  assert.deepEqual(result.files.map((file) => file.path).sort(), ['README.md', 'src/index.js']);
  assert.deepEqual(
    calls.map((call) => call.args[0]),
    ['init', 'remote', 'fetch', 'checkout', 'rev-parse'],
  );
  assert.ok(!calls.some((call) => call.args.includes('--branch')));
  const cloneDir = calls[0].opts.cwd;
  for (const call of calls.slice(0, 4)) assert.equal(call.opts.cwd, cloneDir);
  const fetchCall = calls.find((call) => call.args[0] === 'fetch');
  assert.deepEqual(fetchCall.args, ['fetch', '--depth', '1', 'origin', sha]);
  assert.deepEqual(calls.find((call) => call.args[0] === 'checkout').args, ['checkout', '-q', 'FETCH_HEAD']);
  assert.equal(fs.existsSync(cloneDir), false, 'temp clone should be removed');

  const shaCalls = [];
  const shaResult = importRepo('https://github.com/acme/app', {
    ref: sha.slice(0, 12),
    runner: makesCommitRunner(shaCalls),
  });
  assert.equal(shaResult.refUsed, sha.slice(0, 12));
  assert.equal(shaResult.refType, 'commit');
  assert.deepEqual(
    shaCalls.map((call) => call.args[0]),
    ['init', 'remote', 'ls-remote', 'fetch', 'checkout', 'rev-parse'],
  );
  const shaFetch = shaCalls.find((call) => call.args[0] === 'fetch');
  assert.deepEqual(shaFetch.args, ['fetch', '--depth', '1', 'origin', sha]);
  assert.ok(!shaCalls.some((call) => call.args.includes('--branch')));

  const explicitCalls = [];
  const explicitResult = importRepo('https://github.com/acme/app', {
    ref: 'v1.2.3',
    refType: 'commit',
    runner: makesCommitRunner(explicitCalls),
  });
  assert.equal(explicitResult.refType, 'commit');
  assert.ok(!explicitCalls.some((call) => call.args.includes('--branch')));
  assert.ok(!explicitCalls.some((call) => call.args[0] === 'ls-remote'));
});

test('importRepo reports short commit SHA resolution failures', () => {
  const sha = 'abcdef1234567890abcdef1234567890abcdef12';
  const prefix = sha.slice(0, 12);

  assert.throws(
    () => importRepo('https://github.com/acme/app', {
      ref: prefix,
      runner: (cmd, args) => {
        if (args[0] === 'ls-remote') return { stdout: '1234567890abcdef1234567890abcdef12345678\trefs/heads/main\n', stderr: '', status: 0 };
        return { stdout: '', stderr: '', status: 0 };
      },
    }),
    /failed to resolve commit abcdef123456: no matching commit found/,
  );

  assert.throws(
    () => importRepo('https://github.com/acme/app', {
      ref: prefix,
      runner: (cmd, args) => {
        if (args[0] === 'ls-remote') {
          return {
            stdout: `${sha}\trefs/heads/main\n${prefix}9999999999999999999999999999\trefs/tags/v1\n`,
            stderr: '',
            status: 0,
          };
        }
        return { stdout: '', stderr: '', status: 0 };
      },
    }),
    /ambiguous prefix/,
  );
});

test('importRepo cleans up partial clone inside a pre-existing empty dest', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mvbounty-dest-cleanup-'));
  try {
    const dest = path.join(root, 'empty-dest');
    fs.mkdirSync(dest);
    const failingCloneRunner = (cmd, args) => {
      if (args[0] === 'clone') {
        const dir = args[args.length - 1];
        fs.mkdirSync(path.join(dir, '.git'), { recursive: true });
        fs.writeFileSync(path.join(dir, '.git', 'HEAD'), 'ref: refs/heads/main\n');
        fs.writeFileSync(path.join(dir, 'partial.txt'), 'partial clone');
        throw new Error('clone interrupted');
      }
      return { stdout: '', stderr: '', status: 0 };
    };
    assert.throws(
      () => importRepo('https://github.com/acme/app', { dest, runner: failingCloneRunner }),
      /clone interrupted/,
    );
    assert.ok(fs.existsSync(dest), 'pre-existing destination directory should be preserved');
    assert.ok(fs.statSync(dest).isDirectory());
    assert.deepEqual(fs.readdirSync(dest), [], 'partial clone contents should be removed');

    const sha = 'abcdef1234567890abcdef1234567890abcdef12';
    const commitDest = path.join(root, 'empty-commit-dest');
    fs.mkdirSync(commitDest);
    const failingCommitRunner = (cmd, args, opts) => {
      if (args[0] === 'init') {
        fs.mkdirSync(path.join(opts.cwd, '.git'), { recursive: true });
        fs.writeFileSync(path.join(opts.cwd, '.git', 'HEAD'), 'ref: refs/heads/main\n');
        return { stdout: '', stderr: '', status: 0 };
      }
      if (args[0] === 'remote') return { stdout: '', stderr: '', status: 0 };
      if (args[0] === 'ls-remote') throw new Error('ls-remote failed');
      return { stdout: '', stderr: '', status: 0 };
    };
    assert.throws(
      () => importRepo('https://github.com/acme/app', {
        dest: commitDest,
        ref: sha.slice(0, 12),
        runner: failingCommitRunner,
      }),
      /failed to resolve commit/,
    );
    assert.ok(fs.existsSync(commitDest));
    assert.deepEqual(fs.readdirSync(commitDest), [], 'partial init contents should be removed');
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('importRepo redacts tokens from clone errors and cleans up temp dirs', () => {
  const token = 'ghs_super_secret_456';
  const calls = [];
  const runner = makeFakeRunner(calls, {
    failWith: (args) => `git ${args.join(' ')} failed with exit 128`,
  });
  assert.throws(
    () => importRepo('https://github.com/acme/app', { token, runner }),
    (err) => {
      assert.match(err.message, /failed to import acme\/app/);
      assert.ok(!err.message.includes(token));
      assert.ok(err.message.includes('***'));
      return true;
    },
  );
  const cloneCall = calls.find((call) => call.args[0] === 'clone');
  const cloneDir = cloneCall.args[cloneCall.args.length - 1];
  assert.equal(fs.existsSync(cloneDir), false);
});
