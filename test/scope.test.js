import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ScopeError,
  assertInScope,
  createEgressGuard,
  hostMatches,
  matchScope,
  normalizeScope,
} from '../src/scope.js';

test('hostMatches: exact host, case-insensitivity, and trailing dots', () => {
  assert.equal(hostMatches('api.acme.test', 'api.acme.test'), true);
  assert.equal(hostMatches('API.Acme.Test', 'api.acme.test'), true);
  assert.equal(hostMatches('api.acme.test', 'API.ACME.TEST.'), true);
  assert.equal(hostMatches('api.acme.test.', 'api.acme.test'), true);
  assert.equal(hostMatches('api.acme.test', 'www.acme.test'), false);
  assert.equal(hostMatches('', 'api.acme.test'), false);
  assert.equal(hostMatches('api.acme.test', ''), false);
});

test('hostMatches: wildcard matches apex and subdomains at any depth', () => {
  assert.equal(hostMatches('*.acme.test', 'acme.test'), true);
  assert.equal(hostMatches('*.acme.test', 'api.acme.test'), true);
  assert.equal(hostMatches('*.acme.test', 'a.b.c.acme.test'), true);
  assert.equal(hostMatches('*.ACME.TEST', 'API.acme.test'), true);
  assert.equal(hostMatches('*.acme.test', 'evilacme.test'), false);
  assert.equal(hostMatches('*.acme.test', 'acme.test.evil'), false);
});

test('hostMatches: ports require an exact match only when the pattern has a port', () => {
  assert.equal(hostMatches('api.acme.test:8443', 'api.acme.test:8443'), true);
  assert.equal(hostMatches('api.acme.test:8443', 'api.acme.test:443'), false);
  assert.equal(hostMatches('api.acme.test:8443', 'api.acme.test'), false);
  assert.equal(hostMatches('api.acme.test', 'api.acme.test:8443'), true);
  assert.equal(hostMatches('*.acme.test:8443', 'a.b.acme.test:8443'), true);
  assert.equal(hostMatches('*.acme.test:8443', 'a.b.acme.test:9443'), false);
});

test('hostMatches: IPv4 literals and CIDR ranges', () => {
  assert.equal(hostMatches('10.0.0.0/8', '10.0.0.1'), true);
  assert.equal(hostMatches('10.0.0.0/8', '10.255.255.255'), true);
  assert.equal(hostMatches('10.0.0.0/8', '11.0.0.1'), false);
  assert.equal(hostMatches('192.168.1.0/24', '192.168.1.42'), true);
  assert.equal(hostMatches('192.168.1.0/24', '192.168.1.42:8080'), true);
  assert.equal(hostMatches('192.168.1.0/24', '192.168.2.42'), false);
  assert.equal(hostMatches('10.0.0.0/8', 'example.com'), false);
  assert.equal(hostMatches('10.0.0.5', '10.0.0.5'), true);
  assert.equal(hostMatches('10.0.0.5', '10.0.0.6'), false);
  assert.equal(hostMatches('10.0.0.5:8080', '10.0.0.5:8080'), true);
  assert.equal(hostMatches('10.0.0.5:8080', '10.0.0.5:9090'), false);
});

test('normalizeScope accepts programs, scope objects, arrays, and comma-separated strings', () => {
  const fromProgram = normalizeScope({
    slug: 'acme',
    scope: { in: [' *.acme.test ', 'api.acme.test, blog.acme.test', ''], out: ['admin.acme.test'] },
  });
  assert.deepEqual(fromProgram, {
    in: ['*.acme.test', 'api.acme.test', 'blog.acme.test'],
    out: ['admin.acme.test'],
  });

  const fromScope = normalizeScope({ in: 'api.acme.test, *.acme.test', out: 'api.acme.test' });
  assert.deepEqual(fromScope, { in: ['api.acme.test', '*.acme.test'], out: ['api.acme.test'] });

  const fromArray = normalizeScope(['*.acme.test', 'api.acme.test']);
  assert.deepEqual(fromArray, { in: ['*.acme.test', 'api.acme.test'], out: [] });

  assert.deepEqual(normalizeScope(null), { in: [], out: [] });
});

test('matchScope matches in-scope URLs, wildcard apex, and ports', () => {
  const program = {
    scope: {
      in: ['*.acme.test', 'api.acme.test:8443'],
      out: ['admin.acme.test'],
    },
  };

  const apex = matchScope(program, 'https://acme.test/');
  assert.equal(apex.inScope, true);
  assert.equal(apex.host, 'acme.test');
  assert.equal(apex.port, '443');
  assert.equal(apex.matchedIn, '*.acme.test');
  assert.equal(apex.matchedOut, null);
  assert.equal(apex.reason, 'in_scope');

  const deep = matchScope(program, 'https://a.b.acme.test/v1/items?x=1');
  assert.equal(deep.inScope, true);
  assert.equal(deep.matchedIn, '*.acme.test');

  const port = matchScope({ in: ['api.acme.test:8443'] }, 'https://api.acme.test:8443/x');
  assert.equal(port.inScope, true);
  assert.equal(port.port, '8443');
  assert.equal(port.matchedIn, 'api.acme.test:8443');

  const wrongPort = matchScope({ in: ['api.acme.test:8443'] }, 'https://api.acme.test:9443/x');
  assert.equal(wrongPort.inScope, false);
  assert.equal(wrongPort.reason, 'not_in_scope');

  const anyPort = matchScope({ in: ['api.acme.test'] }, 'https://api.acme.test:9443/x');
  assert.equal(anyPort.inScope, true);
});

test('matchScope: out-of-scope always overrides in-scope and is case-insensitive', () => {
  const scope = { in: ['*.acme.test'], out: ['admin.acme.test', '*.internal.acme.test'] };

  const out = matchScope(scope, 'https://ADMIN.acme.test/x');
  assert.equal(out.inScope, false);
  assert.equal(out.reason, 'out_of_scope');
  assert.equal(out.matchedIn, '*.acme.test');
  assert.equal(out.matchedOut, 'admin.acme.test');

  const nestedOut = matchScope(scope, 'https://a.internal.acme.test/x');
  assert.equal(nestedOut.inScope, false);
  assert.equal(nestedOut.reason, 'out_of_scope');
  assert.equal(nestedOut.matchedOut, '*.internal.acme.test');

  const notListed = matchScope(scope, 'https://blog.example.test/x');
  assert.equal(notListed.inScope, false);
  assert.equal(notListed.reason, 'not_in_scope');
  assert.equal(notListed.matchedIn, null);
  assert.equal(notListed.matchedOut, null);
});

test('matchScope accepts bare hosts and host:port values', () => {
  const scope = { in: ['api.acme.test:8443', '192.168.1.0/24'] };

  const bare = matchScope(scope, 'api.acme.test:8443');
  assert.equal(bare.inScope, true);
  assert.equal(bare.host, 'api.acme.test');
  assert.equal(bare.port, '8443');

  const cidr = matchScope(scope, '192.168.1.20:8080');
  assert.equal(cidr.inScope, true);
  assert.equal(cidr.matchedIn, '192.168.1.0/24');

  const notMatched = matchScope(scope, 'api.acme.test');
  assert.equal(notMatched.inScope, false);
});

test('matchScope with an empty in-scope list is never in scope', () => {
  const empty = matchScope({ in: [], out: [] }, 'https://api.acme.test/');
  assert.equal(empty.inScope, false);
  assert.equal(empty.reason, 'no_in_scope');
  assert.equal(empty.matchedIn, null);

  const arrayEmpty = matchScope([], 'api.acme.test');
  assert.equal(arrayEmpty.inScope, false);
  assert.equal(arrayEmpty.reason, 'no_in_scope');
});

test('matchScope throws ScopeError for invalid URLs', () => {
  const scope = { in: ['*.acme.test'] };
  assert.throws(() => matchScope(scope, 'http://'), ScopeError);
  assert.throws(() => matchScope(scope, 'not a url'), ScopeError);
  assert.throws(() => matchScope(scope, ''), ScopeError);
  assert.throws(() => matchScope(scope, null), ScopeError);
});

test('assertInScope returns the match or throws with host and reason', () => {
  const scope = { in: ['*.acme.test'], out: ['admin.acme.test'] };
  const match = assertInScope(scope, 'https://api.acme.test/x');
  assert.equal(match.inScope, true);

  assert.throws(
    () => assertInScope(scope, 'https://admin.acme.test/x'),
    (err) => {
      assert.ok(err instanceof ScopeError);
      assert.match(err.message, /admin\.acme\.test/);
      assert.match(err.message, /out_of_scope/);
      assert.equal(err.host, 'admin.acme.test');
      assert.equal(err.reason, 'out_of_scope');
      return true;
    },
  );

  assert.throws(
    () => assertInScope({ in: [] }, 'https://api.acme.test/'),
    (err) => err instanceof ScopeError && /no_in_scope/.test(err.message),
  );
});

test('createEgressGuard checks and asserts against the same scope', () => {
  const guard = createEgressGuard({ scope: { in: ['*.acme.test'], out: ['admin.acme.test'] } });
  assert.equal(guard.check('https://api.acme.test/').inScope, true);
  assert.equal(guard.check('https://admin.acme.test/').inScope, false);
  assert.equal(guard.assert('https://api.acme.test/').reason, 'in_scope');
  assert.throws(() => guard.assert('https://evil.test/'), ScopeError);
});

test('scope entries accept a single trailing slash and URL forms', () => {
  const scope = { in: ['*.acme.test'], out: ['admin.acme.test/'] };
  const excluded = matchScope(scope, 'https://admin.acme.test/x');
  assert.equal(excluded.inScope, false);
  assert.equal(excluded.reason, 'out_of_scope');
  assert.equal(excluded.matchedOut, 'admin.acme.test');

  const urlScope = { in: ['https://acme.test/'], out: ['https://admin.acme.test/'] };
  assert.equal(matchScope(urlScope, 'https://acme.test/app').inScope, true);
  assert.equal(matchScope(urlScope, 'https://admin.acme.test/app').inScope, false);
  assert.equal(hostMatches('https://api.acme.test:8443/', 'api.acme.test:8443'), true);
  assert.equal(hostMatches('api.acme.test:8443/', 'api.acme.test:9443'), false);
});

test('hostMatches applies default URL ports consistently with matchScope', () => {
  assert.equal(hostMatches('api.acme.test:443', 'https://api.acme.test'), true);
  assert.equal(hostMatches('api.acme.test:443', 'https://api.acme.test:443/x'), true);
  assert.equal(hostMatches('api.acme.test:80', 'http://api.acme.test/x'), true);
  assert.equal(hostMatches('api.acme.test:80', 'api.acme.test'), false);
  assert.equal(hostMatches('api.acme.test:443', 'http://api.acme.test/x'), false);
  assert.equal(hostMatches('api.acme.test', 'https://api.acme.test'), true);
  assert.equal(hostMatches('api.acme.test', 'http://api.acme.test'), true);
  assert.equal(hostMatches('api.acme.test:8443', 'api.acme.test'), false);
  assert.equal(hostMatches('api.acme.test:8443', 'https://api.acme.test:8443'), true);
  assert.equal(hostMatches('api.acme.test:8443', 'https://api.acme.test'), false);

  for (const target of ['https://api.acme.test/x', 'http://api.acme.test/x', 'api.acme.test']) {
    for (const pattern of ['api.acme.test', 'api.acme.test:443', 'api.acme.test:80', 'api.acme.test:8443']) {
      const direct = hostMatches(pattern, target);
      const scoped = matchScope({ in: [pattern] }, target).inScope;
      assert.equal(direct, scoped, `hostMatches and matchScope disagree for ${pattern} vs ${target}`);
    }
  }
});

test('scope entries reject wildcards in unsupported positions', () => {
  for (const pattern of ['api.*.acme.test', '*.acme.*', 'a*.acme.test', '**..acme.test', 'acme.test.*']) {
    assert.throws(
      () => normalizeScope({ in: [pattern] }),
      (err) => err instanceof ScopeError && /wildcard/i.test(err.message),
      `expected wildcard rejection for ${pattern}`,
    );
    assert.throws(() => hostMatches(pattern, 'api.acme.test'), ScopeError, `expected hostMatches rejection for ${pattern}`);
  }

  assert.equal(hostMatches('*.acme.test', 'api.acme.test'), true);
  assert.equal(hostMatches('*', 'anything.test'), true);
  assert.equal(hostMatches('*:8443', 'anything.test:8443'), true);
  assert.equal(hostMatches('*:8443', 'anything.test:9443'), false);
  assert.deepEqual(normalizeScope({ in: ['*'] }), { in: ['*'], out: [] });
});

test('scope entries with paths are rejected with ScopeError', () => {
  assert.throws(
    () => matchScope({ in: ['*.acme.test'], out: ['acme.test/admin'] }, 'https://api.acme.test/'),
    (err) => err instanceof ScopeError && /path/i.test(err.message),
  );
  assert.throws(
    () => matchScope({ in: ['https://acme.test/app'] }, 'https://acme.test/app/x'),
    (err) => err instanceof ScopeError && /path/i.test(err.message),
  );
  assert.throws(() => hostMatches('acme.test/admin', 'acme.test'), ScopeError);
  assert.throws(() => matchScope({ in: ['acme.test:notaport'] }, 'acme.test'), ScopeError);
  assert.throws(() => matchScope({ in: ['acme.test:99999'] }, 'acme.test'), ScopeError);
  assert.throws(() => matchScope({ in: ['10.0.0.0/33'] }, '10.0.0.1'), ScopeError);
});

test('scope entries canonicalize unicode hostnames to punycode and match targets', () => {
  const scope = { in: ['*.bücher.test'], out: ['admin.bücher.test'] };
  const allowed = matchScope(scope, 'https://api.bücher.test/x');
  assert.equal(allowed.inScope, true);
  assert.equal(allowed.host, 'api.xn--bcher-kva.test');
  assert.equal(allowed.matchedOut, null);

  const excluded = matchScope(scope, 'https://admin.bücher.test/x');
  assert.equal(excluded.inScope, false);
  assert.equal(excluded.reason, 'out_of_scope');
  assert.equal(excluded.matchedOut, 'admin.xn--bcher-kva.test');

  assert.equal(hostMatches('api.bücher.test', 'api.xn--bcher-kva.test'), true);
  assert.equal(hostMatches('API.BÜCHER.TEST', 'api.bücher.test'), true);
  assert.equal(normalizeScope({ in: ['https://bücher.test/'] }).in[0], 'xn--bcher-kva.test');
});
